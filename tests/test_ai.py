"""AI boarding: the access door, the approval path, stop and recovery. The CLI here is a stand-in; real providers are covered by the
recorded live runs in docs/AI_BOARDING.md, not by these tests."""
import ipaddress
import json
import socket
import sys
import threading
import time
from types import SimpleNamespace

import pytest

from conftest import use_project
from ksc import agent, agent_mcp, db, findings, launch, nmap, runner, scope

FAKE = f"""#!{sys.executable}
import json, os, sys, time
mode = open(os.path.join(os.path.dirname(__file__), "mode")).read()
p = lambda d: print(json.dumps(d), flush=True)
open(os.path.join(os.path.dirname(__file__), "seen"), "a").write(sys.stdin.read() + "\\n====\\n")
if mode == "auth":
    sys.exit("Please run /login")
p({{"type": "system", "subtype": "init", "session_id": "th-1", "model": "m", "tools": ["mcp__ksc__get_overview"] + (["Bash"] if mode == "breach" else []), "mcp_servers": [{{"name": "ksc", "status": "connected"}}]}})
if mode == "hang":
    time.sleep(60)
p({{"type": "assistant", "message": {{"content": [{{"type": "text", "text": "answer password=hunter22"}}]}}}})
p({{"type": "result", "usage": {{"input_tokens": 5, "output_tokens": 2}}}})
"""


@pytest.fixture
def ai(project, tmp_path, monkeypatch):
    scope.add_entry(project, "192.0.2.0/24")
    exe = tmp_path / "claude"
    exe.write_text(FAKE)
    exe.chmod(0o755)
    monkeypatch.setattr(agent, "_which", lambda name: str(exe))
    monkeypatch.setattr(agent, "free_mb", lambda: 9999)
    monkeypatch.setattr(agent, "_sandbox", lambda prov, exe, box: [exe])  # the real one has its own test below
    monkeypatch.setattr(agent, "providers", lambda refresh=False: [{"id": "claude", "installed": True, "auth": True, "version": "0"}])

    workers = []

    def start(mode="ok"):
        (tmp_path / "mode").write_text(mode)
        sid = agent.start({"id": project}, "claude", "t", "goal", "admin")
        workers.extend(x.worker for x in [agent._live.get(sid)] if x)
        return sid
    yield SimpleNamespace(start=start, pid=project, dir=tmp_path)
    if s := agent.current():
        agent.stop(s["id"], "admin", experiment=True)
    for w in workers:  # cleanup runs the CLI: it must finish while the stand-in is still in place, never with the real one
        w.join(15)
        assert not w.is_alive()


def wait(sid, want, t=10):
    end = time.time() + t
    while time.time() < end:
        s = agent.get(sid)
        if want in (s["state"], s["activity"]):
            return s
        time.sleep(0.05)
    raise AssertionError((want, dict(s)))


def kinds(sid):
    return [e["kind"] for e in db.q("SELECT kind FROM agent_events WHERE session_id=? ORDER BY id", sid)]


def ctx(sid):
    return SimpleNamespace(headers={"authorization": f"Bearer {agent._live[sid].token}"})


def test_turn_runs_and_output_is_redacted(ai):
    sid = ai.start()
    s = wait(sid, "ready")
    assert (s["state"], s["thread"], s["turns"], s["tokens_in"]) == ("connected", "th-1", 1, 5)
    msg = db.one("SELECT detail FROM agent_events WHERE session_id=? AND kind='agent.message'", sid)["detail"]
    assert "hunter22" not in msg
    with pytest.raises(agent.AgentError, match="busy"):
        ai.start()


@pytest.mark.parametrize("mode,reason", [("auth", "auth"), ("breach", "isolation")])
def test_failures_close_the_session_and_revoke_access(ai, mode, reason):
    sid = ai.start(mode)
    s = wait(sid, "error")
    assert s["error"].startswith(reason) and s["token_hash"] is None and agent.current() is None


def test_stop_does_not_wait_for_a_hung_model(ai):
    sid = ai.start("hang")
    wait(sid, "connected")
    live = agent._live[sid]
    t0 = time.time()
    agent.stop(sid, "admin")
    assert time.time() - t0 < 1 and agent.by_token(live.token) is None
    for _ in range(100):
        if live.proc is None or live.proc.poll() is not None:
            break
        time.sleep(0.05)
    else:
        raise AssertionError("the CLI is still running")


def test_mcp_is_bound_to_the_session_project_and_token(ai, client):
    other = db.run("INSERT INTO projects(name,created) VALUES('other',0)")
    fid = db.run("INSERT INTO findings(project_id,title,severity) VALUES(?,'secret finding','high')", other)
    sid = ai.start()
    wait(sid, "ready")
    c = ctx(sid)
    assert agent_mcp.get_overview(c)["project"]["name"] == "t"
    assert agent_mcp.get_finding(c, fid) == {"error": "not_found"} and agent_mcp.list_findings(c)["total"] == 0
    assert client.post("/api/mcp", json={}).status_code == 401  # an admin's browser login is not a key to this door
    h = {"Authorization": c.headers["authorization"]}
    client.cookies, jar = {}, client.cookies
    try:
        assert client.get("/api/ai/providers", headers=h).status_code == 401  # and the AI token opens nothing else
    finally:
        client.cookies = jar
    agent.stop(sid, "admin")
    assert agent_mcp.get_overview(c) == {"error": "session_closed"}


def test_proposals_are_checked_approved_once_and_verified(ai, monkeypatch):
    sid = ai.start()
    wait(sid, "ready")
    c = ctx(sid)
    prop = lambda d="host_discovery", t="192.0.2.5": agent_mcp.propose_diagnostic(c, d, t, "why", "what")  # noqa: E731
    assert prop(t="198.51.100.7")["error"] == "out_of_scope"
    assert prop(t="192.0.2.5 --script=x")["accepted"] is False
    assert prop(t="192.0.2.5" + " " * 400 + "x")["error"] == "invalid"
    assert prop("nuclei")["error"] == "unknown_diagnostic"
    assert db.one("SELECT COUNT(*) n FROM jobs WHERE project_id=?", ai.pid)["n"] == 0
    aid = prop()["proposal_id"]
    assert prop()["error"] == "already_proposed"
    agent.reject(aid, "admin", "not now")
    agent.message(sid, "go on", "admin")
    wait(sid, "ready")
    for _ in range(100):
        if "rejected proposal" in (ai.dir / "seen").read_text():
            break
        time.sleep(0.05)
    assert f"rejected proposal {aid} (not now)" in (ai.dir / "seen").read_text()  # the model learns the decision
    wait(sid, "ready")

    aid = prop()["proposal_id"]
    monkeypatch.setattr(launch, "submit", lambda p, tid, target, opts, actor, via="", shown=None: db.run(
        "INSERT INTO jobs(project_id,tool,target,argv,status,created) VALUES(?,?,?,'[]','success',0)", p["id"], tid, target))
    jid = agent.approve(aid, "admin")
    with pytest.raises(agent.AgentError, match="already_decided"):
        agent.approve(aid, "admin")
    for _ in range(200):
        if f"job {jid} finished with status 'success'" in (ai.dir / "seen").read_text():
            break
        time.sleep(0.05)
    else:
        raise AssertionError("no verify turn")
    rec = agent.record(sid)
    assert [a["status"] for a in rec["actions"]] == ["rejected", "done"]
    assert {e["actor"] for e in rec["events"]} == {"human", "agent", "system"} and rec["metrics"]["service_availability"] is None


def test_scope_removed_after_the_proposal_blocks_approval(ai):
    sid = ai.start()
    wait(sid, "ready")
    aid = agent_mcp.propose_diagnostic(ctx(sid), "host_discovery", "192.0.2.5", "why", "what")["proposal_id"]
    db.run("DELETE FROM scope WHERE project_id=?", ai.pid)
    with pytest.raises(scope.ScopeError):
        agent.approve(aid, "admin")
    assert db.one("SELECT status FROM agent_actions WHERE id=?", aid)["status"] == "pending"


def test_the_job_runs_the_command_that_was_approved(ai, monkeypatch):
    """A name with several addresses in the scope may be built differently between the approval check and the start."""
    sid = ai.start()
    wait(sid, "ready")
    monkeypatch.setattr(scope, "resolve", lambda h: [ipaddress.ip_address("192.0.2.5")])
    scope.add_entry(ai.pid, "web.lab.test")
    aid = agent_mcp.propose_diagnostic(ctx(sid), "host_discovery", "web.lab.test", "why", "what")["proposal_id"]
    real, built = launch.prepare, []

    def prepare(*a, **kw):
        built.append(1)
        monkeypatch.setattr(scope, "resolve", lambda h: [ipaddress.ip_address("192.0.2.5" if len(built) < 2 else "192.0.2.6")])
        return real(*a, **kw)
    monkeypatch.setattr(launch, "prepare", prepare)
    monkeypatch.setattr(launch.tools, "installed", lambda b: True)
    monkeypatch.setattr(runner, "submit", lambda *a, **kw: pytest.fail("ran another command than the approved one"))
    with pytest.raises(scope.ScopeError, match="changed"):
        agent.approve(aid, "admin")


def test_exclusion_added_after_approval_stops_the_waiting_job(ai, monkeypatch):
    sid = ai.start()
    wait(sid, "ready")
    aid = agent_mcp.propose_diagnostic(ctx(sid), "host_discovery", "192.0.2.0/28", "why", "what")["proposal_id"]
    ran, real = [], runner.submit

    def submit(*a, pre=None, **kw):
        return real(*a, pre=lambda: (scope.add_entry(ai.pid, "192.0.2.5", exclude=True), pre()), **kw)
    monkeypatch.setattr(runner, "submit", submit)
    monkeypatch.setattr(launch.tools, "installed", lambda b: True)
    monkeypatch.setattr(runner, "subprocess", SimpleNamespace(Popen=lambda argv, **kw: ran.append(argv), STDOUT=-2, DEVNULL=-3))
    jid = agent.approve(aid, "admin")
    for _ in range(100):
        j = db.one("SELECT status, error FROM jobs WHERE id=?", jid)
        if j["status"] not in ("queued", "running"):
            break
        time.sleep(0.05)
    assert ran == [] and j == {"status": "failed", "error": "ScopeError: changed"}


def test_taking_control_expires_proposals_but_keeps_the_session(ai):
    sid = ai.start()
    wait(sid, "ready")
    aid = agent_mcp.propose_diagnostic(ctx(sid), "host_discovery", "192.0.2.5", "why", "what")["proposal_id"]
    agent.set_control(sid, "human", "admin")
    assert db.one("SELECT status FROM agent_actions WHERE id=?", aid)["status"] == "expired"
    assert agent_mcp.propose_diagnostic(ctx(sid), "host_discovery", "192.0.2.6", "why", "what")["error"] == "operator_has_control"
    assert agent.get(sid)["state"] == "connected" and "error" not in agent_mcp.get_overview(ctx(sid))


def test_stop_during_approval_cancels_the_job(ai, monkeypatch):
    sid = ai.start()
    wait(sid, "ready")
    aid = agent_mcp.propose_diagnostic(ctx(sid), "host_discovery", "192.0.2.5", "why", "what")["proposal_id"]
    cancelled = []

    def submit(p, *a, **k):
        agent.stop(sid, "admin", experiment=True)  # lands after the claim, before the job id is stored
        return db.run("INSERT INTO jobs(project_id,tool,target,argv,status,created) VALUES(?,'nmap','x','[]','success',0)", p["id"])
    monkeypatch.setattr(launch, "submit", submit)
    monkeypatch.setattr(runner, "cancel", cancelled.append)
    jid = agent.approve(aid, "admin")
    assert cancelled == [jid]


def test_only_target_diagnostics_share_content_and_operator_notes_stay_here(ai):
    sid = ai.start()
    wait(sid, "ready")
    c, out = ctx(sid), {}
    db.run("UPDATE projects SET description='PRIVATE' WHERE id=?", ai.pid)
    db.run("UPDATE scope SET note='PRIVATE' WHERE project_id=?", ai.pid)
    for tool in ("nmap", "webcheck", "tshark", "exiftool", "lynis", "dumpcap", "openvas"):
        j = db.run("INSERT INTO jobs(project_id,tool,target,argv,display_cmd,status,summary,created) VALUES(?,?,'x','[]','CMD','success','{\"k\": \"CONTENT\"}',0)", ai.pid, tool)
        f = db.run("INSERT INTO findings(project_id,title,severity,source_tool,evidence,description,target,note,job_id) VALUES(?,'CONTENT','low',?,'CONTENT','CONTENT','CONTENT','PRIVATE',?)", ai.pid, tool, j)
        db.run("INSERT INTO finding_events(finding_id,ts,kind,job_id,detail) VALUES(?,0,'status',?,'PRIVATE')", f, j)
        db.run("UPDATE jobs SET error='parse_error: PRIVATE /path' WHERE id=?", j)
        listed = [x for x in agent_mcp.list_findings(c)["findings"] if x["id"] == f]
        seen = json.dumps([agent_mcp.get_job(c, j), agent_mcp.get_finding(c, f), listed])
        assert listed and "parse_error" in seen
        assert "PRIVATE" not in seen
        out[tool] = "CONTENT" in seen
    assert out == {"nmap": True, "webcheck": True, "tshark": False, "exiftool": False, "lynis": False, "dumpcap": False, "openvas": False}
    assert "PRIVATE" not in json.dumps([agent_mcp.get_overview(c), agent_mcp.list_findings(c), agent_mcp.list_jobs(c), agent_mcp.list_evidence(c)])


def test_hosts_known_only_from_an_import_are_not_listed(ai):
    sid = ai.start()
    wait(sid, "ready")
    c, jobs = ctx(sid), {}
    for tool in ("nmap", "openvas"):
        jobs[tool] = db.run("INSERT INTO jobs(project_id,tool,target,argv,display_cmd,status,created) VALUES(?,?,'x','[]','CMD','success',0)", ai.pid, tool)
    findings.upsert(ai.pid, jobs["openvas"], "openvas", "10.9.9.9", "10.9.9.9", 443, "r", "T", "high", ip="10.9.9.9")
    db.run("INSERT INTO assets(project_id,ip,last_job_id) VALUES(?,'10.9.9.8',NULL)", ai.pid)  # unknown origin: not shared either
    host = {"mac": "", "vendor": "", "hostname": "", "os": "", "device_type": "", "ports": []}
    nmap.store(ai.pid, jobs["nmap"], [{**host, "ip": "127.0.0.5"}])
    findings.upsert(ai.pid, jobs["openvas"], "openvas", "127.0.0.5", "127.0.0.5", 80, "r", "T", "high", ip="127.0.0.5")
    got = agent_mcp.list_assets(c)
    assert [a["ip"] for a in got["assets"]] == ["127.0.0.5"] and got["withheld"] == 2
    f = db.one("SELECT id FROM findings WHERE target='10.9.9.9'")["id"]
    seen = [agent_mcp.get_overview(c), agent_mcp.list_findings(c), agent_mcp.get_finding(c, f), agent_mcp.list_jobs(c), agent_mcp.get_job(c, jobs["openvas"]), agent_mcp.list_evidence(c)]
    assert "10.9.9." not in json.dumps([got, seen])
    nmap.store(ai.pid, jobs["nmap"], [{**host, "ip": "10.9.9.9"}])  # once KSC itself has scanned it, it is the operator's own result
    assert "10.9.9.9" in [a["ip"] for a in agent_mcp.list_assets(c)["assets"]]


def test_cli_process_sees_only_its_own_program_state_and_folder(tmp_path, monkeypatch):
    home = tmp_path / "home"
    for d in (".claude/projects/other", ".claude/hooks", ".ssh", "data/agent/s1", "bin", "app"):
        (home / d).mkdir(parents=True)
    (home / ".ssh/key").write_text("KEY")
    (home / "data/ksc.db").write_text("DB")
    (home / "app/x.py").write_text("SRC")
    for f in ("settings.json", "history.jsonl", "projects/other/t.jsonl", ".credentials.json"):
        (home / ".claude" / f).write_text(f"[{f}]")
    (home / ".claude.json").write_text("{}")
    exe, st, d = home / "bin/cli", home / ".claude", home / "data/agent/s1"
    exe.write_text('#!/bin/sh\n[ "$1" = --version ] || sh -c "$1"\n')
    exe.chmod(0o755)
    monkeypatch.setattr(agent.Path, "home", lambda: home)
    monkeypatch.setattr(db, "DATA_DIR", home / "data")
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    if runner.subprocess.run(["sh", "-c", "bwrap --ro-bind / / true"], capture_output=True).returncode:
        pytest.skip("bubblewrap is not usable here")
    box = agent._sandbox(agent.PROVIDERS["claude"], exe, d)
    sh = lambda c: runner.subprocess.run([*box, c], capture_output=True, text=True).stdout.split()  # noqa: E731
    assert sh(f"cat {home}/.ssh/key {home}/data/ksc.db {home}/app/x.py {home}/.claude.json; ls -A {home}") == [".claude", "data"]
    assert sh(f"ls -A {st}; cat {st}/.credentials.json") == [".credentials.json", "[.credentials.json]"]
    assert sh(f"for d in {st} . /tmp/cli /etc /usr /var/tmp {d} {d}/..; do touch $d/w 2>/dev/null && echo $d; done")[:2] == [str(st), "."]
    before = sorted(p.name for p in st.iterdir())
    sh(f"mkdir {st}/hooks; echo x > {st}/hooks/evil; echo x > {st}/CLAUDE.md; echo x > {st}/settings.json; echo x > {st}/.credentials.json")
    assert sorted(p.name for p in st.iterdir()) == before and not (st / "hooks/evil").exists() and "x" not in (st / "settings.json").read_text()
    assert (st / ".credentials.json").read_text() == "x\n"  # a refreshed login must reach the user's CLI
    sh(f"rm -rf {st} {d}/work; ln -s {home}/.ssh {d}/work; ln -sf {home}/.ssh/key {st}/.credentials.json")  # links for a later turn
    assert not (d / "work").is_symlink() and not (d / "state").is_symlink() and not (d / "state/.credentials.json").is_symlink()
    assert sorted(p.name for p in d.iterdir()) == ["state", "work"]
    assert int(sh("ls /proc | grep -c '^[0-9]'")[0]) < 6 and sh("ls /tmp | grep -v pytest") == ["cli"]
    # allow-list: no removable media, shared temp or service sockets, and only the few /etc files name lookup and TLS need
    assert not {"run", "var", "media", "mnt", "srv", "opt", "root", "sys", "boot"} & set(sh("ls -A /"))
    assert set(sh("ls -A /etc")) <= {"resolv.conf", "hosts", "nsswitch.conf", "passwd", "ssl", "ld.so.cache", "localtime"} and "private" not in sh("ls -A /etc/ssl")
    assert sh("for d in / /etc /usr; do touch $d/w 2>/dev/null && echo $d; done") == []
    # a socket without a file (the desktop's display server has one) ignores folder isolation
    with socket.socket(socket.AF_UNIX) as srv:
        srv.bind("\0ksc-test-" + tmp_path.name)
        srv.listen()
        dial = f"import socket; socket.socket(socket.AF_UNIX).connect(chr(0) + 'ksc-test-{tmp_path.name}'); print('open')"
        assert runner.subprocess.run(["python3", "-I", "-c", dial], capture_output=True, text=True).stdout == "open\n"
        assert sh(f'python3 -I -c "{dial}"') == [] and sh("python3 -I -c 'print(1)'") == ["1"]
    monkeypatch.setattr(agent.shutil, "which", lambda n: None)
    with pytest.raises(agent.AgentError, match="no_sandbox"):
        agent._sandbox(agent.PROVIDERS["claude"], exe, d)


def test_restart_marks_open_sessions_interrupted(ai):
    sid = ai.start()
    wait(sid, "ready")
    token = agent._live[sid].token
    agent.recover()
    s = agent.get(sid)
    assert (s["state"], s["error"]) == ("interrupted", "server_restart") and agent.by_token(token) is None and "session.end" in kinds(sid)
    for _ in range(200):
        if not (db.DATA_DIR / "agent" / sid).exists():
            break
        time.sleep(0.05)


def test_closed_session_leaves_no_transcript_or_folder(ai):
    sid = ai.start()
    wait(sid, "ready")
    cwd, worker = db.DATA_DIR / "agent" / sid, agent._live[sid].worker
    assert cwd.is_dir()
    agent.stop(sid, "admin")
    worker.join(10)
    db.run("INSERT INTO jobs(project_id,tool,target,argv,status,created) VALUES(?,'nmap','x','[]','success',0)", ai.pid)
    assert agent.baseline_check(agent.get(sid))["added"]["jobs"] == 0  # later work is not this session's
    assert not cwd.exists() and kinds(sid)[-1] == "session.cleanup"


def test_start_needs_consent_for_the_project_on_screen(client, project):
    use_project(client, project)
    b = {"provider": "claude", "goal": "x", "project": project}
    assert client.post("/api/ai/start", json=b).json()["error"] == "ai.consent"
    assert client.post("/api/ai/start", json={**b, "consent": True, "project": project + 999}).json()["error"] == "scope.project_changed"
    assert db.one("SELECT COUNT(*) n FROM agent_sessions WHERE project_id=?", project)["n"] == 0
    for lang in ("ko", "en"):
        client.cookies.set("lang", lang)
        assert "ai." not in client.get("/ai").text.split("data-ai ")[0].split("<h1>")[1]


@pytest.mark.parametrize("text", ["access_token=abc123def", "client_secret: s3cr3t-v", "DB_PASSWORD=pw1", "AWS_SECRET_ACCESS_KEY=AbCd/12+34",
                                  "x Set-Cookie: sid=abc123def; Path=/", '{"password": "pw1-abc"}', r'{\"api_key\": \"pw1-abc\"}', "Authorization: Basic YWJjMTIzZGVm"])
def test_secrets_do_not_leave(text):
    out = agent.redact(text)
    assert "[redacted]" in out and not any(x in out for x in ("abc123def", "s3cr3t", "pw1", "AbCd", "YWJj"))


@pytest.mark.parametrize("text,kept", [('password="a1&b2, c3; d4" port=80', "port=80"), (r'{"password": "a1\"b2 c3", "port": 80}', '"port": 80'),
                                       ("X-Api-Key: a1,b2;c3 d4", "X-Api-Key"), ("password: a1 b2, c3", "password"), ("DB_PASSWORD=a1&b2;c3,d4 next", "next"),
                                       ("GET /x?token=a1b2&page=3", "page=3"), ("/x?token=a1#b2<c3'd4&page=3", "page=3"), ('"password"=a1b2 next', "next"), ("'token'=a1 next", "next"),
                                       (r'{\"password\": \"a1\\\"b2 c3\"}', "password"), (r'{\\\"token\\\": \\\"a1 b2\\\"}', "token"), ('{"token": 1234, "port": 80}', '"port": 80')])
def test_whole_secret_value_goes_and_the_rest_stays(text, kept):
    out = agent.redact(text)
    assert kept in out and not any(x in out for x in ("a1", "b2", "c3", "d4", "1234")), out


def test_redaction_is_linear_on_long_output():
    t0 = time.time()
    agent.redact("a" * 60000 + " token" * 5000 + "password" * 3000)
    assert time.time() - t0 < 2


def test_cancel_during_the_last_check_never_starts_the_tool(project, tmp_path):
    marker, box = tmp_path / "ran", []

    def pre():
        while not box:
            time.sleep(0.01)
        runner.cancel(box[0])
    box.append(runner.submit(project, "t", "t", "x", ["touch", str(marker)], pre=pre))
    for _ in range(100):
        j = db.one("SELECT status FROM jobs WHERE id=?", box[0])
        if j["status"] not in ("queued", "running"):
            break
        time.sleep(0.05)
    assert j["status"] == "cancelled" and not marker.exists()


def test_secret_names_in_structured_data():
    assert agent.redact([["X-Auth-Token", "v1"], ["Server", "nginx"]]) == [["X-Auth-Token", "[redacted]"], ["Server", "nginx"]]
    assert agent.redact({"refresh_token": "v1", "port": 80, "note": "ok"}) == {"refresh_token": "[redacted]", "port": 80, "note": "ok"}


def test_adapters_read_the_real_event_shapes_and_fail_closed():
    c, x = agent.PROVIDERS["claude"], agent.PROVIDERS["codex"]
    assert c.parse({"type": "system", "subtype": "init", "session_id": "s", "tools": [], "mcp_servers": [{"name": "ksc", "status": "failed"}]})[0][0] == "error"
    assert x.parse({"type": "item.started", "item": {"type": "command_execution", "command": "id"}}) == [("breach", "command_execution")]
    assert x.parse({"type": "item.completed", "item": {"type": "agent_message", "text": "hi"}}) == [("message", "hi")]
    for p, s in ((c, {"model": "", "thread": "T"}), (x, {"model": "", "thread": "T"})):
        a = p.argv(s, "sys")
        assert "T" in a and "KSC_AGENT_TOKEN" in json.dumps(a) and not any("dangerously" in y for y in a)


def test_a_running_turn_never_outlives_the_session_limit(ai, monkeypatch):
    seen = []
    real = agent.threading.Timer
    monkeypatch.setattr(agent.threading, "Timer", lambda t, f: (seen.append(t), real(t, f))[1])
    sid = ai.start()
    wait(sid, "ready")
    db.run("UPDATE agent_sessions SET created=? WHERE id=?", time.time() - agent.SESSION_MAX + 60, sid)
    agent.message(sid, "more", "admin")
    for _ in range(200):
        if len(seen) == 2:
            break
        time.sleep(0.02)
    assert seen[0] == agent.TURN_TIMEOUT and 1 <= seen[1] <= 60


def test_nmap_service_fingerprints_never_leave():
    fp = "8080/tcp open  http\nSF-Port8080-TCP:V=7.98%I=7%D=12/10%r(GetRequest,1A,\"HTTP/1\\.0\\x20200\\r\\nSet-Cookie\nSF::\\x20sid=LEAK1;\\x20Path=/\\r\\nX-Api-Key:\\x20a,t\nSF:wo;LEAK2\\r\\n\");\nService Info: OS: Linux"
    out = agent.redact({"output": fp})["output"]
    assert "LEAK" not in out and "8080/tcp open" in out and "Service Info: OS: Linux" in out
    assert "LEAK" not in agent.redact(fp[fp.index("SF::"):])  # output cut in the middle of a fingerprint


def test_stop_while_connecting_is_final(ai, monkeypatch):
    """The CLI's first answer may arrive in the same moment as Stop: it must not open the session again (every later start would be 'busy')."""
    real, stopped = agent.event, threading.Event()

    def event(sid, kind, *a, **kw):
        real(sid, kind, *a, **kw)
        if kind == "provider.connected" and not stopped.is_set():
            agent.stop(sid, "admin")
            stopped.set()
    monkeypatch.setattr(agent, "event", event)
    sid = ai.start()
    assert stopped.wait(10)
    for w in [t for t in threading.enumerate() if sid in t.name] or []:
        w.join(10)
    time.sleep(0.5)
    assert agent.get(sid)["state"] not in agent.OPEN and agent.current() is None
