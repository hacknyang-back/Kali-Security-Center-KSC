"""Regressions for the weaknesses of the review of the whole repository on 2026-12-26 (docs/security/2026-12-26-full-review.md)."""
import csv
import io
import json
import os
import resource
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from conftest import use_project
from fastapi.testclient import TestClient

from ksc import agent, app as web, auth, db, evidence, findings, imports, nmap, reports, runner, scope, webtools

ROOT = Path(__file__).parent.parent


def imported(project, tmp_path, kind, content):
    f = tmp_path / "in"
    f.write_bytes(content if isinstance(content, bytes) else json.dumps(content).encode())
    return db.one("SELECT * FROM jobs WHERE id=?", imports.run(project, kind, evidence.store(project, "in", f, "upload", "t"), "t"))


def rows(project):
    return db.q("SELECT * FROM findings WHERE project_id=?", project)


# ---------------------------------------------------------------- 1: a report file is read outside the server, within limits
def limited(code):
    """Run it in a process that may use 1.5 GB: without the fix the file would take all the memory of the test computer."""
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=ROOT, timeout=120, env={**os.environ, "KSC_DATA": str(db.DATA_DIR)},
                       preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_AS, (3 << 29, 3 << 29)))
    assert r.returncode == 0, r.stderr[-600:]
    return r.stdout


@pytest.mark.parametrize("kind,content", [
    ("airodump", "b'BSSID,ESSID\\n' + b'a\\n' * (12 << 20)"),  # 24 MB of the shortest rows
    ("trivy", "b'{\"SchemaVersion\":2,\"ArtifactName\":\"x\",\"z\":[' + b'{},' * (30 << 20) + b'0]}'"),
    ("trivy", "json.dumps({'SchemaVersion': 2, 'ArtifactName': 'x', 'Results': [{'Target': 'A' * (1 << 20), 'Misconfigurations': [{}] * 19000}]}).encode()"),  # 1 MB, copied into each result
])
def test_1_a_small_file_that_grows_in_memory_does_not_reach_the_server(tmp_path, kind, content):
    out = limited(f"""if 1:
        import json, resource
        from pathlib import Path
        from ksc import db, imports
        imports.READ_MEMORY = 1 << 30
        db.init()
        p = Path({str(tmp_path / 'big')!r}); p.write_bytes({content})
        pid = db.run("INSERT INTO projects(name,created) VALUES('t',0)")
        jid = imports.run(pid, {kind!r}, {{"id": 1, "name": "big", "path": str(p), "size": p.stat().st_size}}, "t")
        j = db.one("SELECT status, error FROM jobs WHERE id=?", jid)
        print(json.dumps([j["status"], j["error"], resource.getrusage(resource.RUSAGE_SELF).ru_maxrss >> 10]))""")
    status, error, mb = json.loads(out)
    assert status == "failed" and error.startswith("too_big") and mb < 400


def test_1_a_file_that_takes_too_long_is_given_up(project, tmp_path, monkeypatch):
    monkeypatch.setattr(imports, "READ_TIME", 0.05)
    j = imported(project, tmp_path, "suricata", {"event_type": "stats"})
    assert (j["status"], j["error"]) == ("failed", "too_big: time")


def test_1_a_dtd_is_found_wherever_it_stands(project, tmp_path):
    body = "<!DOCTYPE r [<!ATTLIST a v CDATA 'x'>]><get_results_response><a/></get_results_response>"
    for data in (b"<?xml version='1.0'?><!--" + b"x" * 6000 + b"-->" + body.encode(), ("<?xml version='1.0' encoding='utf-16'?>" + body).encode("utf-16")):
        j = imported(project, tmp_path, "openvas", data)
        assert j["status"] == "failed" and "dtd_not_allowed" in j["error"]
    # the words may stand in a result: a web server's page as evidence
    ok = b"<get_results_response><result><host>10.0.0.1</host><port>80/tcp</port><nvt oid='1'><name>n</name></nvt><description><![CDATA[<!DOCTYPE html>]]></description></result></get_results_response>"
    assert imported(project, tmp_path, "openvas", ok)["status"] == "success"


# ---------------------------------------------------------------- 2: all of a report or nothing
def test_2_a_port_that_is_no_port_does_not_leave_half_a_report(project, tmp_path):
    one = "<result><name>n{0}</name><host>10.0.0.1</host><port>{1}</port><nvt oid='{0}'/></result>"
    ports = ["80/tcp"] * 600 + ["99999999999999999999999/tcp", "general/tcp", "70000/tcp", "443"]
    j = imported(project, tmp_path, "openvas", ("<get_results_response>" + "".join(one.format(i, p) for i, p in enumerate(ports)) + "</get_results_response>").encode())
    assert j["status"] == "success" and len(rows(project)) == len(ports)
    assert [f["port"] for f in rows(project)[600:]] == [None, None, None, 443]


# ---------------------------------------------------------------- 3: thousands of targets that are one after the cut
def test_3_long_targets_that_become_one_are_looked_at_once(project, tmp_path, monkeypatch):
    calls = []
    real = findings.reconcile
    monkeypatch.setattr(findings, "reconcile", lambda *a: calls.append(a[3]) or real(*a))
    items = [{"check_type": "A" * 600 + str(i), "results": {"failed_checks": [{"check_id": f"C{i}", "file_path": "x"}]}} for i in range(300)]
    assert imported(project, tmp_path, "checkov", items)["status"] == "success"
    assert len(rows(project)) == 300 and len(calls) == 1


# ---------------------------------------------------------------- 4: the limit on login attempts
def test_4_other_addresses_of_the_same_computer_share_the_attempts():
    auth._fails.clear()
    assert [auth.attempt(f"127.0.0.{i}") for i in range(1, 8)] == [True] * 5 + [False] * 2
    assert not auth.attempt("::1") and not auth.attempt("::ffff:127.0.0.9")
    assert [auth.attempt(f"2001:db8:1:2::{i}") for i in range(1, 7)] == [True] * 5 + [False]
    assert auth.attempt("2001:db8:1:3::1") and auth.attempt("10.0.0.1") and auth.attempt("10.0.0.2")
    auth.give_back("127.0.0.200")
    assert auth.attempt("127.0.0.201")
    auth._fails.clear()


# ---------------------------------------------------------------- 5: sessions
def test_5_the_database_holds_no_usable_session_and_a_start_ends_all(client):
    db.run("INSERT OR REPLACE INTO users(username,pw_hash,must_change) VALUES('u5',?,0)", auth.hash_pw("first-password-1"))
    token = auth.login("u5", "first-password-1", "t")
    kept = db.q("SELECT * FROM sessions")
    assert token not in json.dumps(kept) and auth.session(token)["username"] == "u5"
    assert not any(auth.session(r["token"]) for r in kept)
    try:
        auth.end_all()
        assert auth.session(token) is None
    finally:
        for r in kept:  # the other tests go on with their own
            db.run("INSERT INTO sessions(token,user_id,csrf,expires) VALUES(?,?,?,?)", *(r[k] for k in ("token", "user_id", "csrf", "expires")))
        db.run("DELETE FROM users WHERE username='u5'")


def test_5_a_data_folder_of_another_user_is_refused(tmp_path):
    code = """if 1:
        import sys, pathlib
        from ksc import __main__ as m
        m.os.geteuid = lambda: 1000
        def no(self, mode): raise PermissionError
        pathlib.Path.chmod = no
        m.single_instance = lambda: sys.exit("went on")
        m.main()"""
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=ROOT, env={**os.environ, "KSC_DATA": str(tmp_path)})
    assert "belongs to another user" in r.stderr and r.returncode == 1


# ---------------------------------------------------------------- 6: memory of tools
def test_6_a_big_job_ends_when_the_computer_runs_out(monkeypatch):
    m = {"MemTotal": 8 << 30, "MemAvailable": 4 << 30}
    monkeypatch.setattr(runner.sysinfo, "memory", lambda: m)
    monkeypatch.setattr(runner, "_memory", lambda pgid: 2 << 30)  # under the limit of one job
    assert not runner._too_much(1)
    m["MemAvailable"] = 100 << 20
    assert runner._too_much(1)
    monkeypatch.setattr(runner, "_memory", lambda pgid: 50 << 20)  # a small one is not the reason
    assert not runner._too_much(1)


def test_6_the_kernel_ends_a_tool_before_the_server(project, tmp_path):
    jid = runner.submit(project, "lynis-test", "t", "x", ["sleep", "20"], out_dir=tmp_path / "j")
    try:
        for _ in range(100):
            if p := runner._procs.get(jid):
                break
            time.sleep(0.05)
        time.sleep(0.2)
        assert int(Path(f"/proc/{p.pid}/oom_score_adj").read_text()) > int(Path("/proc/self/oom_score_adj").read_text())
    finally:
        runner.cancel(jid)


def test_6_an_ai_program_that_takes_too_much_memory_is_stopped(monkeypatch):
    monkeypatch.setattr(runner, "_too_much", lambda pgid: True)
    p, big = subprocess.Popen(["sleep", "30"], start_new_session=True), threading.Event()
    agent._watch_memory(p, big)
    assert big.is_set() and p.poll() is not None


# ---------------------------------------------------------------- 7: a host that answers on every port
def many_ports(tmp_path, n=3000):
    ports = "".join(f'<port protocol="tcp" portid="{i}"><state state="open" reason="syn-ack"/><service name="x"/></port>' for i in range(1, n + 1))
    (tmp_path / "nmap.xml").write_text(f'<nmaprun><scaninfo protocol="tcp" services="1-65535"/><host><status state="up"/><address addr="10.6.6.6" addrtype="ipv4"/><ports>{ports}</ports></host></nmaprun>')
    return tmp_path


def test_7_ports_of_one_host_have_a_limit_and_the_screen_says_so(client, project, tmp_path):
    use_project(client, project)
    out = many_ports(tmp_path)
    jid = db.run("INSERT INTO jobs(project_id,tool,action,target,argv,display_cmd,options,status,created,out_dir) VALUES(?,'nmap','scan','10.6.6.6','[]','nmap','{}','success',0,?)", project, str(out))
    s = nmap.parse_job({"project_id": project, "id": jid}, out)
    db.run("UPDATE jobs SET summary=? WHERE id=?", json.dumps(s), jid)
    aid = db.one("SELECT id FROM assets WHERE project_id=?", project)["id"]
    assert s["open_ports"] == 3000 and db.one("SELECT COUNT(*) n FROM services WHERE asset_id=?", aid)["n"] == nmap.PORTS == 1000
    page = client.get(f"/jobs/{jid}").text
    assert "data-many-ports" in page and "3000" in page and len(page) < 3 << 20
    assert "data-many-ports" in client.get(f"/assets/{aid}").text
    # a port that is known and only left out of the list was still found open
    db.run("INSERT INTO services(asset_id,port,proto,state) VALUES(?,2500,'tcp','open')", aid)
    nmap.parse_job({"project_id": project, "id": jid}, out)
    assert db.one("SELECT state FROM services WHERE asset_id=? AND port=2500", aid)["state"] == "open"


def test_7_nikto_findings_of_one_run_have_a_limit(project, tmp_path, monkeypatch):
    monkeypatch.setattr(webtools, "NIKTO_MAX", 20)
    (tmp_path / "nikto.json").write_text(json.dumps([{"vulnerabilities": [{"id": "1", "url": f"/{i}", "msg": "m"} for i in range(50)]}]))
    (tmp_path / "output.txt").write_text("+ 100 requests: 0 errors\n")
    jid = db.run("INSERT INTO jobs(project_id,tool,target,argv,options,status,created) VALUES(?,'nikto','http://10.0.0.1/','[]','{}','success',0)", project)
    s = webtools.TOOLS["nikto"].parse({**db.one("SELECT * FROM jobs WHERE id=?", jid), "options": "{}"}, tmp_path)
    assert s["incomplete"] and len(rows(project)) == 20


# ---------------------------------------------------------------- 8: numbers and rows that a page cannot show
def test_8_a_number_without_end_does_not_break_the_job_page(client, project, tmp_path):
    use_project(client, project)
    line = b'{"event_type":"alert","timestamp":"2026-12-01T10","src_ip":"10.0.0.1","src_port":1e999,"alert":{"signature":"s","signature_id":NaN,"severity":1}}\n'
    j = imported(project, tmp_path, "suricata", line)
    r = TestClient(web.app, base_url="http://127.0.0.1:8000", raise_server_exceptions=False, cookies=dict(client.cookies)).get(f"/api/jobs/{j['id']}")
    assert j["status"] == "success" and r.status_code == 200 and r.json()["summary"]["alerts"] == 1


def test_8_a_shortened_row_stays_a_row():
    s = runner.trim({"headers": [["a" * 4000, "v"]] * 400})
    assert s["trimmed"] and all(len(r) == 2 for r in s["headers"])


def test_8_a_finding_whose_card_has_no_steps_opens(client, project):
    use_project(client, project)
    for kb in sorted({*evidence.PLAINTEXT.values(), *(r[1] for r in findings.RULES.values())}):
        findings.upsert(project, None, "tshark", "pcap:x", "pcap1", None, kb, "t", "medium", kb_id=kb)
    for f in rows(project):
        assert client.get(f"/findings/{f['id']}").status_code == 200, f["kb_id"]


# ---------------------------------------------------------------- 9: what a result says about the target
def test_9_a_capture_that_was_not_read_to_its_end_is_partly_checked():
    j = {"status": "success", "summary": {"findings": 0, "truncated": True}}
    assert reports.outcome(j) == "partial" and reports.outcome({**j, "summary": {"findings": 0, "truncated": False}}) == "none"


def test_9_a_false_positive_on_one_page_does_not_hide_the_problem_on_another(project):
    def found(url):
        jid = db.run("INSERT INTO jobs(project_id,tool,target,argv,options,status,created) VALUES(?,'webcheck',?,'[]','{}','success',0)", project, url)
        findings.upsert(project, jid, "webcheck", "http://10.0.0.1:80", "10.0.0.1", 80, "dir-listing", "t", "medium", kb_id="vuln-dir-listing")
        return db.one("SELECT * FROM findings WHERE project_id=?", project)
    f = found("http://10.0.0.1/a")
    findings.set_status(f["id"], "false_positive", "", "t")
    assert found("http://10.0.0.1/a")["status"] == "false_positive"
    assert found("http://10.0.0.1/backup")["status"] == "needs_review"
    findings.set_status(f["id"], "false_positive", "", "t")
    assert found("http://10.0.0.1/backup")["status"] == "false_positive"


def test_9_an_imported_lynis_report_never_proves_a_fix():
    imp, own = {"action": "import", "argv": "[]"}, {"action": "audit", "argv": '["lynis"]'}
    assert not imports.LYNIS.covers(None, imp, imp) and not imports.LYNIS.covers(None, own, imp) and imports.LYNIS.covers(None, own, own)


# ---------------------------------------------------------------- 10: what leaves KSC
def test_10_a_cell_that_starts_inside_the_text_is_no_formula(project):
    for i, x in enumerate(("a1;=HYPERLINK(1)", "a\n=1", "a\t+1", "＝1", "\n@SUM(1)", "a - b = c; d")):
        findings.upsert(project, None, "t", "h", "h", i, f"r{i}", x, "low", evidence=x)
    text = reports.to_csv(reports.data(project, "en"))
    got = [r["title"] for r in csv.DictReader(io.StringIO(text))]
    assert got == ["a1;'=HYPERLINK(1)", "a\n'=1", "a\t'+1", "'＝1", "'\n'@SUM(1)", "a - b = c; d"]


def test_10_a_report_holds_no_replaced_note_and_no_login_name(project):
    findings.upsert(project, None, "t", "h", "h", 1, "r", "x", "low")
    fid = rows(project)[0]["id"]
    findings.set_status(fid, "confirmed", "secret remark", "operator-name")
    findings.set_status(fid, "resolved", "", "operator-name")
    text = reports.to_json(reports.data(project, "en"))
    assert "secret remark" not in text and "operator-name" not in text and '"created"' in text


@pytest.mark.parametrize("key", ["ASIA" + "Q" * 16, "sk_" + "live_" + "a1" * 12, "xoxb-" + "1234567890-abcdef", "AIza" + "B" * 35, "github_pat_" + "a1" * 20, "glpat-" + "x" * 20,
                                 "npm_" + "a" * 36, "https://hooks.slack.com/" + "services/T0/B0/abc"])
def test_10_keys_known_by_their_beginning_do_not_go_to_the_ai(key):
    out = agent.redact(f"extracted: {key}\ntemplate: x")
    assert key.removeprefix("https://hooks.slack.com/") not in out and "[redacted]" in out and "template: x" in out


# ---------------------------------------------------------------- 11: an exclusion by name
def test_11_an_address_seen_once_stays_excluded_when_the_name_stops_answering(project, monkeypatch):
    now = {"db.lab.test": "192.168.56.5"}

    def look(host):
        if host not in now:
            raise scope.ScopeError("resolve_failed")
        return [scope.ipaddress.ip_address(now[host])]
    monkeypatch.setattr(scope, "resolve", look)
    scope.add_entry(project, "192.168.56.0/24")
    scope.add_entry(project, "db.lab.test", exclude=True)
    now["db.lab.test"] = "192.168.56.6"
    scope.check(project, "192.168.56.9")
    now.clear()
    for ip in ("192.168.56.5", "192.168.56.6"):
        with pytest.raises(scope.ScopeError, match="excluded"):
            scope.check(project, ip)
    for i in range(80):
        now["db.lab.test"] = f"192.168.57.{i}"
        scope.check(project, "192.168.56.9")
    known = json.loads(db.one("SELECT pinned FROM scope WHERE exclude=1 AND project_id=?", project)["pinned"])
    assert len(known) == scope.MAX_KNOWN and known[:2] == ["192.168.56.5", "192.168.56.6"] and known[-1] == "192.168.57.79"


# ---------------------------------------------------------------- 12: pictures for the public pages
def test_12_every_script_that_takes_a_picture_masks_the_page():
    for f in (ROOT / "scripts").glob("*.py"):
        s = f.read_text()
        if ".screenshot(" in s and f.name not in ("ui_check.py",):
            assert "shot_mask.mask(" in s, f.name
