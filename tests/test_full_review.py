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

from ksc import agent, app as web, auth, db, evidence, findings, i18n, imports, nmap, reports, runner, scope, webtools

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
    auth._fails.update({f"10.1.{i >> 8}.{i & 255}": [0.0] for i in range(2000)})  # they never came back
    assert auth.attempt("10.0.0.3") and len(auth._fails) == 1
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


def test_6_many_reports_of_one_finding_read_its_job_once(project, monkeypatch):
    jid = db.run("INSERT INTO jobs(project_id,tool,target,argv,options,summary,status,created) VALUES(?,'webcheck','http://10.0.0.1/','[]','{}',?,'success',0)", project, json.dumps({"x": "y" * 200_000}))
    findings.upsert(project, jid, "webcheck", "http://10.0.0.1:80", "10.0.0.1", 80, "r", "t", "low")
    f = rows(project)[0]
    db.conn().executemany("INSERT INTO finding_events(finding_id,ts,kind,job_id,detail) VALUES(?,0,'seen',?,'webcheck')", [(f["id"], jid)] * 5000)
    import tracemalloc
    tracemalloc.start()
    now = db.one("SELECT * FROM jobs WHERE id=?", jid)
    assert findings._rechecked(f, "webcheck", now, lambda f, new, old: True)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert peak < 20 << 20


def test_6_the_next_start_ends_a_tool_that_a_killed_server_left(monkeypatch, tmp_path):
    import signal
    monkeypatch.setattr(db, "DATA_DIR", tmp_path)
    (tmp_path / "jobs").mkdir()
    sleep = lambda: subprocess.Popen(["sleep", "60"], start_new_session=True)
    left, other = sleep(), sleep()
    try:
        (tmp_path / "jobs" / "1.pid").write_text(runner._born(left.pid))
        pid, start, boot = runner._born(other.pid).split()
        (tmp_path / "jobs" / "2.pid").write_text(f"{pid} {int(start) - 1} {boot}")  # the number was given to another program meanwhile
        (tmp_path / "jobs" / "3.pid").write_text("x")
        monkeypatch.setattr(db, "run", lambda *a: None)
        threading.Thread(target=left.wait, daemon=True).start()
        runner.recover()
        assert left.wait(5) == -signal.SIGTERM and other.poll() is None and not list((tmp_path / "jobs").glob("*.pid"))
    finally:
        other.kill(); other.wait(); left.kill()


def test_6_a_tool_that_ended_leaves_no_note(project, tmp_path):
    jid = runner.submit(project, "x", "run", "t", ["sh", "-c", f"sleep 0.4; ls {db.DATA_DIR}/jobs/*.pid"], out_dir=tmp_path / "o")
    end = time.time() + 20
    while db.one("SELECT status FROM jobs WHERE id=?", jid)["status"] in ("queued", "running") and time.time() < end:
        time.sleep(0.1)
    assert f"{jid}.pid" in (tmp_path / "o" / "output.txt").read_text() and not (db.DATA_DIR / "jobs" / f"{jid}.pid").exists()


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


def test_7_big_projects_open(client, project):
    use_project(client, project)
    n, con = 3000, db.conn()
    con.executemany("INSERT INTO assets(project_id,ip,first_seen,last_seen,is_sample) VALUES(?,?,0,0,0)", [(project, f"10.9.{i >> 8}.{i & 255}") for i in range(n)])
    first = db.one("SELECT MIN(id) i FROM assets WHERE project_id=?", project)["i"]
    con.executemany("""INSERT INTO findings(project_id,asset_id,target,source_tool,rule_id,title,severity,confidence,status,cve,cwe,cvss,evidence,description,remediation,kb_id,dedup_key,first_seen,last_seen,is_sample)
        VALUES(?,?,'t','openvas','r','t','low','firm','discovered',?,'','','e','d','','vuln-dir-listing',?,0,0,0)""",
                    [(project, first + i, ",".join(f"CVE-2020-{k:05}" for k in range(50)), f"k{i}") for i in range(n)])
    fid = db.one("SELECT MIN(id) i FROM findings WHERE project_id=?", project)["i"]
    jid = db.run("INSERT INTO jobs(project_id,tool,action,target,argv,display_cmd,options,status,created,summary) VALUES(?,'openvas','import','x','[]','x','{}','success',0,'{}')", project)
    con.executemany("INSERT INTO finding_events(finding_id,ts,kind,job_id,detail) VALUES(?,0,'seen',?,'x')", [(fid, jid)] * n)
    plan = str(db.q("EXPLAIN QUERY PLAN SELECT a.id, (SELECT COUNT(*) FROM findings f WHERE f.asset_id=a.id) n FROM assets a WHERE a.project_id=?", project))
    assert "findings_asset" in plan  # without it: every finding read again for every host
    for url in ("/", "/assets", "/kb", "/remediation", "/learn/vuln-dir-listing", f"/jobs/{jid}", f"/findings/{fid}"):
        r = client.get(url)
        assert r.status_code == 200 and len(r.content) < 3 << 20, (url, len(r.content))
        assert "3000" in r.text, url  # the page says how many there are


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


def scan(project, tmp_path, name, body, ports="22,8000-8001"):
    d = tmp_path / name
    d.mkdir()
    (d / "nmap.xml").write_text(f'<nmaprun><scaninfo protocol="tcp" services="{ports}"/><host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/><ports>{body}</ports></host></nmaprun>')
    jid = db.run("INSERT INTO jobs(project_id,tool,target,argv,options,status,created) VALUES(?,'nmap','10.0.0.1','[]','{}','success',0)", project)
    return nmap.parse_job({"project_id": project, "id": jid}, d)


@pytest.mark.parametrize("quiet,want", [
    # as Nmap 7.94 writes it for a port that a firewall drops
    ('<extraports state="filtered" count="1"><extrareasons reason="no-response" count="1" proto="tcp" ports="8000"/></extraports>', {22: "open", 8000: "filtered", 8001: "closed"}),
    ('<extraports state="filtered" count="2"/>', {22: "open", 8000: "filtered", 8001: "filtered"}),  # an older one names no ports
    ('<extraports state="closed" count="2"><extrareasons reason="conn-refused" count="2" proto="tcp" ports="8000-8001"/></extraports>', {22: "open", 8000: "closed", 8001: "closed"})])
def test_9_a_port_without_an_answer_is_not_closed(project, tmp_path, quiet, want):
    port = '<port protocol="tcp" portid="{}"><state state="open"/><service name="x"/></port>'
    scan(project, tmp_path, "a", port.format(22) + port.format(8000) + port.format(8001))
    scan(project, tmp_path, "b", quiet + port.format(22))
    assert {r["port"]: r["state"] for r in db.q("SELECT s.port, s.state FROM services s JOIN assets a ON a.id=s.asset_id WHERE a.project_id=?", project)} == want


def test_9_a_scan_without_an_answer_is_not_completed(client, project):
    use_project(client, project)
    j = {"status": "success", "summary": {"hosts": [], "host_count": 0, "open_ports": 0}}
    assert reports.outcome(j) == "silent" and reports.outcome({**j, "summary": {"host_count": 1}}) == "done"
    db.run("INSERT INTO jobs(project_id,tool,target,argv,display_cmd,options,status,created,summary) VALUES(?,'nmap','10.0.0.1','[]','nmap','{}','success',0,?)", project, json.dumps(j["summary"]))
    client.cookies.set("lang", "en")
    assert "No host answered" in reports.to_md(reports.data(project, "en"), lambda k, **kw: i18n.t("en", k, **kw))
    assert "No host answered" in client.get("/").text


def test_9_files_that_checkov_could_not_read_are_said(project, tmp_path):
    j = imported(project, tmp_path, "checkov", {"check_type": "terraform", "results": {"failed_checks": []}, "summary": {"passed": 3, "failed": 0, "parsing_errors": 1}})
    assert reports.outcome(j) == "partial"
    j = imported(project, tmp_path, "checkov", {"check_type": "terraform", "results": {"failed_checks": []}, "summary": {"passed": 3, "failed": 0, "parsing_errors": 0}})
    assert reports.outcome(j) == "none"


def test_9_a_network_cannot_hide_the_next_one_with_its_name(project, tmp_path):
    head = "BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key"
    row = "00:11:22:33:44:0{}, 2026-12-01 10:00:00, 2026-12-01 10:05:00,  6,  54, {},,   , -40,  120,  0,   0.  0.  0.  0,   8, {}, "
    text = "\n".join([head, row.format(1, "WPA2", 'a,"'), row.format(2, "OPN", "hidden"), row.format(3, "OPN", "one, two"), "", "Station MAC, x"])
    j = imported(project, tmp_path, "airodump", text.encode())
    s = json.loads(j["summary"])
    assert s["count"] == 3 and [a["ESSID"] for a in s["aps"]] == ['a,"', "hidden", "one, two"] and {f["target"] for f in rows(project)} == {"hidden", "one, two"}


def test_9_an_imported_report_does_not_change_the_own_audit(project, tmp_path):
    import socket
    here = socket.gethostname()
    own = dict(target=here, host_key=here, port=None, rule_id="lynis-SSH-1:x", title="t [SSH-1]", severity="low", evidence="own")
    jid = db.run("INSERT INTO jobs(project_id,tool,action,target,argv,options,status,created) VALUES(?,'lynis','audit',?,'[]','{}','success',0)", project, here)
    imports.store(project, jid, "lynis", [own])
    imported(project, tmp_path, "lynis", f"lynis_version=3.1.1\nhostname={here}\nwarning[]=SSH-1|t|x|\n".encode())
    a, b = rows(project)
    assert (a["evidence"], a["severity"], a["job_id"]) == ("own", "low", jid) and b["target"] == here + " (import)"
    assert db.one("SELECT COUNT(*) n FROM finding_events WHERE finding_id=?", a["id"])["n"] == 1


def test_9_a_fix_counts_when_every_tool_that_found_it_looked_again(project):
    yes = lambda f, new, old: True

    def run(tool, found):
        jid = db.run("INSERT INTO jobs(project_id,tool,target,argv,options,summary,status,created) VALUES(?,?,'http://10.0.0.1/','[]','{}','{}','success',0)", project, tool)
        seen = {findings.upsert(project, jid, tool, "http://10.0.0.1:80", "10.0.0.1", 80, "hdr-csp", "t", "low", kb_id="vuln-missing-headers")} if found else set()
        findings.reconcile(project, jid, tool, "http://10.0.0.1:80", seen, yes, db.one("SELECT * FROM jobs WHERE id=?", jid))
        return rows(project)[0]
    run("webcheck", True)
    findings.set_status(run("nikto", True)["id"], "resolved", "", "t")
    assert run("webcheck", False)["status"] == "resolved"
    assert db.one("SELECT detail FROM finding_events ORDER BY id DESC LIMIT 1")["detail"] == "other_tool"
    assert run("nikto", False)["status"] == "reverified"


def test_9_a_decision_during_a_check_is_kept(project):
    jid = db.run("INSERT INTO jobs(project_id,tool,target,argv,options,summary,status,created) VALUES(?,'webcheck','http://10.0.0.1/','[]','{}','{}','success',0)", project)
    findings.upsert(project, jid, "webcheck", "http://10.0.0.1:80", "10.0.0.1", 80, "r", "t", "low")
    fid = rows(project)[0]["id"]
    findings.set_status(fid, "resolved", "", "t")

    def covers(f, new, old):
        findings.set_status(fid, "confirmed", "", "t")  # in this moment a person opens it again
        return True
    findings.reconcile(project, jid, "webcheck", "http://10.0.0.1:80", set(), covers, db.one("SELECT * FROM jobs WHERE id=?", jid))
    assert rows(project)[0]["status"] == "confirmed"


def test_9_a_broken_connection_or_a_check_of_headers_proves_no_fix():
    size = lambda n, **o: webtools._all_there({"size_download": n}, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n", {"options": json.dumps(o)})
    assert size(100, method="GET") and not size(40, method="GET") and size(0, method="HEAD")
    assert not webtools._all_there({"size_download": 40}, "HTTP/1.0 200 OK\r\n", {"options": "{}"})  # nobody says how long it should be
    run = lambda m: {"summary": {"status_code": 200}, "options": {"method": m}}
    covers = webtools.TOOLS["webcheck"].covers
    f = {"rule_id": "hdr-csp"}
    assert not covers(f, run("HEAD"), run("GET")) and covers(f, run("GET"), run("HEAD")) and covers(f, run("HEAD"), run("HEAD"))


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


@pytest.mark.parametrize("text,kept", [
    ("DB_PASS=q1w2 next", "next"), ('"pass": "q1w2", "port": 80', '"port": 80'), ("passphrase: q1 w2", "passphrase"), ('snyk_key = "q1w2"', "snyk_key"), ("AccountKey=q1w2==", "AccountKey"),
    ("X-Session-Id: q1w2", "X-Session-Id"), ("'password' => 'q1 w2', 'port' => 80", "'port' => 80"), ("client_secret => q1w2 next", "next"), ("password := \"q1w2\"", "password"),
    ("define('DB_PASSWORD', 'q1w2'); define('DB_HOST', 'db');", "'db'"), ("<password>q1 w2</password><port>80</port>", "<port>80</port>"),
    ('<add key="DbPassword" value="q1w2"/><b>x</b>', "<b>x</b>"), ("Uncommon header(s) 'x-api-key' found, with contents: q1w2.", "x-api-key"),
    ("Default account found for 'R' at (ID 'admin', PW 'q1w2').", "ID 'admin'"),
    # the end was cut away
    ("Uncommon header 'x-id' found, with contents: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJxMXcyIn0", "x-id"), ("jwt eyJhbGciOiJIUzI1NiJ9.eyJxMXcy.ab", "jwt"), ("Location: http://admin:q1w2", "http://")])
def test_10_a_secret_goes_in_the_forms_that_configurations_use(text, kept):
    out = agent.redact(text)
    assert kept in out and "[redacted]" in out and not any(x in out for x in ("q1", "w2", "eyJ")), out


@pytest.mark.parametrize("text", ["http://10.0.0.1:8080", "see http://[2001:db8::1]:8080", "Public-Key-Pins: missing", "RSA public_key: 2048 bits", "3 passed: ok", "<title>Password</title><p>x</p>", "bypass", "OpenSSH 8.9p1; keyboard: us"])
def test_10_ordinary_text_stays(text):
    assert agent.redact(text) == text


def test_10_the_new_rules_are_linear():
    for x in ("-eyJ" * 25_000, "eyJ" * 30_000 + " ", "eyJ" * 30_000, "<password " * 10_000, 'password" ' * 10_000, "http://a:" * 10_000, "_key" * 25_000, "x" * 100_000, "://a" * 25_000):
        t0 = time.time()
        agent.redact(x)
        assert time.time() - t0 < 1.5, x[:20]


def test_10_what_nuclei_read_from_a_page_stays_here():
    from ksc import agent_mcp
    f = {"title": "t", "source_tool": "nuclei", "evidence": "matched-at: http://10.0.0.1/.git/config\nextracted: deploy:S3cretPw, a\nextracted: b\ntemplate: git-config (git-config.yaml)"}
    out = agent_mcp._finding(f)["evidence"]
    assert "S3cretPw" not in out and "\ntemplate: git-config" in out and out.startswith("matched-at: http://10.0.0.1/.git/config\n") and "extracted: b" not in out
    f["evidence"] = "matched-at: x\nextracted: 1.18.0, v2.4.54-beta1\ntemplate: nginx-version (x)"
    assert agent_mcp._finding(f)["evidence"] == f["evidence"]


def test_10_an_item_that_ksc_does_not_know_ends_the_session():
    x = agent.PROVIDERS["codex"]
    for kind in ("command_execution", "file_change", "web_search", "collab_tool_call", "a_new_tool"):
        assert x.parse({"type": "item.started", "item": {"type": kind}}) == [("breach", kind)]
    assert x.parse({"type": "item.completed", "item": {"type": "mcp_tool_call", "server": "other"}})[0][0] == "breach"
    for item in ({"type": "reasoning"}, {"type": "todo_list"}, {"type": "error"}, {"type": "mcp_tool_call", "server": "ksc"}):
        assert x.parse({"type": "item.updated", "item": item}) == []


def test_10_the_ai_program_does_not_see_its_neighbours(tmp_path, monkeypatch):
    b = tmp_path / "bin"
    b.mkdir()
    for n in ("codex", "codex-code-mode-host", "my-private-script"):
        (b / n).write_text("#!/bin/sh\nls /tmp/cli\n")
        (b / n).chmod(0o755)
    monkeypatch.setenv("PATH", f"{b}:{os.environ['PATH']}")
    try:
        argv = agent._sandbox(agent.PROVIDERS["codex"], b / "codex", tmp_path / "box")
    except agent.AgentError:
        pytest.skip("no bubblewrap or Landlock here")
    seen = subprocess.run(argv, capture_output=True, text=True).stdout.split()
    assert seen == ["codex", "codex-code-mode-host"]


def test_10_one_check_of_the_ai_programs_at_a_time(monkeypatch):
    n = []
    monkeypatch.setattr(agent, "_check", lambda: (n.append(1), time.sleep(0.2), agent._status.setdefault("claude", {"id": "claude"})))
    ts = [threading.Thread(target=agent.providers, args=(True,)) for _ in range(20)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert len(n) <= 2


def test_10_what_nuclei_found_in_an_exposed_file_is_stored_without_its_end(project, tmp_path):
    hit = {"template-id": "git-config", "info": {"name": "n", "severity": "medium", "tags": ["config", "git", "exposure"]}, "matched-at": "http://10.0.0.1/", "extracted-results": ["deploy:S3cretPw", "1.18.0"]}
    seen = {**hit, "template-id": "tech", "info": {"name": "t", "severity": "info", "tags": ["tech"]}, "extracted-results": ["WordPress"]}
    (tmp_path / "nuclei.jsonl").write_text(json.dumps(hit) + "\n" + json.dumps(seen) + "\n")
    jid = db.run("INSERT INTO jobs(project_id,tool,target,argv,options,status,created) VALUES(?,'nuclei','http://10.0.0.1/','[]','{}','success',0)", project)
    webtools.TOOLS["nuclei"].parse(db.one("SELECT * FROM jobs WHERE id=?", jid), tmp_path)
    ev = " ".join(f["evidence"] for f in rows(project))
    assert "extracted: depl…, 1.18.0" in ev and "S3cretPw" not in ev and "extracted: WordPress" in ev


def test_10_a_report_does_not_name_the_folder_of_the_user(project):
    db.run("INSERT INTO jobs(project_id,tool,target,argv,display_cmd,options,status,created) VALUES(?,'exiftool','x','[]',?,'{}','success',0)", project, f"exiftool -json {db.DATA_DIR}/evidence/1/a.jpg")
    text = reports.to_json(reports.data(project, "en"))
    assert str(db.DATA_DIR) not in text and "$KSC_DATA/evidence/1/a.jpg" in text


def test_10_a_command_to_copy_holds_no_control_characters(client):
    r = client.post("/api/crypto/file", files={"f": ("a\x1b]0;x\x07\x15b.txt", b"x")}).json()
    assert r["cmd"].isprintable() and r["name"].isprintable()


@pytest.mark.parametrize("value", ["9" * 20, "9" * 5000, "\u00b2"])
def test_8_a_strange_project_cookie_breaks_no_page(client, value):
    r = client.get("/projects", headers={"Cookie": f"ksc_session={client.cookies.get('ksc_session')}; project={value}".encode("latin-1")})
    assert r.status_code == 200


def template(tmp_path, name, text):
    (tmp_path / "http").mkdir(exist_ok=True)
    (tmp_path / "http" / f"{name}.yaml").write_text(f"id: {name}\ninfo: {{name: x}}\n" + text)


def test_11_nuclei_leaves_out_what_the_target_could_send_elsewhere(tmp_path):
    get = "http:\n  - method: GET\n    path:\n      - {}\n"
    value = "    extractors:\n      - type: regex\n        name: u\n        internal: true\n        regex:\n          - '{}'\n"
    raw = "http:\n  - raw:\n      - |\n        POST / HTTP/1.1\n        Host: {{{{Hostname}}}}\n\n        {}\n"
    given = "    extractors:\n      - type: {}\n        name: t\n        {}\n"
    out = {"revoked": "ssl:\n  - address: '{{Host}}:{{Port}}'\n    matchers:\n      - type: dsl\n        dsl: ['revoked == true']\n",
           "bare": get.format('"{{BaseURL}}"') + value.format('href="([^"]+)"') + get.format('"{{u}}/x"')[6:],
           "root": get.format('"{{BaseURL}}"') + value.format('src="([^"]+)"') + get.format('"{{RootURL}}{{u}}"')[6:],
           "inline": 'http:\n  - method: GET\n    path: ["https://vendor.example/a"]\n', "sub": get.format('"https://{{Hostname}}.vendor.example/"'),
           "var": get.format('"https://{{name}}.vendor.example/"'), "raw": "http:\n  - raw:\n      - |\n        @Host: https://{{redirect}}\n        GET / HTTP/1.1\n",
           # a value that the target wrote, with room for a line break, in a raw request
           "json": raw.format("t={{t}}") + given.format("json", "json:\n          - .token"), "regex": raw.format("t={{t}}") + value.format('t="([^"]+)"').replace("name: u", "name: t"),
           "xpath": raw.format("t={{t}}") + given.format("xpath", "xpath:\n          - //input"), "line": raw.format("{{t}}") + value.format("t=(.+);").replace("name: u", "name: t"),
           "script": raw.format("t={{t}}") + "    extractors:\n      - type: regex\n        name: other\n        regex:\n          - '[0-9]+'\n" + "flow: |\n  set('t', template.other);\n",
           "tcp": 'tcp:\n  - host:\n      - "{{Hostname}}"\n      - "vendor.example:80"\n', "whois": 'whois:\n  - query: "{{Host}}"\n'}
    stays = {"path": get.format('"{{BaseURL}}"') + value.format('src="(/assets/[^"]+)"') + get.format('"{{RootURL}}{{u}}"')[6:], "base": get.format('"{{BaseURL}}"') + value.format('src="([^"]+)"') + get.format('"{{BaseURL}}{{u}}"')[6:],
             "list": get.format('"{{BaseURL}}{{paths}}"') + "    payloads:\n      paths:\n        - /a\n", "own": get.format('"http://{{Hostname}}/a"'), "at": "http:\n  - raw:\n      - |\n        @Host: {{Hostname}}\n        GET / HTTP/1.1\n",
             "digits": raw.format("t={{t}}") + value.format("t=([0-9a-f]+)").replace("name: u", "name: t"), "dot": raw.format("t={{t}}") + value.format('t="(.*?)"').replace("name: u", "name: t"),
             "oneline": raw.format("t={{t}}") + value.format('t="([^"\\n]+)"').replace("name: u", "name: t"), "cookie": raw.format("t={{t}}") + given.format("kval", "kval:\n          - sid"),
             "encoded": raw.format("t={{url_encode(t)}}") + given.format("json", "json:\n          - .token"), "around": raw.format("t={{t}}") + "    extractors:\n      - type: regex\n        name: t\n        group: 1\n        regex:\n          - '\\s+t\\s*=\\s*(\\w+)'\n",
             "redis": 'tcp:\n  - host:\n      - "{{Hostname}}"\n      - "tls://{{Hostname}}"\n    port: 6379\n', "word": "# revoked keys\n" + get.format('"{{BaseURL}}"')}
    for k, v in {**out, **stays}.items():
        template(tmp_path, k, v)
    (tmp_path / "own.yaml").write_text('id: "own-file"\nhttp:\n  - path: ["https://vendor.example/a"]\n')  # put there by hand, with quotes
    out["own-file"] = ""
    outside, port = webtools._leaving(tmp_path, "full review", 0)
    assert set(outside) == set(out) and not {"redis", "tcp"} & set(port)


def test_11_the_command_names_only_the_templates_that_its_profile_loads(project, tmp_path, monkeypatch):
    leaves = "http:\n  - method: GET\n    path: ['https://vendor.example/a']\n"
    for name, tags in (("a-cve", "cve,cve2026"), ("a-panel", "panel,tech"), ("no-tags", ""), ("never", "cve,intrusive")):
        template(tmp_path, name, f"  tags: {tags}\n".replace("  tags: \n", "") + leaves)
    monkeypatch.setattr(webtools, "_templates", lambda: (tmp_path, "profiles"))
    scope.add_entry(project, "10.7.7.5")
    t = scope.check(project, "http://10.7.7.5/", want="url")
    for profile, want in (("quick", "a-panel,no-tags"), ("cve", "a-cve,no-tags"), ("full", "a-cve,a-panel,no-tags")):
        argv = webtools.TOOLS["nuclei"].build(t, {"profile": profile, "info": True})[0]
        assert argv[argv.index("-eid") + 1] == want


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


@pytest.mark.parametrize("value", ["2002:c000:204::/48", "2001:0:4136:e378::1", "64:ff9b:1::c000:201"])
def test_11_an_address_with_a_public_one_inside_needs_the_permission(project, value):
    with pytest.raises(scope.ScopeError, match="public"):
        scope.add_entry(project, value)
    scope.add_entry(project, "fd00::/64")


# ---------------------------------------------------------------- 12: pictures for the public pages
def test_12_every_script_that_takes_a_picture_masks_the_page():
    for f in (ROOT / "scripts").glob("*.py"):
        s = f.read_text()
        if ".screenshot(" in s and f.name not in ("ui_check.py",):
            assert "shot_mask.mask(" in s, f.name


# ---------------------------------------------------------------- 13: what is read before an approval or a command
def test_13_a_growing_log_does_not_move_another_proposal_under_the_click():
    js = (ROOT / "ksc/static/app.js").read_text("utf-8")
    was, grows, look, draw = (js.index(s) for s in ("const was = box.getBoundingClientRect().top", "log.insertAdjacentHTML('beforeend'", ".top !== was) drawnAt = ", "actions(r.actions, live);"))
    assert was < grows < look < draw  # the behaviour itself: VERIFICATION.md (browser)


def test_13_the_right_for_nmap_is_not_offered_without_saying_who_gets_it():
    for f, words in (("install.sh", "Every account"), ("docs/USER_ACTIONS.md", "모든 계정")):
        s = (ROOT / f).read_text("utf-8")
        assert words in s[s.index("sudo setcap"):][:400], f
