"""Stored records and numbers: one bad row never closes a screen, "open" means the same everywhere, a job always reaches its final state."""
import json
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest

from conftest import use_project
from ksc import agent_mcp, db, evidence, findings, nmap, reports, runner

SCREENS = ("/", "/projects", "/assets", "/vulns", "/web", "/remediation", "/reports", "/forensics", "/traffic", "/jobs")


@pytest.fixture(autouse=True)
def korean(client):
    client.cookies.set("lang", "ko")  # the client is shared: another file may have left it in English


def finding(pid, rule, status="discovered", sev="high", asset=None, sample=0):
    findings.upsert(pid, None, "nuclei", "http://192.0.2.5:80", "192.0.2.5", 80, rule, rule, sev)
    f = db.one("SELECT id FROM findings WHERE project_id=? AND rule_id=?", pid, rule)["id"]
    db.run("UPDATE findings SET status=?, asset_id=?, is_sample=? WHERE id=?", status, asset, sample, f)
    return f


# ---------------------------------------------------------------- one bad row
def test_a_note_full_of_escapes_is_stored_whole(client, project):
    use_project(client, project)
    fid = finding(project, "r1")
    note = '"\n\t\\' * 200
    findings.set_status(fid, "resolved", note, "admin")
    d = json.loads(db.one("SELECT detail FROM finding_events WHERE finding_id=? AND kind='status'", fid)["detail"])
    assert d["to"] == "resolved" and note.startswith(d["note"])
    assert client.get(f"/findings/{fid}").status_code == 200


@pytest.mark.parametrize("bad", ['{"from": "discovered", "to": "reso', "", "null", "[]", '"x"', "{}"])
def test_an_unreadable_event_is_shown_as_such(client, project, bad):
    use_project(client, project)
    fid = finding(project, "r1")
    findings.event(fid, "status", None, bad)
    r = client.get(f"/findings/{fid}")
    assert r.status_code == 200 and "읽을 수 없는 기록" in r.text
    assert client.get(f"/reports/{project}/report.html").status_code == 200


@pytest.mark.parametrize("path", [None, "", "/nonexistent"])
def test_evidence_row_without_a_hash_does_not_close_the_screen(client, project, path):
    use_project(client, project)
    eid = db.run("INSERT INTO evidence(project_id,name,created,actor,source,path,kind) VALUES(?,'x.pcap',0,'a','upload',?,'pcap')", project, path)
    for url in ("/forensics", "/traffic"):
        r = client.get(url)
        assert r.status_code == 200 and "x.pcap" in r.text
        assert client.get(f"{url}?verified={eid}").status_code == 200
    assert client.post(f"/evidence/{eid}/verify").status_code == 200
    assert evidence.verify(db.one("SELECT * FROM evidence WHERE id=?", eid)) is False


def test_failed_intake_leaves_no_half_row(project, tmp_path, monkeypatch):
    src = tmp_path / "a.txt"
    src.write_text("x")
    monkeypatch.setattr(evidence.os, "replace", lambda *a: (_ for _ in ()).throw(OSError(28, "No space left on device")))
    with pytest.raises(OSError):
        evidence.store(project, "a.txt", src, "upload", "admin")
    assert db.q("SELECT * FROM evidence WHERE project_id=?", project) == []


# ---------------------------------------------------------------- one meaning of "open"
def test_a_fully_fixed_project_has_nothing_open_on_any_screen(client, project):
    use_project(client, project)
    aid = db.run("INSERT INTO assets(project_id,ip,first_seen,last_seen) VALUES(?,'192.0.2.5',0,0)", project)
    finding(project, "a", "resolved", "critical", aid)
    finding(project, "b", "reverified", "high", aid)
    finding(project, "c", "false_positive", "high", aid)
    finding(project, "d", "discovered", "high", aid, sample=1)
    from ksc.app import stats
    s = stats(project)
    assert s["open"] == 0 and sum(n for _, n in s["sev"]) == 0 and s["findings"] == 2
    d = reports.data(project, "ko")
    assert sum(d["open_severity"].values()) == 0 and d["severity"]["critical"] == 1 and d["counts"]["open"] == 0
    for url in ("/", f"/projects/{project}", "/reports", "/remediation", f"/reports/{project}/report.html", f"/reports/{project}/report.md"):
        assert "기록 3 = 미해결 0 + 조치 2 + 오탐 1" in client.get(url).text, url
    for url in ("/", "/assets", "/projects"):
        html = client.get(url).text
        if url == "/projects":  # the list has every project: look at this one's row
            html = html.split("<main")[1].split(f'href="/projects/{project}"')[1].split("</tr>")[0]
        assert 'data-open="0"' in html and 'data-open="1"' not in html, url


def test_totals_add_up(client, project):
    use_project(client, project)
    for i, st in enumerate(["discovered", "suspected", "needs_review", "confirmed", "resolved", "reverified", "false_positive"]):
        finding(project, f"r{i}", st)
    for url in ("/", f"/projects/{project}", "/reports", "/remediation"):
        assert "기록 7 = 미해결 4 + 조치 2 + 오탐 1" in client.get(url).text, url


def test_no_match_offers_to_clear_the_filter(client, project):
    use_project(client, project)
    finding(project, "r1")
    assert "data-clear-filter" in client.get("/vulns?sev=low").text
    assert "data-clear-filter" not in client.get("/vulns").text


@pytest.mark.parametrize("tool,where", [("openvas", "/vulns"), ("trivy", "/container"), ("suricata", "/threat"), ("lynis", "/system"), ("webcheck", "/web?target="), ("nuclei", "/vulns?target=")])
def test_recheck_leads_to_where_the_tool_is(client, project, tool, where):
    use_project(client, project)
    findings.upsert(project, None, tool, "http://192.0.2.5:80", "192.0.2.5", 80, "r", "r", "low")
    fid = db.one("SELECT id FROM findings WHERE project_id=?", project)["id"]
    assert f'data-rerun href="{where}' in client.get(f"/findings/{fid}").text


def test_job_log_says_how_much_is_shown_and_opens_whole(client, project):
    jid = db.run("INSERT INTO jobs(project_id,tool,target,argv,status,created) VALUES(?,'nmap','x','[]','success',0)", project)
    out = runner.job_dir(jid)
    out.mkdir(parents=True)
    (out / "output.txt").write_text("<b>line</b>\n" * 20000)
    db.run("UPDATE jobs SET out_dir=? WHERE id=?", str(out), jid)
    j = client.get(f"/api/jobs/{jid}").json()
    assert j["size"] == 240000 and j["offset"] == 65536
    r = client.get(f"/jobs/{jid}/output.txt")
    assert len(r.text) == 240000 and r.headers["content-type"].startswith("text/plain") and r.headers["x-content-type-options"] == "nosniff"
    assert client.get("/jobs/999999/output.txt").status_code == 404


# ---------------------------------------------------------------- jobs always end
def _wait(jid, t=10):
    end = time.time() + t
    while time.time() < end:
        j = db.one("SELECT * FROM jobs WHERE id=?", jid)
        if j["status"] not in ("queued", "running"):
            return j
        time.sleep(0.05)
    return j


@pytest.mark.parametrize("when", ["status='running'", "exit_code=?"])
def test_job_ends_once_the_disk_has_room_again(project, monkeypatch, when):
    monkeypatch.setattr(runner, "RETRY_WAIT", 0.1)
    real, left = db.run, [4]

    def run(sql, *a):
        if "UPDATE jobs SET" in sql and when in sql and left[0]:
            left[0] -= 1
            raise sqlite3.OperationalError("database or disk is full")
        return real(sql, *a)
    monkeypatch.setattr(db, "run", run)
    j = _wait(runner.submit(project, "x", "x", "t", ["true"]))
    assert j["finished"] and j["status"] == ("success" if when == "exit_code=?" else "failed"), j
    assert not runner._procs and runner._active == 0


def _delete(client, pid):
    assert client.post(f"/projects/{pid}/delete", data={"confirm": "p2"}, follow_redirects=False).status_code == 303
    assert not db.one("SELECT id FROM projects WHERE id=?", pid)


def test_numbers_of_deleted_projects_and_jobs_are_never_used_again(client):
    """An old tab, or a thread that is still stopping, must not reach a newer project or job through the same number."""
    new = lambda: db.one("SELECT MAX(id) n FROM projects WHERE id=?", int(client.post("/projects", data={"name": "p2"}, follow_redirects=False).headers["location"].rsplit("/", 1)[1]))["n"]  # noqa: E731
    pid = new()
    jid = runner.submit(pid, "x", "x", "t", ["true"])
    _wait(jid)
    _delete(client, pid)
    pid2 = new()
    jid2 = runner.submit(pid2, "x", "x", "t", ["true"])
    assert pid2 > pid and jid2 > jid
    assert _wait(jid2)["status"] == "success"
    _delete(client, pid2)
    pid3 = new()
    assert pid3 > pid2
    _delete(client, pid3)


def test_waiting_job_survives_a_database_error(project, monkeypatch):
    real, left = runner.limits, [2]

    def limits():
        if left[0]:
            left[0] -= 1
            raise sqlite3.OperationalError("database is locked")
        return real()
    monkeypatch.setattr(runner, "limits", limits)
    assert _wait(runner.submit(project, "x", "x", "t", ["true"]))["status"] == "success"


def test_job_that_cannot_get_its_folder_is_recorded_as_failed(project, monkeypatch):
    real = Path.mkdir

    def full(self, *a, **k):
        if self.parent.name == "jobs":
            raise OSError(28, "No space left on device")
        return real(self, *a, **k)
    monkeypatch.setattr(Path, "mkdir", full)
    j = _wait(runner.submit(project, "x", "x", "t", ["true"]))
    assert j["status"] == "failed" and "No space left" in j["error"] and j["finished"]


HIT = json.dumps({"template-id": "exposed-env", "matched-at": "http://192.0.2.5/.env", "info": {"name": "Exposed .env", "severity": "high"}})


def test_cancelled_nuclei_keeps_what_it_had_found(project):
    jid = runner.submit(project, "nuclei", "url", "http://192.0.2.5/", ["sh", "-c", f"echo '{HIT}' > nuclei.jsonl; sleep 30"], {"_ip": "192.0.2.5"})
    out = runner.job_dir(jid) / "nuclei.jsonl"
    for _ in range(100):
        if out.exists() and out.stat().st_size:
            break
        time.sleep(0.05)
    runner.cancel(jid)
    j = _wait(jid)
    s = json.loads(j["summary"])
    assert j["status"] == "cancelled" and s["incomplete"] and s["findings"] == 1
    assert db.one("SELECT status FROM findings WHERE project_id=?", project)["status"] == "discovered"


# ---------------------------------------------------------------- a known host that no longer answers
def test_known_host_that_stopped_answering_is_marked(client, project):
    use_project(client, project)
    ids = {}
    for ip in ("192.0.2.5", "192.0.2.6", "192.0.2.7"):
        ids[ip] = db.run("INSERT INTO assets(project_id,ip,first_seen,last_seen) VALUES(?,?,100,100)", project, ip)
        db.run("INSERT INTO services(asset_id,port,proto,state,first_seen,last_seen) VALUES(?,80,'tcp','open',100,100)", ids[ip])
    job = lambda target, argv, st="success", summary='{"hosts":[{"ip":"192.0.2.6"}]}', fin=200: db.run(  # noqa: E731
        "INSERT INTO jobs(project_id,tool,action,target,argv,options,status,created,started,finished,summary) VALUES(?,'nmap','host',?,?,'{}',?,?,?,?,?)",
        project, target, json.dumps(argv), st, fin, fin, fin, summary)
    job("192.0.2.0/28", ["nmap", "--exclude", "192.0.2.7/32", "192.0.2.0/28"], "failed")
    get = lambda ip: nmap.unseen(db.one("SELECT * FROM assets WHERE id=?", ids[ip]))  # noqa: E731
    assert get("192.0.2.5") is None  # a failed scan says nothing
    n = job("192.0.2.0/28", ["nmap", "--exclude", "192.0.2.7/32", "192.0.2.0/28"])
    assert get("192.0.2.5")["id"] == n and get("192.0.2.6") is None and get("192.0.2.7") is None  # not looked at: excluded
    assert "data-unseen" in client.get(f"/assets/{ids['192.0.2.5']}").text
    assert "data-unseen" not in client.get(f"/assets/{ids['192.0.2.6']}").text


# ---------------------------------------------------------------- run.sh
def test_stop_leaves_an_unrelated_program_with_the_old_number_alone(tmp_path):
    """After a reboot the number in ksc.pid may belong to anything."""
    other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        (tmp_path / "ksc.pid").write_text(str(other.pid))
        (tmp_path / "ksc.lock").write_text("")
        root = Path(__file__).parent.parent
        r = subprocess.run(["bash", str(root / "run.sh"), "--stop"], capture_output=True, text=True, timeout=30,
                           env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "KSC_DATA": str(tmp_path)})
        time.sleep(0.3)
        if "Run ./install.sh first" in r.stdout:
            pytest.skip("no .venv next to run.sh")
        assert other.poll() is None and r.returncode == 0, r
    finally:
        other.kill()
        other.wait()


def test_stop_does_not_claim_a_stop_that_did_not_happen(tmp_path):
    root, lock = Path(__file__).parent.parent, tmp_path / "ksc.lock"
    slow = subprocess.Popen([sys.executable, "-c", "import fcntl,signal,sys,time; signal.signal(15, signal.SIG_IGN); f=open(sys.argv[1],'w'); fcntl.flock(f, 2); print('up', flush=True); time.sleep(60)", str(lock)], stdout=subprocess.PIPE)
    try:
        slow.stdout.readline()
        (tmp_path / "ksc.pid").write_text(str(slow.pid))
        stop = lambda: subprocess.run(["bash", str(root / "run.sh"), "--stop"], capture_output=True, text=True, timeout=40,  # noqa: E731
                                      env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "KSC_DATA": str(tmp_path)})
        r = stop()
        if "Run ./install.sh first" in r.stdout:
            pytest.skip("no .venv next to run.sh")
        assert r.returncode == 1 and "KSC stopped" not in r.stdout and (tmp_path / "ksc.pid").exists(), r
        slow.kill()
        slow.wait()
        r = stop()
        assert r.returncode == 0 and not (tmp_path / "ksc.pid").exists(), r
    finally:
        slow.kill()
        slow.wait()


def test_service_without_a_name_does_not_close_the_screens(client, project):
    use_project(client, project)
    aid = db.run("INSERT INTO assets(project_id,ip,first_seen,last_seen) VALUES(?,'192.0.2.5',0,0)", project)
    db.run("INSERT INTO services(asset_id,port,proto,state,first_seen,last_seen) VALUES(?,80,'tcp','open',0,0)", aid)
    finding(project, "r1", asset=aid)
    for url in (*SCREENS, f"/assets/{aid}", f"/projects/{project}", f"/reports/{project}/report.html", f"/reports/{project}/report.md", "/easy/network?step=2"):
        assert client.get(url).status_code == 200, url
