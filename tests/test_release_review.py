"""Defects the independent reviews before 1.6.0 found in the job engine, the tool commands and the exports."""
import asyncio
import csv
import http.client
import io
import json
import os
import signal
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest

from ksc import db, evidence, i18n, imports, launch, reports, runner, scope, webtools

ROOT = Path(__file__).parent.parent


def _wait(jid, t=10):
    for _ in range(int(t / 0.05)):
        j = db.one("SELECT * FROM jobs WHERE id=?", jid)
        if j["finished"]:
            return j
        time.sleep(0.05)
    raise AssertionError(j)


def _build(tool, t):
    argv, ex = webtools.TOOLS[tool].build(t, webtools.normalize(webtools.TOOLS[tool], {}))
    assert all(token in runner.display(argv) or " " in token for token, _ in ex)
    assert all("ex." + k in i18n.table(lang) for _, k in ex for lang in ("ko", "en"))
    return argv


# ---------------------------------------------------------------- commands
@pytest.mark.parametrize("url,sent", [("http://10.7.7.5/a:b/", "http://10.7.7.5:80/a:b/"), ("https://10.7.7.5/", "https://10.7.7.5:443/"),
                                      ("http://10.7.7.5:8080/", "http://10.7.7.5:8080/"), ("https://[fd00::7]/", "https://[fd00::7]:443/")])
def test_nuclei_stays_on_the_port_when_only_the_url_is_in_scope(project, url, sent):
    scope.add_entry(project, url)
    argv = _build("nuclei", scope.check(project, url, want="url"))
    assert argv[argv.index("-u") + 1] == sent and argv[argv.index("-ept") + 1] == "tcp,javascript"
    host = "fd00::/120" if "[" in url else "10.7.7.0/24"
    scope.add_entry(project, host)  # now every port of the host is allowed
    argv = _build("nuclei", scope.check(project, url, want="url"))
    assert "-ept" not in argv and argv[argv.index("-u") + 1] == url


def test_nuclei_stays_on_the_port_for_a_name_too(project, monkeypatch):
    monkeypatch.setattr(scope, "resolve", lambda h: [scope._ip("10.7.7.5")])
    scope.add_entry(project, "https://web.lab.test/")
    argv = _build("nuclei", scope.check(project, "https://web.lab.test/", want="url"))
    assert argv[argv.index("-u") + 1] == "https://10.7.7.5:443/" and "Host: web.lab.test" in argv and "-ept" in argv


def test_tools_use_only_the_options_on_screen_and_ask_no_outside_server(project):
    scope.add_entry(project, "10.7.7.0/24")
    t = scope.check(project, "http://10.7.7.5/", want="url")
    assert _build("webcheck", t)[1] == "-q"  # curl reads ~/.curlrc unless this is the first option
    assert "-nocheck" in _build("nikto", t)


def test_target_is_stored_as_it_was_checked(project, monkeypatch):
    """With a space in front the parser could not read the stored URL again and the finished run counted as failed."""
    seen = {}
    monkeypatch.setattr(launch.tools, "installed", lambda b: True)
    monkeypatch.setattr(launch.runner, "submit", lambda pid, tid, want, target, argv, **k: seen.update(target=target, **k) or 1)
    scope.add_entry(project, "10.7.7.0/24")
    launch.submit({"id": project}, "webcheck", " http://10.7.7.5/ ", {}, "t")
    assert seen["target"] == "http://10.7.7.5/"
    seen["pre"]()  # the check right before the start still agrees


# ---------------------------------------------------------------- job engine
def test_a_job_whose_project_was_deleted_never_starts(tmp_path):
    mark = tmp_path / "ran"
    out = runner.job_dir(987001)
    out.mkdir(parents=True)
    runner._run_slot(987001, ["touch", str(mark)], out, None)  # no such row
    assert not mark.exists()


def test_a_tool_is_stopped_when_its_job_ends_with_an_error(project, monkeypatch):
    """The output file can disappear or the disk can fail while the tool runs."""
    real, seen = Path.stat, {}

    def stat(self, **k):
        if self.name == "output.txt" and runner._procs:
            seen["p"] = next(iter(runner._procs.values()))
            raise OSError(5, "Input/output error")
        return real(self, **k)
    monkeypatch.setattr(Path, "stat", stat)
    j = _wait(runner.submit(project, "x", "x", "t", ["sleep", "60"]))
    monkeypatch.undo()
    assert j["status"] == "failed" and "Input/output error" in j["error"]
    assert seen["p"].poll() is not None


def test_cancel_also_ends_a_child_that_ignores_the_first_signal(project, tmp_path):
    f = tmp_path / "pid"
    child = f"import signal,os,time; signal.signal(15, signal.SIG_IGN); open({str(f)!r},'w').write(str(os.getpid())); time.sleep(60)"
    jid = runner.submit(project, "x", "x", "t", ["sh", "-c", f'{sys.executable} -c "{child}" & wait'])
    for _ in range(100):
        if f.exists() and f.read_text():
            break
        time.sleep(0.05)
    pid = int(f.read_text())
    runner.cancel(jid)
    assert _wait(jid)["status"] == "cancelled"
    for _ in range(100):
        s = Path(f"/proc/{pid}/stat")
        if not s.exists() or s.read_text().split(")")[1].split()[0] == "Z":
            break
        time.sleep(0.05)
    else:
        os.kill(pid, signal.SIGKILL)
        raise AssertionError("child still runs")


def test_server_stops_with_an_open_request_and_keeps_its_files_private(tmp_path):
    """A half sent request must not keep the server, and with it the tools, running. The data is readable by its owner only."""
    data = tmp_path / "data"
    data.mkdir(mode=0o755)
    p = subprocess.Popen([sys.executable, "-m", "ksc"], cwd=ROOT, env={**os.environ, "KSC_DATA": str(data), "KSC_PORT": "8795"}, stdout=subprocess.PIPE, text=True)
    try:
        for line in p.stdout:
            if "http://" in line:
                port = int(line.rsplit(":", 1)[1])
            if "Data:" in line:
                break
        for _ in range(100):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                c.connect()
                break
            except OSError:
                time.sleep(0.1)
        c.putrequest("POST", "/login")
        c.putheader("Content-Length", "1000")
        c.putheader("Content-Type", "application/x-www-form-urlencoded")
        c.endheaders()
        c.send(b"username=")
        time.sleep(0.5)
        p.send_signal(signal.SIGTERM)
        p.wait(10)
        assert data.stat().st_mode & 0o777 == 0o700
        assert [f.name for f in data.rglob("*") if f.stat().st_mode & 0o077] == []
    finally:
        p.kill()
        p.wait()


def test_a_missing_lock_program_is_named(tmp_path):
    """Without it run.sh would take every server for stopped."""
    if not (ROOT / ".venv/bin/python").exists():
        pytest.skip("no .venv next to run.sh")
    for b in ("bash", "dirname", "id", "cat", "mkdir"):
        (tmp_path / b).symlink_to(next(p for p in (Path("/usr/bin") / b, Path("/bin") / b) if p.exists()))
    r = subprocess.run(["/bin/bash", str(ROOT / "run.sh"), "--stop"], capture_output=True, text=True, timeout=20,
                       env={"PATH": str(tmp_path), "HOME": str(tmp_path), "KSC_DATA": str(tmp_path / "d")})
    assert r.returncode == 1 and "flock is missing" in r.stdout, r


# ---------------------------------------------------------------- evidence and imports
def _locked(monkeypatch, match, times=1):
    real, left = db.run, [times]

    def run(sql, *a):
        if match in sql and left[0]:
            left[0] -= 1
            raise sqlite3.OperationalError("database is locked")
        return real(sql, *a)
    monkeypatch.setattr(db, "run", run)


def test_a_file_is_not_lost_when_its_record_cannot_be_written(project, tmp_path, monkeypatch):
    """A finished capture was moved first and then deleted from the list: the only copy, out of reach."""
    src = tmp_path / "capture.pcap"
    src.write_text("x")
    _locked(monkeypatch, "UPDATE evidence SET path")
    with pytest.raises(sqlite3.OperationalError):
        evidence.store(project, "capture.pcap", src, "capture", "t")
    assert src.exists() and not db.q("SELECT 1 FROM evidence WHERE project_id=?", project)
    ev = evidence.store(project, "capture.pcap", src, "capture", "t")
    assert evidence.verify(ev) and Path(ev["path"]).stat().st_mode & 0o222 == 0


def test_an_interrupted_upload_leaves_no_file(project):
    class Broken:
        filename = "a.bin"
        sent = False

        async def read(self, n):
            if self.sent:
                raise OSError(28, "No space left on device")
            self.sent = True
            return b"x" * 10
    with pytest.raises(OSError):
        asyncio.run(evidence.intake(project, Broken(), "t"))
    assert not list((db.DATA_DIR / "evidence").glob(".upload-*"))


def _import(project, tmp_path, kind, text):
    f = tmp_path / "in"
    f.write_text(text)
    return imports.run(project, kind, evidence.store(project, "in", f, "upload", "t"), "t")


def test_import_ends_once_the_database_answers_again(project, tmp_path, monkeypatch):
    monkeypatch.setattr(runner, "RETRY_WAIT", 0.1)
    _locked(monkeypatch, "UPDATE jobs SET status=", 3)
    j = _wait(_import(project, tmp_path, "trivy", '{"SchemaVersion": 2, "ArtifactName": "x"}'))
    assert j["status"] == "failed" and "locked" in j["error"]


def test_openvas_answer_without_results_is_an_empty_report(project, tmp_path):
    j = db.one("SELECT * FROM jobs WHERE id=?", _import(project, tmp_path, "openvas", '<get_results_response status="200"><filters/></get_results_response>'))
    assert j["status"] == "success" and json.loads(j["summary"])["findings"] == 0


def test_a_network_named_like_the_second_table_hides_nothing(tmp_path):
    f = tmp_path / "a.csv"
    head = "BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key\n"
    row = "{}, 2026-01-01 00:00:00, 2026-01-01 00:00:01, 6, 54, OPN, , , -40, 10, 0, 0.0.0.0, 11, {}, \n"
    f.write_text("\n" + head + row.format("00:11:22:33:44:01", "Station MAC") + row.format("00:11:22:33:44:02", "open2") + "\nStation MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs\n")
    s, items = imports.airodump(f)
    assert {i["target"] for i in items} and any("00:11:22:33:44:02" in json.dumps(i) for i in items)


def test_trivy_checks_that_passed_are_no_findings(tmp_path):
    f = tmp_path / "t.json"
    m = [{"ID": "A", "Title": "a", "Severity": "HIGH", "Status": s} for s in ("PASS", "FAIL")] + [{"ID": "B", "Title": "b", "Severity": "LOW"}]
    f.write_text(json.dumps({"SchemaVersion": 2, "ArtifactName": "x", "Results": [{"Target": "Dockerfile", "Misconfigurations": m}]}))
    assert [i["rule_id"] for i in imports.trivy(f)[1]] == ["A:Dockerfile", "B:Dockerfile"]


# ---------------------------------------------------------------- exports
def _finding(project, title, ev):
    return db.run("""INSERT INTO findings(project_id,title,severity,confidence,status,source_tool,target,rule_id,evidence,dedup_key,first_seen,last_seen)
                     VALUES(?,?,'low','firm','discovered','nikto','http://10.7.7.5:80','r',?,?,0,0)""", project, title, ev, title)


def test_a_spreadsheet_runs_nothing_from_the_scanned_server(project):
    for i, x in enumerate(("=HYPERLINK(1)", "+1", "-1", "@SUM(1)", "\t=1", "plain = text")):
        _finding(project, x, x)
    rows = list(csv.DictReader(io.StringIO(reports.to_csv(reports.data(project, "en")))))
    assert {r["title"] for r in rows} == {"'=HYPERLINK(1)", "'+1", "'-1", "'@SUM(1)", "'\t=1", "plain = text"}
    assert all(r["evidence"] == r["title"] and r["id"].isdigit() for r in rows)


def test_evidence_cannot_end_its_own_block_in_a_markdown_report(project):
    _finding(project, "t", "a\n```\n# Injected\n````\nb")
    md = reports.to_md(reports.data(project, "en"), lambda k, **kw: i18n.t("en", k, **kw))
    assert "\n`````\na\n```\n# Injected\n````\nb\n`````\n" in md
