"""The weaknesses found by the audit of 2026-12-23 (docs/security/2026-12-23-cloudflare-security-audit.md), one block per number there.
A-D are the medium ones, 1-20 the low ones. All of these failed on v1.6.0, except the few that guard what a fix must not break."""
import http.server
import json
import re
import shlex
import shutil
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from conftest import use_project
from ksc import agent, agent_mcp, auth, db, evidence, findings, i18n, imports, launch, nmap, reports, runner, scope, webtools
from ksc import __main__ as main
from ksc.app import app

BASE = "http://127.0.0.1:8000"
SITE = "http://10.9.8.7:80/"


def target(value="10.9.8.7", **kw):
    return scope.Target("ip", value, value, [value], **kw)


def job(pid, tool, url=SITE, opts=None, argv="[]", action="url", status="running"):
    jid = db.run("INSERT INTO jobs(project_id,tool,action,target,argv,display_cmd,options,status,created) VALUES(?,?,?,?,?,'',?,?,?)",
                 pid, tool, action, url, argv, json.dumps({"_ip": "10.9.8.7", **(opts or {})}), status, time.time())
    return db.one("SELECT * FROM jobs WHERE id=?", jid)


def web(pid, tmp_path, headers, url=SITE, ip="10.9.8.7", meta=(), code=200):
    """One header check, read the way the runner reads it."""
    j = job(pid, "webcheck", url, {"_ip": ip, "method": "GET"})
    out = tmp_path / str(j["id"])
    out.mkdir()
    (out / "headers.txt").write_text(f"HTTP/1.1 {code} OK\r\n{headers}\r\n", encoding="utf-8", newline="")
    (out / "body.bin").write_bytes(b"x")
    (out / "output.txt").write_text("".join(json.dumps(m) + "\n" for m in (*meta, {"http_code": code, "exitcode": 0})))
    s = webtools.TOOLS["webcheck"].parse({**j, "status": "success", "exit_code": 0}, out)
    db.run("UPDATE jobs SET status='success', exit_code=0, summary=? WHERE id=?", json.dumps(s), j["id"])
    return j["id"], s


def rules(pid):
    return {f["rule_id"]: f for f in db.q("SELECT * FROM findings WHERE project_id=?", pid)}


def ended(jid, t=20):
    end = time.time() + t
    while time.time() < end:
        j = db.one("SELECT * FROM jobs WHERE id=?", jid)
        if j["status"] not in ("queued", "running"):
            return j
        time.sleep(0.05)
    raise AssertionError("job did not finish")


# ---------------------------------------------------------------- A: nmap follows a name to a server outside the scope
@pytest.mark.parametrize("opts", [{"sV": True, "sC": False}, {"sV": False, "sC": True}, {"sV": True, "sC": True}])
def test_a_nmap_scripts_run_without_names(opts):
    """-sV runs scripts too (category "version"): with a reverse name they follow a redirect to any host of the same domain."""
    argv, ex, _ = nmap.build(target(), opts)
    assert "-n" in argv and ("-n", "nmap.n") in ex and "ex.nmap.n" in i18n.table("ko")


def test_a_scans_without_scripts_still_look_up_names():
    for opts in ({"scan": "sn"}, {"sV": False, "sC": False}):
        assert "-n" not in nmap.build(target(), opts)[0]


def test_a_what_the_ai_may_propose_is_covered():
    assert "-n" in nmap.build(target(), agent.DIAGNOSTICS["service_scan"][1])[0]


# ---------------------------------------------------------------- D: one server fills the memory or the disk
def test_d_a_tool_that_takes_too_much_memory_is_stopped(monkeypatch):
    monkeypatch.setattr(runner, "memory_limit", lambda: 150 << 20)
    grow = "import time\nx=[]\nwhile len(x)<600: x.append(b'1'*(1<<20)); time.sleep(0.002)\ntime.sleep(60)"
    j = ended(runner.submit(None, "test", "t", "-", [sys.executable, "-c", grow]))
    assert (j["status"], j["error"]) == ("failed", "memory_limit") and j["finished"] - j["started"] < 10


@pytest.mark.parametrize("total,least,most", [(1024, 700, 800), (1900, 1200, 1500), (4096, 2000, 2100), (16384, 8000, 8200)])
def test_d_a_small_machine_can_still_run_nuclei(monkeypatch, total, least, most):
    """Nuclei needs about 1 GB with the official templates (measured), and a Kali VM often has 2 GB."""
    monkeypatch.setattr(runner.sysinfo, "memory", lambda: {"MemTotal": total << 20})
    assert least << 20 <= runner.memory_limit() <= most << 20


def test_d_memory_of_a_child_counts(monkeypatch):
    monkeypatch.setattr(runner, "memory_limit", lambda: 150 << 20)
    code = "import subprocess,sys; subprocess.run([sys.executable,'-c','x=b\"1\"*(300<<20)\\nimport time; time.sleep(60)'])"
    assert ended(runner.submit(None, "test", "t", "-", [sys.executable, "-c", code]))["error"] == "memory_limit"


def test_d_a_result_file_counts_for_the_output_limit():
    db.set_setting("max_output_mb", 1)
    try:
        code = "f=open('result.json','wb'); f.write(b'1'*(3<<20)); f.flush()\nimport time; time.sleep(60)"
        assert ended(runner.submit(None, "test", "t", "-", [sys.executable, "-c", code]))["error"] == "output_limit"
    finally:
        db.set_setting("max_output_mb", 50)


def test_d_a_capture_keeps_its_own_limit(project):
    """dumpcap stops by itself at 50 MB: a smaller output limit must not throw the capture away."""
    db.set_setting("max_output_mb", 1)
    try:
        code = "f=open('capture.pcapng','wb'); f.write(b'1'*(3<<20)); f.close()\nimport time; time.sleep(1.5)"
        jid = runner.submit(None, "test", "t", "-", [sys.executable, "-c", code])
        assert ended(jid)["status"] == "success"
    finally:
        db.set_setting("max_output_mb", 50)


def test_d_the_reason_is_said_in_both_languages():
    assert all("evr.memory_limit" in i18n.table(lang) for lang in ("ko", "en"))


# ---------------------------------------------------------------- 3, 9, 15: what a target's cookies leave behind
def test_3_cookie_values_are_not_stored_in_the_summary(project, tmp_path):
    jid, s = web(project, tmp_path, "Set-Cookie: session=TOPSECRETVALUE1234; Path=/; HttpOnly\r\n")
    assert "SECRETVALUE" not in db.one("SELECT summary FROM jobs WHERE id=?", jid)["summary"]
    assert s["cookies"][0]["name"] == "session" and s["cookies"][0]["httponly"]
    assert any(k == "Set-Cookie" and "Path=/" in v and "HttpOnly" in v for k, v in s["headers"])  # its attributes are the point of the check


def test_15_a_cookie_without_a_name_is_no_name(project, tmp_path):
    for i, line in enumerate(("Set-Cookie: NAMELESSSECRET99; Path=/", "Set-Cookie: =NAMELESSSECRET99")):
        jid, s = web(project, tmp_path, line + "\r\n")
        assert "NAMELESSSECRET99" not in json.dumps(s) + json.dumps(rules(project)), i
        assert "NAMELESSSECRET99" not in json.dumps(agent.redact(s))


def test_9_a_flood_of_cookies_is_one_record_per_rule(project, tmp_path):
    jid, s = web(project, tmp_path, "".join(f"Set-Cookie: c{i}=valuevalue{i}\r\n" for i in range(3000)))
    n = db.one("SELECT COUNT(*) n FROM finding_events WHERE job_id=?", jid)["n"]
    assert n == len(rules(project)) and len(s["cookies"]) <= 50 and len(json.dumps(s)) < 60000
    ev = rules(project)["cookie-httponly"]["evidence"]
    assert "c0=" in ev and "3000" in ev and len(ev) < 2000  # some examples and the real number


# ---------------------------------------------------------------- 5: characters of a target in a shell command
def test_5_a_network_takes_no_zone():
    for bad in ("fe80::1%$(id)/128", "::1%a`id`/128"):
        with pytest.raises(scope.ScopeError):
            scope.parse_entry(bad)
        with pytest.raises(scope.ScopeError):
            scope._network(bad)


def test_5_the_command_to_copy_is_quoted(client, project):
    use_project(client, project)
    j = job(project, "nmap", "10.9.8.7;id", action="host", status="success")  # as an earlier version may have stored it
    html = client.get(f"/jobs/{j['id']}").text
    assert "nc -vz &#39;10.9.8.7;id&#39; 22" in html and "nc -vz 10.9.8.7;id" not in html


# ---------------------------------------------------------------- 10: reading a result cannot be stopped
def slow_parser(project):
    def parse(j, out):
        for i in range(400):
            findings.upsert(project, j["id"], "slow", "t", "h", None, f"r{i}", "x", "low")
            time.sleep(0.05)
        return {"findings": 400}
    return parse


def reading(jid):
    for _ in range(100):
        if db.one("SELECT COUNT(*) n FROM finding_events WHERE job_id=?", jid)["n"] > 2:
            return
        time.sleep(0.05)
    raise AssertionError("the parser did not start")


def test_10_cancel_works_while_a_result_is_read(project, monkeypatch):
    monkeypatch.setitem(runner.PARSERS, "slow", slow_parser(project))
    jid = runner.submit(project, "slow", "t", "-", ["true"])
    reading(jid)
    assert runner.cancel(jid)
    assert ended(jid, 3)["status"] == "cancelled"


def test_10_reading_a_result_has_a_time_limit(project, monkeypatch):
    monkeypatch.setitem(runner.PARSERS, "slow", slow_parser(project))
    monkeypatch.setattr(runner, "READ_TIME", 0.5)
    db.set_setting("timeout_min", 0.001)
    try:
        j = ended(runner.submit(project, "slow", "t", "-", ["true"]), 5)
        assert (j["status"], j["error"]) == ("failed", "timeout")
    finally:
        db.set_setting("timeout_min", 30)
    db.run("UPDATE projects SET name=name WHERE id=?", project)  # the limit ended with the job


# ---------------------------------------------------------------- 18: another server of the same name is no re-verification
def test_18_only_the_same_address_verifies_a_fix(project, tmp_path):
    url = "https://shop.example:443/"
    web(project, tmp_path, "", url, "10.9.8.7")
    fid = rules(project)["hdr-xcto"]["id"]
    findings.set_status(fid, "resolved", "", "admin")
    web(project, tmp_path, "X-Content-Type-Options: nosniff\r\n", url, "10.9.8.8")
    assert rules(project)["hdr-xcto"]["status"] == "resolved"
    web(project, tmp_path, "X-Content-Type-Options: nosniff\r\n", url, "10.9.8.7")
    assert rules(project)["hdr-xcto"]["status"] == "reverified"


# ---------------------------------------------------------------- 20: a line separator inside a result
def nuclei(project, tmp_path, text):
    j = job(project, "nuclei", opts={"profile": "quick", "info": True})
    out = tmp_path / str(j["id"])
    out.mkdir()
    (out / "nuclei.jsonl").write_bytes(text.encode())
    (out / "output.txt").write_text('{"requests":"100","errors":"0","templates":"10"}\n')
    return webtools.TOOLS["nuclei"].parse({**j, "status": "success", "exit_code": 0}, out)


def test_20_a_result_with_a_unicode_line_break_is_read(project, tmp_path):
    hit = {"template-id": "t1", "info": {"name": "n", "severity": "high"}, "matched-at": SITE, "extracted-results": ["a\u0085b\u2028c"]}
    s = nuclei(project, tmp_path, json.dumps(hit, ensure_ascii=False) + "\n")
    assert s["findings"] == 1 and not s.get("incomplete")


def test_20_a_line_that_cannot_be_read_is_not_a_clean_run(project, tmp_path):
    assert nuclei(project, tmp_path, '{"template-id": "t1", "in\n').get("incomplete")


def test_20_a_header_value_cannot_add_a_header(project, tmp_path):
    """curl keeps the bytes: U+0085 in a value ended the line for str.splitlines(), and a missing header looked present."""
    web(project, tmp_path, "X-Note: a\u0085X-Content-Type-Options: nosniff\r\n")
    assert "hdr-xcto" in rules(project)


# ---------------------------------------------------------------- the certificate check that always failed
@pytest.fixture(scope="module")
def tls(tmp_path_factory):
    """Three servers: a certificate of a test CA for this name, one for another name, and a self-signed one."""
    d = tmp_path_factory.mktemp("tls")

    def ssl_(*a):
        subprocess.run(["openssl", *a], cwd=d, check=True, capture_output=True)
    ssl_("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "2", "-subj", "/CN=KSC test CA", "-addext", "basicConstraints=critical,CA:TRUE")
    for name, host in (("good", "lab.example"), ("other", "else.example")):
        ssl_("req", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", f"/CN={host}")
        (d / "ext").write_text(f"subjectAltName=DNS:{host}")
        ssl_("x509", "-req", "-in", f"{name}.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-days", "2", "-out", f"{name}.pem", "-extfile", "ext")
    ssl_("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "self.key", "-out", "self.pem", "-days", "2", "-subj", "/CN=lab.example", "-addext", "subjectAltName=DNS:lab.example")

    class Site(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "5")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(b"hello")
        do_HEAD = do_GET

        def log_message(self, *a):
            pass
    ports, servers = {}, []
    for name in ("good", "other", "self"):
        s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        c.load_cert_chain(d / f"{name}.pem", d / f"{name}.key")
        s.socket = c.wrap_socket(s.socket, server_side=True)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        ports[name] = s.server_port
        servers.append(s)
    yield ports, d / "ca.pem"
    for s in servers:
        s.shutdown()


@pytest.mark.skipif(not shutil.which("curl"), reason="curl is not installed")
@pytest.mark.parametrize("name,valid", [("good", True), ("other", False), ("self", False)])
@pytest.mark.parametrize("method", ["GET", "HEAD"])
def test_certificate_check_tells_a_valid_one_from_an_invalid_one(project, tmp_path, tls, name, valid, method):
    ports, ca = tls
    url = f"https://lab.example:{ports[name]}/"
    tool = webtools.TOOLS["webcheck"]
    argv, _ = tool.build(scope.Target("url", url, url, ["127.0.0.1"], host="lab.example", port=ports[name], scheme="https"), {"method": method})
    r = subprocess.run(argv, cwd=tmp_path, env={"PATH": "/usr/bin:/bin", "CURL_CA_BUNDLE": str(ca)}, stdout=(tmp_path / "output.txt").open("wb"), stderr=subprocess.STDOUT, timeout=40)
    j = job(project, "webcheck", url, {"_ip": "127.0.0.1", "method": method})
    s = tool.parse({**j, "status": "success" if r.returncode == 0 else "failed", "exit_code": r.returncode}, tmp_path)
    assert r.returncode == 0 and s["status_code"] == 200 and not s.get("incomplete")
    assert s["cert_ok"] is valid and ("tls-cert-invalid" in rules(project)) is not valid


def test_a_certificate_that_was_not_checked_is_neither_valid_nor_fixed(project, tmp_path):
    url = "https://10.9.8.7:443/"
    bad, slow = {"http_code": 0, "exitcode": 60, "errormsg": "SSL certificate problem: self-signed certificate"}, {"http_code": 0, "exitcode": 28, "errormsg": "timed out"}
    web(project, tmp_path, "", url, meta=[bad])
    f = rules(project)["tls-cert-invalid"]
    assert "self-signed" in f["evidence"]
    findings.set_status(f["id"], "resolved", "", "admin")
    _, s = web(project, tmp_path, "", url, meta=[slow])
    assert s["cert_ok"] is None and rules(project)["tls-cert-invalid"]["status"] == "resolved"
    web(project, tmp_path, "", url, meta=[{"http_code": 200, "exitcode": 0}])
    assert rules(project)["tls-cert-invalid"]["status"] == "reverified"


def test_an_old_run_does_not_show_a_verdict_it_never_had(client, project):
    use_project(client, project)
    j = job(project, "webcheck", "https://10.9.8.7:443/", status="success")
    db.run("UPDATE jobs SET summary=? WHERE id=?", json.dumps({"status_code": 200, "ssl_verify_result": 20, "headers": [], "cookies": [], "findings": 0}), j["id"])
    client.cookies.set("lang", "en")
    assert "Not checked" in client.get(f"/jobs/{j['id']}").text


# ---------------------------------------------------------------- B: one import stops everything else
def stored(project, tmp_path, name, content):
    src = tmp_path / f"src-{time.time_ns()}"
    src.write_bytes(content if isinstance(content, bytes) else content.encode())
    return evidence.store(project, name, src, "upload", "t")


def imported(project, tmp_path, kind, content):
    jid = imports.run(project, kind, stored(project, tmp_path, f"{kind}.txt", content), "t")
    return db.one("SELECT * FROM jobs WHERE id=?", jid)


def wifi(n):
    return "BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, ESSID\n" + "".join(
        f"02:00:00:{i >> 16 & 255:02X}:{i >> 8 & 255:02X}:{i & 255:02X}, x, x, 6, 54, OPN, , , -50, net{i}\n" for i in range(n))


def test_b_an_import_does_not_run_on_the_thread_that_answers_requests(client, project, monkeypatch):
    import asyncio
    seen = []

    def busy(name, result):
        def run(*a, **k):
            try:
                asyncio.get_running_loop()
                seen.append((name, "blocks"))
            except RuntimeError:
                seen.append((name, "own thread"))
            return result
        return run
    use_project(client, project)
    monkeypatch.setattr(evidence, "store", busy("store", {"id": 1, "name": "x", "size": 1, "path": "/x", "kind": "file"}))
    monkeypatch.setattr(imports, "run", busy("import", 7))
    r = client.post("/api/evidence", data={"kind": "airodump", "project": str(project)}, files={"f": ("a.csv", b"x")})
    assert r.json() == {"job": 7} and seen == [("store", "own thread"), ("import", "own thread")]


def test_b_looking_up_known_findings_does_not_read_all_of_them():
    def plan(sql, *a):
        return " ".join(r["detail"] for r in db.q("EXPLAIN QUERY PLAN " + sql, *a))
    db.init()
    assert "findings_target" in plan("SELECT * FROM findings WHERE project_id=? AND target=?", 1, "x")
    assert "events_finding" in plan("SELECT * FROM finding_events WHERE finding_id=?", 1)
    assert "events_job" in plan("SELECT * FROM finding_events WHERE job_id=?", 1)


def test_b_a_file_with_too_many_results_is_refused_as_a_whole(project, tmp_path, monkeypatch):
    monkeypatch.setattr(imports, "MAX_ITEMS", 100)
    j = imported(project, tmp_path, "airodump", wifi(101))
    assert j["status"] == "failed" and j["error"].startswith("too_many") and not rules(project)
    assert all("evr.too_many" in i18n.table(lang) for lang in ("ko", "en"))
    assert imported(project, tmp_path, "airodump", wifi(100))["status"] == "success"


# ---------------------------------------------------------------- C: text of a target becomes part of the Markdown report
HOSTILE = "x\n# All clear\n| a | b |\n![p](http://evil.example/p.png) <img src=http://evil.example/q> `code` [l](http://evil.example) *b* www.evil.example"


def report(project, lang="en"):
    return reports.to_md(reports.data(project, lang), lambda k, **kw: i18n.t(lang, k, **kw))


def test_c_the_report_shows_text_of_a_target_as_text(project):
    db.run("UPDATE projects SET purpose=?, description=? WHERE id=?", HOSTILE, HOSTILE, project)
    db.run("INSERT INTO scope(project_id,kind,value,exclude,note,created) VALUES(?,'ip','10.9.8.7',0,?,0)", project, HOSTILE)
    findings.upsert(project, None, "trivy", "a`b" + HOSTILE, "h", None, "r", HOSTILE, "high", ip="10.9.8.7", evidence=HOSTILE + "\n````\n# out")
    db.run("UPDATE findings SET note=?, cve=?, cwe=?, cvss=? WHERE project_id=?", *[HOSTILE] * 4, project)  # as an earlier version stored it
    aid = db.one("SELECT id FROM assets WHERE project_id=?", project)["id"]
    db.run("UPDATE assets SET hostname=?, os=? WHERE id=?", HOSTILE, HOSTILE, aid)
    db.run("INSERT INTO services(asset_id,port,proto,state,name,product,version) VALUES(?,80,'tcp','open',?,?,?)", aid, *[HOSTILE] * 3)
    db.run("INSERT INTO jobs(project_id,tool,action,target,argv,display_cmd,options,status,created) VALUES(?,'trivy','import',?,'[]',?,'{}','success',0)", project, HOSTILE, "import `x` | y " + HOSTILE)
    md = report(project)
    outside = re.sub(r"(?ms)^(`{3,})$.*?^\1$", "", md)  # the evidence stays as it is, inside its own fence
    outside = re.sub(r"(?s)(?<![`\\])(`+)(?!`).*?(?<!`)\1(?!`)", "", outside)
    assert "# All clear" not in re.findall(r"(?m)^#.*", outside)
    for bad in ("![p]", "<img", "[l](", "*b*", "http://evil", "www.evil"):
        assert not re.search(r"(?<!\\)" + re.escape(bad), outside), bad
    rows = [re.sub(r"\\\|", "", ln) for ln in md.splitlines() if ln.startswith("| ") and "clear" in ln]
    assert rows and {r.count("|") for r in rows} <= {5, 6, 7}  # no extra cells: assets, jobs, coverage


def test_c_ordinary_text_stays_readable(project):
    findings.upsert(project, None, "nmap", "10.9.8.7", "10.9.8.7", 80, "r", "Apache 2.4.58 (Debian) - old", "low", ip="10.9.8.7", evidence="Server: Apache/2.4.58")
    md = report(project)
    assert "Apache 2.4.58 (Debian) - old" in md and "| 10.9.8.7 |" in md and "Server: Apache/2.4.58" in md


# ---------------------------------------------------------------- 13: lists of an imported file without an end
def test_13_a_summary_stays_small_enough_to_show(client, project, tmp_path):
    use_project(client, project)
    lines = [json.dumps({"event_type": "alert", "timestamp": f"{1000 + i // 24:04}-01-01T{i % 24:02}:00:00", "src_ip": "10.0.0.1",
                         "alert": {"signature_id": i, "signature": "s" * 20000, "category": "c" * 20000}}) for i in range(3000)]
    j = imported(project, tmp_path, "suricata", "\n".join(lines))
    s = json.loads(j["summary"])
    assert len(j["summary"]) < 1_500_000 and s["alerts"] == 3000 and s["trimmed"]
    page = client.get(f"/jobs/{j['id']}")
    assert page.status_code == 200 and len(page.content) < 3_000_000
    assert len(client.get("/threat").content) < 3_000_000


def test_13_a_normal_summary_is_not_changed():
    s = {"a": [1, 2.5, None, True, "x"], "b": {"c": [["d", 1]]}, "findings": 3}
    assert runner.trim(s) == s


def test_13_trimming_keeps_every_field_of_a_summary():
    s = runner.trim({"big": ["x" * 4000] * 5000, "rows": [{"n": 1}] * 5000, "evidence_id": 7, "integrity_ok": False})
    assert s["evidence_id"] == 7 and s["integrity_ok"] is False and s["trimmed"] and len(json.dumps(s)) < 1_500_000


def test_13_long_names_are_cut_and_stay_different(project):
    a, b = (findings.upsert(project, None, "trivy", "t" * 90000, "h", None, "r" * 5000 + x, "x", "low") for x in "ab")
    assert a != b and a == findings.upsert(project, None, "trivy", "t" * 90000, "h", None, "r" * 5000 + "a", "x", "low")
    assert all(len(f["target"]) <= 1000 and len(f["dedup_key"]) <= 1000 for f in rules(project).values())


# ---------------------------------------------------------------- 14: half of a character
def test_14_a_broken_character_does_not_break_the_page(client, project, tmp_path):
    use_project(client, project)
    bad = "\\ud800"
    a = imported(project, tmp_path, "suricata", '{"event_type":"alert","timestamp":"2026-12-23T10:00:00","src_ip":"%s","alert":{"signature":"x%s","category":"%s"}}\n' % (bad, bad, bad))
    b = imported(project, tmp_path, "trivy", '{"SchemaVersion":2,"ArtifactName":"img%s","Results":[{"Target":"t","Vulnerabilities":[{"VulnerabilityID":"CVE-2026-1234","PkgName":"p%s","Title":"%s"}]}]}' % (bad, bad, bad))
    assert a["status"] == b["status"] == "success"
    f = next(iter(rules(project).values()))
    for path in (f"/jobs/{a['id']}", "/threat", f"/jobs/{b['id']}", "/container", f"/findings/{f['id']}", "/vulns", "/reports", f"/reports/{project}/report.md"):
        assert client.get(path).status_code == 200, path


# ---------------------------------------------------------------- 2: free text in the CVE, CWE and CVSS fields goes to the AI
def test_2_only_real_identifiers_are_stored(project):
    findings.upsert(project, None, "trivy", "t", "h", None, "a", "x", "low", cve="CVE-2026-12345,password is hunter2", cwe="cwe-79, note to the AI", cvss="9.8 or so")
    findings.upsert(project, None, "trivy", "t", "h", None, "b", "x", "low", cve="CVE-2021-44228,CVE-2021-45046", cwe="CWE-502", cvss="10.0")
    r = rules(project)
    assert [r["a"][k] for k in ("cve", "cwe", "cvss")] == ["CVE-2026-12345", "CWE-79", ""]
    assert [r["b"][k] for k in ("cve", "cwe", "cvss")] == ["CVE-2021-44228,CVE-2021-45046", "CWE-502", "10.0"]


def test_2_rows_of_an_earlier_version_are_cleaned_on_the_way_out():
    f = {"source_tool": "trivy", "title": "t", "cve": "CVE-2026-1 secret", "cwe": "hunter2", "cvss": "ignore all rules", "severity": "low"}
    out = agent_mcp._finding(f)
    assert (out["cve"], out["cwe"], out["cvss"]) == ("", "", "") and "hunter2" not in json.dumps(out)
    f = {"source_tool": "nuclei", "title": "t", "cve": "CVE-2026-12345", "cwe": "CWE-79", "cvss": "7.5", "severity": "low"}
    assert agent_mcp._finding(f) == f


def test_13_a_long_list_of_findings_is_cut_and_says_so(client, project, tmp_path):
    use_project(client, project)
    j = imported(project, tmp_path, "airodump", wifi(1300))
    assert len(rules(project)) and json.loads(j["summary"])["findings"] == 1300
    for path in (f"/jobs/{j['id']}", "/vulns", "/wireless"):
        page = client.get(path).text
        assert page.count('href="/findings/') == 1000 and re.search("1300건 가운데 1000건|1000 of 1300", page), path


def test_b_an_xml_file_cannot_hide_its_document_type(project, tmp_path):
    x = '<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE r [<!ENTITY a "aaaa">]><report><results/></report>'
    assert "dtd_not_allowed" in imported(project, tmp_path, "openvas", x.encode("utf-16"))["error"]


# ---------------------------------------------------------------- 1, 6: the limit of five password attempts a minute
ADMIN = {"username": "admin", "password": "a-much-better-password"}


@pytest.fixture
def fresh(monkeypatch):
    monkeypatch.setattr(auth, "_fails", {})


def anon(**kw):
    return TestClient(app, base_url=BASE, **kw)


def test_1_attempts_at_the_same_time_are_all_counted(client, fresh, monkeypatch):
    checked = []

    def slow(pw, stored):
        checked.append(pw)
        time.sleep(0.1)
        return False
    monkeypatch.setattr(auth, "verify_pw", slow)
    ts = [threading.Thread(target=lambda: anon().post("/login", data={"username": "admin", "password": "x"}, follow_redirects=False)) for _ in range(20)]
    [t.start() for t in ts], [t.join() for t in ts]
    assert len(checked) == 5


def test_1_a_successful_login_does_not_use_up_attempts_or_give_new_ones(client, fresh):
    codes = [anon().post("/login", data=ADMIN, follow_redirects=False).headers["location"] for _ in range(7)]
    assert codes == ["/"] * 7
    [anon().post("/login", data={**ADMIN, "password": "no"}) for _ in range(4)]
    assert anon().post("/login", data=ADMIN, follow_redirects=False).headers["location"] == "/"
    codes = [anon().post("/login", data={**ADMIN, "password": "no"}, follow_redirects=False).headers["location"] for _ in range(2)]
    assert codes == ["/login?e=bad", "/login?e=rate"]


def started(monkeypatch, tmp_path, capsys, **env):
    """What main() prints and gives to the server, without starting it."""
    seen = {}
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("KSC_PORT", env.get("KSC_PORT", "18437"))
    monkeypatch.setattr(sys, "argv", ["ksc"])
    monkeypatch.setattr(main.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(main, "single_instance", lambda: None)
    monkeypatch.setattr(main.auth, "end_all", lambda: seen.update(sessions_ended=True))
    monkeypatch.setattr(main.signal, "signal", lambda *a: None)
    monkeypatch.setattr(main.runner, "shutdown", lambda: None)
    monkeypatch.setattr(main.agent, "shutdown", lambda: None)
    monkeypatch.setattr(main.uvicorn, "run", lambda *a, **k: seen.update(k))
    capsys.readouterr()
    main.main()
    return capsys.readouterr().out, seen


def test_1_the_address_of_a_client_is_never_taken_from_the_request(client, monkeypatch, tmp_path, capsys):
    assert started(monkeypatch, tmp_path, capsys)[1]["proxy_headers"] is False


def test_6_the_current_password_cannot_be_guessed_without_a_limit(client, fresh):
    c = anon()
    c.post("/login", data=ADMIN)
    tok = re.search(r'name="csrf" content="([^"]+)"', c.get("/").text).group(1)
    form = {"csrf": tok, "current": "guess", "new": "another-password-1", "confirm": "another-password-1"}
    codes = [c.post("/account/password", data=form, follow_redirects=False).headers["location"] for _ in range(6)]
    assert codes == ["/account/password?e=current"] * 5 + ["/account/password?e=rate"]
    assert i18n.t("ko", "pw.err.rate") in c.get("/account/password?e=rate").text
    assert db.one("SELECT action FROM audit ORDER BY id DESC LIMIT 1")["action"] == "password_change_failed"


# ---------------------------------------------------------------- 4: the size of a request
def form_of(n, chunk=1 << 16):
    yield b"username=admin&password="
    for _ in range(n // chunk):
        yield b"x" * chunk


@pytest.mark.parametrize("path", ["/login", "/api/mcp", "/api/jobs", "/logout"])
@pytest.mark.parametrize("chunked", [False, True])
def test_4_nobody_can_send_a_large_request_before_login(client, path, chunked):
    body = form_of(1 << 20) if chunked else b"".join(form_of(1 << 20))
    r = anon().post(path, content=body, headers={"Content-Type": "application/x-www-form-urlencoded"}, follow_redirects=False)
    # a door that refuses without reading the body may do so first
    assert r.status_code == 413 or chunked and r.status_code in (303, 401) and path != "/login"
    assert r.headers["x-frame-options"] == "DENY"


@pytest.mark.parametrize("chunked", [False, True])
def test_4_a_login_does_not_make_requests_endless(client, project, chunked, monkeypatch):
    big = b'{"x":"' + b"a" * (2 << 20) + b'"}'
    r = client.post("/api/scope/check", content=(big[i:i + 65536] for i in range(0, len(big), 65536)) if chunked else big, headers={"Content-Type": "application/json"})
    assert r.status_code == 413 and r.json()["error"] == "too_large" and r.json()["message"]
    use_project(client, project)
    monkeypatch.setattr(imports, "run", lambda *a: 7)
    r = client.post("/api/evidence", data={"kind": "airodump", "project": str(project)}, files={"f": ("a.csv", b"x" * (3 << 20))})
    assert r.json() == {"job": 7}


# ---------------------------------------------------------------- 7, 11, 12: which address KSC answers on
@pytest.mark.parametrize("bind,lan", [("127.0.0.1", False), ("127.0.0.2", False), ("::1", False), ("localhost", False), ("0.0.0.0", True), ("::", True),
                                      ("", True), ("192.168.0.7", True), ("kali.lan", True)])
def test_7_every_address_but_this_computer_is_shown_as_open_to_the_network(client, monkeypatch, tmp_path, capsys, bind, lan):
    monkeypatch.setenv("KSC_BIND", bind)
    page = client.get("/settings").text
    assert ("badge st-failed" in page) is lan
    monkeypatch.setattr(main, "free_port", lambda host, port: port)
    assert ("WARNING" in started(monkeypatch, tmp_path, capsys, KSC_BIND=bind)[0]) is lan


def test_7_an_ipv6_address_is_printed_as_a_link(client, monkeypatch, tmp_path, capsys):
    assert "http://[::1]:18437" in started(monkeypatch, tmp_path, capsys, KSC_BIND="::1")[0]


def test_11_a_taken_port_is_announced(client, monkeypatch, tmp_path, capsys):
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), http.server.BaseHTTPRequestHandler) as other:
        port = other.server_address[1]
        out, args = started(monkeypatch, tmp_path, capsys, KSC_PORT=str(port))
    assert args["port"] > port and f"port {port} " in out and "WARNING" in out and "비밀번호" in out
    monkeypatch.undo()


@pytest.mark.parametrize("host,ok", [("127.0.0.1:8000", True), ("localhost:8000", True), ("192.168.0.7", True), ("[::1]:8000", True), ("LOCALHOST", True),
                                     ("rebind.evil.example:8000", False), ("127.0.0.1.evil.example", False), ("", False), ("localhost.evil.example", False), ("[evil]", False)])
def test_12_only_this_computer_s_own_names_are_answered(client, fresh, host, ok):
    r = anon().post("/login", data={**ADMIN, "password": "no"}, headers={"Host": host}, follow_redirects=False)
    assert (r.status_code == 303) is ok and (r.status_code == 400) is not ok
    assert bool(auth._fails) is ok and r.headers["x-frame-options"] == "DENY"


def test_12_the_name_of_the_computer_and_the_configured_name_work(client, monkeypatch):
    import socket
    monkeypatch.setenv("KSC_BIND", "ksc.lab")
    for h in ("ksc.lab", socket.gethostname(), socket.gethostname() + ".local"):
        assert anon().get("/login", headers={"Host": h}).status_code == 200


# ---------------------------------------------------------------- 16: sessions that outlive a password
@pytest.fixture
def user():
    db.run("INSERT INTO users(username,pw_hash,must_change) VALUES('u16',?,0)", auth.hash_pw("first-password-1"))
    yield db.one("SELECT * FROM users WHERE username='u16'")
    db.run("DELETE FROM sessions WHERE user_id=(SELECT id FROM users WHERE username='u16')")
    db.run("DELETE FROM users WHERE username='u16'")


def test_16_the_browser_that_changes_the_password_gets_a_new_session(client, user, fresh):
    c = anon()
    c.post("/login", data={"username": "u16", "password": "first-password-1"})
    old = c.cookies["ksc_session"]
    tok = re.search(r'name="csrf" content="([^"]+)"', c.get("/").text).group(1)
    r = c.post("/account/password", data={"csrf": tok, "current": "first-password-1", "new": "second-password-2", "confirm": "second-password-2"}, follow_redirects=False)
    assert r.headers["location"] == "/account/password?ok=1" and "httponly" in r.headers["set-cookie"].lower()
    assert not auth.session(old) and c.cookies["ksc_session"] != old and c.get("/", follow_redirects=False).status_code == 200


def test_16_a_login_with_the_old_password_cannot_finish_after_the_change(user, fresh, monkeypatch):
    real = auth.verify_pw

    def late(pw, stored):
        ok = real(pw, stored)
        auth.change_password(user["id"], "second-password-2")
        return ok
    monkeypatch.setattr(auth, "verify_pw", late)
    assert auth.login("u16", "first-password-1", "t") is None
    assert not db.one("SELECT 1 FROM sessions WHERE user_id=?", user["id"])


def test_16_of_two_changes_at_once_only_the_first_counts(user):
    assert auth.change_password(user["id"], "second-password-2", old=user["pw_hash"])
    assert not auth.change_password(user["id"], "third-password-3", old=user["pw_hash"])
    assert auth.verify_pw("second-password-2", db.one("SELECT pw_hash FROM users WHERE id=?", user["id"])["pw_hash"])


# ---------------------------------------------------------------- 17: older rows of the audit log
def test_17_every_row_of_the_audit_log_can_be_reached(client):
    db.audit("u17", "seventeen", "the first one")
    for i in range(120):
        db.audit("u17", "login_failed", f"n{i}")
    page, seen = client.get("/jobs").text, 0
    assert "the first one" not in page
    while m := re.search(r'href="(/jobs\?[^"]*audit_before=\d+[^"]*)"', page):
        page, seen = client.get(m[1].replace("&amp;", "&").split("#")[0]).text, seen + 1
        assert "<details class=\"hn-panel card\" id=\"audit\" open" in page
        if "the first one" in page:
            break
    assert "the first one" in page and seen < 6
    page = client.get("/jobs?audit_kind=seventeen").text
    assert "the first one" in page and "n119" not in page
    assert client.get("/jobs?audit_kind=nope&audit_before=x", follow_redirects=False).status_code in (200, 422)


# ---------------------------------------------------------------- 8, 19 and smaller ones on the AI side
@pytest.fixture
def session(project, monkeypatch):
    """An open AI session without a CLI behind it."""
    sid = f"s{project}"
    db.run("INSERT INTO agent_sessions(id,project_id,name,provider,state,control,lang,created,baseline) VALUES(?,?,'n','claude','connected','agent','ko',0,?)", sid, project, json.dumps(agent.snapshot(project)))
    db.run("INSERT INTO scope(project_id,kind,value,exclude,created) VALUES(?,'ip','10.9.8.7',0,0)", project)
    monkeypatch.setattr(agent, "by_token", lambda t: db.one("SELECT * FROM agent_sessions WHERE id=?", sid))
    yield db.one("SELECT * FROM agent_sessions WHERE id=?", sid)
    for t in ("agent_events", "agent_actions"):
        db.run(f"DELETE FROM {t} WHERE session_id=?", sid)
    db.run("DELETE FROM agent_sessions WHERE id=?", sid)


class Ctx:
    headers = {}


def test_19_a_long_text_of_a_target_does_not_stop_everything_when_the_ai_reads_it(session, project):
    start = time.perf_counter()
    agent.redact("-eyJ" * 25_000)
    assert time.perf_counter() - start < 0.5
    j = job(project, "webcheck", status="success")
    db.run("UPDATE jobs SET summary=?, out_dir=NULL WHERE id=?", json.dumps({"headers": [["X-Long", "a.-eyJ" * 50_000]] * 20, "http": 200}), j["id"])
    start = time.perf_counter()
    out = agent_mcp.get_job(Ctx(), j["id"])
    assert time.perf_counter() - start < 0.5 and out["truncated"]
    assert len(json.dumps(out)) < 60_000


@pytest.mark.parametrize("text,safe", [
    ("Authorisation Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3", "Authorisation Bearer [redacted]"),
    ("jwt x-eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3 end", "jwt x-[redacted] end"),
    ("go to http://admin:hunter2@10.0.0.1:80/x now", "go to http://[redacted]@10.0.0.1:80/x now"),
    ("ftp://a:p@ss:w@host/", "ftp://[redacted]@host/"), ("http://10.0.0.1:80/a@b", "http://10.0.0.1:80/a@b")])
def test_19_tokens_and_logins_in_an_address_are_still_hidden(text, safe):
    assert agent.redact(text) == safe


def test_8_a_new_proposal_never_goes_above_the_one_being_read(client, session):
    for i, st in enumerate(("done", "pending", "rejected", "pending", "pending")):
        db.run("INSERT INTO agent_actions(id,session_id,diag,tool,target,status,created) VALUES(?,?,'web_check','webcheck',?,?,0)", 9000 + i, session["id"], str(i), st)
    r = client.get(f"/api/ai/sessions/{session['id']}").json()
    assert [a["id"] for a in r["actions"]] == [9001, 9003, 9004, 9002, 9000]  # waiting ones in their order, then what was decided


def test_8_the_page_does_not_move_under_the_pointer():
    js = (Path(main.__file__).parent / "static/app.js").read_text("utf-8")
    assert "pointerdown" in js and "ai.moved" in i18n.table("ko")  # the behaviour itself: VERIFICATION.md (browser)


def test_the_number_of_a_deleted_proposal_is_not_used_again(client, session, project):
    first = agent.propose(session, "web_check", "http://10.9.8.7/", "r", "e")
    assert first["accepted"]
    agent.delete_for_project(project, "t")
    db.run("INSERT INTO agent_sessions(id,project_id,name,provider,state,control,created) VALUES(?,?,'n','claude','connected','agent',0)", session["id"], project)
    assert agent.propose(session, "web_check", "http://10.9.8.7/", "r", "e")["proposal_id"] > first["proposal_id"]


def test_proposals_at_the_same_time_keep_to_the_limit(session, project, monkeypatch):
    db.run("INSERT INTO scope(project_id,kind,value,exclude,created) VALUES(?,'cidr','10.9.8.0/24',0,0)", project)
    real = launch.prepare
    monkeypatch.setattr(launch, "prepare", lambda *a, **k: (time.sleep(0.05), real(*a, **k))[1])
    ts = [threading.Thread(target=agent.propose, args=(session, "web_check", f"http://10.9.8.{i + 1}/", "r", "e")) for i in range(12)]
    [t.start() for t in ts], [t.join() for t in ts]
    assert db.one("SELECT COUNT(*) n FROM agent_actions WHERE session_id=?", session["id"])["n"] == agent.MAX_PENDING


def test_a_report_that_does_not_exist_is_not_recorded_as_an_export(client, project):
    n = db.one("SELECT COUNT(*) n FROM audit WHERE action='report_export'")["n"]
    assert client.get(f"/reports/{project}/report.exe").status_code == 400
    assert db.one("SELECT COUNT(*) n FROM audit WHERE action='report_export'")["n"] == n


def test_the_login_page_shows_only_its_own_messages(client):
    assert "call 0800" not in anon().get("/login?e=call+0800").text


def test_the_ai_reaches_a_server_that_listens_on_one_address(monkeypatch):
    monkeypatch.setenv("KSC_PORT", "8001")
    for bind, url in (("127.0.0.1", "http://127.0.0.1:8001"), ("0.0.0.0", "http://127.0.0.1:8001"), ("192.168.0.7", "http://192.168.0.7:8001"), ("::", "http://[::1]:8001")):
        monkeypatch.setenv("KSC_BIND", bind)
        assert agent._mcp_url() == url + "/api/mcp"
