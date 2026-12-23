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
