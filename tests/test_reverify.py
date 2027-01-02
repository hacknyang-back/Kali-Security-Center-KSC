"""Re-verification reliability (D1, D2): only a run that really finished AND checked the same thing may turn
'resolved' into 'reverified'. The "tool could not check" cases below are output captured from the real tools
(nuclei 3.11.1, nikto 2.6.1, sslscan 2.1.5) against a closed port / plain HTTP port on 127.0.0.1."""
import json
import time
from pathlib import Path

import pytest

from conftest import use_project
from ksc import db, findings, imports, runner, webtools

FIX = Path(__file__).parent / "fixtures" / "web"
URL = "http://127.0.0.1:8099/"
TLS = "https://127.0.0.1:8443/"
HIT = {"template-id": "exposed-env", "ip": "127.0.0.1", "matched-at": URL + ".env", "template-path": "x/exposed-env.yaml",
       "info": {"name": "Exposed .env", "severity": "high", "tags": ["exposure"]}}
STATS = '{"errors":"%d","hosts":"1","matched":"0","percent":"100","requests":"%d","templates":"4","total":"4"}\n'
NUCLEI_OK = "[INF] Scan completed in 265ms. No results found.\n" + STATS % (0, 4)
NUCLEI_DEAD = ('[INF] Skipped 127.0.0.1:8099 from target list as found unresponsive permanently: cause="port closed or filtered"\n'
               "[INF] Scan completed in 256ms. No results found.\n" + STATS % (4, 4))
NIKTO_OK = "+ 4347 requests: 3 errors and 8 items reported on the remote host\n+ 1 host(s) tested\n"
NIKTO_CUT = "+ ERROR: Host maximum execution time of 300 seconds reached\n+ Scan terminated: 3 errors and 6 items reported on the remote host\n"


def nikto_json(*vulns):
    return json.dumps([{"host": "127.0.0.1", "ip": "127.0.0.1", "port": 8099, "vulnerabilities": list(vulns)}])


NIKTO_VULN = {"id": "001", "method": "GET", "msg": "Directory indexing found.", "url": "/files/", "references": ""}
NIKTO_FAIL = {"id": "FAIL", "method": "GET", "msg": "Unable to connect to 127.0.0.1:8099.", "url": "/", "references": ""}


def run(pid, tool, url, opts=None, files=None, status="success", code=0, src=None, action="url", argv="[]", control=True):
    """Store a job row and hand the tool's output to its parser the way the runner does."""
    o = {**{s["name"]: s["default"] for s in webtools.TOOLS[tool].OPTIONS}, "_ip": "127.0.0.1", **(opts or {})} if tool in webtools.TOOLS else {}
    jid = db.run("INSERT INTO jobs(project_id,tool,action,target,argv,options,status,created) VALUES(?,?,?,?,?,?,'running',?)",
                 pid, tool, action, url, argv, json.dumps(o), time.time())
    out = src or db.DATA_DIR / "jobs" / f"rv{jid}"
    out.mkdir(parents=True, exist_ok=True)
    for name, text in (files or {}).items():
        (out / name).write_text(text)
    parser = webtools.TOOLS[tool].parse if tool in webtools.TOOLS else imports.LYNIS.parse
    summary = parser({**db.one("SELECT * FROM jobs WHERE id=?", jid), "status": status, "exit_code": code}, out)
    db.run("UPDATE jobs SET status=?, summary=? WHERE id=?", status, json.dumps(summary), jid)
    if control and summary.get("control_pending"):
        # Existing scope tests assume a functioning site. Supply the independent control explicitly.
        webtools.confirm_service(pid, jid, 200, "lesson ready", "lesson ready", "teacher")
    return jid, summary


def nuclei(pid, hits=(), url=URL, opts=None, out=NUCLEI_OK, **kw):
    return run(pid, "nuclei", url, opts, {"nuclei.jsonl": "".join(json.dumps(h) + "\n" for h in hits), "output.txt": out}, **kw)


def _wait(jid):
    for _ in range(100):
        j = db.one("SELECT * FROM jobs WHERE id=?", jid)
        if j["status"] not in ("queued", "running"):
            return j
        time.sleep(0.1)
    raise AssertionError("job did not finish")


def only(pid, **where):
    sql = "".join(f" AND {k}=?" for k in where)
    return db.one("SELECT * FROM findings WHERE project_id=?" + sql, pid, *where.values())


def kinds(fid):
    return [e["kind"] for e in db.q("SELECT kind FROM finding_events WHERE finding_id=? ORDER BY id", fid)]


@pytest.fixture
def fixed(project):
    """A nuclei finding (quick profile) that someone marked as resolved."""
    nuclei(project, [HIT])
    f = only(project)
    findings.set_status(f["id"], "resolved", "removed", "admin")
    return project, f["id"]


# ---------------------------------------------------------------- D1: the re-check did not really happen
def test_nuclei_without_result_file_keeps_resolved(fixed):
    pid, fid = fixed
    run(pid, "nuclei", URL, files={"output.txt": "[FTL] Could not run nuclei"}, status="failed", code=1)
    assert only(pid)["status"] == "resolved" and "reverified" not in kinds(fid)


def test_nuclei_failed_with_empty_result_file_keeps_resolved(fixed):
    """Real nuclei creates an empty nuclei.jsonl even when it exits 1 (no templates installed)."""
    pid, fid = fixed
    nuclei(pid, status="failed", code=1, out="[FTL] Could not run nuclei: no templates provided for scan\n")
    assert only(pid)["status"] == "resolved" and "reverified" not in kinds(fid) and "not_detected" not in kinds(fid)


def test_nuclei_exit_0_on_dead_target_keeps_resolved(fixed):
    pid, fid = fixed
    _, s = nuclei(pid, out=NUCLEI_DEAD)
    assert only(pid)["status"] == "resolved" and s["error"] == "no_response"


def test_nuclei_without_statistics_is_not_proof(fixed):
    pid, _ = fixed
    _, s = nuclei(pid, out="")
    assert only(pid)["status"] == "resolved" and s["incomplete"]


@pytest.mark.parametrize("files,kw,key", [
    ({"nikto.json": nikto_json(NIKTO_FAIL), "output.txt": "+ [FAIL] Unable to connect\n"}, {}, "error"),
    ({"nikto.json": nikto_json(), "output.txt": NIKTO_CUT}, {}, "incomplete"),
    ({"nikto.json": nikto_json(), "output.txt": NIKTO_OK}, {"status": "failed", "code": 1}, "incomplete"),
    ({"nikto.json": "[]", "output.txt": "+ 0 host(s) tested\n"}, {}, "error"),
])
def test_nikto_that_did_not_finish_keeps_resolved(project, files, kw, key):
    run(project, "nikto", URL, files={"nikto.json": nikto_json(NIKTO_VULN), "output.txt": NIKTO_OK})
    findings.set_status(only(project)["id"], "resolved", "", "admin")
    _, s = run(project, "nikto", URL, files=files, **kw)
    assert s.get(key) and db.one("SELECT COUNT(*) n FROM findings WHERE project_id=?", project)["n"] == 1  # "cannot connect" is no finding
    assert only(project)["status"] == "resolved"


@pytest.mark.parametrize("xml", [
    '<document><error><![CDATA[Could not open a connection]]></error></document>',
    '<document><ssltest host="127.0.0.1" port="8443"><protocol type="tls" version="1.2" enabled="0" /><certificates></certificates></ssltest></document>'])
def test_sslscan_without_a_tls_answer_keeps_resolved(project, xml):
    run(project, "sslscan", TLS, src=FIX / "sslscan")
    f = only(project, rule_id="tls-self-signed")
    findings.set_status(f["id"], "resolved", "", "admin")
    _, s = run(project, "sslscan", TLS, files={"sslscan.xml": xml})
    assert s["error"] and only(project, rule_id="tls-self-signed")["status"] == "resolved"


def test_runner_marks_a_run_without_results_failed_and_records_not_verified(fixed):
    """End to end through the job engine: exit code 0 with "cannot connect" is a failed check, and the timeline says so."""
    pid, fid = fixed
    script = f"touch nuclei.jsonl; cat <<'X'\n{NUCLEI_DEAD}\nX\n"
    jid = runner.submit(pid, "nuclei", "url", URL, ["sh", "-c", script], {"profile": "quick", "info": True, "_ip": "127.0.0.1"})
    j = _wait(jid)
    assert j["status"] == "failed" and j["error"] == "no_response"
    assert only(pid)["status"] == "resolved"
    e = db.one("SELECT * FROM finding_events WHERE finding_id=? ORDER BY id DESC LIMIT 1", fid)
    assert (e["kind"], e["job_id"], e["detail"]) == ("not_verified", jid, "no_response")


def test_unreadable_result_is_a_failed_check(fixed):
    """A parser crash used to leave the job 'success' with no findings."""
    pid, fid = fixed
    job = _wait(runner.submit(pid, "nuclei", "url", URL, ["sh", "-c", "echo '[1]' > nuclei.jsonl"], {"profile": "quick", "info": True}))
    assert job["status"] == "failed" and job["error"].startswith("parse_error")
    assert kinds(fid)[-1] == "not_verified" and only(pid)["status"] == "resolved"


def test_hold_touches_only_resolved_findings_of_the_same_tool_and_origin(fixed):
    pid, fid = fixed
    nuclei(pid, [{**HIT, "template-id": "other"}, HIT])  # an open finding next to it
    findings.set_status(fid, "resolved", "", "admin")
    open_id = only(pid, rule_id="other")["id"]
    before = len(kinds(open_id))
    for tool, url in (("nikto", URL), ("nuclei", "http://127.0.0.1:9999/"), ("nmap", "127.0.0.1")):
        findings.hold({"id": 1, "project_id": pid, "tool": tool, "target": url}, "failed")
    assert "not_verified" not in kinds(fid)
    findings.hold({"id": 1, "project_id": pid, "tool": "nuclei", "target": URL}, "failed")
    assert kinds(fid)[-1] == "not_verified" and len(kinds(open_id)) == before


def test_whatweb_exit_0_on_dead_target_is_an_error(project):
    """whatweb 0.6 prints "ERROR Opening" and still exits 0 with an empty JSON list."""
    _, s = run(project, "whatweb", URL, files={"whatweb.json": "[\n]\n", "output.txt": "ERROR Opening: http://127.0.0.1:8099/ - Connection refused\n"})
    assert s["error"] == "no_response"


# ---------------------------------------------------------------- D2: the re-check looked at something else
def test_other_nuclei_profile_does_not_verify(fixed):
    pid, fid = fixed
    nuclei(pid, opts={"profile": "cve"})
    assert only(pid)["status"] == "resolved" and kinds(fid)[-1] == "not_detected"
    assert db.one("SELECT detail FROM finding_events WHERE finding_id=? ORDER BY id DESC LIMIT 1", fid)["detail"] == "scope_differs"


def test_narrower_severity_filter_does_not_verify(fixed):
    pid, _ = fixed
    nuclei(pid, opts={"info": False})
    assert only(pid)["status"] == "resolved"


@pytest.mark.parametrize("opts", [{}, {"profile": "full"}])
def test_same_or_wider_scope_verifies(fixed, opts):
    pid, fid = fixed
    nuclei(pid, opts=opts)
    assert only(pid)["status"] == "reverified" and kinds(fid)[-1] == "reverified"


def test_reappearing_finding_regresses(fixed):
    pid, fid = fixed
    nuclei(pid, [HIT])
    assert only(pid)["status"] == "needs_review" and kinds(fid)[-2:] == ["regressed", "seen"]


def test_other_path_does_not_verify_until_the_original_path_is_rechecked(fixed):
    pid, _ = fixed
    nuclei(pid, url=URL + "app/")
    assert only(pid)["status"] == "resolved"
    nuclei(pid, url=URL)
    assert only(pid)["status"] == "reverified"


def test_finding_seen_on_two_paths_needs_both(project):
    nuclei(project, [HIT])
    nuclei(project, [HIT], url=URL + "app/")
    findings.set_status(only(project)["id"], "resolved", "", "admin")
    nuclei(project)
    assert only(project)["status"] == "resolved"
    nuclei(project, url=URL + "app/")
    assert only(project)["status"] == "reverified"


def test_failed_clean_run_on_the_other_path_does_not_count(project):
    """Before this fix a failed run could leave a 'not_detected' event; such old events are no proof."""
    nuclei(project, [HIT])
    nuclei(project, [HIT], url=URL + "app/")
    fid = only(project)["id"]
    bad = db.run("INSERT INTO jobs(project_id,tool,action,target,argv,options,status,created) VALUES(?,'nuclei','url',?,'[]',?,'failed',1)",
                 project, URL + "app/", json.dumps({"profile": "quick", "info": True}))
    findings.event(fid, "not_detected", bad, "nuclei did not report it in this run")
    findings.set_status(fid, "resolved", "", "admin")
    nuclei(project)
    assert only(project)["status"] == "resolved"


def test_unknown_original_run_does_not_verify(fixed):
    """Old data: without the original job row KSC cannot tell what had been checked."""
    pid, _ = fixed
    db.run("UPDATE finding_events SET job_id=987654321 WHERE kind='created' AND finding_id=?", only(pid)["id"])
    nuclei(pid)
    assert only(pid)["status"] == "resolved"


def test_nikto_finished_run_verifies(project):
    run(project, "nikto", URL, files={"nikto.json": nikto_json(NIKTO_VULN), "output.txt": NIKTO_OK})
    findings.set_status(only(project)["id"], "resolved", "", "admin")
    run(project, "nikto", URL, {"maxtime": "5m"}, {"nikto.json": nikto_json(), "output.txt": NIKTO_OK})  # finished inside its limit
    assert only(project)["status"] == "reverified"


# ---------------------------------------------------------------- webcheck: which rules did this response allow to check?
def web(pid, status_line, headers="", body="", url=URL, opts=None, code=0, redirect=None):
    n = int(status_line.split()[0])
    meta = json.dumps({"certs": "", "http_code": n, "redirect_url": redirect, "ssl_verify_result": 0})
    return run(pid, "webcheck", url, opts, {"headers.txt": f"HTTP/1.1 {status_line}\r\n{headers}\r\n", "body.bin": body, "output.txt": meta + "\n"},
               status="success" if code == 0 else "failed", code=code)


SAFE = "Content-Security-Policy: frame-ancestors 'none'\r\nX-Content-Type-Options: nosniff\r\n"
LISTING = "<title>Index of /</title>"


def test_webcheck_error_page_does_not_verify_cookie_fix(project):
    web(project, "200 OK", SAFE + "Set-Cookie: s=1234567; SameSite=Lax\r\n")
    findings.set_status(only(project, rule_id="cookie-httponly")["id"], "resolved", "", "admin")
    web(project, "502 Bad Gateway", SAFE)
    assert only(project, rule_id="cookie-httponly")["status"] == "resolved"
    web(project, "200 OK", SAFE + "Set-Cookie: s=1234567; SameSite=Lax; HttpOnly\r\n")
    assert only(project, rule_id="cookie-httponly")["status"] == "reverified"


def test_webcheck_redirect_to_https_verifies_plain_http_only(project):
    web(project, "200 OK")
    for r in ("http-plain", "hdr-csp"):
        findings.set_status(only(project, rule_id=r)["id"], "resolved", "", "admin")
    web(project, "301 Moved Permanently", redirect="https://127.0.0.1:8099/")
    assert only(project, rule_id="http-plain")["status"] == "reverified"
    assert only(project, rule_id="hdr-csp")["status"] == "resolved"  # not looked at on a redirect


def test_webcheck_head_or_cut_body_does_not_verify_directory_listing(project):
    web(project, "200 OK", SAFE, LISTING)
    findings.set_status(only(project, rule_id="dir-listing")["id"], "resolved", "", "admin")
    web(project, "200 OK", SAFE, opts={"method": "HEAD"})
    assert only(project, rule_id="dir-listing")["status"] == "resolved"
    web(project, "200 OK", SAFE, code=28)  # timed out while reading the body
    assert only(project, rule_id="dir-listing")["status"] == "resolved"
    web(project, "200 OK", SAFE, "<title>home</title>")
    assert only(project, rule_id="dir-listing")["status"] == "reverified"


# ---------------------------------------------------------------- imports and the local Lynis audit
ITEM = dict(target="img", host_key="img", port=None, title="x", severity="low")


def test_import_cannot_tell_its_scope_so_it_never_verifies(project):
    """A report file does not say which scanners/filters produced it: 'not in this file' is not 'fixed'."""
    imports.store(project, 1, "trivy", [{**ITEM, "rule_id": "a"}, {**ITEM, "rule_id": "b"}])
    f = only(project, rule_id="a")
    findings.set_status(f["id"], "resolved", "", "admin")
    imports.store(project, 2, "trivy", [{**ITEM, "rule_id": "b"}])
    assert only(project, rule_id="a")["status"] == "resolved" and kinds(f["id"])[-1] == "not_detected"


REPORT = "hostname=h1\nlynis_tests_done=200\nsuggestion[]=AUTH-1|keep|-|-|\n"


def lynis(pid, extra="", done=True, **kw):
    return run(pid, "lynis", "localhost", action="audit", argv=json.dumps(imports.LYNIS.build()[0]),
               files={"lynis-report.dat": REPORT + extra + ("finish=true\n" if done else "")}, **kw)


def test_local_lynis_verifies_only_when_the_audit_finished(project):
    lynis(project, "warning[]=SSH-1|root login|-|-|\n")
    sql = "SELECT * FROM findings WHERE project_id=? AND rule_id LIKE 'lynis-SSH-1%'"
    findings.set_status(db.one(sql, project)["id"], "resolved", "", "admin")
    _, s = lynis(project, done=False)
    assert s["incomplete"] and db.one(sql, project)["status"] == "resolved"
    lynis(project)
    assert db.one(sql, project)["status"] == "reverified"


# ---------------------------------------------------------------- the new event is readable everywhere
@pytest.mark.parametrize("lang", ["ko", "en"])
def test_hold_reasons_are_explained_on_screen_and_in_reports(client, fixed, lang):
    from ksc import i18n, reports
    pid, fid = fixed
    findings.hold({"id": 1, "project_id": pid, "tool": "nuclei", "target": URL}, "no_response")
    nuclei(pid, opts={"profile": "cve"})
    client.cookies.set("lang", lang)
    use_project(client, pid)
    t = lambda k, **kw: i18n.t(lang, k, **kw)
    assert t("ev.not_verified") != "ev.not_verified"
    html = client.get(f"/findings/{fid}").text
    rep = client.get(f"/reports/{pid}/report.html").text
    md = reports.to_md(reports.data(pid, lang), t)
    for text in (html, rep, md):
        assert t("ev.not_verified") in text and t("evr.no_response") in text and t("evr.scope_differs") in text
    assert t("ev.not_verified") in client.get("/remediation").text
    last = db.one("SELECT MAX(id) n FROM jobs WHERE project_id=?", pid)["n"]
    assert t("evr.scope_differs") in client.get(f"/jobs/{last}").text


def test_run_without_redirects_does_not_verify_a_run_that_followed_them(project):
    old, new = '["nuclei","-u","x"]', '["nuclei","-u","x","-dr"]'
    nuclei(project, [HIT], argv=old)
    fid = only(project)["id"]
    findings.set_status(fid, "resolved", "removed", "admin")
    nuclei(project, argv=new)
    assert only(project)["status"] == "resolved" and kinds(fid)[-1] == "not_detected"
    nuclei(project, [HIT], argv=new)  # found again by the new form: from now on the two runs are comparable
    findings.set_status(fid, "resolved", "removed", "admin")
    nuclei(project, argv=new)
    assert only(project)["status"] == "reverified"


@pytest.mark.parametrize("errors,requests,status", [(50, 100, "resolved"), (11, 100, "resolved"), (10, 100, "reverified"), (0, 100, "reverified")])
def test_mostly_failed_nuclei_run_is_not_proof(fixed, errors, requests, status):
    pid, fid = fixed
    _, s = nuclei(pid, out="[INF] Scan completed\n" + STATS % (errors, requests))
    assert only(pid)["status"] == status and (s["requests"], s["errors"]) == (requests, errors)


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_nikto_with_a_fixed_host_header_does_not_verify_a_run_without_it(project, scheme):
    """The fixed header takes the place of the one some nikto checks send, and over HTTPS the name is not in TLS."""
    url = f"{scheme}://web.lab.test/"
    old, new = ["nikto", "-h", url], ["nikto", "-h", f"{scheme}://10.7.7.5/", "-Add-header", "Host: web.lab.test"]
    clean = {"nikto.json": nikto_json(), "output.txt": NIKTO_OK}
    run(project, "nikto", url, files={"nikto.json": nikto_json(NIKTO_VULN), "output.txt": NIKTO_OK}, argv=json.dumps(old))
    findings.set_status(only(project)["id"], "resolved", "x", "admin")
    run(project, "nikto", url, files=clean, argv=json.dumps(new))
    assert only(project)["status"] == "resolved"
    run(project, "nikto", url, files={"nikto.json": nikto_json(NIKTO_VULN), "output.txt": NIKTO_OK}, argv=json.dumps(new))
    findings.set_status(only(project)["id"], "resolved", "x", "admin")
    run(project, "nikto", url, files=clean, argv=json.dumps(new))
    assert only(project)["status"] == "reverified"


@pytest.mark.parametrize("nid,named,status", [("007306", True, "resolved"), ("007644", True, "resolved"), ("007306", False, "reverified"), ("007352", True, "reverified")])
def test_nikto_checks_sent_with_two_host_headers_are_never_verified_by_a_named_run(project, nid, named, status):
    """Measured with nikto 2.6.1: which of the two comes first is random, so an answer without the problem is no proof."""
    url = "http://web.lab.test/"
    leak = {**NIKTO_VULN, "id": nid, "msg": "Site reflects arbitrary CORS Origin headers without validation."}
    argv = json.dumps(["nikto", "-h", "http://10.7.7.5/", *(["-Add-header", "Host: web.lab.test"] if named else [])])
    run(project, "nikto", url, files={"nikto.json": nikto_json(leak), "output.txt": NIKTO_OK}, argv=argv)
    findings.set_status(only(project)["id"], "resolved", "x", "admin")
    run(project, "nikto", url, files={"nikto.json": nikto_json(), "output.txt": NIKTO_OK}, argv=argv)
    assert only(project)["status"] == status


@pytest.mark.parametrize("before,after,status", [("4", "4", "reverified"), ("4", "9", "reverified"), ("4", "3", "resolved"), (None, "4", "resolved"), ("4", None, "resolved")])
def test_nuclei_with_fewer_templates_is_not_proof(project, before, after, status):
    def out(n):
        return "[INF] Scan completed\n" + (STATS % (0, 40)).replace('"templates":"4",', f'"templates":"{n}",' if n else "")
    nuclei(project, [HIT], out=out(before))
    findings.set_status(only(project)["id"], "resolved", "removed", "admin")
    nuclei(project, out=out(after))
    assert only(project)["status"] == status


def test_nuclei_without_some_template_types_does_not_verify_a_run_with_all_of_them(project):
    nuclei(project, [HIT], argv='["nuclei","-u","x","-dr"]')
    findings.set_status(only(project)["id"], "resolved", "removed", "admin")
    nuclei(project, argv='["nuclei","-u","x","-ept","tcp,javascript","-dr"]')
    assert only(project)["status"] == "resolved"


@pytest.mark.parametrize("skipped,status", [("127.0.0.1:5814", "reverified"), ("127.0.0.1:8099", "resolved"), ("127.0.0.1", "resolved"), ("[::1]:5814", "reverified"), ("::1", "resolved")])
def test_only_the_target_itself_counts_as_not_answering(fixed, skipped, status):
    """Official nuclei templates also try other ports. A closed one made every run incomplete, so nothing was ever verified."""
    pid, _ = fixed
    line = f'[INF] Skipped {skipped} from target list as found unresponsive permanently: cause="port closed or filtered" address={skipped}\n'
    nuclei(pid, out=line + "[INF] Scan completed\n" + STATS % (1, 400))
    assert only(pid)["status"] == status


@pytest.mark.parametrize("left_out,status", [("other,exposed-env", "resolved"), ("other,exposed", "reverified")])
def test_a_run_without_the_template_that_found_it_is_not_proof(fixed, left_out, status):
    pid, _ = fixed
    nuclei(pid, argv=json.dumps(["nuclei", "-u", "x", "-eid", left_out]))
    assert only(pid)["status"] == status


@pytest.mark.parametrize("now,status", [(5000, "reverified"), (4999, "resolved")])
def test_a_finding_from_a_run_stopped_in_its_first_seconds_can_be_reverified(project, now, status):
    """Without a statistics line yet, the count comes from the line nuclei prints when it starts."""
    _, s = nuclei(project, [HIT], out="[INF] Templates loaded for current scan: 5000\n", status="cancelled", code=-15)
    assert s["templates"] == 5000 and s["incomplete"]
    findings.set_status(only(project)["id"], "resolved", "removed", "admin")
    nuclei(project, out=json.dumps({"requests": "9000", "errors": "3", "templates": str(now)}))
    assert only(project)["status"] == status


@pytest.mark.parametrize("tool", ["nikto", "nuclei"])
def test_zero_without_function_check_never_closes(project, tool):
    def sample(hit):
        if tool == "nuclei":
            return nuclei(project, [HIT] if hit else [], control=False)
        return run(project, tool, URL, files={"nikto.json": nikto_json(*([NIKTO_VULN] if hit else [])),
                                              "output.txt": NIKTO_OK}, control=False)
    sample(True)
    fid = only(project)["id"]
    findings.set_status(fid, "resolved", "changed", "admin")
    jid, _ = sample(False)
    assert only(project)["status"] == "resolved"
    for code, body in [(503, "maintenance"), (200, "maintenance"), (0, "")]:
        assert not webtools.confirm_service(project, jid, code, "lesson ready", body, "teacher")
        assert only(project)["status"] == "resolved"
    assert webtools.confirm_service(project, jid, 200, "lesson ready", "lesson ready", "teacher")
    assert only(project)["status"] == "reverified"
    assert not webtools.confirm_service(project, jid, 200, "lesson ready", "lesson ready", "teacher")


def test_control_through_job_is_project_bound_and_cannot_override_new_evidence(client, fixed):
    pid, fid = fixed
    jid, _ = nuclei(pid, control=False)
    path = f"/jobs/{jid}"
    data = {"code": 200, "expected": "ready", "observed": "ready"}
    other_project = db.run("INSERT INTO projects(name,created) VALUES('other',0)")
    use_project(client, other_project)
    assert "held=1" in client.post(path + "/control", data=data, follow_redirects=False).headers["location"]
    use_project(client, pid)
    assert 'name="observed"' in client.get(path).text
    client.post(f"/findings/{fid}/status", data={"status": "reverified"})
    assert only(pid)["status"] == "resolved"
    nuclei(pid, [HIT])
    client.post(path + "/control", data=data)
    assert only(pid)["status"] == "needs_review"


def test_nikto_changed_shape_does_not_look_empty(project):
    _, summary = run(project, "nikto", URL, files={"nikto.json": '{"items":[]}', "output.txt": NIKTO_OK})
    assert summary["error"] == "json_incomplete"


def test_fixed_local_service_distinguishes_real_ready_response_from_error(project):
    from http.server import BaseHTTPRequestHandler, HTTPServer
    import subprocess
    import threading

    class FixedResponse(BaseHTTPRequestHandler):
        def do_GET(self):
            ready = self.path == "/ready"
            body = b"lesson ready" if ready else b"maintenance"
            self.send_response(200 if ready or self.path == "/maintenance" else 503)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with HTTPServer(("127.0.0.1", 0), FixedResponse) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            for route, wanted in [("/unavailable", False), ("/maintenance", False), ("/ready", True)]:
                url = f"http://127.0.0.1:{server.server_port}{route}"
                p = project if route == "/ready" else db.run("INSERT INTO projects(name,created) VALUES('sample',0)")
                nuclei(p, [HIT], url=url, control=False)
                findings.set_status(only(p)["id"], "resolved", "recorded action", "teacher")
                jid, _ = nuclei(p, url=url, control=False)
                body, code = subprocess.run(["curl", "-q", "--noproxy", "*", "-sS", "--max-time", "3",
                                              "-w", "\n%{http_code}", url], check=True,
                                            text=True, capture_output=True).stdout.rsplit("\n", 1)
                assert webtools.confirm_service(p, jid, int(code), "lesson ready", body, "teacher") is wanted
                assert only(p)["status"] == ("reverified" if wanted else "resolved")
        finally:
            server.shutdown()
            thread.join()


def test_job_comparison_reports_condition_changes_and_keeps_project_boundary(client, project):
    use_project(client, project)
    client.cookies.set("lang", "en")
    a, _ = nuclei(project, control=False)
    b, _ = nuclei(project, opts={"profile": "cve"}, control=False)
    assert "stored target or run settings differ" in client.get(f"/jobs/{b}?compare={a}").text
    other = db.run("INSERT INTO projects(name,created) VALUES('other',0)")
    c, _ = nuclei(other, url="http://different.example/", control=False)
    body = client.get(f"/jobs/{b}?compare={c}").text
    assert "Choose a record for this project and tool." in body and "different.example" not in body


def test_running_scan_started_before_action_does_not_verify_it(fixed):
    pid, fid = fixed
    previous = time.time() - 90
    jid = db.run("""INSERT INTO jobs(project_id,tool,action,target,argv,options,status,created,started)
                    VALUES(?,'nuclei','url',?,'[]',?,'running',?,?)""", pid, URL,
                 json.dumps({"profile": "quick", "info": True, "_ip": "127.0.0.1"}), previous, previous)
    out = db.DATA_DIR / "jobs" / f"before-action-{jid}"
    out.mkdir(parents=True)
    (out / "nuclei.jsonl").write_text("")
    (out / "output.txt").write_text(NUCLEI_OK)
    job = db.one("SELECT * FROM jobs WHERE id=?", jid)
    summary = webtools.TOOLS["nuclei"].parse({**job, "status": "success", "exit_code": 0}, out)
    db.run("UPDATE jobs SET status='success', summary=? WHERE id=?", json.dumps(summary), jid)
    assert only(pid)["status"] == "resolved"
    assert db.one("SELECT detail FROM finding_events WHERE finding_id=? ORDER BY id DESC LIMIT 1", fid)["detail"] == "before_action"
    assert not webtools.confirm_service(pid, jid, 200, "lesson ready", "lesson ready", "teacher")


def test_previous_action_control_is_not_proof_for_another_action(project):
    from ksc.findings import reconcile, set_status, upsert

    origin = "http://127.0.0.1:8099"

    def observe(tool, seen):
        started = time.time()
        jid = db.run("""INSERT INTO jobs(project_id,tool,target,argv,options,summary,status,created,started)
                        VALUES(?,?,?,'[]','{}','{}','success',?,?)""", project, tool, URL, started, started)
        if seen:
            upsert(project, jid, tool, origin, "127.0.0.1", 8099, "hdr-csp", "Synthetic observation",
                   "low", kb_id="vuln-missing-headers")
        else:
            reconcile(project, jid, tool, origin, set(), lambda *_: True, db.one("SELECT * FROM jobs WHERE id=?", jid))

    observe("webcheck", True)
    observe("nikto", True)
    fid = only(project)["id"]
    set_status(fid, "resolved", "first change", "teacher")
    observe("webcheck", False)
    set_status(fid, "resolved", "second change", "teacher")
    observe("nikto", False)
    assert only(project)["status"] == "resolved"
    observe("webcheck", False)
    assert only(project)["status"] == "reverified"
