"""Not run / failed / not detected / suspected / confirmed / fix recorded / re-check results must mean the same thing on
every screen, in the API and in the reports. Status codes and the DB schema stay as they were; only words are added."""
import csv
import io
import json
import time
from pathlib import Path

import pytest

from conftest import use_project
from ksc import db, findings, i18n, imports, reports

URL = "http://127.0.0.1:8099/"
ORIGIN = "http://127.0.0.1:8099"


def job(pid, status="success", summary=None, tool="nuclei", target=URL, error=None):
    now = time.time()
    return db.run("""INSERT INTO jobs(project_id,tool,action,target,argv,display_cmd,options,status,created,started,finished,summary,error)
                     VALUES(?,?,'url',?,'[]',?,'{}',?,?,?,?,?,?)""", pid, tool, target, f"{tool} -u {target}", status, now, now, now,
                  json.dumps(summary) if summary is not None else None, error)


def finding(pid, jid, status="discovered", confidence="firm"):
    findings.upsert(pid, jid, "nuclei", ORIGIN, "127.0.0.1", 8099, "r1", "Exposed file", "high", status=status, confidence=confidence, evidence="GET /x")
    return db.one("SELECT id FROM findings WHERE project_id=?", pid)["id"]


def never(pid): return None
def clean(pid): return job(pid, summary={"findings": 0})
def failed(pid): return job(pid, "failed", error="no_response", summary={"error": "no_response"})
def cancelled(pid): return job(pid, "cancelled")


def suspected(pid):
    j = job(pid, summary={"findings": 1})
    finding(pid, j, "suspected", "tentative")
    return j


def confirmed(pid):
    j = job(pid, summary={"findings": 1})
    findings.set_status(finding(pid, j), "confirmed", "", "admin")
    return j


def reproduced(pid):
    fid = finding(pid, job(pid, summary={"findings": 1}))
    findings.set_status(fid, "resolved", "", "admin")
    j = job(pid, summary={"findings": 1})
    finding(pid, j)
    return j


def gone(pid):
    fid = finding(pid, job(pid, summary={"findings": 1}))
    findings.set_status(fid, "resolved", "", "admin")
    j = job(pid, summary={"findings": 0})
    findings.reconcile(pid, j, "nuclei", ORIGIN, set(), lambda f, n, o: True, {**db.one("SELECT * FROM jobs WHERE id=?", j)})
    return j


def legacy(pid):
    """Imported from an old database: a finding whose job and events are gone."""
    db.run("""INSERT INTO findings(project_id,target,port,source_tool,job_id,rule_id,title,severity,confidence,status,evidence,kb_id,dedup_key)
              VALUES(?,?,8099,'nuclei',987654,'r1','Exposed file','high','firm','resolved','old','','k')""", pid, ORIGIN)
    return None


CASES = [  # builder, outcome of the last run, finding status, (severity total counted, event label expected in the report)
    (never, None, None, None), (clean, "none", None, None), (failed, "failed", None, None), (cancelled, "failed", None, None),
    (suspected, "findings", "suspected", None), (confirmed, "findings", "confirmed", None),
    (reproduced, "findings", "needs_review", "ev.regressed"), (gone, "none", "reverified", "ev.reverified"), (legacy, None, "resolved", None)]


@pytest.mark.parametrize("lang", ["ko", "en"])
@pytest.mark.parametrize("build,outcome,status,event", CASES, ids=[c[0].__name__ for c in CASES])
def test_screen_api_and_reports_agree(client, project, lang, build, outcome, status, event):
    t = lambda k, **kw: i18n.t(lang, k, **kw)
    jid = build(project)
    client.cookies.set("lang", lang)
    use_project(client, project)
    d = reports.data(project, lang)
    dash, rep, md = client.get("/").text, client.get(f"/reports/{project}/report.html").text, reports.to_md(d, t)
    # coverage comes only from recorded runs
    assert d["coverage"] == json.loads(reports.to_json(d))["coverage"]
    if outcome is None:
        assert d["coverage"] == []
        for text in (dash, rep, md):
            assert t("cov.empty") in text
    else:
        (c,) = d["coverage"]
        assert (c["target"], c["tool"], c["last_job"], c["outcome"]) == (URL, "nuclei", jid, outcome)
        assert client.get(f"/api/jobs/{jid}").json()["outcome"] == outcome
        for text in (dash, rep, md):
            assert t(f"cov.{outcome}") in text and t("cov.empty") not in text
        page = client.get(f"/jobs/{jid}").text
        assert (t("cov.failed.d") in page) == (outcome == "failed")
        assert (t("cov.none.d") in page) == (outcome == "none")
    if status:
        f = db.one("SELECT * FROM findings WHERE project_id=?", project)
        assert f["status"] == status
        page = client.get(f"/findings/{f['id']}").text
        for text in (page, rep, md, client.get("/vulns").text):
            assert t(f"fs.{status}") in text and t(f"conf.{f['confidence']}") in text
        if event:
            assert t(event) in page and t(event) in rep and t(event) in md
    # the legend explains every status and confidence level in both report formats
    for k in [f"fs.{s}.desc" for s in findings.STATUSES] + [f"conf.{c}.desc" for c in ("confirmed", "firm", "tentative")]:
        assert t(k) in md and t(k) in rep.replace("&#39;", "'"), k


def test_last_run_wins_and_earlier_success_stays_visible(client, project):
    ok = job(project, summary={"findings": 0})
    bad = job(project, "failed", error="no_response")
    job(project, summary={"findings": 0, "incomplete": True}, tool="nikto")
    job(project, summary={"technologies": []}, tool="whatweb")
    job(project, "running", tool="sslscan")
    cov = {c["tool"]: c for c in reports.coverage(project)}
    assert cov["nuclei"]["runs"] == 2 and cov["nuclei"]["last_job"] == bad and cov["nuclei"]["last_success_job"] == ok and cov["nuclei"]["outcome"] == "failed"
    assert {k: c["outcome"] for k, c in cov.items()} == {"nuclei": "failed", "nikto": "partial", "whatweb": "done", "sslscan": "running"}


def test_failed_job_that_still_reported_findings_is_partial(project):
    """nuclei can exit 1 after writing results: what it found counts, what it did not find does not."""
    job(project, "failed", summary={"findings": 2, "incomplete": True})
    assert reports.coverage(project)[0]["outcome"] == "partial"


def test_report_formats_only_gain_fields(project):
    suspected(project)
    d = json.loads(reports.to_json(reports.data(project, "ko")))
    assert set(d) == {"generator", "generated", "project", "scope", "assets", "findings", "jobs", "severity", "status", "open_services", "coverage", "counts", "open_severity"}
    assert d["findings"][0]["status"] == "suspected" and set(d["status"]) == set(findings.STATUSES)  # codes, not labels
    assert set(d["jobs"][0]) == {"id", "tool", "target", "display_cmd", "status", "exit_code", "started", "finished"}
    head = next(csv.reader(io.StringIO(reports.to_csv(reports.data(project, "ko")))))
    assert head == ["id", "severity", "status", "title", "target", "port", "source_tool", "confidence", "cve", "cwe", "cvss", "first_seen", "last_seen", "evidence"]


def test_labels_do_not_call_an_unchecked_fix_done():
    assert i18n.t("ko", "fs.resolved") == "조치 기록(재검증 전)" and i18n.t("ko", "fs.reverified") == "재검증: 재현 안 됨"
    assert findings.STATUSES == ["discovered", "suspected", "needs_review", "confirmed", "false_positive", "resolved", "reverified"]
    for lang in i18n.LANGS:
        labels = [i18n.t(lang, f"fs.{s}") for s in findings.STATUSES]
        assert len(set(labels)) == len(labels)
        old = {"ko": ("조치 완료", "재검증 완료"), "en": ("Resolved", "Re-verified")}[lang]
        text = json.dumps(i18n.table(lang), ensure_ascii=False)
        assert not [o for o in old if o in text], lang  # no screen still names the old labels


def test_knowledge_base_shows_both_axes(client, project):
    findings.upsert(project, job(project), "nuclei", ORIGIN, "127.0.0.1", 8099, "r2", "x", "high", cve="CVE-2024-0001", confidence="tentative")
    use_project(client, project)
    client.cookies.set("lang", "ko")
    html = client.get("/kb").text
    assert i18n.t("ko", "conf.tentative") in html and "conf." not in html


def test_live_job_page_can_show_a_failure(client, project):
    """The page polls /api/jobs/<id>: a job's own error must not look like a lost connection, and the badge text is translated."""
    jid = failed(project)
    r = client.get(f"/api/jobs/{jid}").json()
    assert r["status"] == "failed" and r["error"] == "no_response"
    assert "status" not in client.get("/api/jobs/99999999").json()  # what app.js uses to tell the two apart
    client.cookies.set("lang", "ko")
    page = client.get(f"/jobs/{jid}").text
    for s in ("queued", "running", "success", "failed", "cancelled", "interrupted"):
        assert f'data-l-{s}="{i18n.t("ko", "job." + s)}"' in page  # dataset.lFailed


def test_suricata_alerts_are_a_detection_even_though_they_create_no_finding(client, project):
    eve = Path(__file__).parent / "fixtures" / "import" / "eve.json"
    job(project, summary={"alerts": 0, "findings": 0}, tool="suricata", target="quiet.json")
    alerts = job(project, summary={**imports.suricata(eve)[0], "findings": 0}, tool="suricata", target="eve.json")
    assert {c["target"]: c["outcome"] for c in reports.coverage(project)} == {"quiet.json": "none", "eve.json": "findings"}
    assert i18n.t("ko", "cov.none.d") not in client.get(f"/jobs/{alerts}").text
