"""Evidence trail on the finding page: built only from stored rows and links, never guessed, never written."""
import json
import time
from pathlib import Path

import pytest

from conftest import use_project
from ksc import db, evidence, findings, i18n, imports

URL = "http://127.0.0.1:8099/"
ORIGIN = URL.rstrip("/")
FIX = Path(__file__).parent / "fixtures"


def job(pid, tool="nuclei", cmd="nuclei -u X", options=None, status="success", target=URL):
    return db.run("INSERT INTO jobs(project_id,tool,action,target,argv,display_cmd,options,status,created,started) VALUES(?,?,'url',?,'[]',?,?,?,?,?)",
                  pid, tool, target, cmd, json.dumps(options or {}), status, time.time(), time.time())


def found(pid, jid, tool="nuclei", ip="127.0.0.1", evidence="GET /x -> 200"):
    findings.upsert(pid, jid, tool, ORIGIN, "127.0.0.1", 8099, "r1", "Exposed file", "high", ip=ip, evidence=evidence, kb_id="vuln-info-disclosure")
    return db.one("SELECT * FROM findings WHERE project_id=?", pid)


def page(client, pid, fid, lang="ko"):
    client.cookies.set("lang", lang)
    use_project(client, pid)
    r = client.get(f"/findings/{fid}", follow_redirects=False)
    assert r.status_code == 200
    return r.text.split('data-component="evidence-trail"', 1)[1].split("</section>", 1)[0]


def test_trail_follows_the_recorded_links(client, project):
    first = job(project, cmd="nuclei -u http://127.0.0.1:8099/ -tags misconfig")
    f = found(project, first)
    findings.set_status(f["id"], "resolved", "patched", "alice")
    again = job(project, cmd="nuclei second")
    findings.reconcile(project, again, "nuclei", ORIGIN, set())
    back = job(project, cmd="nuclei third")
    found(project, back)
    t = findings.trail(db.one("SELECT * FROM findings WHERE id=?", f["id"]))
    assert t["asset"]["ip"] == "127.0.0.1" and t["first"]["id"] == first and t["first_known"]
    assert [(s["detail"]["from"], s["detail"]["to"], s["detail"]["by"]) for s in t["status"]] == [("discovered", "resolved", "alice")]
    assert [(e["kind"], e["job_id"]) for e in t["checks"]] == [("not_detected", again), ("regressed", back), ("seen", back)]  # event id order
    html = page(client, project, f["id"])
    for link in (f'/assets/{t["asset"]["id"]}', f"/jobs/{first}", f"/jobs/{again}", f"/jobs/{back}"):
        assert f'href="{link}"' in html
    assert "nuclei -u http://127.0.0.1:8099/ -tags misconfig" in html and "patched" in html


def test_unlinked_jobs_are_never_shown(client, project):
    """Same host, same minute, but no stored link: an Nmap run is not presented as the cause."""
    nmap = job(project, "nmap", "nmap -sV 127.0.0.1", target="127.0.0.1")
    f = found(project, job(project))
    db.run("UPDATE assets SET last_job_id=? WHERE project_id=?", nmap, project)
    html = page(client, project, f["id"])
    assert f"/jobs/{nmap}" not in html and "nmap -sV" not in html


@pytest.mark.parametrize("lang", ["ko", "en"])
def test_missing_rows_say_no_record_instead_of_a_made_up_step(client, project, lang):
    fid = db.run("""INSERT INTO findings(project_id,target,source_tool,job_id,rule_id,title,severity,confidence,status,evidence,kb_id,dedup_key)
                    VALUES(?,?,'nuclei',987654321,'r','old','low','firm','discovered','','','k')""", project, ORIGIN)
    t = findings.trail(db.one("SELECT * FROM findings WHERE id=?", fid))
    assert t == {"asset": None, "first": None, "first_known": False, "evidence": [], "status": [], "checks": []}
    html = page(client, project, fid, lang)
    assert html.count(i18n.t(lang, "trail.none")) == 5 and "/jobs/" not in html and "/assets/" not in html


def test_job_without_created_event_is_not_called_the_first_detection(client, project):
    j = job(project)
    f = found(project, j)
    db.run("DELETE FROM finding_events WHERE finding_id=?", f["id"])
    t = findings.trail(f)
    assert t["first"]["id"] == j and t["first_known"] is False
    html = page(client, project, f["id"])
    assert i18n.t("ko", "trail.last_job") in html and i18n.t("ko", "trail.first") not in html


def test_evidence_file_of_an_import_is_linked_and_verifiable(client, project):
    tmp = db.DATA_DIR / "t-openvas.xml"
    tmp.write_bytes((FIX / "import" / "openvas.xml").read_bytes())
    ev = evidence.store(project, "openvas.xml", tmp, "upload", "t")
    imports.run(project, "openvas", ev, "t")
    f = db.one("SELECT * FROM findings WHERE project_id=? ORDER BY id LIMIT 1", project)
    html = page(client, project, f["id"])
    assert ev["sha256"] in html and "openvas.xml" in html and f'action="/evidence/{ev["id"]}/verify"' in html
    r = client.post(f"/evidence/{ev['id']}/verify", headers={"referer": f"http://127.0.0.1:8000/findings/{f['id']}"}, follow_redirects=False)
    assert r.headers["location"] == f"/findings/{f['id']}?verified={ev['id']}"
    assert i18n.t("ko", "evd.verify_ok") in client.get(r.headers["location"]).text
    Path(ev["path"]).chmod(0o644)
    Path(ev["path"]).write_text("changed")
    assert i18n.t("ko", "evd.verify_bad") in client.get(r.headers["location"]).text


def test_viewing_changes_nothing_and_output_is_escaped(client, project):
    f = found(project, job(project, cmd="nuclei <script>alert(1)</script>"), evidence="<img src=x onerror=alert(2)>")
    findings.set_status(f["id"], "confirmed", "<b>note</b>", "admin")
    dump = lambda: [db.q(f"SELECT * FROM {t} ORDER BY id") for t in ("findings", "finding_events", "jobs", "assets", "evidence", "audit")]
    before = dump()
    html = page(client, project, f["id"])
    assert dump() == before
    assert "<script>alert(1)" not in html and "<img src=x" not in html and "<b>note</b>" not in html and "&lt;script&gt;" in html


def test_finding_of_another_project_goes_back_to_the_list(client, project):
    f = found(project, job(project))
    other = db.run("INSERT INTO projects(name,created) VALUES('other',0)")
    use_project(client, other)
    r = client.get(f"/findings/{f['id']}", follow_redirects=False)
    assert (r.status_code, r.headers["location"]) == (303, "/vulns")
    r = client.post(f"/findings/{f['id']}/status", data={"status": "false_positive"}, follow_redirects=False)
    assert r.headers["location"] == "/vulns?e=project_changed"  # nothing was saved, and the list says why
    assert db.one("SELECT status FROM findings WHERE id=?", f["id"])["status"] == "discovered"
