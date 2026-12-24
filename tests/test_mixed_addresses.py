"""IPv6, addresses that cannot be read, and messages that must stay visible (independent review before 1.6.0)."""
import asyncio

import pytest

from conftest import use_project
from ksc import app, db, easy, imports, nmap, scope

GVM = "<report><results>{}</results></report>"
RESULT = '<result><name>x</name><host>{}</host><port>80/tcp</port><nvt oid="1"><name>x</name></nvt><threat>High</threat></result>'


@pytest.mark.parametrize("hosts", [("10.7.7.7", "2001:db8::7"), ("10.7.7.7", "999.1.1.1", "00:11:22:33:44:55")])
def test_every_kind_of_imported_host_keeps_the_screens_open(client, project, tmp_path, hosts):
    use_project(client, project)
    f = tmp_path / "gvm.xml"
    f.write_text(GVM.format("".join(RESULT.format(h) for h in hosts)))
    _, items = imports.openvas(f)
    imports.store(project, None, "openvas", items)
    assert db.one("SELECT COUNT(*) n FROM findings WHERE project_id=?", project)["n"] == len(hosts)
    ips = {r["ip"] for r in db.q("SELECT ip FROM assets WHERE project_id=?", project)}
    assert ips == {h for h in hosts if h in ("10.7.7.7", "2001:db8::7")}  # an unreadable address is no asset
    assert client.get("/").status_code == 200


def test_an_unreadable_address_an_earlier_version_stored_closes_no_screen(client, project):
    use_project(client, project)
    ids = [db.run("INSERT INTO assets(project_id,ip,first_seen,last_seen) VALUES(?,?,0,0)", project, ip) for ip in ("999.1.1.1", "10.7.7.7", "2001:db8::7", "10.7.7.10")]
    for url in ("/", "/assets", "/easy/network?step=2", *(f"/assets/{i}" for i in ids)):
        assert client.get(url).status_code == 200, url
    rows = db.q("SELECT * FROM assets WHERE project_id=?", project)
    assert [a["ip"] for a in app.topology(rows)] == ["10.7.7.7", "10.7.7.10", "2001:db8::7", "999.1.1.1"]
    assert {a["ip"] for a in easy.in_network(rows, "10.7.7.0/24")} == {"10.7.7.7", "10.7.7.10"}


def test_ipv6_targets_get_the_option_nmap_needs(project):
    """Without -6 nmap scans nothing and still ends with exit code 0."""
    for value, six in (("2001:db8::/120", True), ("10.7.7.0/24", False)):
        scope.add_entry(project, value)
        t = scope.check(project, value)
        argv, ex, _ = nmap.build(t, {})
        assert ("-6" in argv) is six and (("-6", "nmap.v6") in ex) is six


def test_ipv6_urls_offered_by_a_screen_are_accepted_by_the_scope_check(client, project):
    scope.add_entry(project, "http://[2001:db8::7]:8080/")
    scope.add_entry(project, "https://[2001:db8::7]/")
    urls = app.web_targets(project)
    assert urls == ["http://[2001:db8::7]:8080/", "https://[2001:db8::7]/"]
    for u in urls:
        scope.check(project, u, want="url")
    use_project(client, project)
    fid = db.run("""INSERT INTO findings(project_id,title,severity,confidence,status,source_tool,target,rule_id,dedup_key,first_seen,last_seen)
                    VALUES(?,'x','low','firm','discovered','webcheck','http://2001:db8::7:8080','r','k6',0,0)""", project)
    assert 'href="/web?target=http://%5B2001:db8::7%5D:8080/"' in client.get(f"/findings/{fid}").text
    assert app.rerun_of("webcheck", "http://10.7.7.7:80/")[0].endswith("http://10.7.7.7:80/")


def test_a_wrong_name_when_deleting_a_project_is_said_visibly(client, project):
    r = client.post(f"/projects/{project}/delete", data={"confirm": "no"}, follow_redirects=True)
    assert '<details class="hn-panel card" open>' in r.text and db.one("SELECT id FROM projects WHERE id=?", project)
    assert '<details class="hn-panel card" open>' not in client.get(f"/projects/{project}").text


def test_a_lynis_finding_is_checked_again_by_running_lynis(client):
    """An import never proves a fix, so the button must not say 'import' where KSC can run the tool itself."""
    assert app.rerun_of("lynis", "local/") == ("/system", False)
    assert app.rerun_of("trivy", "x/") == ("/container", True)


def test_a_status_saved_from_another_projects_page_says_why_nothing_was_stored(client, project):
    client.cookies.set("lang", "ko")
    fid = db.run("""INSERT INTO findings(project_id,title,severity,confidence,status,source_tool,target,rule_id,dedup_key,first_seen,last_seen)
                    VALUES(?,'x','low','firm','discovered','webcheck','http://10.7.7.7:80','r','k7',0,0)""", project)
    use_project(client, db.run("INSERT INTO projects(name,created) VALUES('other',0)"))
    r = client.post(f"/findings/{fid}/status", data={"status": "confirmed", "note": "mine"}, follow_redirects=True)
    assert "다른 탭에서 프로젝트가 바뀌었습니다" in r.text
    assert db.one("SELECT status FROM findings WHERE id=?", fid)["status"] == "discovered"


def test_a_log_that_is_still_growing_can_be_opened(client, project, tmp_path):
    (tmp_path / "output.txt").write_text("a" * 100)
    jid = db.run("INSERT INTO jobs(project_id,tool,action,target,argv,status,created,out_dir) VALUES(?,'nmap','host','10.7.7.7','[]','running',0,?)", project, str(tmp_path))
    r = client.get(f"/jobs/{jid}/output.txt")
    assert r.status_code == 200 and r.text == "a" * 100 and r.headers["content-type"].startswith("text/plain")
    r = app.job_output(jid)
    with open(tmp_path / "output.txt", "a") as fh:
        fh.write("b" * 100)  # the tool writes on after the length was announced

    async def read():
        return b"".join([part async for part in r.body_iterator])
    assert asyncio.run(read()) == b"a" * int(r.headers["content-length"]) == b"a" * 100
