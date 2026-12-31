"""1.4 UI shell: menu groups, breadcrumbs, bundled assets, security headers unchanged."""
import json
import re
from pathlib import Path

from ksc import app as appmod
from ksc import i18n

STATIC = Path(appmod.__file__).parent / "static"


MENU_BEFORE_THE_COURSE = """/ /easy /ai /projects /assets /jobs /discovery /vulns /web /system /ad /container /wireless /traffic /threat
    /forensics /crypto /remediation /reports /learn /kb /tools /trust /settings /about""".split()


def test_the_course_took_no_menu_away(client):
    paths = [p for _, items in appmod.NAV for p, *_ in items]
    assert len(MENU_BEFORE_THE_COURSE) == 25 and [p for p in paths if p != "/academy"] == MENU_BEFORE_THE_COURSE
    html = client.get("/").text
    for p in paths:
        assert f'href="{p}"' in html, p
        assert client.get(p, follow_redirects=False).status_code == 200, p


def test_every_menu_once_and_group_breadcrumb():
    paths = [p for _, items in appmod.NAV for p, *_ in items]
    assert len(paths) == len(set(paths)) == 26
    assert set(appmod.AREA_KEYS) <= {p.strip("/") for p in paths}
    assert appmod.nav_group("/") == "overview"
    assert appmod.nav_group("/discovery") == "assess"
    assert appmod.nav_group("/learn/port-ssh") == "knowledge"
    assert appmod.nav_group("/academy/ch11") == "knowledge"
    assert appmod.nav_group("/tools/compare/burp-zap") == "knowledge"
    assert appmod.nav_group("/traffic") == "analyze"
    assert appmod.nav_group("/jobs/3") == "ops"
    assert appmod.nav_group("/easyish") == "overview"  # prefix must end at a path segment
    for g, _ in appmod.NAV:
        for lang in i18n.LANGS:
            assert i18n.t(lang, "navg." + g) != "navg." + g


def test_ui_strings_in_both_languages():
    for f in ("ux.json",):
        for k, v in json.loads((Path(i18n.LOC) / f).read_text()).items():
            assert len(v) == 2 and all(v), k


def test_fonts_bundled_with_license():
    css = (STATIC / "app.css").read_text()
    for url in re.findall(r"url\((/static/fonts/[^)]+)\)", css):
        assert (STATIC / url.removeprefix("/static/")).is_file(), url
    for lic in ("Pretendard-OFL.txt", "JetBrainsMono-OFL.txt"):
        assert "SIL OPEN FONT LICENSE" in (STATIC / "fonts" / lic).read_text().upper()
    assert "http" not in re.sub(r"http://www\.w3\.org/2000/svg", "", css), "no external URLs in the stylesheet"


def test_shell_renders_and_csp_unchanged(client):
    r = client.get("/jobs")
    html = r.text
    assert 'aria-current="page"' in html and "HackNyang" in html and "data-confirm-dialog" in html
    assert 'class="skip"' in html and 'data-toasts' in html and "data-grid" in html
    csp = r.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "default-src 'self'" in csp and "unsafe-eval" not in csp
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html), "inline scripts would break the CSP"
    # the menu, the project with its scope, and the sign-out form are in the page itself: they work before (and without) the shared frame
    plain = html[html.index("data-plain"):html.index("data-shell")]
    assert plain.count("<a href=") >= 26 and 'data-logout' in plain and 'name="csrf"' in plain and "data-version" in plain


def test_every_screen_shows_the_scope_of_the_selected_project(client):
    from ksc import db, scope
    pid = db.run("INSERT INTO projects(name,created) VALUES('scope-chip',0)")
    client.cookies.set("project", str(pid))
    try:
        assert 'class="scope-n none"' in client.get("/tools").text
        scope.add_entry(pid, "127.0.0.1")
        html = client.get("/tools").text
        assert f'class="scope-n" href="/projects/{pid}"' in html and "<b>1</b></a>" in html
    finally:
        client.cookies.delete("project")
        db.run("DELETE FROM projects WHERE id=?", pid)


def test_dashboard_verdict_waits_for_the_first_finished_check(client):
    """While the first check is still running nothing has been checked yet: "not confirmed", never "everything is normal"."""
    from ksc import db, scope
    pid = db.run("INSERT INTO projects(name,created) VALUES('verdict-first',0)")
    client.cookies.set("project", str(pid))
    states = lambda: [s for s, _ in re.findall(r'<li data-state="(\w+)" data-value="(\d+)"', client.get("/").text)]
    run = lambda st: db.run("INSERT INTO jobs(project_id,tool,target,status,created) VALUES(?,'nmap','127.0.0.1',?,1)", pid, st)
    try:
        scope.add_entry(pid, "127.0.0.1")
        run("cancelled")
        assert states() == ["ok", "unknown", "warn", "ok"]
        run("running")  # the same check again: the row now says "running" and hides the cancelled one
        assert states() == ["ok", "unknown", "unknown", "ok"]
        run("success")
        assert states() == ["ok", "ok", "ok", "ok"]
        run("running")  # an earlier run did finish, so its result still stands
        assert states() == ["ok", "ok", "ok", "ok"]
    finally:
        client.cookies.delete("project")
        db.run("DELETE FROM jobs WHERE project_id=?", pid)
        db.run("DELETE FROM projects WHERE id=?", pid)


def test_dashboard_verdict_never_calls_an_unchecked_project_ok(client):
    from ksc import db, scope
    pid = db.run("INSERT INTO projects(name,created) VALUES('verdict',0)")
    client.cookies.set("project", str(pid))
    states = lambda: re.findall(r'<li data-state="(\w+)" data-value="(\d+)"', client.get("/").text)
    try:
        assert [s for s, _ in states()] == ["warn", "unknown", "unknown", "ok"]  # no scope, nothing has run
        scope.add_entry(pid, "127.0.0.1")
        db.run("INSERT INTO jobs(project_id,tool,target,status,created) VALUES(?,'nmap','127.0.0.1','failed',1)", pid)
        db.run("INSERT INTO findings(project_id,target,source_tool,title,severity,status,dedup_key) VALUES(?,'127.0.0.1','nuclei','x','critical','confirmed','v1')", pid)
        got = states()
        assert got[0] == ("ok", "1") and got[1] == ("crit", "1") and got[2] == ("warn", "1")
    finally:
        client.cookies.delete("project")
        db.run("DELETE FROM jobs WHERE project_id=?", pid)
        db.run("DELETE FROM projects WHERE id=?", pid)
