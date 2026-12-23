"""The selected project is one cookie shared by every tab. A request made from a page says which project that page showed;
when another tab has selected a different one since, nothing runs and nothing is stored (AI start has always worked this way)."""
import re
from pathlib import Path

import pytest

from conftest import use_project
from ksc import db, easy, scope, tools

FIX = Path(__file__).parent / "fixtures"
EVE = (FIX / "import" / "eve.json").read_bytes()


@pytest.fixture
def two(client, monkeypatch):
    """(project shown in this tab, project selected since in another tab)"""
    a, b = (db.run("INSERT INTO projects(name,created) VALUES(?,0)", n) for n in ("tab-a", "tab-b"))
    for p in (a, b):
        scope.add_entry(p, "192.0.2.0/24")
    scope.add_entry(a, "192.0.2.5", exclude=True)
    monkeypatch.setattr(tools, "installed", lambda t: False)  # no tool may start here, whatever this machine has
    client.cookies.set("lang", "ko")  # the messages checked below; an earlier test may have left English on
    use_project(client, b)
    return a, b


def rows():
    return {t: db.one(f"SELECT COUNT(*) n FROM {t}")["n"] for t in ("jobs", "findings", "evidence", "easy_progress")}


REQUESTS = {
    "run": lambda c, p: c.post("/api/nmap/run", json={"target": "192.0.2.0/28", "options": {}, **p}),
    "preview": lambda c, p: c.post("/api/nmap/preview", json={"target": "192.0.2.0/28", "options": {}, **p}),
    "import": lambda c, p: c.post("/api/evidence", data={"kind": "suricata", **p}, files={"f": ("eve.json", EVE)}),
    "evidence": lambda c, p: c.post("/api/evidence", data={"kind": "forensics", **p}, files={"f": ("a.txt", b"x")}),
    "lynis": lambda c, p: c.post("/api/local/lynis", json={**p}),
}


@pytest.mark.parametrize("name", REQUESTS)
@pytest.mark.parametrize("sent", ["other", "none", "junk"])
def test_request_from_another_projects_page_is_refused(client, two, name, sent):
    before = rows()
    r = REQUESTS[name](client, {"other": {"project": two[0]}, "none": {}, "junk": {"project": "x"}}[sent])
    assert r.status_code == 409 and r.json()["error"] == "scope.project_changed" and "탭" in r.json()["message"]
    assert rows() == before


@pytest.mark.parametrize("name", REQUESTS)
def test_request_from_the_selected_projects_page_is_served(client, two, name):
    r = REQUESTS[name](client, {"project": two[1]}).json()
    assert r.get("error") != "scope.project_changed"
    if name == "import":
        assert db.one("SELECT project_id FROM jobs WHERE id=?", r["job"])["project_id"] == two[1]


@pytest.mark.parametrize("sent", ["other", "none"])
def test_easy_center_choices_stay_in_their_project(client, two, sent):
    a, b = two
    easy.save(b, "network", {"step": 3, "jobs": {}, "done": ["net"]})
    p = {"project": a} if sent == "other" else {}
    for path, data in (("go", {"step": 1, "key": "net", "value": "192.0.2.0/24"}), ("reset", {})):
        r = client.post(f"/easy/network/{path}", data={**data, **p}, follow_redirects=False)
        assert r.status_code == 303 and "e=project_changed" in r.headers["location"]
    assert easy.progress(b, "network") == {"step": 3, "jobs": {}, "done": ["net"]} and easy.progress(a, "network")["done"] == []
    assert "다른 탭" in client.get(r.headers["location"]).text


def test_every_page_and_form_carries_the_project_it_shows(client, two):
    a, b = two
    shown = lambda html: int(re.search(r'<body[^>]* data-project="(\d+)"', html).group(1))  # noqa: E731
    for path in ("/discovery", "/web", "/system", "/easy/network?step=1"):
        assert shown(client.get(path).text) == b
    html = client.get(f"/projects/{a}").text  # opening a project selects it: header and page must already agree
    assert shown(html) == a and re.search(rf'<option value="{a}" selected>', html)
    use_project(client, b)
    for st in range(6):
        html = client.get(f"/easy/network?step={st}").text
        for form in re.findall(r'<form method="post" action="/easy/network/(?:go|reset)">.*?</form>', html, re.S):
            assert f'name="project" value="{b}"' in form


def test_asset_of_another_project_is_not_shown_under_the_selected_one(client, two):
    a, b = two
    aid = db.run("INSERT INTO assets(project_id,ip) VALUES(?,'192.0.2.9')", a)
    assert client.get(f"/assets/{aid}", follow_redirects=False).headers["location"] == "/assets"
    use_project(client, a)
    assert client.get(f"/assets/{aid}").status_code == 200
