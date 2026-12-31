"""The course inside the real app: every lesson opens, every link in it works, and reading never starts a tool."""
import html
import re

import pytest
from fastapi.testclient import TestClient

from ksc import academy, db
from ksc.app import app

PATHS = ["/academy"] + [f"/academy/{c['id']}" for c in academy.outline()]


@pytest.fixture(autouse=True)
def _korean_again(client):
    yield
    client.cookies.set("lang", "ko")


@pytest.mark.parametrize("lang", ("ko", "en"))
def test_all_nineteen_lessons_open_and_start_nothing(client, lang):
    client.cookies.set("lang", lang)
    before = db.one("SELECT COUNT(*) n FROM jobs")["n"]
    toc = client.get("/academy").text
    for c in academy.outline():
        r = client.get(f"/academy/{c['id']}")
        assert r.status_code == 200 and f'href="/academy/{c["id"]}"' in toc, c["id"]
        assert html.escape(c["title"][lang]) in html.escape(html.unescape(r.text)), c["id"]
        assert not re.search(r">\s*(ac|nav)\.[a-z_]+\s*<", r.text), "a UI string without a translation"
        assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>|\son[a-z]+=", r.text), "the CSP would block it"
    assert db.one("SELECT COUNT(*) n FROM jobs")["n"] == before


def test_every_link_into_ksc_works(client):
    links = {html.unescape(u).split("#")[0] for p in PATHS for u in re.findall(r'href="(/[^"]*)"', client.get(p).text)}
    assert len(links) > 100
    for u in sorted(links - {"/logout"}):
        r = client.get(u, follow_redirects=False)
        assert r.status_code == 200 or (r.status_code == 303 and u.startswith("/lang")), f"{u}: {r.status_code} {r.headers.get('location')}"


def test_unknown_lesson_and_visitor_without_login(client):
    for bad in ("ch00", "ch20", "outline", "runs", "..%2fruns", "%2e%2e%2f%2e%2e%2fVERSION"):
        assert client.get(f"/academy/{bad}").status_code == 404, bad
    guest = TestClient(app, base_url="http://127.0.0.1:8000")
    for p in PATHS:
        r = guest.get(p, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"].startswith("/login"), p
