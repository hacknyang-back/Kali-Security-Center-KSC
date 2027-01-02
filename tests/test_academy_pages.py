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


def test_workshop_prediction_retry_and_persistence(client):
    from ksc import i18n

    data = {k: f"anonymous-{k}" for k in academy.WORK_FIELDS}
    t = lambda key: i18n.t("ko", key)
    url = "/academy/ch11?case=2"
    assert academy.comparisons()["2"]["why"]["ko"] not in client.get(url).text
    data.update(mode="example", case="2", verdict="not_reproduced")
    r = client.post("/academy/ch11/work?job=7&compare=5", data=data)
    assert t("work.retry") in r.text and "anonymous-prediction" in r.text
    assert "/jobs/7?compare=5" in r.text
    data["verdict"] = "held"
    r = client.post("/academy/ch11/work", data=data)
    assert t("work.complete") in r.text
    assert academy.comparisons()["2"]["why"]["ko"] in client.get(url).text
    assert academy.comparisons()["2"]["why"]["ko"] not in client.get(url + "&lecture=1").text


def test_student_print_escapes_notes_and_is_user_bound(client):
    from ksc import auth

    data = {k: k for k in academy.WORK_FIELDS}
    data.update(mode="not_run", scope="Asset A only", evidence_one="<script>alert(1)</script>")
    assert client.post("/academy/ch19/work", data=data).status_code == 200
    report = "/academy/ch19/student/print"
    r = client.get(report)
    assert r.headers["cache-control"] == "no-store"
    assert "Asset A only" in r.text and "&lt;script&gt;alert(1)&lt;/script&gt;" in r.text and "<script>" not in r.text
    second = TestClient(app, base_url="http://127.0.0.1:8000")
    password = "an-example-password-for-class"
    db.run("INSERT INTO users(username,pw_hash,must_change) VALUES('student',?,0)", auth.hash_pw(password))
    try:
        assert second.post("/login", data={"username": "student", "password": password}, follow_redirects=False).status_code == 303
        assert second.get(report, follow_redirects=False).headers["location"] == "/academy/ch19#workshop"
        assert "Asset A only" not in second.get("/academy/ch19").text
    finally:
        db.run("DELETE FROM users WHERE username='student'")
