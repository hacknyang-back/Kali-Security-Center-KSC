"""The practice server of the course: weak and fixed answer differently, and even the weak half stays harmless."""
import http.client
import importlib.util
import threading
from pathlib import Path
from urllib.parse import quote

import pytest

spec = importlib.util.spec_from_file_location("academy_lab", Path(__file__).parent.parent / "scripts" / "academy_lab.py")
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)


@pytest.fixture
def ask():
    srv = lab.Lab(0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    def go(path, body=None, **headers):
        c = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=5)
        c.request("POST" if body else "GET", path, body, {k.replace("_", "-"): v for k, v in headers.items()})
        r = c.getresponse()
        return r.status, r.read().decode()
    go.srv = srv
    yield go
    srv.shutdown()
    srv.server_close()


@pytest.mark.parametrize("path,headers,weak,fixed", [
    ("search?name=" + quote("x' OR '1'='1"), {}, "unreleased-item", "0 rows"),
    ("hello?name=" + quote("<script>alert(1)</script>"), {}, "<script>", "&lt;script&gt;"),
    ("order?id=2", {"Cookie": "sid=alice-session"}, "owner=bob", "no such order"),
    ("file?name=../secret.txt", {}, "db_password", "not allowed"),
    ("divide?by=0", {}, "ZeroDivisionError", "Reference: E-1001")])
def test_the_same_request_gets_two_answers(ask, path, headers, weak, fixed):
    assert weak in ask("/weak/" + path, **headers)[1]
    body = ask("/fixed/" + path, **headers)[1]
    assert fixed in body and weak not in body


def test_csrf_token(ask):
    assert "new@example.com" in ask("/weak/email", "email=new@example.com", Cookie="sid=alice-session")[1]
    assert ask("/fixed/email", "email=x@example.com", Cookie="sid=bob-session")[0] == 403
    token = ask.srv.sessions["bob-session"]["csrf"]
    assert "x@example.com" in ask("/fixed/email", f"email=x@example.com&csrf={token}", Cookie="sid=bob-session")[1]


@pytest.mark.parametrize("name", ["/etc/passwd", "../../../../../../etc/passwd", "../../"])
@pytest.mark.parametrize("half", ["weak", "fixed"])
def test_no_half_can_read_a_real_file(ask, half, name):
    status, body = ask(f"/{half}/file?name={quote(name)}")
    assert status == 403 and "root:" not in body


@pytest.mark.parametrize("headers", [{"Host": "evil.example"}, {"Sec_Fetch_Site": "cross-site"}, {"Sec_Fetch_Site": "same-site"}])
def test_other_sites_cannot_use_it(ask, headers):
    assert ask("/weak/hello?name=x", **headers)[0] == 403
    assert ask("/weak/email", "email=x", Cookie="sid=alice-session", **headers)[0] == 403


def test_it_listens_on_this_computer_only_and_leaves_nothing(ask):
    assert ask.srv.server_address[0] == "127.0.0.1"
    other = lab.Lab(0)
    folder = Path(other.tmp.name)
    assert folder.exists()
    other.server_close()
    assert not folder.exists()
