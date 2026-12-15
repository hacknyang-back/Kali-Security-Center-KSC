"""OSINT web services (1.5): links and lessons only. KSC never runs them, never installs them and never sends them data."""
import json
import re
from pathlib import Path

import pytest

import ksc
from ksc import content, tools

IDS = ["urlscan", "netlas", "epieos", "whatsmyname", "forensically", "blacklight", "grayhatwarfare", "overpass-turbo"]
PKG = Path(ksc.__file__).parent


@pytest.fixture(scope="module")
def cat():
    return {t["id"]: t for t in tools.catalog()}


def test_registered_once_as_external_services(cat):
    ids = [t["id"] for t in tools.registry()]
    assert len(ids) == len(set(ids)) and all(ids.count(i) == 1 for i in IDS)
    assert {t["id"] for t in cat.values() if t["cat"] == "osint"} == set(IDS)
    for i in IDS:
        t = cat[i]
        assert (t["mode"], t["status"], t["install_cmd"], t["grade"], t["bin"], t["pkg"]) == ("external", "service", "", "C", "", ""), i


def test_cards_are_complete_and_bilingual(cat):
    cards = content.cards()
    for i in IDS:
        c = cards[cat[i]["learn"]]
        assert c["type"] == "tool" and c["tool"] == i and len(c["sections"]) == 8 and c["refs"] and c["related"]
        assert all(r in cards for r in c["related"]), i
        for o in (c["title"], c["summary"], *(x for s in c["sections"] for x in (s["h"], s["body"]))):
            assert o["ko"].strip() and o["en"].strip(), i
        assert "2026-12-15" in c["sections"][-1]["body"]["ko"] and "2026-12-15" in c["sections"][-1]["body"]["en"], i  # checked on


@pytest.mark.parametrize("lang,q", [("ko", "osint"), ("ko", "OSINT"), ("ko", "오신트"), ("en", "osint")])
def test_search_finds_all_eight(client, lang, q):
    client.cookies.set("lang", lang)
    html = client.get("/tools", params={"q": q}).text
    assert html.count('class="tool-card"') == 8
    assert re.findall(r'class="tool-card" href="/tools/([\w-]+)"', html) == [t["id"] for t in tools.registry() if t["id"] in IDS]


@pytest.mark.parametrize("lang,note", [("ko", "KSC가 실행하지 않음"), ("en", "KSC does not run it")])
@pytest.mark.parametrize("i", IDS)
def test_detail_page_says_external_and_links_safely(client, cat, i, lang, note):
    client.cookies.set("lang", lang)
    for url in (f"/tools/{i}", f"/learn/{cat[i]['learn']}"):
        html = client.get(url).text
        assert note in html, url
        ext = re.findall(r'<a [^>]*href="https?://[^>]*>', html)
        assert ext and all('target="_blank"' in a and 'rel="noopener noreferrer"' in a for a in ext), url
        assert "apt install" not in html and not re.search(r'<(script|img|iframe|link|form)[^>]+(src|href|action)="https?://', html), url


def test_whatsmyname_is_not_called_official(client, cat):
    t, c = cat["whatsmyname"], content.get(cat["whatsmyname"]["learn"])
    text = json.dumps([t, c], ensure_ascii=False)
    assert "공식" not in text and "official" not in text.lower()
    assert "OSINT Combine" in text and "2026-11-09" in text and "whatsmyname.app" not in t["home"] + t["docs"] + "".join(c["refs"])
    client.cookies.set("lang", "ko")
    html = client.get("/tools/whatsmyname").text
    assert html.index("운영 주체가 다른 외부 도구") < html.index('href="https://whatsmyname.app"')


def test_ksc_code_has_no_client_for_these_services():
    """Links only: no module may know these hosts, and no server-side HTTP client is imported."""
    hosts = re.compile(r"urlscan|netlas|epieos|whatsmyname|29a\.ch|themarkup|grayhatwarfare|overpass", re.I)
    for f in [*PKG.glob("*.py"), *(PKG / "static").glob("*.js")]:
        src = f.read_text("utf-8")
        assert not hosts.search(src), f.name
        assert not re.search(r"^\s*(import|from)\s+(requests|httpx|aiohttp|urllib\.request|http\.client)", src, re.M), f.name
