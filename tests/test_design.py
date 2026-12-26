"""Design-system / Scout integration: one mascot source, vendored tokens unchanged, educational components render with real state."""
import hashlib
import json
import re
from pathlib import Path

import pytest

from ksc import VERSION, db, scope


ROOT = Path(__file__).parent.parent / "ksc"
HN = ROOT / "static/hn"  # HackNyang Shared Foundation, vendored unchanged (docs/design/HSF.md)


def _use(c, pid):
    for k in [k for k in c.cookies.jar if k.name == "project"]:
        c.cookies.jar.clear(k.domain, k.path, k.name)
    c.cookies.set("project", str(pid))


def test_no_legacy_cat_assets_referenced_or_present():
    assert not list((ROOT / "static/img").glob("nyang-*")) and not (ROOT / "static/img/logo.svg").exists()
    hits = []
    for f in ROOT.rglob("*"):
        if f.suffix in (".html", ".css", ".js", ".json", ".py") and "fonts" not in f.parts:
            txt = f.read_text(encoding="utf-8", errors="ignore")
            if re.search(r"nyang-[a-z]+\.svg|img/logo\.svg", txt):
                hits.append(str(f.relative_to(ROOT)))
    assert not hits, hits


SKINS = "/static/hn/dist/skins/{}.css?v={v} /static/skins/{}.css?v={v}"


def test_shared_foundation_is_vendored_unchanged():
    """Every file matches the lock that HSF's own tools/vendor.py wrote, and nothing else is in the folder (update = run the new vendor.py)."""
    lock = json.loads((HN / "hn-foundation.lock.json").read_text())
    assert (HN / "dist/VERSION").read_text().strip() == "1.3.0" and "1.3.0" in json.dumps(lock)
    sums = dict(reversed(line.split()) for line in (HN / "dist/SHA256SUMS").read_text().splitlines() if line.strip())
    files = {str(f.relative_to(HN)): hashlib.sha256(f.read_bytes()).hexdigest() for f in HN.rglob("*") if f.is_file() and f.name != "hn-foundation.lock.json"}
    assert files == lock["files"]
    for rel, digest in sums.items():  # the release's own list as well, for the parts that are shipped here
        rel = rel.lstrip("*./").removeprefix("dist/")
        if f"dist/{rel}" in files:
            assert files[f"dist/{rel}"] == digest, rel


def test_pages_load_the_frame_in_order_and_offer_four_looks(client):
    html = client.get("/jobs").text
    order = ["/static/look.js", "/static/hn/dist/hn-boot.js", "/static/hn/dist/hn-foundation.css", "/static/ksc.brand.css", "/static/app.css", "/static/hn/dist/hn-foundation.js", "/static/app.js"]
    assert [html.index(x) for x in order] == sorted(html.index(x) for x in order)
    tags = [dict(re.findall(r'(data-hn-[a-z]+)="([^"]*)"', x)) for x in re.findall(r"<script[^>]*data-hn-prefix[^>]*>", html)]
    want = {"data-hn-prefix": "ksc", "data-hn-design": "classic", "data-hn-skins": SKINS.replace("{v}", VERSION)}
    assert tags == [want, want]
    assert re.search(r"<script[^>]*hn-foundation\.js[^>]*data-hn-auto", html)
    login = client.get("/login").text
    assert "/static/look.js" in login and "/static/hn/dist/hn-boot.js" in login
    # the old frame's choices (cookies) are read once
    look = (ROOT / "static/look.js").read_text()
    assert "ksc.theme" in look and "nav=mini" in look


@pytest.mark.parametrize("name", ["arena", "dense"])
def test_the_chosen_look_is_served_within_the_csp(client, name):
    for url, shared in ((f"/static/hn/dist/skins/{name}.css", True), (f"/static/skins/{name}.css", False)):
        r = client.get(url)
        assert r.status_code == 200 and r.headers["content-type"].startswith("text/css") and r.headers["x-content-type-options"] == "nosniff"
        assert "style-src 'self'" in r.headers["content-security-policy"]
        assert not re.search(r"url\(|@import", r.text), "a look loads nothing else"
        assert (f"--hn-skin: {name}" in r.text) is shared
    css = re.sub(r"/\*.*?\*/", "", (ROOT / f"static/skins/{name}.css").read_text(), flags=re.S)
    depth, start, heads = 0, 0, []  # every rule, also inside @media, belongs to this look: nobody else's screen changes
    stack = []
    for i, ch in enumerate(css):
        if ch == "{":
            head = css[start:i].strip()
            if not any(h.startswith(":root") for h in stack):
                heads.append(head)
            stack.append(head)
            start = i + 1
        elif ch == "}":
            stack.pop()
            start = i + 1
        elif ch == ";":
            start = i + 1
    assert heads and all(h.startswith((f':root[data-skin="{name}"]', "@media")) for h in heads), heads


def test_static_files_are_compressed_and_pages_are_not(client):
    assert client.get("/static/app.css", headers={"accept-encoding": "gzip"}).headers.get("content-encoding") == "gzip"
    assert "content-encoding" not in client.get("/jobs", headers={"accept-encoding": "gzip"}).headers  # pages carry the CSRF token (BREACH)


def _contrast(a, b):
    def lum(h):
        r, g, bl = (int(h[i:i + 2], 16) / 255 for i in (1, 3, 5))
        f = lambda c: c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
        return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(bl)
    hi, lo = sorted((lum(a), lum(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def test_brand_file_is_text_safe_and_never_overrides_a_state_colour():
    """Both brightnesses in the two layouts of the shared frame. HSF tools/check_contrast.py checks the Arena and Dense looks as well."""
    brand = (ROOT / "static/ksc.brand.css").read_text(encoding="utf-8")
    css = (HN / "dist/hn-foundation.css").read_text(encoding="utf-8")
    assert set(re.findall(r"(--hn-[a-z0-9-]+)\s*:", brand)) == {"--hn-brand", "--hn-brand-strong", "--hn-brand-soft", "--hn-brand-text", "--hn-brand-ring"}
    light_b, dark_b = brand.split('[data-theme="dark"]')
    val = lambda src, name: (re.findall(re.escape(name) + r":\s*(#[0-9a-f]{6})", src) or [None])[0]
    for theme, b, on_primary in (("light", light_b, "#ffffff"), ("dark", dark_b, "#04101f")):
        base = "".join(m[1] for m in re.findall(r'^((?::root, )?\[data-theme="%s"\]) \{(.*?)^\}' % theme, css, flags=re.S | re.M))
        for design in ("classic", "ember"):
            own = "".join(re.findall(r'^\[data-design="%s"\]\[data-theme="%s"\] \{(.*?)^\}' % (design, theme), css, flags=re.S | re.M))
            assert own, (design, theme)
            for ground in ("--hn-bg-page", "--hn-bg-panel", "--hn-bg-head", "--hn-bg-surface"):
                assert _contrast(val(b, "--hn-brand-text"), val(own, ground) or val(base, ground)) >= 4.5, (design, theme, ground)
        assert _contrast(on_primary, val(b, "--hn-brand")) >= 4.5  # label on the primary button


def test_scout_is_the_single_brand_mascot_with_a_placement_budget(client):
    import struct

    def width(f):  # PNG IHDR width, no imaging dependency
        return struct.unpack(">I", (imgs / f).read_bytes()[16:20])[0]

    imgs = ROOT / "static/img/scout"
    assert not list(imgs.glob("scout-temp-*")) and not list(imgs.glob("scout-ksc-*"))  # earlier pictures fully replaced
    assert [width(f"scout-{n}.png") for n in (32, 176, 352)] == [32, 176, 352]
    assert (ROOT.parent / "docs/brand/scout-card.webp").is_file() and (ROOT.parent / "scripts/brand_crop.py").is_file()
    client.cookies.set("lang", "ko")
    # (page, number of Scout hero/guide placements outside the sidebar brand): brand + guide only, never repeated cards/lists
    budget = {"/easy": 1, "/tools": 1, "/learn": 1, "/learn/port-ssh": 0, "/learn/tool-nmap": 0, "/web": 0, "/discovery": 0, "/vulns": 0, "/about": 0}
    for p, n in budget.items():
        html = client.get(p).text
        assert '/static/img/scout/scout-176.png' in html and "/static/hn/dist/hn-foundation.css" in html, p
        assert html.count('class="scout ') == n, (p, html.count('class="scout '))
    easy = client.get("/easy").text
    grid = easy[easy.index('class="easy-grid"'):]
    assert "scout" not in grid.lower()  # no Scout in the repeated scenario cards
    assert "/static/img/scout/scout-352.png" in client.get("/about").text
    assert client.get("/static/img/scout/scout-352.png").headers["content-type"] == "image/png"
    assert client.get("/favicon.ico").headers["content-type"] == "image/png"


def test_educational_components_render_real_state(client):
    pid = db.run("INSERT INTO projects(name,created) VALUES('design-lab',0)")
    _use(client, pid)
    client.cookies.set("lang", "en")
    # SafeLabNotice: empty scope warns (default deny), a scope entry shows the real count
    assert 'data-component="safe-lab-notice"' in (h := client.get("/discovery").text) and "scope is empty" in h and "alert safe warn" in h
    scope.add_entry(pid, "127.0.0.1")
    h = client.get("/discovery").text
    assert "Scope: 1" in h and "alert safe warn" not in h
    # EmptyLearningState: no assets yet -> empty state with a real learning card link
    h = client.get("/assets").text
    assert 'data-component="empty-learning-state"' in h and 'href="/learn/concept-ip"' in h
    # GuidedStepCard (4 stages) and PrincipleCard (tagged as explanation, not data)
    assert client.get("/easy").text.count('class="gs-n"') == 4
    h = client.get("/web").text
    assert 'data-component="principle-card"' in h and "not your data" in h
    # ToolCapabilityBadge: all four capability kinds exist and external/learn are never described as runnable
    h = client.get("/tools").text
    for mode in ("run", "import", "external", "learn"):
        assert f'data-capability="{mode}"' in h, mode
    assert 'data-capability="run"' in client.get("/tools/nmap").text
    h = client.get("/tools/metasploit").text
    assert 'data-capability="learn"' in h and "KSC does not run it" in h
