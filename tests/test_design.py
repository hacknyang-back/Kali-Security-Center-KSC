"""Design-system / Scout integration: one mascot source, vendored tokens unchanged, educational components render with real state."""
import hashlib
import re
from pathlib import Path

from ksc import db, scope


ROOT = Path(__file__).parent.parent / "ksc"
HN = ROOT / "static/hn"  # hacknyang-design-system 1.0.0 from LAC v1.1.0, vendored unchanged (ksc/static/hn/KSC.md)
KSC_OWNED = {"KSC.md", "LICENSE", "css/brands/ksc.css"}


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


def test_design_system_package_is_vendored_unchanged():
    """Every package file matches the package's own SHA256SUMS; the only additions are the three KSC-owned files."""
    assert (HN / "VERSION").read_text().strip() == "1.0.0"
    sums = dict(reversed(line.split()) for line in (HN / "SHA256SUMS").read_text().splitlines() if line.strip())
    present = {str(f.relative_to(HN)) for f in HN.rglob("*") if f.is_file()}
    for rel, digest in sums.items():
        if rel.startswith("examples/"):  # reference pages with fake sample numbers: deliberately not shipped
            assert rel not in present
            continue
        assert hashlib.sha256((HN / rel).read_bytes()).hexdigest() == digest, rel
    unlisted = present - set(sums) - KSC_OWNED
    assert unlisted == {"SHA256SUMS", "README.md", "INTEGRATION.md", "LICENSES.md", "fonts/README.md"}, unlisted
    # the files the pages load are the vendored ones, in the documented order: tokens -> brand -> product CSS
    html = (ROOT / "templates/base.html").read_text(encoding="utf-8")
    assert html.index("/static/hn/css/hn-tokens.css") < html.index("/static/hn/css/brands/ksc.css") < html.index("/static/app.css")


def _contrast(a, b):
    def lum(h):
        r, g, bl = (int(h[i:i + 2], 16) / 255 for i in (1, 3, 5))
        f = lambda c: c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
        return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(bl)
    hi, lo = sorted((lum(a), lum(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def test_brand_file_is_text_safe_and_never_overrides_a_state_colour():
    brand = (HN / "css/brands/ksc.css").read_text(encoding="utf-8")
    tokens = (HN / "css/hn-tokens.css").read_text(encoding="utf-8")
    assert set(re.findall(r"(--hn-[a-z0-9-]+)\s*:", brand)) == {"--hn-brand", "--hn-brand-strong", "--hn-brand-soft", "--hn-brand-text", "--hn-brand-ring"}
    light_b, dark_b = brand.split('[data-theme="dark"]')
    light_t, dark_t = tokens.split('[data-theme="dark"]')[:2]
    for b, tk, on_primary in ((light_b, light_t, "#ffffff"), (dark_b, dark_t, "#04101f")):
        val = lambda src, name: re.search(name + r":\s*(#[0-9a-f]{6})", src).group(1)
        for ground in ("--hn-bg-page", "--hn-bg-panel", "--hn-bg-head", "--hn-bg-surface"):
            assert _contrast(val(b, "--hn-brand-text"), val(tk, ground)) >= 4.5, ground
        assert _contrast(on_primary, val(b, "--hn-brand")) >= 4.5  # label on the primary button


def test_scout_is_the_single_brand_mascot_with_a_placement_budget(client):
    import struct

    def width(f):  # PNG IHDR width, no imaging dependency
        return struct.unpack(">I", (imgs / f).read_bytes()[16:20])[0]

    imgs = ROOT / "static/img/scout"
    assert not list(imgs.glob("scout-temp-*"))  # temporary crops fully replaced
    assert width("scout-ksc-master.png") >= 1000 and width("scout-ksc-512.png") == 512
    client.cookies.set("lang", "ko")
    # (page, number of Scout hero/guide placements outside the sidebar brand): brand + guide only, never repeated cards/lists
    budget = {"/easy": 1, "/tools": 1, "/learn": 1, "/learn/port-ssh": 0, "/learn/tool-nmap": 0, "/web": 0, "/discovery": 0, "/vulns": 0, "/about": 0}
    for p, n in budget.items():
        html = client.get(p).text
        assert '/static/img/scout/scout-ksc-128.png' in html and "/static/hn/css/hn-tokens.css" in html, p
        assert html.count('class="scout ') == n, (p, html.count('class="scout '))
    easy = client.get("/easy").text
    grid = easy[easy.index('class="easy-grid"'):]
    assert "scout" not in grid.lower().replace("scout-ksc", "")  # no Scout in the repeated scenario cards
    assert "/static/img/scout/scout-ksc-512.png" in client.get("/about").text
    assert client.get("/static/img/scout/scout-ksc-512.png").headers["content-type"] == "image/png"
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
