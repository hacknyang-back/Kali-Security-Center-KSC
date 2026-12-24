"""Re-shoot every image that README.md and docs/SCREENSHOTS.md show (docs/screenshots/ksc-*.webp and scout-*.webp, 1440x900) from two real instances.
(docs/screenshots/v1.4.2-evidence/ holds the old v1.4.2-era images restored from git; this script never writes there.)

Usage:
  KSC_URL=http://127.0.0.1:8012 KSC_PASS=...                      # instance with a seeded practice project (scripts/ui_check.py, KSC_LAB_*)
  KSC_EMPTY_URL=http://127.0.0.1:8013 KSC_EMPTY_PASS=... [KSC_EMPTY_INIT_PASS=...]   # fresh instance, no project
  python scripts/readme_shots.py docs/screenshots [--only NAME_SUBSTRING]

Nothing is staged for the camera: each shot is a real screen of one of the two instances, in the state the caption says.
Job and finding screens are looked up by tool / status on the list screens, so no id is hard-coded. The host's private LAN
address is masked (loopback and documentation ranges stay), and so is the data folder prefix given in KSC_SHOT_HIDE (shown as "…").
KSC_SHOT_CERT=<pem file> is pasted into the certificate lab for the crypto-cert shot (the lab only parses it locally).
Needs Playwright and Pillow (WebP); exits 1 on a console or HTTP error.
"""
import io
import os
import re
import sys
from pathlib import Path

from PIL import Image
from playwright.sync_api import sync_playwright

LAB, LAB_PW = os.environ.get("KSC_URL", "http://127.0.0.1:8000"), os.environ["KSC_PASS"]
EMPTY, EMPTY_PW = os.environ.get("KSC_EMPTY_URL", ""), os.environ.get("KSC_EMPTY_PASS", "")
OUT = Path(sys.argv[1]); OUT.mkdir(parents=True, exist_ok=True)
ONLY = sys.argv[sys.argv.index("--only") + 1] if "--only" in sys.argv else ""
HIDE = [h for h in os.environ.get("KSC_SHOT_HIDE", "").split(",") if h]
CERT = os.environ.get("KSC_SHOT_CERT", "")
MASK = r"""(hide) => { const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT); let n;
  while ((n = w.nextNode())) { for (const h of hide) n.nodeValue = n.nodeValue.split(h).join('…'); n.nodeValue = n.nodeValue.replace(/\b(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}\b/g,
    (m, a, b) => (a === '127' || a === '0' || (a === '192' && b === '0') ? m : a + '.' + b + '.•••.•••')); } }"""
# name: (instance, path, lang, theme, scroll-to selector or None). Paths starting with "job:" / "finding:" are resolved at run time.
SHOTS = {
    # latest product screens
    "ksc-dashboard": ("empty", "/", "ko", "dark", None), "ksc-dashboard-light": ("empty", "/", "ko", "light", None),
    "ksc-dashboard-project": ("lab", "/", "ko", "dark", None),
    "ksc-easy-center": ("lab", "/easy", "ko", "dark", None), "ksc-easy-center-light": ("lab", "/easy", "ko", "light", None),
    "ksc-easy-center-en": ("lab", "/easy", "en", "dark", None), "ksc-easy-scenario": ("lab", "/easy/network?step=0", "ko", "dark", None),
    "ksc-projects": ("lab", "project:", "ko", "dark", None), "ksc-projects-empty": ("empty", "/projects", "ko", "dark", None),
    "ksc-network-discovery": ("lab", "/discovery", "ko", "dark", None), "ksc-vulnerabilities": ("lab", "/vulns", "ko", "dark", "[data-component=safe-lab-notice]"),
    "ksc-principle-card": ("lab", "/learn/port-ssh", "ko", "dark", None),
    "ksc-ai-center": ("lab", "/ai", "ko", "dark", None), "ksc-ai-center-light": ("lab", "/ai", "ko", "light", None), "ksc-ai-center-en": ("lab", "/ai", "en", "dark", None),
    "ksc-about": ("lab", "/about", "ko", "dark", None), "ksc-about-light": ("lab", "/about", "ko", "light", None),
    "ksc-assets": ("lab", "/assets", "ko", "dark", None), "ksc-jobs-audit": ("lab", "/jobs", "ko", "dark", None),
    "ksc-learning-center": ("lab", "/learn", "ko", "dark", None), "ksc-tool-discovery": ("lab", "/tools", "ko", "dark", None),
    "ksc-trust": ("lab", "/trust", "ko", "dark", None),
    "ksc-osint": ("lab", "/tools?q=osint", "ko", "light", None), "ksc-evidence-trail": ("lab", "finding:reverified", "ko", "light", "[data-component=evidence-trail]"),
    # getting started
    "scout-login": ("anon", "/login", "ko", "dark", None), "scout-project-scope": ("lab", "project:", "ko", "light", None),
    # Easy Center
    "scout-kali-easy-center": ("lab", "/easy", "ko", "dark", ".easy-grid"), "scout-easy-network": ("lab", "/easy/network?step=1", "ko", "dark", None),
    "scout-easy-crypto": ("lab", "/easy/crypto?step=0", "ko", "dark", None), "scout-easy-container": ("lab", "/easy/container?step=0", "ko", "dark", None),
    # run and read results
    "scout-web-preview": ("lab", "/web", "ko", "dark", "form[data-tool-form=webcheck]"), "scout-job-result": ("lab", "job:webcheck@8443", "ko", "dark", None),
    "scout-web-results": ("lab", "job:webcheck@8443", "ko", "dark", "h2:has-text('파싱')"),
    # findings -> remediation -> re-check -> report
    "scout-findings": ("lab", "/vulns", "ko", "dark", "h2:has-text('발견 사항')"), "scout-finding-detail": ("lab", "finding:first", "ko", "dark", None),
    "scout-remediation": ("lab", "/remediation", "ko", "dark", None), "scout-reverified": ("lab", "finding:reverified", "ko", "dark", None),
    "scout-reports": ("lab", "/reports", "ko", "dark", None), "scout-report-html": ("lab", "report:", "ko", "light", None),
    "scout-dashboard-project": ("lab", "/", "ko", "dark", ".donut-wrap"), "scout-kali-security-assessment": ("empty", "/vulns", "ko", "dark", None),
    # imports
    "scout-import-openvas": ("lab", "job:openvas", "ko", "dark", None), "scout-import-pingcastle": ("lab", "job:pingcastle", "ko", "dark", None),
    "scout-import-suricata": ("lab", "job:suricata", "ko", "dark", None), "scout-import-trivy": ("lab", "job:trivy", "ko", "dark", None),
    "scout-import-checkov": ("lab", "job:checkov", "ko", "dark", None), "scout-import-lynis": ("lab", "job:lynis", "ko", "dark", None),
    "scout-import-airodump": ("lab", "job:airodump", "ko", "dark", None), "scout-edu-sample": ("empty", "/traffic", "ko", "dark", ".sample-card"),
    # learning and knowledge
    "scout-learn-center": ("lab", "/learn", "ko", "dark", ".learn-group"), "scout-kali-learning": ("lab", "/learn/concept-tls", "ko", "dark", ".viz-box"),
    "scout-learn-dns": ("lab", "/learn/concept-dns", "ko", "dark", ".viz-box"), "scout-learn-port": ("lab", "/learn/port-ssh", "ko", "dark", None),
    "scout-crypto-hash": ("lab", "/crypto", "ko", "dark", None), "scout-crypto-cert": ("lab", "/crypto", "ko", "dark", "#pem"),
    "scout-kb": ("lab", "/kb", "ko", "dark", None), "scout-tool-compare": ("lab", "/tools/compare/nmap-netdiscover", "ko", "dark", None),
    "scout-kali-dashboard": ("empty", "/", "ko", "dark", "[data-sysmon]"), "scout-kali-tool-discovery": ("lab", "/tools", "ko", "dark", ".tool-grid"),
    "scout-trust": ("lab", "/trust", "ko", "light", None),
    # languages and themes
    "scout-light-ko": ("lab", "/learn/concept-tls", "ko", "light", None), "scout-en-dark": ("lab", "/easy", "en", "dark", None),
    "scout-light-findings": ("lab", "/remediation", "ko", "light", None), "scout-en-learn": ("lab", "/learn/port-ssh", "en", "dark", None),
}
errors = []
ROOT = Path(__file__).resolve().parent.parent
BANNER = """<!doctype html><meta charset="utf-8"><style>
@font-face { font-family: Pretendard; font-weight: 45 920; src: url("file://%(root)s/ksc/static/fonts/PretendardVariable.woff2") format("woff2"); }
* { box-sizing: border-box; margin: 0; }
body { width: 1600px; height: 640px; overflow: hidden; position: relative; font-family: Pretendard, sans-serif; color: #f3f6fb;
  background: radial-gradient(circle at 196px 150px, transparent 0 118px, rgba(77,163,255,.20) 118px 119.5px, transparent 119.5px 232px,
    rgba(77,163,255,.13) 232px 233.5px, transparent 233.5px 372px, rgba(77,163,255,.08) 372px 373.5px, transparent 373.5px),
    linear-gradient(135deg, #0b1830 0%%, #0d2147 55%%, #0a1a38 100%%); }
.copy { position: absolute; left: 96px; top: 62px; width: 640px; }
.copy img { width: 172px; height: auto; display: block; margin-left: -8px; }
h1 { font-size: 86px; font-weight: 800; letter-spacing: -.035em; line-height: 1; margin-top: 26px; white-space: nowrap; }
h1 small { display: block; font-size: 30px; font-weight: 650; letter-spacing: -.01em; color: #9fb4d4; margin-bottom: 10px; }
h1 b { color: #4da3ff; font-weight: 800; }
.sub { font-size: 25px; font-weight: 500; color: #b8c7de; margin-top: 20px; letter-spacing: -.01em; white-space: nowrap; }
.sub b { display: block; font-size: 31px; font-weight: 700; color: #8cc4ff; margin-bottom: 6px; }
.chips { display: flex; gap: 12px; margin-top: 30px; }
.chips span { font-size: 22px; font-weight: 600; padding: 9px 22px; border-radius: 999px; border: 1px solid rgba(140,196,255,.34); background: rgba(77,163,255,.10); color: #dbe8fb; }
.shot { position: absolute; border-radius: 14px; overflow: hidden; border: 1px solid rgba(140,196,255,.28); box-shadow: 0 30px 80px rgba(0,0,0,.55); }
.shot img { display: block; width: 100%%; }
.s1 { left: 900px; top: 44px; width: 860px; } .s2 { left: 790px; top: 268px; width: 900px; }
</style>
<div class="copy"><img src="file://%(root)s/ksc/static/img/scout/scout-ksc-512.png" alt="">
<h1><small>HackNyang</small>KSC <b>Scout</b></h1><p class="sub"><b>Kali Security Center</b>Kali Linux 보안 진단 및 실습 교육 플랫폼</p>
<div class="chips"><span>진단</span><span>학습</span><span>조치·재검증</span></div></div>
<div class="shot s1"><img src="file://%(out)s/ksc-easy-center.webp"></div><div class="shot s2"><img src="file://%(out)s/ksc-dashboard-project.webp"></div>"""


def banner(browser):
    """README banner (1600x640): the product name, Scout and two of the shots made above. No screen content is drawn by hand."""
    html = OUT.resolve() / "_banner.html"
    html.write_text(BANNER % {"root": ROOT, "out": OUT.resolve()}, encoding="utf-8")
    pg = browser.new_context(viewport={"width": 1600, "height": 640}).new_page()
    pg.goto(html.as_uri()); pg.evaluate("document.fonts.ready"); pg.wait_for_timeout(300)
    Image.open(io.BytesIO(pg.screenshot())).convert("RGB").save(OUT / "scout-banner.webp", "WEBP", quality=88, method=6)
    html.unlink(); print("shot banner", flush=True)


def login(ctx, url, pw, init=None):
    pg = ctx.new_page()
    pg.on("console", lambda m: m.type == "error" and errors.append(f"{pg.url}: {m.text[:160]}"))
    pg.on("response", lambda r: r.status >= 400 and errors.append(f"HTTP {r.status} {r.url}"))
    pg.goto(url + "/login"); pg.fill("#p", init or pw); pg.click("button.btn.primary")
    if init:
        pg.wait_for_url("**/account/password")
        pg.fill("#c", init); pg.fill("#n", pw); pg.fill("#f", pw); pg.click("form .btn.primary")
        pg.wait_for_url("**/account/password?ok=1", timeout=10_000)
    else:
        pg.wait_for_url(url + "/")
    return pg


def resolve(pg, url, path, cache):
    """job:<tool>[@text], finding:first|reverified, project:, report: -> the real path on this instance."""
    if ":" not in path.split("/")[0]:
        return path
    if not cache:
        pg.goto(url + "/jobs")
        rows = pg.eval_on_selector_all("tbody tr", "rs => rs.map(r => [r.querySelector('a[href^=\"/jobs/\"]')?.getAttribute('href'), r.innerText])")
        cache["jobs"] = list(reversed(rows))  # the list is newest first: the first run of a tool is the one that found things
        pg.goto(url + "/projects")
        proj = next(h for h in pg.eval_on_selector_all("a[href]", "els => els.map(e => e.getAttribute('href'))") if re.fullmatch(r"/projects/\d+", h or ""))
        cache["project:"], cache["report:"] = proj, f"/reports/{proj.rsplit('/', 1)[1]}/report.html"
        pg.goto(url + "/vulns")
        cache["finding:first"] = pg.locator("a[href^='/findings/']").first.get_attribute("href")
        pg.goto(url + "/remediation")
        rows = pg.eval_on_selector_all("a[href^='/findings/']", "els => els.map(e => [e.getAttribute('href'), (e.closest('tr, li, .card') || e).innerText])")
        cache["finding:reverified"] = next((h for h, tx in rows if "재검증: 재현 안 됨" in tx or "not reproduced" in tx), cache["finding:first"])
    if path.startswith("job:"):  # job:<tool>[@text in the row], e.g. job:webcheck@8443
        tool, _, part = path[4:].partition("@")
        return next(h for h, tx in cache["jobs"] if h and tool in tx.lower().split() and part in tx)
    return cache[path]


def main():
    with sync_playwright() as p:
        b = p.chromium.launch(executable_path=os.environ.get("CHROMIUM", "/usr/bin/chromium"))
        new = lambda: b.new_context(viewport={"width": 1440, "height": 900})
        ctxs = {"anon": new(), "lab": new()}
        pages = {"anon": ctxs["anon"].new_page(), "lab": login(ctxs["lab"], LAB, LAB_PW)}
        urls = {"anon": LAB, "lab": LAB, "empty": EMPTY}
        if EMPTY:
            ctxs["empty"] = new(); pages["empty"] = login(ctxs["empty"], EMPTY, EMPTY_PW, os.environ.get("KSC_EMPTY_INIT_PASS"))
        errors.clear()
        cache = {}
        for name, (inst, path, lang, theme, target) in SHOTS.items():
            if ONLY and ONLY not in name:
                continue
            if inst not in pages:
                print("skip (no empty instance):", name); continue
            pg, url = pages[inst], urls[inst]
            ctxs[inst].add_cookies([{"name": "lang", "value": lang, "url": url}, {"name": "theme", "value": theme, "url": url}])
            ctxs[inst].add_init_script(f"localStorage.setItem('ksc.theme','{theme}')")
            pg.goto(url + resolve(pg, url, path, cache if inst == "lab" else {}))
            pg.wait_for_timeout(2400 if path == "/" else 400)  # dashboard: two monitor samples
            if name == "web-preview":  # the planned command appears once a target in scope is typed (nothing is run)
                pg.locator("form[data-tool-form=webcheck] input[name=target]").fill("https://127.0.0.1:8443/")
                pg.locator("form[data-tool-form=webcheck] [data-cmd-preview]", has_text="127.0.0.1").wait_for()
            if name == "crypto-cert" and CERT:  # a real parse of the practice server's own self-signed certificate
                pg.fill("#pem", Path(CERT).read_text(encoding="utf-8"))
                pg.click("form[data-crypto=cert] button.btn.primary")
                pg.locator("form[data-crypto=cert] [data-out]:not([hidden])").wait_for()
            if target:
                loc = pg.locator(target).first
                if loc.count():
                    loc.evaluate("el => { el.style.scrollMarginTop = '20px'; el.scrollIntoView({block: 'start'}); }")  # .hn-main scrolls, not the window
                    pg.wait_for_timeout(250)
                else:
                    print("  note: scroll target not found for", name, target)
            pg.evaluate(MASK, HIDE)
            Image.open(io.BytesIO(pg.screenshot())).convert("RGB").save(OUT / f"{name}.webp", "WEBP", quality=84, method=6)
            print("shot", name, flush=True)
        if not ONLY or ONLY in "scout-banner":
            banner(b)
        b.close()
    if errors:
        print("ERRORS:\n" + "\n".join(errors[:30])); sys.exit(1)
    print("screenshots:", OUT.resolve())


if __name__ == "__main__":
    main()
