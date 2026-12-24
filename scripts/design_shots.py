"""Design review captures: the same pages before/after a UI change, plus JS/HTTP error and horizontal-overflow checks.

Usage: KSC_URL=http://127.0.0.1:8011 KSC_PASS=... [KSC_INIT_PASS=...] .venv/bin/python scripts/design_shots.py <outdir> [--seed]
- `--seed` creates a project scoped to 127.0.0.1 and runs one real local nmap scan (the isolated self-test target); without it
  the pages are captured in the "no project" teaching state and the project-empty state.
Every page is captured ko/dark, ko/light, en/dark, en/light at 1440 px; a subset also at 420 px. Exit 1 on console errors,
HTTP >= 400 (other than expected ones) or horizontal overflow.
"""
import os
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

URL = os.environ.get("KSC_URL", "http://127.0.0.1:8000")
PW = os.environ["KSC_PASS"]
OUT = Path(sys.argv[1])
OUT.mkdir(parents=True, exist_ok=True)
PAGES = ["/", "/projects", "/assets", "/jobs", "/easy", "/easy/network?step=0", "/tools", "/tools/nmap", "/discovery", "/vulns", "/web",
         "/system", "/ad", "/container", "/traffic", "/learn", "/learn/port-ssh", "/learn/tool-nmap", "/about", "/settings", "/trust", "/ai"]
PHONE = ["/", "/easy", "/tools", "/projects", "/discovery", "/learn/port-ssh"]
errors = []
# The captures are published: hide the host's private LAN address (loopback stays visible).
MASK = r"""() => { const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT); let n;
  while ((n = w.nextNode())) n.nodeValue = n.nodeValue.replace(/\b(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}\b/g, (m, a, b) => (a === '127' ? m : a + '.' + b + '.•••.•••')); }"""


def name(path):
    return path.strip("/").replace("/", "_").replace("?", "_").replace("=", "") or "dashboard"


def main():
    seed = "--seed" in sys.argv
    with sync_playwright() as p:
        b = p.chromium.launch(executable_path=os.environ.get("CHROMIUM", "/usr/bin/chromium"))
        ctx = b.new_context(viewport={"width": 1440, "height": 900})
        pg = ctx.new_page()
        pg.on("console", lambda m: m.type == "error" and errors.append(f"{pg.url}: {m.text}"))
        pg.on("pageerror", lambda e: errors.append(f"{pg.url}: pageerror {e}"))
        pg.on("response", lambda r: r.status >= 400 and errors.append(f"HTTP {r.status} {r.url}"))
        ctx.add_cookies([{"name": "lang", "value": "ko", "url": URL}, {"name": "theme", "value": "dark", "url": URL}])
        pg.goto(URL + "/login")
        pg.screenshot(path=OUT / "login-ko-dark.png")
        pg.fill("#p", os.environ.get("KSC_INIT_PASS", PW))
        pg.click("button.btn.primary")
        if os.environ.get("KSC_INIT_PASS"):
            pg.wait_for_url("**/account/password")
            pg.fill("#c", os.environ["KSC_INIT_PASS"]); pg.fill("#n", PW); pg.fill("#f", PW)
            pg.click("form .btn.primary")
            pg.wait_for_url("**/account/password?ok=1", timeout=10_000)
        errors.clear()
        if seed:
            pg.goto(URL + "/projects")
            if "Design lab" not in pg.content():
                pg.fill("#pn", "Design lab"); pg.fill("#pp", "UI capture on 127.0.0.1")
                pg.click("form.card .btn.primary")
                pg.fill("#sv", "127.0.0.1"); pg.click("#scope .btn.primary")
            pg.goto(URL + "/discovery")
            pg.fill("#target", "127.0.0.1"); pg.select_option("select[name=ports]", "common")
            pg.locator("[data-cmd-preview]", has_text="21,22,23").wait_for()
            pg.click("[data-run]"); pg.wait_for_url("**/jobs/*")
            pg.wait_for_selector(".badge.st-success, .badge.st-failed", timeout=180_000)
        for lang in ("ko", "en"):
            for theme in ("dark", "light"):
                ctx.add_cookies([{"name": "lang", "value": lang, "url": URL}, {"name": "theme", "value": theme, "url": URL}])
                ctx.add_init_script(f"localStorage.setItem('ksc.theme','{theme}')")
                for path in PAGES:
                    pg.goto(URL + path)
                    pg.evaluate("document.querySelectorAll('details').forEach(d => d.open = true)")
                    pg.wait_for_timeout(300)
                    pg.evaluate(MASK); pg.screenshot(path=OUT / f"{name(path)}-{lang}-{theme}-1440.png", full_page=True)
        ctx.add_cookies([{"name": "lang", "value": "ko", "url": URL}, {"name": "theme", "value": "dark", "url": URL}])
        for w, h in ((768, 1024), (420, 900)):
            pg.set_viewport_size({"width": w, "height": h})
            for path in PAGES:
                pg.goto(URL + path)
                if path in PHONE:
                    pg.evaluate(MASK); pg.screenshot(path=OUT / f"{name(path)}-ko-dark-{w}.png", full_page=True)
                if pg.evaluate("document.documentElement.scrollWidth > window.innerWidth + 1"):
                    errors.append(f"horizontal overflow at {w}px: {path}")
        b.close()
    print("captures:", OUT.resolve())
    if errors:
        print("ERRORS:\n" + "\n".join(errors))
        sys.exit(1)
    print("capture check passed: no console/HTTP errors, no horizontal overflow")


if __name__ == "__main__":
    main()
