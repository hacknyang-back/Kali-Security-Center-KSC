"""Screen audit: every screen at 1440 / 768 / 390 px x light / dark x ko / en in the Classic look, and in Ember, Arena and Dense
for ko-light and en-dark (the looks share one page, so the content is the same), with console, HTTP and layout checks.

Usage:
  KSC_URL=http://127.0.0.1:8011 KSC_PASS=... python scripts/ui_audit.py <outdir> [--shots] [--only PATH_SUBSTRING] [--design classic|ember|arena|dense]

The instance should already hold a project with real results (scripts/ui_check.py with the KSC_LAB_* variables seeds one on
127.0.0.1). Detail screens (finding, job, asset, project, HTML report) are found by following the links on the list screens,
so nothing is hard-coded to an id. Without a project the same screens are audited in their teaching state.

Checks per screen and combination:
  - console errors and uncaught page errors
  - HTTP responses >= 400 (document, CSS, JS, fonts, images, API)
  - horizontal overflow of the page
  - content that spills out of its card, a heading row wider than its card, text squeezed into a 1-2 character column
`--shots` also saves a viewport capture of the main screens (ko, 1440 px, light and dark) with private LAN addresses masked.
Exit 1 when anything is found; the full list goes to <outdir>/audit.txt.
"""
import os
import re
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

URL = os.environ.get("KSC_URL", "http://127.0.0.1:8000")
PW = os.environ["KSC_PASS"]
OUT = Path(sys.argv[1] if len(sys.argv) > 1 and not sys.argv[1].startswith("--") else "audit")
OUT.mkdir(parents=True, exist_ok=True)
ONLY = sys.argv[sys.argv.index("--only") + 1] if "--only" in sys.argv else ""

STATIC = ["/", "/projects", "/assets", "/discovery", "/jobs", "/vulns", "/web", "/remediation", "/reports", "/system", "/ad", "/traffic",
          "/wireless", "/threat", "/container", "/forensics", "/crypto", "/kb", "/ai", "/settings", "/trust", "/about", "/account/password",
          "/easy", "/easy/network", "/easy/network?step=1", "/easy/network?step=5", "/easy/web?step=2", "/easy/packet?step=0",
          "/easy/crypto?step=0", "/easy/forensics?step=1", "/easy/vuln?step=4", "/easy/ad?step=0",
          "/tools", "/tools?area=crypto", "/tools?mode=external&status=missing", "/tools?q=zzzz", "/tools?q=osint", "/tools/nmap", "/tools/nuclei",
          "/tools/rockyou", "/tools/pingcastle", "/tools/volatility3", "/tools/metasploit", "/tools/urlscan", "/tools/whatsmyname",
          "/tools/compare/nmap-netdiscover", "/tools/compare/burp-zap",
          "/learn", "/learn/port-ssh", "/learn/tool-nmap", "/learn/concept-hash", "/learn/concept-tls", "/learn/concept-dns", "/learn/concept-ip",
          "/learn/vuln-cookie-flags", "/learn/tool-urlscan", "/learn/tool-whatsmyname", "/learn/tool-forensically"]
MAIN = ["/", "/discovery", "/vulns", "/web", "/assets", "/jobs", "/remediation", "/reports", "/easy", "/tools", "/tools?q=osint",
        "/tools/urlscan", "/learn", "/learn/port-ssh", "/projects", "/ai", "/trust", "/about", "/settings"]
COMBOS = [("classic", w, theme, lang) for w in (1440, 768, 390) for theme in ("light", "dark") for lang in ("ko", "en")]
COMBOS += [(d, w, theme, lang) for d in ("ember", "arena", "dense") for w in (1440, 768, 390) for theme, lang in (("light", "ko"), ("dark", "en"))]
if "--design" in sys.argv:
    COMBOS = [c for c in COMBOS if c[0] == sys.argv[sys.argv.index("--design") + 1]]
HEIGHT = {1440: 900, 768: 1024, 390: 844}

OPEN_JS = "document.querySelectorAll('details.rt-more').forEach(d => d.open = true)"
LAYOUT_JS = """() => {
  const bad = [];
  const skip = el => el.closest('.table-wrap, pre, .cmd, svg, .stepper, details:not([open]), .rt-featured, .term');
  for (const card of document.querySelectorAll('.card, .learn-panel, .sheet section')) {
    const r = card.getBoundingClientRect();
    for (const el of card.querySelectorAll('*')) {
      if (skip(el) || !el.getClientRects().length) continue;
      const e = el.getBoundingClientRect();
      if (e.width && e.right > r.right + 1) { bad.push('spills out of card by ' + Math.round(e.right - r.right) + 'px: ' + (el.className || el.tagName) + ' "' + (el.textContent || '').replace(/\\s+/g, ' ').trim().slice(0, 40) + '"'); break; }
    }
  }
  for (const head of document.querySelectorAll('.card-head, .section-title, .page-head, .rt-head')) {
    if (!head.getClientRects().length || head.closest('details:not([open])')) continue;
    if (head.scrollWidth > head.clientWidth + 1) bad.push('heading row overflows by ' + (head.scrollWidth - head.clientWidth) + 'px: "' + (head.textContent || '').replace(/\\s+/g, ' ').trim().slice(0, 40) + '"');
  }
  for (const el of document.querySelectorAll('li, td, th, p, span, h2, h3, dd')) {
    const tx = (el.textContent || '').trim();
    if (tx.length < 8 || el.closest('svg') || !el.getClientRects().length) continue;
    const e = el.getBoundingClientRect();
    if (e.width > 0 && e.width < 34 && e.height > 70) bad.push('vertical text: ' + tx.slice(0, 40));
  }
  // the page body scrolls inside the shared frame (.hn-main), so its own width counts as well as the window's
  const de = document.documentElement, main = document.querySelector('.hn-main');
  if (main && main.scrollWidth > main.clientWidth + 1) bad.push('page body overflows by ' + (main.scrollWidth - main.clientWidth) + 'px');
  if (de.scrollWidth > window.innerWidth + 1) {
    let worst = null, by = 0;
    for (const el of document.body.querySelectorAll('*')) {
      if (!el.getClientRects().length || el.closest('.table-wrap, pre, .term, .stepper, .rt-featured')) continue;
      const over = el.getBoundingClientRect().right - window.innerWidth;
      if (over > by) { by = over; worst = el; }
    }
    bad.push('horizontal overflow ' + (de.scrollWidth - window.innerWidth) + 'px' + (worst ? ' (widest: ' + (worst.className || worst.tagName) + ' "' + (worst.textContent || '').replace(/\\s+/g, ' ').trim().slice(0, 30) + '")' : ''));
  }
  return [...new Set(bad)].slice(0, 6);
}"""
# Captures are published: hide the host's private LAN address (loopback and documentation ranges stay visible).
MASK = r"""() => { const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT); let n;
  while ((n = w.nextNode())) n.nodeValue = n.nodeValue.replace(/\b(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}\b/g,
    (m, a, b) => (a === '127' || (a === '192' && b === '0') ? m : a + '.' + b + '.•••.•••')); }"""


def slug(path):
    return re.sub(r"[^a-z0-9]+", "-", path.lower()).strip("-") or "dashboard"


def discover(pg):
    """Detail screens reachable from the lists: project, asset, jobs (one per tool), findings (one per status), HTML report."""
    found = []

    def links(page, pattern):
        pg.goto(URL + page)
        return list(dict.fromkeys(h for h in pg.eval_on_selector_all("a[href]", "els => els.map(e => e.getAttribute('href'))") if re.fullmatch(pattern, h or "")))

    proj = links("/projects", r"/projects/\d+")
    found += proj[:1]
    found += links("/assets", r"/assets/\d+")[:1]
    pg.goto(URL + "/jobs")
    rows = pg.eval_on_selector_all("tbody tr", "rs => rs.map(r => [r.querySelector('a[href^=\"/jobs/\"]')?.getAttribute('href'), r.innerText])")
    seen = []
    for href, text in rows:
        key = [c.strip() for c in text.split("\t")][3:7:3]  # tool and status
        if href and key not in seen:
            seen.append(key); found.append(href)
    found = found[:40]
    finds = links("/vulns", r"/findings/\d+")
    found += finds[:4] + links("/remediation", r"/findings/\d+")[:3]
    if proj:
        found.append(f"/reports/{proj[0].rsplit('/', 1)[1]}/report.html")
    return list(dict.fromkeys(found))


def main():
    problems = []
    with sync_playwright() as p:
        b = p.chromium.launch(executable_path=os.environ.get("CHROMIUM", "/usr/bin/chromium"))
        ctx = b.new_context(viewport={"width": 1440, "height": 900})
        pg = ctx.new_page()
        where = {"v": ""}
        note = lambda s: problems.append(f"[{where['v']}] {s}")
        pg.on("console", lambda m: m.type == "error" and note(f"console: {m.text[:200]}"))
        pg.on("pageerror", lambda e: note(f"pageerror: {str(e)[:200]}"))
        pg.on("response", lambda r: r.status >= 400 and note(f"HTTP {r.status} {r.url.replace(URL, '')}"))

        # anonymous screen first
        for design, w, theme, lang in COMBOS:
            ctx.add_cookies([{"name": "lang", "value": lang, "url": URL}, {"name": "theme", "value": theme, "url": URL}])
            ctx.add_init_script(f"localStorage.setItem('ksc.theme','{theme}');localStorage.setItem('ksc.design','{design}')")
            pg.set_viewport_size({"width": w, "height": HEIGHT[w]})
            where["v"] = f"/login {design} {w} {theme} {lang}"
            pg.goto(URL + "/login"); pg.wait_for_timeout(150)
            for s in pg.evaluate(LAYOUT_JS):
                note(s)
            if "--shots" in sys.argv and w == 1440 and lang == "ko":
                pg.screenshot(path=OUT / f"login-{design}-{theme}.png")
        pg.set_viewport_size({"width": 1440, "height": 900})
        where["v"] = "login"
        pg.goto(URL + "/login"); pg.fill("#p", PW); pg.click("button.btn.primary"); pg.wait_for_url(URL + "/")
        pages = STATIC + discover(pg)
        if ONLY:
            pages = [x for x in pages if ONLY in x]
        print(f"{len(pages)} screens x {len(COMBOS)} combinations", flush=True)
        for design, w, theme, lang in COMBOS:
            ctx.add_cookies([{"name": "lang", "value": lang, "url": URL}, {"name": "theme", "value": theme, "url": URL}])
            ctx.add_init_script(f"localStorage.setItem('ksc.theme','{theme}');localStorage.setItem('ksc.design','{design}')")
            pg.set_viewport_size({"width": w, "height": HEIGHT[w]})
            before = len(problems)
            for path in pages:
                where["v"] = f"{path} {design} {w} {theme} {lang}"
                pg.goto(URL + path)
                pg.evaluate(OPEN_JS)
                pg.wait_for_timeout(2300 if path == "/" and "--shots" in sys.argv and w == 1440 else 260)
                for s in pg.evaluate(LAYOUT_JS):
                    note(s)
                if "--shots" in sys.argv and w == 1440 and lang == "ko" and (path in MAIN or re.match(r"/(findings|jobs|assets)/|/reports/\d+/report", path)):
                    pg.evaluate(MASK)
                    pg.screenshot(path=OUT / f"{slug(path)}-{design}-{theme}.png")
            print(f"  {design:7} {w:>4} {theme:5} {lang}: {len(problems) - before} problem(s)", flush=True)
        b.close()
    (OUT / "audit.txt").write_text("\n".join(problems) + ("\n" if problems else ""), encoding="utf-8")
    if problems:
        print(f"PROBLEMS ({len(problems)}), first 60:\n" + "\n".join(problems[:60]))
        sys.exit(1)
    print("Screen audit passed: no console errors, no HTTP errors, no overflow in any combination")


if __name__ == "__main__":
    main()
