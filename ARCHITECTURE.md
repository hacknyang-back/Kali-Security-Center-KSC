# ARCHITECTURE

```
ksc/
  __main__.py   entry: refuse root, pick port, first-run admin, uvicorn on 127.0.0.1
  app.py        FastAPI routes + auth/CSRF middleware + page() render helper + NAV (incl. "coming Mx" areas)
  gate.py       first step of every request, before anything is read: which name it was sent to (DNS rebinding) and how large it is
  db.py         SQLite schema/helpers (data dir outside source tree)
  auth.py       scrypt hashes, DB sessions, per-session CSRF token, login rate limit
  scope.py      default-deny target validation (IP/CIDR/host/URL, excludes, DNS re-resolve, public ack); a URL entry authorizes only its scheme+host+port;
                an exclusion always has an address (unresolvable names refused) and an excluded name covers its pinned + current addresses
  launch.py     the one path that starts a diagnostic (UI run and approved AI proposals): scope check, option allow-list, argv, re-check before exec
                (target, used address and exclusions must all be unchanged, otherwise refused: the command is never rebuilt)
  agent.py      AI sessions: Claude Code / Codex adapters, proposals and approval, stop, recovery, experiment record (docs/AI_BOARDING.md)
  agent_mcp.py  ksc-mcp at /api/mcp: read tools + propose_diagnostic, per-session token, bound to one project
  runner.py     job engine: argv exec, process groups, timeout, output cap, cancel, live concurrency limit, shutdown kills running tools, PARSERS registry
  nmap.py       allow-listed option builder (argv + explanations) and XML parser → assets/services
  tools.py      tool registry (content/tools.json) + dpkg/which detection
  content.py    learning cards loader (content/learn/*.json) + educational samples (content/samples.json, never stored)
  sysinfo.py    read-only host monitor: /proc stat/meminfo/net/dev/uptime/loadavg, disk_usage, `ip -j addr` (no root)
  webtools.py / evidence.py / imports.py   web tools, evidence store + tshark/exiftool/dumpcap, result importers
  i18n.py       locales/*.json {key: [ko, en]}
  templates/    Jinja2 pages, macros.html (badges, cmd block, learn panel), _viz_*.html concept diagrams
  static/       app.css (one token layer, dark/light), app.js (prefs, live jobs, command preview, quiz, step viz, toasts,
                confirm <dialog>, busy buttons, data grids), icons.svg, img/, fonts/ (Pretendard + JetBrains Mono, OFL, local),
                hn/ (HackNyang Design System package, unmodified + css/brands/ksc.css; load order tokens → brand → app.css)
```
Flow of a tool run: form → `POST /api/<tool>/preview` (scope.check + build → argv/display/explain) →
`POST /api/<tool>/run` → `runner.submit(argv, pre=re-check)` → thread runs argv → parser → DB → pages read DB only.
Re-verification (`findings.py`): a finding that is `resolved` becomes `reverified` only when a later run of the same tool (1) reached
`success` with complete output and (2) covers the run that detected it. Each parser in `webtools.py` passes `covers(finding, new_job, old_job)`
to `findings.reconcile()`: same URL, same or wider options (nuclei profile/severity, webcheck method, ...). Every URL on which the finding was
seen needs its own clean run after the last hit. Unknown scope (imports, missing job rows) never verifies: only a `not_detected` event with
`scope_unknown`/`scope_differs` is written. `runner` calls `findings.hold()` for failed, cancelled, interrupted or incomplete runs, which writes a
`not_verified` event with the reason and leaves the status alone. Exit code 0 is not proof: parsers return `error` (`no_response`, `no_tls`) when
the tool never reached the target, and the job then ends as `failed`. A new tool needs its own `covers`; without one it never verifies.
Limits (what a target or a file sends is input): `runner._over()` ends a job whose process group passes `memory_limit()` (half of the memory, more on a small machine) or whose
job folder passes the output limit; `db.before_write` lets a parser be cancelled or time out between two writes; `runner.trim()` bounds every stored
summary and sets `trimmed`; `imports.MAX_ITEMS` refuses a file as a whole. Text is escaped where it leaves: Jinja (HTML), `reports._md/_code`
(Markdown), the CSV writer, `|sh` (a command to copy). Nmap gets `-n` with `-sV`/`-sC`: its scripts follow a redirect inside the target's domain.
Meaning of a run: `reports.outcome(job)` (running/failed/partial/findings/none/done) is the one definition used by the job page, `/api/jobs/{id}`,
the dashboard and reports; `reports.coverage(project)` lists the last run per target and tool from job rows only (no "not run" rows).
Evidence trail: `findings.trail(finding)` reads stored links only (asset_id, event → job, job option `evidence_id`) and writes nothing.
Education mode (no project): `/api/<tool>/preview` builds the same argv against RFC 5737 `192.0.2.10` (`app.DEMO`),
returns `demo: true`, the run button stays disabled and `/run` still rejects `no_project`. Sample results render from
`content/samples.json` via the same `_sum_<tool>.html` partials inside a dashed "SAMPLE" card (`_sample.html`).
Dashboard monitor: `GET /api/system` polled every 2 s (paused when hidden or by the user), 60-sample SVG sparklines.
Analysis pipeline (kept separable for future AI): collect (runner) → normalize (parsers) → rule analysis → display.

Easy Center (`ksc/easy.py`, `content/easy.json`, `/easy`, `/easy/{sid}`): scenarios are data — steps of kind
network | run | pick | pickurl | services | local | upload | lab | verify | learn | summary. Nothing new executes:
run steps post to the same `/api/{tool}/preview|run` (forms carry `data-return` so the job id comes back as `?job=`),
uploads use `/api/evidence`, labs include `_lab_*.html`. Choices (net/node/url) are stored only after `scope.check`;
progress lives in `easy_progress(project_id, scenario)`. Post-action redirects accept only `/easy…` (`easy.safe_next`).
Tool Discovery (1.3): `content/tools.json` is the only tool list. `tools.catalog()` merges it with live detection and derives
`mode` (run/import/external/learn; default from grade A/B/C), `status` (installed/missing/windows/service/source/unknown) and
`install_cmd` (apt only when `pkg` is a Kali package and env is kali/service/hardware/dataset). Every screen reads `catalog()`:
`/tools` (filters are GET params), `/tools/{id}`, `/tools/compare/{id}` (`content/compare.json`), the `_related_tools.html` panel
(included right under the page head of discovery/vulns/web/crypto/area templates; `page()` sets `rel_area` when the path is an area key;
`tools.for_area()` orders run → import → external → learn, installed first; 4 featured cards, the rest in `details.rt-more`,
`#work` anchor jumps to the hands-on section), Easy Center's kit/“more tools” and the dashboard.
Adding a tool = one JSON object (id, name, grade, cat, areas, bin, pkg, kind, home, docs, learn, purpose{ko,en}, optional mode/env/req/options/path);
grade A additionally needs a runner spec in `TOOLS`. A third-party website sets `hosted: true`, empty `bin`/`pkg` and optionally `links` (outside sites run by someone else): KSC links to it and never calls it. Adding a comparison = one object in compare.json (rows k ∈ purpose/env/data/output/use/edu).
Adding an Easy scenario = one object in easy.json (steps reuse existing endpoints). `tests/test_discovery.py` checks all references.

Step-through diagrams: `_viz_<name>.html` (`data-steps`, shared `m.viz_controls()`), reused by cards and Easy steps.

UI shell (1.7, HackNyang Shared Foundation 1.3.0, `docs/design/HSF.md`): `NAV` in app.py is the single menu definition (groups → items); `nav_group(path)` derives the breadcrumb group for every page
(longest matching menu prefix). `base.html` renders the menu, the project with its scope and the sign-out form as plain HTML; `shell()` in app.js hands them to `HN.createShell` and removes the plain block, so the page also works when the script does not run. Look, brightness and narrow menu are kept in localStorage (`ksc.design`, `ksc.theme`, `ksc.nav`); only the chosen look's CSS is fetched. `/static` is gzipped, pages never are (CSRF token).
Client behaviours are progressive enhancements over server-rendered HTML: `[data-grid]` tables get sort/quick filter/paging (server GET filters
stay authoritative; rows are never fetched by JS), `form[data-confirm]` opens the shared `<dialog data-confirm-dialog>`, every JSON call goes through
`api()` which turns network/server failures into `{error, message}` + a toast. UI strings for these live in `locales/ux.json`, passed to JS as
`data-l-*` attributes on `<body>` (no inline script, CSP unchanged).
