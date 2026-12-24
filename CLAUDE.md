# KSC — Kali Security Center

Web GUI that runs real security tools on authorized targets **and** teaches what they do.
"KSC 자체가 하나의 살아 있는 정보보안 교재" — every feature links to learning content.
Full spec: `docs/REQUIREMENTS.md` (product requirements win over tooling preferences).

## Session start
1. Read `PROJECT_STATUS.md` (current milestone + next tasks). 2. `./run.sh` must keep working.
3. Commit after each meaningful unit; update PROJECT_STATUS "다음 작업".

## Run / test
- `./install.sh` (venv only, no sudo) → `./run.sh` (127.0.0.1:8000, first run prints admin password once)
- `./run.sh --restart | --stop | --reset-password`; `KSC_BIND=0.0.0.0` for LAN (warned); `KSC_DATA` for data dir
- Tests: `.venv/bin/python -m pytest -q`
- Browser check: start an instance with a scratch `KSC_DATA` + `KSC_PORT=8010`, then
  `KSC_URL=http://127.0.0.1:8010 KSC_PASS=... [KSC_INIT_PASS=...] .venv/bin/python scripts/ui_check.py <outdir>`
  (Playwright Python + system `/usr/bin/chromium`; the Playwright MCP plugin needs Google Chrome, which is not installed)
- Screen audit (67 screens × 1440/768/390 × light/dark × ko/en; console, HTTP, overflow): `scripts/ui_audit.py <outdir> [--shots]`.
  README / gallery images: `scripts/readme_shots.py docs/screenshots` (same env vars; both need Playwright + Pillow in a separate venv)

## Decisions to keep
- Stack: FastAPI + Jinja2 server-rendered + vanilla JS, SQLite (`~/.local/share/ksc/ksc.db`), no build step, works offline.
- Web process never runs as root. No root broker / sudoers wrappers. nmap raw scans rely on Kali's existing
  `cap_net_raw` on `/usr/lib/nmap/nmap`; otherwise `-sT`.
- Commands: argv arrays only (no shell). Display string = `shlex.join(argv)` of the same argv (`runner.display`).
- Scope: default deny; `scope.check()` on preview AND again inside the job right before exec (DNS re-resolve).
  Hostnames → verified IP passed to tool. Options only from per-tool allow-lists (no free-text options).
- What a target answers and what an imported file holds is input: give it a limit (count, length, memory, time) and escape it where it
  leaves (HTML, Markdown, CSV, a command to copy). Audits are recorded in `docs/security/` for the students who read this repository:
  when, which tool, what was wrong, why, how it was fixed, in the version that fixes it. Never write down a weakness that is still open.
- AI (docs/AI_BOARDING.md): agents observe and propose via `/api/mcp` only; every run goes through `launch.submit()` after human approval.
  Never give the CLI a shell, file tools or the admin session. Unit tests with the fake CLI are not proof of real integration.
- Tool grades A (run) / B (import) / C (education only) in `ksc/content/tools.json`. C → A needs user approval.
- UI strings: `ksc/locales/*.json` as `{key: [ko, en]}`. Learning content: `ksc/content/learn/*.json` ({ko,en}).
- Real data only on dashboards/reports; samples need `is_sample=1`. Unbuilt menus show "준비 중(Mx)".
- CSRF: per-session token (form field `csrf` or header `X-CSRF-Token`) + same-origin check. Middleware reads
  raw body (not `req.form()`, which consumes the stream).
- Version only in `VERSION`.

## graphify

This project has a knowledge graph at graphify-out/ with god nodes, community structure, and cross-file relationships.

Rules:
- When graphify-out/graph.json exists, use the graph before your first grep, search or source-file read for a codebase question, and put this rule in every subagent prompt that explores code. For a precise structural lookup, run a terse `file:line` command — `graphify def NAME`, `graphify callers NAME` / `graphify callees NAME` (add `--depth 3` for callers of callers), `graphify chain FROM TO`, `graphify importers FILE`, `graphify tests NAME`, or `graphify outline FILE`; `callers` already cross-checks with rg, so do not grep again to confirm. Use `graphify query "<question>"` for a broad question about how a feature spans files. Read raw files only for the lines these commands point to. Use `graphify path "<A>" "<B>"` for relationships and `graphify explain "<concept>"` for focused concepts. When the answer is under a Markdown heading, `graphify section "<heading>"` prints that section's text, so the .md need not be opened. These return a scoped subgraph, usually much smaller than GRAPH_REPORT.md or raw grep output.
- If graphify-out/wiki/index.md exists, use it for broad navigation instead of raw source browsing.
- Read graphify-out/GRAPH_REPORT.md only for broad architecture review or when query/path/explain do not surface enough context.
- After modifying code, run `graphify update .` to keep the graph current (AST-only, no API cost).
- A committed graphify-out/graph.json is rewritten whole on every build, so a large diff to it in a pull request is expected. Do not flag it as churn or suggest skipping the graph rebuild or its hooks.
