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

---

제품: KSC / 보안점검 취약점 칼리도구 AI에이전트 교육 / 웹
현황: PROJECT_STATUS.md

## 시작할 때

1. `git gate start`를 돌리고 나온 한 장을 읽는다. 앞서 만든 제품들이 덴 일이다. 없다고 나오면 그대로 일한다. `gate`를 모른다고 나오면 새로 받은 폴더다. 한 번만 `git -c alias.gate='!sh memory/gate.sh' gate start`로 시작한다.
2. 현황 글을 읽고 `git log -3`과 맞춰 본다. 다르면 실제가 맞다. 적힌 할 일은 참고이고, 시킨 일만 한다.

## 끝날 때

1. 현황 글을 새로 쓴다. `memory/STATUS.md`라면 30줄 안.
2. 발행한다면 보안 점검부터 한다. `git gate review`를 치면 이번에 볼 곳이 나온다(처음은 저장소 전체, 그다음은 지난 점검 뒤에 바뀐 곳). 찾은 것을 고치고, 고친 곳을 다시 본다.
   - 브랜치에서 일하면 main에 합치기 전에 `/security-review`를 써도 된다.
   - main에 바로 올렸으면 `/security-review`는 볼 것이 없어 0개로 끝난다. 위에서 나온 말로 시킨다.
3. `memory/LOG.md` 맨 위에 그 버전의 세 줄을 쓰고, 코드를 커밋한 다음 아래 둘을 돌린다. 시험 줄과 점검 줄은 이 명령만 적는다.
   - `git gate test 시험명령`
   - `git gate review 바뀐곳 3 1 /security-review` (바뀐곳이나 전체, 찾은 수, 남은 수, 무엇으로). 문서만 고친 것처럼 아주 작은 버전은 `review 건너뜀 까닭`. 안 했으면 했다고 적지 않는다.
4. 커밋하고 태그를 `git push origin v0.1.0`으로 올린 뒤 Release를 만든다. 세 줄, 시험, 점검 가운데 없는 것이 있으면 push가 막힌다. 막히면 나온 까닭대로 고치고 `git tag -d v0.1.0`으로 태그를 지운 뒤 다시 붙인다. `--no-verify`로 건너뛰거나 `gh release create`로 태그를 만들지 않는다.

## 적는 곳

- 이 저장소는 공개다. **안 고친 약점, 집과 VM의 주소, 계정**은 `memory/private/`에만 적는다. Git에 올라가지 않는다. 남은 약점은 점검 줄에 수만 적는다. 고친 약점은 숨기지 않고 LOG와 개발 기록에 적는다.
- 한 장에 나온 글을 공개 파일에 옮기지 않는다.
- 전에 정한 것은 `grep -n 낱말 memory/LOG.md`로 찾는다. 통째로 읽지 않는다.
