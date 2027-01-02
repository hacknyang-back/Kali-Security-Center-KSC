"""Reports are built only from DB rows (REQUIREMENTS M2). Facts (tool evidence) and analysis (rule/KB text)
are kept in separate fields so every output format can label them."""
import csv
import io
import json
import re
import time

from . import VERSION, content, db, findings, i18n

FIELDS = ["id", "severity", "status", "title", "target", "port", "source_tool", "confidence", "cve", "cwe", "cvss",
          "first_seen", "last_seen", "evidence"]
CONFIDENCE = ("confirmed", "firm", "tentative")


def outcome(j) -> str:
    """What one recorded run says: running | failed | partial | silent | findings | none | done (a tool that reports no findings)."""
    s = j.get("summary") or {}
    s = json.loads(s) if isinstance(s, str) else s
    n = s.get("findings") or s.get("alerts", s.get("findings"))  # Suricata alerts are events, not findings, but still a detection
    if j["status"] in ("queued", "running"):
        return "running"
    if j["status"] != "success":
        return "partial" if n else "failed"
    if s.get("incomplete") or s.get("truncated") or s.get("trimmed") or s.get("error"):  # truncated: only the first packets of a capture were read
        return "partial"
    if s.get("host_count") == 0 or s.get("note"):  # Nmap: nobody answered, or it left no readable result
        return "silent"
    return "done" if n is None else "findings" if n else "none"


def coverage(project_id) -> list[dict]:
    """Per target and tool: what was really run and how the last run ended. Built from job rows only, so a check that never
    ran has no row (KSC has no scan plan to compare with)."""
    rows = {}
    for j in db.q("SELECT id, tool, target, status, summary, created, finished FROM jobs WHERE project_id=? ORDER BY id", project_id):
        r = rows.setdefault((j["target"], j["tool"]), {"target": j["target"], "tool": j["tool"], "runs": 0, "last_success_job": None})
        r.update(runs=r["runs"] + 1, last_job=j["id"], last_status=j["status"], last_time=j["finished"] or j["created"], outcome=outcome(j))
        if j["status"] == "success":
            r["last_success_job"] = j["id"]
    return [rows[k] for k in sorted(rows)]


def data(project_id: int, lang: str) -> dict:
    p = db.one("SELECT * FROM projects WHERE id=?", project_id)
    sc = db.q("SELECT kind, value, exclude, note FROM scope WHERE project_id=? ORDER BY exclude, id", project_id)
    assets = db.q("SELECT * FROM assets WHERE project_id=? AND is_sample=0 ORDER BY ip", project_id)
    for a in assets:
        a["services"] = db.q("SELECT port, proto, name, product, version FROM services WHERE asset_id=? AND state='open' ORDER BY port", a["id"])
    fs = db.q("""SELECT * FROM findings WHERE project_id=? AND is_sample=0
                 ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, id""", project_id)
    for f in fs:
        f["title_l"] = findings.title(f, lang)
        card = content.get(f["kb_id"]) if f["kb_id"] else None
        steps = (card or {}).get("steps", {})
        f["analysis"] = {k: i18n.L(steps.get(k), lang) for k in ("understanding", "risk", "remediation", "verification") if steps.get(k)}
        # without the status changes: they hold the login name and notes that were replaced since, and no report shows them
        f["events"] = db.q("SELECT ts, kind, job_id, detail FROM finding_events WHERE finding_id=? AND kind!='status' ORDER BY id", f["id"])
    jobs = db.q("SELECT id, tool, target, display_cmd, status, exit_code, started, finished FROM jobs WHERE project_id=? ORDER BY id", project_id)
    for j in jobs:  # the full path of an evidence file names the user of this computer
        j["display_cmd"] = (j["display_cmd"] or "").replace(str(db.DATA_DIR), "$KSC_DATA")
    sev, sev_open = ({k: sum(1 for f in fs if f["severity"] == k and f["status"] not in closed) for k in findings.SEV_ORDER}
                     for closed in (("false_positive",), findings.CLOSED))
    st = {k: sum(1 for f in fs if f["status"] == k) for k in findings.STATUSES}
    return {"generator": f"Kali Security Center {VERSION}", "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
            "counts": findings.counts(st), "project": p, "scope": sc, "assets": assets, "findings": fs, "jobs": jobs, "severity": sev, "open_severity": sev_open, "status": st, "coverage": coverage(project_id),
            "open_services": sum(len(a["services"]) for a in assets)}


def _md(s) -> str:
    """Text of a target, a file or a person as text of the report: it cannot become a heading, a table cell, a link or a picture."""
    s = re.sub(r"[\x00-\x20\x7f\x85\u2028\u2029]+", " ", str(s or "")).strip()
    s = re.sub(r"([\\`*_\[\]<>&|~!#])", r"\\\1", s)
    s = re.sub(r"(?i)\b(www)\.", r"\1\\.", s.replace("://", "\\://"))  # some viewers turn a bare address into a link
    return re.sub(r"^(\d*)(?=[-+=]|[.)](?: |$))", r"\1\\", s) or "-"  # what would start a list or underline a heading


def _code(s, cell=False) -> str:
    s = re.sub(r"[\x00-\x20\x7f\x85\u2028\u2029]+", " ", str(s or "")).strip() or "-"
    if cell and "\\|" in s:  # viewers do not agree on this one inside a table
        return _md(s)
    q, s = "`" * (1 + max(map(len, re.findall("`+", s)), default=0)), s.replace("|", "\\|") if cell else s
    return f"{q} {s} {q}" if len(q) > 1 else f"`{s}`"


def _event(e, t) -> str:
    """'label (job #n) reason' for a re-check event; the reason only for coded details (evr.*)."""
    k = f"evr.{e['detail']}"
    return f"{t('ev.' + e['kind'])} (job #{e['job_id']})" + (f" {t(k)}" if t(k) != k else "")


def to_json(d) -> str:
    return json.dumps(d, ensure_ascii=False, indent=2, default=str)


def _formula(v):
    """Titles and evidence come from the scanned server: a spreadsheet must not run them as a formula. A cell can also start inside
    the text: some spreadsheets split a CSV file at ';' or a tab, and then the quotes around a line break no longer hold either."""
    if not isinstance(v, str):
        return v
    s = re.sub(r"(^|[;\t\r\n])(?=\s*[=+\-@＝＋－＠])", r"\1'", v)
    return "'" + s if s.startswith(("\t", "\r")) else s


def _fence(s) -> str:
    """Longer than any run of backticks in the text, so that the text cannot end its own block."""
    return "`" * max(3, 1 + max(map(len, re.findall("`+", s)), default=0))


def to_csv(d) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(FIELDS)
    for f in d["findings"]:
        w.writerow([_formula(f["title_l"] if k == "title" else f.get(k, "")) for k in FIELDS])
    return buf.getvalue()


def to_md(d, t) -> str:
    p, L = d["project"], []
    L += [f"# {t('rep.title')}: {_md(p['name'])}", "", f"_{d['generator']} · {d['generated']}_", "",
          f"## 1. {t('rep.purpose')}", _md(p["purpose"]), "", *map(_md, (p["description"] or "").splitlines()), "",
          f"## 2. {t('rep.scope')}", ""]
    L += [f"- {'EXCLUDE ' if s['exclude'] else ''}{_code(s['value'])} ({s['kind']}) {_md(s['note']) if s['note'] else ''}" for s in d["scope"]]
    L += ["", f"## 3. {t('rep.summary')}", "",
          f"| {t('kpi.assets')} | {t('kpi.services')} | {t('findings.open')} | Critical | High | Medium | Low | Info |",
          "|---|---|---|---|---|---|---|---|",
          f"| {len(d['assets'])} | {d['open_services']} | {d['counts']['open']} | " + " | ".join(str(d['open_severity'][k]) for k in findings.SEV_ORDER) + " |",
          "", t("findings.sum", **d["counts"]), "", f"### {t('cov.title')}", ""]
    if d["coverage"]:
        L += [t("cov.help"), "", f"| {t('job.target')} | {t('job.tool')} | {t('cov.runs')} | {t('cov.last')} | {t('cov.outcome')} | {t('cov.last_ok')} |", "|---|---|---|---|---|---|"]
        L += [f"| {_md(c['target'])} | {c['tool']} | {c['runs']} | #{c['last_job']} {t('job.' + c['last_status'])} | {t('cov.' + c['outcome'])} | {'#%d' % c['last_success_job'] if c['last_success_job'] else '-'} |"
              for c in d["coverage"]]
    else:
        L.append(t("cov.empty"))
    L += ["", f"### {t('legend.title')}", "", t("legend.d"), ""]
    L += [f"- {t('finding.status')} · **{t('fs.' + s)}**: {t(f'fs.{s}.desc')}" for s in findings.STATUSES]
    L += [f"- {t('finding.confidence')} · **{t('conf.' + c)}**: {t(f'conf.{c}.desc')}" for c in CONFIDENCE]
    L += ["", f"## 4. {t('rep.assets')}", "", f"| IP | {t('asset.hostname')} | {t('asset.os')} | {t('asset.open_ports')} |", "|---|---|---|---|"]
    L += [f"| {_md(a['ip'])} | {_md(a['hostname'])} | {_md(a['os'])} | " + ", ".join(_md(f"{s['port']}/{s['proto']} {s['name']} {s['product'] or ''} {s['version'] or ''}") for s in a["services"]) + " |" for a in d["assets"]]
    L += ["", f"## 5. {t('rep.findings')}", "", f"> {t('rep.fact_vs_analysis')}", ""]
    for f in d["findings"]:
        L += [f"### [{f['severity'].upper()}] {_md(f['title_l'])}", "",
              f"- {t('job.target')}: {_code(f['target'])}{' port ' + str(f['port']) if f['port'] else ''}",
              f"- {t('finding.status')}: {t('fs.' + f['status'])} · {t('finding.confidence')}: {t('conf.' + f['confidence'])} · {t('finding.tool')}: {f['source_tool']}"]
        if f["cve"] or f["cwe"] or f["cvss"]:
            L.append(f"- CVE: {_md(f['cve'])} · CWE: {_md(f['cwe'])} · CVSS: {_md(f['cvss'])} ({t('rep.from_tool')})")
        ev = f["evidence"] or "-"
        L += ["", f"**{t('rep.fact')}**", "", _fence(ev), ev, _fence(ev), ""]
        if f["analysis"]:
            L += [f"**{t('rep.analysis')}**", ""] + [f"- {t('steps92.' + k)}: {v}" for k, v in f["analysis"].items()] + [""]
        if f["note"]:
            L += [f"_{t('finding.note')}: {_md(f['note'])}_", ""]
        verif = [e for e in f["events"] if e["kind"] in ("reverified", "regressed", "not_detected", "not_verified")]
        if verif:
            L += [f"{t('rep.verification')}: " + "; ".join(_event(e, t) for e in verif), ""]
    L += [f"## 6. {t('rep.jobs')}", "", f"| # | {t('job.tool')} | {t('cmd.executed')} | {t('job.status')} | {t('job.exit')} |", "|---|---|---|---|---|"]
    L += [f"| {j['id']} | {j['tool']} | {_code(j['display_cmd'], cell=True)} | {j['status']} | {j['exit_code'] if j['exit_code'] is not None else '-'} |" for j in d["jobs"]]
    return "\n".join(L) + "\n"
