"""Findings: normalized issues from any tool, deduplicated per project, with a status workflow.

dedup_key = host:port:<kb_id or tool:rule_id> so two tools reporting the same KB issue on the same
endpoint merge into one finding (source_tool lists both).
Re-verification: a 'resolved' finding becomes 'reverified' only when a later run of the same tool really finished AND
covered what the detecting run had checked (reconcile + the tool's covers()). A finished run with another or unknown scope
leaves a 'not_detected' event; a run that could not check leaves 'not_verified' (hold). No silent closure.
"""
import hashlib
import json
import re
import time

from . import db, scope

STATUSES = ["discovered", "suspected", "needs_review", "confirmed", "false_positive", "resolved", "reverified"]
CLOSED = ("resolved", "reverified", "false_positive")
OPEN_SQL = "status NOT IN ('resolved','reverified','false_positive') AND is_sample=0"  # the one meaning of "open", on every screen
TARGET, KEY = 500, 1000  # longest stored target and dedup_key
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
# Rule-based findings KSC derives itself. kb = learning card id (9.2 structure).
RULES = {
    "hdr-hsts": ("low", "vuln-missing-headers", {"ko": "HSTS 헤더 없음", "en": "Missing HSTS header"}),
    "hdr-csp": ("low", "vuln-missing-headers", {"ko": "Content-Security-Policy 헤더 없음", "en": "Missing Content-Security-Policy"}),
    "hdr-xfo": ("low", "vuln-missing-headers", {"ko": "클릭재킹 방어 헤더 없음 (X-Frame-Options / frame-ancestors)", "en": "No clickjacking protection (X-Frame-Options / frame-ancestors)"}),
    "hdr-xcto": ("low", "vuln-missing-headers", {"ko": "X-Content-Type-Options: nosniff 없음", "en": "Missing X-Content-Type-Options: nosniff"}),
    "info-server": ("info", "vuln-info-disclosure", {"ko": "Server 헤더에 제품·버전 노출", "en": "Server header discloses product/version"}),
    "info-powered": ("info", "vuln-info-disclosure", {"ko": "X-Powered-By 헤더로 기술 스택 노출", "en": "X-Powered-By header discloses technology"}),
    "cookie-secure": ("medium", "vuln-cookie-flags", {"ko": "HTTPS 쿠키에 Secure 속성 없음", "en": "HTTPS cookie without Secure flag"}),
    "cookie-httponly": ("low", "vuln-cookie-flags", {"ko": "쿠키에 HttpOnly 속성 없음", "en": "Cookie without HttpOnly flag"}),
    "cookie-samesite": ("low", "vuln-cookie-flags", {"ko": "쿠키에 SameSite 속성 없음", "en": "Cookie without SameSite attribute"}),
    "http-plain": ("medium", "vuln-plain-http", {"ko": "평문 HTTP로 콘텐츠 제공 (HTTPS 리다이렉트 없음)", "en": "Content served over plain HTTP (no HTTPS redirect)"}),
    "dir-listing": ("medium", "vuln-dir-listing", {"ko": "디렉터리 리스팅 활성화", "en": "Directory listing enabled"}),
    "tls-cert-invalid": ("medium", "vuln-cert-invalid", {"ko": "TLS 인증서 검증 실패", "en": "TLS certificate verification failed"}),
    "tls-old-protocol": ("medium", "vuln-weak-tls", {"ko": "오래된 SSL/TLS 프로토콜 허용", "en": "Legacy SSL/TLS protocol enabled"}),
    "tls-weak-cipher": ("low", "vuln-weak-tls", {"ko": "약한 암호 스위트 허용", "en": "Weak cipher suites accepted"}),
    "tls-cert-expired": ("medium", "vuln-cert-invalid", {"ko": "만료된 인증서", "en": "Expired certificate"}),
    "tls-self-signed": ("low", "vuln-cert-invalid", {"ko": "자체 서명 인증서", "en": "Self-signed certificate"}),
}


def counts(by_status: dict) -> dict:
    """{status: n} -> the line every screen shows: total = open + fixed + false positives."""
    fixed, fp = by_status.get("resolved", 0) + by_status.get("reverified", 0), by_status.get("false_positive", 0)
    total = sum(by_status.values())
    return {"total": total, "open": total - fixed - fp, "fixed": fixed, "fp": fp}


def title(f: dict, lang: str) -> str:
    r = RULES.get(f.get("rule_id") or "")
    return (r[2].get(lang) or r[2]["ko"]) if r else f["title"]


def _asset(project_id, ip, job_id):
    if not ip:
        return None
    a = db.one("SELECT id FROM assets WHERE project_id=? AND ip=?", project_id, ip)
    if a:
        return a["id"]
    now = time.time()
    return db.run("INSERT INTO assets(project_id,ip,first_seen,last_seen,last_job_id) VALUES(?,?,?,?,?)",
                  project_id, ip, now, now, job_id)


def text(v, limit) -> str:
    """Text of a tool or an imported file as it is stored: never longer than limit, and without half characters, which no page can show."""
    return str("" if v is None else v).encode("utf-8", "replace").decode()[:limit]


def _key(s) -> str:
    s = text(s, None)
    return s if len(s) <= KEY else s[:KEY - 65] + ":" + hashlib.sha256(s.encode()).hexdigest()  # cut, but two long keys stay two


def ids(f: dict) -> dict:
    """cve, cwe and cvss only in their own format. A file can hold any text in these fields, and they are also shown to the AI."""
    cvss = str(f.get("cvss") or "").strip()
    return {**{k: ",".join(dict.fromkeys(x.upper() for x in re.findall(rx, str(f.get(k) or ""), re.I)[:50]))
               for k, rx in (("cve", r"\bCVE-\d{4}-\d{4,7}\b"), ("cwe", r"\bCWE-\d{1,6}\b"))},
            "cvss": cvss if re.fullmatch(r"\d{1,2}(\.\d{1,2})?", cvss) and float(cvss) <= 10 else ""}


def upsert(project_id, job_id, tool, target, host_key, port, rule_id, title, severity, *, ip=None,
           confidence="firm", evidence="", description="", remediation="", cve="", cwe="", cvss="", kb_id="",
           status="discovered") -> str:
    """Insert or refresh a finding; returns its dedup_key."""
    severity = severity if severity in SEV_ORDER else "info"
    key = _key(f"{host_key}:{port or ''}:{kb_id + ':' + rule_id if kb_id else tool + ':' + rule_id}")
    target, rule_id, title, evidence = text(target, TARGET), text(rule_id, KEY), text(title, 300), text(evidence, 8000)
    now = time.time()
    f = db.one("SELECT * FROM findings WHERE project_id=? AND dedup_key=?", project_id, key)
    if f:
        tools = sorted(set(f["source_tool"].split(",")) | {tool})
        new_status = f["status"]
        if f["status"] in ("resolved", "reverified"):
            new_status = "needs_review"
            event(f["id"], "regressed", job_id, f"{tool} reported it again")
        elif f["status"] == "false_positive" and _elsewhere(f["id"], job_id):  # nobody looked at this page when it was judged
            new_status = "needs_review"
            event(f["id"], "elsewhere", job_id)
        db.run("""UPDATE findings SET last_seen=?, job_id=?, evidence=?, source_tool=?, status=?,
                  severity=CASE WHEN ? < (CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END) THEN ? ELSE severity END
                  WHERE id=?""", now, job_id, evidence, ",".join(tools), new_status,
               SEV_ORDER[severity], severity, f["id"])
        event(f["id"], "seen", job_id, tool)
    else:
        fid = db.run("""INSERT INTO findings(project_id,asset_id,port,target,source_tool,job_id,rule_id,title,severity,
                        confidence,status,cve,cwe,cvss,evidence,description,remediation,kb_id,dedup_key,first_seen,last_seen)
                        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                     project_id, _asset(project_id, ip, job_id), port, target, tool, job_id, rule_id, title,
                     severity, confidence, status, *ids({"cve": cve, "cwe": cwe, "cvss": cvss}).values(), evidence, text(description, 4000),
                     text(remediation, 4000), kb_id, key, now, now)
        event(fid, "created", job_id, tool)
    return key


def reconcile(project_id, job_id, tool, target, seen: set, covers=None, now: dict | None = None):
    """Findings this tool previously reported for this target but did not report now. Call it only for a run that finished.
    covers(finding, new_job, old_job) -> did new_job check at least what old_job checked? None = the scope is unknown."""
    for f in db.q("SELECT * FROM findings WHERE project_id=? AND target=? AND ','||source_tool||',' LIKE ?",
                  project_id, text(target, TARGET), f"%,{tool},%"):
        if f["dedup_key"] in seen:
            continue
        if f["status"] == "resolved":
            started = now and now.get("started")
            if started and f["resolved_at"] and started < f["resolved_at"]:
                event(f["id"], "not_verified", job_id, "before_action")
                continue
            if now and isinstance(now.get("summary"), dict) and now["summary"].get("control_pending"):
                missing = "service_unknown"
            else:
                missing = _missing(f, tool, now, covers) if covers else "scope_unknown"
            if missing:
                event(f["id"], "not_detected", job_id, missing)
            # a person may have opened it again since it was read above
            elif db.conn().execute("UPDATE findings SET status='reverified', resolved_at=COALESCE(resolved_at, ?) WHERE id=? AND status='resolved'", (time.time(), f["id"])).rowcount:
                event(f["id"], "reverified", job_id, f"{tool} no longer reports it")
        elif f["status"] not in ("reverified", "false_positive"):
            event(f["id"], "not_detected", job_id, f"{tool} did not report it in this run")


def _missing(f, tool, now, covers) -> str:
    """What is still missing before this finding counts as fixed: "scope_differs", "other_tool", or "" for nothing."""
    if not _rechecked(f, tool, now, covers):
        return "scope_differs"
    # another tool may have found it on another page: that tool has to look again too. "other_tool" = its own check was complete
    last = {r["tool"]: r for r in db.q("""SELECT j.tool, j.started, e.kind FROM finding_events e JOIN jobs j ON j.id=e.job_id
                                          WHERE e.finding_id=? AND j.tool!=?
                                          AND (e.kind IN ('created','seen') OR e.kind='not_detected' AND e.detail='other_tool')
                                          ORDER BY e.id""", f["id"], tool)}
    verified = all(r["kind"] == "not_detected" and
                   (not r["started"] or not f["resolved_at"] or r["started"] >= f["resolved_at"])
                   for r in last.values())
    return "" if verified else "other_tool"


def _rechecked(f, tool, now, covers) -> bool:
    """True when every URL and server where `tool` reported this finding was checked again, with enough scope, after its last report
    there. The run `now` answers for its own; the others need their own earlier clean run. A missing job row = unknown = False."""
    rows = db.q("""SELECT e.kind, e.job_id, MAX(e.id) last, j.id, j.tool, j.action, j.target, j.options, j.status, j.started FROM finding_events e
                   LEFT JOIN jobs j ON j.id=e.job_id WHERE e.finding_id=?
                   AND (e.kind IN ('created','seen') AND e.detail=? OR e.kind='not_detected' AND j.tool=?) GROUP BY e.kind, e.job_id ORDER BY last""", f["id"], tool, tool)
    big = {}  # one report can name a finding thousands of times: its job is read once

    def _load(j):
        if "summary" not in j and j["id"] not in big:
            big[j["id"]] = _loaded({**j, **db.one("SELECT argv, summary FROM jobs WHERE id=?", j["id"])})
        return _loaded(j) if "summary" in j else big[j["id"]]
    hits, clean = {}, {}
    for r in rows:
        if r["id"] is None:
            return False
        u = _where(r)
        if r["kind"] == "not_detected":
            if r["status"] == "success" and not (r["started"] and f["resolved_at"] and r["started"] < f["resolved_at"]):
                clean.setdefault(u, []).append(r)
        else:
            hits.setdefault(u, []).append(r)
            clean.pop(u, None)  # reported again: earlier clean runs no longer count
    clean.setdefault(_where(now), []).append(now)
    return bool(hits) and all(any(covers(f, new, old) for new in map(_load, clean.get(u, [])) for old in map(_load, olds)) for u, olds in hits.items())


def _elsewhere(fid, job_id) -> bool:
    """Is this job the first one on its URL to report the finding? One finding holds a rule for a whole server, but a person judges a page."""
    job = db.one("SELECT target FROM jobs WHERE id=?", job_id)
    now = _url(job["target"]) if job else None
    old = db.q("SELECT DISTINCT j.target FROM finding_events e JOIN jobs j ON j.id=e.job_id WHERE e.finding_id=? AND e.kind IN ('created','seen')", fid)
    return isinstance(now, tuple) and bool(old) and now not in [_url(r["target"]) for r in old]


def _where(j) -> tuple:
    """The URL a run looked at, and the server: one name can have several addresses, and each run checks one of them."""
    return _url(j["target"]), _loaded(j)["options"].get("_ip")


def _loaded(j) -> dict:
    return {**j, **{k: json.loads(j[k] or "{}") for k in ("options", "summary") if k in j and not isinstance(j[k], dict)}}


def _url(target):
    try:
        return scope._split_url(target)
    except scope.ScopeError:
        return target


def hold(job, reason):
    """A re-check that failed, stopped or was cut short says nothing: the status stays and the timeline records why."""
    u = _url(job["target"])
    if isinstance(u, tuple):
        for f in db.q("SELECT id FROM findings WHERE project_id=? AND target=? AND status='resolved' AND ','||source_tool||',' LIKE ?",
                      job["project_id"], f"{u[0]}://{u[1]}:{u[2]}", f"%,{job['tool']},%"):
            event(f["id"], "not_verified", job["id"], reason)


def trail(f) -> dict:
    """Where this finding came from and what happened to it, read only, from stored links: asset_id, event -> job, job -> evidence_id.
    A missing row stays None/empty; nothing is inferred from similar times or addresses."""
    ev = db.q("""SELECT e.id, e.ts, e.kind, e.job_id, e.detail, j.id job, j.tool, j.status FROM finding_events e
                 LEFT JOIN jobs j ON j.id=e.job_id WHERE e.finding_id=? ORDER BY e.id""", f["id"])
    made = next((e["job"] for e in ev if e["kind"] == "created"), None)
    first = db.one("SELECT * FROM jobs WHERE id=?", made or f["job_id"])
    files, ids = [], dict.fromkeys([first["id"]] if first else [])
    ids.update(dict.fromkeys(e["job"] for e in ev if e["job"]))
    for jid in ids:
        eid = json.loads(db.one("SELECT options FROM jobs WHERE id=?", jid)["options"] or "{}").get("evidence_id")
        row = db.one("SELECT id, name, sha256, path FROM evidence WHERE id=? AND project_id=?", eid, f["project_id"]) if eid else None
        if row and row["id"] not in [x["id"] for x in files]:
            files.append({**row, "job_id": jid})
    return {"asset": db.one("SELECT id, ip, hostname FROM assets WHERE id=?", f["asset_id"]) if f["asset_id"] else None,
            "first": first, "first_known": bool(made), "evidence": files,
            "status": [{**e, "detail": status_detail(e["detail"])} for e in ev if e["kind"] == "status"],
            "checks": [e for e in ev if e["kind"] not in ("created", "status")]}


def event(fid, kind, job_id=None, detail=""):
    db.run("INSERT INTO finding_events(finding_id,ts,kind,job_id,detail) VALUES(?,?,?,?,?)",
           fid, time.time(), kind, job_id, detail if kind == "status" else detail[:500])  # cutting JSON makes it unreadable; set_status limits the note


def status_detail(raw):
    """The stored status change, or None when the row cannot be read (earlier versions cut long ones in the middle)."""
    try:
        d = json.loads(raw)
        return d if d["from"] in STATUSES and d["to"] in STATUSES else None
    except (ValueError, TypeError, KeyError):
        return None


def set_status(fid: int, status: str, note: str, actor: str):
    if status not in STATUSES:
        raise ValueError(status)
    with db.tx():
        f = db.one("SELECT status FROM findings WHERE id=?", fid)
        if not f:
            return
        if status == "reverified" and f["status"] != "reverified":
            raise ValueError(status)
        db.run("UPDATE findings SET status=?, note=?, resolved_at=CASE WHEN ?='resolved' THEN ? ELSE resolved_at END WHERE id=?",
               status, note[:2000], status, time.time(), fid)
        event(fid, "status", None, json.dumps({"from": f["status"], "to": status, "by": actor, "note": note[:300]}, ensure_ascii=False))
