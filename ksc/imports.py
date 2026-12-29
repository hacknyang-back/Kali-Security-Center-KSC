"""Import results produced elsewhere (B-grade tools) into findings. Nothing in a file is executed.

Each importer returns (summary, findings) where a finding is a dict of findings.upsert keyword arguments.
Severity/CVE/CVSS come only from the source file; when a tool gives no severity, KSC uses 'info' and says so.
Somebody else wrote the file, and a small one can grow to many gigabytes as Python objects, so it is read in a process
of its own with a limit on memory and time (`python -m ksc.imports kind file`, see _read): the server never runs a parser on it.
"""
import collections
import csv
import io
import ipaddress
import json
import re
import resource
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
import xml.parsers.expat as expat
from pathlib import Path

from . import db, findings, runner

MAX_ITEMS = 20_000  # results of one file. More is no report a person reads, and every one is a row on every screen
CHUNK = 500  # results written at a time: other requests get their turn in between
READ_TIME = 120  # seconds one file may take to read
READ_MEMORY = 3 << 30  # bytes, or less on a small machine (runner.memory_limit)
RESULT_MAX = 64 << 20  # bytes of results one file may hand to the server
TEXTS = {"target": 500, "title": 300, "description": 4000, "remediation": 4000}  # characters handed over; every other text 8000
HOURS = 1000  # hours of a Suricata log on the time line, the newest ones

SEV = {"critical": "critical", "high": "high", "medium": "medium", "moderate": "medium", "low": "low",
       "log": "info", "info": "info", "informational": "info", "unknown": "info", "none": "info"}


class WrongFile(ValueError):
    """Not a result of the tool it was imported as. Decided by the format's own marks, never by the number of results: a clean report has none."""


def _expect(ok, kind):
    if not ok:
        raise WrongFile(f"wrong_file: {kind}")


def _sev(v):
    return SEV.get(str(v or "").strip().lower(), "info")


def _ip(host):
    """The address, or None for a name or anything unreadable: every screen sorts and compares asset addresses."""
    try:
        return str(ipaddress.ip_address(host)) if "%" not in host else None
    except ValueError:
        return None


def _txt(el, path, default=""):
    x = el.find(path)
    return (x.text or "").strip() if x is not None and x.text else default


class _Dtd(ValueError):
    pass


def _xml(path: Path):
    """The parser resolves no external entities, but a DTD can still blow up a small file: entities, or a long default value that every
    element gets. No report has one, so it is refused, by the parser itself: it finds a DTD after a long comment and in any encoding."""
    def dtd(*_):
        raise _Dtd("dtd_not_allowed")
    raw = path.read_bytes()[:50 << 20]
    look = expat.ParserCreate()
    look.StartDoctypeDeclHandler = dtd
    try:
        look.Parse(raw, True)
    except expat.ExpatError:
        pass  # the parser below says what is wrong with it
    return ET.fromstring(raw)


# ------------------------------------------------------------------ Greenbone / OpenVAS report XML
def openvas(path: Path):
    root = _xml(path)
    _expect(root.tag == "get_results_response" or any(r.find("results") is not None for r in root.iter("report")), "openvas")
    out, hosts = [], set()
    for r in root.iter("result"):
        nvt = r.find("nvt")
        if nvt is None:
            continue
        host = _txt(r, "host").split()[0] if _txt(r, "host") else ""
        hosts.add(host)
        port = _txt(r, "port")
        pnum = int(m[0]) if (m := re.match(r"\d{1,5}(?=/|$)", port, re.A)) and int(m[0]) < 65536 else None  # "general/tcp" has none
        qod = int(_txt(r, "qod/value", "0") or 0)
        cves = [x.get("id") for x in nvt.findall("refs/ref") if x.get("type") == "cve"]
        tags = dict(t.split("=", 1) for t in _txt(nvt, "tags").split("|") if "=" in t)
        score = _txt(r, "severity") or _txt(nvt, "cvss_base")
        threat = _txt(r, "threat").lower()
        sev = "info" if threat in ("log", "") else _sev(threat)
        # QoD <= 80 means remote banner / version checks: never treat as confirmed (REQUIREMENTS 05)
        banner = qod <= 80 and sev != "info"
        out.append(dict(target=host, host_key=host, port=pnum, rule_id=f"gvm-{nvt.get('oid')}", title=_txt(r, "name") or _txt(nvt, "name"),
                        severity=sev, ip=_ip(host), cve=",".join(cves), cvss=score if score not in ("", "0.0") else "",
                        confidence="tentative" if banner else "firm", status="suspected" if banner else "discovered",
                        evidence=f"{port} · QoD {qod}% ({_txt(r, 'qod/type')})\n{_txt(r, 'description')}"[:8000],
                        description=tags.get("summary", "") + ("\n" + tags["insight"] if tags.get("insight") else ""),
                        remediation=_txt(nvt, "solution") or tags.get("solution", ""),
                        kb_id="vuln-outdated-version" if banner and cves else ""))
    sev = collections.Counter(f["severity"] for f in out)
    return {"hosts": sorted(h for h in hosts if h), "results": len(out), "by_severity": dict(sev),
            "banner_based": sum(1 for f in out if f["confidence"] == "tentative")}, out


# ------------------------------------------------------------------ Suricata eve.json (alerts are events, not vulnerabilities)
def suricata(path: Path):
    sigs, srcs, dsts, sev, hours, cats = (collections.Counter() for _ in range(6))
    events, n, other, known = [], 0, 0, False
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if not isinstance(e, dict) or "event_type" not in e:
                continue
            known = True
            if e["event_type"] != "alert":
                other += 1
                continue
            n += 1
            a = e.get("alert", {})
            sigs[(a.get("signature_id"), a.get("signature", "?"))] += 1
            srcs[e.get("src_ip", "?")] += 1
            dsts[f"{e.get('dest_ip', '?')}:{e.get('dest_port', '')}"] += 1
            sev[{1: "high", 2: "medium", 3: "low"}.get(a.get("severity"), "info")] += 1
            cats[a.get("category", "-")] += 1
            hours[str(e.get("timestamp", ""))[:13]] += 1
            if len(events) < 50:
                events.append({k: e.get(k) for k in ("timestamp", "src_ip", "src_port", "dest_ip", "dest_port", "proto")} |
                              {"sig": a.get("signature"), "sid": a.get("signature_id"), "action": a.get("action"), "severity": a.get("severity")})
    _expect(known, "suricata")
    return {"alerts": n, "other_events": other, "by_severity": dict(sev), "signatures": [[s[0], s[1], c] for s, c in sigs.most_common(20)],
            "sources": srcs.most_common(10), "destinations": dsts.most_common(10), "categories": cats.most_common(10),
            "timeline": sorted(hours.items())[-HOURS:], "events": events}, []


# ------------------------------------------------------------------ PingCastle healthcheck XML (AD)
def pingcastle(path: Path):
    root = _xml(path)
    _expect(root.tag == "HealthcheckData", "pingcastle")
    domain = _txt(root, "DomainFQDN") or "domain"
    out, cats = [], collections.Counter()
    for r in root.iter("HealthcheckRiskRule"):
        pts = int(_txt(r, "Points", "0") or 0)
        cat = _txt(r, "Category")
        cats[cat] += pts
        sev = "high" if pts >= 50 else "medium" if pts >= 15 else "low" if pts > 0 else "info"  # KSC mapping of PingCastle points
        out.append(dict(target=domain, host_key=domain, port=None, rule_id=f"pc-{_txt(r, 'RiskId')}", title=_txt(r, "Rationale")[:300] or _txt(r, "RiskId"),
                        severity=sev, evidence=f"{_txt(r, 'RiskId')} · {cat} / {_txt(r, 'Model')} · {pts} points\n{_txt(r, 'Rationale')}",
                        description=f"PingCastle {cat} / {_txt(r, 'Model')}"))
    scores = {k: _txt(root, k) for k in ("GlobalScore", "StaleObjectsScore", "PrivilegiedGroupScore", "TrustScore", "AnomalyScore") if _txt(root, k)}
    return {"domain": domain, "generated": _txt(root, "GenerationDate"), "scores": scores, "rules": len(out), "points_by_category": dict(cats)}, out


# ------------------------------------------------------------------ Trivy JSON (images, filesystems, IaC)
def trivy(path: Path):
    d = json.loads(path.read_text("utf-8"))
    _expect(isinstance(d, dict) and "SchemaVersion" in d and "ArtifactName" in d, "trivy")  # a clean report has no Results
    art = d["ArtifactName"]
    out, kinds = [], collections.Counter()
    for res in d.get("Results") or []:
        tgt = res.get("Target", art)
        for v in res.get("Vulnerabilities") or []:
            kinds["vuln"] += 1
            cvss = next((str(x.get("V3Score")) for x in (v.get("CVSS") or {}).values() if x.get("V3Score")), "")
            out.append(dict(target=art, host_key=art, port=None, rule_id=f"{v.get('VulnerabilityID')}:{v.get('PkgName')}",
                            title=f"{v.get('VulnerabilityID')} {v.get('PkgName')} {v.get('InstalledVersion')}", severity=_sev(v.get("Severity")),
                            cve=v["VulnerabilityID"] if str(v.get("VulnerabilityID", "")).startswith("CVE-") else "", cwe=",".join(v.get("CweIDs") or []), cvss=cvss,
                            evidence=f"{tgt}\n{v.get('PkgName')} installed {v.get('InstalledVersion')} → fixed {v.get('FixedVersion') or '(no fix yet)'}\n{v.get('PrimaryURL', '')}",
                            description=v.get("Title", ""), remediation=f"Upgrade {v.get('PkgName')} to {v.get('FixedVersion')}" if v.get("FixedVersion") else ""))
        for m in res.get("Misconfigurations") or []:
            if m.get("Status") == "PASS":  # listed with --include-non-failures
                continue
            kinds["misconfig"] += 1
            out.append(dict(target=art, host_key=art, port=None, rule_id=f"{m.get('ID')}:{tgt}", title=m.get("Title", m.get("ID")), severity=_sev(m.get("Severity")),
                            evidence=f"{tgt}\n{m.get('Message', '')}", description=m.get("Description", ""), remediation=m.get("Resolution", "")))
        for s in res.get("Secrets") or []:
            kinds["secret"] += 1
            # never store the secret itself — location only
            out.append(dict(target=art, host_key=art, port=None, rule_id=f"secret:{s.get('RuleID')}:{tgt}:{s.get('StartLine')}", title=f"Secret: {s.get('Title')}",
                            severity=_sev(s.get("Severity")), evidence=f"{tgt} line {s.get('StartLine')} ({s.get('RuleID')}) — value not stored by KSC",
                            remediation="Remove the secret from the image/repository and rotate it."))
    return {"artifact": art, "type": d.get("ArtifactType"), "counts": dict(kinds),
            "by_severity": dict(collections.Counter(f["severity"] for f in out))}, out


# ------------------------------------------------------------------ Checkov JSON (IaC)
def checkov(path: Path):
    d = json.loads(path.read_text("utf-8"))
    runs = d if isinstance(d, list) else [d]
    # an empty run is only the counters, at the top level and without check_type
    _expect(runs and all(isinstance(r, dict) and ("check_type" in r or {"passed", "failed", "checkov_version"} <= r.keys()) for r in runs), "checkov")
    out, summary = [], collections.Counter()
    for run in runs:
        for k, v in (run.get("summary") or ({} if "check_type" in run else run)).items():
            if isinstance(v, int):
                summary[k] += v
        for c in (run.get("results") or {}).get("failed_checks") or []:
            sev = _sev(c.get("severity")) if c.get("severity") else "info"
            out.append(dict(target=run.get("check_type", "iac"), host_key=c.get("file_path", "?"), port=None,
                            rule_id=f"{c.get('check_id')}:{c.get('resource')}", title=c.get("check_name", c.get("check_id")), severity=sev,
                            evidence=f"{c.get('file_path')} {c.get('file_line_range')}\nresource: {c.get('resource')}\ncheck: {c.get('check_id')}"
                                     + ("" if c.get("severity") else "\n(severity not provided by Checkov — shown as info)"),
                            remediation=c.get("guideline") or ""))
    _expect(out or not summary["failed"], "checkov")  # failures counted but not listed: nothing to show is not "nothing found"
    s = {"summary": dict(summary), "failed": len(out)}
    return ({**s, "incomplete": True} if summary["parsing_errors"] else s), out  # Checkov could not read some of the files


# ------------------------------------------------------------------ Lynis report (lynis-report.dat)
def lynis(path: Path):
    kv, warns, sugg = {}, [], []
    for line in path.read_text("utf-8", "replace").split("\n"):
        if "=" not in line or line.startswith("#"):
            continue
        k, v = line.split("=", 1)
        if k == "warning[]":
            warns.append(v.split("|"))
        elif k == "suggestion[]":
            sugg.append(v.split("|"))
        elif not k.endswith("[]"):
            kv[k] = v
    host = kv.get("hostname", "localhost")
    out = []
    for items, sev in ((warns, "medium"), (sugg, "low")):  # KSC mapping: Lynis warning = medium, suggestion = low
        for p in items:
            tid, text = p[0], p[1] if len(p) > 1 else ""
            detail = p[2] if len(p) > 2 and p[2] not in ("-", "") else ""
            out.append(dict(target=host, host_key=host, port=None, rule_id=f"lynis-{tid}:{detail or text[:120]}", title=f"{text} [{tid}]", severity=sev,
                            evidence=f"{tid}: {text}" + (f"\ndetail: {detail}" if detail else ""),
                            remediation=p[3] if len(p) > 3 and p[3] not in ("-", "") else f"https://cisofy.com/lynis/controls/{tid}/"))
    return {"host": host, "os": kv.get("os_name") or kv.get("os"), "lynis": kv.get("lynis_version"), "hardening_index": kv.get("hardening_index"),
            "warnings": len(warns), "suggestions": len(sugg), "tests": kv.get("lynis_tests_done")}, out


# ------------------------------------------------------------------ airodump-ng CSV (Wi-Fi survey)
def airodump(path: Path):
    text = path.read_text("utf-8", "replace").replace("\r", "").split("\nStation MAC,")[0]  # AP section only; clients are not needed
    # airodump-ng does not quote: with a quote or a comma in its name, a network could hide the ones after it
    rows = [r for r in csv.reader(io.StringIO(text.strip()), quoting=csv.QUOTE_NONE) if r]
    if not rows or rows[0][0].strip() != "BSSID":
        raise WrongFile("wrong_file: airodump")
    head = [h.strip() for h in rows[0]]
    aps, out = [], []
    for r in rows[1:]:
        if len(r) > len(head) and "ESSID" in head:
            i, more = head.index("ESSID"), len(r) - len(head)
            r = [*r[:i], ",".join(r[i:i + more + 1]), *r[i + more + 1:]]
        a = dict(zip(head, (c.strip() for c in r)))
        if not a.get("BSSID"):
            continue
        aps.append({k: a.get(k, "") for k in ("BSSID", "ESSID", "channel", "Privacy", "Cipher", "Authentication", "Power")})
        priv = a.get("Privacy", "").upper()
        issue = "open" if "OPN" in priv else "wep" if "WEP" in priv else "tkip" if a.get("Cipher", "").upper() == "TKIP" or priv.strip() == "WPA" else None
        if issue:
            sev = {"open": "medium", "wep": "high", "tkip": "medium"}[issue]
            out.append(dict(target=a.get("ESSID") or a["BSSID"], host_key=a["BSSID"], port=None, rule_id=f"wifi-{issue}", kb_id="vuln-wifi-weak",
                            title={"open": "Open Wi-Fi network (no encryption)", "wep": "WEP-protected Wi-Fi (broken encryption)",
                                   "tkip": "WPA/TKIP Wi-Fi (deprecated cipher)"}[issue], severity=sev, confidence="confirmed",
                            evidence=f"BSSID {a['BSSID']} ESSID '{a.get('ESSID', '')}' ch {a.get('channel')} · Privacy {a.get('Privacy')} Cipher {a.get('Cipher')} Auth {a.get('Authentication')}"))
    return {"aps": aps[:200], "count": len(aps), "by_privacy": dict(collections.Counter(a["Privacy"] or "?" for a in aps))}, out


def _lynis_file(path: Path):
    _expect(re.search(r"^(lynis_version|report_version_major)=", path.read_text("utf-8", "replace"), re.M), "lynis")
    return lynis(path)


KINDS = {"openvas": (openvas, "nav.vulns"), "suricata": (suricata, "nav.threat"), "pingcastle": (pingcastle, "nav.ad"),
         "trivy": (trivy, "nav.container"), "checkov": (checkov, "nav.container"), "lynis": (_lynis_file, "nav.system"),
         "airodump": (airodump, "nav.wireless")}


def store(project_id, jid, tool, items, covers=None, now=None, complete=True) -> int:
    """Upsert normalized findings and note the ones this tool no longer reports. A report file does not say which scanners,
    filters or targets produced it, so an import never verifies a fix by itself (covers=None -> 'not_detected' only)."""
    seen = set()
    for part in _chunks(items):
        with db.tx():
            for f in part:
                f = dict(f)
                seen.add(findings.upsert(project_id, jid, tool, f.pop("target"), f.pop("host_key"), f.pop("port"), f.pop("rule_id"),
                                         f.pop("title"), f.pop("severity"), **f))
    # as they are stored: thousands of long targets can be one and the same after the cut, and each would look at all rows again
    for part in _chunks(list({findings.text(f["target"], findings.TARGET): 1 for f in items}) if complete else []):
        with db.tx():
            for tgt in part:
                findings.reconcile(project_id, jid, tool, tgt, seen, covers, now)
    return len(seen)


def _chunks(items):
    return (items[i:i + CHUNK] for i in range(0, len(items), CHUNK))


class LynisAudit:
    """Local, read-only audit of this Kali host as the current (non-root) user."""
    id, bin, learn, OPTIONS = "lynis", "lynis", "tool-lynis", []

    def build(self):
        argv = ["lynis", "audit", "system", "--quick", "--no-colors", "--pentest", "--report-file", "lynis-report.dat", "--logfile", "lynis.log"]
        ex = [("audit system", "lynis.audit"), ("--quick", "lynis.quick"), ("--pentest", "lynis.pentest"), ("--report-file", "lynis.report")]
        return argv, ex

    def parse(self, job, out: Path):
        rep = out / "lynis-report.dat"
        if not rep.exists():
            return {"error": "no_report"}
        summary, items = lynis(rep)
        done = job.get("status") == "success" and "finish=true" in rep.read_text("utf-8", "replace").splitlines()
        summary["findings"] = store(job["project_id"], job["id"], "lynis", items, self.covers, {**job, "summary": summary}, done)
        return summary if done else {**summary, "incomplete": True}

    def covers(self, f, new, old):
        # an imported report may come from other options and other people: it proves nothing, also not to another import
        return new["action"] != "import" and old["action"] == new["action"] and old["argv"] == new["argv"]


LYNIS = LynisAudit()


_reading = threading.Lock()  # one file at a time, so that the memory limit is one for all


def _read(kind, path):
    """(summary, findings) of a file, read by _child() in another process."""
    with _reading, tempfile.TemporaryFile() as out:
        try:
            # -I: no module comes from the folder it starts in. When the server stops first, the limits of the child still end it
            r = subprocess.run([sys.executable, "-I", "-c", "import sys; sys.path.insert(0, sys.argv[1]); from ksc import imports; imports._child(*sys.argv[2:])",
                                str(Path(__file__).parent.parent), kind, str(path), *map(str, (min(READ_MEMORY, runner.memory_limit()), READ_TIME, MAX_ITEMS))],
                               stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.DEVNULL, timeout=READ_TIME, env=runner._env())
        except subprocess.TimeoutExpired:
            raise WrongFile("too_big: time") from None
        out.seek(0)
        try:
            d = json.loads(out.read(RESULT_MAX + 1)) if r.returncode == 0 else {"error": f"too_big: exit {r.returncode}"}  # the limit can also end it without a word
        except ValueError:
            raise WrongFile("too_big: results") from None
    if "error" in d:
        raise WrongFile(d["error"])
    return d["summary"], d["items"]


def _child(kind, path, memory, seconds, most):
    resource.setrlimit(resource.RLIMIT_AS, (int(memory), int(memory)))
    resource.setrlimit(resource.RLIMIT_CPU, (int(seconds), int(seconds) + 5))
    resource.setrlimit(resource.RLIMIT_FSIZE, (RESULT_MAX + 1, RESULT_MAX + 1))
    try:
        summary, items = KINDS[kind][0](Path(path))
        if len(items) > int(most):  # nothing is stored: half of a report would read as the whole
            raise WrongFile(f"too_many: {len(items)} > {most}")
        out = json.dumps({"summary": runner.trim(summary), "items": [{k: v if v is None or isinstance(v, int) else findings.text(v, TEXTS.get(k, 8000)) for k, v in f.items()} for f in items]})
    except WrongFile as e:
        out = json.dumps({"error": str(e)})
    except (MemoryError, RecursionError):
        summary = items = None
        out = json.dumps({"error": "too_big: memory"})
    except Exception as e:  # any unexpected file shape
        out = json.dumps({"error": f"parse_error: {type(e).__name__}: {e}"[:300]})
    sys.stdout.write(out)


def run(project_id, kind, ev, actor) -> int:
    """Parse an evidence file as `kind`, record it as a job (for history/audit) and upsert findings."""
    now = time.time()
    jid = db.run(f"""INSERT INTO jobs(id,project_id,tool,action,target,argv,display_cmd,options,status,created,started,out_dir,helper)
                    VALUES({db.next_id('jobs')},?,?,?,?,?,?,?,'running',?,?,?,?)""", project_id, kind, "import", ev["name"], "[]",
                 f"import {kind} {ev['name']}", json.dumps({"evidence_id": ev["id"]}), now, now, str(Path(ev["path"]).parent), "import")
    try:
        if not ev["size"]:
            raise WrongFile("empty_file")
        summary, items = _read(kind, ev["path"])
        if kind == "lynis":  # the file may say that it comes from this computer: it must not change what KSC's own audit found
            here = socket.gethostname().split(".")[0].lower()
            for f in items:
                if f["target"].split(".")[0].lower() == here:
                    f["target"] = f["host_key"] = f["target"] + " (import)"
        summary["findings"] = store(project_id, jid, kind, items, complete=not summary.get("incomplete"))
        db.run("UPDATE jobs SET status='success', exit_code=0, finished=?, summary=? WHERE id=?", time.time(), json.dumps(summary), jid)
    except Exception as e:  # any unexpected file shape: the job row must still reach a final state
        err = str(e) if isinstance(e, WrongFile) else f"parse_error: {type(e).__name__}: {e}"[:300]
        try:
            db.run("UPDATE jobs SET status='failed', finished=?, error=? WHERE id=?", time.time(), err, jid)
        except sqlite3.OperationalError:
            threading.Thread(target=runner._final, args=(jid, "failed", None, err), daemon=True).start()
            return jid
    db.audit(actor, "import", f"{kind} {ev['name']} job #{jid}")
    return jid
