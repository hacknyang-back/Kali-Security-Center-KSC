"""Web & vulnerability tools (grade A): curl header check, sslscan, whatweb, nuclei, nikto.

Every tool = option spec (allow-list) + build(target, opts) -> argv + explanation keys + parse(job, out).
Targets are scope.Target objects of kind 'url' (already validated; re-validated right before exec).
"""
import functools
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

from . import VERSION, findings, scope

UA = f"KSC/{VERSION} (authorized assessment)"


from .nmap import OptionError  # one error type for every tool

def normalize(tool, opts: dict) -> dict:
    o = {}
    for spec in tool.OPTIONS:
        v = (opts or {}).get(spec["name"], spec["default"])
        if spec["kind"] == "check":
            o[spec["name"]] = v in (True, "true", "1", "on", 1)
        elif v in spec["choices"]:
            o[spec["name"]] = v
        else:
            raise OptionError(spec["name"])
    return o


def _origin(t):
    return f"{t.scheme}://{t.host}:{t.port}"


def _pinned(t, flag):
    """-> (URL with the verified IP, args and explanations that still name the virtual host). These tools look names up themselves,
    so a name in the URL could lead to an address the scope check never saw."""
    if t.host == t.ips[0]:
        return t.value, [], []
    ip = f"[{t.ips[0]}]" if ":" in t.ips[0] else t.ips[0]
    netloc, path = t.value.split("/", 3)[2:]
    head = f"Host: {netloc}"
    return f"{t.scheme}://{ip}{netloc[len(t.host):]}/{path}", [flag, head], [(f"{flag} '{head}'", "web.host")]


def _comparable(new, old):
    """False when the newer command may miss what the older one saw, so that not finding it is no proof of a fix: nuclei without
    redirects or without some template types, and nikto with a fixed Host header (no site name in TLS, and it hides the Host
    header that some of its checks send)."""
    a, b = str(new.get("argv") or ""), str(old.get("argv") or "")
    return all(x not in a or x in b for x in ('"-dr"', '"-ept"', *(['"Host: '] if new.get("tool") == "nikto" else [])))


def _ctx(job):
    """Rebuild target facts for parsing from the stored job (target was validated at submit time)."""
    scheme, host, port, _ = scope._split_url(job["target"])
    opts = json.loads(job["options"] or "{}")
    return {"origin": f"{scheme}://{host}:{port}", "host": host, "port": port, "scheme": scheme, "ip": opts.get("_ip")}


def _rule(project_id, job_id, tool, ctx, rule_id, evidence, **kw):
    sev, kb, ttl = findings.RULES[rule_id]
    return findings.upsert(project_id, job_id, tool, ctx["origin"], ctx["host"], ctx["port"], rule_id, ttl["en"], sev,
                           ip=ctx["ip"], kb_id=kb, evidence=evidence, confidence="confirmed", **kw)


def _finish(tool, job, ctx, seen, summary, complete=True):
    """Only a successful, complete run may say "no longer there"; anything else is marked incomplete (runner -> findings.hold)."""
    if job.get("status") != "success" or not complete:
        return {**summary, "incomplete": True}
    now = {**job, "summary": summary}
    findings.reconcile(job["project_id"], job["id"], tool.id, ctx["origin"], seen, tool.covers, now)
    return summary


def _output(out: Path) -> str:
    f = out / "output.txt"
    return f.read_text("utf-8", "replace") if f.exists() else ""


# ---------------------------------------------------------------- curl
class WebCheck:
    id, bin, want, learn = "webcheck", "curl", "url", "concept-http"
    OPTIONS = [{"name": "method", "kind": "select", "choices": ["GET", "HEAD"], "default": "GET"}]

    def build(self, t, o):
        argv = ["curl", "-q", "-sS", "-k", "--max-time", "15", "--max-filesize", "2097152", "-A", UA,
                "-X" if o["method"] == "HEAD" else None, "HEAD" if o["method"] == "HEAD" else None,
                "-D", "headers.txt", "-o", "body.bin", "-w", "%{json}"]
        argv = [a for a in argv if a]
        ex = [("-q", "curl.q"), ("-sS", "curl.sS"), ("-k", "curl.k"), ("--max-time 15", "curl.maxtime"),
              ("-D headers.txt", "curl.D"), ("-o body.bin", "curl.o"), ("-w %{json}", "curl.w")]
        if t.host != t.ips[0]:
            ip = f"[{t.ips[0]}]" if ":" in t.ips[0] else t.ips[0]
            argv += ["--resolve", f"{t.host}:{t.port}:{ip}"]
            ex.append((f"--resolve {t.host}:{t.port}:{ip}", "curl.resolve"))
        argv.append(t.value)
        ex.append((t.value, "curl.url"))
        return argv, ex

    def parse(self, job, out: Path):
        ctx = _ctx(job)
        txt = (out / "output.txt").read_text("utf-8", "replace")
        meta = _curl_json(txt)
        hdr_raw = (out / "headers.txt").read_text("latin-1") if (out / "headers.txt").exists() else ""
        if not hdr_raw:
            return {"error": "no_response", "curl": meta.get("errormsg")}
        headers = analyse_headers(hdr_raw)
        body = (out / "body.bin").read_bytes()[:200000].decode("utf-8", "replace") if (out / "body.bin").exists() else ""
        seen = set()
        for rule, evidence in header_rules(ctx["scheme"], headers, body, meta):
            seen.add(_rule(job["project_id"], job["id"], self.id, ctx, rule, evidence))
        # curl exits 56 when a server drops TLS without close_notify after a full response: the data is still valid
        got = bool(meta.get("http_code"))
        s = {"status_code": meta.get("http_code"), "redirect": meta.get("redirect_url"),
             "ssl_verify_result": meta.get("ssl_verify_result"), "ip": meta.get("remote_ip"),
             "headers": headers["list"], "cookies": headers["cookies"], "findings": len(seen)}
        s = _finish(self, {**job, "status": "success"} if got else job, ctx, seen, s, complete=job.get("exit_code") in (0, 56))
        return {**({"status_override": "success"} if got else {}), **s}

    def covers(self, f, new, old):
        """header_rules() only judges some rules on some responses: an error page or redirect proves nothing about the others."""
        a, b = new["summary"].get("status_code") or 0, old["summary"].get("status_code") or 0
        if f["rule_id"] == "http-plain" and 300 <= a < 400:
            return str(new["summary"].get("redirect") or "").startswith("https://")
        if f["rule_id"] == "dir-listing" and new["options"].get("method") != "GET":
            return False  # HEAD has no body to look at
        return bool(a) and a // 100 == b // 100


def _curl_json(txt: str) -> dict:
    """`-w %{json}` prints one JSON object line (curl 8 starts it with "certs", 7.81 with "content_type")."""
    for line in reversed(txt.splitlines()):
        if line.startswith("{") and "http_code" in line:
            try:
                return json.loads(line)
            except ValueError:
                pass
    return {}


def analyse_headers(raw: str) -> dict:
    """Last response block only (curl without -L writes one; keep it robust anyway)."""
    block = [b for b in re.split(r"\r?\n\r?\n", raw.strip()) if b.startswith("HTTP/")][-1:]
    lines = block[0].splitlines() if block else []
    lst, d, cookies = [], {}, []
    for ln in lines[1:]:
        if ":" not in ln:
            continue
        k, v = ln.split(":", 1)
        k, v = k.strip(), v.strip()
        lst.append([k, v])
        d.setdefault(k.lower(), []).append(v)
        if k.lower() == "set-cookie":
            attrs = [a.strip().lower() for a in v.split(";")[1:]]
            cookies.append({"name": v.split("=", 1)[0], "secure": "secure" in attrs, "httponly": "httponly" in attrs,
                            "samesite": next((a.split("=", 1)[1] for a in attrs if a.startswith("samesite=")), "")})
    return {"status_line": lines[0] if lines else "", "list": lst, "map": d, "cookies": cookies}


def header_rules(scheme, h, body, meta):
    """Rule-based web checks -> [(rule_id, evidence)]. Evidence quotes exactly what was (not) received."""
    d, out = h["map"], []
    code = meta.get("http_code") or 0
    sl = h["status_line"]
    is_redirect = 300 <= code < 400
    if scheme == "https" and "strict-transport-security" not in d:
        out.append(("hdr-hsts", f"{sl}\nStrict-Transport-Security: (absent)"))
    if not is_redirect:
        csp = " ".join(d.get("content-security-policy", []))
        if not csp:
            out.append(("hdr-csp", f"{sl}\nContent-Security-Policy: (absent)"))
        if "x-frame-options" not in d and "frame-ancestors" not in csp:
            out.append(("hdr-xfo", f"{sl}\nX-Frame-Options: (absent), CSP frame-ancestors: (absent)"))
        if [v.lower() for v in d.get("x-content-type-options", [])] != ["nosniff"]:
            out.append(("hdr-xcto", f"{sl}\nX-Content-Type-Options: {', '.join(d.get('x-content-type-options', [])) or '(absent)'}"))
    for v in d.get("server", []):
        if re.search(r"\d", v):
            out.append(("info-server", f"Server: {v}"))
    for v in d.get("x-powered-by", []):
        out.append(("info-powered", f"X-Powered-By: {v}"))
    for c in h["cookies"]:
        raw = next((v for v in d.get("set-cookie", []) if v.startswith(c["name"] + "=")), "")
        shown = re.sub(r"=([^;]{4})[^;]*", r"=\1…", raw, count=1)  # never store full session values
        if scheme == "https" and not c["secure"]:
            out.append(("cookie-secure", f"Set-Cookie: {shown}"))
        if not c["httponly"]:
            out.append(("cookie-httponly", f"Set-Cookie: {shown}"))
        if not c["samesite"]:
            out.append(("cookie-samesite", f"Set-Cookie: {shown}"))
    if scheme == "http" and 200 <= code < 300:
        out.append(("http-plain", f"{sl} (served over http://, no redirect to https)"))
    if re.search(r"<title>\s*(Index of|Directory listing for)", body, re.I):
        m = re.search(r"<title>[^<]*</title>", body, re.I)
        out.append(("dir-listing", f"{sl}\n{m.group(0) if m else ''}"))
    if scheme == "https" and meta.get("ssl_verify_result") not in (0, None):
        out.append(("tls-cert-invalid", f"curl ssl_verify_result={meta.get('ssl_verify_result')} (0 = valid)"))
    return out


# ---------------------------------------------------------------- sslscan
class SSLScan:
    id, bin, want, learn = "sslscan", "sslscan", "url", "concept-tls"
    OPTIONS = []

    def build(self, t, o):
        if t.scheme != "https":
            raise OptionError("https_only")
        ip = f"[{t.ips[0]}]" if ":" in t.ips[0] else t.ips[0]
        argv = ["sslscan", "--no-colour", "--xml=sslscan.xml", f"--sni-name={t.host}", f"{ip}:{t.port}"]
        return argv, [("--no-colour", "sslscan.nocolour"), ("--xml=sslscan.xml", "sslscan.xml"),
                      (f"--sni-name={t.host}", "sslscan.sni"), (f"{ip}:{t.port}", "sslscan.target")]

    def parse(self, job, out: Path):
        ctx = _ctx(job)
        x = out / "sslscan.xml"
        if not x.exists():
            return {"error": "no_xml"}
        r = parse_sslscan(x)
        if not (r["ciphers"] and r["cert"]):  # exit code is 0 even when nothing answered or the port does not speak TLS
            return {"error": "no_tls"}
        seen = set()
        old = [f"{p['type'].upper()}v{p['version']}" for p in r["protocols"] if p["enabled"] and (p["type"] == "ssl" or p["version"] in ("1.0", "1.1"))]
        if old:
            seen.add(_rule(job["project_id"], job["id"], self.id, ctx, "tls-old-protocol", "enabled: " + ", ".join(old)))
        weak = [c["cipher"] for c in r["ciphers"] if c["strength"] in ("weak", "null", "anonymous", "medium")]
        if weak:
            seen.add(_rule(job["project_id"], job["id"], self.id, ctx, "tls-weak-cipher", "accepted: " + ", ".join(sorted(set(weak))[:15])))
        cert = r["cert"]
        if cert.get("expired") == "true":
            seen.add(_rule(job["project_id"], job["id"], self.id, ctx, "tls-cert-expired", f"not-valid-after: {cert.get('not-valid-after')}"))
        if cert.get("self-signed") == "true":
            seen.add(_rule(job["project_id"], job["id"], self.id, ctx, "tls-self-signed", f"subject: {cert.get('subject')} / issuer: {cert.get('issuer')}"))
        return _finish(self, job, ctx, seen, {**r, "findings": len(seen)})

    def covers(self, f, new, old):
        return True  # no options: every finished run checks the same protocols, ciphers and certificate


def parse_sslscan(path: Path) -> dict:
    root = ET.parse(path).getroot()
    t = root.find("ssltest")
    if t is None:
        return {"protocols": [], "ciphers": [], "cert": {}}
    protos = [{"type": p.get("type"), "version": p.get("version"), "enabled": p.get("enabled") == "1"} for p in t.findall("protocol")]
    ciphers = [{"sslversion": c.get("sslversion"), "cipher": c.get("cipher"), "bits": c.get("bits"), "strength": c.get("strength", "")}
               for c in t.findall("cipher")]
    cert = {}
    c = t.find("certificates/certificate")
    c = c if c is not None else t.find("certificate")  # Element truthiness = has children, so no `or`
    if c is not None:
        for k in ("subject", "issuer", "not-valid-before", "not-valid-after", "self-signed", "expired", "signature-algorithm", "altnames"):
            e = c.find(k)
            if e is not None:
                cert[k] = (e.text or "").strip()
        pk = c.find("pk")
        if pk is not None:
            cert["pk"] = f"{pk.get('type')} {pk.get('bits')}"
    return {"protocols": protos, "ciphers": ciphers, "cert": cert}


# ---------------------------------------------------------------- whatweb
class WhatWeb:
    id, bin, want, learn = "whatweb", "whatweb", "url", "tool-whatweb"
    OPTIONS = []

    def build(self, t, o):
        url, host, hx = _pinned(t, "--header")
        argv = ["whatweb", "-a", "1", "--color=never", "--follow-redirect=never", "-U", UA, *host, "--log-json=whatweb.json", url]
        return argv, [("-a 1", "whatweb.a1"), ("--follow-redirect=never", "whatweb.noredir"),
                      *hx, ("--log-json=whatweb.json", "whatweb.json"), (url, "curl.url")]

    def parse(self, job, out: Path):
        f = out / "whatweb.json"
        techs = []
        if f.exists():
            try:
                data = json.loads(f.read_text() or "[]")
            except json.JSONDecodeError:
                data = [json.loads(l) for l in f.read_text().splitlines() if l.strip().startswith("{")]
            for entry in data if isinstance(data, list) else [data]:
                for name, v in (entry.get("plugins") or {}).items():
                    techs.append({"name": name, "version": ", ".join(map(str, v.get("version", []))),
                                  "string": ", ".join(map(str, v.get("string", [])))[:200]})
        if not techs and "ERROR Opening" in _output(out):
            return {"error": "no_response"}  # whatweb exits 0 even when the connection is refused
        return {"technologies": techs}


# ---------------------------------------------------------------- nuclei
def _templates() -> tuple[Path, str]:
    """-> where nuclei keeps its templates for this user, and the text of its record of them (it changes with every update)."""
    try:
        text = (Path.home() / ".config/nuclei/.templates-config.json").read_text()
        return Path(json.loads(text)["nuclei-templates-directory"]), text
    except (OSError, ValueError, KeyError, TypeError):
        return Path.home() / "nuclei-templates", ""


# In a template: an address written out in full (a request to somebody else's server), or a port of its own on the target
# (written after the host, or in a tcp part, or in a script that opens connections itself).
_OUTSIDE = re.compile(r"""@Host:\s*(?:https?://\w|(?!https?://)\w)|\bpath:[ \t]*(?:\n\s*[-#].*)*?\n\s*-\s*["']?https?://\w""", re.I)
_OWN_PORT = re.compile(r"\{\{(?:Host|Hostname|BaseURL|RootURL|FQDN|IP)\}\}:\d|^(?:tcp|network):|"
                       r"""require\(\s*["']nuclei/(?!bytes|structs)|\bis(?:UDP)?PortOpen\(""", re.M)


@functools.lru_cache(maxsize=2)
def _leaving(folder: Path, record: str, changed: float) -> tuple[list[str], list[str]]:
    """-> ids of the installed templates that connect to another server, and to another port of the target, whatever the URL says."""
    outside, port = set(), set()
    for f in folder.glob("[!.]*/**/*.yaml"):
        if f.relative_to(folder).parts[1] in ("osint", "token-spray", "credential-stuffing"):
            continue  # never sent without an input that KSC does not give
        text = f.read_text("utf-8", "replace")
        if not re.search(r"^(?:http|requests|ssl):", text, re.M):
            continue  # left out by its type (-ept), or needs an option that KSC does not use; one that also has http is not
        for ids, pattern in ((outside, _OUTSIDE), (port, _OWN_PORT)):
            if pattern.search(text) and (m := re.search(r"^id:\s*([\w.-]+)", text, re.M)):
                ids.add(m.group(1))
    return sorted(outside), sorted(port - outside)


class Nuclei:
    id, bin, want, learn = "nuclei", "nuclei", "url", "tool-nuclei"
    EXCLUDED = "intrusive,dos,fuzz,brute-force,bruteforce,default-login"
    OPTIONS = [{"name": "profile", "kind": "select", "choices": ["quick", "cve", "full"], "default": "quick"},
               {"name": "info", "kind": "check", "default": True}]
    PROFILE_TAGS = {"quick": "misconfig,exposure,tech,headers,ssl", "cve": "cve"}

    def build(self, t, o):
        url, host, hx = _pinned(t, "-H")
        only, (d, record) = [], _templates()
        ids, ports = _leaving(d, record, d.stat().st_mtime) if d.is_dir() else ([], [])
        if t.origin_only:  # templates of these types bring their own port, and without one in the URL every template may
            url, only = re.sub(r"^(https?://(?:\[[^]]*\]|[^/:]+))/", rf"\1:{t.port}/", url), ["-ept", "tcp,javascript"]
            ids = ids + ports
        only += ["-eid", ",".join(ids)] if ids else []
        argv = ["nuclei", "-u", url, *host, *(["-sni", t.host] if host else []), *only, "-r", "resolvers.txt", "-dr", "-jsonl", "-o", "nuclei.jsonl", "-or", "-etags", self.EXCLUDED, "-ni", "-duc",
                "-nc", "-rl", "20", "-timeout", "10", "-stats", "-si", "15"]
        ex = [("-u", "nuclei.u"), *hx, *([("-sni " + t.host, "nuclei.sni")] if host else []), *([("-ept tcp,javascript", "nuclei.ept")] if t.origin_only else []), *([("-eid", "nuclei.eid")] if "-eid" in only else []), ("-r resolvers.txt", "nuclei.r"), ("-dr", "nuclei.dr"), ("-jsonl -o nuclei.jsonl", "nuclei.jsonl"), ("-or", "nuclei.or"),
              ("-etags " + self.EXCLUDED, "nuclei.etags"), ("-ni", "nuclei.ni"), ("-duc", "nuclei.duc"),
              ("-rl 20", "nuclei.rl"), ("-stats -si 15", "nuclei.stats")]
        if o["profile"] in self.PROFILE_TAGS:
            argv += ["-tags", self.PROFILE_TAGS[o["profile"]]]
            ex.append(("-tags " + self.PROFILE_TAGS[o["profile"]], "nuclei.tags"))
        sev = "critical,high,medium,low" + (",info" if o["info"] else "")
        argv += ["-severity", sev]
        ex.append(("-severity " + sev, "nuclei.severity"))
        return argv, ex

    def parse(self, job, out: Path):
        ctx = _ctx(job)
        f = out / "nuclei.jsonl"
        seen, count = set(), {}
        for line in (f.read_text("utf-8", "replace").splitlines() if f.exists() else []):
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            info = r.get("info", {})
            cl = info.get("classification") or {}
            sev = info.get("severity", "info")
            count[sev] = count.get(sev, 0) + 1
            ev = "\n".join(filter(None, [f"matched-at: {r.get('matched-at', '')}",
                                         f"matcher: {r.get('matcher-name', '')}" if r.get("matcher-name") else "",
                                         "extracted: " + ", ".join(map(str, r.get("extracted-results", []))) if r.get("extracted-results") else "",
                                         f"template: {r.get('template-id')} ({r.get('template-path', '').rsplit('/', 1)[-1]})"]))
            rule = r.get("template-id", "?") + (":" + r["matcher-name"] if r.get("matcher-name") else "")
            seen.add(findings.upsert(
                job["project_id"], job["id"], self.id, ctx["origin"], ctx["host"], ctx["port"], rule,
                info.get("name", rule), sev, ip=r.get("ip") or ctx["ip"], evidence=ev,
                confidence="firm", description=info.get("description", "") or "",
                remediation=info.get("remediation", "") or "",
                cve=",".join(cl.get("cve-id") or []).upper(), cwe=",".join(cl.get("cwe-id") or []).upper(),
                cvss=str(cl.get("cvss-score") or ""), kb_id=nuclei_kb(r)))
        st = _nuclei_stats(txt := _output(out))
        s = {"findings": len(seen), "by_severity": count, **st}
        dead = _gave_up(txt, ctx["port"])
        if not seen and st["requests"] and (dead or st["errors"] >= st["requests"]) and job.get("status") == "success":
            return {**s, "error": "no_response"}  # nuclei exits 0 when the target never answered
        return _finish(self, job, ctx, seen, s, complete=f.exists() and 0 < st["requests"] >= st["errors"] * 10 and not dead)  # shortcut: 10% is provisional, set it from normal runs on Kali

    def covers(self, f, new, old):
        n, o = new["options"], old["options"]
        if not {"profile", "info"} <= n.keys() & o.keys():
            return False
        left_out = re.search(r'"-eid", "([^"]*)"', str(new.get("argv")))
        if left_out and f["rule_id"].split(":")[0] in left_out[1].split(","):
            return False  # this run did not use the template that found it
        if not 0 < (old["summary"].get("templates") or 0) <= (new["summary"].get("templates") or 0):
            return False  # fewer templates than then (removed or half updated): the one that found it may be gone
        return _comparable(new, old) and n["profile"] in (o["profile"], "full") and (n["info"] or not o["info"])


def _gave_up(txt: str, port: int) -> bool:
    """nuclei drops each address on its own. Some templates also try other ports: a closed one there says nothing about the target."""
    for a in re.findall(r"Skipped (\S+) from target list as found unresponsive", txt):
        m = re.search(r"(?:^[^:]+|\]):(\d+)$", a)
        if not m or int(m.group(1)) == port:
            return True
    return False


def _nuclei_stats(txt: str) -> dict:
    """The last `-stats` JSON line is the only proof in the output that requests were really sent. A run stopped before the first
    one still says how many templates it had."""
    for line in reversed(txt.splitlines()):
        if line.startswith("{") and '"requests"' in line:
            try:
                d = json.loads(line)
                return {k: int(d.get(k) or 0) for k in ("requests", "errors", "templates")}
            except ValueError:
                pass
    m = re.search(r"Templates loaded for current scan: (\d+)", txt)
    return {"requests": 0, "errors": 0, "templates": int(m.group(1)) if m else 0}


def nuclei_kb(r):
    tid, tags = r.get("template-id", ""), r.get("info", {}).get("tags") or []
    tags = tags if isinstance(tags, list) else str(tags).split(",")
    if "http-missing-security-headers" in tid:
        return "vuln-missing-headers"
    if "directory-listing" in tid or "dir-listing" in tid:
        return "vuln-dir-listing"
    if "weak-cipher" in tid or "deprecated-tls" in tid:
        return "vuln-weak-tls"
    if "default-login" in tags:
        return "vuln-default-creds"
    return ""


# ---------------------------------------------------------------- nikto
NIKTO_HDR = {"x-content-type-options": "hdr-xcto", "content-security-policy": "hdr-csp",
             "strict-transport-security": "hdr-hsts", "x-frame-options": "hdr-xfo"}


class Nikto:
    id, bin, want, learn = "nikto", "nikto", "url", "tool-nikto"
    # Checks of nikto 2.6.1 (db_tests) with request headers of their own: next to -Add-header they carry two Host headers, in random order
    TWO_HOSTS = {"001191", "001192", "007085", "007086", "007254", "007266", "007267", "007268", *(f"{n:06}" for n in range(7306, 7319)),
                 "007644", "007645", "007668"}
    TUNING = "123be"  # interesting files, misconfig, info disclosure, software id, admin consoles
    OPTIONS = [{"name": "maxtime", "kind": "select", "choices": ["5m", "10m", "20m"], "default": "10m"}]

    def build(self, t, o):
        url, host, hx = _pinned(t, "-Add-header")  # not -vhost: nikto opens its first connection to that name
        argv = ["nikto", "-h", url, *host, "-Format", "json", "-o", "nikto.json", "-Tuning", self.TUNING,
                "-maxtime", o["maxtime"], "-nointeractive", "-ask", "no", "-nocheck", "-useragent", UA]
        return argv, [("-h", "nikto.h"), *hx, ("-Format json -o nikto.json", "nikto.json"),
                      ("-Tuning " + self.TUNING, "nikto.tuning"), ("-maxtime " + o["maxtime"], "nikto.maxtime"),
                      ("-nointeractive -ask no", "nikto.noint"), ("-nocheck", "nikto.nocheck")]

    def parse(self, job, out: Path):
        ctx = _ctx(job)
        f = out / "nikto.json"
        if not f.exists():
            return {"error": "no_json"}
        txt = f.read_text("utf-8", "replace").strip()
        try:
            data = json.loads(txt)
        except json.JSONDecodeError:  # nikto may leave a truncated file when stopped by -maxtime
            return {"error": "json_incomplete"}
        data = data if isinstance(data, list) else [data]
        if not data or any(v.get("id") == "FAIL" for h in data for v in h.get("vulnerabilities", [])):
            return {"error": "no_response"}  # nikto exits 0 and reports "Unable to connect" as if it were a vulnerability
        seen = set()
        for host in data:
            for v in host.get("vulnerabilities", []):
                msg, url = v.get("msg", ""), v.get("url", "")
                m = re.search(r"security header missing: ([\w-]+)", msg, re.I)
                ev = f"{v.get('method', '')} {url}\n{msg}" + (f"\nref: {v['references']}" if v.get("references") else "")
                if m and m.group(1).lower() in NIKTO_HDR:
                    rid = NIKTO_HDR[m.group(1).lower()]
                    sev, kb, ttl = findings.RULES[rid]
                    seen.add(findings.upsert(job["project_id"], job["id"], self.id, ctx["origin"], ctx["host"], ctx["port"],
                                             rid, ttl["en"], sev, ip=ctx["ip"], kb_id=kb, evidence=ev, confidence="firm"))
                    continue
                if re.search(r"directory indexing", msg, re.I):
                    kb, sev, st, conf = "vuln-dir-listing", "medium", "discovered", "firm"
                elif re.search(r"appears to be outdated", msg, re.I):
                    # version-banner based: never a confirmed vulnerability (REQUIREMENTS 6.05)
                    kb, sev, st, conf = "vuln-outdated-version", "low", "suspected", "tentative"
                else:
                    kb, sev, st, conf = "", "info", "needs_review", "tentative"
                seen.add(findings.upsert(job["project_id"], job["id"], self.id, ctx["origin"], ctx["host"], ctx["port"],
                                         f"nikto-{v.get('id', '?')}:{url}" + (f":{m.group(1).lower()}" if m else ""), msg[:200], sev, ip=ctx["ip"], kb_id=kb,
                                         evidence=ev, confidence=conf, status=st))
        # "+ N requests: ..." = ran to the end; "+ Scan terminated: ..." = stopped by -maxtime or the error limit
        txt = _output(out)
        return _finish(self, job, ctx, seen, {"findings": len(seen)},
                       complete=bool(re.search(r"^\+ \d+ requests: ", txt, re.M)) and "Scan terminated" not in txt)

    def covers(self, f, new, old):
        if f["rule_id"][6:].split(":")[0] in self.TWO_HOSTS and '"Host: ' in str(new.get("argv")):
            return False  # which site answered is chance
        return _comparable(new, old)  # fixed -Tuning; -maxtime only matters when it cuts the run short, and that run is never complete


TOOLS = {t.id: t for t in (WebCheck(), SSLScan(), WhatWeb(), Nuclei(), Nikto())}
