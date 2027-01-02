"""Web & vulnerability tools (grade A): curl header check, sslscan, whatweb, nuclei, nikto.

Every tool = option spec (allow-list) + build(target, opts) -> argv + explanation keys + parse(job, out).
Targets are scope.Target objects of kind 'url' (already validated; re-validated right before exec).
"""
import functools
import hashlib
import json
import re
import time
import xml.etree.ElementTree as ET
from pathlib import Path

from . import VERSION, db, findings, scope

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
    if tool.id in ("nikto", "nuclei"):
        # A complete scanner log cannot tell a working application from a static error page.
        summary["control_pending"] = True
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
        ip = f"[{t.ips[0]}]" if ":" in t.ips[0] else t.ips[0]
        pin = ["--resolve", f"{t.host}:{t.port}:{ip}"] if t.host != t.ips[0] else []
        argv, ex = ["curl", "-q", "-sS"], [("-q", "curl.q"), ("-sS", "curl.sS")]
        if t.scheme == "https":  # -k below reads the headers whatever the certificate is, but then curl does not judge it (and loads no CA)
            argv += ["-I", "--max-time", "15", "-A", UA, "-o", "/dev/null", "-w", r"%{json}\n", *pin, t.value, "--next"]
            ex += [("-I … --next", "curl.verify")]
        head = ["-I"] if o["method"] == "HEAD" else []
        argv += ["-k", "--max-time", "15", "--max-filesize", "2097152", "-A", UA, *head, "-D", "headers.txt", "-o", "body.bin", "-w", r"%{json}\n", *pin, t.value]
        ex += [("-k", "curl.k"), ("--max-time 15", "curl.maxtime"), *([("-I", "curl.I")] if head else []),
               ("-D headers.txt", "curl.D"), ("-o body.bin", "curl.o"), (r"-w %{json}\n", "curl.w"), *([(" ".join(pin), "curl.resolve")] if pin else []), (t.value, "curl.url")]
        return argv, ex

    def parse(self, job, out: Path):
        ctx = _ctx(job)
        txt = (out / "output.txt").read_text("utf-8", "replace")
        got = _curl_json(txt)
        meta = got[-1] if got else {}
        cert = _cert_verdict(got[0]) if len(got) > 1 else None
        hdr_raw = (out / "headers.txt").read_text("latin-1") if (out / "headers.txt").exists() else ""
        if not hdr_raw:
            return {"error": "no_response", "curl": meta.get("errormsg")}
        headers = analyse_headers(hdr_raw)
        body = (out / "body.bin").read_bytes()[:200000].decode("utf-8", "replace") if (out / "body.bin").exists() else ""
        seen = set()
        for rule, evidence in header_rules(ctx["scheme"], headers, body, meta, cert):
            seen.add(_rule(job["project_id"], job["id"], self.id, ctx, rule, evidence))
        got = bool(meta.get("http_code"))
        s = {"status_code": meta.get("http_code"), "redirect": meta.get("redirect_url"),
             "cert_ok": cert and cert[0], "cert_error": cert and cert[1], "ip": meta.get("remote_ip"),
             "headers": headers["list"], "cookies": [{k: v for k, v in c.items() if k != "shown"} for c in headers["cookies"][:MAX_COOKIES]], "findings": len(seen)}
        s = _finish(self, {**job, "status": "success"} if got else job, ctx, seen, s, complete=job.get("exit_code") == 0 or job.get("exit_code") == 56 and _all_there(meta, hdr_raw, job))
        if ctx["scheme"] == "https" and cert is None:
            s["incomplete"] = True  # the request that judges the certificate got no answer
        return {**({"status_override": "success"} if got else {}), **s}

    def covers(self, f, new, old):
        """header_rules() only judges some rules on some responses: an error page or redirect proves nothing about the others."""
        a, b = new["summary"].get("status_code") or 0, old["summary"].get("status_code") or 0
        if f["rule_id"] == "http-plain" and 300 <= a < 400:
            return str(new["summary"].get("redirect") or "").startswith("https://")
        if f["rule_id"] == "dir-listing" and new["options"].get("method") != "GET":
            return False  # HEAD has no body to look at
        if f["rule_id"] == "tls-cert-invalid":
            return new["summary"].get("cert_ok") is not None  # it is judged before the response, and not when the server did not answer in time
        if new["options"].get("method") == "HEAD" and old["options"].get("method") != "HEAD":
            return False  # a server may leave headers out of an answer without a body
        return 200 <= a < 400 and a // 100 == b // 100


def _all_there(meta: dict, headers: str, job) -> bool:
    """curl exits with 56 when a server drops TLS without close_notify after a full response, but also for a connection that broke in the middle."""
    n = re.findall(r"(?im)^content-length:\s*(\d+)\s*$", headers)
    return json.loads(job["options"] or "{}").get("method") == "HEAD" or bool(n) and (meta.get("size_download") or 0) >= int(n[-1])


def _curl_json(txt: str) -> list[dict]:
    """`-w %{json}` prints one JSON object line per request (curl 8 starts it with "certs", 7.81 with "content_type")."""
    out = []
    for line in txt.split("\n"):
        if line.startswith("{") and "http_code" in line:
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
    return out


def _cert_verdict(meta: dict):
    """What the request without -k says about the certificate: (True, ""), (False, reason), or None when it got no answer to judge."""
    if meta.get("exitcode") in (51, 60):  # chain, dates or name (curl before 7.62 had 51 for the name)
        return False, str(meta.get("errormsg") or "")
    return (True, "") if meta.get("http_code") else None


def _masked(cookie: str) -> tuple[str, str]:
    """-> (name, Set-Cookie value without the secret part). Only the first characters of the value stay, to tell two cookies apart."""
    pair, sep, attrs = cookie.partition(";")
    name, eq, value = pair.partition("=")
    if not (eq and name.strip()):  # "Set-Cookie: value" is a cookie without a name: what stands there is the value
        return "(no name)", "(no name)" + sep + attrs
    return name.strip(), f"{name.strip()}={value.strip()[:4]}…" + sep + attrs


MAX_COOKIES = 50  # shown and stored of one response; the checks look at all of them


def analyse_headers(raw: str) -> dict:
    """Last response block only (curl without -L writes one; keep it robust anyway)."""
    block = [b for b in re.split(r"\r?\n\r?\n", raw.strip()) if b.startswith("HTTP/")][-1:]
    lines = re.split(r"\r?\n", block[0]) if block else []  # not splitlines(): it also ends a line at characters a value may contain
    lst, d, cookies = [], {}, []
    for ln in lines[1:]:
        if ":" not in ln:
            continue
        k, v = ln.split(":", 1)
        k, v = k.strip(), v.strip()
        if k.lower() == "set-cookie":
            attrs = [a.strip().lower() for a in v.split(";")[1:]]
            name, v = _masked(v)
            cookies.append({"name": name[:200], "secure": "secure" in attrs, "httponly": "httponly" in attrs,
                            "samesite": next((a.split("=", 1)[1] for a in attrs if a.startswith("samesite=")), ""), "shown": v[:300]})
            if len(cookies) > MAX_COOKIES:
                continue
        lst.append([k, v])
        d.setdefault(k.lower(), []).append(v)
    return {"status_line": lines[0] if lines else "", "list": lst, "map": d, "cookies": cookies}


def header_rules(scheme, h, body, meta, cert=None):
    """Rule-based web checks -> [(rule_id, evidence)], each rule once. Evidence quotes exactly what was (not) received."""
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
        shown = c["shown"]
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
    if cert and not cert[0]:
        out.append(("tls-cert-invalid", f"curl (without -k): {cert[1]}"))
    by_rule = {}
    for rule, ev in out:
        by_rule.setdefault(rule, []).append(ev)
    return [(rule, "\n".join(evs[:5]) + (f"\n… ({len(evs)})" if len(evs) > 5 else "")) for rule, evs in by_rule.items()]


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
                data = [json.loads(l) for l in f.read_text().split("\n") if l.strip().startswith("{")]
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
_HERE = r"\{\{(?:Hostname|Host|BaseURL|RootURL|FQDN|IP)\}\}(?![\w.-]*\w)"  # the target itself, and not the first part of a longer name
_OUTSIDE = re.compile(rf"""@Host:\s*(?:https?://)?(?!{_HERE}|https?://)[\w{{\[]|\bpath:[ \t]*(?:\[[^\]\n]*?|(?:\n\s*[-#].*)*?\n\s*-\s*)["']?https?://(?!{_HERE})[\w{{\[]"""
                      rf"""|^whois:|^(?:tcp|network):(?:.*\n)*?[\s-]+host:[ \t]*(?:\n\s*-.*)*?\n\s*-\s*["']?(?!(?:tls://)?{_HERE})[\w{{\[]"""
                      r"""|\brevoked\s*[=!]=""", re.I | re.M)  # Nuclei asks the addresses in the certificate whether it was revoked, and the server wrote those
# A value that an earlier answer of the target gave, as the address or right behind {{RootURL}}: "http://other/" or "@other/" makes it another
# server. Behind {{BaseURL}} (it ends with a path) it stays a path (measured with 3.11.1).
_FROM_ANSWER = re.compile(r"""^\s*-\s*["']?(?:\{\{RootURL\}\})?\{\{(\w+)\}\}|\{\{RootURL\}\}\{\{(\w+)\}\}""", re.M)
# In a raw request a value of the answer can do more than fill its place when it can hold a line break, or when a line begins with it: the
# request can go to another server (measured with 3.11.1). A value that is encoded first, or that has a fixed form, cannot.
_ENCODED = re.compile(r"\s*(?:url_encode|base64|hex_encode|md5|sha\d+)\(")


def _steered(text: str) -> bool:
    """A value that an earlier answer of the target gave can decide which server a request of this template goes to."""
    if "extractors:" not in text:
        return False
    values = [(m[1], p) for p in re.split(r"^\s*-\s+type:", text, flags=re.M)[1:] if (m := re.search(r"""^\s*name:\s*["']?(\w+)""", p, re.M))]
    host = {n for m in _FROM_ANSWER.finditer(text) for n in m.groups() if n}
    raw = {}  # name -> a line begins with it
    if values and re.search(r"^\s*(?:-\s+)?raw:", text, re.M):
        for m in re.finditer(r"^(.*?)\{\{([^{}\n]+)\}\}|\{\{([^{}\n]+)\}\}", text, re.M):
            if not _ENCODED.match(m[2] or m[3]):
                raw.update({n: raw.get(n) or m[2] is not None and not m[1].strip() for n in re.findall(r"\w+", m[2] or m[3])})
    return any(name in host and not re.search(r"""\((?:\?<\w+>)?(?:\\{1,2})?/""", p)  # nothing says that the value begins with "/"
               or name in raw and (raw[name] or _breaks(p)) for name, p in values) or any(m[1] in raw for m in re.finditer(r"""\bset\(\s*["'](\w+)""", text))


def _breaks(part: str) -> bool:
    """What this extractor gives can hold a line break."""
    kind = re.match(r"""\s*["']?(\w*)""", part)[1]
    if kind != "regex":
        return kind != "kval"  # a header or a cookie is one line
    for m in re.finditer(r"^\s*regex:[ \t]*(?:\[(.*)\]|.*\n((?:[ \t]*#.*\n|[ \t]*-[ \t].*(?:\n|$))+))", part, re.M):
        for s in [m[1]] if m[1] else m[2].split("\n"):
            s = re.sub(r"\[\^[^\]]*\\[ns][^\]]*\]", "", s)  # anything but a line break
            if re.search(r"^\s*group:\s*[1-9]", part, re.M) and "(" in s:
                s = s[s.index("("):s.rindex(")") + 1]
            if re.search(r"\[\^|\\[nsDW]|\(\?\w*s", s):
                return True
    return False


_OWN_PORT = re.compile(r"\{\{(?:Host|Hostname|BaseURL|RootURL|FQDN|IP)\}\}:\d|^(?:tcp|network):|"
                       r"""require\(\s*["']nuclei/(?!bytes|structs)|\bis(?:UDP)?PortOpen\(""", re.M)


@functools.lru_cache(maxsize=2)
def _leaving(folder: Path, record: str, changed: float) -> tuple[dict[str, set], dict[str, set]]:
    """-> the installed templates that connect to another server, and to another port of the target, whatever the URL says: {id: tags}."""
    outside, port = {}, {}
    for f in [*folder.glob("*.yaml"), *folder.glob("[!.]*/**/*.yaml")]:
        if {*f.relative_to(folder).parts[1:2]} & {"osint", "token-spray", "credential-stuffing"}:
            continue  # never sent without an input that KSC does not give
        text = f.read_text("utf-8", "replace")
        if not re.search(r"^(?:http|requests|ssl|tcp|network|whois|websocket):", text, re.M):
            continue  # needs an option that KSC does not use; one that also has http does not
        tags = {*re.split(r"[^\w-]+", m[1].lower())} if (m := re.search(r"^\s+tags:[ \t]*(\S.*)$", text, re.M)) else {""}  # "": not known
        if tags & {*Nuclei.EXCLUDED.split(",")}:
            continue  # never loaded (-etags)
        web = re.search(r"^(?:http|requests|ssl):", text, re.M)  # of the others, a URL-only scope leaves out the whole type (-ept)
        for ids, there in ((outside, _OUTSIDE.search(text) or _steered(text)), (port, web and _OWN_PORT.search(text))):
            if there and (m := re.search(r"""^id:\s*["']?([\w.-]+)""", text, re.M)):
                ids.setdefault(m.group(1), set()).update(tags)
    return outside, {k: v for k, v in port.items() if k not in outside}


VERSION_LIKE = r"v?\d+(?:\.\d+){1,4}[a-z0-9-]{0,12}"
_SECRETS = {"exposure", "exposures", "exposed", "token", "tokens", "keys", "secret", "secrets", "config", "files", "file", "backup", "logs", "debug"}


def _shown(value: str, info: dict) -> str:
    """A value that Nuclei read out of a page, as it is stored. What a template for exposed files found can be a password: only its
    beginning is kept, as for cookies, because findings go into reports. The job's own output has all of it."""
    tags = info.get("tags") or []
    tags = set(tags.replace(" ", "").split(",")) if isinstance(tags, str) else set(map(str, tags))
    return value[:4] + "…" if tags & _SECRETS and len(value) > 4 and not re.fullmatch(VERSION_LIKE, value) else value


class Nuclei:
    id, bin, want, learn = "nuclei", "nuclei", "url", "tool-nuclei"
    EXCLUDED = "intrusive,dos,fuzz,brute-force,bruteforce,default-login"
    OPTIONS = [{"name": "profile", "kind": "select", "choices": ["quick", "cve", "full"], "default": "quick"},
               {"name": "info", "kind": "check", "default": True}]
    PROFILE_TAGS = {"quick": "misconfig,exposure,tech,headers,ssl", "cve": "cve"}

    def build(self, t, o):
        url, host, hx = _pinned(t, "-H")
        only, (d, record) = [], _templates()
        lists = _leaving(d, record, d.stat().st_mtime) if d.is_dir() else ({}, {})
        used = {*self.PROFILE_TAGS.get(o["profile"], "").split(","), ""}  # what this profile does not load needs no place in the command
        ids, ports = (sorted(k for k, tags in x.items() if used == {""} or tags & used) for x in lists)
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
        seen, count, unread = set(), {}, 0
        for line in (f.read_text("utf-8", "replace").split("\n") if f.exists() else []):  # not splitlines(): a value may hold U+0085 or U+2028
            if not line.strip():
                continue
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                unread += 1
                continue
            if not isinstance(r, dict) or not r.get("template-id") or not isinstance(r.get("info"), dict):
                raise ValueError("unexpected result schema")
            info = r["info"]
            cl = info.get("classification") or {}
            sev = info.get("severity", "info")
            count[sev] = count.get(sev, 0) + 1
            ev = "\n".join(filter(None, [f"matched-at: {r.get('matched-at', '')}",
                                         f"matcher: {r.get('matcher-name', '')}" if r.get("matcher-name") else "",
                                         "extracted: " + ", ".join(_shown(str(x), info) for x in r["extracted-results"]) if r.get("extracted-results") else "",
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
        return _finish(self, job, ctx, seen, s, complete=f.exists() and not unread and 0 < st["requests"] >= st["errors"] * 10 and not dead)  # shortcut: 10% is provisional, set it from normal runs on Kali

    def covers(self, f, new, old):
        if not new["summary"].get("service_control"):
            return False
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
    for line in reversed(txt.split("\n")):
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
NIKTO_MAX = 2000  # findings of one run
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
        if any(not isinstance(h, dict) or not isinstance(h.get("vulnerabilities"), list)
               or any(not isinstance(v, dict) or not v.get("id") for v in h["vulnerabilities"]) for h in data):
            return {"error": "json_incomplete"}
        if not data or any(v.get("id") == "FAIL" for h in data for v in h.get("vulnerabilities", [])):
            return {"error": "no_response"}  # nikto exits 0 and reports "Unable to connect" as if it were a vulnerability
        seen, more = set(), False
        for host in data:
            for v in host.get("vulnerabilities", []):
                if len(seen) >= NIKTO_MAX:  # one row per path, and the server names the paths (robots.txt)
                    more = True
                    break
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
                       complete=bool(re.search(r"^\+ [1-9]\d* requests: ", txt, re.M)) and "Scan terminated" not in txt and not more)

    def covers(self, f, new, old):
        if not new["summary"].get("service_control"):
            return False
        if f["rule_id"][6:].split(":")[0] in self.TWO_HOSTS and '"Host: ' in str(new.get("argv")):
            return False  # which site answered is chance
        return _comparable(new, old)  # fixed -Tuning; -maxtime only matters when it cuts the run short, and that run is never complete


TOOLS = {t.id: t for t in (WebCheck(), SSLScan(), WhatWeb(), Nuclei(), Nikto())}


def confirm_service(pid, jid, code, expected, observed, actor):
    """Record a human's independent control for this run only. Never fetch a URL or retain response text."""
    if code != 200 or not 4 <= len(expected.strip()) <= 120 or observed != expected:
        return False
    with db.tx():
        job = db.one("SELECT * FROM jobs WHERE id=? AND project_id=? AND status='success' AND action='url'", jid, pid)
        if not job or job["tool"] not in ("nuclei", "nikto"):
            return False
        s = json.loads(job["summary"] or "{}")
        if not s.get("control_pending") or s.get("incomplete") or s.get("error"):
            return False
        # Only reconsider absences from this run. A later observation or manual decision supersedes it.
        rows = db.q("""SELECT f.* FROM findings f JOIN finding_events e ON f.id=e.finding_id
                       WHERE f.project_id=? AND f.status='resolved' AND e.job_id=? AND e.kind='not_detected'
                       AND e.detail='service_unknown' AND NOT EXISTS
                       (SELECT 1 FROM finding_events n WHERE n.finding_id=f.id AND n.id>e.id)""", pid, jid)
        if not rows:
            return False
        del s["control_pending"]
        s["service_control"] = {"code": code, "actor": actor, "ts": time.time(),
                                "sha256": hashlib.sha256(expected.encode()).hexdigest()}
        db.run("UPDATE jobs SET summary=? WHERE id=?", json.dumps(s), jid)
        tool = TOOLS[job["tool"]]
        for f in rows:
            reason = findings._missing(f, tool.id, {**job, "summary": s}, tool.covers)
            if reason:
                findings.event(f["id"], "not_detected", jid, reason)
            else:
                db.run("UPDATE findings SET status='reverified' WHERE id=?", f["id"])
                findings.event(f["id"], "reverified", jid, tool.id)
        return True
