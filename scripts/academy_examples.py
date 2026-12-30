"""The commands the lessons show. scripts/academy_runs.py runs them; ksc/content/academy/runs.json holds what came out.

id, ch (lesson), cmd (shown and run) · kind: ok | fail (must fail) | answer (proof of a quiz answer) · exit, expect, absent (meaning)
server: lab (scripts/academy_lab.py) or a page of lesson 11 · setup: prepares files, not shown · pick: only these lines are kept
real: what is run when the shown command needs a path of this machine · needs: programs that must be installed · varies: values change
"""
LAB, SITE = "http://127.0.0.1:8099", "http://127.0.0.1:8098"


def pair(name, ch, path, weak, fixed, *, args="", weak_exit=0, **kw):
    """The same request to the weak and to the fixed half of the practice server."""
    return [{"id": f"{name}-{half}", "ch": ch, "server": "lab", "tools": ["curl"], "expect": [want],
             "cmd": f"curl -s {args} '{LAB}/{half}/{path}'".replace("  ", " "), **kw} for half, want in (("weak", weak), ("fixed", fixed))]


EXAMPLES = [
    # 11 --------------------------------------------------------------------------------------------------------
    {"id": "11-ksc", "ch": 11, "scenario": True, "tools": ["nmap", "curl", "sslscan", "nikto"], "needs": ["nmap", "curl", "sslscan", "nikto"], "varies": True,
     "steps": {"few_ports": {"job": "job.success"}, "open_port": {"job": "job.success"},
               "found": {"outcome": "cov.findings", "status": "fs.discovered"},
               "server_off": {"job": "job.failed", "outcome": "cov.failed", "status": "fs.resolved", "event": "ev.not_verified"},
               "other_scope": {"job": "job.success", "status": "fs.resolved", "event": "ev.not_detected", "why": "evr.scope_differs"},
               "service_broken": {"status": "fs.resolved"},
               "retested": {"job": "job.success", "status": "fs.reverified", "event": "ev.reverified"},
               "came_back": {"status": "fs.needs_review"},
               "tool_failed": {"job": "job.failed"}}},
    {"id": "11-banner", "ch": 11, "server": "listing", "tools": ["nmap"], "varies": True,
     "cmd": "nmap -sT -sV -n -p 8098 127.0.0.1", "expect": [r"8098/tcp open\s+http\s+Apache httpd 2\.4\.49"]},
    {"id": "11-off-curl", "ch": 11, "kind": "fail", "exit": 7, "tools": ["curl"], "cmd": f"curl -sS {SITE}/", "expect": ["Could ?n.t connect|Failed to connect"]},
    # 12 --------------------------------------------------------------------------------------------------------
    *pair("12-sqli", 12, "search", "unreleased-item", "^0 rows$", args="-G --data-urlencode \"name=x' OR '1'='1\""),
    *pair("12-xss", 12, "hello", "<script>alert", "&lt;script&gt;alert", args="-G --data-urlencode 'name=<script>alert(1)</script>'"),
    *pair("12-idor", 12, "order?id=2", "owner=bob item=medicine", "^no such order$", args="-b sid=alice-session"),
    *pair("12-path", 12, "file?name=../secret.txt", "db_password", "^not allowed$"),
    *pair("12-csrf", 12, "email", "email is now", "missing or wrong CSRF token", args="-b sid=alice-session -d email=other@example.com"),
    *pair("12-cookie", 12, "login", r"^Set-Cookie: sid=\S+; Path=/$", r"HttpOnly; Secure; SameSite=Strict$", args="-D - -o /dev/null", varies=True),
    *pair("12-error", 12, "divide?by=0", "ZeroDivisionError", "Reference: E-1001"),
    {"id": "12-headers", "ch": 12, "server": "listing", "tools": ["curl"], "varies": True, "cmd": f"curl -s -D - -o /dev/null {SITE}/",
     "expect": ["^HTTP/1.0 200", "^Server:"], "absent": ["Content-Security-Policy"]},
]
