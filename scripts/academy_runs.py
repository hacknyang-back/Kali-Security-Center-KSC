#!/usr/bin/env python3
"""Measured results of the course: every command and answer a lesson shows is run here, never typed by hand.

    .venv/bin/python scripts/academy_runs.py make  [id ...]   run and store them in ksc/content/academy/runs.json
    .venv/bin/python scripts/academy_runs.py check [id ...]   run again and compare the meaning with what is stored

Meaning = exit code, the texts that must appear (expect) and must not appear (absent). Process ids, times and ports change and are not compared.
Only 127.0.0.1 is contacted: the practice servers below are started and stopped by this script. KSC examples use a scratch data folder.
A tool that is not installed is stored as "not_run"; nothing is installed and nothing needs sudo.
"""
import contextlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "scripts")]
OUT = ROOT / "ksc" / "content" / "academy" / "runs.json"
WORK = Path(tempfile.mkdtemp(prefix="ksc-runs-"))
os.environ["KSC_DATA"] = str(WORK / "data")  # before ksc is imported: never the data of an installed KSC

from academy_examples import EXAMPLES  # noqa: E402
from academy_lab import Lab  # noqa: E402

LAB_PORT, SITE_PORT = 8099, 8098
MAX_LINES = 60


class Site(BaseHTTPRequestHandler):
    """The page of lesson 11: a folder listing (the problem), the same page fixed, and a fix that broke the service."""
    mode, sys_version = "listing", ""
    server_version = "Apache/2.4.49 (Unix)"  # made up on purpose: this is Python. A banner is only a text

    def log_message(self, *a):
        pass

    def do_GET(self):
        code, body = {"listing": (200, "<html><title>Index of /</title><h1>Index of /</h1><a href='backup.zip'>backup.zip</a></html>"),
                      "fixed": (200, "<html><title>Shop</title><h1>Welcome</h1></html>"),
                      "broken": (500, "<html><title>Error</title><h1>Internal Server Error</h1></html>")}[Site.mode]
        if self.path != "/":
            code, body = 200, "<html><title>Help</title><h1>Help</h1></html>"
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body.encode())

    do_HEAD = do_GET


@contextlib.contextmanager
def serve(server):
    server.handle_error = lambda *a: None  # scanners hang up in the middle of an answer
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


@contextlib.contextmanager
def site(mode="listing"):
    Site.mode = mode
    ThreadingHTTPServer.allow_reuse_address = True
    with serve(ThreadingHTTPServer(("127.0.0.1", SITE_PORT), Site)) as s:
        yield s


def clean(text: str) -> str:
    """The repository is public: no name of this computer, its user or its network."""
    home, user, host = str(Path.home()), os.environ.get("USER") or Path.home().name, socket.gethostname()
    text = text.replace(str(WORK), "/tmp/lab").replace(home, "/home/student").replace(str(ROOT), "/home/student/ksc")
    for word, new in ((host, "lab"), (user, "student")):
        text = re.sub(rf"\b{re.escape(word)}\b", new, text)
    text = re.sub(r"\b(?!127\.)(?:10|192\.168|172\.(?:1[6-9]|2\d|3[01]))(?:\.\d{1,3}){2,3}\b", "192.0.2.10", text)
    text = re.sub(r"\x1b\[[0-9;]*m", "", text)
    return "\n".join(line.rstrip() for line in text.splitlines())


def version(tool: str) -> str:
    r = subprocess.run(["dpkg-query", "-W", "-f=${Package} ${Version}", tool], capture_output=True, text=True)
    if r.returncode == 0:
        return r.stdout.strip()
    if tool == "checkov":  # installed with pipx, unknown to dpkg
        return "checkov " + subprocess.run(["checkov", "--version"], capture_output=True, text=True).stdout.strip()
    return {"python3": f"Python {sys.version.split()[0]}"}.get(tool, tool)


def shell(ex: dict) -> dict:
    env = {"PATH": f"{os.environ['PATH']}:/usr/sbin:/sbin", "SCRIPTS": str(ROOT / "scripts"), "HOME": str(WORK), **ex.get("env", {}), "LC_ALL": "C.UTF-8", "TZ": "UTC", "TERM": "dumb", "TMPDIR": str(WORK), "PY": sys.executable, "PYTHONPATH": str(ROOT)}
    box = WORK / ex["id"]
    box.mkdir(exist_ok=True)
    if ex.get("setup"):
        offline = ["unshare", "-rn"] if ex.get("ns") == "" else []  # scanners ask for updates: not from here
        subprocess.run([*offline, "bash", "-ec", ex["setup"]], cwd=box, env=env, check=True, capture_output=True, timeout=120)
    argv = ["bash", "-c", ex.get("real") or ex["cmd"]]
    if "ns" in ex:  # a network of its own (user namespace, no sudo): firewall rules and open addresses reach nothing real
        argv = ["unshare", "-rnm", "--kill-child", "bash", "-c", f"ip link set lo up\n{ex['ns']}\n{ex.get('real') or ex['cmd']}"]
    r = subprocess.run(argv, cwd=box, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=True, errors="replace", timeout=ex.get("timeout", 120))
    return {"out": r.stdout, "exit": r.returncode}


class Ksc:
    """One project of a scratch KSC whose scope is 127.0.0.1. Jobs go through launch.submit, the way a click on Run does."""

    def __init__(self):
        import ksc.app  # noqa: F401  registers the parsers of the tools
        from ksc import db, findings, i18n, launch, reports, scope
        self.db, self.findings, self.launch, self.reports, self.i18n = db, findings, launch, reports, i18n
        db.init()
        self.pid = db.run("INSERT INTO projects(name,created) VALUES('academy',0)")
        scope.add_entry(self.pid, "127.0.0.1")

    def job(self, tool, target, **options) -> dict:
        jid = self.launch.submit({"id": self.pid}, tool, target, options, "academy")
        for _ in range(4 * 900):
            j = self.db.one("SELECT * FROM jobs WHERE id=?", jid)
            if j["status"] not in ("queued", "running"):
                return j
            time.sleep(0.25)
        raise TimeoutError(tool)

    def finding(self, rule):
        return self.db.one("SELECT * FROM findings WHERE project_id=? AND rule_id=?", self.pid, rule)

    def fixed(self, rule):
        self.findings.set_status(self.finding(rule)["id"], "resolved", "", "academy")

    def state(self, j, rule=None) -> dict:
        """What the screens of KSC would say now, in both languages."""
        f = self.finding(rule) if rule else None
        last = self.db.one("SELECT kind, detail FROM finding_events WHERE finding_id=? AND job_id=? ORDER BY id DESC", f["id"], j["id"]) if f else None
        keys = {"job": f"job.{j['status']}", "outcome": f"cov.{self.reports.outcome(j)}"}
        if j["error"]:
            keys["error"] = "evr." + j["error"].split(":")[0]
        if f:
            keys |= {"status": f"fs.{f['status']}", "confidence": f"conf.{f['confidence']}"}
        if last:
            keys["event"] = f"ev.{last['kind']}"
            if self.i18n.t("ko", "evr." + last["detail"]) != "evr." + last["detail"]:
                keys["why"] = "evr." + last["detail"]
        return keys


def scenario(ex: dict) -> dict:
    """Lesson 11: the same finding through eight situations. Every step is a real run of KSC."""
    k, url, rule, steps = Ksc(), f"http://127.0.0.1:{SITE_PORT}/", "dir-listing", {}

    def step(name, j, r=None):
        steps[name] = {"cmd": clean(j["display_cmd"]), "exit": j["exit_code"], "keys": k.state(j, r),
                       "findings": k.db.one("SELECT COUNT(*) n FROM findings WHERE project_id=?", k.pid)["n"],
                       "tool_found": (json.loads(j["summary"] or "{}") or {}).get("findings")}
    with site():
        for name, ports in (("few_ports", "common"), ("open_port", "all")):  # the first one does not look at the port of this page
            step(name, k.job("nmap", "127.0.0.1", ports=ports, sV=False))
            steps[name]["saw_port"] = bool(k.db.one("SELECT 1 FROM services WHERE port=? AND state='open'", SITE_PORT))
        step("found", k.job("webcheck", url), rule)
    k.fixed(rule)
    step("server_off", k.job("webcheck", url), rule)
    with site("fixed"):
        step("other_scope", k.job("webcheck", url + "help"), rule)
    with site("broken"):
        step("service_broken", k.job("webcheck", url), rule)
    with site("fixed"):
        step("retested", k.job("webcheck", url), rule)
    with site():
        step("came_back", k.job("webcheck", url), rule)
        step("tool_failed", k.job("sslscan", url.replace("http:", "https:")))
        step("old_banner", k.job("nikto", url, maxtime="5m"))
        old = k.db.one("SELECT rule_id, title, status, confidence, evidence FROM findings WHERE project_id=? AND kb_id='vuln-outdated-version'", k.pid)
        steps["old_banner"]["finding"] = old and {**old, "evidence": clean(old["evidence"])[:400]}
    return {"steps": steps, "out": "", "exit": 0}


def run_one(ex: dict) -> dict:
    base = {k: ex[k] for k in ("id", "ch") if k in ex} | {"cmd": ex.get("cmd", ""), "kind": ex.get("kind", "ok")}
    missing = [t for t in ex.get("needs", []) if not shutil.which(t)]
    if missing:
        return base | {"state": "not_run", "why": "not installed: " + ", ".join(missing), "date": time.strftime("%Y-%m-%d")}
    with contextlib.ExitStack() as st:
        if ex.get("server") == "lab":
            st.enter_context(serve(Lab(LAB_PORT)))
        elif ex.get("server"):
            st.enter_context(site(ex["server"]))
        r = scenario(ex) if ex.get("scenario") else shell(ex)
    lines = clean(r["out"]).splitlines()
    if ex.get("pick"):  # long tools: only the lines the lesson is about, and the page says so
        lines = [x for x in lines if re.search(ex["pick"], x)]
    cut = len(lines) > MAX_LINES
    return base | {"out": "\n".join(lines[:MAX_LINES]), "exit": r["exit"], "tool": [version(t) for t in ex.get("tools", [])], "date": time.strftime("%Y-%m-%d"),
                   "state": "real", **({"steps": r["steps"]} if "steps" in r else {}), **({"part": True} if cut or ex.get("pick") else {}),
                   **({"varies": True} if ex.get("varies") else {})}


def wrong(ex: dict, r: dict, stored: dict | None = None) -> list[str]:
    """Why this result does not mean what the lesson says. Empty = as expected."""
    if r["state"] == "not_run":
        return []
    out = [f"exit {r['exit']}, expected {ex.get('exit', 0)}"] if r["exit"] != ex.get("exit", 0) else []
    out += [f"missing: {x}" for x in ex.get("expect", []) if not re.search(x, r["out"], re.M)]
    out += [f"must not appear: {x}" for x in ex.get("absent", []) if re.search(x, r["out"], re.M)]
    for name, want in ex.get("steps", {}).items():
        got = r["steps"][name]["keys"]
        out += [f"{name}.{k} = {got.get(k)}, expected {v}" for k, v in want.items() if got.get(k) != v]
    if stored and stored["state"] == "real" and (stored["cmd"], stored["exit"]) != (r["cmd"], r["exit"]):
        out.append("the stored command or exit code is another one: run make")
    return out


def main():
    mode, only = (sys.argv + [""])[1], set(sys.argv[2:])
    if mode not in ("make", "check"):
        sys.exit(__doc__)
    stored = {r["id"]: r for r in json.loads(OUT.read_text("utf-8"))} if OUT.exists() else {}
    count, bad = {}, 0
    for ex in EXAMPLES:
        if only and ex["id"] not in only:
            continue
        r = run_one(ex)
        why = wrong(ex, r, stored.get(ex["id"]) if mode == "check" else None)
        kind = "not_run" if r["state"] == "not_run" else ex.get("kind", "ok")
        n = count.setdefault(kind, [0, 0])
        n[0] += 1
        n[1] += not why
        bad += bool(why)
        print(f"{'FAIL' if why else 'NOT RUN' if kind == 'not_run' else 'ok':8}{ex['id']:26}{'; '.join(why) or r.get('why', '')}", flush=True)
        if mode == "make" and not why:
            stored[ex["id"]] = r
    if mode == "make":
        OUT.parent.mkdir(parents=True, exist_ok=True)
        keep = [stored[e["id"]] for e in EXAMPLES if e["id"] in stored]
        OUT.write_text(json.dumps(keep, ensure_ascii=False, indent=1) + "\n", "utf-8")
    print(" · ".join(f"{k}: {ok}/{n}" for k, (n, ok) in count.items()))  # ok = normal, fail = must fail, answer = proof of an answer
    shutil.rmtree(WORK, ignore_errors=True)
    sys.exit(bool(bad))


if __name__ == "__main__":
    main()
