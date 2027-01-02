#!/usr/bin/env python3
"""Practice web server for the course (lesson 12). Standard library only.

    python3 scripts/academy_lab.py            # http://127.0.0.1:8099/  Ctrl+C stops it and deletes its files

It listens on 127.0.0.1 only and holds made-up data only. Every start builds a new database and a new folder.
Each weakness has two addresses with the same request: /weak/... and /fixed/...
Even the weak half cannot reach a real file, and a web page of another site cannot use this server (guard() and lab_only()).
The weak half is wrong on purpose: never copy it, and never open this server to a network.
KSC itself never starts this server and never sends requests to it.
"""
import argparse
import hmac
import html
import secrets
import signal
import sqlite3
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

HOST = "127.0.0.1"  # not an option: the weak half must not be reachable from another computer


# --- SQL injection -----------------------------------------------------------------------------------------------
def weak_search(db, name):
    return db.execute(f"SELECT id, name FROM products WHERE hidden = 0 AND name = '{name}'").fetchall()


def fixed_search(db, name):
    return db.execute("SELECT id, name FROM products WHERE hidden = 0 AND name = ?", (name,)).fetchall()


# --- XSS ---------------------------------------------------------------------------------------------------------
def weak_hello(name):
    return f"<p>Hello, {name}</p>"


def fixed_hello(name):
    return f"<p>Hello, {html.escape(name)}</p>"


# --- IDOR (broken access control) -------------------------------------------------------------------------------
def weak_order(db, user, order_id):
    return db.execute("SELECT id, owner, item FROM orders WHERE id = ?", (order_id,)).fetchone()


def fixed_order(db, user, order_id):
    return db.execute("SELECT id, owner, item FROM orders WHERE id = ? AND owner = ?", (order_id, user)).fetchone()


# --- Path traversal ---------------------------------------------------------------------------------------------
def weak_file(root, name):
    return (root / name).read_text()


def fixed_file(root, name):
    path = (root / name).resolve()
    if not path.is_relative_to(root.resolve()):
        raise PermissionError(name)
    return path.read_text()


# --- CSRF ------------------------------------------------------------------------------------------------------
def weak_email(session, form):
    session["email"] = form.get("email", "")
    return True


def fixed_email(session, form):
    if not hmac.compare_digest(form.get("csrf", ""), session["csrf"]):
        return False
    session["email"] = form.get("email", "")
    return True


# --- Session cookie --------------------------------------------------------------------------------------------
WEAK_COOKIE = "sid={}; Path=/"
FIXED_COOKIE = "sid={}; Path=/; HttpOnly; Secure; SameSite=Strict"


# --- Not part of the lesson: what keeps the weak half harmless --------------------------------------------------
def lab_only(root, name):
    """../secret.txt (made up) stays readable for the lesson. A real file of this computer never is."""
    if not (root / name).resolve().is_relative_to(root.parent.resolve()):
        raise PermissionError(name)
    return name


class Lab(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port=0):
        super().__init__((HOST, port), Handler)
        self.tmp = tempfile.TemporaryDirectory(prefix="ksc-academy-")
        self.root = Path(self.tmp.name) / "public"
        self.root.mkdir()
        (self.root / "hello.txt").write_text("This file is public.\n")
        (self.root.parent / "secret.txt").write_text("db_password = made-up-value\n")
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.db.executescript("""
            CREATE TABLE products(id INTEGER, name TEXT, hidden INTEGER);
            INSERT INTO products VALUES (1, 'apple', 0), (2, 'pear', 0), (3, 'unreleased-item', 1);
            CREATE TABLE orders(id INTEGER, owner TEXT, item TEXT);
            INSERT INTO orders VALUES (1, 'alice', 'book'), (2, 'bob', 'medicine');""")
        self.sessions = {f"{u}-session": {"user": u, "email": f"{u}@example.com", "csrf": secrets.token_urlsafe(16)}
                         for u in ("alice", "bob")}

    def server_close(self):
        super().server_close()
        self.db.close()
        self.tmp.cleanup()


class Handler(BaseHTTPRequestHandler):
    server_version, sys_version = "AcademyLab/1", ""

    def log_message(self, *a):
        pass

    def send(self, code, body, kind="text/plain", **headers):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", f"{kind}; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers.items():
            self.send_header(k.replace("_", "-"), v)
        self.end_headers()
        self.wfile.write(data)

    def session(self):
        cookie = dict(p.strip().split("=", 1) for p in self.headers.get("Cookie", "").split(";") if "=" in p)
        return self.server.sessions.get(cookie.get("sid", ""))

    def guard(self):
        """Only this computer's own requests: a page of another site could send the weak half a script (XSS) and read the answer."""
        ok = self.headers.get("Host") in (f"{HOST}:{self.server.server_port}", f"localhost:{self.server.server_port}")
        if ok and self.headers.get("Sec-Fetch-Site", "none") in ("none", "same-origin"):
            return True
        self.send(403, "open this practice server directly, not from another site\n")

    def do_GET(self):
        self.guard() and self.answer({k: v[0] for k, v in parse_qs(urlsplit(self.path).query).items()})

    def do_POST(self):
        size = min(int(self.headers.get("Content-Length") or 0), 10_000)
        self.guard() and self.answer({k: v[0] for k, v in parse_qs(self.rfile.read(size).decode("utf-8", "replace")).items()})

    def answer(self, q):
        half, _, page = urlsplit(self.path).path.strip("/").partition("/")
        weak, srv, me = half == "weak", self.server, self.session()
        if not half:
            return self.send(200, "KSC academy lab. Made-up data, 127.0.0.1 only.\n")
        if half not in ("weak", "fixed"):
            return self.send(404, "not found\n")
        try:
            if page == "search":
                rows = (weak_search if weak else fixed_search)(srv.db, q.get("name", ""))
                return self.send(200, "".join(f"{i} {n}\n" for i, n in rows) or "0 rows\n")
            if page == "hello":
                return self.send(200, (weak_hello if weak else fixed_hello)(q.get("name", "")) + "\n", "text/html")
            if page == "order":
                if not me:
                    return self.send(401, "log in first\n")
                row = (weak_order if weak else fixed_order)(srv.db, me["user"], q.get("id", ""))
                return self.send(200, "order {} owner={} item={}\n".format(*row)) if row else self.send(404, "no such order\n")
            if page == "file":
                return self.send(200, (weak_file if weak else fixed_file)(srv.root, lab_only(srv.root, q.get("name", ""))))
            if page == "email" and self.command == "POST":
                if not me:
                    return self.send(401, "log in first\n")
                ok = (weak_email if weak else fixed_email)(me, q)
                return self.send(200, f"email is now {me['email']}\n") if ok else self.send(403, "missing or wrong CSRF token\n")
            if page == "login":
                return self.send(200, "logged in\n", Set_Cookie=(WEAK_COOKIE if weak else FIXED_COOKIE).format(secrets.token_urlsafe(16)))
            if page == "divide":
                return self.send(200, f"{100 / int(q.get('by', '1'))}\n")
            return self.send(404, "not found\n")
        except PermissionError:
            return self.send(403, "not allowed\n")
        except Exception as e:  # the lesson on error handling: the weak half shows the inside of the program
            detail = f"{type(e).__name__}: {e}\n  in {Path(__file__).name}, database=:memory:, user=lab\n"
            return self.send(500, detail if weak else "Something went wrong. Reference: E-1001\n")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, default=8099)
    lab = Lab(ap.parse_args().port)
    print(f"http://{HOST}:{lab.server_port}/  (Ctrl+C: stop and delete)", flush=True)
    signal.signal(signal.SIGTERM, signal.default_int_handler)  # `kill` deletes the files too
    try:
        lab.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        lab.server_close()


if __name__ == "__main__":
    main()
