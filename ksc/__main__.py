"""Entry point: python -m ksc. Binds 127.0.0.1 unless KSC_BIND is set explicitly; refuses to run as root."""
import fcntl
import os
import signal
import socket
import sys

import uvicorn

from . import VERSION, agent, auth, db, runner


def free_port(host, start):
    for port in range(start, start + 50):
        with socket.socket() as s:
            if s.connect_ex((host if host != "0.0.0.0" else "127.0.0.1", port)) != 0:
                return port
    sys.exit("no free port found")


_lock_fh = None


def single_instance():
    """One server per data directory: a second one would mark the first one's running jobs 'interrupted'."""
    global _lock_fh
    db.DATA_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    _lock_fh = open(db.DATA_DIR / "ksc.lock", "w")
    try:
        fcntl.flock(_lock_fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        sys.exit(f"KSC is already running on {db.DATA_DIR}. Use ./run.sh --restart or stop it first.")
    (db.DATA_DIR / "ksc.pid").write_text(str(os.getpid()))  # only the holder of the lock writes it: ./run.sh --stop never signals another program


def main():
    if os.geteuid() == 0:
        sys.exit("KSC must not run as root. Run ./run.sh as a normal user.")
    os.umask(0o077)  # scan results, evidence and the database are for this user only
    if db.DATA_DIR.is_dir():
        try:
            db.DATA_DIR.chmod(0o700)  # made by run.sh or an earlier version with the default mode
        except PermissionError:  # another owner's folder that we may still use
            pass
    if "--reset-password" in sys.argv:
        db.init()
        db.run("DELETE FROM users")
        db.run("DELETE FROM sessions")
        print(f"admin password reset. New one-time password: {auth.ensure_admin()}")
        return
    single_instance()
    host = os.environ.get("KSC_BIND", "127.0.0.1")
    port = free_port(host, int(os.environ.get("KSC_PORT", "8000")))
    os.environ["KSC_PORT"] = str(port)
    db.init()
    runner.recover()
    agent.recover()
    pw = auth.ensure_admin()
    bar = "=" * 62
    print(f"\n{bar}\n Kali Security Center {VERSION}  —  http://{'127.0.0.1' if host == '127.0.0.1' else host}:{port}")
    if host == "0.0.0.0":
        print(" WARNING: listening on all interfaces (LAN exposed). Use only on an isolated lab network.")
    if pw:
        print(f"\n First run. Login: admin / {pw}\n This password is shown only once; you must change it after login.")
    print(f" Data: {db.DATA_DIR}\n{bar}\n", flush=True)
    if signal.getsignal(signal.SIGHUP) != signal.SIG_IGN:  # terminal closed = normal stop, so running tools end too; nohup keeps its meaning
        signal.signal(signal.SIGHUP, lambda *_: os.kill(os.getpid(), signal.SIGTERM))
    try:
        uvicorn.run("ksc.app:app", host=host, port=port, log_level="warning", timeout_graceful_shutdown=3)
    finally:
        try:
            agent.shutdown()
        finally:
            runner.shutdown()


if __name__ == "__main__":
    main()
