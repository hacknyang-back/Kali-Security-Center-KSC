"""Entry point: python -m ksc. Binds 127.0.0.1 unless KSC_BIND is set explicitly; refuses to run as root."""
import fcntl
import os
import signal
import socket
import sys

import uvicorn

from . import VERSION, agent, auth, db, gate, runner


def free_port(host, start):
    for port in range(start, start + 50):
        try:
            socket.create_connection(({"0.0.0.0": "127.0.0.1", "::": "::1", "": "127.0.0.1"}.get(host, host), port), timeout=2).close()
        except OSError:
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
        except PermissionError:  # who owns the folder can replace the database, whatever its files allow
            sys.exit(f"The data folder {db.DATA_DIR} belongs to another user. Choose another one with KSC_DATA, or take it over with chown."
                     f"\n데이터 폴더 {db.DATA_DIR}의 주인이 다른 사용자입니다. KSC_DATA로 다른 폴더를 고르거나 chown으로 주인을 바꾸세요.")
    if "--reset-password" in sys.argv:
        db.init()
        db.run("DELETE FROM users")
        db.run("DELETE FROM sessions")
        print(f"admin password reset. New one-time password: {auth.ensure_admin()}")
        return
    single_instance()
    host, wanted = gate.bind(), int(os.environ.get("KSC_PORT", "8000"))
    port = free_port(host, wanted)
    os.environ["KSC_PORT"] = str(port)
    db.init()
    auth.end_all()
    runner.recover()
    agent.recover()
    pw = auth.ensure_admin()
    bar = "=" * 62
    print(f"\n{bar}\n Kali Security Center {VERSION}  —  http://{gate.netloc(host, port)}")
    if port != wanted:
        print(f"\n WARNING: port {wanted} is used by another program, so this KSC is on port {port}."
              f"\n Never type the KSC password on port {wanted}: a page there is not this KSC."
              f"\n 경고: {wanted}번 포트는 다른 프로그램이 쓰고 있어 KSC를 {port}번으로 열었습니다."
              f"\n {wanted}번에 로그인 화면이 보여도 KSC 비밀번호를 입력하지 마세요.\n")
    if gate.lan_exposed(host):
        print(" WARNING: other computers can reach this address (LAN exposed), without encryption. Use only on an isolated lab network."
              "\n 경고: 다른 컴퓨터에서도 이 주소에 접속할 수 있고 통신이 암호화되지 않습니다. 격리된 실습망에서만 사용하세요.")
    if pw:
        print(f"\n First run. Login: admin / {pw}\n This password is shown only once; you must change it after login.")
    print(f" Data: {db.DATA_DIR}\n{bar}\n", flush=True)
    if signal.getsignal(signal.SIGHUP) != signal.SIG_IGN:  # terminal closed = normal stop, so running tools end too; nohup keeps its meaning
        signal.signal(signal.SIGHUP, lambda *_: os.kill(os.getpid(), signal.SIGTERM))
    try:
        uvicorn.run("ksc.app:app", host=host, port=port, log_level="warning", timeout_graceful_shutdown=3,
                    proxy_headers=False)  # KSC has no proxy in front: an address written into a request is not the client's
    finally:
        try:
            agent.shutdown()
        finally:
            runner.shutdown()


if __name__ == "__main__":
    main()
