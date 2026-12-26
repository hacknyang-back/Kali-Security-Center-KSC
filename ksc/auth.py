"""Single admin account, scrypt hashes, DB-backed sessions with per-session CSRF token."""
import hashlib
import hmac
import ipaddress
import secrets
import threading
import time

from . import db

SESSION_TTL = 12 * 3600
PER_MINUTE = 5
_fails: dict[str, list[float]] = {}  # address -> times of password checks that did not succeed, or are still running
_lock = threading.Lock()


def hash_pw(pw: str) -> str:
    salt = secrets.token_bytes(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1)
    return f"scrypt${salt.hex()}${h.hex()}"


def verify_pw(pw: str, stored: str) -> bool:
    try:
        _, salt, h = stored.split("$")
        calc = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1)
        return hmac.compare_digest(calc.hex(), h)
    except ValueError:
        return False


def ensure_admin() -> str | None:
    """Create the admin on first run. Returns the one-time password (never stored in plain text)."""
    if db.one("SELECT id FROM users"):
        return None
    pw = secrets.token_urlsafe(12)
    db.run("INSERT INTO users(username,pw_hash,must_change) VALUES('admin',?,1)", hash_pw(pw))
    return pw


def _client(ip: str) -> str:
    """Whom an address stands for: a program on this computer can use any 127.x.x.x, and one IPv6 host any address of its /64."""
    try:
        a = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return ip
    a = getattr(a, "ipv4_mapped", None) or a
    return "loopback" if a.is_loopback else str(a) if a.version == 4 else str(ipaddress.ip_network((a, 64), strict=False))


def attempt(ip: str) -> bool:
    """Take one of the attempts of this minute. Call it before a password is checked: attempts at the same time count too."""
    now, ip = time.time(), _client(ip)
    with _lock:
        if len(_fails) > 1000:  # addresses that did not come back
            for k in [k for k, v in _fails.items() if not v or now - v[-1] >= 60]:
                del _fails[k]
        recent = _fails[ip] = [t for t in _fails.get(ip, []) if now - t < 60]
        if len(recent) >= PER_MINUTE:
            return False
        recent.append(now)
        return True


def give_back(ip: str):
    """The password was right: this attempt does not count, earlier wrong ones still do."""
    ip = _client(ip)
    with _lock:
        if _fails.get(ip):
            _fails[ip].pop()


def login(username: str, pw: str, ip: str) -> str | None:
    u = db.one("SELECT * FROM users WHERE username=?", username)
    token = secrets.token_urlsafe(32)
    # the session is made only if the password is still the one that was checked
    if not u or not verify_pw(pw, u["pw_hash"]) or not db.conn().execute(
            "INSERT INTO sessions(token,user_id,csrf,expires) SELECT ?,id,?,? FROM users WHERE id=? AND pw_hash=?",
            (_hash(token), secrets.token_urlsafe(24), time.time() + SESSION_TTL, u["id"], u["pw_hash"])).rowcount:
        db.audit(username[:40], "login_failed", ip)
        return None
    db.audit(username, "login", ip)
    return token


def _hash(token: str) -> str:
    """What the database keeps of a session: a copy of the file (a backup) lets nobody in."""
    return hashlib.sha256(token.encode()).hexdigest()


def end_all():
    """At every start of the server. Browsers send a cookie to every port of a host: while KSC was off, another program on its port could collect it."""
    db.run("DELETE FROM sessions")


def rotate(token: str) -> str:
    """A new cookie value for the same session. Forms in other tabs keep working, a copied cookie does not."""
    new = secrets.token_urlsafe(32)
    db.run("UPDATE sessions SET token=? WHERE token=?", _hash(new), _hash(token))
    return new


def session(token: str | None):
    if not token:
        return None
    s = db.one("""SELECT s.csrf, u.id AS user_id, u.username, u.must_change
                  FROM sessions s JOIN users u ON u.id=s.user_id
                  WHERE s.token=? AND s.expires>?""", _hash(token), time.time())
    return s and {**s, "token": token}


def logout(token: str):
    db.run("DELETE FROM sessions WHERE token=?", _hash(token))


def change_password(user_id: int, new: str, keep: str | None = None, old: str | None = None) -> bool:
    """New hash; every other session of the user ends (a stolen session must not outlive the old password).
    old: the hash that was checked. False when it is no longer the current one."""
    h = hash_pw(new)
    with db.tx():
        if not db.conn().execute("UPDATE users SET pw_hash=?, must_change=0 WHERE id=? AND pw_hash=IFNULL(?,pw_hash)", (h, user_id, old)).rowcount:
            return False
        db.run("DELETE FROM sessions WHERE user_id=? AND token IS NOT ?", user_id, keep and _hash(keep))
    return True
