"""What is checked before a request is read: the name it was sent to, and its size."""
import ipaddress
import os
import socket
from http.cookies import CookieError, SimpleCookie

from starlette.requests import ClientDisconnect
from starlette.responses import JSONResponse

from . import auth, evidence, i18n

SMALL = 64 << 10       # nobody logged in, and the AI
FORM = 1 << 20         # a logged-in browser
UPLOADS = {"/api/evidence": evidence.MAX_BYTES + FORM, "/api/crypto/file": evidence.MAX_BYTES + FORM}


def bind() -> str:
    return os.environ.get("KSC_BIND", "127.0.0.1")


def lan_exposed(host: str) -> bool:
    """Can another computer reach a server that listens on `host`? Anything but this computer's own loopback address counts as yes."""
    try:
        return not ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host.lower() != "localhost"  # "" is every address, and a name can be any


def netloc(host, port) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def known_host(header: str) -> bool:
    """A web page can point its own name at 127.0.0.1 (DNS rebinding), and the browser then treats KSC as part of that page.
    Such a request carries the name of the page. An address, or a name of this computer, cannot be taken over like that."""
    name = header.rsplit(":", 1)[0] if header.rpartition(":")[2].isdigit() else header
    try:
        ipaddress.ip_address(name[1:-1] if name[:1] + name[-1:] == "[]" else name)
        return True
    except ValueError:
        me = socket.gethostname().lower()
        return bool(name) and name.lower() in ("localhost", bind().lower(), me, me + ".local")


class Gate:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        head = {k: v.decode("latin-1") for k, v in scope["headers"]}
        if not known_host(head.get(b"host", "")):
            return await self._no(scope, receive, send, 400, "unknown_host")
        limit, seen, started = None, 0, False  # the session is looked up only for a request that needs it
        size = head.get(b"content-length", "0")
        if not size.isdigit() or int(size) > SMALL:
            limit = _limit(scope["path"], head)
            if not size.isdigit() or int(size) > limit:
                return await self._no(scope, receive, send, 413, "too_large")

        async def counted():  # a chunked body has no length in advance
            nonlocal limit, seen
            m = await receive()
            seen += len(m.get("body", b""))
            if seen > SMALL and limit is None:
                limit = _limit(scope["path"], head)
            return {"type": "http.disconnect"} if limit is not None and seen > limit else m  # nobody gets to use half a body

        async def answer(m):
            nonlocal started
            if limit is None or seen <= limit:
                started = True
                await send(m)
        try:
            await self.app(scope, counted, answer)
        except ClientDisconnect:
            if limit is None or seen <= limit:
                raise
        if limit is not None and seen > limit and not started:
            await self._no(scope, receive, send, 413, "too_large")

    async def _no(self, scope, receive, send, code, key):
        cookies = _cookies({k: v.decode("latin-1") for k, v in scope["headers"]})
        lang = "en" if "lang" in cookies and cookies["lang"].value == "en" else "ko"
        await JSONResponse({"error": key, "message": i18n.t(lang, "err." + key)}, status_code=code, headers={"Connection": "close"})(scope, receive, send)


def _cookies(head) -> SimpleCookie:
    try:
        return SimpleCookie(head.get(b"cookie", ""))
    except CookieError:
        return SimpleCookie()


def _limit(path, head) -> int:
    c = _cookies(head).get("ksc_session")
    if path == "/api/mcp" or not auth.session(c and c.value):
        return SMALL
    return UPLOADS.get(path, FORM)
