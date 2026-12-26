"""Transport-level guards.

Until authentication exists, the application must not be reachable from another
machine. Two independent checks enforce that:

* the launcher (``run.py``) refuses to bind to anything that is not a loopback
  address, so ``--host 0.0.0.0`` exits with an error instead of serving;
* the application itself rejects any request whose Host header is not a loopback
  name, so a public bind cannot serve traffic even if the launcher is bypassed.
"""

import ipaddress
import json
from urllib.parse import urlsplit

from starlette.middleware.base import BaseHTTPMiddleware

from .services.secrets import redact, redact_tree
from starlette.responses import JSONResponse, Response

# "testserver"/"testclient" are what the in-process test client sends.
LOOPBACK_NAMES = {"localhost", "testserver", "testclient"}


class PublicBindRefused(RuntimeError):
    """Raised when the application is asked to listen on a non-loopback address."""


def _hostname(host: str) -> str:
    text = (host or "").strip()
    if text.startswith("["):  # [::1]:8000
        end = text.find("]")
        if end > 0:
            return text[1:end].lower()
    if text.count(":") > 1:  # a bare IPv6 address such as ::1, no port
        return text.lower()
    return text.split(":")[0].strip().lower()


def is_loopback_host(host: str) -> bool:
    name = _hostname(host)
    if not name:
        return False
    if name in LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(name).is_loopback
    except ValueError:
        return False


def assert_safe_bind(host: str) -> str:
    """Return the host when it is loopback, raise PublicBindRefused otherwise."""
    if not is_loopback_host(host):
        raise PublicBindRefused(
            f"رفض التشغيل على العنوان {host!r}: التطبيق لسه من غير تسجيل دخول، "
            "فمسموح يشتغل على 127.0.0.1 أو localhost بس."
        )
    return host


def client_is_loopback(request) -> bool:
    """True only when the TCP peer itself is a loopback address.

    The Host header is sent by the client and can say anything, so it is not a
    security boundary; the peer address comes from the socket.
    """
    peer = getattr(request, "client", None)
    host = getattr(peer, "host", "") if peer is not None else ""
    if not host:
        return False  # fail closed
    return is_loopback_host(host)


STATE_CHANGING = {"POST", "PUT", "PATCH", "DELETE"}


def origin_is_allowed(request) -> bool:
    """Refuse a state-changing request a browser sent from another origin.

    A browser always states where a request came from: it sends Origin, and
    modern browsers send Sec-Fetch-*. So a request that looks like a browser
    request must carry a matching Origin; an Origin that is present must be
    loopback, must name the same host, and must use the same scheme. A plain
    local script that sends neither still works, so local tools are not locked
    out.
    """
    if request.method.upper() not in STATE_CHANGING:
        return True

    origin = request.headers.get("origin")
    looks_like_browser = any(
        request.headers.get(name)
        for name in ("sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "referer")
    )

    if origin is None:
        return not looks_like_browser

    try:
        parsed = urlsplit(origin)
    except ValueError:
        return False
    if not parsed.scheme or not parsed.netloc:
        return False
    if not is_loopback_host(parsed.hostname or ""):
        return False
    host = (request.headers.get("host") or "").lower()
    if parsed.netloc.lower() != host:
        return False
    return parsed.scheme == request.url.scheme


class RedactResponsesMiddleware(BaseHTTPMiddleware):
    """Scrub every JSON or text response on the way out.

    Tools, providers and error paths all reach the client through here, so a
    value that was missed upstream still cannot leave with a secret in it. Large
    responses pass through untouched rather than being buffered whole.
    """

    MAX_BYTES = 1_048_576

    async def dispatch(self, request, call_next):
        response = await call_next(request)
        content_type = response.headers.get("content-type", "")
        if not (content_type.startswith("application/json") or content_type.startswith("text/")):
            return response

        chunks = [chunk async for chunk in response.body_iterator]
        body = b"".join(chunks)
        headers = {key: value for key, value in response.headers.items() if key.lower() != "content-length"}

        if len(body) > self.MAX_BYTES:
            # Too big to inspect means too big to hand out unscrubbed.
            return JSONResponse(
                {"detail": "the response is too large to be checked for secrets, so it was not sent"},
                status_code=500,
            )

        if content_type.startswith("application/json"):
            try:
                data = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                text = body.decode("utf-8", errors="replace")
                return Response(
                    content=redact(text).encode("utf-8"),
                    status_code=response.status_code,
                    headers=headers,
                    media_type=content_type,
                )
            cleaned = json.dumps(redact_tree(data), ensure_ascii=False).encode("utf-8")
            return Response(content=cleaned, status_code=response.status_code, headers=headers, media_type=content_type)

        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError:
            return JSONResponse({"detail": "the response could not be inspected"}, status_code=500)
        return Response(
            content=redact(text).encode("utf-8"),
            status_code=response.status_code,
            headers=headers,
            media_type=content_type,
        )


class LoopbackOnlyMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        if not client_is_loopback(request):
            return JSONResponse(
                {"detail": "الطلبات من عناوين غير محلية مرفوضة لحد ما يتضاف تسجيل دخول."},
                status_code=403,
            )
        if not is_loopback_host(request.headers.get("host", "")):
            return JSONResponse(
                {"detail": "اسم المضيف في الطلب مش محلي."},
                status_code=403,
            )
        if not origin_is_allowed(request):
            return JSONResponse(
                {"detail": "طلب من أصل (origin) تاني مرفوض."},
                status_code=403,
            )
        return await call_next(request)


class PairingAuthMiddleware(BaseHTTPMiddleware):
    """In LAN mode, nothing is served without a session from a paired device.

    Loopback mode is untouched: this middleware passes everything through and the
    loopback guards above stay in charge. A refused attempt is counted per client
    address, so a guessing loop is cut off rather than answered forever.
    """

    OPEN_PATHS = ("/pair", "/api/health", "/api/runtime/status", "/static")

    def __init__(self, app, max_failures: int = 10, window_seconds: int = 300):
        super().__init__(app)
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self._failures: dict[str, list[float]] = {}

    def _client(self, request) -> str:
        return getattr(request.client, "host", "") or "unknown"

    def _too_many(self, client: str) -> bool:
        import time

        now = time.time()
        stamps = [stamp for stamp in self._failures.get(client, []) if now - stamp < self.window_seconds]
        self._failures[client] = stamps
        return len(stamps) >= self.max_failures

    def _note_failure(self, client: str) -> None:
        import time

        self._failures.setdefault(client, []).append(time.time())

    async def dispatch(self, request, call_next):
        from . import auth

        if not auth.lan_mode():
            return await call_next(request)

        path = request.url.path
        if any(path == open_path or path.startswith(open_path + "/") for open_path in self.OPEN_PATHS):
            return await call_next(request)

        client = self._client(request)

        # A paired device is served before the failure counter is consulted: one
        # client guessing must never lock out the device that already paired.
        cookie = request.cookies.get(auth.cookie_name())
        if auth.read_session(cookie) is not None:
            self._failures.pop(client, None)
            return await call_next(request)

        header = request.headers.get("authorization", "")
        if header.lower().startswith("bearer ") and auth.check_token(header[7:].strip()):
            self._failures.pop(client, None)
            return await call_next(request)

        if self._too_many(client):
            return JSONResponse({"detail": "too many attempts, wait and try again"}, status_code=429)

        self._note_failure(client)
        return JSONResponse({"detail": "pair this device first"}, status_code=401)
