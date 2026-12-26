"""A pairing token, so the phone can reach the server without opening it to anyone.

Loopback stays the default. LAN mode exists only behind this layer: the server
refuses to start in it without a token, and every request must carry a session
that was minted by presenting that token once. Nothing here needs an account, a
service or money: it is one secret, one cookie, and constant-time comparisons.

What it is not: it is not a user system, it has no roles, and it does not protect
against someone who has the token. It protects the network path.
"""

import base64
import hashlib
import hmac
import json
import os
import secrets
import time

from . import config
from .db import connect


class AuthRefused(Exception):
    """Raised when a request has not proved it may use the server."""


def _now() -> float:
    return time.time()


def _meta_get(key: str) -> str | None:
    with connect() as c:
        row = c.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return row["value"] if row else None


def _meta_set(key: str, value: str) -> None:
    with connect() as c:
        c.execute(
            "INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, value),
        )


def token_configured() -> bool:
    return bool(_meta_get("auth_token_hash") or (config.AUTH_TOKEN or ""))


def set_pairing_token(token: str | None = None) -> str:
    """Create (or replace) the pairing token and return it once.

    Only its hash is stored, so a database read does not hand out the token. The
    caller prints it to the console for the operator to type on the phone.
    """
    raw = token or secrets.token_urlsafe(32)
    _meta_set("auth_token_hash", hashlib.sha256(raw.encode()).hexdigest())
    _meta_set("auth_token_at", str(int(_now())))
    return raw


def check_token(candidate: str) -> bool:
    stored = _meta_get("auth_token_hash")
    if not stored:
        if not config.AUTH_TOKEN:
            return False
        stored = hashlib.sha256(config.AUTH_TOKEN.encode()).hexdigest()
    if not candidate:
        return False
    return hmac.compare_digest(hashlib.sha256(candidate.encode()).hexdigest(), stored)


def _session_secret() -> bytes:
    secret = config.AUTH_SESSION_SECRET or _meta_get("auth_session_secret")
    if not secret:
        secret = secrets.token_urlsafe(32)
        _meta_set("auth_session_secret", secret)
    return secret.encode()


def issue_session(hours: int | None = None) -> str:
    ttl = int(hours or config.AUTH_SESSION_HOURS)
    payload = {"iat": int(_now()), "exp": int(_now()) + ttl * 3600, "nonce": secrets.token_hex(8)}
    body = base64.urlsafe_b64encode(json.dumps(payload, sort_keys=True).encode()).decode()
    signature = hmac.new(_session_secret(), body.encode(), hashlib.sha256).hexdigest()
    return f"{body}.{signature}"


def read_session(value: str | None) -> dict | None:
    if not value or "." not in value:
        return None
    body, signature = value.rsplit(".", 1)
    expected = hmac.new(_session_secret(), body.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature, expected):
        return None
    try:
        payload = json.loads(base64.urlsafe_b64decode(body.encode()))
    except Exception:  # noqa: BLE001 - a malformed session is simply not a session
        return None
    if int(payload.get("exp", 0)) < int(_now()):
        return None
    return payload


def rotate() -> str:
    """Replace the token and end every existing session.

    Rotating only the token would leave paired devices working, because a
    session is signed with the session secret, not with the token. Both change
    here, so rotation means: pair again.
    """
    _meta_set("auth_session_secret", secrets.token_urlsafe(32))
    return set_pairing_token()


def cookie_name() -> str:
    return "yai_session"


def session_cookie(token: str, hours: int | None = None) -> str:
    """The Set-Cookie value for a paired device."""
    ttl = int(hours or config.AUTH_SESSION_HOURS) * 3600
    value = issue_session(hours)
    return (
        f"{cookie_name()}={value}; Path=/; Max-Age={ttl}; HttpOnly; SameSite=Strict"
        + ("; Secure" if config.AUTH_COOKIE_SECURE else "")
    )


def lan_mode() -> bool:
    return (config.AUTH_MODE or "loopback").strip().lower() == "lan"


def require_configured() -> None:
    """LAN mode without a token is a refusal to start, not an open server."""
    if lan_mode() and not token_configured():
        raise AuthRefused(
            "AUTH_MODE=lan needs a pairing token; run `python -m app.auth pair` once to create one"
        )


def _main(argv=None) -> int:
    """`python -m app.auth pair` prints a fresh token once and stores its hash."""
    import sys

    from .db import init_db

    args = list(argv if argv is not None else sys.argv[1:])
    init_db()
    if args[:1] == ["pair"]:
        token = rotate()
        print("Pairing token (shown once, store it nowhere public):")
        print(token)
        print(f"On the phone open: http://<this-machine>:8000/pair?t={token}")
        return 0
    if args[:1] == ["status"]:
        print(f"mode: {config.AUTH_MODE}")
        print(f"token configured: {token_configured()}")
        return 0
    print("usage: python -m app.auth pair | status")
    return 2


if __name__ == "__main__":
    raise SystemExit(_main())
