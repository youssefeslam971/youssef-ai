"""LAN access is refused until a device is paired with the token.

Loopback mode is the default and none of this runs there. These tests put the
application in LAN mode and check the refusals, the pairing, the session and the
rate limit.
"""

import pytest

from app import auth, config


def _lan(monkeypatch, token="pair-me-123"):
    monkeypatch.setattr(config, "AUTH_MODE", "lan")
    auth.set_pairing_token(token)
    return token


def test_lan_mode_without_a_token_refuses_to_start(client, monkeypatch):
    monkeypatch.setattr(config, "AUTH_MODE", "lan")
    with config.connect() if hasattr(config, "connect") else __import__("contextlib").nullcontext():
        from app.db import connect

        with connect() as c:
            c.execute("DELETE FROM meta WHERE key='auth_token_hash'")
    monkeypatch.setattr(config, "AUTH_TOKEN", "")
    with pytest.raises(auth.AuthRefused):
        auth.require_configured()


def test_a_request_without_a_session_is_refused(client, monkeypatch):
    _lan(monkeypatch)
    response = client.get("/api/conversations")
    assert response.status_code == 401
    assert "pair" in response.json()["detail"]


def test_a_wrong_token_does_not_pair(client, monkeypatch):
    _lan(monkeypatch, "right-token")
    response = client.get("/pair?t=wrong-token")
    assert response.status_code == 401
    assert auth.cookie_name() not in response.headers.get("set-cookie", "")


def test_the_right_token_pairs_and_the_session_is_accepted(client, monkeypatch):
    token = _lan(monkeypatch, "right-token")
    paired = client.get(f"/pair?t={token}")
    assert paired.status_code == 200
    assert auth.cookie_name() in paired.headers["set-cookie"]
    assert "HttpOnly" in paired.headers["set-cookie"]
    assert "SameSite=Strict" in paired.headers["set-cookie"]
    # The client keeps the cookie, so the same session now reaches the API.
    assert client.get("/api/conversations").status_code == 200


def test_a_bearer_token_is_accepted_for_scripts(client, monkeypatch):
    token = _lan(monkeypatch, "script-token")
    response = client.get("/api/conversations", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200


def test_a_forged_session_is_refused(client, monkeypatch):
    _lan(monkeypatch)
    forged = auth.cookie_name() + "=abc.def"
    client.cookies.clear()
    response = client.get("/api/conversations", headers={"Cookie": forged})
    assert response.status_code == 401


def test_repeated_failures_are_cut_off(client, monkeypatch):
    _lan(monkeypatch)
    client.cookies.clear()
    statuses = [client.get("/api/conversations").status_code for _ in range(12)]
    assert statuses[0] == 401
    assert 429 in statuses, "a guessing loop must be refused, not answered forever"


def test_health_stays_open_for_a_check(client, monkeypatch):
    _lan(monkeypatch)
    client.cookies.clear()
    assert client.get("/api/health").status_code == 200


def test_loopback_mode_needs_no_pairing(client, monkeypatch):
    monkeypatch.setattr(config, "AUTH_MODE", "loopback")
    client.cookies.clear()
    assert client.get("/api/conversations").status_code == 200


def test_the_token_is_not_echoed_back(client, monkeypatch):
    token = _lan(monkeypatch, "secret-token-value")
    paired = client.get(f"/pair?t={token}")
    assert token not in paired.text
    status = client.get("/api/auth/status")
    assert token not in status.text


def test_rotating_the_token_ends_the_old_one(client, monkeypatch):
    old = _lan(monkeypatch, "old-token")
    assert auth.check_token(old) is True
    new = auth.rotate()
    assert auth.check_token(old) is False
    assert auth.check_token(new) is True


def test_rotation_ends_existing_sessions(client, monkeypatch):
    """A rotated token must also end the sessions minted with the old one."""
    token = _lan(monkeypatch, "first-token")
    paired = client.get(f"/pair?t={token}")
    assert paired.status_code == 200
    old_cookie = paired.headers["set-cookie"].split(";")[0].split("=", 1)[1]
    assert client.get("/api/conversations").status_code == 200

    auth.rotate()
    client.cookies.clear()
    response = client.get("/api/conversations", headers={"Cookie": f"{auth.cookie_name()}={old_cookie}"})
    assert response.status_code == 401, "an old session must not survive a rotation"
