"""The app must refuse to be reachable from anything but this machine."""

import subprocess
import sys
from pathlib import Path

import pytest

from app.security import PublicBindRefused, assert_safe_bind, is_loopback_host

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.168.1.10", "10.0.0.5", "example.com", ""])
def test_public_addresses_are_refused(host):
    assert is_loopback_host(host) is False
    with pytest.raises(PublicBindRefused):
        assert_safe_bind(host)


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "::1", "[::1]:8000", "127.0.0.1:8000"])
def test_loopback_addresses_are_allowed(host):
    assert is_loopback_host(host) is True
    assert assert_safe_bind(host) == host


def test_launcher_refuses_a_public_bind():
    result = subprocess.run(
        [sys.executable, "run.py", "--host", "0.0.0.0", "--port", "8099"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 2
    assert "0.0.0.0" in result.stderr


def test_requests_from_a_public_host_are_refused(client):
    response = client.get("/api/health", headers={"host": "example.com"})
    assert response.status_code == 403


def test_requests_from_localhost_are_served(client):
    assert client.get("/api/health", headers={"host": "127.0.0.1:8000"}).status_code == 200
    assert client.get("/api/health", headers={"host": "localhost"}).status_code == 200


def test_a_remote_peer_cannot_get_in_by_sending_a_loopback_host_header():
    """The Host header is written by the client; the socket peer is not."""
    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app, client=("203.0.113.9", 50000)) as remote:
        response = remote.get("/api/health", headers={"host": "127.0.0.1:8000"})
    assert response.status_code == 403, response.text
