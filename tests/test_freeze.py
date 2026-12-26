"""The freeze has to hold across processes, and a killed holder must be recoverable.

Every test here starts a real second OS process with `subprocess`, and the two
crash tests kill it with SIGKILL. Nothing in this file proves a freeze by
threads alone.
"""

import base64
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from app import config, db
from app.services import anchor, audit, envelope, historical, integrity, keyvault

ROOT = Path(__file__).resolve().parents[1]
CREDENTIAL = "freeze-test-credential"
TTL = 1


def _env(tmp_path) -> dict:
    env = dict(os.environ)
    env.update(
        {
            "PYTHONPATH": str(ROOT),
            "AI_PROVIDER": "mock",
            "DATABASE_PATH": str(db.DATABASE_PATH),
            "AUDIT_ANCHOR_PATH": str(tmp_path / "anchor.jsonl"),
            "AUDIT_ENCRYPTION": "on",
            "AUDIT_KEK": base64.urlsafe_b64encode(b"f" * 32).decode(),
            "AUDIT_KEK_PROVIDER": "env",
            "AUDIT_KEY_DB_PATH": str(tmp_path / "keys.db"),
            "AUDIT_DESTROY_CREDENTIAL": CREDENTIAL,
            "AUDIT_FREEZE_TTL_SECONDS": str(TTL),
            "AUDIT_ANCHOR_EVERY": "0",
        }
    )
    return env


def _configure(tmp_path, monkeypatch):
    db.init_db()
    monkeypatch.setattr(config, "AUDIT_ENCRYPTION", True)
    monkeypatch.setattr(config, "AUDIT_KEK", base64.urlsafe_b64encode(b"f" * 32).decode())
    monkeypatch.setattr(config, "AUDIT_KEK_PROVIDER", "env")
    monkeypatch.setattr(config, "AUDIT_KEY_DB_PATH", str(tmp_path / "keys.db"))
    monkeypatch.setattr(config, "AUDIT_ANCHOR_PATH", str(tmp_path / "anchor.jsonl"))
    monkeypatch.setattr(config, "AUDIT_DESTROY_CREDENTIAL", CREDENTIAL)
    monkeypatch.setattr(config, "AUDIT_FREEZE_TTL_SECONDS", TTL)
    monkeypatch.setattr(config, "AUDIT_ANCHOR_EVERY", 0)


def _script(tmp_path, name: str, body: str) -> Path:
    path = tmp_path / name
    path.write_text(body, encoding="utf-8")
    return path


def _run(path: Path, env: dict, timeout: int = 30):
    return subprocess.run(
        [sys.executable, str(path)], cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=timeout
    )


WRITER = """
from app.services import audit

try:
    audit.record("child.probe", actor="child", detail="a write from another process")
except audit.WritesFrozen:
    print("FROZEN")
    raise SystemExit(3)
except audit.RecoveryRequired:
    print("RECOVERY")
    raise SystemExit(4)
print("WROTE")
"""

HOLDER = """
import os, time
from app.services import audit

with audit.freeze_writes(holder="killed-holder") as freeze:
    with open(os.environ["MARKER"], "w", encoding="utf-8") as handle:
        handle.write(str(freeze.fence))
    time.sleep(60)
"""

SLOW_ERASURE = """
import os, time
from app.services import historical, keyvault

real = keyvault.destroy_key


def slow(key_id, reason="redaction", credential=None):
    with open(os.environ["MARKER"], "w", encoding="utf-8") as handle:
        handle.write("in-destroy")
    time.sleep(60)
    return real(key_id, reason, credential=credential)


keyvault.destroy_key = slow
historical.erase(int(os.environ["ROW_ID"]), "killed redaction", authorization="ticket-1", credential=os.environ["AUDIT_DESTROY_CREDENTIAL"])
"""


def test_a_second_process_cannot_append_during_a_redaction(tmp_path, monkeypatch):
    _configure(tmp_path, monkeypatch)
    env = _env(tmp_path)
    writer = _script(tmp_path, "writer.py", WRITER)

    with audit.freeze_writes(holder="parent") as freeze:
        assert freeze.fence >= 1
        blocked = _run(writer, env)
    assert blocked.returncode == 3, blocked.stdout + blocked.stderr
    assert "FROZEN" in blocked.stdout
    assert audit.recovery_pending() == [], "a normal freeze must not leave a recovery marker"

    after = _run(writer, env)
    assert after.returncode == 0, after.stdout + after.stderr
    assert "WROTE" in after.stdout
    with db.connect() as c:
        count = c.execute("SELECT COUNT(*) AS n FROM audit_log WHERE actor='child'").fetchone()["n"]
    assert count == 1, "only the write after the freeze may land"


def test_a_killed_holder_leaves_the_service_in_recovery_not_writing(tmp_path, monkeypatch):
    _configure(tmp_path, monkeypatch)
    env = _env(tmp_path)
    marker = tmp_path / "marker.txt"
    env["MARKER"] = str(marker)
    holder = _script(tmp_path, "holder.py", HOLDER)
    writer = _script(tmp_path, "writer.py", WRITER)

    process = subprocess.Popen([sys.executable, str(holder)], cwd=str(ROOT), env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        deadline = time.time() + 20
        while time.time() < deadline and not marker.exists():
            time.sleep(0.1)
        assert marker.exists(), "the child never took the freeze"
        blocked = _run(writer, env)
        assert blocked.returncode == 3, "a live freeze must refuse another process"
    finally:
        os.kill(process.pid, signal.SIGKILL)
        process.wait(timeout=10)

    assert audit.freeze_row() is not None, "a killed holder leaves its freeze row behind"

    time.sleep(TTL + 0.6)
    after_expiry = _run(writer, env)
    assert after_expiry.returncode == 4, after_expiry.stdout + after_expiry.stderr
    assert audit.recovery_pending(), "an expired freeze must require recovery, not resume writes"
    with pytest.raises(integrity.IntegrityError):
        integrity.enforce()

    historical.resume_erasures(credential=CREDENTIAL)
    assert audit.recovery_pending() == []
    resumed = _run(writer, env)
    assert resumed.returncode == 0, resumed.stdout + resumed.stderr


def test_a_killed_redaction_is_completed_by_recovery(tmp_path, monkeypatch):
    _configure(tmp_path, monkeypatch)
    env = _env(tmp_path)
    marker = tmp_path / "marker.txt"
    env["MARKER"] = str(marker)

    audit.record("enc.probe", actor="test", detail="password=kill-me-now")
    with db.connect() as c:
        row = c.execute("SELECT id, detail FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    key_id = envelope.key_id_of(row["detail"])
    env["ROW_ID"] = str(row["id"])

    child = _script(tmp_path, "eraser.py", SLOW_ERASURE)
    process = subprocess.Popen([sys.executable, str(child)], cwd=str(ROOT), env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        deadline = time.time() + 25
        while time.time() < deadline and not marker.exists():
            time.sleep(0.1)
        assert marker.exists(), "the child never reached the destroy"
    finally:
        os.kill(process.pid, signal.SIGKILL)
        process.wait(timeout=10)

    # The intent is in the anchor, the key is still alive, and the service knows.
    assert [entry["row_id"] for entry in historical.pending_erasures()] == [row["id"]]
    assert keyvault.unwrap_key(key_id), "the key must still work before recovery runs"
    with pytest.raises(integrity.IntegrityError):
        integrity.enforce()

    time.sleep(TTL + 0.6)
    done = historical.resume_erasures(credential=CREDENTIAL)
    assert len(done) == 1
    assert historical.pending_erasures() == []
    assert keyvault.tombstone(key_id) is True
    assert audit.verify_chain()[0] is True
    assert anchor.verify_against_anchor()[0] is True
    assert integrity.enforce()["recovery_ok"] is True


def test_a_stale_holder_cannot_renew_after_ownership_ended(tmp_path, monkeypatch):
    _configure(tmp_path, monkeypatch)
    audit.record("enc.probe", actor="test", detail="a secret")
    with db.connect() as c:
        row = c.execute("SELECT id, detail FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()

    stale = None
    with audit.freeze_writes(holder="first") as freeze:
        stale = freeze
        assert freeze.renew() is True
    assert stale.renew() is False, "a holder whose freeze ended must not be able to renew"

    with audit.freeze_writes(holder="second") as second:
        assert second.fence != stale.fence
        assert stale.renew() is False, "an older fence must never be able to renew another holder's freeze"


def test_two_freezes_cannot_run_at_once(tmp_path, monkeypatch):
    _configure(tmp_path, monkeypatch)
    with audit.freeze_writes(holder="first"):
        with pytest.raises(audit.WritesFrozen):
            with audit.freeze_writes(holder="second"):
                pass
