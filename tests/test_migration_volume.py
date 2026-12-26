"""Migration, crash recovery and restore against a representative database.

The size here is chosen so the suite still runs in seconds. It is representative
of the shape of the data (one audit row per decision, tasks with several steps),
not of production volume, and nothing in it comes from production: there is no
production database yet.
"""

import base64
import glob
import shutil
import sqlite3

import pytest

from app import config, db
from app.services import anchor, audit, envelope, historical, keyvault

ROWS = 5000
TASKS = 200
CREDENTIAL = "volume-credential"


def _seed(path: str) -> None:
    """A database the size and shape of a busy install, all details plaintext."""
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    prev = audit.GENESIS
    rows = []
    for index in range(ROWS):
        task_id = (index % TASKS) + 1
        action = "tool.run" if index % 3 else "approval.decided"
        detail = f"step {index} produced token=secret-{index} for task {task_id}"
        row_hash = audit._row_hash(
            prev, "agent", action, "workspace_write", task_id, index % 5 + 1, None, None, "allow", "ok", detail
        )
        rows.append(
            ("agent", action, "workspace_write", task_id, index % 5 + 1, "allow", "ok", detail, prev, row_hash)
        )
        prev = row_hash
    conn.executemany(
        "INSERT INTO audit_log(actor, action, tool, task_id, step_id, decision, outcome, detail, prev_hash, row_hash) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        rows,
    )
    conn.commit()
    conn.close()


@pytest.fixture()
def volume_db(tmp_path, monkeypatch):
    path = str(tmp_path / "volume.db")
    monkeypatch.setattr(db, "DATABASE_PATH", path)
    monkeypatch.setattr(config, "DATABASE_PATH", path)
    monkeypatch.setattr(config, "AUDIT_ENCRYPTION", True)
    monkeypatch.setattr(config, "AUDIT_KEK", base64.urlsafe_b64encode(b"v" * 32).decode())
    monkeypatch.setattr(config, "AUDIT_KEK_PROVIDER", "env")
    monkeypatch.setattr(config, "AUDIT_KEY_DB_PATH", str(tmp_path / "keys.db"))
    monkeypatch.setattr(config, "AUDIT_ANCHOR_PATH", str(tmp_path / "anchor.jsonl"))
    monkeypatch.setattr(config, "AUDIT_DESTROY_CREDENTIAL", CREDENTIAL)
    monkeypatch.setattr(config, "AUDIT_ANCHOR_EVERY", 0)
    db.init_db()
    _seed(path)
    return path


def _scalar(path: str, sql: str):
    conn = sqlite3.connect(path)
    try:
        return conn.execute(sql).fetchone()[0]
    finally:
        conn.close()


def test_the_migration_seals_a_representative_database(volume_db):
    assert _scalar(volume_db, "SELECT COUNT(*) FROM audit_log") == ROWS

    result = historical.migrate_plaintext(batch=500)
    assert result["sealed"] == ROWS
    assert _scalar(volume_db, "SELECT COUNT(*) FROM audit_log WHERE detail LIKE 'enc:v1:%'") == ROWS
    assert _scalar(volume_db, "SELECT COUNT(*) FROM audit_log WHERE detail LIKE '%secret-%'") == 0
    assert audit.verify_chain()[0] is True
    assert anchor.verify_against_anchor()[0] is True
    assert glob.glob(volume_db + ".backup-*"), "a migration of this size still takes a backup first"

    # Running it again is a no-op, not a second rewrite.
    assert historical.migrate_plaintext(batch=500)["sealed"] == 0
    assert audit.verify_chain()[0] is True


def test_an_interrupted_migration_at_volume_resumes(volume_db, monkeypatch):
    real_seal = envelope.seal
    calls = {"n": 0}

    def flaky(plaintext, aad):
        calls["n"] += 1
        if calls["n"] == 1700:
            raise RuntimeError("the machine died in the middle of the migration")
        return real_seal(plaintext, aad)

    monkeypatch.setattr(envelope, "seal", flaky)
    with pytest.raises(RuntimeError):
        historical.migrate_plaintext(batch=500)

    sealed_so_far = _scalar(volume_db, "SELECT COUNT(*) FROM audit_log WHERE detail LIKE 'enc:v1:%'")
    assert 0 < sealed_so_far < ROWS, "the crash must leave a partly migrated database"

    monkeypatch.setattr(envelope, "seal", real_seal)
    historical.migrate_plaintext(batch=500)
    assert _scalar(volume_db, "SELECT COUNT(*) FROM audit_log WHERE detail LIKE 'enc:v1:%'") == ROWS
    assert audit.verify_chain()[0] is True
    assert anchor.verify_against_anchor()[0] is True


def test_a_restored_key_store_does_not_undo_an_erasure_at_volume(volume_db, tmp_path):
    historical.migrate_plaintext(batch=1000)
    key_store = tmp_path / "keys.db"
    shutil.copy2(key_store, tmp_path / "keys-before.db")

    with db.connect() as c:
        row = c.execute("SELECT id, detail FROM audit_log ORDER BY id ASC LIMIT 1").fetchone()
    key_id = envelope.key_id_of(row["detail"])

    historical.erase(row["id"], "volume redaction", authorization="ticket-9001", credential=CREDENTIAL)
    assert keyvault.tombstone(key_id) is True

    # Put the old key store back, exactly as a restore would.
    shutil.copy2(tmp_path / "keys-before.db", key_store)
    assert keyvault.tombstone(key_id) is True
    with pytest.raises(keyvault.KeyDestroyed):
        keyvault.unwrap_key(key_id)
    assert historical.pending_erasures() == []
    assert audit.verify_chain()[0] is True
