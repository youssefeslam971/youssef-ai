"""Dealing with secrets that were written before redaction existed.

History is never deleted and never rewritten silently. A row that holds a secret
is masked, the change is recorded in a separate log (row id, the hash it had, the
hash it has now), and the chain is recomputed from that row onward so the log
stays verifiable. The anchor is checkpointed afterwards, so the rewrite itself is
recorded rather than hidden.
"""

import hashlib
from datetime import datetime, timezone

from ..db import connect
from . import anchor, envelope, keyvault
from .secrets import redact


def _hash(text) -> str:
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()


def plan() -> list[dict]:
    """Every row whose stored detail still carries something secret."""
    with connect() as c:
        rows = c.execute("SELECT id, detail, row_hash FROM audit_log ORDER BY id ASC").fetchall()
    return [
        {"id": row["id"], "before": row["detail"], "after": redact(row["detail"]), "row_hash": row["row_hash"]}
        for row in rows
        if row["detail"] and redact(row["detail"]) != row["detail"]
    ]


def apply() -> dict:
    """Mask historical details, log every change, and rebuild the chain."""
    changes = plan()
    if not changes:
        return {"changed": 0, "rows": 0}

    with connect() as c:
        for change in changes:
            c.execute(
                "INSERT INTO audit_redactions(audit_id, old_row_hash, old_detail_hash, new_detail_hash, reason, at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    change["id"],
                    change["row_hash"],
                    _hash(change["before"]),
                    _hash(change["after"]),
                    "historical secret redaction",
                    datetime.now(timezone.utc).isoformat(),
                ),
            )
            c.execute("UPDATE audit_log SET detail=? WHERE id=?", (change["after"], change["id"]))

    rebuilt = rebuild_chain()
    anchor.record_checkpoint()
    return {"changed": len(changes), "rows": rebuilt}


def rebuild_chain() -> int:
    """Recompute the chain in order, so a documented rewrite still verifies."""
    from .audit import _row_hash

    with connect() as c:
        rows = c.execute("SELECT * FROM audit_log ORDER BY id ASC").fetchall()
        prev = "genesis"
        for row in rows:
            row_hash = _row_hash(
                prev, row["actor"], row["action"], row["tool"], row["task_id"], row["step_id"],
                row["approval_id"], row["args_hash"], row["decision"], row["outcome"], row["detail"],
            )
            c.execute("UPDATE audit_log SET prev_hash=?, row_hash=? WHERE id=?", (prev, row_hash, row["id"]))
            prev = row_hash
    return len(rows)


# ------------------------------------------------ encryption-based redaction
def backup_before_migration() -> str:
    """Copy the database before a migration touches it.

    A migration that rewrites rows is not something to attempt without a copy
    that predates it.
    """
    import shutil
    from datetime import datetime, timezone
    from pathlib import Path

    from .. import config

    source = Path(config.DATABASE_PATH)
    if not source.is_absolute():
        source = Path(__file__).resolve().parents[2] / source
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    target = source.with_name(f"{source.name}.backup-{stamp}")
    shutil.copy2(source, target)
    return str(target)


def _head() -> tuple[int, str | None]:
    with connect() as c:
        row = c.execute("SELECT id, row_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    return (row["id"], row["row_hash"]) if row else (0, None)


def _has_plaintext() -> bool:
    with connect() as c:
        row = c.execute(
            "SELECT id FROM audit_log WHERE detail IS NOT NULL AND detail != '' AND detail NOT LIKE 'enc:v1:%' LIMIT 1"
        ).fetchone()
    return row is not None


def migrate_plaintext(batch: int = 200, operator: str = "maintenance") -> dict:
    """Seal details that are still plaintext, in resumable stages.

    Re-sealing changes a row's hash, so the chain is rebuilt and every older
    checkpoint stops matching. That is recorded as a signed rebuild in the
    anchor before the first row is touched and confirmed when the last stage is
    done, so an older checkpoint is explained rather than unexplained. A crash
    mid-run leaves the rebuild record in place and the migration resumable.
    """
    from . import audit as audit_module

    backup = backup_before_migration()
    if not _has_plaintext():
        return {"sealed": 0, "backup": backup}

    old_id, old_hash = _head()
    anchor.record_transition(
        "chain_rebuild",
        {
            "old_last_id": old_id,
            "old_last_hash": old_hash,
            "reason": "plaintext details re-sealed",
            "operator": operator,
        },
    )
    sealed = 0
    while True:
        with connect() as c:
            rows = c.execute(
                "SELECT * FROM audit_log WHERE detail IS NOT NULL AND detail != '' "
                "AND detail NOT LIKE 'enc:v1:%' ORDER BY id ASC LIMIT ?",
                (batch,),
            ).fetchall()
            for row in rows:
                aad = audit_module._aad(
                    row["action"], row["actor"], row["tool"], row["task_id"], row["step_id"], row["approval_id"]
                )
                c.execute(
                    "UPDATE audit_log SET detail=? WHERE id=?",
                    (envelope.seal(row["detail"], aad), row["id"]),
                )
                sealed += 1
        if not rows:
            break
        rebuild_chain()

    new_id, new_hash = _head()
    anchor.record_transition(
        "chain_rebuild_done",
        {
            "old_last_id": old_id,
            "old_last_hash": old_hash,
            "new_last_id": new_id,
            "new_last_hash": new_hash,
            "sealed": sealed,
            "operator": operator,
        },
    )
    anchor.record_checkpoint()
    return {"sealed": sealed, "backup": backup}


def _erasure_fields(row, key_id, digest, reason, authorization, operator) -> dict:
    return {
        "row_id": row["id"],
        "key_id": key_id,
        "ciphertext_sha256": digest,
        "reason": reason,
        "authorization": authorization,
        "operator": operator,
    }


def pending_erasures() -> list[dict]:
    """Erasures that were begun and never confirmed, read from the anchor.

    The intent is written before any key is destroyed, so an interrupted
    redaction leaves a record in the anchor instead of a silently half-done
    state. Until it is confirmed, the application must not serve.
    """
    intents = anchor.transitions("erasure_intent")
    confirmed = {entry.get("intent_seq") for entry in anchor.transitions("erasure_confirmation")}
    return [entry for entry in intents if entry.get("seq") not in confirmed]


def erase(
    audit_id: int,
    reason: str = "redaction",
    authorization: str = "",
    credential: str | None = None,
    operator: str = "maintenance",
) -> dict:
    """Redact one record by destroying its key, in two signed phases.

    1. The credential is checked and the chain and the anchor are verified, so a
       redaction never starts on a history that does not add up.
    2. Writers are frozen, and an erasure intent is signed into the anchor with
       the operator, the reason, the record and the key.
    3. The key is destroyed.
    4. A signed confirmation is written, naming the intent it completes.
    5. Writes resume, and the erasure is recorded in the log itself so it is
       reviewable there too.

    A crash between 3 and 4 leaves the intent in the anchor and the key gone, and
    resume_erasures completes it. A crash between 2 and 3 leaves the intent and a
    key that still works, and the same recovery destroys it. The row and its hash
    are never touched, so the chain needs no rebuild.
    """
    from . import audit as audit_module

    if not authorization:
        raise keyvault.KeyError_("a redaction needs an authorization reference")
    keyvault.check_destroy_credential(credential)
    ok, detail = audit_module.verify_chain()
    if not ok:
        raise keyvault.KeyError_(f"refusing to redact a broken chain: {detail}")
    ok, detail = anchor.verify_against_anchor()
    if not ok:
        raise keyvault.KeyError_(f"refusing to redact while the anchor disagrees: {detail}")

    with connect() as c:
        row = c.execute("SELECT id, detail FROM audit_log WHERE id=?", (audit_id,)).fetchone()
    if row is None:
        raise keyvault.KeyError_(f"no audit row {audit_id}")
    sealed = row["detail"] or ""
    key_id = envelope.key_id_of(sealed)
    if key_id is None:
        raise keyvault.KeyError_("this record is not encrypted, so it has no key to destroy")
    digest = hashlib.sha256(sealed.encode("utf-8")).hexdigest()
    fields = _erasure_fields(row, key_id, digest, reason, authorization, operator)

    with audit_module.freeze_writes(holder=operator) as freeze:
        intent = anchor.record_transition("erasure_intent", fields)
        if not freeze.renew():
            raise keyvault.KeyError_(
                "this process no longer owns the freeze; the redaction stopped before the key was destroyed"
            )
        if not keyvault.destroy_key(key_id, reason, credential=credential):
            raise keyvault.KeyError_(f"the key for row {audit_id} was not in the key store")
        if not freeze.renew():
            raise keyvault.KeyError_(
                "this process lost the freeze after the key was destroyed; recovery will confirm it"
            )
        confirmation = anchor.record_transition(
            "erasure_confirmation",
            {**fields, "intent_seq": intent["seq"], "state": "erased"},
        )
        anchor.record_checkpoint()

    # Writes resume only now, and the erasure itself is reviewable in the log.
    log_row = audit_module.record(
        "audit.erased",
        actor=operator,
        decision="erased",
        detail=f"row {audit_id} erased by destroying its key: {reason} ({authorization})",
    )
    anchor.record_checkpoint()
    return {
        "id": audit_id,
        "key_id": key_id,
        "erased": True,
        "intent_seq": intent["seq"],
        "confirmation_seq": confirmation["seq"],
        "audit_row": log_row,
    }


def resume_erasures(credential: str | None = None, operator: str = "maintenance") -> list[dict]:
    """Finish erasures that an interrupted run left half-done.

    Each pending intent is completed the same way a fresh erasure is: freeze,
    destroy the key if it is still there, sign the confirmation, checkpoint, then
    record it in the log.
    """
    from . import audit as audit_module

    keyvault.check_destroy_credential(credential)
    done = []
    for intent in pending_erasures():
        with audit_module.freeze_writes(holder=operator) as freeze:
            if not freeze.renew():
                raise keyvault.KeyError_("recovery lost the freeze before it could finish")
            keyvault.destroy_key(intent["key_id"], intent.get("reason", "redaction"), credential=credential)
            confirmation = anchor.record_transition(
                "erasure_confirmation",
                {
                    "row_id": intent.get("row_id"),
                    "key_id": intent.get("key_id"),
                    "ciphertext_sha256": intent.get("ciphertext_sha256"),
                    "reason": intent.get("reason"),
                    "authorization": intent.get("authorization"),
                    "operator": operator,
                    "intent_seq": intent["seq"],
                    "state": "erased",
                },
            )
            anchor.record_checkpoint()
        log_row = audit_module.record(
            "audit.erased",
            actor=operator,
            decision="erased",
            detail=f"row {intent.get('row_id')} erased by resuming an interrupted redaction",
        )
        done.append({"intent_seq": intent["seq"], "confirmation_seq": confirmation["seq"], "audit_row": log_row})
    if done:
        anchor.record_checkpoint()
    if not pending_erasures() and anchor.verify_against_anchor()[0]:
        audit_module.clear_recovery()
    return done
