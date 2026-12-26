"""An anchor for the audit chain that lives outside the database.

A hash chain inside one database can be rewritten by anyone who can write to
that database: they edit a row and recompute every hash after it. An anchor is a
copy of the chain's head kept somewhere else, so a rewritten chain no longer
matches it. This is not tamper-proof against someone who can write both places;
it is a separate, small record that makes a silent rewrite visible.
"""

import json
import os
from datetime import datetime, timezone
from pathlib import Path

from .. import config
from ..db import connect
from . import keys
from .anchor_store import AnchorUnavailable, get_store


def anchor_path() -> Path:
    raw = config.AUDIT_ANCHOR_PATH
    path = Path(raw)
    if not path.is_absolute():
        path = Path(__file__).resolve().parents[2] / path
    return path


def database_id() -> str:
    """Which database these checkpoints belong to.

    A database UUID, not a path: moving or copying the file must not change who
    the checkpoints belong to, and a copied database must not inherit them.
    """
    from ..db import database_id as stored_id

    return stored_id() or f"unidentified:{config.DATABASE_PATH}"


def _store():
    """A fresh adapter each time: configuration may change between runs."""
    return get_store()


def _tail() -> tuple[int, str | None, int]:
    with connect() as c:
        row = c.execute("SELECT id, row_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        count = c.execute("SELECT COUNT(*) AS n FROM audit_log").fetchone()["n"]
    if row is None:
        return 0, None, 0
    return row["id"], row["row_hash"], count


def _payload(entry: dict) -> bytes:
    """The exact bytes a signature covers: the entry without its signature."""
    return json.dumps({k: v for k, v in entry.items() if k != "sig"}, sort_keys=True, ensure_ascii=False).encode(
        "utf-8"
    )


def _seal(entry: dict) -> dict:
    # "sig_key_id", not "key_id": an erasure transition carries the envelope's
    # key id under "key_id" and must not have it overwritten by the signer.
    entry["sig_key_id"] = keys.signing_key_id()
    entry["sig"] = keys.sign(_payload(entry))
    return entry


def public_keys() -> dict[str, str]:
    """Every public key the store publishes, by fingerprint."""
    published = {}
    for entry in checkpoints():
        if entry.get("kind") == "public_key" and entry.get("public_key"):
            published[entry.get("sig_key_id")] = entry["public_key"]
    return published


def publish_public_key() -> None:
    """Publish the signing public key once, so a verifier needs no secret."""
    key_id = keys.signing_key_id()
    if key_id in public_keys():
        return
    entry = {
        "db": database_id(),
        "seq": _next_seq(),
        "kind": "public_key",
        "at": datetime.now(timezone.utc).isoformat(),
        "public_key": keys.public_key_b64(),
    }
    _store().append(_seal(entry))


def verify_entry(entry: dict) -> tuple[bool, str]:
    """A signature is only as good as the trust placed in its key."""
    key_id = entry.get("sig_key_id")
    if not key_id:
        return False, "an entry carries no signature key id"
    if not keys.is_trusted(key_id):
        return False, f"the key {key_id[:16]} is not a pinned key"
    public = public_keys().get(key_id)
    if not public and key_id == keys.signing_key_id():
        public = keys.public_key_b64()
    if not public:
        return False, "the public key for this entry is not published in the store"
    if keys.fingerprint(public) != key_id:
        return False, "the published public key does not match the fingerprint it claims"
    if not keys.verify(public, _payload(entry), entry.get("sig") or ""):
        return False, "the signature does not verify"
    return True, "signature verified"


def _next_seq() -> int:
    previous = checkpoints()
    return (max((entry.get("seq") or 0) for entry in previous) if previous else 0) + 1


def record_rotation(new_public_b64: str, reason: str = "scheduled rotation") -> dict:
    """Record a rotation, signed by the key being replaced.

    Trust still comes from pinning: this entry is what tells an auditor the move
    was intended, and it is only accepted while the old key is pinned.
    """
    entry = {
        "db": database_id(),
        "seq": _next_seq(),
        "kind": "key_rotation",
        "at": datetime.now(timezone.utc).isoformat(),
        "old_key_id": keys.signing_key_id(),
        "new_key_id": keys.fingerprint(new_public_b64),
        "new_public_key": new_public_b64,
        "reason": reason,
    }
    _store().append(_seal(entry))
    return entry


def record_checkpoint() -> dict:
    """Write the current head of the chain to the anchor store."""
    last_id, last_hash, count = _tail()
    previous = checkpoints()
    highest = max((entry.get("seq") or 0) for entry in previous) if previous else 0
    seq = highest + 1
    entry = {
        "db": database_id(),
        "seq": seq,
        "at": datetime.now(timezone.utc).isoformat(),
        "last_id": last_id,
        "last_hash": last_hash,
        "count": count,
    }
    publish_public_key()
    _store().append(_seal(entry))
    return entry


def checkpoints() -> list[dict]:
    return _store().read()


def record_transition(kind: str, payload: dict) -> dict:
    """Append a signed record of a state change to the anchor store.

    A redaction has to be provable without trusting a row in the database it
    changed, so the record is written to the same independent store the
    checkpoints go to, signed with the anchor key and sequenced with them.
    """
    previous = checkpoints()
    highest = max((entry.get("seq") or 0) for entry in previous) if previous else 0
    entry = {
        "db": database_id(),
        "seq": highest + 1,
        "kind": kind,
        "at": datetime.now(timezone.utc).isoformat(),
    }
    entry.update(payload)
    publish_public_key()
    _store().append(_seal(entry))
    return entry


def transitions(kind: str | None = None) -> list[dict]:
    """State changes recorded in the anchor, read back from the store itself."""
    entries = [entry for entry in checkpoints() if entry.get("kind") and entry.get("db") == database_id()]
    if kind:
        entries = [entry for entry in entries if entry.get("kind") == kind]
    return entries


def verify_transitions() -> tuple[bool, str]:
    """Every transition must carry a signature this process can reproduce."""
    try:
        entries = transitions()
    except AnchorUnavailable as exc:
        return False, f"the anchor is unavailable: {exc}"
    for entry in entries:
        if not entry.get("sig"):
            return False, "a transition carries no signature"
        signed, why = verify_entry(entry)
        if not signed:
            return False, f"a transition signature does not verify: {why}"
        if entry.get("kind") == "key_rotation" and entry.get("old_key_id") != entry.get("sig_key_id"):
            return False, "a rotation must be signed by the key it replaces"
    return True, f"{len(entries)} anchor transitions verified"


def rebuilds() -> set:
    """Heads that a recorded rebuild replaced.

    A rebuild re-seals rows, so every hash after the first changed row is
    different. The older checkpoints are kept, and this is what tells a reader
    that they were superseded on purpose rather than rewritten quietly.
    """
    heads = set()
    for kind in ("chain_rebuild", "chain_rebuild_done"):
        for entry in transitions(kind):
            heads.add((entry.get("old_last_id"), entry.get("old_last_hash")))
    return heads


def verify_against_anchor() -> tuple[bool, str]:
    """Check the chain against every anchor entry.

    A missing row, an edited row, a reordered row or a deleted tail all show up
    here as a mismatch with a head that was recorded when it was correct. A head
    that a signed rebuild record replaced is the one exception, and it has to be
    explained by that record.
    """
    try:
        everything = checkpoints()
    except AnchorUnavailable as exc:
        # An anchor that cannot be read cannot vouch for anything.
        return False, f"the anchor is unavailable: {exc}"
    # Transitions share the store; only checkpoints carry a chain head.
    entries = [entry for entry in everything if entry.get("db") == database_id() and not entry.get("kind")]
    if not entries:
        return True, "no anchor checkpoints yet"

    for entry in entries:
        if not entry.get("sig"):
            return False, "a checkpoint carries no signature"
        signed, why = verify_entry(entry)
        if not signed:
            return False, f"a checkpoint signature does not verify: {why}"

    previous_count = -1
    for entry in entries:
        count = entry.get("count") or 0
        if count < previous_count:
            return False, "the anchor entries are out of order, which is a replayed checkpoint"
        previous_count = count

    replaced = rebuilds()
    with connect() as c:
        rows = {row["id"]: row["row_hash"] for row in c.execute("SELECT id, row_hash FROM audit_log")}
        count = len(rows)

    for entry in entries:
        last_id = entry.get("last_id") or 0
        last_hash = entry.get("last_hash")
        recorded_count = entry.get("count") or 0
        if count < recorded_count:
            return False, f"the log has {count} rows but the anchor recorded {recorded_count} (tail deleted)"
        if last_id and last_id not in rows:
            return False, f"the anchor names row {last_id} and it is missing"
        if last_id and rows.get(last_id) != last_hash:
            if (last_id, last_hash) in replaced:
                continue
            return False, f"row {last_id} no longer hashes to the value the anchor recorded"
    return True, f"{len(entries)} anchor checkpoints match"
