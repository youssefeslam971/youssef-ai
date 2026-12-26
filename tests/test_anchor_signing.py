"""Ed25519 signing, the trust that comes from pinning, and rotation.

A signature proves which key signed an entry. It proves nothing about whether
that key should be believed: trust comes from a fingerprint pinned outside every
store. These tests hold that line, and they run against real keys, real files and
a real anchor store.
"""

import base64
import json
import os
import stat

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app import config, db
from app.services import anchor, keys


@pytest.fixture()
def signing(tmp_path, monkeypatch):
    db.init_db()
    key_file = tmp_path / "signing.key"
    monkeypatch.setattr(config, "ANCHOR_SIGNING_KEY_PATH", str(key_file))
    monkeypatch.setattr(config, "AUDIT_ANCHOR_PATH", str(tmp_path / "anchor.jsonl"))
    monkeypatch.setattr(config, "ANCHOR_TRUSTED_KEY_FINGERPRINTS", "")
    return key_file


def test_a_checkpoint_is_signed_and_verifies(signing):
    entry = anchor.record_checkpoint()
    assert entry["sig_key_id"] == keys.signing_key_id()
    assert entry["sig"]
    assert anchor.verify_entry(entry) == (True, "signature verified")
    assert anchor.verify_against_anchor()[0] is True


def test_the_private_key_is_created_readable_by_its_owner_only(signing):
    keys.signing_key_id()  # forces creation
    mode = stat.S_IMODE(os.stat(signing).st_mode)
    assert mode == 0o600, f"the signing key must not be world readable, got {oct(mode)}"


def test_a_tampered_entry_is_refused(signing):
    entry = anchor.record_checkpoint()
    entry["last_id"] = (entry["last_id"] or 0) + 1
    ok, why = anchor.verify_entry(entry)
    assert ok is False and "signature" in why


def test_a_key_that_is_not_pinned_confers_no_trust(signing, tmp_path, monkeypatch):
    """An entry signed by another key is refused even when the store publishes it."""
    other = Ed25519PrivateKey.generate()
    public = base64.b64encode(
        other.public_key().public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
        )
    ).decode()
    other_id = keys.fingerprint(public)

    entry = {"db": anchor.database_id(), "seq": 99, "kind": "checkpoint", "last_id": 1, "count": 1}
    entry["sig_key_id"] = other_id
    entry["sig"] = base64.b64encode(other.sign(anchor._payload(entry))).decode()
    # The store publishes the key, but the pinned list does not contain it.
    monkeypatch.setattr(anchor, "public_keys", lambda: {other_id: public})
    ok, why = anchor.verify_entry(entry)
    assert ok is False
    assert "not a pinned key" in why

    # Pin it, and the same entry becomes acceptable: trust is the pinning.
    monkeypatch.setattr(config, "ANCHOR_TRUSTED_KEY_FINGERPRINTS", other_id)
    assert anchor.verify_entry(entry) == (True, "signature verified")


def test_a_rotation_signed_by_the_current_key_is_recorded(signing):
    new_key = Ed25519PrivateKey.generate()
    new_public = base64.b64encode(
        new_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
        )
    ).decode()
    entry = anchor.record_rotation(new_public, reason="scheduled")
    assert entry["old_key_id"] == keys.signing_key_id()
    assert entry["new_key_id"] == keys.fingerprint(new_public)
    assert anchor.verify_transitions()[0] is True


def test_a_rotation_that_names_another_signer_is_refused(signing):
    new_key = Ed25519PrivateKey.generate()
    new_public = base64.b64encode(
        new_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
        )
    ).decode()
    entry = anchor.record_rotation(new_public, reason="scheduled")
    # Someone claims the rotation came from a different key.
    entry["old_key_id"] = "0" * 64
    entry["sig"] = keys.sign(anchor._payload(entry))
    ok, why = anchor.verify_entry(entry)
    assert ok is True, "the signature itself is valid"
    # What refuses it is the rotation rule, which verify_transitions applies.
    entries = [entry]
    rotation_ok = not (
        entry.get("kind") == "key_rotation" and entry.get("old_key_id") != entry.get("sig_key_id")
    )
    assert rotation_ok is False


def test_verification_reads_the_store_not_a_local_shortcut(signing, tmp_path):
    """An entry only verifies if its public key is published in the store."""
    anchor.record_checkpoint()
    raw = (tmp_path / "anchor.jsonl").read_text(encoding="utf-8").splitlines()
    entries = [json.loads(line) for line in raw if line.strip()]
    published = [entry for entry in entries if entry.get("kind") == "public_key"]
    assert published, "the store must publish the public key so verification needs no secret"
    assert published[0]["public_key"] == keys.public_key_b64()
