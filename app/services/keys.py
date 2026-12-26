"""Signing keys for the anchor, and what it means for a key to be trusted.

A checkpoint signed with a shared secret proves nothing once the secret is on the
same disk as the checkpoints. An Ed25519 signature proves the entry came from the
holder of one private key, and trust comes from a fingerprint that is pinned
outside every store: a key that appears in the store but is not pinned confers
nothing.

The private key is a file only the anchor user can read. The public key is
published into the store, so verification needs no secret and no network.
"""

import base64
import hashlib
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .. import config


class KeyUnavailable(Exception):
    """Raised when no usable signing key can be loaded."""


def key_path() -> Path:
    raw = getattr(config, "ANCHOR_SIGNING_KEY_PATH", "") or ""
    if raw:
        path = Path(raw)
    else:
        path = Path(str(config.DATABASE_PATH)).with_name("anchor_signing.key")
    if not path.is_absolute():
        path = Path(__file__).resolve().parents[2] / path
    return path


def _load_private() -> Ed25519PrivateKey:
    path = key_path()
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        key = Ed25519PrivateKey.generate()
        data = key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600)
        try:
            os.write(fd, data)
        finally:
            os.close(fd)
        return key
    data = path.read_bytes()
    if len(data) != 32:
        raise KeyUnavailable(f"the signing key at {path} is not a raw Ed25519 private key")
    return Ed25519PrivateKey.from_private_bytes(data)


def public_key_b64() -> str:
    raw = _load_private().public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return base64.b64encode(raw).decode()


def fingerprint(public_b64: str) -> str:
    """The identity of a key: SHA-256 over its raw public bytes."""
    return hashlib.sha256(base64.b64decode(public_b64)).hexdigest()


def signing_key_id() -> str:
    return fingerprint(public_key_b64())


def sign(payload: bytes) -> str:
    return base64.b64encode(_load_private().sign(payload)).decode()


def verify(public_b64: str, payload: bytes, signature_b64: str) -> bool:
    try:
        key = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_b64))
        key.verify(base64.b64decode(signature_b64), payload)
        return True
    except Exception:  # noqa: BLE001 - any failure is a failed verification
        return False


def pinned_fingerprints() -> set[str]:
    """The fingerprints this installation trusts.

    With nothing pinned, the local key is trusted so a fresh install works, and
    that default is exactly as strong as the machine's file permissions. A real
    deployment pins the fingerprints explicitly, including the copy kept on the
    destroy machine and the paper record.
    """
    raw = (getattr(config, "ANCHOR_TRUSTED_KEY_FINGERPRINTS", "") or "").strip()
    if raw:
        return {item.strip().lower() for item in raw.split(",") if item.strip()}
    return {signing_key_id()}


def is_trusted(key_id: str) -> bool:
    return (key_id or "").lower() in pinned_fingerprints()
