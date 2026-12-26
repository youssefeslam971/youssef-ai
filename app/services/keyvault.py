"""Keys for encrypted audit details, and how a key is destroyed.

Three things are kept apart on purpose:

* the **key-encryption key** (KEK) never touches the database: it comes from the
  environment in development and from a KMS or an OS keyring in production;
* a **wrapped data key** per record lives in its own store, not in the audit
  database;
* a **tombstone** in the audit database records that a key was destroyed, so a
  restored copy of the key store cannot bring it back.

Destroying a key is what redacts a record: the ciphertext stays, its hash stays,
and nothing can decrypt it any more.
"""

import base64
import hmac
import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from .. import config
from ..db import connect


class KeyError_(Exception):
    """Raised when a key cannot be used: missing, destroyed, or unwrappable."""


class KeyDestroyed(KeyError_):
    """The key for this record was destroyed, so the record cannot be read."""


# --------------------------------------------------------------------- KEKs
class EnvKek:
    """A KEK from the environment. Development and tests only."""

    name = "env"

    def __init__(self, raw: str | None = None):
        raw = raw if raw is not None else config.AUDIT_KEK
        if not raw:
            raise KeyError_("no AUDIT_KEK is configured")
        try:
            self.key = base64.urlsafe_b64decode(raw)
        except Exception as exc:  # noqa: BLE001
            raise KeyError_(f"AUDIT_KEK is not valid base64: {exc}") from None
        if len(self.key) != 32:
            raise KeyError_("AUDIT_KEK must be 32 bytes")

    def wrap(self, dek: bytes) -> str:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        nonce = os.urandom(12)
        sealed = AESGCM(self.key).encrypt(nonce, dek, b"dek")
        return "env:v1:" + base64.urlsafe_b64encode(nonce + sealed).decode()

    def unwrap(self, wrapped: str) -> bytes:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        scheme, _, body = wrapped.partition(":")
        if scheme != "env":
            raise KeyError_("this key was not wrapped with the environment key")
        _, _, body = body.partition(":")
        raw = base64.urlsafe_b64decode(body)
        nonce, sealed = raw[:12], raw[12:]
        try:
            return AESGCM(self.key).decrypt(nonce, sealed, b"dek")
        except Exception:  # noqa: BLE001
            raise KeyError_("the wrapped key could not be opened") from None


class AwsKmsKek:
    """A KEK held by AWS KMS. The key material never leaves the service."""

    name = "aws-kms"

    def __init__(self, key_id: str | None = None, client=None):
        self.key_id = key_id or config.AUDIT_KEK_KMS_KEY_ID
        if not self.key_id:
            raise KeyError_("no KMS key id is configured")
        self._client = client

    def client(self):
        if self._client is None:
            import boto3

            self._client = boto3.client("kms", endpoint_url=config.AUDIT_KEK_KMS_ENDPOINT or None)
        return self._client

    def wrap(self, dek: bytes) -> str:
        response = self.client().encrypt(KeyId=self.key_id, Plaintext=dek)
        return "kms:v1:" + base64.urlsafe_b64encode(response["CiphertextBlob"]).decode()

    def unwrap(self, wrapped: str) -> bytes:
        scheme, _, body = wrapped.partition(":")
        if scheme != "kms":
            raise KeyError_("this key was not wrapped by KMS")
        _, _, body = body.partition(":")
        response = self.client().decrypt(CiphertextBlob=base64.urlsafe_b64decode(body))
        return response["Plaintext"]


class KeyringKek:
    """A KEK held in the operating system's keyring. Local runs only."""

    name = "keyring"

    def __init__(self, service: str = "youssef-ai-audit"):
        self.service = service
        self.account = config.AUDIT_KEK_KEYRING_ACCOUNT or "kek"

    def _keyring(self):
        try:
            import keyring
        except ImportError as exc:  # pragma: no cover - depends on the machine
            raise KeyError_(f"the keyring backend is not available: {exc}") from None
        return keyring

    def wrap(self, dek: bytes) -> str:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        raw = self._keyring().get_password(self.service, self.account)
        if not raw:
            raise KeyError_("no key is stored in the keyring")
        key = base64.urlsafe_b64decode(raw)
        nonce = os.urandom(12)
        return "keyring:v1:" + base64.urlsafe_b64encode(nonce + AESGCM(key).encrypt(nonce, dek, b"dek")).decode()

    def unwrap(self, wrapped: str) -> bytes:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        scheme, _, body = wrapped.partition(":")
        if scheme != "keyring":
            raise KeyError_("this key was not wrapped with the keyring")
        _, _, body = body.partition(":")
        raw = self._keyring().get_password(self.service, self.account)
        if not raw:
            raise KeyError_("no key is stored in the keyring")
        data = base64.urlsafe_b64decode(body)
        try:
            return AESGCM(base64.urlsafe_b64decode(raw)).decrypt(data[:12], data[12:], b"dek")
        except Exception:  # noqa: BLE001
            raise KeyError_("the wrapped key could not be opened") from None


def kek():
    provider = (config.AUDIT_KEK_PROVIDER or "env").strip().lower()
    if provider == "aws-kms":
        return AwsKmsKek()
    if provider == "keyring":
        return KeyringKek()
    return EnvKek()


# ----------------------------------------------------------------- key store
def _key_db() -> Path:
    path = Path(config.AUDIT_KEY_DB_PATH)
    if not path.is_absolute():
        path = Path(__file__).resolve().parents[2] / path
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def _key_connect():
    conn = sqlite3.connect(_key_db())
    conn.row_factory = sqlite3.Row
    return conn


def init_key_store() -> None:
    with _key_connect() as c:
        c.execute(
            "CREATE TABLE IF NOT EXISTS keys ("
            "key_id TEXT PRIMARY KEY, wrapped TEXT NOT NULL, created_at TEXT NOT NULL, "
            "destroyed_at TEXT)"
        )
        # Only the owner of this file may read it.
        try:
            os.chmod(_key_db(), 0o600)
        except OSError:
            pass


def create_key() -> tuple[str, bytes]:
    """Make a fresh data key and store it wrapped."""
    import uuid

    init_key_store()
    key_id = uuid.uuid4().hex
    dek = os.urandom(32)
    wrapped = kek().wrap(dek)
    with _key_connect() as c:
        c.execute(
            "INSERT INTO keys(key_id, wrapped, created_at) VALUES (?, ?, ?)",
            (key_id, wrapped, datetime.now(timezone.utc).isoformat()),
        )
    return key_id, dek


def unwrap_key(key_id: str) -> bytes:
    """Return the data key, unless it has been destroyed."""
    if tombstone(key_id):
        raise KeyDestroyed("the key for this record was destroyed")
    with _key_connect() as c:
        row = c.execute("SELECT wrapped, destroyed_at FROM keys WHERE key_id=?", (key_id,)).fetchone()
    if row is None:
        raise KeyError_(f"no key is stored for {key_id}")
    if row["destroyed_at"]:
        raise KeyDestroyed("the key for this record was destroyed")
    return kek().unwrap(row["wrapped"])


def check_destroy_credential(credential: str | None) -> None:
    """Refuse early when this process cannot destroy keys at all.

    The check runs before an erasure writes its intent, so an unauthorized
    attempt leaves no half-started redaction behind.
    """
    expected = config.AUDIT_DESTROY_CREDENTIAL or ""
    if not expected:
        raise KeyError_(
            "destroying a key needs the destroy credential, and this process was not given one"
        )
    if not credential or not hmac.compare_digest(str(credential).encode(), expected.encode()):
        raise KeyError_("the destroy credential was not accepted")


def destroy_key(key_id: str, reason: str = "redaction", credential: str | None = None) -> bool:
    """Destroy a key for good.

    The wrapped value is overwritten and the row is marked, but that alone is not
    proof: a restored backup of this file would bring the value back. The
    tombstone in the audit database is what makes the erasure final, and the
    signed transition in the anchor is what proves it without trusting that
    database.

    Destruction needs its own credential. A process that serves traffic holds the
    KEK and can encrypt and decrypt, but it is not given the destroy credential,
    so it cannot erase a record even if it is asked to.
    """
    check_destroy_credential(credential)
    init_key_store()
    with _key_connect() as c:
        row = c.execute("SELECT key_id FROM keys WHERE key_id=?", (key_id,)).fetchone()
        if row is None:
            return False
        c.execute(
            "UPDATE keys SET wrapped='erased', destroyed_at=? WHERE key_id=?",
            (datetime.now(timezone.utc).isoformat(), key_id),
        )
    write_tombstone(key_id, reason)
    return True


# ---------------------------------------------------------------- tombstones
def write_tombstone(key_id: str, reason: str) -> None:
    with connect() as c:
        c.execute(
            "INSERT OR IGNORE INTO audit_key_tombstones(key_id, reason, at) VALUES (?, ?, ?)",
            (key_id, reason, datetime.now(timezone.utc).isoformat()),
        )


def tombstone(key_id: str) -> bool:
    with connect() as c:
        row = c.execute("SELECT key_id FROM audit_key_tombstones WHERE key_id=?", (key_id,)).fetchone()
    return row is not None


def tombstones() -> list[dict]:
    with connect() as c:
        rows = c.execute("SELECT * FROM audit_key_tombstones ORDER BY key_id").fetchall()
    return [dict(row) for row in rows]
