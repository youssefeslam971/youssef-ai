"""The sealed form of a sensitive audit detail.

`enc:v1:<key_id>:<nonce>:<ciphertext>` — an AEAD seal whose associated data binds
the record to its row and to this database, so a ciphertext cannot be moved to
another row or another database without failing to open.
"""

import base64
import os

from . import keyvault

PREFIX = "enc:v1:"


def is_sealed(value) -> bool:
    return isinstance(value, str) and value.startswith(PREFIX)


def seal(plaintext: str, aad: bytes) -> str:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    key_id, dek = keyvault.create_key()
    nonce = os.urandom(12)
    sealed = AESGCM(dek).encrypt(nonce, plaintext.encode("utf-8"), aad)
    return f"{PREFIX}{key_id}:{base64.urlsafe_b64encode(nonce).decode()}:{base64.urlsafe_b64encode(sealed).decode()}"


def open_sealed(value: str, aad: bytes) -> str:
    """Return the plaintext, or raise KeyDestroyed when the key is gone."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    if not is_sealed(value):
        return value
    body = value[len(PREFIX):]
    key_id, nonce_b64, cipher_b64 = body.split(":", 2)
    dek = keyvault.unwrap_key(key_id)  # raises KeyDestroyed after a redaction
    nonce = base64.urlsafe_b64decode(nonce_b64)
    sealed = base64.urlsafe_b64decode(cipher_b64)
    try:
        return AESGCM(dek).decrypt(nonce, sealed, aad).decode("utf-8")
    except Exception:  # noqa: BLE001
        raise keyvault.KeyError_("the sealed value could not be opened") from None


def key_id_of(value: str) -> str | None:
    if not is_sealed(value):
        return None
    return value[len(PREFIX):].split(":", 1)[0]
