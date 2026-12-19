"""Authenticated encryption for small operational fields (AES-256-GCM).

Key: Worker secret EI_FIELD_ENCRYPTION_KEY (at least 32 characters), stretched with SHA-256 per purpose.
The associated data binds each ciphertext to its record, so values cannot be swapped between rows.
Format: v1.<base64 nonce>.<base64 ciphertext>
"""
from __future__ import annotations

import base64
import hashlib
import os

from workers import env as worker_env


class FieldEncryptionUnavailable(Exception):
    pass


def _key(purpose: str) -> bytes:
    secret = str(getattr(worker_env, "EI_FIELD_ENCRYPTION_KEY", "") or "")
    if len(secret) < 32:
        raise FieldEncryptionUnavailable("field encryption key not configured")
    return hashlib.sha256(f"exposure-intelligence:field:{purpose}:v1:{secret}".encode()).digest()


def encrypt_field(purpose: str, aad: str, plaintext: str) -> str:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    nonce = os.urandom(12)
    ciphertext = AESGCM(_key(purpose)).encrypt(nonce, plaintext.encode(), f"{purpose}:{aad}".encode())
    return "v1." + base64.b64encode(nonce).decode() + "." + base64.b64encode(ciphertext).decode()


def decrypt_field(purpose: str, aad: str, token: str) -> str:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    try:
        version, nonce_b64, ct_b64 = token.split(".")
        if version != "v1":
            raise ValueError
        return AESGCM(_key(purpose)).decrypt(
            base64.b64decode(nonce_b64), base64.b64decode(ct_b64), f"{purpose}:{aad}".encode()
        ).decode()
    except FieldEncryptionUnavailable:
        raise
    except Exception:
        raise FieldEncryptionUnavailable("stored value could not be decrypted") from None
