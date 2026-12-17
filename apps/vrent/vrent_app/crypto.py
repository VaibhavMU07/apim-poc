
"""Vrent envelope encryption.

Data encryption: AES-256-GCM.
Key encryption: Azure Managed HSM RSA-OAEP-256.
No local plaintext or SQLite encryption fallback.
"""

import os
import json
import base64
import hashlib
import hmac
import secrets

from functools import lru_cache

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def _b64encode(value):
    return base64.b64encode(value).decode("ascii")


def _b64decode(value):
    return base64.b64decode(value)


@lru_cache(maxsize=1)
def _credential():
    from azure.identity import ClientSecretCredential

    tenant_id = os.environ["AZURE_TENANT_ID"]
    client_id = os.environ["AZURE_CLIENT_ID"]
    client_secret = os.environ["AZURE_CLIENT_SECRET"]

    return ClientSecretCredential(
        tenant_id=tenant_id,
        client_id=client_id,
        client_secret=client_secret,
    )


@lru_cache(maxsize=1)
def _key_client():
    from azure.keyvault.keys import KeyClient

    hsm_url = os.environ["MANAGED_HSM_URL"]

    return KeyClient(
        vault_url=hsm_url,
        credential=_credential(),
    )


def _key_name():
    name = os.getenv(
        "MANAGED_HSM_KEY_NAME",
        "vrent-dek-rsa-key",
    ).strip()

    if not name:
        raise RuntimeError("MANAGED_HSM_KEY_NAME is not configured")

    return name


def _get_key():
    return _key_client().get_key(_key_name())


def _wrap_dek(dek):
    from azure.keyvault.keys.crypto import (
        CryptographyClient,
        KeyWrapAlgorithm,
    )

    key = _get_key()
    client = CryptographyClient(key, _credential())

    result = client.wrap_key(
        KeyWrapAlgorithm.rsa_oaep_256,
        dek,
    )

    return {
        "wrapped_dek": _b64encode(result.encrypted_key),
        "key_id": key.id,
        "encryption_algorithm": "AES-256-GCM+RSA-OAEP-256",
    }


def _unwrap_dek(wrapped_dek, key_id):
    from azure.keyvault.keys.crypto import (
        CryptographyClient,
        KeyWrapAlgorithm,
    )

    if not key_id:
        raise ValueError("HSM key ID is missing")

    client = CryptographyClient(
        key_id,
        _credential(),
    )

    result = client.unwrap_key(
        KeyWrapAlgorithm.rsa_oaep_256,
        _b64decode(wrapped_dek),
    )

    return result.key


def encrypt_value(value, token):
    """Encrypt one value using a fresh DEK protected by Managed HSM."""

    if value is None:
        raise ValueError("Cannot encrypt a null value")

    if not token:
        raise ValueError("Token is required for encryption")

    dek = secrets.token_bytes(32)
    nonce = secrets.token_bytes(12)
    dek_nonce = secrets.token_bytes(12)

    aad = str(token).encode("utf-8")
    plaintext = str(value).encode("utf-8")

    ciphertext = AESGCM(dek).encrypt(
        nonce,
        plaintext,
        aad,
    )

    wrapped = _wrap_dek(dek)

    return {
        "ciphertext": _b64encode(ciphertext),
        "nonce": _b64encode(nonce),
        **wrapped,
        "dek_nonce": _b64encode(dek_nonce),
    }


def decrypt_value(record):
    """Decrypt a vault record using the original HSM key version."""

    token = record.get("token")
    ciphertext = record.get("ciphertext")
    nonce = record.get("nonce")
    wrapped_dek = record.get("wrapped_dek")
    key_id = record.get("key_id")

    if not all((token, ciphertext, nonce, wrapped_dek, key_id)):
        raise ValueError("Encrypted record is incomplete")

    dek = _unwrap_dek(
        wrapped_dek,
        key_id,
    )

    plaintext = AESGCM(dek).decrypt(
        _b64decode(nonce),
        _b64decode(ciphertext),
        str(token).encode("utf-8"),
    )

    return plaintext.decode("utf-8")


def encrypt_profile(profile):
    """Encrypt a customer profile as one authenticated JSON payload."""

    if not isinstance(profile, dict):
        raise TypeError("Customer profile must be a dictionary")

    token = profile.get("token")

    if not token:
        raise ValueError("Customer profile token is required")

    serialized = json.dumps(
        profile,
        separators=(",", ":"),
        ensure_ascii=False,
    )

    encrypted = encrypt_value(serialized, token)

    return {
        "encrypted_profile": encrypted["ciphertext"],
        "profile_nonce": encrypted["nonce"],
        "wrapped_dek": encrypted["wrapped_dek"],
        "dek_nonce": encrypted["dek_nonce"],
        "key_id": encrypted["key_id"],
        "encryption_algorithm": encrypted["encryption_algorithm"],
    }


def decrypt_profile(record):
    """Decrypt a customer profile record."""

    encrypted_record = {
        "token": record.get("token"),
        "ciphertext": record.get("encrypted_profile"),
        "nonce": record.get("profile_nonce"),
        "wrapped_dek": record.get("wrapped_dek"),
        "dek_nonce": record.get("dek_nonce"),
        "key_id": record.get("key_id"),
    }

    plaintext = decrypt_value(encrypted_record)
    profile = json.loads(plaintext)

    if not isinstance(profile, dict):
        raise ValueError("Decrypted customer profile is invalid")

    return profile


def fingerprint(value, vendor_id):
    """Create a deterministic vendor-scoped HMAC fingerprint."""

    secret = os.environ.get("FINGERPRINT_HMAC_KEY", "")

    if not secret:
        raise RuntimeError("FINGERPRINT_HMAC_KEY is not configured")

    message = (
        str(vendor_id) + ":" + str(value)
    ).encode("utf-8")

    return hmac.new(
        secret.encode("utf-8"),
        message,
        hashlib.sha256,
    ).hexdigest()
