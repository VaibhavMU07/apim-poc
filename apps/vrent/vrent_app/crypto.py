import os, base64, hmac, hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import aes_key_wrap, aes_key_unwrap
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from .integrations import hsm_wrap_dek, hsm_unwrap_dek

def _dev_key(name, length=32):
    raw = os.getenv(name)
    if raw:
        key = base64.b64decode(raw)
        if len(key) != length:
            raise ValueError(f"{name} must decode to {length} bytes")
        return key
    # Lab-only stable key; production must use Managed HSM.
    seed = os.getenv("FLASK_SECRET", "local-vrent-lab-key").encode()
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=None,
                info=name.encode()).derive(seed)

def fingerprint(value, vendor_id):
    key = _dev_key("DEV_HMAC_KEY_BASE64")
    return hmac.new(key, (vendor_id + "|" + value).encode(), hashlib.sha256).hexdigest()

def encrypt_value(value, token):
    dek = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    ciphertext = AESGCM(dek).encrypt(nonce, value.encode(), token.encode())
    wrapped = hsm_wrap_dek(dek)
    return {"ciphertext": base64.b64encode(ciphertext).decode(),
            "nonce": base64.b64encode(nonce).decode(),
            "wrapped_dek": base64.b64encode(wrapped).decode(),
            "key_mode": "managed-hsm" if os.getenv("HSM_KEY_ID") else "dev-local-kek"}

def decrypt_value(record):
    wrapped = base64.b64decode(record["wrapped_dek"])
    dek = hsm_unwrap_dek(wrapped)
    plain = AESGCM(dek).decrypt(base64.b64decode(record["nonce"]),
                                base64.b64decode(record["ciphertext"]),
                                record["token"].encode())
    return plain.decode()
