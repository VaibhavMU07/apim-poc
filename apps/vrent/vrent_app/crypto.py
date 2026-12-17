"""Vrent envelope encryption. AES-256-GCM data encryption; Managed HSM RSA-OAEP-256 KEK wrapping."""
import os, base64, hashlib, hmac, json, secrets
from functools import lru_cache
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _unb64(value: str) -> bytes:
    return base64.b64decode(value, validate=True)


class CryptoService:
    def __init__(self):
        self.hsm_url = os.getenv("MANAGED_HSM_URL", "").rstrip("/")
        self.key_name = os.getenv("MANAGED_HSM_KEY_NAME", "")
        self.local_mode = os.getenv("LOCAL_DEV_CRYPTO", "false").lower() == "true"
        self.credential = self.key_client = None
        if self.local_mode:
            raw = os.getenv("LOCAL_DEV_WRAP_KEY", "")
            if not raw:
                raise RuntimeError("LOCAL_DEV_CRYPTO=true requires LOCAL_DEV_WRAP_KEY (base64 32 bytes)")
            self.local_key = _unb64(raw)
            if len(self.local_key) != 32:
                raise RuntimeError("LOCAL_DEV_WRAP_KEY must decode to 32 bytes")
        else:
            if not self.hsm_url or not self.key_name:
                raise RuntimeError("MANAGED_HSM_URL and MANAGED_HSM_KEY_NAME are required")
            from azure.identity import ClientSecretCredential, DefaultAzureCredential
            tenant, client, secret = (os.getenv("AZURE_TENANT_ID"), os.getenv("AZURE_CLIENT_ID"), os.getenv("AZURE_CLIENT_SECRET"))
            if tenant and client and secret:
                self.credential = ClientSecretCredential(tenant, client, secret)
            else:
                # Databricks App's Azure/workload identity may be used if configured for this resource.
                self.credential = DefaultAzureCredential(exclude_interactive_browser_credential=True)
            from azure.keyvault.keys import KeyClient
            self.key_client = KeyClient(vault_url=self.hsm_url, credential=self.credential)

    def _wrap(self, dek):
        if self.local_mode:
            nonce = secrets.token_bytes(12)
            return _b64(AESGCM(self.local_key).encrypt(nonce, dek, None)), _b64(nonce), "LOCAL-DEV-ONLY"
        from azure.keyvault.keys.crypto import CryptographyClient, KeyWrapAlgorithm
        key = self.key_client.get_key(self.key_name)
        result = CryptographyClient(key, self.credential).wrap_key(KeyWrapAlgorithm.rsa_oaep_256, dek)
        return _b64(result.encrypted_key), "", result.key_id

    def _unwrap(self, wrapped_dek, dek_nonce, key_id):
        wrapped = _unb64(wrapped_dek)
        if key_id == "LOCAL-DEV-ONLY":
            return AESGCM(self.local_key).decrypt(_unb64(dek_nonce), wrapped, None)
        from azure.keyvault.keys.crypto import CryptographyClient, KeyWrapAlgorithm
        parts = key_id.rstrip("/").split("/")
        version = parts[-1] if len(parts) >= 2 else None
        key = self.key_client.get_key(self.key_name, version=version)
        return CryptographyClient(key, self.credential).unwrap_key(KeyWrapAlgorithm.rsa_oaep_256, wrapped).key

    def fingerprint(self, value, vendor_id):
        key = os.getenv("FINGERPRINT_HMAC_KEY", "")
        if not key:
            if not self.local_mode:
                raise RuntimeError("FINGERPRINT_HMAC_KEY must be configured in Azure mode")
            key = os.getenv("FLASK_SECRET", "local-only-change-me")
        msg = f"{vendor_id}:{value}".encode()
        return hmac.new(key.encode(), msg, hashlib.sha256).hexdigest()

    def encrypt_value(self, value, token):
        dek = secrets.token_bytes(32)
        nonce = secrets.token_bytes(12)
        ciphertext = AESGCM(dek).encrypt(nonce, str(value).encode(), token.encode())
        wrapped, dek_nonce, key_id = self._wrap(dek)
        return {"ciphertext": _b64(ciphertext), "nonce": _b64(nonce), "wrapped_dek": wrapped,
                "dek_nonce": dek_nonce, "key_id": key_id, "encryption_algorithm": "AES-256-GCM+RSA-OAEP-256"}

    def decrypt_value(self, record):
        dek = self._unwrap(record["wrapped_dek"], record.get("dek_nonce", ""), record["key_id"])
        return AESGCM(dek).decrypt(_unb64(record["nonce"]), _unb64(record["ciphertext"]), record["token"].encode()).decode()

    def encrypt_profile(self, profile):
        token = profile.get("token") or secrets.token_hex(16)
        encrypted = self.encrypt_value(json.dumps(profile, separators=(",", ":")), token)
        return {"encrypted_profile": encrypted["ciphertext"], "profile_nonce": encrypted["nonce"],
                "wrapped_dek": encrypted["wrapped_dek"], "dek_nonce": encrypted["dek_nonce"],
                "key_id": encrypted["key_id"], "encryption_algorithm": encrypted["encryption_algorithm"]}

    def decrypt_profile(self, record):
        plain = self.decrypt_value({"token": record["token"], "ciphertext": record["encrypted_profile"],
                                    "nonce": record["profile_nonce"], "wrapped_dek": record["wrapped_dek"],
                                    "dek_nonce": record["dek_nonce"], "key_id": record["key_id"]})
        return json.loads(plain)


_service = None

def _svc():
    global _service
    if _service is None:
        _service = CryptoService()
    return _service

def fingerprint(value, vendor_id): return _svc().fingerprint(value, vendor_id)
def encrypt_value(value, token): return _svc().encrypt_value(value, token)
def decrypt_value(record): return _svc().decrypt_value(record)
def encrypt_profile(profile): return _svc().encrypt_profile(profile)
def decrypt_profile(record): return _svc().decrypt_profile(record)
