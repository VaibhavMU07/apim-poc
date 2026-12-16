
import os
import json
import base64
import secrets

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from azure.identity import ClientSecretCredential
from azure.keyvault.keys import KeyClient
from azure.keyvault.keys.crypto import (
    CryptographyClient,
    KeyWrapAlgorithm
)


class CryptoService:

    def __init__(self):
        self.hsm_url = os.getenv(
            "MANAGED_HSM_URL", ""
        ).rstrip("/")

        self.key_name = os.getenv(
            "MANAGED_HSM_KEY_NAME", ""
        )

        self.local_mode = (
            os.getenv("LOCAL_DEV_CRYPTO", "false").lower() == "true"
        )

        # Local development mode
        if self.local_mode:
            raw = os.getenv("LOCAL_DEV_WRAP_KEY", "")

            if not raw:
                raise RuntimeError(
                    "LOCAL_DEV_WRAP_KEY is missing"
                )

            self.local_key = base64.b64decode(
                raw, validate=True
            )

            if len(self.local_key) != 32:
                raise RuntimeError(
                    "LOCAL_DEV_WRAP_KEY must decode to exactly 32 bytes"
                )

            print("CryptoService: LOCAL DEVELOPMENT MODE enabled")

        # Azure Managed HSM mode
        elif self.hsm_url and self.key_name:

            tenant_id = os.environ["AZURE_TENANT_ID"]
            client_id = os.environ["AZURE_CLIENT_ID"]
            client_secret = os.environ["AZURE_CLIENT_SECRET"]

            self.credential = ClientSecretCredential(
                tenant_id=tenant_id,
                client_id=client_id,
                client_secret=client_secret
            )

            self.key_client = KeyClient(
                vault_url=self.hsm_url,
                credential=self.credential
            )

            print("CryptoService: MANAGED HSM mode enabled")

        else:
            raise RuntimeError(
                "Configure Managed HSM or set LOCAL_DEV_CRYPTO=true"
            )

    def _wrap(self, dek):

        if self.local_mode:
            nonce = secrets.token_bytes(12)

            wrapped = AESGCM(self.local_key).encrypt(
                nonce,
                dek,
                None
            )

            return (
                base64.b64encode(wrapped).decode("utf-8"),
                base64.b64encode(nonce).decode("utf-8"),
                "LOCAL-DEV-ONLY"
            )

        key = self.key_client.get_key(self.key_name)

        client = CryptographyClient(
            key,
            self.credential
        )

        result = client.wrap_key(
            KeyWrapAlgorithm.rsa_oaep_256,
            dek
        )

        return (
            base64.b64encode(
                result.encrypted_key
            ).decode("utf-8"),
            "",
            result.key_id
        )

    def _unwrap(self, wrapped_dek, dek_nonce, key_id):

        wrapped = base64.b64decode(wrapped_dek)

        if key_id == "LOCAL-DEV-ONLY":

            nonce = base64.b64decode(dek_nonce)

            return AESGCM(self.local_key).decrypt(
                nonce,
                wrapped,
                None
            )

        # Recover the exact HSM key version used for wrapping.
        key_version = key_id.rstrip("/").split("/")[-1]

        key = self.key_client.get_key(
            self.key_name,
            version=key_version
        )

        client = CryptographyClient(
            key,
            self.credential
        )

        result = client.unwrap_key(
            KeyWrapAlgorithm.rsa_oaep_256,
            wrapped
        )

        return result.key

    def encrypt_profile(self, profile):

        # Generate a unique 256-bit DEK.
        dek = secrets.token_bytes(32)

        # Generate a 12-byte AES-GCM nonce.
        nonce = secrets.token_bytes(12)

        plaintext = json.dumps(profile).encode("utf-8")

        ciphertext = AESGCM(dek).encrypt(
            nonce,
            plaintext,
            None
        )

        wrapped, dek_nonce, key_id = self._wrap(dek)

        return {
            "encrypted_profile": base64.b64encode(
                ciphertext
            ).decode("utf-8"),

            "profile_nonce": base64.b64encode(
                nonce
            ).decode("utf-8"),

            "wrapped_dek": wrapped,
            "dek_nonce": dek_nonce,
            "key_id": key_id,
            "encryption_algorithm": "AES-256-GCM"
        }

    def decrypt_profile(self, record):

        dek = self._unwrap(
            record["wrapped_dek"],
            record["dek_nonce"],
            record["key_id"]
        )

        ciphertext = base64.b64decode(
            record["encrypted_profile"]
        )

        nonce = base64.b64decode(
            record["profile_nonce"]
        )

        plaintext = AESGCM(dek).decrypt(
            nonce,
            ciphertext,
            None
        )

        return json.loads(
            plaintext.decode("utf-8")
        )
