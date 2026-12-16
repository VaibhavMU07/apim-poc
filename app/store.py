
import os
import hmac
import hashlib
import re

from databricks import sql
from databricks.sdk.core import Config, oauth_service_principal

from app.crypto_service import CryptoService


# Databricks Delta table
TABLE = os.getenv(
    "DATABRICKS_TABLE",
    "adb_employee_poc.employee_security.peoplecore_users"
)


class PeopleStore:

    def __init__(self):

        self.email_key = os.environ["EMAIL_LOOKUP_KEY"].encode("utf-8")

        if len(self.email_key) < 32:
            raise RuntimeError(
                "EMAIL_LOOKUP_KEY must contain at least 32 bytes"
            )

        self.crypto = CryptoService()

    # --------------------------------------------------
    # EMAIL VALIDATION
    # --------------------------------------------------

    @staticmethod
    def valid_email(email):

        return bool(
            re.fullmatch(
                r"[^@\s]+@[^@\s]+\.[^@\s]+",
                email or ""
            )
        )

    # --------------------------------------------------
    # EMAIL LOOKUP HASH
    # --------------------------------------------------

    def _email_hash(self, email):

        normalized_email = email.strip().lower().encode("utf-8")

        return hmac.new(
            self.email_key,
            normalized_email,
            hashlib.sha256
        ).hexdigest()

    # --------------------------------------------------
    # DATABRICKS CONNECTION - OAUTH M2M
    # --------------------------------------------------

    def _connect(self):

        # Remove Azure service-principal credentials that
        # conflict with Databricks OAuth M2M authentication.
        os.environ.pop("ARM_CLIENT_ID", None)
        os.environ.pop("ARM_CLIENT_SECRET", None)
        os.environ.pop("ARM_TENANT_ID", None)

        hostname = os.environ["DATABRICKS_SERVER_HOSTNAME"]
        http_path = os.environ["DATABRICKS_HTTP_PATH"]

        client_id = os.environ["DATABRICKS_CLIENT_ID"]
        client_secret = os.environ["DATABRICKS_CLIENT_SECRET"]

        config = Config(
            host=f"https://{hostname}",
            client_id=client_id,
            client_secret=client_secret,
        )

        return sql.connect(
            server_hostname=hostname,
            http_path=http_path,
            credentials_provider=lambda: oauth_service_principal(config),
        )

    # --------------------------------------------------
    # GENERIC QUERY
    # --------------------------------------------------

    def _one(self, query, params=()):

        with self._connect() as connection:

            with connection.cursor() as cursor:

                cursor.execute(query, params)

                return cursor.fetchone()

    # --------------------------------------------------
    # CHECK EXISTING EMAIL
    # --------------------------------------------------

    def email_exists(self, email):

        email_lookup = self._email_hash(email)

        row = self._one(
            f"""
            SELECT user_id
            FROM {TABLE}
            WHERE email_lookup = ?
            LIMIT 1
            """,
            (email_lookup,)
        )

        return row is not None

    # --------------------------------------------------
    # CREATE CUSTOMER
    # --------------------------------------------------

    def create_user(self, user_id, profile, password_hash):

        # Encrypt customer profile and wrap its DEK.
        encrypted = self.crypto.encrypt_profile(profile)

        email_lookup = self._email_hash(profile["email"])

        with self._connect() as connection:

            with connection.cursor() as cursor:

                cursor.execute(
                    f"""
                    INSERT INTO {TABLE}
                    (
                        user_id,
                        email_lookup,
                        password_hash,
                        encrypted_profile,
                        profile_nonce,
                        wrapped_dek,
                        dek_nonce,
                        key_id,
                        encryption_algorithm,
                        created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, current_timestamp())
                    """,
                    (
                        user_id,
                        email_lookup,
                        password_hash,
                        encrypted["encrypted_profile"],
                        encrypted["profile_nonce"],
                        encrypted["wrapped_dek"],
                        encrypted["dek_nonce"],
                        encrypted["key_id"],
                        encrypted["encryption_algorithm"],
                    )
                )

    # --------------------------------------------------
    # GET LOGIN RECORD
    # --------------------------------------------------

    def get_login_record(self, email):

        email_lookup = self._email_hash(email)

        row = self._one(
            f"""
            SELECT user_id, password_hash
            FROM {TABLE}
            WHERE email_lookup = ?
            LIMIT 1
            """,
            (email_lookup,)
        )

        if not row:
            return None

        return {
            "user_id": row[0],
            "password_hash": row[1],
        }

    # --------------------------------------------------
    # UPDATE PASSWORD HASH
    # --------------------------------------------------

    def update_password_hash(self, user_id, value):

        with self._connect() as connection:

            with connection.cursor() as cursor:

                cursor.execute(
                    f"""
                    UPDATE {TABLE}
                    SET password_hash = ?
                    WHERE user_id = ?
                    """,
                    (value, user_id)
                )

    # --------------------------------------------------
    # GET AND DECRYPT CUSTOMER PROFILE
    # --------------------------------------------------

    def get_profile(self, user_id):

        row = self._one(
            f"""
            SELECT
                encrypted_profile,
                profile_nonce,
                wrapped_dek,
                dek_nonce,
                key_id
            FROM {TABLE}
            WHERE user_id = ?
            LIMIT 1
            """,
            (user_id,)
        )

        if not row:
            raise LookupError("Customer profile not found")

        record = {
            "encrypted_profile": row[0],
            "profile_nonce": row[1],
            "wrapped_dek": row[2],
            "dek_nonce": row[3],
            "key_id": row[4],
        }

        return self.crypto.decrypt_profile(record)

    # --------------------------------------------------
    # UPDATE CUSTOMER PROFILE
    # --------------------------------------------------

    def update_profile(self, user_id, profile):

        # Encrypt the updated profile with a newly generated DEK.
        encrypted = self.crypto.encrypt_profile(profile)

        with self._connect() as connection:

            with connection.cursor() as cursor:

                cursor.execute(
                    f"""
                    UPDATE {TABLE}
                    SET
                        encrypted_profile = ?,
                        profile_nonce = ?,
                        wrapped_dek = ?,
                        dek_nonce = ?,
                        key_id = ?,
                        encryption_algorithm = ?,
                        updated_at = current_timestamp()
                    WHERE user_id = ?
                    """,
                    (
                        encrypted["encrypted_profile"],
                        encrypted["profile_nonce"],
                        encrypted["wrapped_dek"],
                        encrypted["dek_nonce"],
                        encrypted["key_id"],
                        encrypted["encryption_algorithm"],
                        user_id,
                    )
                )

