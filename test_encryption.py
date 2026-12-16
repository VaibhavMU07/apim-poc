
from dotenv import load_dotenv
import os

# Load environment variables before initializing CryptoService
load_dotenv()

print("LOCAL_DEV_CRYPTO:", os.getenv("LOCAL_DEV_CRYPTO"))
print("LOCAL_DEV_WRAP_KEY configured:", bool(os.getenv("LOCAL_DEV_WRAP_KEY")))

from app.crypto_service import CryptoService

crypto = CryptoService()

test_profile = {
    "name": "Test Customer",
    "email": "test@example.com",
    "phone": "9876543210",
    "address": "Chennai, India"
}

print("\nTesting profile encryption...")

encrypted = crypto.encrypt_profile(test_profile)

print("Algorithm:", encrypted["encryption_algorithm"])
print("Encrypted profile:", bool(encrypted["encrypted_profile"]))
print("Wrapped DEK:", bool(encrypted["wrapped_dek"]))

decrypted = crypto.decrypt_profile(encrypted)

assert decrypted == test_profile, "Decrypted profile does not match!"

print("\nSUCCESS: Encryption and decryption verified.")

