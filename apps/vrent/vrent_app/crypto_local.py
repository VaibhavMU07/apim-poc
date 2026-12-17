import os, base64
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
def dev_kek():
    raw=os.getenv("DEV_KEK_BASE64")
    if raw:
        key=base64.b64decode(raw)
        if len(key)!=32: raise ValueError("DEV_KEK_BASE64 must be 32 bytes")
        return key
    seed=os.getenv("FLASK_SECRET","local-vrent-lab-key").encode()
    return HKDF(algorithm=hashes.SHA256(),length=32,salt=None,info=b"vrent-dev-kek").derive(seed)
