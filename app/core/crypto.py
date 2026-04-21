import base64
import hashlib
from cryptography.fernet import Fernet

class TemplateCrypto:
    def __init__(self, raw_key: str):
        key = base64.urlsafe_b64encode(hashlib.sha256(raw_key.encode()).digest())
        self.fernet = Fernet(key)

    def encrypt(self, data: bytes) -> bytes:
        return self.fernet.encrypt(data)

    def decrypt(self, data: bytes) -> bytes:
        return self.fernet.decrypt(data)