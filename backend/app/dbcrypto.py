"""Enkripsi at-rest untuk kolom sensitif di basis data (AES-256-GCM).

Dipakai sebagai tipe kolom SQLAlchemy: nilai dienkripsi saat ditulis ke MySQL dan
didekripsi saat dibaca. Dengan begitu isi tabel (mis. `messages.ciphertext`) yang
terlihat langsung di MySQL/phpMyAdmin hanya berupa string acak `enc1:...`.
"""
import base64
import hashlib
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from sqlalchemy import Text
from sqlalchemy.types import TypeDecorator

from app.config import settings

PREFIX = "enc1:"


def _key() -> bytes:
    if settings.db_encryption_key:
        raw = settings.db_encryption_key.encode()
        try:
            decoded = base64.b64decode(raw, validate=True)
            if len(decoded) == 32:
                return decoded
        except Exception:
            pass
        return hashlib.sha256(raw).digest()
    return HKDF(
        algorithm=hashes.SHA256(), length=32, salt=None, info=b"cryptalk:db-at-rest"
    ).derive(settings.secret_key.encode())


_aesgcm = AESGCM(_key())


def encrypt_value(value: str) -> str:
    nonce = os.urandom(12)
    sealed = _aesgcm.encrypt(nonce, value.encode("utf-8"), b"cryptalk-db")
    return PREFIX + base64.b64encode(nonce + sealed).decode()


def decrypt_value(value: str) -> str:
    if not value.startswith(PREFIX):  # data lama yang belum terenkripsi
        return value
    raw = base64.b64decode(value[len(PREFIX):])
    return _aesgcm.decrypt(raw[:12], raw[12:], b"cryptalk-db").decode("utf-8")


class EncryptedText(TypeDecorator):
    impl = Text
    cache_ok = True

    def process_bind_param(self, value, dialect):
        return None if value is None else encrypt_value(value)

    def process_result_value(self, value, dialect):
        return None if value is None else decrypt_value(value)
