from datetime import datetime, timedelta, timezone
from jose import jwt, JWTError
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, InvalidHash
from app.config import settings

ALGORITHM = "HS256"
password_hasher = PasswordHasher()

# scope token:
#   "mfa"  -> password benar, tetapi dongle/biometrik belum diverifikasi (hanya boleh ke /auth/webauthn/*)
#   "full" -> password + dongle/biometrik terverifikasi (boleh memakai seluruh aplikasi)
SCOPE_MFA = "mfa"
SCOPE_FULL = "full"
SCOPE_FACE = "face"  # password + dongle OK, tinggal verifikasi wajah (hanya boleh ke /auth/face/*)

def hash_password(password: str) -> str:
    return password_hasher.hash(password)

def verify_password(password: str, password_hash: str) -> bool:
    try:
        return password_hasher.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHash):
        return False

def create_access_token(subject: str, scope: str = SCOPE_FULL) -> str:
    minutes = settings.mfa_token_expire_minutes if scope in (SCOPE_MFA, SCOPE_FACE) else settings.access_token_expire_minutes
    expires = datetime.now(timezone.utc) + timedelta(minutes=minutes)
    payload = {"sub": subject, "exp": expires, "scope": scope}
    return jwt.encode(payload, settings.secret_key, algorithm=ALGORITHM)

def decode_token(token: str) -> dict | None:
    try:
        return jwt.decode(token, settings.secret_key, algorithms=[ALGORITHM])
    except JWTError:
        return None

def decode_access_token(token: str) -> str | None:
    """Hanya menerima token scope penuh (sudah lolos dongle)."""
    payload = decode_token(token)
    if payload is None or payload.get("scope") != SCOPE_FULL:
        return None
    return payload.get("sub")
