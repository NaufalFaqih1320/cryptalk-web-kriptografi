import base64
import json
import math
import time
from datetime import datetime, timezone
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy.orm import Session
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers.structs import (
    AuthenticatorAttachment,
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from app.audit import record_audit
from app.config import settings
from app.database import get_db
from app.dependencies import bearer_scheme, get_current_user, _user_from_credentials
from app.models import User, WebAuthnCredential, USBToken
from app.schemas import FaceDescriptor, LoginRequest, LoginResponse, RegisterRequest, UserResponse
from app.security import (
    SCOPE_FACE,
    SCOPE_FULL,
    SCOPE_MFA,
    create_access_token,
    hash_password,
    verify_password,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])

# Challenge WebAuthn sekali pakai (disimpan di memori proses; cukup untuk satu instance).
_challenges: dict[tuple[int, str], tuple[bytes, float]] = {}
_usb_heartbeats: dict[int, float] = {}
CHALLENGE_TTL = 300


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64u(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def _store_challenge(user_id: int, purpose: str, challenge: bytes):
    now = time.time()
    for key in [k for k, (_, exp) in _challenges.items() if exp < now]:
        _challenges.pop(key, None)
    _challenges[(user_id, purpose)] = (challenge, now + CHALLENGE_TTL)


def _pop_challenge(user_id: int, purpose: str) -> bytes:
    item = _challenges.pop((user_id, purpose), None)
    if item is None or item[1] < time.time():
        raise HTTPException(status_code=400, detail="Challenge kedaluwarsa, ulangi dari awal")
    return item[0]


def _attachment_pref() -> AuthenticatorAttachment | None:
    return {
        "cross-platform": AuthenticatorAttachment.CROSS_PLATFORM,
        "platform": AuthenticatorAttachment.PLATFORM,
    }.get(settings.webauthn_attachment)


def _check_attachment(credential: dict):
    """Bila dikonfigurasi wajib dongle USB, tolak kredensial dari sensor bawaan perangkat."""
    wanted = settings.webauthn_attachment
    if wanted in ("cross-platform", "platform"):
        got = credential.get("authenticatorAttachment")
        if got != wanted:
            raise HTTPException(
                status_code=403,
                detail="Perangkat ini bukan dongle yang diwajibkan (butuh security key USB)"
                if wanted == "cross-platform"
                else "Perangkat ini bukan autentikator bawaan yang diwajibkan",
            )


def _mfa_user(credentials, db: Session, allow_full: bool = False) -> tuple[User, str]:
    scopes = (SCOPE_MFA, SCOPE_FULL) if allow_full else (SCOPE_MFA,)
    return _user_from_credentials(credentials, db, scopes)


def _after_dongle(user: User) -> LoginResponse:
    """USB valid: pengguna memilih Face Recognition atau Windows Hello."""
    return LoginResponse(
        step="biometric_choice",
        token=create_access_token(str(user.id), SCOPE_FACE),
    )


@router.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, db: Session = Depends(get_db)):
    existing = db.query(User).filter(
        (User.username == payload.username) | (User.email == payload.email)
    ).first()
    if existing:
        raise HTTPException(status_code=409, detail="Username atau email sudah digunakan")
    user = User(
        username=payload.username,
        email=str(payload.email),
        password_hash=hash_password(payload.password),  # Argon2id
        public_key=payload.public_key,
    )
    db.add(user)
    db.flush()
    record_audit(db, user.id, "USER_REGISTERED", f"username={user.username}")
    db.commit()
    db.refresh(user)
    return user


@router.post("/login", response_model=LoginResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    """Langkah 1: verifikasi password."""

    user = db.query(User).filter(User.username == payload.username).first()

    if user is None or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Username atau password salah")

    if not user.is_active:
        raise HTTPException(status_code=403, detail="Akun tidak aktif")

    # Bypass USB khusus akun penerima untuk mode development
    if (
        settings.app_env.lower() == "development"
        and user.username in settings.dev_usb_bypass_username_list
    ):
        record_audit(
            db,
            user.id,
            "USER_LOGIN_DEV_BYPASS",
            "login tanpa USB untuk akun demo penerima"
        )
        db.commit()

        return LoginResponse(
            step="done",
            token=create_access_token(str(user.id), SCOPE_FULL),
        )

    if not settings.require_dongle:
        record_audit(
            db,
            user.id,
            "USER_LOGIN_PASSWORD_OK",
            "dongle dinonaktifkan (mode pengembangan)"
        )
        db.commit()
        return _after_dongle(user)

    has_usb = db.query(USBToken).filter_by(user_id=user.id).count() > 0

    record_audit(
        db,
        user.id,
        "USER_LOGIN_PASSWORD_OK",
        "menunggu verifikasi USB token"
    )
    db.commit()

    return LoginResponse(
        step="usb_verify" if has_usb else "usb_enroll",
        token=create_access_token(str(user.id), SCOPE_MFA),
    )


@router.get("/me", response_model=UserResponse)
def me(current_user: User = Depends(get_current_user)):
    return current_user


# ------------------------- WebAuthn: pendaftaran dongle ------------------------- #

@router.post("/webauthn/register/options")
def webauthn_register_options(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
):
    user, scope = _mfa_user(credentials, db, allow_full=True)
    existing = db.query(WebAuthnCredential).filter_by(user_id=user.id).all()
    if existing and scope != SCOPE_FULL:
        raise HTTPException(status_code=403, detail="Dongle sudah terdaftar, gunakan verifikasi dongle")
    options = generate_registration_options(
        rp_id=settings.webauthn_rp_id,
        rp_name=settings.webauthn_rp_name,
        user_id=str(user.id).encode(),
        user_name=user.username,
        exclude_credentials=[
            PublicKeyCredentialDescriptor(id=_unb64u(c.credential_id)) for c in existing
        ],
        authenticator_selection=AuthenticatorSelectionCriteria(
            authenticator_attachment=_attachment_pref(),
            resident_key=ResidentKeyRequirement.DISCOURAGED,
            # biometrik/PIN pada dongle WAJIB (user verification)
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
    )
    _store_challenge(user.id, "register", options.challenge)
    return json.loads(options_to_json(options))


@router.post("/webauthn/register/verify", response_model=LoginResponse)
def webauthn_register_verify(
    credential: dict,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
):
    user, scope = _mfa_user(credentials, db, allow_full=True)
    _check_attachment(credential)
    try:
        verified = verify_registration_response(
            credential=credential,
            expected_challenge=_pop_challenge(user.id, "register"),
            expected_rp_id=settings.webauthn_rp_id,
            expected_origin=settings.webauthn_origin_list,
            require_user_verification=True,
        )
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Registrasi dongle gagal: {exc}")
    db.add(WebAuthnCredential(
        user_id=user.id,
        credential_id=_b64u(verified.credential_id),
        public_key=_b64u(verified.credential_public_key),
        sign_count=verified.sign_count,
        attachment=credential.get("authenticatorAttachment"),
    ))
    record_audit(db, user.id, "DONGLE_ENROLLED", f"attachment={credential.get('authenticatorAttachment')}")
    db.commit()
    if scope == SCOPE_FULL:  # menambah dongle cadangan dari sesi yang sudah login
        return LoginResponse(step="done", token=create_access_token(str(user.id), SCOPE_FULL))
    return _after_dongle(user)


# ------------------------- WebAuthn: login biometrik + dongle ------------------------- #

@router.post("/webauthn/login/options")
def webauthn_login_options(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
):
    user, _ = _mfa_user(credentials, db)
    keys = db.query(WebAuthnCredential).filter_by(user_id=user.id).all()
    if not keys:
        raise HTTPException(status_code=400, detail="Belum ada dongle terdaftar")
    options = generate_authentication_options(
        rp_id=settings.webauthn_rp_id,
        allow_credentials=[PublicKeyCredentialDescriptor(id=_unb64u(k.credential_id)) for k in keys],
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    _store_challenge(user.id, "login", options.challenge)
    return json.loads(options_to_json(options))


@router.post("/webauthn/login/verify", response_model=LoginResponse)
def webauthn_login_verify(
    credential: dict,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
):
    user, _ = _mfa_user(credentials, db)
    stored = db.query(WebAuthnCredential).filter_by(
        user_id=user.id, credential_id=credential.get("id", "")
    ).first()
    if stored is None:
        raise HTTPException(status_code=401, detail="Dongle ini tidak terdaftar untuk akun Anda")
    try:
        verified = verify_authentication_response(
            credential=credential,
            expected_challenge=_pop_challenge(user.id, "login"),
            expected_rp_id=settings.webauthn_rp_id,
            expected_origin=settings.webauthn_origin_list,
            credential_public_key=_unb64u(stored.public_key),
            credential_current_sign_count=stored.sign_count,
            require_user_verification=True,
        )
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=401, detail=f"Verifikasi biometrik/dongle gagal: {exc}")
    stored.sign_count = verified.new_sign_count
    record_audit(db, user.id, "DONGLE_VERIFIED", "biometrik dongle terverifikasi")
    db.commit()
    return _after_dongle(user)


# ------------------------- USB Token biasa + USB Monitor Windows ------------------------- #

def _usb_challenge(user: User, purpose: str, db: Session) -> dict:
    token = db.query(USBToken).filter_by(user_id=user.id).first()
    if purpose == "login" and token is None:
        raise HTTPException(status_code=400, detail="USB Token belum terdaftar")
    challenge = __import__("secrets").token_bytes(32)
    _store_challenge(user.id, f"usb_{purpose}", challenge)
    return {"challenge": _b64u(challenge), "token_id": token.token_id if token else None}

@router.post("/usb/register/challenge")
def usb_register_challenge(credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme), db: Session = Depends(get_db)):
    user, scope = _mfa_user(credentials, db, allow_full=True)
    if scope != SCOPE_FULL and db.query(USBToken).filter_by(user_id=user.id).first():
        raise HTTPException(status_code=403, detail="USB Token sudah terdaftar")
    return _usb_challenge(user, "register", db)

@router.post("/usb/register/verify", response_model=LoginResponse)
def usb_register_verify(payload: dict, credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme), db: Session = Depends(get_db)):
    user, scope = _mfa_user(credentials, db, allow_full=True)
    try:
        challenge = _pop_challenge(user.id, "usb_register")
        public_key = _unb64u(payload["public_key"])
        signature = _unb64u(payload["signature"])
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, challenge)
        token_id, serial = str(payload["token_id"]), str(payload["volume_serial"])
        if len(token_id) > 64 or len(serial) > 32:
            raise ValueError("Identitas USB tidak valid")
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=400, detail="Pendaftaran USB gagal: bukti kepemilikan tidak valid")
    if db.query(USBToken).filter_by(user_id=user.id).first():
        raise HTTPException(status_code=409, detail="USB Token sudah terdaftar")
    db.add(USBToken(user_id=user.id, token_id=token_id, public_key=payload["public_key"], volume_serial=serial, last_seen_at=datetime.now(timezone.utc)))
    record_audit(db, user.id, "USB_TOKEN_ENROLLED", f"token_id={token_id}; volume_serial={serial}")
    db.commit()
    _usb_heartbeats[user.id] = time.time()
    if scope == SCOPE_FULL:
        return LoginResponse(step="done", token=create_access_token(str(user.id), SCOPE_FULL))
    return _after_dongle(user)

@router.post("/usb/login/challenge")
def usb_login_challenge(credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme), db: Session = Depends(get_db)):
    user, _ = _mfa_user(credentials, db)
    return _usb_challenge(user, "login", db)

@router.post("/usb/login/verify", response_model=LoginResponse)
def usb_login_verify(payload: dict, credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme), db: Session = Depends(get_db)):
    user, _ = _mfa_user(credentials, db)
    token = db.query(USBToken).filter_by(user_id=user.id, token_id=payload.get("token_id")).first()
    if token is None:
        raise HTTPException(status_code=401, detail="Flashdisk tidak terdaftar untuk akun ini")
    try:
        challenge = _pop_challenge(user.id, "usb_login")
        Ed25519PublicKey.from_public_bytes(_unb64u(token.public_key)).verify(_unb64u(payload["signature"]), challenge)
        if str(payload.get("volume_serial")) != token.volume_serial:
            raise ValueError("Serial volume berbeda")
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=401, detail="Verifikasi USB gagal")
    token.last_seen_at = datetime.now(timezone.utc)
    _usb_heartbeats[user.id] = time.time()
    record_audit(db, user.id, "USB_TOKEN_VERIFIED", "USB Token berhasil diverifikasi")
    db.commit()
    return _after_dongle(user)

@router.post("/usb/heartbeat")
def usb_heartbeat(payload: dict, credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme), db: Session = Depends(get_db)):
    user, scope = _user_from_credentials(credentials, db, (SCOPE_FACE, SCOPE_FULL))
    token = db.query(USBToken).filter_by(user_id=user.id, token_id=payload.get("token_id")).first()
    if token is None or str(payload.get("volume_serial")) != token.volume_serial:
        raise HTTPException(status_code=403, detail="USB Token tidak terpasang atau tidak valid")
    try:
        timestamp = int(payload["timestamp"])
        if abs(int(time.time()) - timestamp) > 10:
            raise ValueError("Timestamp kedaluwarsa")
        message = f"{token.token_id}:{token.volume_serial}:{timestamp}".encode()
        Ed25519PublicKey.from_public_bytes(_unb64u(token.public_key)).verify(_unb64u(payload["signature"]), message)
    except Exception:
        raise HTTPException(status_code=403, detail="Heartbeat USB tidak valid")
    token.last_seen_at = datetime.now(timezone.utc)
    _usb_heartbeats[user.id] = time.time()
    db.commit()
    return {"ok": True}

def _require_live_usb(user: User):
    if time.time() - _usb_heartbeats.get(user.id, 0) > 8:
        raise HTTPException(status_code=423, detail="Flashdisk CRYPTALK dilepas atau USB Monitor tidak berjalan")


# ------------------------- Biometrik pilihan: Windows Hello / fingerprint ------------------------- #

@router.post("/fingerprint/options")
def fingerprint_options(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
):
    """Kirim opsi WebAuthn platform authenticator. Windows Hello menangani sidik jari/PIN."""
    user, _ = _user_from_credentials(credentials, db, (SCOPE_FACE,))
    _require_live_usb(user)
    keys = db.query(WebAuthnCredential).filter_by(user_id=user.id, attachment="platform").all()
    if not keys:
        options = generate_registration_options(
            rp_id=settings.webauthn_rp_id,
            rp_name=settings.webauthn_rp_name,
            user_id=str(user.id).encode(),
            user_name=user.username,
            authenticator_selection=AuthenticatorSelectionCriteria(
                authenticator_attachment=AuthenticatorAttachment.PLATFORM,
                resident_key=ResidentKeyRequirement.DISCOURAGED,
                user_verification=UserVerificationRequirement.REQUIRED,
            ),
        )
        _store_challenge(user.id, "fingerprint_register", options.challenge)
        return {"mode": "register", "options": json.loads(options_to_json(options))}

    options = generate_authentication_options(
        rp_id=settings.webauthn_rp_id,
        allow_credentials=[PublicKeyCredentialDescriptor(id=_unb64u(k.credential_id)) for k in keys],
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    _store_challenge(user.id, "fingerprint_login", options.challenge)
    return {"mode": "login", "options": json.loads(options_to_json(options))}


@router.post("/fingerprint/register/verify", response_model=LoginResponse)
def fingerprint_register_verify(
    credential: dict,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
):
    user, _ = _user_from_credentials(credentials, db, (SCOPE_FACE,))
    _require_live_usb(user)
    if credential.get("authenticatorAttachment") != "platform":
        raise HTTPException(status_code=403, detail="Gunakan Windows Hello pada perangkat ini")
    try:
        verified = verify_registration_response(
            credential=credential,
            expected_challenge=_pop_challenge(user.id, "fingerprint_register"),
            expected_rp_id=settings.webauthn_rp_id,
            expected_origin=settings.webauthn_origin_list,
            require_user_verification=True,
        )
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Pendaftaran Windows Hello gagal: {exc}")
    db.add(WebAuthnCredential(
        user_id=user.id,
        credential_id=_b64u(verified.credential_id),
        public_key=_b64u(verified.credential_public_key),
        sign_count=verified.sign_count,
        attachment="platform",
    ))
    record_audit(db, user.id, "FINGERPRINT_ENROLLED", "Windows Hello platform authenticator terdaftar")
    db.commit()
    return LoginResponse(step="done", token=create_access_token(str(user.id), SCOPE_FULL))


@router.post("/fingerprint/login/verify", response_model=LoginResponse)
def fingerprint_login_verify(
    credential: dict,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
):
    user, _ = _user_from_credentials(credentials, db, (SCOPE_FACE,))
    _require_live_usb(user)
    if credential.get("authenticatorAttachment") != "platform":
        raise HTTPException(status_code=403, detail="Autentikator bukan Windows Hello perangkat ini")
    stored = db.query(WebAuthnCredential).filter_by(
        user_id=user.id, credential_id=credential.get("id", ""), attachment="platform"
    ).first()
    if stored is None:
        raise HTTPException(status_code=401, detail="Windows Hello belum terdaftar untuk akun ini")
    try:
        verified = verify_authentication_response(
            credential=credential,
            expected_challenge=_pop_challenge(user.id, "fingerprint_login"),
            expected_rp_id=settings.webauthn_rp_id,
            expected_origin=settings.webauthn_origin_list,
            credential_public_key=_unb64u(stored.public_key),
            credential_current_sign_count=stored.sign_count,
            require_user_verification=True,
        )
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=401, detail=f"Verifikasi Windows Hello gagal: {exc}")
    stored.sign_count = verified.new_sign_count
    record_audit(db, user.id, "FINGERPRINT_VERIFIED", "Windows Hello berhasil diverifikasi")
    record_audit(db, user.id, "USER_LOGIN", "login berhasil (password + USB + Windows Hello)")
    db.commit()
    return LoginResponse(step="done", token=create_access_token(str(user.id), SCOPE_FULL))

# ------------------------- Face recognition (faktor ke-3) ------------------------- #

@router.get("/face/next")
def face_next(credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme), db: Session = Depends(get_db)):
    user, _ = _user_from_credentials(credentials, db, (SCOPE_FACE,))
    _require_live_usb(user)
    return {"step": "face_verify" if user.face_template else "face_enroll"}

_face_fails: dict[int, tuple[int, float]] = {}  # user_id -> (jumlah gagal, waktu terkunci sampai)


def _face_user(credentials, db: Session) -> User:
    user = _user_from_credentials(credentials, db, (SCOPE_FACE,))[0]
    _require_live_usb(user)
    return user


def _distance(a: list[float], b: list[float]) -> float:
    return math.sqrt(sum((x - y) ** 2 for x, y in zip(a, b)))


@router.post("/face/enroll", response_model=LoginResponse)
def face_enroll(
    payload: FaceDescriptor,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
):
    user = _face_user(credentials, db)
    if user.face_template:
        raise HTTPException(status_code=409, detail="Wajah sudah terdaftar, gunakan verifikasi wajah")
    if not all(math.isfinite(v) for v in payload.descriptor):
        raise HTTPException(status_code=400, detail="Descriptor wajah tidak valid")
    user.face_template = json.dumps([round(v, 6) for v in payload.descriptor])
    record_audit(db, user.id, "FACE_ENROLLED", "template wajah terdaftar")
    db.commit()
    record_audit(db, user.id, "USER_LOGIN", "login berhasil (password + dongle + wajah)")
    db.commit()
    return LoginResponse(step="done", token=create_access_token(str(user.id), SCOPE_FULL))


@router.post("/face/verify", response_model=LoginResponse)
def face_verify(
    payload: FaceDescriptor,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
):
    user = _face_user(credentials, db)
    if not user.face_template:
        raise HTTPException(status_code=400, detail="Wajah belum terdaftar")
    fails, locked_until = _face_fails.get(user.id, (0, 0.0))
    if locked_until > time.time():
        raise HTTPException(status_code=429, detail="Terlalu banyak percobaan wajah gagal, coba lagi sebentar")
    distance = _distance(json.loads(user.face_template), payload.descriptor)
    if not math.isfinite(distance) or distance > settings.face_threshold:
        fails += 1
        lock = time.time() + settings.face_lockout_seconds if fails >= settings.face_max_attempts else 0.0
        _face_fails[user.id] = (0 if lock else fails, lock)
        record_audit(db, user.id, "FACE_VERIFY_FAILED", "wajah tidak cocok")
        db.commit()
        raise HTTPException(status_code=401, detail="Wajah tidak cocok")
    _face_fails.pop(user.id, None)
    record_audit(db, user.id, "USER_LOGIN", f"login berhasil (password + dongle + wajah, jarak={distance:.3f})")
    db.commit()
    return LoginResponse(step="done", token=create_access_token(str(user.id), SCOPE_FULL))
