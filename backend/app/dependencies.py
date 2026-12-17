from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session
from app.database import get_db
from app.models import User
import time
from app.security import decode_token, SCOPE_FULL
from app.config import settings

bearer_scheme = HTTPBearer(auto_error=False)

def _user_from_credentials(
    credentials: HTTPAuthorizationCredentials | None, db: Session, scopes: tuple[str, ...]
) -> tuple[User, str]:
    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Token tidak valid atau belum diberikan",
        headers={"WWW-Authenticate": "Bearer"},
    )
    if credentials is None:
        raise unauthorized
    payload = decode_token(credentials.credentials)
    if payload is None or payload.get("scope") not in scopes:
        raise unauthorized
    user = db.query(User).filter(User.id == int(payload["sub"])).first()
    if user is None or not user.is_active:
        raise unauthorized
    return user, payload["scope"]

def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    """Seluruh endpoint aplikasi memakai ini: wajib token penuh (password + dongle)."""
    user = _user_from_credentials(credentials, db, (SCOPE_FULL,))[0]
        # Akun demo penerima tidak membutuhkan heartbeat USB
    if (
        settings.app_env.lower() == "development"
        and user.username in settings.dev_usb_bypass_username_list
    ):
        return user

    # Akun normal tetap wajib mengirim heartbeat USB
    from app.routers.auth import _usb_heartbeats
    if time.time() - _usb_heartbeats.get(user.id, 0) > 8:
        raise HTTPException(
            status_code=423,
            detail="Flashdisk CRYPTALK dilepas atau USB Monitor tidak berjalan"
        )
    return user
