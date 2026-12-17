from datetime import datetime
from typing import Literal
from pydantic import BaseModel, ConfigDict, EmailStr, Field, model_validator

class RegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=50, pattern=r"^[a-zA-Z0-9_.-]+$")
    email: EmailStr
    password: str = Field(min_length=10, max_length=128)
    public_key: str | None = None

class LoginRequest(BaseModel):
    username: str
    password: str

class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"

class LoginResponse(BaseModel):
    """Login bertahap: password -> USB token -> pilihan Face Recognition atau Windows Hello."""
    step: Literal["dongle_verify", "dongle_enroll", "usb_verify", "usb_enroll", "biometric_choice", "face_verify", "face_enroll", "done"]
    token: str  # step != done: token sementara (scope mfa); step == done: access token penuh
    token_type: str = "bearer"

class FaceDescriptor(BaseModel):
    descriptor: list[float] = Field(min_length=128, max_length=128)

class UserResponse(BaseModel):
    id: int
    username: str
    email: str
    public_key: str | None
    created_at: datetime
    model_config = ConfigDict(from_attributes=True)

class ConversationCreate(BaseModel):
    member_ids: list[int] = Field(min_length=1)
    title: str | None = Field(default=None, max_length=120)

class ConversationResponse(BaseModel):
    id: int
    title: str | None
    created_by: int
    created_at: datetime
    model_config = ConfigDict(from_attributes=True)


class MessageCreate(BaseModel):
    kind: Literal["text", "stego", "file"] = "text"
    ciphertext: str = ""
    nonce: str = Field(default="", max_length=256)
    auth_tag: str | None = None
    algorithm: str = Field(default="Vigenere+Transposisi+AES-256-GCM", max_length=80)
    file_id: int | None = None

    @model_validator(mode="after")
    def _check(self):
        if self.kind == "text" and (not self.ciphertext or not self.nonce):
            raise ValueError("ciphertext dan nonce wajib untuk pesan teks")

        if self.kind in ("stego", "file") and self.file_id is None:
            raise ValueError("file_id wajib untuk pesan berkas atau steganografi")

        return self

class MessageResponse(BaseModel):
    id: int
    conversation_id: int
    sender_id: int
    kind: Literal["text", "stego", "file"]
    file_id: int | None
    file_name: str | None = None
    file_size: int | None = None
    ciphertext: str
    nonce: str
    auth_tag: str | None
    algorithm: str
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)
