from datetime import datetime, timezone
from sqlalchemy import (
    String, Integer, DateTime, ForeignKey, Text, LargeBinary, Boolean
)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.database import Base
from app.dbcrypto import EncryptedText

def utcnow():
    return datetime.now(timezone.utc)

class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    username: Mapped[str] = mapped_column(String(50), unique=True, index=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    public_key: Mapped[str | None] = mapped_column(EncryptedText, nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    # template wajah (128 angka, JSON) - data biometrik, dienkripsi at-rest; BUKAN foto
    face_template: Mapped[str | None] = mapped_column(EncryptedText, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

class Conversation(Base):
    __tablename__ = "conversations"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    title: Mapped[str | None] = mapped_column(String(120), nullable=True)
    created_by: Mapped[int] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    members = relationship("ConversationMember", back_populates="conversation", cascade="all, delete-orphan")

class ConversationMember(Base):
    __tablename__ = "conversation_members"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    conversation_id: Mapped[int] = mapped_column(ForeignKey("conversations.id"), index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    conversation = relationship("Conversation", back_populates="members")

class Message(Base):
    __tablename__ = "messages"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    conversation_id: Mapped[int] = mapped_column(ForeignKey("conversations.id"), index=True)
    sender_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    # ciphertext dienkripsi lagi di basis data (EncryptedText) -> pesan penting terlindungi di DB
    ciphertext: Mapped[str] = mapped_column(EncryptedText)
    nonce: Mapped[str] = mapped_column(String(256), default="")
    kind: Mapped[str] = mapped_column(String(10), default="text")  # text | stego
    file_id: Mapped[int | None] = mapped_column(ForeignKey("stored_files.id"), nullable=True)
    auth_tag: Mapped[str | None] = mapped_column(String(256), nullable=True)
    algorithm: Mapped[str] = mapped_column(String(80), default="Vigenere+Transposisi+AES-256-GCM")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

class StoredFile(Base):
    __tablename__ = "stored_files"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    original_name: Mapped[str] = mapped_column(EncryptedText)
    storage_name: Mapped[str] = mapped_column(String(255), unique=True)
    content_type: Mapped[str | None] = mapped_column(String(120), nullable=True)
    size_bytes: Mapped[int] = mapped_column(Integer)
    kind: Mapped[str] = mapped_column(String(10), default="file")  # file | stego
    conversation_id: Mapped[int | None] = mapped_column(ForeignKey("conversations.id"), nullable=True)
    sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    algorithm: Mapped[str] = mapped_column(String(80), default="AES-256-CBC + HMAC-SHA256")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    actor_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    action: Mapped[str] = mapped_column(String(100))
    details: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

class BlockchainBlock(Base):
    __tablename__ = "blockchain_blocks"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    index: Mapped[int] = mapped_column(Integer, unique=True)
    timestamp: Mapped[str] = mapped_column(String(50))
    data_hash: Mapped[str] = mapped_column(String(64))
    previous_hash: Mapped[str] = mapped_column(String(64))
    block_hash: Mapped[str] = mapped_column(String(64), unique=True)
    nonce: Mapped[int] = mapped_column(Integer, default=0)
    difficulty: Mapped[int] = mapped_column(Integer, default=3)
    block_type: Mapped[str] = mapped_column(String(10), default="AUDIT")  # AUDIT | ASSET
    asset_hash: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    log_id: Mapped[int | None] = mapped_column(ForeignKey("audit_logs.id"), nullable=True)


class WebAuthnCredential(Base):
    """Kunci publik dongle / sensor biometrik (FIDO2) milik pengguna."""
    __tablename__ = "webauthn_credentials"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    credential_id: Mapped[str] = mapped_column(String(512), unique=True)  # base64url
    public_key: Mapped[str] = mapped_column(Text)  # base64url (COSE)
    sign_count: Mapped[int] = mapped_column(Integer, default=0)
    attachment: Mapped[str | None] = mapped_column(String(20), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class USBToken(Base):
    """Identitas USB removable yang terdaftar untuk autentikasi CRYPTALK."""
    __tablename__ = "usb_tokens"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    token_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    public_key: Mapped[str] = mapped_column(Text)  # Ed25519 raw public key, base64url
    volume_serial: Mapped[str] = mapped_column(String(32))
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
