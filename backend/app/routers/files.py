import hashlib
import uuid
import re
from pathlib import Path
from fastapi import APIRouter, Depends, File, Form, UploadFile, HTTPException, Response
from sqlalchemy.orm import Session
from app.config import settings
from app.database import get_db
from app.dependencies import get_current_user
from app.models import User, StoredFile, ConversationMember, Message
from app.audit import record_audit

router = APIRouter(prefix="/files", tags=["Encrypted Files"])
MAX_FILE_SIZE = 20 * 1024 * 1024  # 20 MB demo limit
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"


def _is_member(db: Session, conversation_id: int, user_id: int) -> bool:
    return db.query(ConversationMember).filter_by(
        conversation_id=conversation_id, user_id=user_id
    ).first() is not None


@router.post("/upload", status_code=201)
async def upload_encrypted_file(
    file: UploadFile = File(...),
    kind: str = Form("file"),
    conversation_id: int | None = Form(None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    original_sha256: str | None = Form(None),
):
    # kind=file : file dienkripsi di frontend sebelum diunggah.
    # File pribadi menggunakan kunci perangkat.
    # File chat menggunakan kunci percakapan (AES-256-GCM).
    # kind=stego : citra PNG berisi pesan tersembunyi.
    
    if kind not in ("file", "stego"):
        raise HTTPException(status_code=400, detail="kind harus 'file' atau 'stego'")

    content = await file.read(MAX_FILE_SIZE + 1)

    if len(content) > MAX_FILE_SIZE:
        raise HTTPException(status_code=413, detail="Ukuran file maksimal 20 MB")

    if not content:
        raise HTTPException(status_code=400, detail="File kosong")

    # File pribadi boleh tanpa conversation_id.
    # File yang dikirim melalui chat wajib terhubung ke anggota percakapan.
    if conversation_id is not None:
        if not _is_member(db, conversation_id, current_user.id):
            raise HTTPException(status_code=404, detail="Percakapan tidak ditemukan")

    if kind == "stego":
        if conversation_id is None:
            raise HTTPException(status_code=400, detail="Citra stego wajib memiliki percakapan")

        if not content.startswith(PNG_MAGIC):
            raise HTTPException(status_code=400, detail="Citra stego harus berformat PNG (lossless)")
    safe_name = Path(file.filename or "encrypted.bin").name[:200]
    storage_name = f"{uuid.uuid4().hex}.bin"
    directory = Path(settings.upload_dir)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / storage_name).write_bytes(content)

    digest = hashlib.sha256(content).hexdigest()
    # Untuk file Berkas Aman, gunakan hash file asli.
    # Untuk jenis file lainnya, tetap gunakan hash konten yang diterima.
    if kind == "file" and conversation_id is None:
        if not original_sha256:
            raise HTTPException(
                status_code=400,
                detail="Hash file asli wajib dikirim."
            )

        if not re.fullmatch(r"[a-fA-F0-9]{64}", original_sha256):
            raise HTTPException(
                status_code=400,
                detail="Format SHA-256 tidak valid."
            )

        asset_hash = original_sha256.lower()
    else:
        asset_hash = digest
    item = StoredFile(
        owner_id=current_user.id,
        original_name=safe_name,
        storage_name=storage_name,
        content_type=file.content_type,
        size_bytes=len(content),
        kind=kind,
        conversation_id=conversation_id,
        sha256=digest,
        algorithm="AES-256-GCM (Conversation Key)" if kind == "file" and conversation_id is not None
        else "AES-256-CBC + HMAC-SHA256" if kind == "file"
        else "LSB-Steganografi + super enkripsi",
    )
    db.add(item)
    db.flush()
    # Aset penting dicatat ke blockchain: hash SHA-256 berkas masuk blok baru (proof-of-work).
    record_audit(
        db,
        current_user.id,
        "ENCRYPTED_FILE_UPLOADED" if kind == "file" else "STEGO_IMAGE_UPLOADED",
        f"file_id={item.id} stored_sha256={digest} asset_sha256={asset_hash}",
        asset_hash=asset_hash,
    )
    db.commit()
    db.refresh(item)
    return {
        "id": item.id,
        "original_name": item.original_name,
        "size_bytes": item.size_bytes,
        "algorithm": item.algorithm,
        "kind": item.kind,
        "sha256": item.sha256,
        "message": "File diterima dan hash-nya dicatat di blockchain.",
    }


@router.get("")
def list_my_files(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    items = db.query(StoredFile).filter(
        StoredFile.owner_id == current_user.id,
        StoredFile.kind == "file",
        StoredFile.conversation_id.is_(None),
    ).order_by(StoredFile.created_at.desc()).all()
    return [
        {
            "id": x.id,
            "original_name": x.original_name,
            "size_bytes": x.size_bytes,
            "algorithm": x.algorithm,
            "sha256": x.sha256,
            "created_at": x.created_at,
        }
        for x in items
    ]


@router.get("/{file_id}/download")
def download_file(
    file_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    item = db.query(StoredFile).filter(StoredFile.id == file_id).first()
    allowed = False

    if item is not None:
        # Pemilik selalu dapat mengakses file miliknya.
        if item.owner_id == current_user.id:
            allowed = True

        # Anggota percakapan dapat mengakses gambar stego.
        elif (
            item.kind == "stego"
            and item.conversation_id is not None
            and _is_member(db, item.conversation_id, current_user.id)
        ):
            allowed = True

        # Anggota percakapan dapat mengakses file biasa
        # jika file tersebut sudah dikirim sebagai pesan.
        elif (
            item.kind == "file"
            and item.conversation_id is not None
            and _is_member(db, item.conversation_id, current_user.id)
        ):
            shared_message = db.query(Message).filter_by(
                file_id=item.id,
                conversation_id=item.conversation_id,
                kind="file",
            ).first()

            allowed = shared_message is not None

    if not allowed:
        raise HTTPException(status_code=404, detail="Berkas tidak ditemukan")
    path = Path(settings.upload_dir) / item.storage_name
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Isi berkas tidak ada di server")
    record_audit(db, current_user.id, "FILE_DOWNLOADED", f"file_id={item.id}")
    db.commit()
    media = "image/png" if item.kind == "stego" else "application/octet-stream"
    return Response(content=path.read_bytes(), media_type=media)

@router.delete("/{file_id}")
def delete_vault_file(
    file_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    item = db.query(StoredFile).filter(
        StoredFile.id == file_id,
        StoredFile.owner_id == current_user.id,
        StoredFile.kind == "file",
        StoredFile.conversation_id.is_(None),
    ).first()

    if item is None:
        raise HTTPException(
            status_code=404,
            detail="Berkas pribadi tidak ditemukan",
        )

    # Hapus file fisik dari folder penyimpanan.
    path = Path(settings.upload_dir) / item.storage_name

    try:
        if path.is_file():
            path.unlink()
    except OSError:
        raise HTTPException(
            status_code=500,
            detail="Gagal menghapus berkas dari penyimpanan",
        )

    # Catat aktivitas penghapusan untuk audit.
    record_audit(
        db,
        current_user.id,
        "PRIVATE_FILE_DELETED",
        f"file_id={item.id} sha256={item.sha256[:16]}…",
    )

    # Hapus metadata file dari database.
    db.delete(item)
    db.commit()

    return {"message": "Berkas pribadi berhasil dihapus"}