import hashlib
from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy.orm import Session
from app.database import get_db
from app.dependencies import get_current_user
from app.models import User, BlockchainBlock, AuditLog
from app.audit import GENESIS_HASH, compute_block_hash, compute_data_hash

router = APIRouter(prefix="/audit", tags=["Audit & Blockchain"])
MAX_VERIFY_SIZE = 20 * 1024 * 1024


def validate_chain(db: Session) -> tuple[bool, int | None]:
    """Periksa: tautan previous_hash, hash blok, proof-of-work, dan data_hash vs catatan audit."""
    blocks = db.query(BlockchainBlock).order_by(BlockchainBlock.index.asc()).all()
    logs = {x.id: x for x in db.query(AuditLog).all()}
    expected_previous = GENESIS_HASH
    for block in blocks:
        expected_hash = compute_block_hash(
            block.index, block.timestamp, block.data_hash, block.previous_hash, block.nonce
        )
        bad = (
            block.previous_hash != expected_previous
            or block.block_hash != expected_hash
            or not block.block_hash.startswith("0" * block.difficulty)
        )
        log = logs.get(block.log_id) if block.log_id else None
        if log is not None and not bad:
            bad = block.data_hash != compute_data_hash(
                block.index, block.timestamp, log.actor_id, log.action, log.details, block.asset_hash
            )
        if bad:
            return False, block.index
        expected_previous = block.block_hash
    return True, None


@router.get("/chain")
def get_chain(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    blocks = db.query(BlockchainBlock).order_by(BlockchainBlock.index.asc()).all()
    valid, broken_at = validate_chain(db)
    return {
        "valid": valid,
        "broken_at": broken_at,
        "block_count": len(blocks),
        "blocks": [
            {
                "index": b.index,
                "timestamp": b.timestamp,
                "data_hash": b.data_hash,
                "previous_hash": b.previous_hash,
                "block_hash": b.block_hash,
                "nonce": b.nonce,
                "difficulty": b.difficulty,
                "block_type": b.block_type,
                "asset_hash": b.asset_hash,
            } for b in blocks
        ],
    }


@router.post("/verify-asset")
async def verify_asset(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Cek apakah sebuah berkas/citra identik dengan aset yang pernah dicatat di blockchain."""
    content = await file.read(MAX_VERIFY_SIZE + 1)
    if len(content) > MAX_VERIFY_SIZE:
        raise HTTPException(status_code=413, detail="Ukuran file maksimal 20 MB")
    digest = hashlib.sha256(content).hexdigest()
    block = db.query(BlockchainBlock).filter(BlockchainBlock.asset_hash == digest).first()
    valid, _ = validate_chain(db)
    return {
        "sha256": digest,
        "registered": block is not None,
        "block_index": block.index if block else None,
        "block_hash": block.block_hash if block else None,
        "chain_valid": valid,
    }


@router.get("/logs")
def get_logs(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    logs = db.query(AuditLog).order_by(AuditLog.created_at.desc()).limit(100).all()
    return [
        {
            "id": x.id,
            "actor_id": x.actor_id,
            "action": x.action,
            "details": x.details,
            "created_at": x.created_at,
        } for x in logs
    ]
