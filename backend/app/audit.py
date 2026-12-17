"""Blockchain sederhana (hash chain + proof-of-work).

Setiap aktivitas penting / aset penting (mis. hash berkas terenkripsi dan citra stego)
dicatat sebagai blok:
  - data_hash     : SHA-256 dari isi catatan (aktor, aksi, detail, hash aset)
  - previous_hash : hash blok sebelumnya  -> membentuk rantai
  - nonce         : hasil proof-of-work, hash blok harus diawali '0' * POW_DIFFICULTY
Mengubah satu blok akan membuat hash-nya berubah, memutus rantai, dan melanggar PoW.
"""
import hashlib
import json
from datetime import datetime, timezone
from sqlalchemy.orm import Session
from app.config import settings
from app.models import AuditLog, BlockchainBlock

GENESIS_HASH = "0" * 64


def compute_data_hash(index: int, timestamp: str, actor_id, action: str, details: str, asset_hash) -> str:
    payload = {
        "index": index,
        "timestamp": timestamp,
        "actor_id": actor_id,
        "action": action,
        "details": details,
    }
    if asset_hash:
        payload["asset_hash"] = asset_hash
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def compute_block_hash(index: int, timestamp: str, data_hash: str, previous_hash: str, nonce: int) -> str:
    return hashlib.sha256(
        f"{index}|{timestamp}|{data_hash}|{previous_hash}|{nonce}".encode()
    ).hexdigest()


def mine(index: int, timestamp: str, data_hash: str, previous_hash: str, difficulty: int) -> tuple[int, str]:
    prefix = "0" * difficulty
    nonce = 0
    while True:
        digest = compute_block_hash(index, timestamp, data_hash, previous_hash, nonce)
        if digest.startswith(prefix):
            return nonce, digest
        nonce += 1


def record_audit(
    db: Session,
    actor_id: int | None,
    action: str,
    details: str = "",
    asset_hash: str | None = None,
):
    log = AuditLog(actor_id=actor_id, action=action, details=details)
    db.add(log)
    db.flush()

    previous = db.query(BlockchainBlock).order_by(BlockchainBlock.index.desc()).first()
    block_index = 0 if previous is None else previous.index + 1
    previous_hash = GENESIS_HASH if previous is None else previous.block_hash
    timestamp = datetime.now(timezone.utc).isoformat()
    data_hash = compute_data_hash(block_index, timestamp, actor_id, action, details, asset_hash)
    nonce, block_hash = mine(block_index, timestamp, data_hash, previous_hash, settings.pow_difficulty)
    db.add(BlockchainBlock(
        index=block_index,
        timestamp=timestamp,
        data_hash=data_hash,
        previous_hash=previous_hash,
        block_hash=block_hash,
        nonce=nonce,
        difficulty=settings.pow_difficulty,
        block_type="ASSET" if asset_hash else "AUDIT",
        asset_hash=asset_hash,
        log_id=log.id,
    ))
