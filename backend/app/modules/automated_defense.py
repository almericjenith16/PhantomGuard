"""Automated Defense Policy Engine: IP Blocking & File Quarantine with SHA-256 Custody."""

from __future__ import annotations

import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict

from sqlalchemy.orm import Session

from app.config import MONITORED_DIR, QUARANTINE_DIR
from app.database import BlockedIP, QuarantinedFile
from app.modules.ransomware_fim import compute_sha256, compute_shannon_entropy


def block_ip_address(
    db: Session,
    ip_address: str,
    reason: str,
    risk_score: float = 0.9,
    actor: str = "Defender Agent",
) -> Dict:
    existing = db.query(BlockedIP).filter(BlockedIP.ip_address == ip_address).first()
    if existing:
        existing.active = True
        existing.reason = reason
        existing.risk_score = risk_score
        existing.blocked_by = actor
        existing.blocked_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(existing)
        record = existing
    else:
        record = BlockedIP(
            ip_address=ip_address,
            reason=reason,
            risk_score=risk_score,
            blocked_by=actor,
            policy_action="DROP_ALL_INGRESS",
            active=True,
        )
        db.add(record)
        db.commit()
        db.refresh(record)

    return {
        "id": record.id,
        "ip_address": record.ip_address,
        "reason": record.reason,
        "risk_score": record.risk_score,
        "blocked_by": record.blocked_by,
        "policy_action": record.policy_action,
        "active": record.active,
        "blocked_at": record.blocked_at.isoformat(),
    }


def unblock_ip_address(db: Session, ip_address: str) -> bool:
    existing = db.query(BlockedIP).filter(BlockedIP.ip_address == ip_address).first()
    if not existing:
        return False
    existing.active = False
    db.commit()
    return True


def quarantine_file(
    db: Session,
    relative_file_path: str,
    reason: str,
    actor: str = "Defender Agent",
) -> Dict:
    """Safely move a suspicious file from monitored_sandbox/ into quarantine/."""
    # Prevent path traversal outside MONITORED_DIR
    src_path = (MONITORED_DIR / relative_file_path).resolve()
    monitored_root = MONITORED_DIR.resolve()
    if monitored_root not in src_path.parents or not src_path.is_file():
        raise FileNotFoundError(f"Monitored file not found: {relative_file_path}")

    QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
    sha = compute_sha256(src_path)
    entropy = compute_shannon_entropy(src_path.read_bytes())

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    dest_name = f"{stamp}_{src_path.name}.quarantined"
    dest_path = (QUARANTINE_DIR / dest_name).resolve()
    shutil.move(str(src_path), str(dest_path))

    record = QuarantinedFile(
        original_path=str(src_path.relative_to(monitored_root)),
        quarantine_path=dest_name,
        sha256_hash=sha,
        entropy=entropy,
        reason=reason,
        status="quarantined",
        quarantined_by=actor,
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    return {
        "id": record.id,
        "original_path": record.original_path,
        "quarantine_path": record.quarantine_path,
        "sha256_hash": record.sha256_hash,
        "entropy": record.entropy,
        "reason": record.reason,
        "status": record.status,
        "quarantined_by": record.quarantined_by,
        "quarantined_at": record.quarantined_at.isoformat(),
    }


def restore_quarantined_file(db: Session, quarantine_id: int) -> Dict:
    record = db.query(QuarantinedFile).filter(QuarantinedFile.id == quarantine_id).first()
    if not record or record.status != "quarantined":
        raise FileNotFoundError("Quarantined record not found or already restored")

    q_path = (QUARANTINE_DIR / record.quarantine_path).resolve()
    dest_path = (MONITORED_DIR / record.original_path).resolve()
    if MONITORED_DIR.resolve() not in dest_path.parents:
        raise ValueError("Invalid restore path")
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    if q_path.exists():
        shutil.move(str(q_path), str(dest_path))

    record.status = "restored"
    db.commit()
    return {"id": record.id, "original_path": record.original_path, "status": record.status}
