"""File Integrity Monitoring (SHA-256) & Ransomware Entropy/Behavior Detection."""

from __future__ import annotations

import hashlib
import math
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

from sqlalchemy.orm import Session

from app.config import MONITORED_DIR
from app.database import FileIntegrityBaseline


RANSOMWARE_EXTENSIONS = {".locked", ".enc", ".crypt", ".cry", ".wannacry", ".ryuk", ".ransom"}


def compute_sha256(file_path: Path) -> str:
    h = hashlib.sha256()
    with file_path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def compute_shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    length = len(data)
    entropy = 0.0
    for c in counts:
        if c:
            p = c / length
            entropy -= p * math.log2(p)
    return round(entropy, 4)


def ensure_sandbox_seed_files() -> None:
    """Create benign baseline files in monitored_sandbox if empty."""
    MONITORED_DIR.mkdir(parents=True, exist_ok=True)
    if any(MONITORED_DIR.iterdir()):
        return
    samples = {
        "finance_ledger.csv": "tx_id,account,amount,currency\n1001,OPEX,14200.50,USD\n1002,CLOUD,3280.00,USD\n",
        "system_policy.json": '{\n  "tls_min": "1.3",\n  "mfa_required": true,\n  "max_login_attempts": 5\n}\n',
        "employee_handbook.txt": "CyberSentinel Corp Security Policy: Never share credentials or disable endpoint defense.\n",
    }
    for name, content in samples.items():
        (MONITORED_DIR / name).write_text(content, encoding="utf-8")


def scan_monitored_directory(db: Session, update_baseline: bool = False) -> Dict:
    """Scan monitored_sandbox for SHA-256 integrity drift & ransomware indicators."""
    ensure_sandbox_seed_files()
    now = datetime.now(timezone.utc)
    existing = {b.file_path: b for b in db.query(FileIntegrityBaseline).all()}

    results: List[Dict] = []
    alerts: List[Dict] = []
    seen_paths = set()

    for item in sorted(MONITORED_DIR.rglob("*")):
        if not item.is_file():
            continue
        rel_path = str(item.relative_to(MONITORED_DIR))
        seen_paths.add(rel_path)

        raw = item.read_bytes()
        sha = hashlib.sha256(raw).hexdigest()
        entropy = compute_shannon_entropy(raw)
        size = len(raw)
        ext_suspicious = item.suffix.lower() in RANSOMWARE_EXTENSIONS
        high_entropy = entropy >= 7.2 and size >= 64

        status = "verified"
        if ext_suspicious or high_entropy:
            status = "suspicious"
        elif rel_path in existing and existing[rel_path].sha256_hash != sha and not update_baseline:
            status = "modified"

        baseline = existing.get(rel_path)
        if baseline is None:
            baseline = FileIntegrityBaseline(
                file_path=rel_path,
                sha256_hash=sha,
                size_bytes=size,
                entropy=entropy,
                status=status,
                last_checked=now,
            )
            db.add(baseline)
        else:
            if update_baseline:
                baseline.sha256_hash = sha
            baseline.size_bytes = size
            baseline.entropy = entropy
            baseline.status = status
            baseline.last_checked = now

        entry = {
            "file_path": rel_path,
            "sha256_hash": sha,
            "size_bytes": size,
            "entropy": entropy,
            "status": status,
            "ransomware_signal": ext_suspicious or high_entropy,
        }
        results.append(entry)

        if status in ("modified", "suspicious"):
            alerts.append({
                "file_path": rel_path,
                "reason": (
                    "High entropy / ransomware extension detected"
                    if (ext_suspicious or high_entropy)
                    else "Unauthorized SHA-256 hash mismatch against baseline"
                ),
                "entropy": entropy,
                "sha256_hash": sha,
                "severity": "critical" if (ext_suspicious or high_entropy) else "high",
            })

    for rel_path, baseline in existing.items():
        if rel_path not in seen_paths:
            baseline.status = "missing"
            baseline.last_checked = now
            results.append({
                "file_path": rel_path,
                "sha256_hash": baseline.sha256_hash,
                "size_bytes": baseline.size_bytes,
                "entropy": baseline.entropy,
                "status": "missing",
                "ransomware_signal": False,
            })

    db.commit()
    return {
        "monitored_directory": str(MONITORED_DIR),
        "total_files": len(results),
        "alerts_count": len(alerts),
        "files": results,
        "alerts": alerts,
    }
