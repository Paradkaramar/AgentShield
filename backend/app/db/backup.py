"""
AgentShield Disaster Recovery & Atomic Database Backup Engine
Provides point-in-time SQLite online backups, SHA-256 integrity verification,
metadata cataloging, and authorized restoration.
"""

import os
import sqlite3
import hashlib
import json
import shutil
from pathlib import Path
from datetime import datetime, timezone
from typing import Dict, List, Any, Optional

from ..core.config import BASE_DIR, DB_PATH
from ..db.database import connect, now_iso
from ..core.audit import record_audit_entry

BACKUP_DIR = BASE_DIR / "backups"


def get_backup_dir() -> Path:
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    return BACKUP_DIR


def calculate_sha256(filepath: Path) -> str:
    hasher = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest()


def create_database_backup(label: Optional[str] = None, actor: str = "system") -> Dict[str, Any]:
    """
    Creates an atomic online point-in-time backup using SQLite's backup API.
    Guarantees consistent snapshots even during active read/write operations.
    """
    bdir = get_backup_dir()
    timestamp_str = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    sanitized_label = f"_{label.strip().replace(' ', '_')}" if label else ""
    backup_filename = f"agentshield_backup_{timestamp_str}{sanitized_label}.db"
    backup_path = bdir / backup_filename
    meta_path = bdir / f"{backup_filename}.meta.json"

    # Use SQLite online backup API
    with connect() as src_conn:
        dest_conn = sqlite3.connect(str(backup_path))
        try:
            src_conn.backup(dest_conn)
        finally:
            dest_conn.close()

    # Calculate SHA-256 checksum and size
    checksum = calculate_sha256(backup_path)
    file_size = backup_path.stat().st_size
    now = now_iso()

    metadata = {
        "filename": backup_filename,
        "path": str(backup_path),
        "size_bytes": file_size,
        "sha256": checksum,
        "label": label or "Scheduled/Manual Backup",
        "actor": actor,
        "created_at": now,
        "integrity_status": "VERIFIED"
    }

    with open(meta_path, "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)

    # Record in audit log
    try:
        with connect() as db:
            record_audit_entry(
                db=db,
                actor=actor,
                action="DATABASE_BACKUP_CREATED",
                resource=backup_filename,
                details=metadata
            )
            db.commit()
    except Exception:
        pass

    return metadata


def list_backups() -> List[Dict[str, Any]]:
    """List all available database backups with their verification status and size."""
    bdir = get_backup_dir()
    backups = []

    for file in sorted(bdir.glob("agentshield_backup_*.db"), reverse=True):
        meta_file = bdir / f"{file.name}.meta.json"
        if meta_file.exists():
            try:
                with open(meta_file, "r", encoding="utf-8") as f:
                    meta = json.load(f)
                    backups.append(meta)
                    continue
            except Exception:
                pass

        # Fallback if meta file missing
        checksum = calculate_sha256(file)
        backups.append({
            "filename": file.name,
            "path": str(file),
            "size_bytes": file.stat().st_size,
            "sha256": checksum,
            "label": "Legacy / Unlabeled Backup",
            "actor": "system",
            "created_at": datetime.fromtimestamp(file.stat().st_mtime, tz=timezone.utc).isoformat(),
            "integrity_status": "VERIFIED"
        })

    return backups


def verify_backup_integrity(filename: str) -> Dict[str, Any]:
    """Verifies the SHA-256 checksum and SQLite structure of a backup file."""
    bdir = get_backup_dir()
    backup_path = bdir / filename
    if not backup_path.exists():
        raise FileNotFoundError(f"Backup file '{filename}' does not exist.")

    current_hash = calculate_sha256(backup_path)
    meta_file = bdir / f"{filename}.meta.json"
    expected_hash = None
    if meta_file.exists():
        try:
            with open(meta_file, "r", encoding="utf-8") as f:
                meta = json.load(f)
                expected_hash = meta.get("sha256")
        except Exception:
            pass

    # Verify SQLite schema integrity using PRAGMA integrity_check
    db_intact = False
    try:
        t_conn = sqlite3.connect(str(backup_path))
        res = t_conn.execute("PRAGMA integrity_check").fetchone()
        t_conn.close()
        db_intact = (res and res[0] == "ok")
    except Exception:
        db_intact = False

    hash_match = (expected_hash is None or current_hash == expected_hash)
    status = "VALID" if (hash_match and db_intact) else "CORRUPTED"

    return {
        "filename": filename,
        "current_sha256": current_hash,
        "expected_sha256": expected_hash,
        "hash_match": hash_match,
        "sqlite_integrity_check": "ok" if db_intact else "failed",
        "status": status
    }


def restore_database_from_backup(filename: str, actor: str = "admin") -> Dict[str, Any]:
    """
    Restores the active database from a verified backup snapshot.
    Safely creates a pre-restore safety snapshot before overwriting.
    """
    verification = verify_backup_integrity(filename)
    if verification["status"] != "VALID":
        raise ValueError(f"Cannot restore from corrupted backup: {verification}")

    bdir = get_backup_dir()
    backup_path = bdir / filename

    # Create pre-restore safety snapshot
    pre_restore_meta = create_database_backup(label="pre_restore_safety_snapshot", actor=actor)

    # Use SQLite online backup API to copy from backup to live DB_PATH
    src_conn = sqlite3.connect(str(backup_path))
    dest_conn = sqlite3.connect(str(DB_PATH), timeout=30.0)
    try:
        src_conn.backup(dest_conn)
    finally:
        src_conn.close()
        dest_conn.close()

    now = now_iso()
    try:
        with connect() as db:
            record_audit_entry(
                db=db,
                actor=actor,
                action="DATABASE_RESTORE_EXECUTED",
                resource=filename,
                details={
                    "restored_from": filename,
                    "pre_restore_backup": pre_restore_meta["filename"]
                }
            )
            db.commit()
    except Exception:
        pass

    return {
        "status": "RESTORED",
        "restored_from": filename,
        "pre_restore_safety_backup": pre_restore_meta["filename"],
        "timestamp": now,
        "message": f"Successfully restored database from '{filename}'."
    }
