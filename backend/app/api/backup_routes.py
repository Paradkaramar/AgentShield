"""
AgentShield Enterprise Disaster Recovery & Backup API Routes
Provides administrative endpoints for online backups, integrity verification,
and authenticated disaster restoration.
"""

from typing import Optional, Dict, Any, List
from fastapi import APIRouter, HTTPException, Depends
from pydantic import BaseModel, Field

from ..db.backup import (
    create_database_backup,
    list_backups,
    verify_backup_integrity,
    restore_database_from_backup
)

router = APIRouter(prefix="/api/backup", tags=["Disaster Recovery & Backup"])


class BackupCreateRequest(BaseModel):
    label: Optional[str] = Field(default=None, description="Optional label for the backup snapshot")
    actor: str = Field(default="admin", description="Admin username or automated trigger")


class BackupRestoreRequest(BaseModel):
    filename: str = Field(..., description="Backup filename to restore")
    confirmation_code: str = Field(..., description="Explicit confirmation code 'CONFIRM_RESTORE'")
    actor: str = Field(default="admin", description="Admin username executing restore")


@router.post("/create")
def trigger_backup(req: BackupCreateRequest):
    """Trigger an atomic point-in-time database snapshot."""
    try:
        actor_name = req.actor or "admin"
        meta = create_database_backup(label=req.label, actor=actor_name)
        return {"status": "SUCCESS", "backup": meta}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Backup creation failed: {str(e)}")


@router.get("/list")
def get_backup_catalog():
    """List all available system backups with SHA-256 integrity metadata."""
    try:
        backups = list_backups()
        return {"status": "SUCCESS", "count": len(backups), "backups": backups}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to list backups: {str(e)}")


@router.get("/{filename}/verify")
def verify_backup(filename: str):
    """Verify SHA-256 checksum and SQLite structure integrity of a backup."""
    try:
        res = verify_backup_integrity(filename)
        return res
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail=f"Backup '{filename}' not found.")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Integrity check failed: {str(e)}")


@router.post("/restore")
def restore_backup(req: BackupRestoreRequest):
    """
    Restore active database from an existing verified backup snapshot.
    Requires explicit confirmation code 'CONFIRM_RESTORE'.
    Automatically creates a pre-restore safety snapshot before overwriting.
    """
    if req.confirmation_code.strip() != "CONFIRM_RESTORE":
        raise HTTPException(
            status_code=400,
            detail="Confirmation code 'CONFIRM_RESTORE' is strictly required before restoring a database."
        )

    try:
        actor_name = req.actor or "admin"
        res = restore_database_from_backup(filename=req.filename, actor=actor_name)
        return res
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail=f"Backup '{req.filename}' not found.")
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Database restore failed: {str(e)}")
