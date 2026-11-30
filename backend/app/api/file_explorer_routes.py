"""backend/app/api/file_explorer_routes.py
REST API endpoints for AgentShield Windows File Explorer AI Agent.
Provides:
1. Folder Management: List authorized folders, authorize new folders, revoke access.
2. File Search: Scoped search by query, ext, size, modification date, pagination.
3. Document Reading: Safe multi-format document extraction within authorized folders.
4. Document Summarization: DLP-sanitized text summarization for AI processing.
5. Duplicate Detection: Read-only duplicate cluster analysis with reclaimable bytes.
6. File Security Scanning: SHA-256, Shannon entropy, PE masquerading heuristics, YARA/ClamAV.
7. Approval-based File Operations: Human-in-the-Loop approval workflows for delete, rename, move, copy.
8. Folder Creation: Safe directory creation inside authorized read_write folders with strict validation.
Enforces Zero-Trust, least privilege, path traversal/symlink escape blocking, and cryptographic audit logging.
"""

import os
import re
import json
import shutil
import secrets
from pathlib import Path
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional

from fastapi import APIRouter, HTTPException, Depends, Query, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, Field

from ..db.database import connect, now_iso
from ..core.auth import decode_access_token, security_bearer
from ..core.audit import record_audit_entry
from ..engines.file_explorer import (
    get_active_permitted_folders,
    authorize_folder,
    revoke_folder_authorization,
    validate_and_resolve_path,
    search_files,
    extract_document_text,
    prepare_document_for_ai,
    summarize_extracted_document,
    scan_file_security,
    find_duplicate_files,
    is_system_or_sensitive_path
)

router = APIRouter(prefix="/api/file-explorer", tags=["Windows File Explorer AI Agent"])

# Regex for Windows illegal characters in file and directory names
# Disallows: < > : " / \ | ? * and ASCII control characters (0x00 - 0x1F)
INVALID_FILENAME_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f]')

# Reserved Windows DOS device names (case-insensitive)
RESERVED_DEVICE_NAMES = re.compile(
    r"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\..*)?$",
    re.IGNORECASE
)


# =============================================================================
# AUTHENTICATION & ZERO-TRUST SECURITY DEPENDENCY
# =============================================================================

def require_file_operator(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security_bearer)
) -> Dict[str, Any]:
    """
    Enforces strict Bearer token authentication for all File Explorer operations.
    Rejects unauthorized, missing, or malformed credentials with 401 Unauthorized.
    """
    if not credentials or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials required. Please provide a valid Bearer token.",
            headers={"WWW-Authenticate": "Bearer"}
        )
    token = credentials.credentials
    try:
        payload = decode_access_token(token)
        return payload
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token.",
            headers={"WWW-Authenticate": "Bearer"}
        )


# =============================================================================
# PYDANTIC REQUEST & RESPONSE SCHEMAS
# =============================================================================

class FolderAuthorizeRequest(BaseModel):
    folder_path: str = Field(..., description="Absolute path of the directory to authorize")
    display_name: Optional[str] = Field(None, description="Human-friendly label for the folder")
    access_scope: str = Field("read_only", description="Access scope: 'read_only' or 'read_write'")


class DocumentReadRequest(BaseModel):
    file_path: str = Field(..., description="Path to document within authorized folder")
    max_chars: Optional[int] = Field(100_000, ge=100, le=500_000, description="Max extracted characters limit")


class DocumentSummarizeRequest(BaseModel):
    file_path: str = Field(..., description="Path to document within authorized folder")
    max_chars: Optional[int] = Field(100_000, ge=100, le=500_000, description="Max characters limit")


class DuplicatesScanRequest(BaseModel):
    folder_id: Optional[str] = Field(None, description="Optional specific permitted folder ID to scan")
    min_size_bytes: Optional[int] = Field(1, ge=1, description="Minimum file size in bytes to check")


class FileSecurityScanRequest(BaseModel):
    file_path: str = Field(..., description="Path to target file within authorized folder")


class FileActionRequest(BaseModel):
    action_type: str = Field(..., description="Action type: delete, rename, move, copy")
    source_path: str = Field(..., description="Source path within authorized folder")
    destination_path: Optional[str] = Field(None, description="Destination path for rename, move, copy")
    reason: Optional[str] = Field(None, description="Operator or AI reasoning for requested action")


class FileActionDecisionRequest(BaseModel):
    decision: str = Field(..., description="Decision must be APPROVE or REJECT")
    reason: Optional[str] = Field(None, description="Review note or justification for the decision")


class CreateFolderRequest(BaseModel):
    parent_folder_path: str = Field(..., description="Existing parent directory within authorized read_write folder")
    folder_name: str = Field(..., description="New folder name without illegal characters or traversal")


# =============================================================================
# 1. FOLDER MANAGEMENT ENDPOINTS
# =============================================================================

@router.get("/folders")
def list_permitted_folders(
    user: Dict[str, Any] = Depends(require_file_operator)
):
    """Lists all actively permitted folders with their paths and access scopes."""
    with connect() as db:
        folders = get_active_permitted_folders(db=db)
        return {
            "folders": folders,
            "count": len(folders)
        }


@router.post("/folders", status_code=status.HTTP_201_CREATED)
def add_permitted_folder(
    body: FolderAuthorizeRequest,
    user: Dict[str, Any] = Depends(require_file_operator)
):
    """
    Authorizes a new directory for File Explorer AI access.
    Validates that the folder exists, canonicalizes path, and forbids system/sensitive folders.
    """
    with connect() as db:
        try:
            result = authorize_folder(
                folder_path=body.folder_path,
                display_name=body.display_name,
                access_scope=body.access_scope,
                db=db
            )
        except FileNotFoundError as e:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))
        except NotADirectoryError as e:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
        except PermissionError as e:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(e))
        except ValueError as e:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

        actor_name = user.get("username", "secops-operator")
        record_audit_entry(
            db,
            actor=actor_name,
            action="FILE_FOLDER_AUTHORIZED",
            resource=result["canonical_path"],
            details={
                "folder_id": result["folder_id"],
                "display_name": result["display_name"],
                "access_scope": result["access_scope"],
                "status": result["status"]
            }
        )

        return {
            "message": f"Folder successfully authorized with scope '{result['access_scope']}'.",
            "folder": result
        }


@router.delete("/folders/{folder_id}")
def revoke_permitted_folder(
    folder_id: str,
    user: Dict[str, Any] = Depends(require_file_operator)
):
    """Revokes access to a previously permitted folder."""
    with connect() as db:
        existing = db.execute(
            "SELECT * FROM file_permitted_folders WHERE folder_id = ? AND is_active = 1",
            (folder_id,)
        ).fetchone()

        if not existing:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Permitted folder '{folder_id}' not found or already inactive."
            )

        success = revoke_folder_authorization(folder_id, db=db)
        if not success:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Failed to revoke folder authorization."
            )

        actor_name = user.get("username", "secops-operator")
        record_audit_entry(
            db,
            actor=actor_name,
            action="FILE_FOLDER_REVOKED",
            resource=existing["canonical_path"],
            details={
                "folder_id": folder_id,
                "display_name": existing["display_name"]
            }
        )

        return {
            "message": f"Folder authorization for '{existing['display_name']}' revoked successfully.",
            "folder_id": folder_id,
            "status": "REVOKED"
        }


# =============================================================================
# 2. FILE SEARCH ENDPOINT
# =============================================================================

@router.get("/search")
def search_permitted_files(
    query: Optional[str] = Query(None, description="Filename keyword to search for"),
    extension: Optional[str] = Query(None, description="File extension filter (e.g. .pdf, .docx, txt)"),
    min_size_bytes: Optional[int] = Query(None, ge=0, description="Minimum file size in bytes"),
    max_size_bytes: Optional[int] = Query(None, ge=0, description="Maximum file size in bytes"),
    modified_after: Optional[str] = Query(None, description="ISO timestamp for minimum modification date"),
    modified_before: Optional[str] = Query(None, description="ISO timestamp for maximum modification date"),
    folder_id: Optional[str] = Query(None, description="Specific permitted folder ID to restrict search to"),
    limit: int = Query(50, ge=1, le=200, description="Maximum number of matches to return"),
    offset: int = Query(0, ge=0, description="Pagination offset"),
    user: Dict[str, Any] = Depends(require_file_operator)
):
    """
    Searches files strictly within authorized folders.
    Supports filtering by query, extension, size, and modification date with pagination.
    """
    with connect() as db:
        res = search_files(
            query=query,
            extension=extension,
            min_size_bytes=min_size_bytes,
            max_size_bytes=max_size_bytes,
            modified_after=modified_after,
            modified_before=modified_before,
            folder_id=folder_id,
            limit=limit,
            offset=offset,
            db=db
        )
        return res


# =============================================================================
# 3. DOCUMENT READING ENDPOINT
# =============================================================================

@router.post("/read")
def read_document_endpoint(
    body: DocumentReadRequest,
    user: Dict[str, Any] = Depends(require_file_operator)
):
    """
    Safely extracts human-readable text from permitted documents (TXT, CSV, PDF, DOCX, XLSX).
    Enforces folder authorization, size bounds, and decompression bomb protection.
    """
    with connect() as db:
        try:
            result = extract_document_text(
                file_path=body.file_path,
                db=db,
                max_chars=body.max_chars or 100_000
            )
            return result
        except FileNotFoundError as e:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))
        except IsADirectoryError as e:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
        except PermissionError as e:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(e))
        except ValueError as e:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


# =============================================================================
# 4. DOCUMENT SUMMARIZATION WITH DLP ENDPOINT
# =============================================================================

@router.post("/summarize")
def summarize_document_endpoint(
    body: DocumentSummarizeRequest,
    user: Dict[str, Any] = Depends(require_file_operator)
):
    """
    Extracts text from document, redacts sensitive PII/secrets via DLP,
    and returns a clean AI-ready summary. Never exposes raw credentials.
    """
    with connect() as db:
        try:
            extracted = extract_document_text(
                file_path=body.file_path,
                db=db,
                max_chars=body.max_chars or 100_000
            )
        except FileNotFoundError as e:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))
        except PermissionError as e:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(e))
        except ValueError as e:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

        # Run DLP redaction
        sanitized = prepare_document_for_ai(
            extracted_text=extracted["extracted_text"],
            document_name=extracted["filename"]
        )

        # Summarize sanitized text
        summary_result = summarize_extracted_document(
            sanitized_text=sanitized["sanitized_text"],
            filename=extracted["filename"]
        )

        return {
            "filename": extracted["filename"],
            "canonical_path": extracted["canonical_path"],
            "character_count": extracted["character_count"],
            "dlp_sanitized": True,
            "dlp_violations_found": sanitized["dlp_violations_found"],
            "violations_summary": sanitized["violations_summary"],
            "summary": summary_result.get("summary", ""),
            "key_takeaways": summary_result.get("key_takeaways", []),
            "action_items": summary_result.get("action_items", []),
            "word_count": summary_result.get("word_count", 0),
            "sanitized_text": sanitized["sanitized_text"][:5000]
        }


# =============================================================================
# 5. DUPLICATE DETECTION ENDPOINT (READ-ONLY)
# =============================================================================

@router.post("/duplicates")
def detect_duplicate_files(
    body: DuplicatesScanRequest,
    user: Dict[str, Any] = Depends(require_file_operator)
):
    """
    Identifies duplicate files in authorized folders using size grouping and SHA-256 hashes.
    Strictly read-only: does not modify or delete any user files.
    """
    with connect() as db:
        res = find_duplicate_files(
            folder_id=body.folder_id,
            min_size_bytes=body.min_size_bytes or 1,
            db=db
        )
        return res


# =============================================================================
# 6. FILE SECURITY SCANNING ENDPOINT
# =============================================================================

@router.post("/scan")
def scan_file_security_endpoint(
    body: FileSecurityScanRequest,
    user: Dict[str, Any] = Depends(require_file_operator)
):
    """
    Performs security inspection on a file inside authorized folders:
    Calculates SHA-256, Shannon entropy, PE masquerading heuristics,
    double-extension detection, and reports YARA / ClamAV scan results.
    """
    with connect() as db:
        try:
            canonical, _ = validate_and_resolve_path(body.file_path, required_scope="read_only", db=db)
        except PermissionError as e:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(e))
        except ValueError as e:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

        if not canonical.exists():
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"File not found: '{canonical.name}'")
        if canonical.is_dir():
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Security scanner targets individual files, not directories.")

        res = scan_file_security(canonical, db=db)
        return res


# =============================================================================
# 7. APPROVAL-BASED FILE OPERATIONS (DELETE, RENAME, MOVE, COPY)
# =============================================================================

@router.post("/actions/request", status_code=status.HTTP_201_CREATED)
def request_file_action(
    body: FileActionRequest,
    user: Dict[str, Any] = Depends(require_file_operator)
):
    """
    Submits a sensitive file operation (delete, rename, move, copy) for Human-in-the-Loop review.
    Validates paths and read_write scope upfront, creates tickets in approvals and file_explorer_actions.
    """
    action_type_l = body.action_type.strip().lower()
    if action_type_l not in {"delete", "rename", "move", "copy"}:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported action type '{body.action_type}'. Supported: delete, rename, move, copy."
        )

    with connect() as db:
        # Validate source path requires read_write scope
        try:
            canonical_src, src_folder = validate_and_resolve_path(
                body.source_path,
                required_scope="read_write",
                db=db
            )
        except PermissionError as e:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(e))
        except ValueError as e:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

        if not canonical_src.exists():
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Source path not found: '{canonical_src.name}'")

        # Destination validation if provided
        canonical_dest: Optional[Path] = None
        if action_type_l in {"rename", "move", "copy"}:
            if not body.destination_path or not body.destination_path.strip():
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Action '{action_type_l}' requires a valid 'destination_path'."
                )

            raw_dest = body.destination_path.strip()

            if action_type_l == "rename":
                # For rename, destination can be a new filename or a path in the same parent directory
                dest_p = Path(raw_dest)
                if dest_p.is_absolute():
                    # Destination parent must match source parent
                    if dest_p.parent.resolve() != canonical_src.parent.resolve():
                        raise HTTPException(
                            status_code=status.HTTP_400_BAD_REQUEST,
                            detail="Rename action cannot change file directory. Use 'move' instead."
                        )
                    new_name = dest_p.name
                else:
                    new_name = raw_dest

                # Validate filename characters
                if ".." in new_name or "/" in new_name or "\\" in new_name:
                    raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="New filename cannot contain path traversal characters.")
                if INVALID_FILENAME_CHARS.search(new_name):
                    raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="New filename contains illegal Windows characters.")
                if RESERVED_DEVICE_NAMES.match(new_name):
                    raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"'{new_name}' is a reserved Windows device name.")
                if new_name.endswith(".") or new_name.endswith(" "):
                    raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Filename cannot end with a period or space.")

                canonical_dest = canonical_src.parent / new_name

            else:  # move or copy
                dest_p = Path(raw_dest)
                # Parent of destination must reside in an active permitted read_write folder
                try:
                    if dest_p.exists() and dest_p.is_dir():
                        target_parent = dest_p
                        canonical_dest = target_parent / canonical_src.name
                    else:
                        target_parent = dest_p.parent
                        canonical_dest = dest_p

                    # Validate target directory resides in permitted read_write folder
                    resolved_dest_parent, _ = validate_and_resolve_path(
                        target_parent,
                        required_scope="read_write",
                        db=db
                    )
                    canonical_dest = resolved_dest_parent / canonical_dest.name
                except PermissionError as e:
                    raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(e))
                except ValueError as e:
                    raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

        # Risk scoring
        risk_map = {"delete": 85, "move": 65, "rename": 40, "copy": 30}
        risk_score = risk_map.get(action_type_l, 50)

        now = now_iso()
        now_dt = datetime.now(timezone.utc)
        expires_at = (now_dt + timedelta(minutes=15)).isoformat()
        action_uuid = f"act-{secrets.token_hex(8)}"

        # 1. Insert into unified approvals table
        approval_cur = db.execute(
            """INSERT INTO approvals (
                agent_id, action, target, payload, reason,
                risk_score, status, expires_at, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, 'PENDING', ?, ?)""",
            (
                "agent-file-explorer",
                f"FILE_{action_type_l.upper()}",
                str(canonical_src),
                json.dumps({
                    "action_type": action_type_l,
                    "source_path": str(canonical_src),
                    "destination_path": str(canonical_dest) if canonical_dest else None,
                    "action_uuid": action_uuid
                }),
                body.reason or f"Request to {action_type_l} target: {canonical_src.name}",
                risk_score,
                expires_at,
                now
            )
        )
        approval_id = approval_cur.lastrowid

        # 2. Insert into file_explorer_actions table
        db.execute(
            """INSERT INTO file_explorer_actions (
                action_uuid, action_type, source_path, destination_path,
                approval_id, params_json, status, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, 'PENDING_APPROVAL', ?)""",
            (
                action_uuid,
                action_type_l,
                str(canonical_src),
                str(canonical_dest) if canonical_dest else None,
                approval_id,
                json.dumps({
                    "reason": body.reason,
                    "expires_at": expires_at,
                    "risk_score": risk_score
                }),
                now
            )
        )
        db.commit()

        # Audit log
        actor_name = user.get("username", "secops-operator")
        record_audit_entry(
            db,
            actor=actor_name,
            action=f"FILE_ACTION_REQUESTED_{action_type_l.upper()}",
            resource=str(canonical_src),
            details={
                "action_uuid": action_uuid,
                "approval_id": approval_id,
                "action_type": action_type_l,
                "destination_path": str(canonical_dest) if canonical_dest else None,
                "risk_score": risk_score
            }
        )

        return {
            "message": f"Action '{action_type_l}' submitted for Human-in-the-Loop operator approval.",
            "action_uuid": action_uuid,
            "approval_id": approval_id,
            "action_type": action_type_l,
            "source_path": str(canonical_src),
            "destination_path": str(canonical_dest) if canonical_dest else None,
            "status": "PENDING_APPROVAL",
            "risk_score": risk_score,
            "expires_at": expires_at
        }


@router.post("/actions/{action_id}/decision")
def decide_file_action(
    action_id: str,
    body: FileActionDecisionRequest,
    user: Dict[str, Any] = Depends(require_file_operator)
):
    """
    Operator approves or rejects a pending File Explorer action.
    If APPROVED:
      - Strictly re-validates source and destination against active read_write permitted folders.
      - Dispatches atomic file operation (delete, rename, move, copy).
      - Updates approvals and file_explorer_actions tables and records cryptographic audit trail.
    AI agents are strictly forbidden from approving their own actions.
    """
    decision_u = body.decision.strip().upper()
    if decision_u not in {"APPROVE", "REJECT"}:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Decision must be 'APPROVE' or 'REJECT'."
        )

    operator_name = user.get("username", "secops-operator")
    user_role = user.get("role", "operator")

    # Zero-Trust Constraint: AI agents cannot approve their own actions
    if user_role == "agent" or "agent" in operator_name.lower():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Zero-Trust Policy Violation: AI agents cannot approve file operations. Operator review is strictly required."
        )

    with connect() as db:
        # Locate action by action_uuid or integer id
        act = db.execute(
            "SELECT * FROM file_explorer_actions WHERE action_uuid = ? OR id = ?",
            (action_id, action_id)
        ).fetchone()

        if not act:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"File Explorer action '{action_id}' not found."
            )

        if act["status"] != "PENDING_APPROVAL":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Action '{action_id}' already resolved as '{act['status']}'."
            )

        # Check approval expiration
        now = now_iso()
        now_dt = datetime.now(timezone.utc)
        params = json.loads(act["params_json"] or "{}")
        expires_at_str = params.get("expires_at")

        if expires_at_str:
            try:
                exp_dt = datetime.fromisoformat(expires_at_str.replace("Z", "+00:00"))
                if exp_dt < now_dt:
                    db.execute(
                        "UPDATE file_explorer_actions SET status = 'EXPIRED', completed_at = ? WHERE id = ?",
                        (now, act["id"])
                    )
                    if act["approval_id"]:
                        db.execute(
                            "UPDATE approvals SET status = 'EXPIRED' WHERE id = ?",
                            (act["approval_id"],)
                        )
                    db.commit()
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail=f"Approval request '{action_id}' has expired and cannot be executed."
                    )
            except HTTPException:
                raise
            except Exception:
                pass

        # Handle REJECT
        if decision_u == "REJECT":
            db.execute(
                "UPDATE file_explorer_actions SET status = 'REJECTED', completed_at = ? WHERE id = ?",
                (now, act["id"])
            )
            if act["approval_id"]:
                db.execute(
                    "UPDATE approvals SET status = 'REJECTED', approver = ?, decision_note = ?, expires_at = ? WHERE id = ?",
                    (operator_name, body.reason or "Rejected by operator", now, act["approval_id"])
                )
            db.commit()

            record_audit_entry(
                db,
                actor=operator_name,
                action=f"FILE_ACTION_REJECTED_{act['action_type'].upper()}",
                resource=act["source_path"],
                details={
                    "action_uuid": act["action_uuid"],
                    "decision": "REJECTED",
                    "reason": body.reason
                }
            )

            return {
                "message": f"Action '{act['action_uuid']}' rejected by operator {operator_name}.",
                "action_uuid": act["action_uuid"],
                "status": "REJECTED"
            }

        # Handle APPROVE: Critical Zero-Trust Re-Validation before execution
        action_type = act["action_type"].lower()
        source_str = act["source_path"]
        dest_str = act["destination_path"]

        # Re-validate source path strictly against active permitted folders with read_write scope
        try:
            canonical_src, _ = validate_and_resolve_path(source_str, required_scope="read_write", db=db)
        except Exception as e:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Zero-Trust re-validation failed for source path: {str(e)}"
            )

        if not canonical_src.exists():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Source path no longer exists on disk: {canonical_src.name}"
            )

        canonical_dest: Optional[Path] = None
        if dest_str:
            try:
                dest_p = Path(dest_str)
                # Re-validate destination parent against active permitted folders with read_write scope
                canonical_dest_parent, _ = validate_and_resolve_path(dest_p.parent, required_scope="read_write", db=db)
                canonical_dest = canonical_dest_parent / dest_p.name
            except Exception as e:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Zero-Trust re-validation failed for destination path: {str(e)}"
                )

        # Atomic Execution Dispatch
        try:
            if action_type == "delete":
                if canonical_src.is_file():
                    os.remove(canonical_src)
                elif canonical_src.is_dir():
                    shutil.rmtree(canonical_src)
                else:
                    raise FileNotFoundError(f"Source does not exist: {canonical_src}")

            elif action_type == "rename":
                if not canonical_dest:
                    raise ValueError("Destination path missing for rename.")
                if canonical_dest.exists():
                    raise FileExistsError(f"Target '{canonical_dest.name}' already exists.")
                os.rename(canonical_src, canonical_dest)

            elif action_type == "move":
                if not canonical_dest:
                    raise ValueError("Destination path missing for move.")
                shutil.move(str(canonical_src), str(canonical_dest))

            elif action_type == "copy":
                if not canonical_dest:
                    raise ValueError("Destination path missing for copy.")
                if canonical_src.is_file():
                    shutil.copy2(str(canonical_src), str(canonical_dest))
                elif canonical_src.is_dir():
                    shutil.copytree(str(canonical_src), str(canonical_dest))

            else:
                raise ValueError(f"Unknown action type '{action_type}'.")

        except Exception as exec_err:
            db.execute(
                "UPDATE file_explorer_actions SET status = 'FAILED', error_details = ?, completed_at = ? WHERE id = ?",
                (str(exec_err), now, act["id"])
            )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Execution error performing '{action_type}': {str(exec_err)}"
            )

        # Execution succeeded: Update state and log audit
        db.execute(
            """UPDATE file_explorer_actions
               SET status = 'COMPLETED', result_json = ?, completed_at = ?
               WHERE id = ?""",
            (
                json.dumps({
                    "executed_by": operator_name,
                    "source": str(canonical_src),
                    "destination": str(canonical_dest) if canonical_dest else None
                }),
                now,
                act["id"]
            )
        )

        if act["approval_id"]:
            db.execute(
                """UPDATE approvals
                   SET status = 'APPROVED', approver = ?, decision_note = ?, expires_at = ?
                   WHERE id = ?""",
                (operator_name, body.reason or "Approved by operator", now, act["approval_id"])
            )
        db.commit()

        record_audit_entry(
            db,
            actor=operator_name,
            action=f"FILE_ACTION_EXECUTED_{action_type.upper()}",
            resource=str(canonical_src),
            details={
                "action_uuid": act["action_uuid"],
                "action_type": action_type,
                "destination": str(canonical_dest) if canonical_dest else None,
                "decision": "APPROVED"
            }
        )

        return {
            "message": f"Action '{act['action_uuid']}' ({action_type}) approved and executed successfully.",
            "action_uuid": act["action_uuid"],
            "status": "COMPLETED",
            "action_type": action_type,
            "source_path": str(canonical_src),
            "destination_path": str(canonical_dest) if canonical_dest else None
        }


# =============================================================================
# 8. FOLDER CREATION ENDPOINT
# =============================================================================

@router.post("/actions/create-folder", status_code=status.HTTP_201_CREATED)
def create_folder_endpoint(
    body: CreateFolderRequest,
    user: Dict[str, Any] = Depends(require_file_operator)
):
    """
    Creates a new directory inside an authorized folder with read_write permissions.
    Strictly prevents directory traversal, invalid Windows characters, and reserved names.
    """
    name = (body.folder_name or "").strip()
    if not name:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Folder name cannot be empty."
        )

    # Validate directory name for Windows security
    if ".." in name or "/" in name or "\\" in name:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Folder name cannot contain path traversal or separator characters ('..', '/', '\\')."
        )
    if INVALID_FILENAME_CHARS.search(name):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Folder name contains illegal Windows characters (< > : \" / \\ | ? * or control characters)."
        )
    if RESERVED_DEVICE_NAMES.match(name):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"'{name}' is a reserved Windows device name (CON, PRN, AUX, NUL, COM1-9, LPT1-9)."
        )
    if name.endswith(".") or name.endswith(" "):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Folder name cannot end with a period or space on Windows."
        )

    with connect() as db:
        # Validate parent path has read_write scope
        try:
            canonical_parent, parent_folder = validate_and_resolve_path(
                body.parent_folder_path,
                required_scope="read_write",
                db=db
            )
        except PermissionError as e:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(e))
        except ValueError as e:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

        if not canonical_parent.exists():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Parent directory not found: '{canonical_parent}'"
            )
        if not canonical_parent.is_dir():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Parent path is a file, not a directory: '{canonical_parent.name}'"
            )

        new_folder_path = canonical_parent / name

        # Prevent overwriting existing directory
        if new_folder_path.exists():
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Folder '{name}' already exists at target location."
            )

        # Enforce that newly created directory still resides within authorized root
        folder_root = Path(parent_folder["canonical_path"]).resolve()
        try:
            new_folder_path.resolve().relative_to(folder_root)
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Creation target escapes authorized folder boundary."
            )

        try:
            os.makedirs(new_folder_path, exist_ok=False)
        except Exception as e:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Failed to create directory: {str(e)}"
            )

        actor_name = user.get("username", "secops-operator")
        record_audit_entry(
            db,
            actor=actor_name,
            action="FILE_FOLDER_CREATED",
            resource=str(new_folder_path),
            details={
                "folder_name": name,
                "parent_path": str(canonical_parent),
                "permitted_folder_id": parent_folder["folder_id"]
            }
        )

        return {
            "message": f"Folder '{name}' created successfully.",
            "folder_name": name,
            "folder_path": str(new_folder_path),
            "parent_path": str(canonical_parent),
            "status": "CREATED"
        }
