"""backend/tests/test_file_explorer_routes.py
Comprehensive test suite for AgentShield Windows File Explorer REST API routes.
Verifies all 16 required test scenarios:
1. Folder authorization.
2. Folder listing and revocation.
3. Unauthorized API requests.
4. File search and pagination.
5. Document reading.
6. DLP-protected summarization.
7. Duplicate detection.
8. SHA-256 and malware scan response.
9. Approval request creation.
10. Approval rejection.
11. Approval execution.
12. Expired approval handling.
13. Path traversal rejection.
14. Symlink escape prevention.
15. Read-only folder write rejection.
16. API validation and error responses.
"""

import os
import sys
import json
from pathlib import Path
from datetime import datetime, timezone, timedelta
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.db.database import init_db, connect, now_iso
from app.core.auth import create_access_token


@pytest.fixture(scope="module", autouse=True)
def setup_test_db():
    init_db()
    with connect() as db:
        db.execute("DELETE FROM file_permitted_folders")
        db.execute("DELETE FROM file_explorer_actions")
        db.execute("DELETE FROM file_security_scans")
        db.commit()


@pytest.fixture
def client():
    return TestClient(app)


@pytest.fixture
def admin_token():
    return create_access_token({"username": "admin", "role": "admin"})


@pytest.fixture
def auth_headers(admin_token):
    return {"Authorization": f"Bearer {admin_token}"}


@pytest.fixture
def agent_headers():
    token = create_access_token({"username": "amoja-agent-01", "role": "agent"})
    return {"Authorization": f"Bearer {token}"}


# =============================================================================
# TEST 1: FOLDER AUTHORIZATION
# =============================================================================

def test_01_folder_authorization(client, auth_headers, tmp_path):
    """Verifies that an operator can authorize a new folder with read_write or read_only scope."""
    test_dir = tmp_path / "authorized_docs"
    test_dir.mkdir()

    payload = {
        "folder_path": str(test_dir),
        "display_name": "Test Documents",
        "access_scope": "read_write"
    }

    res = client.post("/api/file-explorer/folders", json=payload, headers=auth_headers)
    assert res.status_code == 201, res.text
    data = res.json()
    assert "folder" in data
    assert data["folder"]["display_name"] == "Test Documents"
    assert data["folder"]["access_scope"] == "read_write"
    assert "folder_id" in data["folder"]

    # Verify database state
    with connect() as db:
        row = db.execute("SELECT * FROM file_permitted_folders WHERE folder_id = ?", (data["folder"]["folder_id"],)).fetchone()
        assert row is not None
        assert row["is_active"] == 1
        assert row["access_scope"] == "read_write"


# =============================================================================
# TEST 2: FOLDER LISTING AND REVOCATION
# =============================================================================

def test_02_folder_listing_and_revocation(client, auth_headers, tmp_path):
    """Verifies listing active folders and revoking folder authorization."""
    test_dir = tmp_path / "to_revoke"
    test_dir.mkdir()

    # Authorize
    auth_res = client.post("/api/file-explorer/folders", json={
        "folder_path": str(test_dir),
        "display_name": "Temporary Revoke Folder",
        "access_scope": "read_only"
    }, headers=auth_headers)
    assert auth_res.status_code == 201
    folder_id = auth_res.json()["folder"]["folder_id"]

    # List active
    list_res = client.get("/api/file-explorer/folders", headers=auth_headers)
    assert list_res.status_code == 200
    folders = list_res.json()["folders"]
    assert any(f["folder_id"] == folder_id for f in folders)

    # Revoke
    del_res = client.delete(f"/api/file-explorer/folders/{folder_id}", headers=auth_headers)
    assert del_res.status_code == 200
    assert del_res.json()["status"] == "REVOKED"

    # List active again - should be excluded
    list_after = client.get("/api/file-explorer/folders", headers=auth_headers)
    assert not any(f["folder_id"] == folder_id for f in list_after.json()["folders"])


# =============================================================================
# TEST 3: UNAUTHORIZED API REQUESTS
# =============================================================================

def test_03_unauthorized_api_requests(client):
    """Verifies that API requests without authorization or with invalid tokens return 401."""
    # No Authorization header
    res_no_auth = client.get("/api/file-explorer/folders")
    assert res_no_auth.status_code == 401

    # Invalid token format / signature
    res_bad_token = client.get(
        "/api/file-explorer/folders",
        headers={"Authorization": "Bearer invalid.token.payload"}
    )
    assert res_bad_token.status_code == 401

    # Write attempt without auth
    res_write_no_auth = client.post("/api/file-explorer/folders", json={"folder_path": "C:\\temp"})
    assert res_write_no_auth.status_code == 401


# =============================================================================
# TEST 4: FILE SEARCH AND PAGINATION
# =============================================================================

def test_04_file_search_and_pagination(client, auth_headers, tmp_path):
    """Verifies file searching by query, extension, size, and pagination."""
    search_dir = tmp_path / "search_sandbox"
    search_dir.mkdir()

    # Create mock files
    (search_dir / "financial_report_2026.txt").write_text("Revenue report content", encoding="utf-8")
    (search_dir / "annual_budget.csv").write_text("item,cost\nserver,500", encoding="utf-8")
    (search_dir / "security_notes.md").write_text("Notes on zero trust", encoding="utf-8")
    (search_dir / "system_telemetry.json").write_text('{"event": "login"}', encoding="utf-8")

    # Authorize folder
    auth_res = client.post("/api/file-explorer/folders", json={
        "folder_path": str(search_dir),
        "display_name": "Search Sandbox",
        "access_scope": "read_only"
    }, headers=auth_headers)
    fld_id = auth_res.json()["folder"]["folder_id"]

    # 1. Search by filename query within this folder
    res_q = client.get(f"/api/file-explorer/search?query=financial&folder_id={fld_id}", headers=auth_headers)
    assert res_q.status_code == 200
    data_q = res_q.json()
    assert len(data_q["results"]) == 1
    assert data_q["results"][0]["filename"] == "financial_report_2026.txt"

    # 2. Search by extension within this folder
    res_ext = client.get(f"/api/file-explorer/search?extension=.csv&folder_id={fld_id}", headers=auth_headers)
    assert res_ext.status_code == 200
    data_ext = res_ext.json()
    assert len(data_ext["results"]) == 1
    assert all(r["extension"] == ".csv" for r in data_ext["results"])

    # 3. Pagination (limit=2, offset=0, then offset=2)
    res_p1 = client.get(f"/api/file-explorer/search?limit=2&offset=0&folder_id={fld_id}", headers=auth_headers)
    assert res_p1.status_code == 200
    assert len(res_p1.json()["results"]) == 2

    res_p2 = client.get(f"/api/file-explorer/search?limit=2&offset=2&folder_id={fld_id}", headers=auth_headers)
    assert res_p2.status_code == 200
    assert len(res_p2.json()["results"]) == 2


# =============================================================================
# TEST 5: DOCUMENT READING
# =============================================================================

def test_05_document_reading(client, auth_headers, tmp_path):
    """Verifies safe text extraction from an authorized document."""
    read_dir = tmp_path / "read_sandbox"
    read_dir.mkdir()

    doc_file = read_dir / "sample_policy.txt"
    doc_file.write_text("Zero-Trust Architecture Document: All requests must be verified.", encoding="utf-8")

    client.post("/api/file-explorer/folders", json={
        "folder_path": str(read_dir),
        "display_name": "Read Sandbox",
        "access_scope": "read_only"
    }, headers=auth_headers)

    res = client.post("/api/file-explorer/read", json={
        "file_path": str(doc_file),
        "max_chars": 5000
    }, headers=auth_headers)

    assert res.status_code == 200
    data = res.json()
    assert data["filename"] == "sample_policy.txt"
    assert "Zero-Trust Architecture" in data["extracted_text"]
    assert data["size_bytes"] > 0
    assert not data["truncated"]


# =============================================================================
# TEST 6: DLP-PROTECTED SUMMARIZATION
# =============================================================================

def test_06_dlp_protected_summarization(client, auth_headers, tmp_path):
    """Verifies that document summarization scrubs secrets with DLP prior to model consumption."""
    dlp_dir = tmp_path / "dlp_sandbox"
    dlp_dir.mkdir()

    confidential_file = dlp_dir / "incident_report.txt"
    # Content contains API keys, emails, and credentials
    sensitive_content = (
        "CONFIDENTIAL INCIDENT INVESTIGATION REPORT\n"
        "Lead Analyst: secops-lead@agentshield.corp\n"
        "Root Cause: Leaked API token sk-live-abcdef1234567890abcdef1234567890\n"
        "Compromised AWS Key: AKIAIOSFODNN7EXAMPLE\n"
        "Financial: Credit Card 4111111111111111\n"
        "Recommendations: Rotate all production credentials and enforce 2FA immediately."
    )
    confidential_file.write_text(sensitive_content, encoding="utf-8")

    client.post("/api/file-explorer/folders", json={
        "folder_path": str(dlp_dir),
        "display_name": "DLP Sandbox",
        "access_scope": "read_only"
    }, headers=auth_headers)

    res = client.post("/api/file-explorer/summarize", json={
        "file_path": str(confidential_file)
    }, headers=auth_headers)

    assert res.status_code == 200
    data = res.json()
    assert data["dlp_sanitized"] is True
    assert data["dlp_violations_found"] >= 2

    # Ensure raw secrets are scrubbed
    assert "sk-live-abcdef" not in data["sanitized_text"]
    assert "AKIAIOSFODNN7EXAMPLE" not in data["sanitized_text"]
    assert "4111111111111111" not in data["sanitized_text"]
    assert "[REDACTED_" in data["sanitized_text"]
    assert "summary" in data


# =============================================================================
# TEST 7: DUPLICATE DETECTION
# =============================================================================

def test_07_duplicate_detection(client, auth_headers, tmp_path):
    """Verifies read-only duplicate file detection grouping by byte size and SHA-256."""
    dup_dir = tmp_path / "dup_sandbox"
    dup_dir.mkdir()

    content = "Identical binary backup content 2026." * 50
    (dup_dir / "backup_original.dat").write_text(content, encoding="utf-8")
    (dup_dir / "backup_copy1.dat").write_text(content, encoding="utf-8")
    (dup_dir / "backup_copy2.dat").write_text(content, encoding="utf-8")
    (dup_dir / "different_file.dat").write_text("Completely unique file data", encoding="utf-8")

    auth_res = client.post("/api/file-explorer/folders", json={
        "folder_path": str(dup_dir),
        "display_name": "Duplicate Sandbox",
        "access_scope": "read_only"
    }, headers=auth_headers)
    fld_id = auth_res.json()["folder"]["folder_id"]

    res = client.post("/api/file-explorer/duplicates", json={
        "folder_id": fld_id,
        "min_size_bytes": 10
    }, headers=auth_headers)

    assert res.status_code == 200
    data = res.json()
    assert data["total_duplicate_sets"] >= 1
    assert data["reclaimable_bytes"] > 0
    # The duplicate set should have count of 3 files
    dup_set = data["duplicate_sets"][0]
    assert dup_set["count"] == 3


# =============================================================================
# TEST 8: SHA-256 AND MALWARE SCAN RESPONSE
# =============================================================================

def test_08_sha256_and_malware_scan_response(client, auth_headers, tmp_path):
    """Verifies calculation of SHA-256, entropy, and double-extension threat detection."""
    scan_dir = tmp_path / "scan_sandbox"
    scan_dir.mkdir()

    # 1. Benign file
    benign_file = scan_dir / "whitepaper.pdf"
    benign_file.write_bytes(b"%PDF-1.4 Clean document test bytes")

    # 2. Deceptive double-extension file
    suspicious_file = scan_dir / "invoice.pdf.exe"
    suspicious_file.write_bytes(b"MZ\x90\x00executable masquerading payload")

    client.post("/api/file-explorer/folders", json={
        "folder_path": str(scan_dir),
        "display_name": "Scanner Sandbox",
        "access_scope": "read_only"
    }, headers=auth_headers)

    # Scan benign file
    res_benign = client.post("/api/file-explorer/scan", json={"file_path": str(benign_file)}, headers=auth_headers)
    assert res_benign.status_code == 200
    data_b = res_benign.json()
    assert len(data_b["sha256_hash"]) == 64
    assert "entropy_score" in data_b
    assert data_b["verdict"] in {"CLEAN", "BENIGN"}

    # Scan suspicious file
    res_susp = client.post("/api/file-explorer/scan", json={"file_path": str(suspicious_file)}, headers=auth_headers)
    assert res_susp.status_code == 200
    data_s = res_susp.json()
    assert data_s["verdict"] in {"SUSPICIOUS", "MALICIOUS"}
    assert any("double extension" in f.lower() or "executable" in f.lower() for f in data_s["findings"])


# =============================================================================
# TEST 9: APPROVAL REQUEST CREATION
# =============================================================================

def test_09_approval_request_creation(client, auth_headers, tmp_path):
    """Verifies creating an action ticket for sensitive file deletion with PENDING_APPROVAL status."""
    act_dir = tmp_path / "action_sandbox"
    act_dir.mkdir()

    target_file = act_dir / "to_delete.txt"
    target_file.write_text("Temporary file slated for deletion", encoding="utf-8")

    client.post("/api/file-explorer/folders", json={
        "folder_path": str(act_dir),
        "display_name": "Action Sandbox",
        "access_scope": "read_write"
    }, headers=auth_headers)

    res = client.post("/api/file-explorer/actions/request", json={
        "action_type": "delete",
        "source_path": str(target_file),
        "reason": "Cleanup of temporary logs"
    }, headers=auth_headers)

    assert res.status_code == 201
    data = res.json()
    assert data["status"] == "PENDING_APPROVAL"
    assert data["action_type"] == "delete"
    assert "action_uuid" in data
    assert "approval_id" in data
    assert data["risk_score"] == 85

    # File must NOT be deleted yet
    assert target_file.exists()


# =============================================================================
# TEST 10: APPROVAL REJECTION
# =============================================================================

def test_10_approval_rejection(client, auth_headers, tmp_path):
    """Verifies operator rejecting a file action leaves the file intact and updates status."""
    act_dir = tmp_path / "reject_sandbox"
    act_dir.mkdir()

    target_file = act_dir / "important_contract.txt"
    target_file.write_text("Critical contract content", encoding="utf-8")

    client.post("/api/file-explorer/folders", json={
        "folder_path": str(act_dir),
        "display_name": "Reject Sandbox",
        "access_scope": "read_write"
    }, headers=auth_headers)

    req_res = client.post("/api/file-explorer/actions/request", json={
        "action_type": "delete",
        "source_path": str(target_file),
        "reason": "Mistaken deletion"
    }, headers=auth_headers)
    action_uuid = req_res.json()["action_uuid"]

    # Operator decides REJECT
    dec_res = client.post(f"/api/file-explorer/actions/{action_uuid}/decision", json={
        "decision": "REJECT",
        "reason": "File is critical business asset. Deletion denied."
    }, headers=auth_headers)

    assert dec_res.status_code == 200
    assert dec_res.json()["status"] == "REJECTED"

    # Verify file still exists on disk
    assert target_file.exists()


# =============================================================================
# TEST 11: APPROVAL EXECUTION
# =============================================================================

def test_11_approval_execution(client, auth_headers, tmp_path):
    """Verifies that approving a pending delete action atomically deletes the file and logs audit."""
    act_dir = tmp_path / "exec_sandbox"
    act_dir.mkdir()

    target_file = act_dir / "stale_cache.tmp"
    target_file.write_text("Old cache", encoding="utf-8")

    client.post("/api/file-explorer/folders", json={
        "folder_path": str(act_dir),
        "display_name": "Exec Sandbox",
        "access_scope": "read_write"
    }, headers=auth_headers)

    req_res = client.post("/api/file-explorer/actions/request", json={
        "action_type": "delete",
        "source_path": str(target_file),
        "reason": "Authorized purge of cache"
    }, headers=auth_headers)
    action_uuid = req_res.json()["action_uuid"]

    # Operator decides APPROVE
    dec_res = client.post(f"/api/file-explorer/actions/{action_uuid}/decision", json={
        "decision": "APPROVE",
        "reason": "Verified safe to delete"
    }, headers=auth_headers)

    assert dec_res.status_code == 200
    assert dec_res.json()["status"] == "COMPLETED"

    # File must now be deleted from disk
    assert not target_file.exists()

    # Audit ledger verification
    with connect() as db:
        audit_row = db.execute(
            "SELECT * FROM audit_log WHERE action LIKE 'FILE_ACTION_EXECUTED_%' ORDER BY id DESC LIMIT 1"
        ).fetchone()
        assert audit_row is not None


# =============================================================================
# TEST 12: EXPIRED APPROVAL HANDLING
# =============================================================================

def test_12_expired_approval_handling(client, auth_headers, tmp_path):
    """Verifies that an expired action approval is rejected and cannot be executed."""
    act_dir = tmp_path / "expired_sandbox"
    act_dir.mkdir()
    target_file = act_dir / "expired_target.txt"
    target_file.write_text("Will expire", encoding="utf-8")

    client.post("/api/file-explorer/folders", json={
        "folder_path": str(act_dir),
        "display_name": "Expired Sandbox",
        "access_scope": "read_write"
    }, headers=auth_headers)

    req_res = client.post("/api/file-explorer/actions/request", json={
        "action_type": "delete",
        "source_path": str(target_file)
    }, headers=auth_headers)
    action_uuid = req_res.json()["action_uuid"]

    # Artificially expire the approval timestamp in the database
    past_iso = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
    with connect() as db:
        db.execute(
            "UPDATE file_explorer_actions SET params_json = ? WHERE action_uuid = ?",
            (json.dumps({"expires_at": past_iso}), action_uuid)
        )
        db.execute(
            "UPDATE approvals SET expires_at = ? WHERE target = ?",
            (past_iso, str(target_file.resolve()))
        )
        db.commit()

    # Attempt to decide on expired action
    dec_res = client.post(f"/api/file-explorer/actions/{action_uuid}/decision", json={
        "decision": "APPROVE"
    }, headers=auth_headers)

    assert dec_res.status_code in {400, 410}
    assert "expired" in dec_res.text.lower()
    # File must still exist
    assert target_file.exists()


# =============================================================================
# TEST 13: PATH TRAVERSAL REJECTION
# =============================================================================

def test_13_path_traversal_rejection(client, auth_headers, tmp_path):
    """Verifies that relative path traversal sequences are rejected."""
    safe_dir = tmp_path / "safe_dir"
    safe_dir.mkdir()

    client.post("/api/file-explorer/folders", json={
        "folder_path": str(safe_dir),
        "display_name": "Safe Root",
        "access_scope": "read_only"
    }, headers=auth_headers)

    # Path traversal attempt to read outside folder
    traversal_path = str(safe_dir) + "/../../Windows/System32/drivers/etc/hosts"
    res = client.post("/api/file-explorer/read", json={"file_path": traversal_path}, headers=auth_headers)
    assert res.status_code in {400, 403, 404}


# =============================================================================
# TEST 14: SYMLINK ESCAPE PREVENTION
# =============================================================================

def test_14_symlink_escape_prevention(client, auth_headers, tmp_path):
    """Verifies that accessing a symlink pointing outside authorized folders is denied."""
    inside_dir = tmp_path / "inside_permitted"
    inside_dir.mkdir()

    outside_dir = tmp_path / "outside_forbidden"
    outside_dir.mkdir()
    outside_file = outside_dir / "secret_keys.txt"
    outside_file.write_text("Super secret private key outside authorized zone", encoding="utf-8")

    client.post("/api/file-explorer/folders", json={
        "folder_path": str(inside_dir),
        "display_name": "Inside Permitted",
        "access_scope": "read_only"
    }, headers=auth_headers)

    symlink_path = inside_dir / "link_to_outside.txt"
    try:
        symlink_path.symlink_to(outside_file)
    except (OSError, NotImplementedError):
        pytest.skip("Creating symlinks requires Administrator privileges on Windows.")

    # Attempt to read through symlink
    res = client.post("/api/file-explorer/read", json={"file_path": str(symlink_path)}, headers=auth_headers)
    assert res.status_code == 403
    assert "outside authorized folders" in res.text.lower() or "access denied" in res.text.lower()


# =============================================================================
# TEST 15: READ-ONLY FOLDER WRITE REJECTION
# =============================================================================

def test_15_read_only_folder_write_rejection(client, auth_headers, tmp_path):
    """Verifies that write operations (delete request, create folder) on read_only folders are rejected."""
    ro_dir = tmp_path / "readonly_zone"
    ro_dir.mkdir()
    ro_file = ro_dir / "protected_doc.txt"
    ro_file.write_text("Cannot be deleted", encoding="utf-8")

    client.post("/api/file-explorer/folders", json={
        "folder_path": str(ro_dir),
        "display_name": "Read Only Zone",
        "access_scope": "read_only"
    }, headers=auth_headers)

    # 1. Attempt to request deletion inside read-only folder
    del_res = client.post("/api/file-explorer/actions/request", json={
        "action_type": "delete",
        "source_path": str(ro_file)
    }, headers=auth_headers)
    assert del_res.status_code == 403
    assert "read-only" in del_res.text.lower() or "scope violation" in del_res.text.lower()

    # 2. Attempt to create directory inside read-only folder
    create_res = client.post("/api/file-explorer/actions/create-folder", json={
        "parent_folder_path": str(ro_dir),
        "folder_name": "subfolder"
    }, headers=auth_headers)
    assert create_res.status_code == 403


# =============================================================================
# TEST 16: API VALIDATION AND ERROR RESPONSES
# =============================================================================

def test_16_api_validation_and_error_responses(client, auth_headers, agent_headers, tmp_path):
    """Verifies robust validation: invalid folder names, unsupported actions, and AI self-approval prevention."""
    valid_dir = tmp_path / "validation_dir"
    valid_dir.mkdir()

    client.post("/api/file-explorer/folders", json={
        "folder_path": str(valid_dir),
        "display_name": "Validation Root",
        "access_scope": "read_write"
    }, headers=auth_headers)

    # 1. Invalid Windows reserved folder names (CON, PRN, AUX, NUL, COM1)
    res_con = client.post("/api/file-explorer/actions/create-folder", json={
        "parent_folder_path": str(valid_dir),
        "folder_name": "CON"
    }, headers=auth_headers)
    assert res_con.status_code == 400
    assert "reserved" in res_con.text.lower()

    # 2. Illegal Windows characters (< > : " / \ | ? *)
    res_chars = client.post("/api/file-explorer/actions/create-folder", json={
        "parent_folder_path": str(valid_dir),
        "folder_name": "bad:folder*name"
    }, headers=auth_headers)
    assert res_chars.status_code == 400

    # 3. Unsupported action type
    res_bad_action = client.post("/api/file-explorer/actions/request", json={
        "action_type": "format_partition",
        "source_path": str(valid_dir)
    }, headers=auth_headers)
    assert res_bad_action.status_code == 400

    # 4. AI Agent Self-Approval Prevention
    # Create valid action request
    test_file = valid_dir / "agent_test.txt"
    test_file.write_text("Data", encoding="utf-8")
    req_res = client.post("/api/file-explorer/actions/request", json={
        "action_type": "delete",
        "source_path": str(test_file)
    }, headers=auth_headers)
    act_uuid = req_res.json()["action_uuid"]

    # AI agent attempts to approve its own action
    res_self_approval = client.post(
        f"/api/file-explorer/actions/{act_uuid}/decision",
        json={"decision": "APPROVE"},
        headers=agent_headers
    )
    assert res_self_approval.status_code == 403
    assert "ai agent" in res_self_approval.text.lower() or "operator review" in res_self_approval.text.lower()
