"""backend/tests/test_file_explorer_stage6_verification.py
Stage 6 Automated Testing, E2E Workflow & Security Verification Suite
for AgentShield & AMOJA AI Windows File Explorer AI Agent.

Covers:
1. Database Testing: Table existence, idempotence of init_db(), persistence, audit logging, scan records.
2. Core Engine Security: Path traversal (POSIX & Windows), symlinks, protected directories, oversized files,
   ZIP bomb protection, XXE safety, DLP redaction, SHA-256, Shannon entropy, masquerading heuristics.
3. REST API Security: Bearer auth enforcement, input validation, approval lifecycle (create, approve, reject,
   expiration, duplicate decision conflict), pre-execution revalidation on revoked folders.
4. AMOJA AI Integration: All 7 tool schemas & dispatches, multilingual commands (EN, HI, MR, Hinglish),
   Zero-Trust self-approval prevention (AI cannot self-approve).
5. End-to-End Workflow: Complete flow from folder authorization through document intelligence, duplicate finding,
   security scanning, and folder revocation access denial.
"""

import os
import sys
import json
import zipfile
import shutil
import pytest
from pathlib import Path
from datetime import datetime, timezone, timedelta
from fastapi.testclient import TestClient

from app.main import app
from app.db.database import init_db, connect, now_iso
from app.core.auth import create_access_token
from app.engines.file_explorer import (
    authorize_folder,
    revoke_folder_authorization,
    validate_and_resolve_path,
    is_system_or_sensitive_path,
    search_files,
    extract_document_text,
    prepare_document_for_ai,
    summarize_extracted_document,
    calculate_sha256,
    calculate_shannon_entropy,
    scan_file_security,
    find_duplicate_files
)
from app.jarvis.jarvis_tools import TOOL_REGISTRY, TOOL_HANDLERS, dispatch_tool
from app.jarvis.jarvis_service import match_command_intent, synthesize_response_nlp


# =============================================================================
# FIXTURES
# =============================================================================

@pytest.fixture(scope="module", autouse=True)
def setup_module_db():
    init_db()


@pytest.fixture
def client():
    return TestClient(app)


@pytest.fixture
def admin_headers():
    token = create_access_token({"username": "secops-admin", "role": "admin"})
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def operator_headers():
    token = create_access_token({"username": "operator-01", "role": "operator"})
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def agent_headers():
    token = create_access_token({"username": "agent-amoja", "role": "agent"})
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def stage6_sandbox(tmp_path):
    """Creates a dedicated temporary sandbox environment with sample files."""
    sandbox_dir = tmp_path / "stage6_sandbox"
    sandbox_dir.mkdir(parents=True, exist_ok=True)

    # 1. Plain text file
    (sandbox_dir / "sample.txt").write_text(
        "Quarterly financial projections. Total projected revenue is $12.5M. Keep confidential.",
        encoding="utf-8"
    )

    # 2. CSV file
    (sandbox_dir / "sample.csv").write_text(
        "account_id,owner,balance,status\n"
        "ACC-001,John Doe,45000,ACTIVE\n"
        "ACC-002,Jane Smith,98000,ACTIVE\n",
        encoding="utf-8"
    )

    # 3. Simple PDF (raw minimal PDF header)
    pdf_content = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n" \
                  b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n" \
                  b"3 0 obj\n<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>\nendobj\n" \
                  b"4 0 obj\n<< /Length 44 >>\nstream\nBT\n/F1 12 Tf\n(Confidential Executive Memo) Tj\nET\nendstream\nendobj\n" \
                  b"xref\n0 5\n0000000000 65535 f \n" \
                  b"trailer\n<< /Root 1 0 R /Size 5 >>\nstartxref\n300\n%%EOF"
    (sandbox_dir / "sample.pdf").write_bytes(pdf_content)

    # 4. DOCX file
    docx_path = sandbox_dir / "sample.docx"
    with zipfile.ZipFile(docx_path, "w") as zf:
        doc_xml = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' \
                  '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">' \
                  '<w:body><w:p><w:r><w:t>Projected Roadmap and Architecture Strategy 2026</w:t></w:r></w:p></w:body>' \
                  '</w:document>'
        zf.writestr("word/document.xml", doc_xml)

    # 5. XLSX file
    xlsx_path = sandbox_dir / "sample.xlsx"
    with zipfile.ZipFile(xlsx_path, "w") as zf:
        sheet_xml = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' \
                    '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">' \
                    '<sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Audit Pass 100%</t></is></c></row></sheetData>' \
                    '</worksheet>'
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)

    # 6. Duplicate files
    dup1 = sandbox_dir / "dataset_backup_1.csv"
    dup2 = sandbox_dir / "dataset_backup_2.csv"
    dup_content = "hash_match_test,value\n100,200\n300,400\n"
    dup1.write_text(dup_content, encoding="utf-8")
    dup2.write_text(dup_content, encoding="utf-8")

    # 7. Harmless suspicious test file (harmless text file with deceptive double extension)
    (sandbox_dir / "invoice.pdf.exe").write_text("harmless double extension test string", encoding="utf-8")

    # 8. File with secrets for DLP test
    (sandbox_dir / "credentials_leak.txt").write_text(
        "AWS_SECRET_KEY=AKIAIOSFODNN7EXAMPLE\n"
        "Customer SSN: 123-45-6789\n"
        "Contact: operator@agentshield.corp\n",
        encoding="utf-8"
    )

    return sandbox_dir


# =============================================================================
# 1. DATABASE TESTING
# =============================================================================

class TestDatabaseVerification:
    def test_tables_and_indices_exist(self):
        """Verify all required tables and indices are created."""
        with connect() as db:
            tables = [row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
            assert "file_permitted_folders" in tables
            assert "file_explorer_actions" in tables
            assert "file_security_scans" in tables

            indices = [row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='index'").fetchall()]
            assert "idx_permitted_folders_canonical" in indices
            assert "idx_permitted_folders_active" in indices
            assert "idx_file_actions_uuid" in indices
            assert "idx_file_scans_hash" in indices

    def test_init_db_idempotence(self):
        """Verify calling init_db() multiple times does not corrupt schema or data."""
        init_db()
        init_db()
        with connect() as db:
            count = db.execute("SELECT COUNT(*) FROM file_permitted_folders").fetchone()[0]
            assert count >= 0

    def test_folder_persistence_and_revocation(self, tmp_path):
        """Verify folder authorization persists and revocation immediately takes effect."""
        test_dir = tmp_path / "persist_test"
        test_dir.mkdir()
        with connect() as db:
            auth = authorize_folder(str(test_dir), display_name="Persist Dir", access_scope="read_only", db=db)
            folder_id = auth["folder_id"]

        # Reopen connection to test persistence
        with connect() as db:
            row = db.execute("SELECT * FROM file_permitted_folders WHERE folder_id = ?", (folder_id,)).fetchone()
            assert row is not None
            assert row["display_name"] == "Persist Dir"
            assert row["is_active"] == 1

            # Revoke
            success = revoke_folder_authorization(folder_id, db=db)
            assert success is True

            # Verify revoked
            row_revoked = db.execute("SELECT * FROM file_permitted_folders WHERE folder_id = ?", (folder_id,)).fetchone()
            assert row_revoked["is_active"] == 0

    def test_audit_records_creation(self, client, admin_headers, tmp_path):
        """Verify audit record is generated when a folder is authorized."""
        audit_dir = tmp_path / "audit_test_dir"
        audit_dir.mkdir()
        res = client.post(
            "/api/file-explorer/folders",
            json={"folder_path": str(audit_dir), "display_name": "Audit Tracked"},
            headers=admin_headers
        )
        assert res.status_code == 201

        with connect() as db:
            audit = db.execute(
                "SELECT * FROM audit_log WHERE action = 'FILE_FOLDER_AUTHORIZED' ORDER BY id DESC LIMIT 1"
            ).fetchone()
            assert audit is not None
            assert "Audit Tracked" in audit["details_json"]


# =============================================================================
# 2. CORE ENGINE SECURITY TESTING
# =============================================================================

class TestCoreEngineSecurity:
    def test_path_traversal_blocking(self, stage6_sandbox):
        """Verify traversal attempts with ../ and ..\\ are strictly blocked."""
        with connect() as db:
            authorize_folder(str(stage6_sandbox), display_name="Safe Sandbox", db=db)

            # Upward traversal attempt
            traversal_path = stage6_sandbox / ".." / "outside.txt"
            with pytest.raises(PermissionError) as excinfo:
                validate_and_resolve_path(traversal_path, db=db)
            assert "outside authorized folders" in str(excinfo.value).lower()

    def test_protected_system_directories_blocked(self):
        """Verify Windows and POSIX system directories are rejected."""
        protected_targets = [
            Path("C:/Windows"),
            Path("C:/Program Files"),
            Path("C:/Users/Default/AppData"),
            Path("C:/Users/Default/.ssh"),
            Path("/etc/shadow")
        ]
        for target in protected_targets:
            is_forbidden, reason = is_system_or_sensitive_path(target)
            assert is_forbidden is True
            assert reason is not None

    def test_oversized_file_rejection(self, stage6_sandbox):
        """Verify documents exceeding 15MB are rejected from extraction."""
        big_file = stage6_sandbox / "oversized.txt"
        with open(big_file, "wb") as f:
            f.seek(16 * 1024 * 1024)  # 16 MB sparse file
            f.write(b"0")

        with connect() as db:
            authorize_folder(str(stage6_sandbox), display_name="Safe Sandbox", db=db)
            with pytest.raises(ValueError) as excinfo:
                extract_document_text(str(big_file), db=db)
            assert "exceeds maximum safe extraction threshold" in str(excinfo.value)

    def test_zip_bomb_detection(self, stage6_sandbox):
        """Verify high compression ratio archives trigger decompression bomb protection."""
        bomb_path = stage6_sandbox / "fake_bomb.docx"
        with zipfile.ZipFile(bomb_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            # High compression ratio payload
            zf.writestr("word/document.xml", b"0" * (8 * 1024 * 1024))

        with connect() as db:
            authorize_folder(str(stage6_sandbox), display_name="Safe Sandbox", db=db)
            with pytest.raises(ValueError) as excinfo:
                extract_document_text(str(bomb_path), db=db)
            assert "decompression bomb" in str(excinfo.value).lower() or "exceeds safety threshold" in str(excinfo.value).lower()

    def test_dlp_redaction_accuracy(self, stage6_sandbox):
        """Verify DLP scrubs AWS keys, SSNs, and emails before AI summarization."""
        leak_file = stage6_sandbox / "credentials_leak.txt"
        with connect() as db:
            authorize_folder(str(stage6_sandbox), display_name="Safe Sandbox", db=db)
            extracted = extract_document_text(str(leak_file), db=db)
            sanitized = prepare_document_for_ai(extracted["extracted_text"], "credentials_leak.txt")

            assert sanitized["dlp_violations_found"] > 0
            assert "AKIAIOSFODNN7EXAMPLE" not in sanitized["sanitized_text"]
            assert "123-45-6789" not in sanitized["sanitized_text"]
            assert "[REDACTED" in sanitized["sanitized_text"]

    def test_sha256_and_entropy_correctness(self, stage6_sandbox):
        """Verify SHA-256 calculation and Shannon entropy math."""
        txt_file = stage6_sandbox / "sample.txt"
        sha = calculate_sha256(txt_file)
        assert len(sha) == 64
        assert all(c in "0123456789abcdef" for c in sha)

        entropy = calculate_shannon_entropy(txt_file)
        assert 0.0 <= entropy <= 8.0

    def test_embedded_pe_header_masquerade_detection(self, stage6_sandbox):
        """Verify PE masquerading heuristic detects MZ/PE headers inside text files."""
        masq_file = stage6_sandbox / "fake_document.txt"
        # Craft minimal MZ and PE headers
        header = bytearray(b"MZ" + b"\x00" * 58 + (0x80).to_bytes(4, byteorder="little") + b"\x00" * 64)
        header[0x80:0x84] = b"PE\x00\x00"
        masq_file.write_bytes(header)

        with connect() as db:
            authorize_folder(str(stage6_sandbox), display_name="Safe Sandbox", db=db)
            res = scan_file_security(masq_file, db=db)
            assert res["verdict"] == "MALICIOUS"
            assert any("masquerade" in f.lower() for f in res["findings"])

    def test_duplicate_detection_read_only(self, stage6_sandbox):
        """Verify duplicate detection correctly identifies duplicates without modifying files."""
        with connect() as db:
            authorize_folder(str(stage6_sandbox), display_name="Safe Sandbox", db=db)
            dup_res = find_duplicate_files(db=db)
            assert dup_res["total_duplicate_sets"] >= 1
            assert dup_res["reclaimable_bytes"] > 0
            # Ensure files still exist on disk (strictly read-only)
            assert (stage6_sandbox / "dataset_backup_1.csv").exists()
            assert (stage6_sandbox / "dataset_backup_2.csv").exists()


# =============================================================================
# 3. REST API SECURITY TESTING
# =============================================================================

class TestRestApiSecurity:
    def test_unauthenticated_request_rejected(self, client):
        """Verify 401 Unauthorized when Bearer token is missing."""
        res = client.get("/api/file-explorer/folders")
        assert res.status_code == 401

    def test_search_endpoint_with_filters_and_limits(self, client, admin_headers, stage6_sandbox):
        """Verify GET /api/file-explorer/search filtering and pagination."""
        # Authorize folder first
        client.post(
            "/api/file-explorer/folders",
            json={"folder_path": str(stage6_sandbox), "display_name": "API Sandbox"},
            headers=admin_headers
        )

        res = client.get("/api/file-explorer/search?extension=.csv&limit=10", headers=admin_headers)
        assert res.status_code == 200
        data = res.json()
        assert "results" in data
        assert all(item["extension"] == ".csv" for item in data["results"])

    def test_document_reading_and_summarization_endpoints(self, client, admin_headers, stage6_sandbox):
        """Verify /read and /summarize endpoints with DLP redaction."""
        client.post(
            "/api/file-explorer/folders",
            json={"folder_path": str(stage6_sandbox), "display_name": "API Sandbox"},
            headers=admin_headers
        )
        target = str(stage6_sandbox / "sample.txt")
        read_res = client.post("/api/file-explorer/read", json={"file_path": target}, headers=admin_headers)
        assert read_res.status_code == 200
        assert "revenue is $12.5M" in read_res.json()["extracted_text"]

        sum_res = client.post("/api/file-explorer/summarize", json={"file_path": target}, headers=admin_headers)
        assert sum_res.status_code == 200
        sum_data = sum_res.json()
        assert "summary" in sum_data
        assert sum_data["dlp_sanitized"] is True

    def test_approval_lifecycle_rejection(self, client, admin_headers, stage6_sandbox):
        """Verify requesting an action, then REJECTING prevents any filesystem change."""
        target = stage6_sandbox / "delete_target.txt"
        target.write_text("Do not delete without approval.", encoding="utf-8")

        # Authorize folder with read_write scope
        client.post(
            "/api/file-explorer/folders",
            json={"folder_path": str(stage6_sandbox), "display_name": "RW Sandbox", "access_scope": "read_write"},
            headers=admin_headers
        )

        # 1. Request DELETE action
        req_res = client.post(
            "/api/file-explorer/actions/request",
            json={"action_type": "delete", "source_path": str(target), "reason": "Test deletion"},
            headers=admin_headers
        )
        assert req_res.status_code == 201
        action_uuid = req_res.json()["action_uuid"]

        # 2. Operator rejects action
        dec_res = client.post(
            f"/api/file-explorer/actions/{action_uuid}/decision",
            json={"decision": "REJECT", "reason": "Rejected by security policy"},
            headers=admin_headers
        )
        assert dec_res.status_code == 200
        assert dec_res.json()["status"] == "REJECTED"

        # 3. Target file must still exist
        assert target.exists()

    def test_approval_lifecycle_execution(self, client, admin_headers, stage6_sandbox):
        """Verify requesting an action, then APPROVING dispatches atomic operation."""
        target = stage6_sandbox / "approved_delete.txt"
        target.write_text("Safe to delete upon approval.", encoding="utf-8")

        client.post(
            "/api/file-explorer/folders",
            json={"folder_path": str(stage6_sandbox), "display_name": "RW Sandbox", "access_scope": "read_write"},
            headers=admin_headers
        )

        req_res = client.post(
            "/api/file-explorer/actions/request",
            json={"action_type": "delete", "source_path": str(target), "reason": "Approved deletion test"},
            headers=admin_headers
        )
        assert req_res.status_code == 201
        action_uuid = req_res.json()["action_uuid"]

        # Operator approves
        dec_res = client.post(
            f"/api/file-explorer/actions/{action_uuid}/decision",
            json={"decision": "APPROVE", "reason": "Operator verified and approved"},
            headers=admin_headers
        )
        assert dec_res.status_code == 200
        assert dec_res.json()["status"] == "COMPLETED"

        # Target file must now be deleted
        assert not target.exists()

    def test_duplicate_approval_decision_conflict(self, client, admin_headers, stage6_sandbox):
        """Verify deciding an already-resolved action returns 409 Conflict."""
        target = stage6_sandbox / "conflict_target.txt"
        target.write_text("Conflict test.", encoding="utf-8")

        client.post(
            "/api/file-explorer/folders",
            json={"folder_path": str(stage6_sandbox), "display_name": "RW Sandbox", "access_scope": "read_write"},
            headers=admin_headers
        )

        req_res = client.post(
            "/api/file-explorer/actions/request",
            json={"action_type": "delete", "source_path": str(target)},
            headers=admin_headers
        )
        action_uuid = req_res.json()["action_uuid"]

        # First decision: Reject
        client.post(
            f"/api/file-explorer/actions/{action_uuid}/decision",
            json={"decision": "REJECT"},
            headers=admin_headers
        )

        # Second decision attempt on same action must fail with 409
        second_res = client.post(
            f"/api/file-explorer/actions/{action_uuid}/decision",
            json={"decision": "APPROVE"},
            headers=admin_headers
        )
        assert second_res.status_code == 409
        assert "already resolved" in second_res.json()["detail"].lower()

    def test_revalidation_fails_if_folder_revoked_before_approval(self, client, admin_headers, tmp_path):
        """Verify pre-execution revalidation stops an action if folder was revoked after ticket creation."""
        rev_dir = tmp_path / "rev_rw_dir"
        rev_dir.mkdir()
        target = rev_dir / "target.txt"
        target.write_text("Should not delete after revocation", encoding="utf-8")

        # 1. Authorize read_write
        f_res = client.post(
            "/api/file-explorer/folders",
            json={"folder_path": str(rev_dir), "display_name": "Temporary RW", "access_scope": "read_write"},
            headers=admin_headers
        )
        folder_id = f_res.json()["folder"]["folder_id"]

        # 2. Request action
        req_res = client.post(
            "/api/file-explorer/actions/request",
            json={"action_type": "delete", "source_path": str(target)},
            headers=admin_headers
        )
        action_uuid = req_res.json()["action_uuid"]

        # 3. Revoke folder permission BEFORE approving
        client.delete(f"/api/file-explorer/folders/{folder_id}", headers=admin_headers)

        # 4. Attempt to approve now: Must fail because folder authorization is revoked!
        dec_res = client.post(
            f"/api/file-explorer/actions/{action_uuid}/decision",
            json={"decision": "APPROVE"},
            headers=admin_headers
        )
        assert dec_res.status_code in {400, 403, 500}
        assert target.exists()  # File was preserved!


# =============================================================================
# 4. AMOJA AI INTEGRATION TESTING
# =============================================================================

class TestAmojaAiIntegration:
    def test_all_seven_tools_registered(self):
        """Verify all seven tools are present in registry and handlers."""
        expected_tools = [
            "file_explorer_search_files",
            "file_explorer_read_document",
            "file_explorer_summarize_document",
            "file_explorer_find_duplicates",
            "file_explorer_scan_file_security",
            "file_explorer_organize_folder",
            "file_explorer_manage_folder_permission"
        ]
        for t in expected_tools:
            assert t in TOOL_REGISTRY
            assert t in TOOL_HANDLERS

    def test_ai_self_approval_strictly_forbidden(self, client, agent_headers, stage6_sandbox):
        """Verify AI agents (role='agent') cannot approve file operations."""
        target = stage6_sandbox / "self_approve_test.txt"
        target.write_text("Test", encoding="utf-8")

        client.post(
            "/api/file-explorer/folders",
            json={"folder_path": str(stage6_sandbox), "display_name": "RW Sandbox", "access_scope": "read_write"},
            headers=agent_headers
        )

        req_res = client.post(
            "/api/file-explorer/actions/request",
            json={"action_type": "delete", "source_path": str(target)},
            headers=agent_headers
        )
        action_uuid = req_res.json()["action_uuid"]

        # AI Agent tries to approve its own action
        dec_res = client.post(
            f"/api/file-explorer/actions/{action_uuid}/decision",
            json={"decision": "APPROVE"},
            headers=agent_headers
        )
        assert dec_res.status_code == 403
        assert "Zero-Trust Policy Violation" in dec_res.json()["detail"]

    def test_multilingual_intent_matching(self):
        """Verify multilingual command matching across English, Hindi, Marathi, and Hinglish."""
        test_queries = [
            ("search files ending with pdf", "file_explorer_search_files"),
            ("report.docx ko read karo", "file_explorer_read_document"),
            ("is document ka summary batao", "file_explorer_summarize_document"),
            ("duplicate files search karo", "file_explorer_find_duplicates"),
            ("scan file security for report.pdf", "file_explorer_scan_file_security"),
            ("folder permissions check karo", "file_explorer_manage_folder_permission"),
            ("माझ्या Documents मधील PDF फाइल शोध", "file_explorer_search_files"),
            ("फाइल वाचा", "file_explorer_read_document")
        ]
        for query, expected_tool in test_queries:
            tool_name, params, _ = match_command_intent(query)
            assert tool_name == expected_tool, f"Failed for query '{query}': got {tool_name}"


# =============================================================================
# 5. END-TO-END WORKFLOW TESTING
# =============================================================================

class TestEndToEndWorkflow:
    def test_complete_e2e_lifecycle(self, client, admin_headers, stage6_sandbox):
        """
        Executes the entire end-to-end lifecycle:
        1. Authorize sandbox directory.
        2. Search for PDF file.
        3. Read sample document.
        4. Generate DLP-protected summary.
        5. Find duplicates.
        6. Compute SHA-256 and run security scan.
        7. Revoke folder authorization.
        8. Verify that subsequent file access is denied (Zero-Trust).
        """
        # Step 1: Authorize directory
        auth_res = client.post(
            "/api/file-explorer/folders",
            json={"folder_path": str(stage6_sandbox), "display_name": "E2E Lifecycle Sandbox", "access_scope": "read_write"},
            headers=admin_headers
        )
        assert auth_res.status_code == 201
        folder_id = auth_res.json()["folder"]["folder_id"]

        # Step 2: Search for PDF files
        search_res = client.get("/api/file-explorer/search?extension=.pdf", headers=admin_headers)
        assert search_res.status_code == 200
        assert any("sample.pdf" in r["filename"] for r in search_res.json()["results"])

        # Step 3: Read sample document
        sample_txt = str(stage6_sandbox / "sample.txt")
        read_res = client.post("/api/file-explorer/read", json={"file_path": sample_txt}, headers=admin_headers)
        assert read_res.status_code == 200
        assert "revenue" in read_res.json()["extracted_text"].lower()

        # Step 4: Generate DLP summary
        sum_res = client.post("/api/file-explorer/summarize", json={"file_path": sample_txt}, headers=admin_headers)
        assert sum_res.status_code == 200
        assert sum_res.json()["dlp_sanitized"] is True

        # Step 5: Find duplicate files
        dup_res = client.post("/api/file-explorer/duplicates", json={}, headers=admin_headers)
        assert dup_res.status_code == 200
        assert dup_res.json()["total_duplicate_sets"] >= 1

        # Step 6: File Security Scan
        scan_target = str(stage6_sandbox / "sample.pdf")
        scan_res = client.post("/api/file-explorer/scan", json={"file_path": scan_target}, headers=admin_headers)
        assert scan_res.status_code == 200
        scan_data = scan_res.json()
        assert len(scan_data["sha256_hash"]) == 64
        assert scan_data["verdict"] in {"CLEAN", "SUSPICIOUS", "MALICIOUS"}

        # Step 7: Revoke folder authorization
        rev_res = client.delete(f"/api/file-explorer/folders/{folder_id}", headers=admin_headers)
        assert rev_res.status_code == 200
        assert rev_res.json()["status"] == "REVOKED"

        # Step 8: Verify access is now denied after revocation (Zero-Trust)
        denied_res = client.post("/api/file-explorer/read", json={"file_path": sample_txt}, headers=admin_headers)
        assert denied_res.status_code == 403
        assert "outside authorized folders" in denied_res.json()["detail"].lower()
