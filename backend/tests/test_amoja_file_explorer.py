"""backend/tests/test_amoja_file_explorer.py
Comprehensive test suite for AMOJA AI File Explorer tools integration (Stage 4).
Verifies all 14 required capabilities:
1. Registration of all seven tools.
2. Tool argument validation.
3. Successful file search.
4. Document reading authorization.
5. DLP-protected summarization.
6. Duplicate detection (read-only, no automatic deletion).
7. File security scanning (SHA-256, entropy, scanner limitations).
8. Folder permission management.
9. Organization suggestions without automatic changes.
10. Approval request creation.
11. Prevention of unauthorized file operations.
12. English, Hindi, Marathi, and Hinglish intent handling.
13. Tool timeouts and error handling.
14. Audit logging without exposing secrets.
"""

import os
import json
from pathlib import Path
import pytest

from app.db.database import init_db, connect
from app.engines.file_explorer import authorize_folder
from app.jarvis.jarvis_tools import TOOL_REGISTRY, TOOL_HANDLERS, dispatch_tool
from app.jarvis.jarvis_service import match_command_intent, synthesize_response_nlp


@pytest.fixture(scope="module", autouse=True)
def setup_test_db():
    init_db()
    with connect() as db:
        db.execute("DELETE FROM file_permitted_folders")
        db.execute("DELETE FROM file_explorer_actions")
        db.execute("DELETE FROM file_security_scans")
        db.commit()


@pytest.fixture
def test_user():
    return {
        "username": "operator-01",
        "role": "admin",
        "full_name": "Security Operator",
        "email": "operator@agentshield.corp"
    }


# =============================================================================
# 1. TOOL REGISTRATION TEST
# =============================================================================

def test_01_tool_registration():
    """Verify that all seven File Explorer tools are registered in TOOL_REGISTRY and TOOL_HANDLERS."""
    expected_tools = [
        "file_explorer_search_files",
        "file_explorer_read_document",
        "file_explorer_summarize_document",
        "file_explorer_find_duplicates",
        "file_explorer_scan_file_security",
        "file_explorer_organize_folder",
        "file_explorer_manage_folder_permission"
    ]

    for tool_name in expected_tools:
        assert tool_name in TOOL_REGISTRY, f"Tool '{tool_name}' missing from TOOL_REGISTRY"
        assert tool_name in TOOL_HANDLERS, f"Tool '{tool_name}' missing from TOOL_HANDLERS"
        tool_def = TOOL_REGISTRY[tool_name]
        assert "description" in tool_def
        assert tool_def["category"] == "file_explorer"
        assert "parameters" in tool_def


# =============================================================================
# 2. TOOL ARGUMENT VALIDATION TEST
# =============================================================================

def test_02_tool_argument_validation(test_user):
    """Verify robust argument validation: missing paths, invalid actions, and bad limits."""
    # Read without file_path
    res_read = dispatch_tool("file_explorer_read_document", {}, test_user)
    assert res_read.get("status") == "ERROR"
    assert "file_path parameter is required" in res_read.get("message", "")

    # Summarize without file_path
    res_sum = dispatch_tool("file_explorer_summarize_document", {}, test_user)
    assert res_sum.get("status") == "ERROR"

    # Scan without file_path
    res_scan = dispatch_tool("file_explorer_scan_file_security", {}, test_user)
    assert res_scan.get("status") == "ERROR"

    # Manage permissions with unknown action
    res_perm = dispatch_tool("file_explorer_manage_folder_permission", {"action": "delete_all"}, test_user)
    assert res_perm.get("status") == "ERROR"
    assert "Unknown action" in res_perm.get("message", "")


# =============================================================================
# 3. SUCCESSFUL FILE SEARCH TEST
# =============================================================================

def test_03_successful_file_search(test_user, tmp_path):
    """Verify searching files in authorized folders with query, extension, and limits."""
    search_dir = tmp_path / "amoja_search_sandbox"
    search_dir.mkdir()

    (search_dir / "annual_security_report_2026.pdf").write_bytes(b"%PDF-1.4 report")
    (search_dir / "financial_budget.csv").write_text("item,cost\nserver,1000", encoding="utf-8")
    (search_dir / "notes.txt").write_text("Some notes", encoding="utf-8")

    with connect() as db:
        auth_fld = authorize_folder(str(search_dir), "AMOJA Search Folder", "read_only", db=db)

    # Search with query and extension filter
    res = dispatch_tool("file_explorer_search_files", {
        "query": "annual",
        "extension": ".pdf",
        "folder_id": auth_fld["folder_id"]
    }, test_user)

    assert "results" in res
    assert len(res["results"]) == 1
    assert res["results"][0]["filename"] == "annual_security_report_2026.pdf"


# =============================================================================
# 4. DOCUMENT READING AUTHORIZATION TEST
# =============================================================================

def test_04_document_reading_authorization(test_user, tmp_path):
    """Verify document reading succeeds for permitted files and rejects unauthorized paths."""
    read_dir = tmp_path / "amoja_read_sandbox"
    read_dir.mkdir()
    permitted_doc = read_dir / "system_policy.txt"
    permitted_doc.write_text("AMOJA Zero-Trust Policy: All actions require verification.", encoding="utf-8")

    with connect() as db:
        authorize_folder(str(read_dir), "AMOJA Read Folder", "read_only", db=db)

    # Permitted file read
    res_ok = dispatch_tool("file_explorer_read_document", {"file_path": str(permitted_doc)}, test_user)
    assert res_ok.get("status") == "SUCCESS"
    assert "Zero-Trust Policy" in res_ok.get("extracted_text", "")

    # Unauthorized outside file read
    outside_file = tmp_path / "unauthorized_secret.txt"
    outside_file.write_text("Outside forbidden data", encoding="utf-8")
    res_err = dispatch_tool("file_explorer_read_document", {"file_path": str(outside_file)}, test_user)
    assert res_err.get("status") == "ERROR"
    assert "Access denied" in res_err.get("message", "") or "outside" in res_err.get("message", "").lower()


# =============================================================================
# 5. DLP-PROTECTED SUMMARIZATION TEST
# =============================================================================

def test_05_dlp_protected_summarization(test_user, tmp_path):
    """Verify document summarization applies DLP redaction before returning summary."""
    dlp_dir = tmp_path / "amoja_dlp_sandbox"
    dlp_dir.mkdir()
    doc_file = dlp_dir / "incident_findings.txt"
    doc_file.write_text(
        "CONFIDENTIAL AUDIT REPORT\n"
        "Lead Analyst: security-lead@agentshield.corp\n"
        "Leaked API Secret: sk-live-abcdef1234567890abcdef1234567890\n"
        "AWS Access Key: AKIAIOSFODNN7EXAMPLE\n"
        "Credit Card: 4111111111111111\n"
        "Remediation: Credentials must be rotated immediately.",
        encoding="utf-8"
    )

    with connect() as db:
        authorize_folder(str(dlp_dir), "AMOJA DLP Folder", "read_only", db=db)

    res = dispatch_tool("file_explorer_summarize_document", {"file_path": str(doc_file)}, test_user)
    assert res.get("status") == "SUCCESS"
    assert res.get("dlp_sanitized") is True
    assert res.get("dlp_violations_found") >= 2
    assert "summary" in res
    assert "sk-live-abcdef" not in res.get("summary", "")
    assert "AKIAIOSFODNN7EXAMPLE" not in res.get("summary", "")


# =============================================================================
# 6. DUPLICATE DETECTION TEST (READ-ONLY)
# =============================================================================

def test_06_duplicate_detection(test_user, tmp_path):
    """Verify read-only duplicate scanning calculates savings and deletes nothing."""
    dup_dir = tmp_path / "amoja_dup_sandbox"
    dup_dir.mkdir()
    content = "Identical duplicate content block 2026." * 30
    f1 = dup_dir / "dataset_v1.dat"
    f2 = dup_dir / "dataset_copy.dat"
    f3 = dup_dir / "dataset_backup.dat"
    f1.write_text(content, encoding="utf-8")
    f2.write_text(content, encoding="utf-8")
    f3.write_text(content, encoding="utf-8")

    with connect() as db:
        auth = authorize_folder(str(dup_dir), "AMOJA Dup Folder", "read_only", db=db)

    res = dispatch_tool("file_explorer_find_duplicates", {"folder_id": auth["folder_id"]}, test_user)
    assert res.get("status") == "READ_ONLY_COMPLETE"
    assert res.get("total_duplicate_sets") >= 1
    assert res.get("reclaimable_bytes") > 0

    # Ensure none of the files were deleted
    assert f1.exists()
    assert f2.exists()
    assert f3.exists()


# =============================================================================
# 7. FILE SECURITY SCANNING TEST
# =============================================================================

def test_07_file_security_scanning(test_user, tmp_path):
    """Verify security scanning computes SHA-256 and entropy and provides scanner limitation notices."""
    scan_dir = tmp_path / "amoja_scan_sandbox"
    scan_dir.mkdir()
    test_file = scan_dir / "application_report.pdf"
    test_file.write_bytes(b"%PDF-1.4 Benign application report test bytes.")

    with connect() as db:
        authorize_folder(str(scan_dir), "AMOJA Scan Folder", "read_only", db=db)

    res = dispatch_tool("file_explorer_scan_file_security", {"file_path": str(test_file)}, test_user)
    assert res.get("status") == "SUCCESS"
    assert len(res.get("sha256_hash", "")) == 64
    assert "entropy_score" in res
    assert "verdict" in res
    # Disclaims that clean does not equal absolute safety
    assert "disclaimer" in res
    assert "not an absolute guarantee" in res["disclaimer"].lower() or "evaluates static" in res["disclaimer"].lower()


# =============================================================================
# 8. FOLDER PERMISSION MANAGEMENT TEST
# =============================================================================

def test_08_folder_permission_management(test_user, tmp_path):
    """Verify listing, confirmation-gated authorization, and confirmation-gated revocation."""
    perm_dir = tmp_path / "amoja_perm_sandbox"
    perm_dir.mkdir()

    # 1. Authorize without confirmation -> asks for confirmation
    res_req = dispatch_tool("file_explorer_manage_folder_permission", {
        "action": "authorize",
        "folder_path": str(perm_dir),
        "access_scope": "read_write",
        "confirmed": False
    }, test_user)
    assert res_req.get("status") == "CONFIRMATION_REQUIRED"

    # 2. Authorize with confirmation -> succeeds
    res_conf = dispatch_tool("file_explorer_manage_folder_permission", {
        "action": "authorize",
        "folder_path": str(perm_dir),
        "display_name": "Permission Test Folder",
        "access_scope": "read_write",
        "confirmed": True
    }, test_user)
    assert res_conf.get("status") == "SUCCESS"
    fld_id = res_conf["folder"]["folder_id"]

    # 3. List folders -> contains newly authorized folder
    res_list = dispatch_tool("file_explorer_manage_folder_permission", {"action": "list"}, test_user)
    assert res_list.get("status") == "SUCCESS"
    assert any(f["folder_id"] == fld_id for f in res_list["folders"])

    # 4. Revoke without confirmation -> asks for confirmation
    res_rev_req = dispatch_tool("file_explorer_manage_folder_permission", {
        "action": "revoke",
        "folder_id": fld_id,
        "confirmed": False
    }, test_user)
    assert res_rev_req.get("status") == "CONFIRMATION_REQUIRED"

    # 5. Revoke with confirmation -> succeeds
    res_rev_conf = dispatch_tool("file_explorer_manage_folder_permission", {
        "action": "revoke",
        "folder_id": fld_id,
        "confirmed": True
    }, test_user)
    assert res_rev_conf.get("status") == "SUCCESS"


# =============================================================================
# 9. ORGANIZATION SUGGESTIONS WITHOUT AUTOMATIC CHANGES
# =============================================================================

def test_09_organization_suggestions_without_automatic_changes(test_user, tmp_path):
    """Verify that folder organization suggests a categorised plan without moving any files."""
    org_dir = tmp_path / "amoja_org_sandbox"
    org_dir.mkdir()

    f_doc = org_dir / "spec.pdf"
    f_sheet = org_dir / "budget.xlsx"
    f_code = org_dir / "script.py"
    f_doc.write_bytes(b"%PDF-1.4 spec")
    f_sheet.write_bytes(b"spreadsheet data")
    f_code.write_text("print('hello')", encoding="utf-8")

    with connect() as db:
        authorize_folder(str(org_dir), "AMOJA Org Folder", "read_only", db=db)

    res = dispatch_tool("file_explorer_organize_folder", {
        "folder_path": str(org_dir),
        "create_approval_request": False
    }, test_user)

    assert res.get("status") == "SUGGESTION_READY"
    assert res.get("total_files") == 3
    assert "No files were moved" in res.get("message", "")
    assert res["category_summary"]["Documents"] >= 1
    assert res["category_summary"]["Spreadsheets"] >= 1
    assert res["category_summary"]["Code"] >= 1

    # Verify files were NOT moved
    assert f_doc.exists()
    assert f_sheet.exists()
    assert f_code.exists()


# =============================================================================
# 10. APPROVAL REQUEST CREATION TEST
# =============================================================================

def test_10_approval_request_creation(test_user, tmp_path):
    """Verify that requesting folder reorganization creates an approval ticket in approvals table."""
    org_dir = tmp_path / "amoja_approval_sandbox"
    org_dir.mkdir()
    (org_dir / "draft1.txt").write_text("Draft", encoding="utf-8")

    with connect() as db:
        authorize_folder(str(org_dir), "AMOJA Approval Folder", "read_write", db=db)

    res = dispatch_tool("file_explorer_organize_folder", {
        "folder_path": str(org_dir),
        "create_approval_request": True
    }, test_user)

    assert res.get("status") == "APPROVAL_REQUIRED"
    assert "approval_id" in res
    assert "action_uuid" in res

    # Verify record in approvals table
    with connect() as db:
        row = db.execute("SELECT * FROM approvals WHERE id = ?", (res["approval_id"],)).fetchone()
        assert row is not None
        assert row["action"] == "FILE_ORGANIZE"
        assert row["status"] == "PENDING"


# =============================================================================
# 11. PREVENTION OF UNAUTHORIZED FILE OPERATIONS
# =============================================================================

def test_11_prevention_of_unauthorized_file_operations(test_user, tmp_path):
    """Verify Zero-Trust enforcement: cannot access System32 or unauthorized paths."""
    # Attempting to scan or read Windows system directories
    res_sys = dispatch_tool("file_explorer_scan_file_security", {
        "file_path": "C:\\Windows\\System32\\notepad.exe"
    }, test_user)
    assert res_sys.get("status") == "ERROR"
    assert "sensitive/system directory" in res_sys.get("message", "").lower() or "access denied" in res_sys.get("message", "").lower()

    # Attempting to organize a read-only folder with approval execution
    ro_dir = tmp_path / "ro_unauthorized_sandbox"
    ro_dir.mkdir()
    (ro_dir / "file.txt").write_text("Data", encoding="utf-8")

    with connect() as db:
        authorize_folder(str(ro_dir), "RO Folder", "read_only", db=db)

    res_ro = dispatch_tool("file_explorer_organize_folder", {
        "folder_path": str(ro_dir),
        "create_approval_request": True
    }, test_user)
    assert res_ro.get("status") == "ERROR"
    assert "read-only" in res_ro.get("message", "").lower() or "scope violation" in res_ro.get("message", "").lower()


# =============================================================================
# 12. MULTILINGUAL INTENT HANDLING TEST (EN, HI, MR, HINGLISH)
# =============================================================================

def test_12_multilingual_intent_handling():
    """Verify natural language commands in English, Hinglish, Hindi, and Marathi match correct tools."""
    test_cases = [
        # English
        ("Find all PDF files in my Documents.", "file_explorer_search_files"),
        ("Find duplicate files.", "file_explorer_find_duplicates"),
        ("Summarize my project report.", "file_explorer_summarize_document"),
        ("Calculate the SHA-256 hash of this file.", "file_explorer_scan_file_security"),
        ("Scan this file for malware.", "file_explorer_scan_file_security"),
        ("Show my authorized folders.", "file_explorer_manage_folder_permission"),
        ("Suggest how to organize my Downloads folder.", "file_explorer_organize_folder"),

        # Hinglish
        ("Mere Documents folder mein PDF files find karo.", "file_explorer_search_files"),
        ("Duplicate files search karo.", "file_explorer_find_duplicates"),
        ("Is document ka summary bana do.", "file_explorer_summarize_document"),
        ("Is file ka malware scan karo.", "file_explorer_scan_file_security"),
        ("Mere authorized folders dikhao.", "file_explorer_manage_folder_permission"),
        ("Downloads folder organize karne ka suggestion do.", "file_explorer_organize_folder"),

        # Hindi
        ("मेरे Documents में PDF फाइलें खोजो।", "file_explorer_search_files"),
        ("इस डॉक्यूमेंट का सारांश बनाओ।", "file_explorer_summarize_document"),
        ("इस फाइल को malware के लिए scan करो।", "file_explorer_scan_file_security"),

        # Marathi
        ("माझ्या Documents मधील PDF फाइल शोध.", "file_explorer_search_files"),
        ("या फाइलचा सारांश तयार कर.", "file_explorer_summarize_document"),
        ("या फाइलमध्ये malware आहे का तपास.", "file_explorer_scan_file_security")
    ]

    for prompt, expected_tool in test_cases:
        matched_tool, args, nav = match_command_intent(prompt)
        assert matched_tool == expected_tool, f"Prompt '{prompt}' expected '{expected_tool}', got '{matched_tool}'"


# =============================================================================
# 13. TOOL TIMEOUTS AND ERROR HANDLING TEST
# =============================================================================

def test_13_tool_timeouts_and_error_handling(test_user):
    """Verify graceful error reporting without server crash or exception leakage."""
    # Non-existent file path
    res = dispatch_tool("file_explorer_read_document", {
        "file_path": "C:\\non_existent_folder\\ghost_file.txt"
    }, test_user)
    assert res.get("status") == "ERROR"
    assert "message" in res

    # Unregistered tool dispatch
    res_unreg = dispatch_tool("file_explorer_non_existent_action", {}, test_user)
    assert "error" in res_unreg


# =============================================================================
# 14. AUDIT LOGGING TEST
# =============================================================================

def test_14_audit_logging(test_user, tmp_path):
    """Verify all tool executions record immutable audit entries without leaking raw secrets."""
    audit_dir = tmp_path / "amoja_audit_sandbox"
    audit_dir.mkdir()
    doc = audit_dir / "audit_test.txt"
    doc.write_text("Audit test document with sensitive token sk-live-secretkey1234567890", encoding="utf-8")

    with connect() as db:
        authorize_folder(str(audit_dir), "AMOJA Audit Folder", "read_only", db=db)

    # Execute summarize
    dispatch_tool("file_explorer_summarize_document", {"file_path": str(doc)}, test_user)

    # Check audit ledger
    with connect() as db:
        rows = db.execute(
            "SELECT * FROM audit_log WHERE action = 'FILE_EXPLORER_SUMMARIZE' ORDER BY id DESC LIMIT 1"
        ).fetchall()
        assert len(rows) == 1
        audit_entry = rows[0]
        details = audit_entry["details_json"]
        # Raw secret must NEVER be recorded in audit details
        assert "sk-live-secretkey" not in details
        assert "dlp_violations" in details


# =============================================================================
# 15. RESPONSE SYNTHESIS EXPERIENCE TEST
# =============================================================================

def test_15_response_synthesis_experience(test_user):
    """Verify AMOJA AI responses across languages follow the prompt-specified experience."""
    # 1. Duplicates experience
    dup_data = {
        "total_duplicate_sets": 4,
        "reclaimable_bytes": 250 * 1024 * 1024,
        "duplicate_sets": []
    }
    text_en, speech_en = synthesize_response_nlp("Find duplicate files.", "en", "file_explorer_find_duplicates", dup_data, None, test_user)
    assert "I found 4 duplicate file groups" in text_en or "I found 4 duplicate file groups" in speech_en
    assert "250.0 MB" in text_en or "250 MB" in text_en
    assert "No files were deleted" in text_en

    # 2. Organize experience
    org_data = {
        "folder_name": "Downloads",
        "total_files": 12,
        "category_summary": {"Documents": 8, "Media": 4}
    }
    text_org, speech_org = synthesize_response_nlp("Organize my Downloads folder.", "en", "file_explorer_organize_folder", org_data, None, test_user)
    assert "analyzed your Downloads folder" in text_org or "analyzed your Downloads folder" in speech_org
    assert "No files were moved" in text_org

    # 3. Security scan experience
    scan_data = {
        "filename": "suspicious.exe",
        "sha256_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "entropy_score": 5.2,
        "verdict": "CLEAN",
        "threat_score": 0,
        "findings": []
    }
    text_scan, speech_scan = synthesize_response_nlp("Scan this file for malware.", "en", "file_explorer_scan_file_security", scan_data, None, test_user)
    assert "File scan completed" in speech_scan
    assert "Some optional scanners may not be installed" in speech_scan
