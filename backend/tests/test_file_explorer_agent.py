"""backend/tests/test_file_explorer_agent.py
Comprehensive test suite for AgentShield Windows File Explorer AI Agent (Stage 1 & Stage 2).
Tests:
1. Authorized folder access
2. Unauthorized folder rejection
3. Path traversal attempts
4. Symlink escape prevention
5. Windows protected-directory blocking
6. File search filters and result limits
7. Supported document extraction (TXT, CSV, JSON, LOG, DOCX, XLSX, PDF)
8. Oversized file rejection
9. ZIP bomb protection
10. SHA-256 calculation
11. Entropy calculation
12. Duplicate detection and reclaimable storage calculation
13. Optional YARA and ClamAV scanner availability handling
14. DLP redaction behavior on extracted document contents
"""

import os
import sys
import math
import zipfile
import pytest
from pathlib import Path
from datetime import datetime, timezone, timedelta

from app.db.database import init_db, connect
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


@pytest.fixture(scope="module", autouse=True)
def setup_test_db():
    init_db()


@pytest.fixture
def sandbox_env(tmp_path):
    """Creates an isolated temporary directory with sample files for safe testing."""
    auth_dir = tmp_path / "authorized_docs"
    auth_dir.mkdir(parents=True, exist_ok=True)

    unauth_dir = tmp_path / "unauthorized_secret"
    unauth_dir.mkdir(parents=True, exist_ok=True)

    # Authorize the auth_dir in database
    auth_res = authorize_folder(str(auth_dir), display_name="Test Docs", access_scope="read_write")

    # Create various sample files in auth_dir
    (auth_dir / "report.txt").write_text("Confidential quarterly report: revenue $4.2M.", encoding="utf-8")
    (auth_dir / "data.csv").write_text("id,name,role\n1,Alice,Engineer\n2,Bob,Analyst\n", encoding="utf-8")
    (auth_dir / "config.json").write_text('{"app": "AgentShield", "version": "1.0"}', encoding="utf-8")
    (auth_dir / "audit.log").write_text("2026-11-27 INFO User login authenticated successfully.\n", encoding="utf-8")

    # Create dummy DOCX (valid ZIP with word/document.xml)
    docx_path = auth_dir / "document.docx"
    with zipfile.ZipFile(docx_path, "w") as zf:
        zf.writestr(
            "word/document.xml",
            '<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            '<w:body><w:p><w:r><w:t>Zero-Trust Security Blueprint for Autonomous AI Agents.</w:t></w:r></w:p></w:body></w:document>'
        )

    # Create dummy XLSX (valid ZIP with sheet1.xml and sharedStrings.xml)
    xlsx_path = auth_dir / "metrics.xlsx"
    with zipfile.ZipFile(xlsx_path, "w") as zf:
        zf.writestr(
            "xl/sharedStrings.xml",
            '<?xml version="1.0" encoding="UTF-8"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            '<si><t>Q1 Revenue</t></si><si><t>$120,000</t></si></sst>'
        )
        zf.writestr(
            "xl/worksheets/sheet1.xml",
            '<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            '<sheetData><row><c t="s"><v>0</v></c><c t="s"><v>1</v></c></row></sheetData></worksheet>'
        )

    # Create dummy PDF
    pdf_path = auth_dir / "handbook.pdf"
    pdf_path.write_bytes(
        b"%PDF-1.4\n1 0 obj\n<< /Length 50 >>\nstream\nBT\n/F1 12 Tf\n(AgentShield Policy Overview) Tj\nET\nendstream\nendobj\nxref\ntrailer\n<< /Root 1 0 R >>\n%%EOF"
    )

    # File in unauthorized directory
    (unauth_dir / "secret_key.pem").write_text("SECRET PRIVATE KEY DATA", encoding="utf-8")

    return {
        "auth_dir": auth_dir,
        "unauth_dir": unauth_dir,
        "folder_id": auth_res["folder_id"]
    }


# =============================================================================
# 1. AUTHORIZED FOLDER ACCESS & 2. UNAUTHORIZED FOLDER REJECTION
# =============================================================================

def test_authorized_folder_access(sandbox_env):
    """Test 1: Files within authorized folder are accessible and resolved to canonical paths."""
    file_path = sandbox_env["auth_dir"] / "report.txt"
    canonical, folder = validate_and_resolve_path(file_path, required_scope="read_only")
    assert canonical.exists()
    assert canonical == file_path.resolve()
    assert folder["folder_id"] == sandbox_env["folder_id"]


def test_unauthorized_folder_rejection(sandbox_env):
    """Test 2: Files outside authorized folders are rejected with PermissionError."""
    unauth_file = sandbox_env["unauth_dir"] / "secret_key.pem"
    with pytest.raises(PermissionError) as exc_info:
        validate_and_resolve_path(unauth_file, required_scope="read_only")
    assert "outside authorized folders" in str(exc_info.value).lower()


# =============================================================================
# 3. PATH TRAVERSAL ATTEMPTS & 4. SYMLINK ESCAPE PREVENTION
# =============================================================================

def test_path_traversal_attempts(sandbox_env):
    """Test 3: Relative path traversal attempts (..) are prevented."""
    traversal_path = str(sandbox_env["auth_dir"]) + "/../unauthorized_secret/secret_key.pem"
    with pytest.raises(PermissionError) as exc_info:
        validate_and_resolve_path(traversal_path, required_scope="read_only")
    assert "outside authorized folders" in str(exc_info.value).lower()


def test_symlink_escape_prevention(sandbox_env):
    """Test 4: Symbolic links pointing outside authorized folders are unwound and blocked."""
    symlink_path = sandbox_env["auth_dir"] / "escape_link.txt"
    target_unauth = sandbox_env["unauth_dir"] / "secret_key.pem"

    try:
        symlink_path.symlink_to(target_unauth)
    except (OSError, NotImplementedError):
        # On Windows without developer mode / admin, symlink creation may require privilege
        pytest.skip("Symlink creation not supported in this user environment.")

    with pytest.raises(PermissionError) as exc_info:
        validate_and_resolve_path(symlink_path, required_scope="read_only")
    assert "outside authorized folders" in str(exc_info.value).lower()


# =============================================================================
# 5. WINDOWS PROTECTED-DIRECTORY BLOCKING
# =============================================================================

def test_windows_protected_directory_blocking():
    """Test 5: Access to Windows system dirs, Program Files, and AppData is strictly blocked."""
    protected_cases = [
        "C:\\Windows\\System32\\cmd.exe",
        "C:\\Windows\\explorer.exe",
        "C:\\Program Files\\Common Files",
        "C:\\Users\\Default\\AppData\\Local\\Temp",
        "C:\\Users\\User\\.ssh\\id_rsa",
        "C:\\Users\\User\\.aws\\credentials"
    ]
    for p_str in protected_cases:
        p = Path(p_str)
        is_forbidden, reason = is_system_or_sensitive_path(p)
        assert is_forbidden is True
        assert reason is not None
        assert "Access denied" in reason


# =============================================================================
# 6. FILE SEARCH FILTERS & RESULT LIMITS
# =============================================================================

def test_file_search_filters_and_limits(sandbox_env):
    """Test 6: Safe search filters by query, extension, and enforces limits."""
    # Search by extension
    pdf_results = search_files(extension=".pdf", folder_id=sandbox_env["folder_id"])
    assert pdf_results["total_matches"] == 1
    assert pdf_results["results"][0]["filename"] == "handbook.pdf"

    # Search by query keyword
    report_results = search_files(query="report", folder_id=sandbox_env["folder_id"])
    assert report_results["total_matches"] >= 1
    assert any("report" in r["filename"].lower() for r in report_results["results"])

    # Search with result limit
    limited = search_files(folder_id=sandbox_env["folder_id"], limit=2)
    assert len(limited["results"]) == 2
    assert limited["total_matches"] >= 4


# =============================================================================
# 7. SUPPORTED DOCUMENT EXTRACTION
# =============================================================================

def test_supported_document_extraction(sandbox_env):
    """Test 7: Extracts text from TXT, CSV, JSON, DOCX, XLSX, and PDF safely."""
    auth_dir = sandbox_env["auth_dir"]

    # TXT extraction
    txt_res = extract_document_text(auth_dir / "report.txt")
    assert "Confidential quarterly report" in txt_res["extracted_text"]
    assert txt_res["extension"] == ".txt"

    # CSV extraction
    csv_res = extract_document_text(auth_dir / "data.csv")
    assert "Alice" in csv_res["extracted_text"]

    # DOCX extraction
    docx_res = extract_document_text(auth_dir / "document.docx")
    assert "Zero-Trust Security Blueprint" in docx_res["extracted_text"]

    # XLSX extraction
    xlsx_res = extract_document_text(auth_dir / "metrics.xlsx")
    assert "Q1 Revenue" in xlsx_res["extracted_text"] or "$120,000" in xlsx_res["extracted_text"]

    # PDF extraction
    pdf_res = extract_document_text(auth_dir / "handbook.pdf")
    assert len(pdf_res["extracted_text"]) > 0


# =============================================================================
# 8. OVERSIZED FILE REJECTION & 9. ZIP BOMB PROTECTION
# =============================================================================

def test_oversized_file_rejection(sandbox_env, monkeypatch):
    """Test 8: Documents exceeding MAX_EXTRACT_FILE_SIZE_BYTES are rejected."""
    import app.engines.file_explorer as fe
    # Temporarily lower threshold to 100 bytes for unit testing
    monkeypatch.setattr(fe, "MAX_EXTRACT_FILE_SIZE_BYTES", 100)

    auth_dir = sandbox_env["auth_dir"]
    with pytest.raises(ValueError) as exc:
        extract_document_text(auth_dir / "document.docx")
    assert "exceeds maximum safe extraction threshold" in str(exc.value)


def test_zip_bomb_protection(sandbox_env):
    """Test 9: ZIP bomb decompression ratio or uncompressed size explosions are blocked."""
    auth_dir = sandbox_env["auth_dir"]
    bomb_path = auth_dir / "bomb.docx"

    # Create high-compression ratio archive (10MB of zeros compressed to few KB)
    with zipfile.ZipFile(bomb_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("word/document.xml", b"0" * (12 * 1024 * 1024))

    with pytest.raises(ValueError) as exc:
        extract_document_text(bomb_path)
    assert "zip bomb" in str(exc.value).lower() or "decompression bomb" in str(exc.value).lower()


# =============================================================================
# 10. SHA-256 CALCULATION & 11. ENTROPY CALCULATION
# =============================================================================

def test_sha256_calculation(sandbox_env):
    """Test 10: Computes accurate chunked SHA-256 hash."""
    test_file = sandbox_env["auth_dir"] / "report.txt"
    h = calculate_sha256(test_file)
    assert isinstance(h, str)
    assert len(h) == 64
    assert h.isalnum()


def test_entropy_calculation(sandbox_env):
    """Test 11: Calculates Shannon entropy score between 0.0 and 8.0."""
    auth_dir = sandbox_env["auth_dir"]

    # Low entropy file (repeated characters)
    low_ent_file = auth_dir / "low_entropy.txt"
    low_ent_file.write_text("A" * 1000, encoding="utf-8")
    low_ent = calculate_shannon_entropy(low_ent_file)
    assert low_ent < 1.0

    # High entropy file (pseudo-random bytes)
    high_ent_file = auth_dir / "high_entropy.bin"
    high_ent_file.write_bytes(os.urandom(10000))
    high_ent = calculate_shannon_entropy(high_ent_file)
    assert high_ent > 7.0


# =============================================================================
# 12. DUPLICATE DETECTION & RECLAIMABLE STORAGE
# =============================================================================

def test_duplicate_detection(sandbox_env):
    """Test 12: Identifies duplicates via two-pass size match + SHA-256 collision."""
    auth_dir = sandbox_env["auth_dir"]

    # Create 3 identical files
    dup1 = auth_dir / "original.txt"
    dup2 = auth_dir / "copy_1.txt"
    dup3 = auth_dir / "copy_2.txt"

    content = "IDENTICAL DUPLICATE FILE CONTENTS FOR TESTING 2026."
    dup1.write_text(content, encoding="utf-8")
    dup2.write_text(content, encoding="utf-8")
    dup3.write_text(content, encoding="utf-8")

    dups = find_duplicate_files(folder_id=sandbox_env["folder_id"])
    assert dups["total_duplicate_sets"] >= 1
    assert dups["total_duplicate_files"] >= 3
    assert dups["reclaimable_bytes"] >= 2 * len(content)


# =============================================================================
# 13. OPTIONAL YARA & CLAMAV AVAILABILITY HANDLING
# =============================================================================

def test_scanner_and_heuristics(sandbox_env):
    """Test 13: Detects deceptive double extension and handles scanner availability."""
    auth_dir = sandbox_env["auth_dir"]

    # Deceptive double extension
    deceptive = auth_dir / "invoice.pdf.exe"
    deceptive.write_bytes(b"MZ\x90\x00\x03\x00\x00\x00")

    scan_res = scan_file_security(deceptive)
    assert scan_res["verdict"] in ("SUSPICIOUS", "MALICIOUS")
    assert any("double extension" in f.lower() for f in scan_res["findings"])

    # Verify optional scanner status is clearly reported
    assert "available" in scan_res["yara_scanner"]
    assert "available" in scan_res["clamav_scanner"]


# =============================================================================
# 14. DLP REDACTION BEHAVIOR ON EXTRACTED DOCUMENT TEXT
# =============================================================================

def test_dlp_redaction_on_document_text(sandbox_env):
    """Test 14: DLP engine redacts credentials before AI summarization."""
    raw_doc = (
        "Client security agreement.\n"
        "Employee SSN: 123-45-6789 and API key: sk-live123456789012345678901234.\n"
        "Action required: Confirm compliance deadline by Friday.\n"
    )
    prepared = prepare_document_for_ai(raw_doc, "agreement.txt")
    assert prepared["is_sanitized"] is True
    assert prepared["dlp_violations_found"] >= 1
    assert "123-45-6789" not in prepared["sanitized_text"]
    assert "sk-live" not in prepared["sanitized_text"]
    assert "[MASKED_SSN" in prepared["sanitized_text"]

    # Summarization test
    summary = summarize_extracted_document(prepared["sanitized_text"], "agreement.txt")
    assert "agreement.txt" in summary["summary"]
    assert len(summary["action_items"]) >= 1
