"""backend/tests/test_gmail_agent.py
Unit and integration test suite for AgentShield Gmail AI Agent integration.
Tests:
1. Token Vault: DPAPI/fallback encryption/decryption round-trip and token masking
2. Google OAuth 2.0 PKCE flow: state generation, challenge computation, and code exchange
3. Email Intelligence: phishing heuristics, priority classification, invoice detection, and DLP redaction
4. Official Gmail API route operations: status, sync, inbox listing, search, and detail
5. Draft creation (non-destructive) vs. Send email (Human-in-the-Loop approval gate)
6. Outbound approval decision: approve vs. reject workflow
7. Account disconnection and token revocation
8. AMOJA AI tool dispatch for all 8 Gmail capabilities
9. AMOJA AI multilingual intent parsing & response synthesis (EN, HI, MR, Hinglish)
"""

import json
import secrets
import asyncio
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.db.database import init_db, connect, now_iso
from app.core.auth import create_access_token
from app.services.token_vault import encrypt_credential, decrypt_credential, mask_token
from app.services.gmail_service import (
    create_oauth_flow,
    exchange_oauth_code,
    seed_mock_inbox
)
from app.engines.email_intelligence import (
    analyze_email_security,
    classify_email_priority,
    generate_email_ai_summary
)
from app.jarvis.jarvis_tools import dispatch_tool, TOOL_REGISTRY
from app.jarvis.jarvis_service import match_command_intent, synthesize_response_nlp


@pytest.fixture(scope="module", autouse=True)
def setup_test_db():
    init_db()


@pytest.fixture
def client():
    return TestClient(app)


@pytest.fixture
def auth_headers():
    token = create_access_token({"username": "admin", "role": "admin"})
    return {"Authorization": f"Bearer {token}"}


# =============================================================================
# 1. TOKEN VAULT ENCRYPTION TESTS
# =============================================================================

def test_token_vault_encryption_roundtrip():
    """Verify that credentials are encrypted, not stored in plaintext, and can be decrypted."""
    raw_token = f"ya29.a0AfH6SM_{secrets.token_hex(32)}"
    encrypted = encrypt_credential(raw_token)

    assert encrypted != raw_token
    assert raw_token not in encrypted
    assert isinstance(encrypted, str)

    decrypted = decrypt_credential(encrypted)
    assert decrypted == raw_token

    # Verify masking
    masked = mask_token(raw_token)
    assert masked.startswith("ya29")
    assert "..." in masked
    assert len(masked) < len(raw_token)


# =============================================================================
# 2. OAUTH PKCE FLOW & TOKEN EXCHANGE TESTS
# =============================================================================

def test_oauth_flow_and_pkce():
    """Verify Google OAuth 2.0 PKCE URL generation and CSRF state persistence."""
    auth_url, state = create_oauth_flow(user_id="secops_admin")

    assert "https://accounts.google.com/o/oauth2/v2/auth" in auth_url
    assert f"state={state}" in auth_url
    assert "code_challenge=" in auth_url
    assert "code_challenge_method=S256" in auth_url
    assert "gmail.readonly" in auth_url

    # Check state was recorded in database
    with connect() as db:
        row = db.execute("SELECT * FROM gmail_oauth_states WHERE state=?", (state,)).fetchone()
        assert row is not None
        assert row["user_id"] == "secops_admin"
        assert len(row["code_verifier"]) > 40


def test_oauth_token_exchange():
    """Verify token exchange creates an encrypted account record and consumes state."""
    auth_url, state = create_oauth_flow(user_id="test_admin")
    mock_code = f"mock_code_{secrets.token_hex(8)}"

    result = asyncio.run(exchange_oauth_code(mock_code, state))
    assert result["status"] == "CONNECTED"
    assert "@gmail.com" in result["email"]

    # Verify state was consumed (cannot replay)
    with connect() as db:
        consumed_state = db.execute("SELECT * FROM gmail_oauth_states WHERE state=?", (state,)).fetchone()
        assert consumed_state is None

        account = db.execute("SELECT * FROM gmail_accounts WHERE email_address=?", (result["email"],)).fetchone()
        assert account is not None
        assert account["is_connected"] == 1
        assert account["encrypted_access_token"] != ""

        # Verify plaintext token is never stored in DB
        assert not account["encrypted_access_token"].startswith("ya29")


# =============================================================================
# 3. EMAIL INTELLIGENCE HEURISTICS TESTS
# =============================================================================

def test_phishing_detection_malicious():
    """Verify phishing heuristics flag suspicious raw IP, coercive urgency, and dangerous attachment."""
    sender = "Urgent Support <security@suspicious-bank-alert.xyz>"
    subject = "ACTION REQUIRED: Your account will be locked within 24 hours!"
    body = "Security Warning: Unauthorized access attempt. Log in immediately at http://198.51.100.12/verify to avoid account suspension."
    attachments = [{"filename": "SecurityPatch.exe", "size": 102400}]

    sec = analyze_email_security(sender, subject, body, attachments)
    assert sec["phishing_risk_score"] >= 70
    assert sec["phishing_verdict"] == "PHISHING"
    assert any("Attachment" in f for f in sec["phishing_flags"])
    assert any("IP link" in f for f in sec["phishing_flags"])


def test_phishing_detection_benign():
    """Verify safe email receives benign score."""
    sender = "Alice Colleague <alice@company.com>"
    subject = "Sprint planning agenda for Thursday"
    body = "Hi team, please find the agenda for our upcoming sprint planning on Thursday morning."
    attachments = [{"filename": "agenda.pdf", "size": 15000}]

    sec = analyze_email_security(sender, subject, body, attachments)
    assert sec["phishing_risk_score"] < 35
    assert sec["phishing_verdict"] == "SAFE"


def test_email_priority_and_invoice():
    """Verify priority classification and invoice detection."""
    prio, has_inv = classify_email_priority(
        "Monthly SaaS Invoice #INV-2026-9912",
        "Total amount due is $150.00 for cloud computing services.",
        is_important=True
    )
    assert has_inv is True
    assert prio in ("URGENT", "HIGH")


def test_email_ai_summary_and_dlp():
    """Verify email AI summary sanitizes sensitive DLP tokens (SSNs, credit cards, API keys)."""
    body = "Confidential customer details: SSN 123-45-6789 and API key sk-live123456789012345678901234. Meeting at 3pm."
    summary = generate_email_ai_summary("Client follow-up", body, "John")

    assert summary["summary"] != ""
    # Ensure sensitive items are scrubbed in the body or summary
    assert "123-45-6789" not in summary["summary"]
    assert "sk-live" not in summary["summary"]


# =============================================================================
# 4. GMAIL REST API ENDPOINT TESTS
# =============================================================================

def test_gmail_api_status_and_auth_url(client, auth_headers):
    """Verify /api/gmail/status and /api/gmail/auth/url."""
    # Status endpoint
    resp = client.get("/api/gmail/status", headers=auth_headers)
    assert resp.status_code == 200
    data = resp.json()
    assert "is_connected" in data

    # Auth URL endpoint
    resp = client.get("/api/gmail/auth/url", headers=auth_headers)
    assert resp.status_code == 200
    auth_data = resp.json()
    assert "auth_url" in auth_data
    assert "state" in auth_data


def test_gmail_sync_and_inbox_endpoints(client, auth_headers):
    """Verify syncing emails populates cache and returns indexed messages."""
    # Ensure connected account for API
    auth_url, state = create_oauth_flow(user_id="test_admin")
    client.post("/api/gmail/oauth/callback", json={"code": "mock_code_123", "state": state})

    sync_resp = client.post("/api/gmail/sync", headers=auth_headers)
    assert sync_resp.status_code == 200
    sync_data = sync_resp.json()
    assert sync_data["status"] == "SYNCED"
    assert sync_data["synced_count"] >= 3

    # Inbox endpoint (returns list directly)
    inbox_resp = client.get("/api/gmail/inbox", headers=auth_headers)
    assert inbox_resp.status_code == 200
    emails = inbox_resp.json()
    assert isinstance(emails, list)
    assert len(emails) >= 3

    # Unread filter
    unread_resp = client.get("/api/gmail/inbox?unread_only=true", headers=auth_headers)
    assert unread_resp.status_code == 200
    for em in unread_resp.json():
        assert em["is_unread"] is True


def test_gmail_search_endpoint(client, auth_headers):
    """Verify searching emails by keyword and invoice filter."""
    resp = client.post("/api/gmail/emails/search", json={"has_invoice": True}, headers=auth_headers)
    assert resp.status_code == 200
    emails = resp.json()
    assert isinstance(emails, list)
    assert len(emails) >= 1
    for em in emails:
        assert em["has_invoice"] is True or "invoice" in em["subject"].lower()


def test_gmail_email_detail(client, auth_headers):
    """Verify fetching single email details."""
    inbox_resp = client.get("/api/gmail/inbox", headers=auth_headers)
    first_id = inbox_resp.json()[0]["id"]

    detail_resp = client.get(f"/api/gmail/emails/{first_id}", headers=auth_headers)
    assert detail_resp.status_code == 200
    em = detail_resp.json()
    assert em["id"] == first_id
    assert "phishing_risk_score" in em
    assert "ai_summary" in em


# =============================================================================
# 5. DRAFT (SAFE) VS. SEND (APPROVAL-GATED) ACTIONS
# =============================================================================

def test_gmail_draft_reply_is_non_destructive(client, auth_headers):
    """Verify creating a draft succeeds immediately without requiring approval."""
    payload = {
        "recipient": "client@example.com",
        "subject": "Re: Project Updates",
        "body": "Here is the verified status report for Q4."
    }
    resp = client.post("/api/gmail/actions/draft", json=payload, headers=auth_headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "DRAFT_CREATED"
    assert "draft_id" in data


def test_gmail_send_email_requires_approval(client, auth_headers):
    """Verify sending an email creates an approval ticket and cannot send without operator authorization."""
    payload = {
        "recipient": "target@partner.com",
        "subject": "Contract Renewal Confirmation",
        "body": "Please find contract renewal terms."
    }
    resp = client.post("/api/gmail/actions/send", json=payload, headers=auth_headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "PENDING_APPROVAL"
    assert data["requires_approval"] is True
    assert "approval_id" in data
    assert "action_uuid" in data
    approval_id = data["approval_id"]
    action_uuid = data["action_uuid"]

    # Verify ticket in approvals table
    with connect() as db:
        appr = db.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
        assert appr is not None
        assert appr["action"] == "GMAIL_SEND_EMAIL"
        assert appr["status"] == "PENDING"

    # Operator approves the ticket
    dec_resp = client.post(
        f"/api/gmail/actions/{action_uuid}/decision",
        json={"decision": "APPROVE", "reason": "Authorized by security lead"},
        headers=auth_headers
    )
    assert dec_resp.status_code == 200
    dec_data = dec_resp.json()
    assert dec_data["status"] == "EXECUTED"

    # Verify approval status updated
    with connect() as db:
        appr_after = db.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
        assert appr_after["status"] == "APPROVED"


def test_gmail_consent_and_disconnect(client, auth_headers):
    """Verify Zero-Trust consent record updates and clean account disconnect."""
    # Update consent
    put_resp = client.put(
        "/api/gmail/consent",
        json={"permission_key": "send_emails", "granted": True, "requires_approval": True},
        headers=auth_headers
    )
    assert put_resp.status_code == 200

    # Disconnect
    disc_resp = client.post("/api/gmail/disconnect", headers=auth_headers)
    assert disc_resp.status_code == 200
    disc_data = disc_resp.json()
    assert disc_data["status"] == "DISCONNECTED"


# =============================================================================
# 6. AMOJA AI TOOL DISPATCH & MULTILINGUAL TESTS
# =============================================================================

def test_amoja_gmail_tool_dispatch():
    """Verify AMOJA AI can dispatch all 8 Gmail security tools."""
    user = {"username": "admin", "role": "admin"}

    # Seed connected account so tools run in connected mode
    now = now_iso()
    with connect() as db:
        db.execute(
            """INSERT OR REPLACE INTO gmail_accounts (
                id, email_address, encrypted_access_token, encrypted_refresh_token,
                token_expiry, scopes, is_connected, connected_at, last_synced_at
            ) VALUES ('test-acc', 'analyst.demo@gmail.com', 'mock_enc_tok', 'mock_enc_ref', '2029-01-01', '["https://www.googleapis.com/auth/gmail.readonly"]', 1, ?, ?)""",
            (now, now)
        )
    seed_mock_inbox("analyst.demo@gmail.com")

    # 1. Status
    st_res = dispatch_tool("gmail_get_status", {}, user)
    assert st_res["connected"] is True

    # 2. List inbox
    inb_res = dispatch_tool("gmail_list_inbox", {"unread_only": False, "limit": 5}, user)
    assert inb_res["status"] == "SUCCESS"
    assert "emails" in inb_res

    # 3. Read email
    read_res = dispatch_tool("gmail_read_email", {}, user)
    assert read_res["status"] == "SUCCESS"
    assert "email" in read_res

    # 4. Summarize emails
    sum_res = dispatch_tool("gmail_summarize_emails", {"max_emails": 3}, user)
    assert sum_res["status"] == "SUCCESS"
    assert "summary" in sum_res
    assert "action_items" in sum_res

    # 5. Search emails
    search_res = dispatch_tool("gmail_search_emails", {"has_invoice": True}, user)
    assert search_res["status"] == "SUCCESS"

    # 6. Detect phishing
    phish_res = dispatch_tool("gmail_detect_phishing", {"min_risk": 40}, user)
    assert phish_res["status"] == "SUCCESS"
    assert "threats" in phish_res

    # 7. Draft reply
    draft_res = dispatch_tool("gmail_draft_reply", {
        "recipient": "colleague@company.com",
        "subject": "Re: Security Review",
        "body": "Reviewed and acknowledged."
    }, user)
    assert draft_res["status"] == "SUCCESS"

    # 8. Send email (approval-gated)
    send_res = dispatch_tool("gmail_send_email", {
        "recipient": "external@domain.com",
        "subject": "Incident Dossier",
        "body": "Dossier details attached."
    }, user)
    assert send_res["status"] == "APPROVAL_REQUIRED"
    assert "approval_id" in send_res


def test_amoja_multilingual_intent_and_synthesis():
    """Verify natural language commands and synthesis across English, Hindi, and Marathi."""
    user = {"username": "admin", "role": "admin"}

    # English: summarize emails
    tool, args, nav = match_command_intent("summarize my unread emails")
    assert tool in ("email_summarize_unread", "gmail_summarize_emails")

    # Marathi: email summary
    tool_mr, args_mr, _ = match_command_intent("emails cha summary dya")
    assert tool_mr in ("email_summarize_unread", "gmail_summarize_emails")

    # Hindi: phishing detection
    tool_hi, args_hi, _ = match_command_intent("phishing emails dikhao")
    assert tool_hi == "gmail_detect_phishing"

    # English: invoice search
    tool_inv, args_inv, _ = match_command_intent("emails containing invoices")
    assert tool_inv == "gmail_search_emails"
    assert args_inv.get("has_invoice") is True

    # Synthesis verification: Marathi
    mock_summary_data = {
        "summary": "Cloud invoice ready. Security alert detected.",
        "action_items": ["Review invoice", "Block malicious sender"]
    }
    text_mr, speech_mr = synthesize_response_nlp(
        user_prompt="ईमेलचा सारांश द्या",
        lang="mr",
        tool_name="gmail_summarize_emails",
        tool_result_data=mock_summary_data,
        action_req=None,
        user=user
    )
    assert "कार्यकारी सारांश" in text_mr
    assert "कृती आवश्यक" in text_mr

    # Synthesis verification: Hindi
    text_hi, speech_hi = synthesize_response_nlp(
        user_prompt="ईमेल समरी दिखाओ",
        lang="hi",
        tool_name="gmail_summarize_emails",
        tool_result_data=mock_summary_data,
        action_req=None,
        user=user
    )
    assert "कार्यकारी सारांश" in text_hi
    assert "कार्रवाई योग्य कार्य" in text_hi
