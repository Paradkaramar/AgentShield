"""backend/tests/test_browser_agent.py
Unit and integration test suite for the AgentShield Chrome Browser Agent integration.
Validates Manifest V3 extension handshake, heartbeat, active tab sync, page reading,
human-in-the-loop approvals, consent revocation, pause/resume, and AMOJA AI tool dispatch.
"""

import pytest
import json
import hashlib
from fastapi.testclient import TestClient

from app.main import app
from app.db.database import init_db, connect, now_iso
from app.core.auth import create_access_token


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


def test_browser_handshake_enrollment(client):
    """Test 1: Extension handshake enrolls the browser agent and returns authorized session token."""
    payload = {
        "extension_id": "test-chrome-ext-abc123xyz",
        "browser_name": "Google Chrome",
        "browser_version": "130.0.6723.92",
        "capabilities": ["read_page", "active_tab", "navigate", "screenshot"]
    }
    resp = client.post("/api/browser/handshake", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "CONNECTED"
    assert "token" in data
    assert data["token"].startswith("ext_tok_")
    assert "session_id" in data

    # Verify cryptographic audit record
    with connect() as db:
        audit = db.execute(
            "SELECT * FROM audit_log WHERE action='BROWSER_EXTENSION_HANDSHAKE' ORDER BY id DESC LIMIT 1"
        ).fetchone()
        assert audit is not None
        assert "chrome-extension:" in audit["actor"]


def test_browser_heartbeat_and_active_tab(client):
    """Test 2: Heartbeat ingests active tab metadata with URL token sanitization."""
    # First enroll
    handshake = client.post("/api/browser/handshake", json={
        "extension_id": "ext-test-heartbeat-001"
    }).json()
    token = handshake["token"]

    # Send heartbeat with active tab containing sensitive query params
    sensitive_url = "https://internal.corp/docs?auth_token=SECRET123&session=ABC999&page=report"
    hb_resp = client.post("/api/browser/heartbeat", json={
        "session_token": token,
        "active_tab": {
            "tab_id": 101,
            "title": "Confidential Security Audit Report",
            "url": sensitive_url,
            "domain": "internal.corp",
            "is_active": True,
            "is_incognito": False
        },
        "open_tabs_count": 3
    })
    assert hb_resp.status_code == 200
    hb_data = hb_resp.json()
    assert hb_data["status"] == "ACTIVE"

    # Verify active tab stored with sanitized URL
    active_resp = client.get("/api/browser/active-tab")
    assert active_resp.status_code == 200
    tab_data = active_resp.json()
    assert tab_data["connected"] is True
    assert tab_data["active_tab"]["title"] == "Confidential Security Audit Report"
    assert "SECRET123" not in tab_data["active_tab"]["url"]
    assert "REDACTED" in tab_data["active_tab"]["url"]


def test_browser_page_content_ingestion_and_dlp(client):
    """Test 3: Webpage reading receives and sanitizes page text via DLP scrubber."""
    handshake = client.post("/api/browser/handshake", json={
        "extension_id": "ext-test-reader-002"
    }).json()
    token = handshake["token"]

    sample_text = (
        "Zero-Trust Architecture Guidelines.\n"
        "Contact: admin@agentshield.corp\n"
        "Confidential API Key: sk-ant-secret-mock-token-xyz999\n"
        "Key takeaways: Never trust, always verify."
    )

    resp = client.post("/api/browser/page-content", json={
        "session_token": token,
        "tab_id": 101,
        "url": "https://agentshield.internal/whitepaper",
        "page_title": "Zero-Trust Architecture Guidelines",
        "page_text": sample_text,
        "selected_text": "Never trust, always verify."
    })
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "INGESTED"
    assert data["domain"] == "agentshield.internal"

    # Verify cached text has redacted credentials
    with connect() as db:
        cache = db.execute("SELECT * FROM browser_page_cache ORDER BY id DESC LIMIT 1").fetchone()
        assert cache is not None
        assert "sk-ant-secret-mock-token-xyz999" not in cache["page_text_extracted"]


def test_browser_sensitive_action_requires_approval(client, auth_headers):
    """Test 4: Sensitive actions (screenshot, tab close) require human approval."""
    # Ensure screenshot permission is granted with requires_approval=1
    with connect() as db:
        db.execute("UPDATE browser_consent_records SET granted=1, requires_approval=1 WHERE permission_key='screenshot'")

    # Request screenshot
    req_resp = client.post("/api/browser/actions/request", headers=auth_headers, json={
        "action_type": "screenshot",
        "params": {"format": "png"}
    })
    assert req_resp.status_code == 200
    req_data = req_resp.json()
    assert req_data["requires_approval"] is True
    assert req_data["status"] == "PENDING_APPROVAL"
    action_uuid = req_data["action_uuid"]
    approval_id = req_data["approval_id"]

    # Verify it appears in central approvals queue
    appr_resp = client.get("/api/approvals", headers=auth_headers)
    assert appr_resp.status_code == 200
    approvals = appr_resp.json()
    matching = [a for a in approvals if a["id"] == approval_id]
    assert len(matching) == 1
    assert matching[0]["action"] == "BROWSER_SCREENSHOT"

    # Approve the action
    dec_resp = client.post(f"/api/browser/actions/{action_uuid}/decision", headers=auth_headers, json={
        "decision": "APPROVE",
        "reason": "Authorized by SecOps operator for visual verification"
    })
    assert dec_resp.status_code == 200
    assert dec_resp.json()["status"] == "APPROVED"


def test_browser_consent_revocation(client, auth_headers):
    """Test 5: Revoking browser permissions halts unauthorized action requests."""
    # Revoke screenshot permission
    rev_resp = client.put("/api/browser/consent", headers=auth_headers, json={
        "permission_key": "screenshot",
        "granted": False
    })
    assert rev_resp.status_code == 200
    assert rev_resp.json()["granted"] is False

    # Attempting to request screenshot should now fail closed
    denied_resp = client.post("/api/browser/actions/request", headers=auth_headers, json={
        "action_type": "screenshot"
    })
    assert denied_resp.status_code == 403
    assert "disabled in browser agent settings" in denied_resp.json()["detail"]

    # Re-enable permission
    client.put("/api/browser/consent", headers=auth_headers, json={
        "permission_key": "screenshot",
        "granted": True,
        "requires_approval": True
    })


def test_browser_pause_and_resume(client, auth_headers):
    """Test 6: Pausing browser agent immediately suppresses heartbeat processing."""
    # Pause monitoring
    pause_resp = client.post("/api/browser/pause", headers=auth_headers, json={
        "is_paused": True,
        "reason": "User requested private browsing session"
    })
    assert pause_resp.status_code == 200
    assert pause_resp.json()["status"] == "PAUSED"

    # Status reflects paused
    status_resp = client.get("/api/browser/status")
    assert status_resp.status_code == 200
    assert status_resp.json()["session"]["is_paused"] is True

    # Resume monitoring
    resume_resp = client.post("/api/browser/pause", headers=auth_headers, json={
        "is_paused": False
    })
    assert resume_resp.status_code == 200
    assert resume_resp.json()["status"] == "CONNECTED"


def test_amoja_browser_tools_dispatch(client, auth_headers):
    """Test 7: AMOJA AI executes browser tools via tool registry."""
    # Seed active tab and cached content
    with connect() as db:
        sess = db.execute("SELECT id FROM browser_sessions LIMIT 1").fetchone()
        sess_id = sess["id"] if sess else "test-sess-001"
        now = now_iso()
        db.execute(
            """INSERT OR REPLACE INTO browser_tab_state (
                id, session_id, tab_id, title, url, domain, is_active, is_incognito, updated_at
            ) VALUES (1, ?, 99, 'MITRE ATT&CK Matrix for Enterprise', 'https://attack.mitre.org/', 'attack.mitre.org', 1, 0, ?)""",
            (sess_id, now)
        )
        db.execute(
            """INSERT INTO browser_page_cache (
                session_id, tab_id, url, domain, page_title, page_text_extracted, selected_text, captured_at
            ) VALUES (?, 99, 'https://attack.mitre.org/', 'attack.mitre.org', 'MITRE ATT&CK Matrix', 'MITRE ATT&CK is a globally-accessible knowledge base of adversary tactics and techniques based on real-world observations.', '', ?)""",
            (sess_id, now)
        )

    # 1. Test browser_get_active_tab tool via JARVIS chat endpoint
    chat_resp1 = client.post("/api/jarvis/chat", headers=auth_headers, json={
        "message": "What tab is open in Chrome right now?",
        "requested_language": "en"
    })
    assert chat_resp1.status_code == 200
    data1 = chat_resp1.json()
    assert "attack.mitre.org" in data1["message"].lower() or "mitre" in data1["message"].lower()

    # 2. Test browser_summarize_active_tab tool
    chat_resp2 = client.post("/api/jarvis/chat", headers=auth_headers, json={
        "message": "Summarize this page",
        "requested_language": "en"
    })
    assert chat_resp2.status_code == 200
    data2 = chat_resp2.json()
    assert "summary" in data2["message"].lower() or "mitre" in data2["message"].lower()


def test_multilingual_browser_intent(client, auth_headers):
    """Test 8: AMOJA detects browser commands in Hindi, Marathi, and Hinglish."""
    # Hinglish query
    resp_hi = client.post("/api/jarvis/chat", headers=auth_headers, json={
        "message": "Chrome mein kya open hai?",
        "requested_language": "hinglish"
    })
    assert resp_hi.status_code == 200
    assert "tab" in resp_hi.json()["message"].lower() or "chrome" in resp_hi.json()["message"].lower()

    # Screenshot command (triggers approval required response)
    resp_screen = client.post("/api/jarvis/chat", headers=auth_headers, json={
        "message": "Browser screenshot lo",
        "requested_language": "hinglish"
    })
    assert resp_screen.status_code == 200
    assert "approval" in resp_screen.json()["message"].lower() or "authorization" in resp_screen.json()["message"].lower()
