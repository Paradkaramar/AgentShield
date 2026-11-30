"""backend/app/api/browser_routes.py
API endpoints for the AgentShield Chrome Browser Agent integration.
Handles extension handshake, continuous heartbeats, active tab sync,
read-only webpage extraction, action dispatch, and human-in-the-loop approvals.
Enforces Zero-Trust, least-privilege, and cryptographic audit logging.
"""

import re
import json
import uuid
import hashlib
import urllib.parse
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
from pydantic import BaseModel, Field
from fastapi import APIRouter, HTTPException, Depends, Header, Request, status

from ..db.database import connect, now_iso
from ..core.audit import record_audit_entry
from ..core.auth import get_current_user
from ..engines.dlp import redact_sensitive_string

router = APIRouter(prefix="/api/browser", tags=["Chrome Browser Agent"])


# ==========================================
# Pydantic Request / Response Schemas
# ==========================================

class BrowserHandshakeRequest(BaseModel):
    extension_id: str = Field(..., description="Chrome extension ID or client instance UUID")
    browser_name: str = Field(default="Google Chrome", description="Browser name")
    browser_version: str = Field(default="130.0", description="Browser version")
    capabilities: List[str] = Field(default_factory=lambda: ["read_page", "active_tab", "navigate"])


class BrowserActiveTab(BaseModel):
    tab_id: int
    title: str
    url: str
    domain: Optional[str] = ""
    is_active: bool = True
    is_incognito: bool = False


class BrowserHeartbeatRequest(BaseModel):
    session_token: Optional[str] = None
    active_tab: Optional[BrowserActiveTab] = None
    open_tabs_count: int = 1
    capabilities: Optional[List[str]] = None


class BrowserPageContentRequest(BaseModel):
    session_token: Optional[str] = None
    tab_id: int
    url: str
    page_title: str
    page_text: str
    selected_text: Optional[str] = ""


class BrowserActionRequest(BaseModel):
    action_type: str = Field(..., description="Action to perform: read_page, navigate, screenshot, close_tab, create_tab")
    target_url: Optional[str] = Field(default=None, description="Target URL if applicable")
    params: Optional[Dict[str, Any]] = Field(default_factory=dict, description="Action parameters")


class BrowserActionResult(BaseModel):
    session_token: Optional[str] = None
    action_uuid: str
    status: str = Field(..., description="COMPLETED, FAILED, or CANCELLED")
    result: Optional[Dict[str, Any]] = Field(default_factory=dict)
    error: Optional[str] = None


class BrowserApprovalDecision(BaseModel):
    decision: str = Field(..., description="APPROVE or REJECT")
    reason: Optional[str] = None


class BrowserConsentUpdate(BaseModel):
    permission_key: str
    granted: bool
    requires_approval: Optional[bool] = None


class BrowserPauseToggle(BaseModel):
    is_paused: bool
    reason: Optional[str] = "Operator requested status change"


# ==========================================
# Helper Security Utilities
# ==========================================

def _hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.strip().encode("utf-8")).hexdigest()


def _sanitize_url(url: str) -> str:
    """Strips query parameters containing sensitive tokens or credentials."""
    try:
        parsed = urllib.parse.urlparse(url)
        # Block forbidden schemes
        if parsed.scheme not in ("http", "https"):
            return "about:blank"
        # Sanitize query parameters
        if parsed.query:
            qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            sanitized_qs = {}
            for k, vals in qs.items():
                if any(bad in k.lower() for bad in ["token", "key", "auth", "secret", "pwd", "password", "session"]):
                    sanitized_qs[k] = ["[REDACTED]"]
                else:
                    sanitized_qs[k] = vals
            new_query = urllib.parse.urlencode(sanitized_qs, doseq=True)
            parsed = parsed._replace(query=new_query)
        return urllib.parse.urlunparse(parsed)
    except Exception:
        return url


def _extract_domain(url: str) -> str:
    try:
        return urllib.parse.urlparse(url).netloc.lower() or "unknown"
    except Exception:
        return "unknown"


def _verify_session(db, token: str) -> Dict[str, Any]:
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing browser session token")
    thash = _hash_token(token)
    session = db.execute("SELECT * FROM browser_sessions WHERE session_token_hash=?", (thash,)).fetchone()
    if not session:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired browser session token")
    return dict(session)


# ==========================================
# API Endpoints
# ==========================================

@router.post("/handshake")
def browser_handshake(req: BrowserHandshakeRequest, request: Request):
    """Enrolls or reconnects a Chrome extension instance. Generates an authorized session token."""
    session_id = f"browsesess-{uuid.uuid4().hex[:12]}"
    raw_token = f"ext_tok_{uuid.uuid4().hex}"
    thash = _hash_token(raw_token)
    now = now_iso()

    with connect() as db:
        # Check if extension already enrolled
        existing = db.execute("SELECT id FROM browser_sessions WHERE extension_id=?", (req.extension_id,)).fetchone()
        if existing:
            db.execute(
                """UPDATE browser_sessions
                   SET session_token_hash=?, status='CONNECTED', is_paused=0, last_heartbeat=?,
                       browser_name=?, browser_version=?, permissions_granted=?
                   WHERE extension_id=?""",
                (thash, now, req.browser_name, req.browser_version, json.dumps(req.capabilities), req.extension_id)
            )
            session_id = existing["id"]
        else:
            db.execute(
                """INSERT INTO browser_sessions (
                    id, extension_id, browser_name, browser_version, session_token_hash,
                    status, is_paused, enrolled_at, last_heartbeat, permissions_granted
                ) VALUES (?, ?, ?, ?, ?, 'CONNECTED', 0, ?, ?, ?)""",
                (session_id, req.extension_id, req.browser_name, req.browser_version, thash, now, now, json.dumps(req.capabilities))
            )

        # Record cryptographically chained audit log
        record_audit_entry(
            db,
            actor=f"chrome-extension:{req.extension_id[:16]}",
            action="BROWSER_EXTENSION_HANDSHAKE",
            resource=f"browser_session:{session_id}",
            details={
                "extension_id": req.extension_id,
                "browser": f"{req.browser_name} {req.browser_version}",
                "status": "CONNECTED",
                "capabilities": req.capabilities,
                "client_ip": request.client.host if request.client else "127.0.0.1"
            }
        )

    return {
        "status": "CONNECTED",
        "session_id": session_id,
        "token": raw_token,
        "browser_name": req.browser_name,
        "enrolled_at": now,
        "message": "Chrome Browser Agent enrolled successfully. Zero-Trust controls active."
    }


@router.post("/heartbeat")
def browser_heartbeat(
    req: BrowserHeartbeatRequest,
    x_browser_token: Optional[str] = Header(None, alias="X-Browser-Token")
):
    """Periodic telemetry heartbeat from Chrome extension. Updates active tab and returns pending queued actions."""
    token = req.session_token or x_browser_token
    now = now_iso()

    with connect() as db:
        session = _verify_session(db, token)
        session_id = session["id"]

        # Check if browser agent paused
        if session.get("is_paused") == 1:
            return {
                "status": "PAUSED",
                "message": "Browser monitoring is currently paused by user.",
                "pending_actions": []
            }

        # Update session heartbeat
        db.execute("UPDATE browser_sessions SET last_heartbeat=?, status='CONNECTED' WHERE id=?", (now, session_id))

        # Update active tab if provided
        if req.active_tab:
            clean_url = _sanitize_url(req.active_tab.url)
            domain = _extract_domain(clean_url)
            # Remove previous active tab state for this session
            db.execute("DELETE FROM browser_tab_state WHERE session_id=?", (session_id,))
            db.execute(
                """INSERT INTO browser_tab_state (
                    session_id, tab_id, title, url, domain, is_active, is_incognito, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    session_id, req.active_tab.tab_id, req.active_tab.title[:200], clean_url,
                    domain, 1 if req.active_tab.is_active else 0,
                    1 if req.active_tab.is_incognito else 0, now
                )
            )

        # Retrieve actions ready for execution: status='APPROVED' or (status='PENDING' and requires_approval=0)
        pending_rows = db.execute(
            """SELECT * FROM browser_actions
               WHERE (status='APPROVED' OR (status='PENDING' AND requires_approval=0))
               ORDER BY id ASC LIMIT 5"""
        ).fetchall()

        actions_out = []
        for r in pending_rows:
            actions_out.append({
                "action_uuid": r["action_uuid"],
                "action_type": r["action_type"],
                "target_url": r["target_url"],
                "params": json.loads(r["params_json"] or "{}")
            })

        return {
            "status": "ACTIVE",
            "session_id": session_id,
            "last_heartbeat": now,
            "pending_actions": actions_out
        }


@router.get("/status")
def get_browser_status():
    """Returns real-time status of the Chrome Browser Agent, connected sessions, and permissions."""
    with connect() as db:
        session = db.execute(
            "SELECT * FROM browser_sessions WHERE status IN ('CONNECTED', 'PAUSED') ORDER BY last_heartbeat DESC LIMIT 1"
        ).fetchone()

        active_tab = None
        if session:
            tab = db.execute(
                "SELECT * FROM browser_tab_state WHERE session_id=? ORDER BY id DESC LIMIT 1",
                (session["id"],)
            ).fetchone()
            if tab:
                active_tab = {
                    "tab_id": tab["tab_id"],
                    "title": tab["title"],
                    "url": tab["url"],
                    "domain": tab["domain"],
                    "is_active": bool(tab["is_active"]),
                    "is_incognito": bool(tab["is_incognito"]),
                    "updated_at": tab["updated_at"]
                }

        consents = db.execute("SELECT * FROM browser_consent_records ORDER BY id ASC").fetchall()
        pending_approvals = db.execute(
            "SELECT COUNT(*) FROM browser_actions WHERE status='PENDING_APPROVAL'"
        ).fetchone()[0]

        is_connected = False
        if session:
            # Check if heartbeat was within last 60 seconds
            try:
                hb_time = datetime.fromisoformat(session["last_heartbeat"])
                diff = (datetime.now(timezone.utc) - hb_time).total_seconds()
                is_connected = diff < 60
            except Exception:
                is_connected = True

        return {
            "is_connected": is_connected,
            "session": {
                "id": session["id"] if session else None,
                "browser_name": session["browser_name"] if session else None,
                "browser_version": session["browser_version"] if session else None,
                "status": session["status"] if session else "DISCONNECTED",
                "is_paused": bool(session["is_paused"]) if session else False,
                "last_heartbeat": session["last_heartbeat"] if session else None
            } if session else None,
            "active_tab": active_tab,
            "pending_approvals_count": pending_approvals,
            "consents": [dict(c) for c in consents]
        }


@router.get("/active-tab")
def get_active_tab():
    """Retrieves the latest active tab information captured from Chrome."""
    with connect() as db:
        tab = db.execute(
            """SELECT t.*, s.status as session_status, s.is_paused
               FROM browser_tab_state t
               JOIN browser_sessions s ON t.session_id = s.id
               ORDER BY t.updated_at DESC LIMIT 1"""
        ).fetchone()

        if not tab:
            return {
                "connected": False,
                "message": "No active browser tab found. Ensure Chrome extension is running.",
                "active_tab": None
            }

        return {
            "connected": True,
            "is_paused": bool(tab["is_paused"]),
            "active_tab": {
                "tab_id": tab["tab_id"],
                "title": tab["title"],
                "url": tab["url"],
                "domain": tab["domain"],
                "is_incognito": bool(tab["is_incognito"]),
                "updated_at": tab["updated_at"]
            }
        }


@router.post("/page-content")
def submit_page_content(
    req: BrowserPageContentRequest,
    x_browser_token: Optional[str] = Header(None, alias="X-Browser-Token")
):
    """Receives extracted readable text from the active tab. Sanitizes and caches the text safely."""
    token = req.session_token or x_browser_token
    now = now_iso()

    with connect() as db:
        session = _verify_session(db, token)
        session_id = session["id"]

        # Check permission
        consent = db.execute(
            "SELECT granted FROM browser_consent_records WHERE permission_key='read_page'"
        ).fetchone()
        if consent and consent["granted"] == 0:
            raise HTTPException(status_code=403, detail="Webpage reading permission is denied in AgentShield settings.")

        # DLP Sanitization & truncation
        clean_text = redact_sensitive_string(req.page_text)
        max_chars = 15000
        if len(clean_text) > max_chars:
            clean_text = clean_text[:max_chars] + "\n\n...[Page text truncated for length]..."

        clean_url = _sanitize_url(req.url)
        domain = _extract_domain(clean_url)

        # Store in cache
        db.execute(
            """INSERT INTO browser_page_cache (
                session_id, tab_id, url, domain, page_title, page_text_extracted, selected_text, captured_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (session_id, req.tab_id, clean_url, domain, req.page_title[:200], clean_text, (req.selected_text or "")[:1000], now)
        )

        # Complete any pending read_page actions
        db.execute(
            """UPDATE browser_actions
               SET status='COMPLETED', executed_at=?, result_json=?
               WHERE action_type='read_page' AND status IN ('PENDING', 'APPROVED')""",
            (now, json.dumps({"page_title": req.page_title, "chars": len(clean_text), "domain": domain}))
        )

        record_audit_entry(
            db,
            actor=f"chrome-extension:{session['extension_id'][:16]}",
            action="BROWSER_PAGE_READ",
            resource=f"url:{clean_url[:64]}",
            details={
                "title": req.page_title[:100],
                "domain": domain,
                "text_length": len(clean_text),
                "has_selection": bool(req.selected_text)
            }
        )

    return {
        "status": "INGESTED",
        "domain": domain,
        "text_length": len(clean_text),
        "captured_at": now
    }


@router.post("/actions/request")
def request_browser_action(
    req: BrowserActionRequest,
    current_user: Optional[Dict[str, Any]] = Depends(get_current_user)
):
    """Queues a browser action (read_page, navigate, screenshot, close_tab). Enforces Human-in-the-Loop approvals for sensitive actions."""
    action_type = req.action_type.lower().strip()
    action_uuid = f"act-{uuid.uuid4().hex[:12]}"
    now = now_iso()
    user_name = current_user.get("username", "amoja-agent") if current_user else "amoja-agent"

    with connect() as db:
        # Check permissions
        perm_map = {
            "read_page": "read_page",
            "navigate": "navigate",
            "screenshot": "screenshot",
            "close_tab": "manage_tabs",
            "create_tab": "manage_tabs",
            "form_interaction": "form_interaction"
        }
        perm_key = perm_map.get(action_type, "navigate")
        consent = db.execute("SELECT * FROM browser_consent_records WHERE permission_key=?", (perm_key,)).fetchone()

        if consent and consent["granted"] == 0:
            raise HTTPException(
                status_code=403,
                detail=f"Permission '{consent['display_name']}' is currently disabled in browser agent settings."
            )

        # Determine whether human approval is required
        # SENSITIVE actions: screenshot, navigate to unknown domains, tab close, form interaction
        requires_approval = False
        if consent and consent["requires_approval"] == 1:
            requires_approval = True
        elif action_type in ("screenshot", "close_tab", "form_interaction"):
            requires_approval = True

        approval_id = None
        initial_status = "PENDING_APPROVAL" if requires_approval else "APPROVED"

        if requires_approval:
            # Insert into central AgentShield approvals table
            cursor = db.execute(
                """INSERT INTO approvals (
                    agent_id, action, target, payload, reason, risk_score, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'PENDING', ?)""",
                (
                    "amoja-browser-agent",
                    f"BROWSER_{action_type.upper()}",
                    req.target_url or "active_tab",
                    json.dumps(req.params or {}),
                    f"Browser Agent requested sensitive action '{action_type}'. Requires human authorization.",
                    75 if action_type == "screenshot" else 55,
                    now
                )
            )
            approval_id = cursor.lastrowid

        # Insert into browser_actions table
        db.execute(
            """INSERT INTO browser_actions (
                action_uuid, action_type, target_url, params_json, status,
                requires_approval, approval_id, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                action_uuid, action_type, req.target_url,
                json.dumps(req.params or {}), initial_status,
                1 if requires_approval else 0, approval_id, now
            )
        )

        record_audit_entry(
            db,
            actor=user_name,
            action=f"BROWSER_ACTION_REQUESTED:{action_type.upper()}",
            resource=f"browser_action:{action_uuid}",
            details={
                "action_type": action_type,
                "target_url": req.target_url,
                "requires_approval": requires_approval,
                "approval_id": approval_id,
                "status": initial_status
            }
        )

    return {
        "action_uuid": action_uuid,
        "action_type": action_type,
        "status": initial_status,
        "requires_approval": requires_approval,
        "approval_id": approval_id,
        "message": "Action queued for extension execution." if not requires_approval else "Action requires operator approval before execution."
    }


@router.post("/actions/{action_uuid}/result")
def submit_action_result(
    action_uuid: str,
    req: BrowserActionResult,
    x_browser_token: Optional[str] = Header(None, alias="X-Browser-Token")
):
    """Extension reports the outcome of a dispatched browser action."""
    now = now_iso()
    with connect() as db:
        token = req.session_token or x_browser_token
        session = _verify_session(db, token) if token else None

        row = db.execute("SELECT * FROM browser_actions WHERE action_uuid=?", (action_uuid,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Browser action not found")

        final_status = "COMPLETED" if req.status.upper() == "COMPLETED" else "FAILED"
        db.execute(
            """UPDATE browser_actions
               SET status=?, executed_at=?, result_json=?, error_message=?
               WHERE action_uuid=?""",
            (final_status, now, json.dumps(req.result or {}), req.error, action_uuid)
        )

        record_audit_entry(
            db,
            actor=f"chrome-extension:{session['extension_id'][:16]}" if session else "chrome-extension",
            action=f"BROWSER_ACTION_{final_status}",
            resource=f"browser_action:{action_uuid}",
            details={"action_uuid": action_uuid, "status": final_status, "error": req.error}
        )

    return {"status": final_status, "action_uuid": action_uuid}


@router.post("/actions/{action_uuid}/decision")
def decide_browser_action(
    action_uuid: str,
    body: BrowserApprovalDecision,
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    """Human operator approves or rejects a pending browser action."""
    decision_u = body.decision.upper()
    if decision_u not in ("APPROVE", "REJECT"):
        raise HTTPException(status_code=400, detail="Decision must be APPROVE or REJECT")

    now = now_iso()
    operator_name = current_user.get("username", "secops-operator")

    with connect() as db:
        action = db.execute("SELECT * FROM browser_actions WHERE action_uuid=?", (action_uuid,)).fetchone()
        if not action:
            raise HTTPException(status_code=404, detail="Browser action not found")
        if action["status"] != "PENDING_APPROVAL":
            raise HTTPException(status_code=409, detail=f"Action is already in '{action['status']}' state")

        new_status = "APPROVED" if decision_u == "APPROVE" else "REJECTED"

        # Update browser action
        db.execute(
            "UPDATE browser_actions SET status=? WHERE action_uuid=?",
            (new_status, action_uuid)
        )

        # Update central approvals queue if approval_id is linked
        if action["approval_id"]:
            db.execute(
                """UPDATE approvals
                   SET status=?, approver=?, decision_note=?, expires_at=?
                   WHERE id=?""",
                (
                    "APPROVED" if decision_u == "APPROVE" else "REJECTED",
                    operator_name,
                    body.reason or f"Browser action {decision_u.lower()}d by {operator_name}",
                    now,
                    action["approval_id"]
                )
            )

        record_audit_entry(
            db,
            actor=operator_name,
            action=f"BROWSER_ACTION_DECISION:{decision_u}",
            resource=f"browser_action:{action_uuid}",
            details={"action_uuid": action_uuid, "decision": decision_u, "reason": body.reason}
        )

    return {
        "action_uuid": action_uuid,
        "decision": decision_u,
        "status": new_status,
        "approver": operator_name
    }


@router.get("/consent")
def list_browser_consents():
    """Lists current browser agent permission flags and policies."""
    with connect() as db:
        rows = db.execute("SELECT * FROM browser_consent_records ORDER BY id ASC").fetchall()
        return [dict(r) for r in rows]


@router.put("/consent")
def update_browser_consent(
    update: BrowserConsentUpdate,
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    """Updates a specific browser permission (grant or revoke)."""
    now = now_iso()
    operator_name = current_user.get("username", "secops-operator")

    with connect() as db:
        record = db.execute(
            "SELECT * FROM browser_consent_records WHERE permission_key=?",
            (update.permission_key,)
        ).fetchone()
        if not record:
            raise HTTPException(status_code=404, detail=f"Permission key '{update.permission_key}' not found")

        req_appr = record["requires_approval"]
        if update.requires_approval is not None:
            req_appr = 1 if update.requires_approval else 0

        db.execute(
            """UPDATE browser_consent_records
               SET granted=?, requires_approval=?, updated_at=?
               WHERE permission_key=?""",
            (1 if update.granted else 0, req_appr, now, update.permission_key)
        )

        record_audit_entry(
            db,
            actor=operator_name,
            action="BROWSER_PERMISSION_MODIFIED",
            resource=f"permission:{update.permission_key}",
            details={"key": update.permission_key, "granted": update.granted, "requires_approval": req_appr}
        )

    return {
        "permission_key": update.permission_key,
        "granted": update.granted,
        "requires_approval": bool(req_appr),
        "updated_at": now
    }


@router.post("/pause")
def toggle_browser_pause(
    toggle: BrowserPauseToggle,
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    """Instantly pauses or resumes the Chrome browser agent."""
    now = now_iso()
    operator_name = current_user.get("username", "secops-operator")
    pause_val = 1 if toggle.is_paused else 0

    with connect() as db:
        db.execute(
            "UPDATE browser_sessions SET is_paused=?, status=? WHERE status != 'DISCONNECTED'",
            (pause_val, "PAUSED" if toggle.is_paused else "CONNECTED")
        )

        record_audit_entry(
            db,
            actor=operator_name,
            action="BROWSER_MONITORING_PAUSED" if toggle.is_paused else "BROWSER_MONITORING_RESUMED",
            resource="browser:all_sessions",
            details={"is_paused": toggle.is_paused, "reason": toggle.reason}
        )

    return {
        "is_paused": toggle.is_paused,
        "status": "PAUSED" if toggle.is_paused else "CONNECTED",
        "updated_at": now
    }
