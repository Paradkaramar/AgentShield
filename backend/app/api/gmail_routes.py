"""backend/app/api/gmail_routes.py
API endpoints for AgentShield Gmail AI Agent integration.
Handles Google OAuth 2.0 PKCE flow, email reading, phishing alerts,
AI summarization, draft generation, and human-in-the-loop approvals.
Enforces Zero-Trust, least privilege, and cryptographic audit logging.
"""

import json
import secrets
from typing import Dict, Any, List, Optional
from fastapi import APIRouter, HTTPException, Depends, Query, status
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from ..db.database import connect, now_iso
from ..core.audit import record_audit_entry
from ..core.auth import get_current_user
from ..services.gmail_service import (
    create_oauth_flow, exchange_oauth_code, sync_emails,
    create_draft_reply, execute_send_email, disconnect_gmail_account
)

router = APIRouter(prefix="/api/gmail", tags=["Gmail AI Agent"])


# ==========================================
# Pydantic Request Schemas
# ==========================================

class OAuthCallbackRequest(BaseModel):
    code: str
    state: str


class EmailSearchRequest(BaseModel):
    sender: Optional[str] = None
    subject: Optional[str] = None
    keyword: Optional[str] = None
    has_invoice: Optional[bool] = None
    unread_only: Optional[bool] = False
    limit: Optional[int] = 20


class DraftReplyRequest(BaseModel):
    account_email: Optional[str] = None
    recipient: str
    subject: str
    body: str
    thread_id: Optional[str] = None


class SendEmailRequest(BaseModel):
    account_email: Optional[str] = None
    recipient: str
    subject: str
    body: str
    thread_id: Optional[str] = None


class DeleteEmailRequest(BaseModel):
    email_id: str
    reason: Optional[str] = "Operator requested email removal"


class GmailApprovalDecision(BaseModel):
    decision: str = Field(..., description="APPROVE or REJECT")
    reason: Optional[str] = None


class GmailConsentUpdate(BaseModel):
    permission_key: str
    granted: bool
    requires_approval: Optional[bool] = None


class MarkReadRequest(BaseModel):
    email_id: str
    is_unread: bool = False


# ==========================================
# OAuth 2.0 Endpoints
# ==========================================

@router.get("/auth/url")
def get_google_auth_url(current_user: Optional[Dict[str, Any]] = Depends(get_current_user)):
    """Generates the Google OAuth 2.0 consent URL with PKCE and CSRF state."""
    username = current_user.get("username", "admin") if current_user else "admin"
    auth_url, state = create_oauth_flow(user_id=username)
    return {
        "auth_url": auth_url,
        "state": state,
        "message": "Direct user to auth_url to complete Google authorization."
    }


@router.get("/oauth/callback", response_class=HTMLResponse)
async def google_oauth_callback_get(code: str, state: str):
    """Browser redirect callback for Google OAuth 2.0."""
    try:
        result = await exchange_oauth_code(code, state)
        email = result.get("email", "connected account")
        html_content = f"""
        <!DOCTYPE html>
        <html>
        <head>
          <title>AgentShield — Google Authorization Successful</title>
          <style>
            body {{ background: #0f172a; color: #f8fafc; font-family: sans-serif; display: flex; align-items: center; justify-content: center; height: 100vh; margin: 0; }}
            .card {{ background: #1e293b; border: 1px solid #334155; padding: 2.5rem; border-radius: 12px; text-align: center; max-width: 450px; box-shadow: 0 10px 25px rgba(0,0,0,0.5); }}
            h2 {{ color: #10b981; margin-top: 0; }}
            p {{ color: #94a3b8; font-size: 14px; line-height: 1.5; }}
            .btn {{ display: inline-block; background: #06b6d4; color: #000; text-decoration: none; font-weight: bold; padding: 10px 20px; border-radius: 6px; margin-top: 15px; }}
          </style>
        </head>
        <body>
          <div class="card">
            <h2>🛡️ Authorization Successful</h2>
            <p>Gmail account <strong>{email}</strong> has been securely linked to AgentShield with Zero-Trust protection.</p>
            <p>You can now close this tab and return to your AgentShield dashboard.</p>
            <a class="btn" href="http://localhost:5173/gmail">Return to Dashboard</a>
          </div>
        </body>
        </html>
        """
        return HTMLResponse(content=html_content)
    except Exception as e:
        error_html = f"""
        <!DOCTYPE html>
        <html>
        <body style="background: #0f172a; color: #f87171; font-family: sans-serif; display: flex; align-items: center; justify-content: center; height: 100vh;">
          <div style="background: #1e293b; padding: 2rem; border-radius: 8px; text-align: center;">
            <h2>❌ Authorization Failed</h2>
            <p>{str(e)}</p>
          </div>
        </body>
        </html>
        """
        return HTMLResponse(content=error_html, status_code=400)


@router.post("/oauth/callback")
async def google_oauth_callback_post(payload: OAuthCallbackRequest):
    """JSON API callback endpoint for automated token exchange."""
    try:
        result = await exchange_oauth_code(payload.code, payload.state)
        return result
    except Exception as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


# ==========================================
# Status, Sync & Inbox Reading
# ==========================================

@router.get("/status")
def get_gmail_status():
    """Returns connected account status, token health, unread counts, and security metrics."""
    with connect() as db:
        acc = db.execute("SELECT * FROM gmail_accounts WHERE is_connected=1 ORDER BY last_synced_at DESC LIMIT 1").fetchone()
        if not acc:
            return {
                "is_connected": False,
                "message": "No Google Gmail account currently connected.",
                "account": None,
                "metrics": {
                    "total_cached_emails": 0,
                    "unread_count": 0,
                    "important_count": 0,
                    "phishing_alerts_count": 0
                }
            }

        email = acc["email_address"]
        total_emails = db.execute("SELECT COUNT(*) FROM gmail_emails_cache WHERE account_email=?", (email,)).fetchone()[0]
        unread_count = db.execute("SELECT COUNT(*) FROM gmail_emails_cache WHERE account_email=? AND is_unread=1", (email,)).fetchone()[0]
        important_count = db.execute("SELECT COUNT(*) FROM gmail_emails_cache WHERE account_email=? AND is_important=1", (email,)).fetchone()[0]
        phishing_count = db.execute("SELECT COUNT(*) FROM gmail_emails_cache WHERE account_email=? AND phishing_verdict != 'SAFE'", (email,)).fetchone()[0]
        pending_approvals = db.execute("SELECT COUNT(*) FROM gmail_actions WHERE status='PENDING_APPROVAL'").fetchone()[0]

        consents = db.execute("SELECT * FROM gmail_consent_records ORDER BY id ASC").fetchall()

        return {
            "is_connected": True,
            "account": {
                "id": acc["id"],
                "email_address": acc["email_address"],
                "connected_at": acc["connected_at"],
                "last_synced_at": acc["last_synced_at"],
                "scopes": json.loads(acc["scopes"] or "[]")
            },
            "metrics": {
                "total_cached_emails": total_emails,
                "unread_count": unread_count,
                "important_count": important_count,
                "phishing_alerts_count": phishing_count,
                "pending_approvals_count": pending_approvals
            },
            "consents": [dict(c) for c in consents]
        }


@router.post("/sync")
async def sync_gmail_inbox(max_results: int = 20):
    """Synchronizes latest emails from Gmail API and runs security analysis."""
    with connect() as db:
        acc = db.execute("SELECT * FROM gmail_accounts WHERE is_connected=1 ORDER BY last_synced_at DESC LIMIT 1").fetchone()
        if not acc:
            raise HTTPException(status_code=400, detail="No Gmail account connected. Complete OAuth first.")
        email = acc["email_address"]

    emails = await sync_emails(email, max_results=max_results)
    return {
        "status": "SYNCED",
        "account_email": email,
        "synced_count": len(emails),
        "synced_at": now_iso()
    }


@router.get("/inbox")
def list_inbox_emails(
    unread_only: bool = False,
    important_only: bool = False,
    phishing_only: bool = False,
    query: Optional[str] = None,
    limit: int = 20
):
    """Lists cached emails with security verdicts, priorities, and AI summaries."""
    with connect() as db:
        acc = db.execute("SELECT * FROM gmail_accounts WHERE is_connected=1 ORDER BY last_synced_at DESC LIMIT 1").fetchone()
        email = acc["email_address"] if acc else "demo.user@gmail.com"

        sql = "SELECT * FROM gmail_emails_cache WHERE account_email=?"
        params = [email]

        if unread_only:
            sql += " AND is_unread=1"
        if important_only:
            sql += " AND is_important=1"
        if phishing_only:
            sql += " AND phishing_verdict != 'SAFE'"
        if query:
            sql += " AND (subject LIKE ? OR sender LIKE ? OR body_text LIKE ?)"
            term = f"%{query}%"
            params.extend([term, term, term])

        sql += " ORDER BY internal_date DESC LIMIT ?"
        params.append(limit)

        rows = db.execute(sql, tuple(params)).fetchall()

        # If cache empty and account connected, auto-seed or sync
        if not rows and acc:
            from ..services.gmail_service import seed_mock_inbox
            rows = seed_mock_inbox(email)
            return rows[:limit]

        out = []
        for r in rows:
            out.append({
                "id": r["id"],
                "thread_id": r["thread_id"],
                "account_email": r["account_email"],
                "sender": r["sender"],
                "sender_name": r["sender_name"],
                "recipient": r["recipient"],
                "subject": r["subject"],
                "snippet": r["snippet"],
                "internal_date": r["internal_date"],
                "is_unread": bool(r["is_unread"]),
                "is_important": bool(r["is_important"]),
                "labels": json.loads(r["labels_json"] or "[]"),
                "has_attachments": bool(r["has_attachments"]),
                "attachments": json.loads(r["attachments_json"] or "[]"),
                "phishing_risk_score": r["phishing_risk_score"],
                "phishing_verdict": r["phishing_verdict"],
                "phishing_flags": json.loads(r["phishing_flags_json"] or "[]"),
                "ai_summary": r["ai_summary"],
                "priority": r["priority"]
            })
        return out


@router.get("/emails/{email_id}")
def get_email_details(email_id: str):
    """Retrieves full email details with sanitized body text and deep security analysis."""
    with connect() as db:
        r = db.execute("SELECT * FROM gmail_emails_cache WHERE id=?", (email_id,)).fetchone()
        if not r:
            raise HTTPException(status_code=404, detail="Email not found in cache")

        return {
            "id": r["id"],
            "thread_id": r["thread_id"],
            "sender": r["sender"],
            "sender_name": r["sender_name"],
            "recipient": r["recipient"],
            "subject": r["subject"],
            "snippet": r["snippet"],
            "body_text": r["body_text"],
            "internal_date": r["internal_date"],
            "is_unread": bool(r["is_unread"]),
            "is_important": bool(r["is_important"]),
            "labels": json.loads(r["labels_json"] or "[]"),
            "has_attachments": bool(r["has_attachments"]),
            "attachments": json.loads(r["attachments_json"] or "[]"),
            "phishing_risk_score": r["phishing_risk_score"],
            "phishing_verdict": r["phishing_verdict"],
            "phishing_flags": json.loads(r["phishing_flags_json"] or "[]"),
            "ai_summary": r["ai_summary"],
            "priority": r["priority"],
            "synced_at": r["synced_at"]
        }


@router.post("/emails/search")
def search_emails(req: EmailSearchRequest):
    """Structured email search by sender, subject, invoice presence, and keyword."""
    with connect() as db:
        acc = db.execute("SELECT email_address FROM gmail_accounts WHERE is_connected=1 ORDER BY last_synced_at DESC LIMIT 1").fetchone()
        email = acc["email_address"] if acc else "demo.user@gmail.com"

        # If cache empty and account exists, seed mock inbox
        existing_count = db.execute("SELECT COUNT(*) FROM gmail_emails_cache WHERE account_email=?", (email,)).fetchone()[0]
        if existing_count == 0 and acc:
            from ..services.gmail_service import seed_mock_inbox
            seed_mock_inbox(email)

        sql = "SELECT * FROM gmail_emails_cache WHERE account_email=?"
        params = [email]

        if req.sender:
            sql += " AND (sender LIKE ? OR sender_name LIKE ?)"
            s_term = f"%{req.sender}%"
            params.extend([s_term, s_term])
        if req.subject:
            sql += " AND subject LIKE ?"
            params.append(f"%{req.subject}%")
        if req.keyword:
            sql += " AND (subject LIKE ? OR body_text LIKE ?)"
            k_term = f"%{req.keyword}%"
            params.extend([k_term, k_term])
        if req.unread_only:
            sql += " AND is_unread=1"

        sql += " ORDER BY internal_date DESC LIMIT ?"
        params.append(req.limit or 20)

        rows = db.execute(sql, tuple(params)).fetchall()

        results = []
        for r in rows:
            # Check invoice filter if requested
            is_inv = "invoice" in (r["subject"] + " " + (r["body_text"] or "")).lower()
            if req.has_invoice is True and not is_inv:
                continue
            if req.has_invoice is False and is_inv:
                continue

            results.append({
                "id": r["id"],
                "sender": r["sender"],
                "subject": r["subject"],
                "snippet": r["snippet"],
                "internal_date": r["internal_date"],
                "is_unread": bool(r["is_unread"]),
                "is_important": bool(r["is_important"]),
                "phishing_verdict": r["phishing_verdict"],
                "priority": r["priority"],
                "ai_summary": r["ai_summary"],
                "has_invoice": is_inv
            })
        return results


# ==========================================
# Actions & Human-in-the-Loop Approvals
# ==========================================

@router.post("/actions/draft")
async def create_draft(req: DraftReplyRequest):
    """Creates a draft email in Gmail without sending. Non-destructive action."""
    with connect() as db:
        acc = db.execute("SELECT email_address FROM gmail_accounts WHERE is_connected=1 LIMIT 1").fetchone()
        email = req.account_email or (acc["email_address"] if acc else "demo.user@gmail.com")

        # Verify draft permission
        consent = db.execute("SELECT granted FROM gmail_consent_records WHERE permission_key='draft_replies'").fetchone()
        if consent and consent["granted"] == 0:
            raise HTTPException(status_code=403, detail="Draft creation permission is disabled in Gmail agent settings.")

    res = await create_draft_reply(
        account_email=email,
        recipient=req.recipient,
        subject=req.subject,
        body=req.body,
        thread_id=req.thread_id
    )
    return res


@router.post("/actions/send")
def request_send_email(
    req: SendEmailRequest,
    current_user: Optional[Dict[str, Any]] = Depends(get_current_user)
):
    """Queues an outbound email transmission. SENSITIVE: Requires human approval before sending!"""
    action_uuid = f"act-mail-{secrets.token_hex(6)}"
    now = now_iso()
    user_name = current_user.get("username", "secops-operator") if current_user else "secops-operator"

    with connect() as db:
        acc = db.execute("SELECT email_address FROM gmail_accounts WHERE is_connected=1 LIMIT 1").fetchone()
        email = req.account_email or (acc["email_address"] if acc else "demo.user@gmail.com")

        # Verify outbound send permission
        consent = db.execute("SELECT granted FROM gmail_consent_records WHERE permission_key='send_emails'").fetchone()
        if consent and consent["granted"] == 0:
            raise HTTPException(status_code=403, detail="Outbound email sending is disabled in Gmail settings.")

        # Create ticket in central AgentShield approvals table
        params_payload = {
            "account_email": email,
            "recipient": req.recipient,
            "subject": req.subject,
            "body": req.body,
            "thread_id": req.thread_id
        }
        cursor = db.execute(
            """INSERT INTO approvals (
                agent_id, action, target, payload, reason, risk_score, status, created_at
            ) VALUES (?, 'GMAIL_SEND_EMAIL', ?, ?, ?, 70, 'PENDING', ?)""",
            (
                "amoja-gmail-agent",
                req.recipient,
                json.dumps(params_payload),
                f"Request to transmit outbound email to '{req.recipient}' with subject '{req.subject}'.",
                now
            )
        )
        approval_id = cursor.lastrowid

        # Insert into gmail_actions table
        db.execute(
            """INSERT INTO gmail_actions (
                action_uuid, action_type, account_email, params_json, requires_approval,
                approval_id, status, created_at
            ) VALUES (?, 'send_email', ?, ?, 1, ?, 'PENDING_APPROVAL', ?)""",
            (action_uuid, email, json.dumps(params_payload), approval_id, now)
        )

        record_audit_entry(
            db,
            actor=user_name,
            action="GMAIL_SEND_REQUESTED",
            resource=f"gmail_action:{action_uuid}",
            details={"recipient": req.recipient, "subject": req.subject, "approval_id": approval_id}
        )

    return {
        "status": "PENDING_APPROVAL",
        "action_uuid": action_uuid,
        "approval_id": approval_id,
        "requires_approval": True,
        "message": f"Sending email to '{req.recipient}' requires human authorization. Approval ticket #{approval_id} created."
    }


@router.post("/actions/delete")
def request_delete_email(
    req: DeleteEmailRequest,
    current_user: Optional[Dict[str, Any]] = Depends(get_current_user)
):
    """Queues an email deletion. SENSITIVE: Requires operator authorization!"""
    action_uuid = f"act-del-{secrets.token_hex(6)}"
    now = now_iso()
    user_name = current_user.get("username", "secops-operator") if current_user else "secops-operator"

    with connect() as db:
        msg = db.execute("SELECT * FROM gmail_emails_cache WHERE id=?", (req.email_id,)).fetchone()
        email_subj = msg["subject"] if msg else req.email_id

        cursor = db.execute(
            """INSERT INTO approvals (
                agent_id, action, target, payload, reason, risk_score, status, created_at
            ) VALUES (?, 'GMAIL_DELETE_EMAIL', ?, ?, ?, 65, 'PENDING', ?)""",
            (
                "amoja-gmail-agent",
                req.email_id,
                json.dumps({"email_id": req.email_id}),
                f"Request to delete email '{email_subj}'. {req.reason}",
                now
            )
        )
        approval_id = cursor.lastrowid

        db.execute(
            """INSERT INTO gmail_actions (
                action_uuid, action_type, account_email, params_json, requires_approval,
                approval_id, status, created_at
            ) VALUES (?, 'delete_email', ?, ?, 1, ?, 'PENDING_APPROVAL', ?)""",
            (action_uuid, msg["account_email"] if msg else "unknown", json.dumps({"email_id": req.email_id}), approval_id, now)
        )

    return {
        "status": "PENDING_APPROVAL",
        "action_uuid": action_uuid,
        "approval_id": approval_id,
        "requires_approval": True,
        "message": f"Email deletion requires operator approval. Approval ticket #{approval_id} created."
    }


@router.post("/actions/{action_uuid}/decision")
async def decide_gmail_action(
    action_uuid: str,
    body: GmailApprovalDecision,
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    """Operator approves or rejects a pending Gmail action. If approved, executes immediately."""
    decision_u = body.decision.upper()
    if decision_u not in ("APPROVE", "REJECT"):
        raise HTTPException(status_code=400, detail="Decision must be APPROVE or REJECT")

    now = now_iso()
    operator_name = current_user.get("username", "secops-operator")

    with connect() as db:
        act = db.execute("SELECT * FROM gmail_actions WHERE action_uuid=?", (action_uuid,)).fetchone()
        if not act:
            raise HTTPException(status_code=404, detail="Gmail action not found")
        if act["status"] != "PENDING_APPROVAL":
            raise HTTPException(status_code=409, detail=f"Action already in status '{act['status']}'")

        if decision_u == "REJECT":
            db.execute("UPDATE gmail_actions SET status='REJECTED' WHERE action_uuid=?", (action_uuid,))
            if act["approval_id"]:
                db.execute(
                    "UPDATE approvals SET status='REJECTED', approver=?, decision_note=?, expires_at=? WHERE id=?",
                    (operator_name, body.reason or "Rejected by human operator", now, act["approval_id"])
                )
            return {"status": "REJECTED", "action_uuid": action_uuid, "approver": operator_name}

    # If APPROVED: execute the action
    params = json.loads(act["params_json"] or "{}")
    result_data = {}
    final_status = "EXECUTED"

    try:
        if act["action_type"] == "send_email":
            result_data = await execute_send_email(
                account_email=params.get("account_email", ""),
                recipient=params.get("recipient", ""),
                subject=params.get("subject", ""),
                body=params.get("body", ""),
                thread_id=params.get("thread_id")
            )
        elif act["action_type"] == "delete_email":
            with connect() as db:
                db.execute("DELETE FROM gmail_emails_cache WHERE id=?", (params.get("email_id"),))
            result_data = {"deleted_email_id": params.get("email_id"), "success": True}
    except Exception as e:
        final_status = "FAILED"
        result_data = {"error": str(e)}

    with connect() as db:
        db.execute(
            """UPDATE gmail_actions
               SET status=?, executed_at=?, result_json=?
               WHERE action_uuid=?""",
            (final_status, now, json.dumps(result_data), action_uuid)
        )
        if act["approval_id"]:
            db.execute(
                "UPDATE approvals SET status='APPROVED', approver=?, decision_note=?, expires_at=? WHERE id=?",
                (operator_name, body.reason or "Approved by human operator", now, act["approval_id"])
            )
        record_audit_entry(
            db,
            actor=operator_name,
            action=f"GMAIL_ACTION_EXECUTED:{act['action_type'].upper()}",
            resource=f"gmail_action:{action_uuid}",
            details={"status": final_status, "result": result_data}
        )

    return {
        "status": final_status,
        "action_uuid": action_uuid,
        "approver": operator_name,
        "result": result_data
    }


@router.post("/actions/mark-read")
def toggle_mark_read(req: MarkReadRequest):
    """Toggles read/unread status on a cached email."""
    with connect() as db:
        db.execute(
            "UPDATE gmail_emails_cache SET is_unread=? WHERE id=?",
            (1 if req.is_unread else 0, req.email_id)
        )
    return {"status": "UPDATED", "email_id": req.email_id, "is_unread": req.is_unread}


@router.post("/disconnect")
async def disconnect_account():
    """Disconnects the active Gmail account, revoking tokens and zeroing credentials."""
    with connect() as db:
        acc = db.execute("SELECT email_address FROM gmail_accounts WHERE is_connected=1 LIMIT 1").fetchone()
        if not acc:
            return {"status": "DISCONNECTED", "message": "No account was connected."}
        email = acc["email_address"]

    ok = await disconnect_gmail_account(email)
    return {"status": "DISCONNECTED", "account_email": email, "revoked": ok}


@router.get("/consent")
def get_gmail_consents():
    """Returns granular permission settings for the Gmail AI Agent."""
    with connect() as db:
        rows = db.execute("SELECT * FROM gmail_consent_records ORDER BY id ASC").fetchall()
        return [dict(r) for r in rows]


@router.put("/consent")
def update_gmail_consent(
    update: GmailConsentUpdate,
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    """Updates a specific Gmail agent permission (grant or revoke)."""
    now = now_iso()
    operator_name = current_user.get("username", "secops-operator")

    with connect() as db:
        rec = db.execute("SELECT * FROM gmail_consent_records WHERE permission_key=?", (update.permission_key,)).fetchone()
        if not rec:
            raise HTTPException(status_code=404, detail=f"Permission key '{update.permission_key}' not found")

        req_appr = rec["requires_approval"]
        if update.requires_approval is not None:
            req_appr = 1 if update.requires_approval else 0

        db.execute(
            """UPDATE gmail_consent_records
               SET granted=?, requires_approval=?, updated_at=?
               WHERE permission_key=?""",
            (1 if update.granted else 0, req_appr, now, update.permission_key)
        )
        record_audit_entry(
            db,
            actor=operator_name,
            action="GMAIL_PERMISSION_MODIFIED",
            resource=f"permission:{update.permission_key}",
            details={"key": update.permission_key, "granted": update.granted, "requires_approval": req_appr}
        )

    return {
        "permission_key": update.permission_key,
        "granted": update.granted,
        "requires_approval": bool(req_appr),
        "updated_at": now
    }
