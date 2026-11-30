"""
AgentShield Device Authentication & Session Lifecycle Service
Manages device credentials, short-lived session tokens, HMAC request validation,
instant token revocation, and re-enrollment authorization challenges.
"""

import json
import hashlib
import secrets
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, Optional, Tuple, List

from ..db.database import connect, now_iso

DEFAULT_SESSION_TTL_MINUTES = 60


def authenticate_device_secret(device_id: str, device_token: str) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
    """
    Authenticate an enrolled device using its persistent secret token.
    Enforces instant revocation checks and updates device heartbeat.
    """
    if not device_id or not device_token:
        return False, "Device ID and token are required.", None

    now = now_iso()
    with connect() as db:
        dev = db.execute(
            """SELECT id, device_name, hostname, os_type, agent_version,
                      device_token_hash, monitoring_status, is_revoked, revocation_reason,
                      device_group, tags_json, posture_score, compliance_status
               FROM enrolled_devices WHERE id = ?""",
            (device_id,)
        ).fetchone()

        if not dev:
            return False, f"Device '{device_id}' is not enrolled.", None

        dev_dict = dict(dev)
        if dev_dict["is_revoked"]:
            reason = dev_dict.get("revocation_reason") or "Administrative revocation"
            return False, f"Device access is REVOKED: {reason}", None

        # Verify token hash
        expected_hash = dev_dict["device_token_hash"]
        supplied_hash = hashlib.sha256(device_token.encode("utf-8")).hexdigest()

        if not secrets.compare_digest(expected_hash, supplied_hash):
            return False, "Invalid device credentials.", None

        # Update heartbeat
        db.execute(
            "UPDATE enrolled_devices SET last_heartbeat = ? WHERE id = ?",
            (now, device_id)
        )

        return True, "Authentication successful.", dev_dict


def create_device_session(device_id: str, ttl_minutes: int = DEFAULT_SESSION_TTL_MINUTES) -> Dict[str, Any]:
    """
    Generate a short-lived cryptographic session token for authenticated telemetry & remote access.
    """
    session_token = f"devsess-{device_id}-{secrets.token_hex(24)}"
    now_dt = datetime.now(timezone.utc)
    expires_dt = now_dt + timedelta(minutes=ttl_minutes)
    created_at = now_dt.isoformat()
    expires_at = expires_dt.isoformat()

    with connect() as db:
        # Check revocation status
        dev = db.execute("SELECT is_revoked FROM enrolled_devices WHERE id = ?", (device_id,)).fetchone()
        if not dev or dev["is_revoked"]:
            raise PermissionError(f"Cannot generate session token for revoked or non-existent device '{device_id}'.")

        db.execute(
            """INSERT INTO device_session_tokens (
                device_id, session_token, created_at, expires_at, is_active
            ) VALUES (?, ?, ?, ?, 1)""",
            (device_id, session_token, created_at, expires_at)
        )

    return {
        "device_id": device_id,
        "session_token": session_token,
        "created_at": created_at,
        "expires_at": expires_at,
        "ttl_minutes": ttl_minutes
    }


def validate_device_session(session_token: str) -> Tuple[bool, Optional[str], Optional[Dict[str, Any]]]:
    """
    Validate a short-lived device session token.
    Rejects expired tokens, deactivated sessions, and revoked devices.
    """
    if not session_token:
        return False, None, None

    now_iso_str = now_iso()
    with connect() as db:
        row = db.execute(
            """SELECT s.device_id, s.expires_at, s.is_active,
                      d.device_name, d.is_revoked, d.monitoring_status,
                      d.device_group, d.posture_score, d.compliance_status
               FROM device_session_tokens s
               JOIN enrolled_devices d ON s.device_id = d.id
               WHERE s.session_token = ?""",
            (session_token,)
        ).fetchone()

        if not row:
            return False, None, None

        data = dict(row)
        if not data["is_active"]:
            return False, data["device_id"], None

        # Check expiry
        if data["expires_at"] < now_iso_str:
            db.execute(
                "UPDATE device_session_tokens SET is_active = 0 WHERE session_token = ?",
                (session_token,)
            )
            return False, data["device_id"], None

        # Check device revocation
        if data["is_revoked"]:
            db.execute(
                "UPDATE device_session_tokens SET is_active = 0 WHERE device_id = ?",
                (data["device_id"],)
            )
            return False, data["device_id"], None

        return True, data["device_id"], data


def revoke_device_sessions(device_id: str) -> int:
    """Instantly terminate and deactivate all active sessions for a device."""
    with connect() as db:
        res = db.execute(
            "UPDATE device_session_tokens SET is_active = 0 WHERE device_id = ? AND is_active = 1",
            (device_id,)
        )
        return res.rowcount


def generate_reenrollment_challenge(device_id: str, requested_by: str = "admin") -> Dict[str, Any]:
    """
    Generate a cryptographic re-enrollment authorization challenge token.
    Allows rotating device keys without losing device configuration or history.
    """
    now = now_iso()
    expires_at = (datetime.now(timezone.utc) + timedelta(hours=24)).isoformat()
    raw_token = f"REENROLL-{secrets.token_hex(4).upper()}-{secrets.token_hex(4).upper()}"

    with connect() as db:
        dev = db.execute("SELECT id, device_name FROM enrolled_devices WHERE id = ?", (device_id,)).fetchone()
        if not dev:
            raise ValueError(f"Device '{device_id}' does not exist.")

        # Invalidate old sessions
        db.execute("UPDATE device_session_tokens SET is_active = 0 WHERE device_id = ?", (device_id,))

        # Record challenge token
        db.execute(
            """INSERT INTO device_enrollment_tokens (
                token, created_by, expires_at, used, used_by_device_id, created_at
            ) VALUES (?, ?, ?, 0, ?, ?)""",
            (raw_token, requested_by, expires_at, device_id, now)
        )

        db.execute(
            """INSERT INTO device_audit_logs (
                device_id, action, actor, details_json, timestamp
            ) VALUES (?, 'REENROLLMENT_CHALLENGE_ISSUED', ?, ?, ?)""",
            (device_id, requested_by, json.dumps({"token": raw_token, "expires_at": expires_at}), now)
        )

    return {
        "status": "CHALLENGE_ISSUED",
        "device_id": device_id,
        "reenroll_token": raw_token,
        "expires_at": expires_at,
        "message": f"Re-enrollment authorization token generated for {dev['device_name']}. Valid for 24 hours."
    }


def complete_reenrollment(
    device_id: str,
    reenroll_token: str,
    updated_meta: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """
    Complete re-enrollment by rotating device token secret and restoring active monitoring.
    """
    now = now_iso()
    meta = updated_meta or {}
    with connect() as db:
        token_row = db.execute(
            """SELECT token, expires_at, used, used_by_device_id
               FROM device_enrollment_tokens
               WHERE token = ? AND used_by_device_id = ?""",
            (reenroll_token, device_id)
        ).fetchone()

        if not token_row:
            raise ValueError("Invalid or unmatched re-enrollment token.")
        if token_row["used"]:
            raise ValueError("Re-enrollment token has already been consumed.")
        if token_row["expires_at"] < now:
            raise ValueError("Re-enrollment token has expired.")

        # Generate fresh device secret
        raw_device_secret = f"devtok-{device_id}-{secrets.token_hex(16)}"
        device_token_hash = hashlib.sha256(raw_device_secret.encode("utf-8")).hexdigest()

        # Update enrolled device credentials and unrevoke
        db.execute(
            """UPDATE enrolled_devices
               SET device_token_hash = ?,
                   last_heartbeat = ?,
                   monitoring_status = 'ACTIVE',
                   is_revoked = 0,
                   revocation_reason = NULL,
                   agent_version = COALESCE(?, agent_version),
                   ip_address = COALESCE(?, ip_address)
               WHERE id = ?""",
            (
                device_token_hash, now,
                meta.get("agent_version"),
                meta.get("ip_address"),
                device_id
            )
        )

        # Mark token used
        db.execute(
            "UPDATE device_enrollment_tokens SET used = 1 WHERE token = ?",
            (reenroll_token,)
        )

        # Invalidate any lingering old sessions
        db.execute("UPDATE device_session_tokens SET is_active = 0 WHERE device_id = ?", (device_id,))

        db.execute(
            """INSERT INTO device_audit_logs (
                device_id, action, actor, details_json, timestamp
            ) VALUES (?, 'REENROLLMENT_COMPLETED', 'device', ?, ?)""",
            (device_id, json.dumps({"agent_version": meta.get("agent_version")}), now)
        )

    return {
        "status": "REENROLLED",
        "device_id": device_id,
        "device_token": raw_device_secret,
        "monitoring_status": "ACTIVE",
        "reenrolled_at": now
    }
