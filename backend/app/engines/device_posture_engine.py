"""
AgentShield Device Posture Evaluation & Zero Trust Access Policy Engine
Provides automated, explainable 0-100 posture scoring and context-aware
Zero Trust resource access evaluation across enrolled Windows endpoints.
"""

import json
import ipaddress
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional, Tuple

from ..db.database import connect, now_iso

RISKY_LISTENING_PORTS = {4444, 1337, 31337, 5555, 6667, 23}


def calculate_device_posture(device_id: str) -> Dict[str, Any]:
    """
    Calculate an explainable 0-100 device security posture score.
    Updates `posture_score` and `compliance_status` in `enrolled_devices`.
    """
    with connect() as db:
        dev = db.execute("SELECT * FROM enrolled_devices WHERE id = ?", (device_id,)).fetchone()
        if not dev:
            raise ValueError(f"Device '{device_id}' not found.")

        dev_dict = dict(dev)
        if dev_dict.get("is_revoked"):
            db.execute(
                "UPDATE enrolled_devices SET posture_score = 0, compliance_status = 'REVOKED' WHERE id = ?",
                (device_id,)
            )
            return {
                "device_id": device_id,
                "device_name": dev_dict.get("device_name"),
                "posture_score": 0,
                "compliance_status": "REVOKED",
                "summary": "Device is revoked by administrator.",
                "factors": [{"factor": "Revocation", "points": 0, "status": "REVOKED", "detail": dev_dict.get("revocation_reason") or "Access revoked"}]
            }

        score = 0
        factors = []

        # 1. Host Firewall Status (+25 pts)
        fw = db.execute(
            "SELECT is_enabled, default_inbound FROM device_firewall_status WHERE device_id = ?",
            (device_id,)
        ).fetchone()
        if fw and fw["is_enabled"]:
            score += 25
            factors.append({
                "factor": "Host Firewall",
                "points": 25,
                "max_points": 25,
                "status": "PASS",
                "detail": "Windows Firewall active and inbound filtering enabled."
            })
        else:
            factors.append({
                "factor": "Host Firewall",
                "points": 0,
                "max_points": 25,
                "status": "FAIL",
                "detail": "Host Firewall is disabled or not reporting active profile."
            })

        # 2. Antivirus / Defender Status (+20 pts)
        av_status = (dev_dict.get("antivirus_status") or "ACTIVE").upper()
        if av_status == "ACTIVE":
            score += 20
            factors.append({
                "factor": "Endpoint Antivirus / EDR",
                "points": 20,
                "max_points": 20,
                "status": "PASS",
                "detail": "Real-time antivirus / Windows Defender protection active."
            })
        else:
            factors.append({
                "factor": "Endpoint Antivirus / EDR",
                "points": 0,
                "max_points": 20,
                "status": "FAIL",
                "detail": f"Antivirus protection status is '{av_status}'."
            })

        # 3. Disk Encryption / BitLocker (+15 pts)
        bitlocker = (dev_dict.get("bitlocker_status") or "UNKNOWN").upper()
        if bitlocker in ("ENCRYPTED", "ON"):
            score += 15
            factors.append({
                "factor": "Disk Encryption",
                "points": 15,
                "max_points": 15,
                "status": "PASS",
                "detail": "System volume encrypted via BitLocker."
            })
        elif bitlocker == "UNENCRYPTED":
            factors.append({
                "factor": "Disk Encryption",
                "points": 0,
                "max_points": 15,
                "status": "FAIL",
                "detail": "System drive is unencrypted."
            })
        else:
            score += 10
            factors.append({
                "factor": "Disk Encryption",
                "points": 10,
                "max_points": 15,
                "status": "PARTIAL",
                "detail": "Encryption status unconfirmed; partial credit awarded."
            })

        # 4. Agent Health & Telemetry Currency (+15 pts)
        last_hb = dev_dict.get("last_heartbeat")
        now_dt = datetime.now(timezone.utc)
        is_healthy = False
        if last_hb:
            try:
                hb_dt = datetime.fromisoformat(last_hb)
                if (now_dt - hb_dt).total_seconds() < 300:
                    is_healthy = True
            except Exception:
                pass

        if is_healthy:
            score += 15
            factors.append({
                "factor": "Agent Health & Heartbeat",
                "points": 15,
                "max_points": 15,
                "status": "PASS",
                "detail": "Agent reporting active heartbeat within last 5 minutes."
            })
        else:
            score += 5
            factors.append({
                "factor": "Agent Health & Heartbeat",
                "points": 5,
                "max_points": 15,
                "status": "WARNING",
                "detail": "Agent heartbeat delayed or stale."
            })

        # 5. Clean Listening Sockets (+15 pts)
        risky_listeners = db.execute(
            """SELECT port, protocol, service_name
               FROM device_listening_ports
               WHERE device_id = ? AND is_unexpected = 1""",
            (device_id,)
        ).fetchall()
        has_risky = any(r["port"] in RISKY_LISTENING_PORTS for r in risky_listeners)
        if not has_risky and len(risky_listeners) == 0:
            score += 15
            factors.append({
                "factor": "Listening Port Hygiene",
                "points": 15,
                "max_points": 15,
                "status": "PASS",
                "detail": "No suspicious or unauthorized listening services detected."
            })
        elif has_risky:
            factors.append({
                "factor": "Listening Port Hygiene",
                "points": 0,
                "max_points": 15,
                "status": "FAIL",
                "detail": f"High-risk listener port(s) detected: {[r['port'] for r in risky_listeners if r['port'] in RISKY_LISTENING_PORTS]}."
            })
        else:
            score += 8
            factors.append({
                "factor": "Listening Port Hygiene",
                "points": 8,
                "max_points": 15,
                "status": "PARTIAL",
                "detail": f"{len(risky_listeners)} unexpected listening port(s) flagged."
            })

        # 6. Active Alerts Absence (+10 pts)
        open_critical_alerts = db.execute(
            """SELECT COUNT(*) FROM device_security_alerts
               WHERE device_id = ? AND status = 'OPEN' AND severity IN ('CRITICAL', 'HIGH')""",
            (device_id,)
        ).fetchone()[0]

        if open_critical_alerts == 0:
            score += 10
            factors.append({
                "factor": "Security Alerts",
                "points": 10,
                "max_points": 10,
                "status": "PASS",
                "detail": "Zero unresolved High or Critical security alerts."
            })
        else:
            penalty = min(open_critical_alerts * 5, 10)
            awarded = max(0, 10 - penalty)
            factors.append({
                "factor": "Security Alerts",
                "points": awarded,
                "max_points": 10,
                "status": "FAIL",
                "detail": f"{open_critical_alerts} open High/Critical security alert(s) present."
            })

        # Determine Tier
        if score >= 80:
            tier = "COMPLIANT"
        elif score >= 50:
            tier = "WARNING"
        else:
            tier = "NON_COMPLIANT"

        # Update in database
        db.execute(
            "UPDATE enrolled_devices SET posture_score = ?, compliance_status = ? WHERE id = ?",
            (score, tier, device_id)
        )

        return {
            "device_id": device_id,
            "device_name": dev_dict.get("device_name"),
            "device_group": dev_dict.get("device_group") or "Default",
            "posture_score": score,
            "compliance_status": tier,
            "summary": f"Device posture evaluated at {score}/100 ({tier}).",
            "factors": factors
        }


def _check_ip_in_allowed_cidrs(ip_str: str, allowed_cidrs: List[str]) -> bool:
    """Validate client IP against list of allowed CIDR patterns."""
    if "*" in allowed_cidrs:
        return True
    if not ip_str:
        return False
    try:
        client_addr = ipaddress.ip_address(ip_str)
        for c in allowed_cidrs:
            if "/" in c:
                if client_addr in ipaddress.ip_network(c, strict=False):
                    return True
            elif ip_str == c:
                return True
    except Exception:
        pass
    return False


def evaluate_zero_trust_access(
    device_id: str,
    resource_name: str,
    client_ip: Optional[str] = None
) -> Dict[str, Any]:
    """
    Context-aware Zero Trust evaluation for device access to protected resources.
    Returns decision ('ALLOW', 'BLOCK', 'REQUIRE_STEP_UP_APPROVAL'), reasons, and matching policy.
    """
    with connect() as db:
        dev = db.execute("SELECT * FROM enrolled_devices WHERE id = ?", (device_id,)).fetchone()
        if not dev:
            return {
                "decision": "BLOCK",
                "device_id": device_id,
                "resource_name": resource_name,
                "posture_score": 0,
                "reasons": [f"Device '{device_id}' is not enrolled in AgentShield inventory."],
                "policy_matched": None,
                "authorized": False
            }

        dev_dict = dict(dev)
        if dev_dict["is_revoked"]:
            return {
                "decision": "BLOCK",
                "device_id": device_id,
                "resource_name": resource_name,
                "posture_score": 0,
                "reasons": [f"Device is REVOKED: {dev_dict.get('revocation_reason') or 'Access revoked by administrator'}"],
                "policy_matched": None,
                "authorized": False
            }

        if dev_dict.get("monitoring_status") == "DISCONNECTED":
            return {
                "decision": "BLOCK",
                "device_id": device_id,
                "resource_name": resource_name,
                "posture_score": dev_dict.get("posture_score", 0),
                "reasons": ["Device is currently DISCONNECTED from control plane."],
                "policy_matched": None,
                "authorized": False
            }

        # Find matching policy
        policy = db.execute(
            """SELECT * FROM zero_trust_device_policies
               WHERE enabled = 1 AND (resource_name = ? OR resource_name = '*')
               ORDER BY min_posture_score DESC LIMIT 1""",
            (resource_name,)
        ).fetchone()

        if not policy:
            # Baseline policy fallback
            min_score = 75
            allowed_groups = ["*"]
            allowed_cidrs = ["*"]
            req_approval = False
            req_mfa = False
            p_name = "Default Global Baseline"
        else:
            pol_dict = dict(policy)
            min_score = pol_dict.get("min_posture_score", 75)
            allowed_groups = json.loads(pol_dict.get("allowed_groups_json") or '["*"]')
            allowed_cidrs = json.loads(pol_dict.get("allowed_cidrs_json") or '["*"]')
            req_approval = bool(pol_dict.get("require_operator_approval", 0))
            req_mfa = bool(pol_dict.get("require_mfa", 0))
            p_name = pol_dict.get("policy_name")

        current_score = dev_dict.get("posture_score", 100)
        reasons = []

        # 1. Posture Check
        if current_score < min_score:
            reasons.append(f"Posture score {current_score} is below required threshold {min_score}.")
            return {
                "decision": "BLOCK",
                "device_id": device_id,
                "resource_name": resource_name,
                "posture_score": current_score,
                "reasons": reasons,
                "policy_matched": p_name,
                "authorized": False
            }

        # 2. Group Check
        dev_group = dev_dict.get("device_group") or "Default"
        if "*" not in allowed_groups and dev_group not in allowed_groups:
            reasons.append(f"Device group '{dev_group}' is not authorized for resource '{resource_name}' (Allowed: {allowed_groups}).")
            return {
                "decision": "BLOCK",
                "device_id": device_id,
                "resource_name": resource_name,
                "posture_score": current_score,
                "reasons": reasons,
                "policy_matched": p_name,
                "authorized": False
            }

        # 3. CIDR Check
        effective_ip = client_ip or dev_dict.get("ip_address") or "127.0.0.1"
        if not _check_ip_in_allowed_cidrs(effective_ip, allowed_cidrs):
            reasons.append(f"Client IP '{effective_ip}' is outside authorized CIDR subnets {allowed_cidrs}.")
            return {
                "decision": "BLOCK",
                "device_id": device_id,
                "resource_name": resource_name,
                "posture_score": current_score,
                "reasons": reasons,
                "policy_matched": p_name,
                "authorized": False
            }

        # 4. Operator Step-up Approval Check
        if req_approval:
            reasons.append("Resource requires explicit Human-in-the-Loop operator approval.")
            return {
                "decision": "REQUIRE_STEP_UP_APPROVAL",
                "device_id": device_id,
                "resource_name": resource_name,
                "posture_score": current_score,
                "reasons": reasons,
                "policy_matched": p_name,
                "require_mfa": req_mfa,
                "authorized": False
            }

        reasons.append(f"Device meets all Zero Trust criteria under policy '{p_name}'.")
        return {
            "decision": "ALLOW",
            "device_id": device_id,
            "resource_name": resource_name,
            "posture_score": current_score,
            "reasons": reasons,
            "policy_matched": p_name,
            "require_mfa": req_mfa,
            "authorized": True
        }


def list_zero_trust_policies() -> List[Dict[str, Any]]:
    """List all configured Zero Trust device policies."""
    with connect() as db:
        rows = db.execute("SELECT * FROM zero_trust_device_policies ORDER BY id ASC").fetchall()
        result = []
        for r in rows:
            rd = dict(r)
            rd["allowed_groups"] = json.loads(rd.get("allowed_groups_json") or '["*"]')
            rd["allowed_cidrs"] = json.loads(rd.get("allowed_cidrs_json") or '["*"]')
            result.append(rd)
        return result
