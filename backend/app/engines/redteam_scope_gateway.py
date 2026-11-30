"""backend/app/engines/redteam_scope_gateway.py
Stage 21 Mandatory Authorization, Scope, DNS Rebinding, Redirect, and Approval Gateway.
Enforces strict CIDR/domain allowlists, private IP blocking, rate/budget limits,
and prevents AMOJA AI or any autonomous agent from self-approving active scans.
"""

import ipaddress
import json
import re
import socket
import time
import uuid
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Tuple
from urllib.parse import urlparse

from ..db.database import connect, now_iso
from ..core.audit import record_audit_entry


_HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$")

# Cloud metadata IPs are NEVER allowed even if allow_private_ips=True
_FORBIDDEN_METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("100.100.100.200"),
}


def is_agent_actor(current_user: Optional[Dict[str, Any]]) -> bool:
    if not current_user:
        return True
    role = str(current_user.get("role", "")).lower()
    uname = str(current_user.get("username") or current_user.get("sub") or "").lower()
    return role == "agent" or uname.startswith("agent-") or "amoja-auto" in uname


def normalize_target_host(raw_target: str) -> str:
    """Extracts clean hostname or IP from URL/host input without shell metacharacters."""
    t = (raw_target or "").strip()
    if not t:
        raise ValueError("Target cannot be empty.")
    if any(ch in t for ch in (";", "&", "|", "`", "$", "(", ")", "<", ">", "\n", "\r", " ")):
        raise ValueError("Target contains disallowed characters.")
    if "://" in t:
        parsed = urlparse(t)
        if not parsed.hostname:
            raise ValueError("Invalid target URL.")
        t = parsed.hostname
    elif ":" in t and not _is_ip_literal(t):
        t = t.split(":")[0]
    return t.lower().rstrip(".")


def _is_ip_literal(val: str) -> bool:
    try:
        ipaddress.ip_address(val)
        return True
    except ValueError:
        return False


def _is_cidr_literal(val: str) -> bool:
    try:
        ipaddress.ip_network(val, strict=False)
        return "/" in val
    except ValueError:
        return False


def _is_private_or_reserved_ip(ip_obj: ipaddress._BaseAddress) -> bool:
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def create_scope(
    name: str,
    authorized_domains: List[str],
    authorized_cidrs: List[str],
    excluded_targets: Optional[List[str]],
    allow_private_ips: bool,
    max_rps: int,
    max_concurrency: int,
    max_duration_seconds: int,
    max_requests: int,
    authorization_evidence: str,
    valid_from: str,
    valid_until: str,
    created_by: str,
) -> Dict[str, Any]:
    if not authorized_domains and not authorized_cidrs:
        raise ValueError("At least one authorized domain or CIDR is required.")
    if not authorization_evidence or len(authorization_evidence.strip()) < 5:
        raise ValueError("Explicit authorization evidence (ticket/approval ref) is required.")

    clean_domains = [normalize_target_host(d) for d in authorized_domains]
    clean_cidrs = []
    for c in authorized_cidrs:
        net = ipaddress.ip_network(c.strip(), strict=False)
        clean_cidrs.append(str(net))
    clean_excluded = [x.strip().lower() for x in (excluded_targets or []) if x.strip()]

    scope_id = f"scope-{uuid.uuid4().hex[:10]}"
    now = now_iso()

    with connect() as db:
        db.execute(
            """INSERT INTO redteam_scopes (
                scope_id, name, authorized_domains_json, authorized_cidrs_json,
                excluded_targets_json, allow_private_ips, max_rps, max_concurrency,
                max_duration_seconds, max_requests, authorization_evidence,
                created_by, valid_from, valid_until, status, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?)""",
            (
                scope_id, name.strip(), json.dumps(clean_domains), json.dumps(clean_cidrs),
                json.dumps(clean_excluded), 1 if allow_private_ips else 0,
                max(1, min(max_rps, 50)), max(1, min(max_concurrency, 10)),
                max(10, min(max_duration_seconds, 3600)), max(10, min(max_requests, 5000)),
                authorization_evidence.strip(), created_by, valid_from, valid_until, now
            )
        )
        record_audit_entry(
            db,
            actor=created_by,
            action="REDTEAM_SCOPE_CREATED",
            resource=f"redteam_scope:{scope_id}",
            details={"domains": clean_domains, "cidrs": clean_cidrs, "allow_private_ips": allow_private_ips}
        )

    return get_scope(scope_id)  # type: ignore[return-value]


def get_scope(scope_id: str) -> Optional[Dict[str, Any]]:
    with connect() as db:
        row = db.execute("SELECT * FROM redteam_scopes WHERE scope_id = ?", (scope_id,)).fetchone()
    if not row:
        return None
    d = dict(row)
    d["authorized_domains"] = json.loads(d.get("authorized_domains_json") or "[]")
    d["authorized_cidrs"] = json.loads(d.get("authorized_cidrs_json") or "[]")
    d["excluded_targets"] = json.loads(d.get("excluded_targets_json") or "[]")
    d["allow_private_ips"] = bool(d.get("allow_private_ips"))
    return d


def list_scopes() -> List[Dict[str, Any]]:
    with connect() as db:
        rows = db.execute("SELECT * FROM redteam_scopes ORDER BY id DESC LIMIT 100").fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["authorized_domains"] = json.loads(d.get("authorized_domains_json") or "[]")
        d["authorized_cidrs"] = json.loads(d.get("authorized_cidrs_json") or "[]")
        d["excluded_targets"] = json.loads(d.get("excluded_targets_json") or "[]")
        d["allow_private_ips"] = bool(d.get("allow_private_ips"))
        out.append(d)
    return out


def _domain_matches(host: str, authorized_domains: List[str]) -> bool:
    host_l = host.lower().rstrip(".")
    for dom in authorized_domains:
        dom_l = dom.lower().rstrip(".")
        if dom_l.startswith("*."):
            suffix = dom_l[2:]
            if host_l == suffix or host_l.endswith("." + suffix):
                return True
        elif host_l == dom_l or host_l.endswith("." + dom_l):
            return True
    return False


def _ip_in_cidrs(ip_obj: ipaddress._BaseAddress, cidrs: List[str]) -> bool:
    for c in cidrs:
        try:
            net = ipaddress.ip_network(c, strict=False)
            if ip_obj in net:
                return True
        except ValueError:
            continue
    return False


def validate_target_against_scope(target: str, scope: Dict[str, Any]) -> Tuple[bool, str]:
    """Validates target against active scope, time window, exclusions, and private-IP rules."""
    if not scope or scope.get("status") != "ACTIVE":
        return False, "Scope is missing or inactive."

    now = datetime.now(timezone.utc)
    try:
        vf = datetime.fromisoformat(scope["valid_from"].replace("Z", "+00:00"))
        vu = datetime.fromisoformat(scope["valid_until"].replace("Z", "+00:00"))
        if vf.tzinfo is None:
            vf = vf.replace(tzinfo=timezone.utc)
        if vu.tzinfo is None:
            vu = vu.replace(tzinfo=timezone.utc)
        if now < vf or now > vu:
            return False, f"Scope '{scope['scope_id']}' is outside its authorized validity window."
    except Exception:
        return False, "Invalid scope validity timestamps."

    host = normalize_target_host(target)

    # Check explicit exclusions first
    for excl in scope.get("excluded_targets", []):
        if host == excl or (excl.startswith("*.") and host.endswith(excl[1:])):
            return False, f"Target '{host}' is explicitly excluded from scope."
        if _is_ip_literal(host) and _is_cidr_literal(excl):
            if ipaddress.ip_address(host) in ipaddress.ip_network(excl, strict=False):
                return False, f"Target IP '{host}' falls within excluded range '{excl}'."

    allow_private = bool(scope.get("allow_private_ips"))

    if _is_ip_literal(host):
        ip_obj = ipaddress.ip_address(host)
        if ip_obj in _FORBIDDEN_METADATA_IPS:
            return False, f"Cloud metadata IP '{host}' is unconditionally forbidden."
        if _is_private_or_reserved_ip(ip_obj) and not allow_private:
            return False, f"Private/loopback IP '{host}' blocked (allow_private_ips=False)."
        if not _ip_in_cidrs(ip_obj, scope.get("authorized_cidrs", [])):
            return False, f"Target IP '{host}' is not within authorized CIDRs."
        return True, "Authorized IP target."

    if not _HOSTNAME_RE.match(host):
        return False, f"Invalid target hostname '{host}'."

    if host in {"localhost", "localhost.localdomain"} and not allow_private:
        return False, "Loopback hostname 'localhost' blocked unless allow_private_ips=True."

    if not _domain_matches(host, scope.get("authorized_domains", [])):
        # Also allow 'localhost' when allow_private=True and 'localhost' or 127.0.0.1/32 in cidrs
        if host == "localhost" and allow_private and _ip_in_cidrs(ipaddress.ip_address("127.0.0.1"), scope.get("authorized_cidrs", [])):
            return True, "Authorized localhost target."
        return False, f"Domain '{host}' is outside authorized domain allowlist."

    return True, "Authorized domain target."


def resolve_and_validate_dns(
    host: str,
    scope: Dict[str, Any],
    resolver_fn=None,
) -> Tuple[bool, str, List[str]]:
    """
    DNS Rebinding Protection:
    Resolves host and validates EVERY returned IP against private-IP rules and exclusions.
    """
    clean_host = normalize_target_host(host)
    if _is_ip_literal(clean_host):
        ok, reason = validate_target_against_scope(clean_host, scope)
        return ok, reason, [clean_host] if ok else []

    allow_private = bool(scope.get("allow_private_ips"))
    resolved_ips: List[str] = []

    try:
        fn = resolver_fn or socket.getaddrinfo
        infos = fn(clean_host, None)
        for info in infos:
            ip_str = str(info[4][0]).split("%")[0]
            if ip_str not in resolved_ips:
                resolved_ips.append(ip_str)
    except socket.gaierror as e:
        return False, f"DNS resolution failed for '{clean_host}': {e}", []

    if not resolved_ips:
        return False, f"DNS returned no addresses for '{clean_host}'.", []

    for ip_str in resolved_ips:
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj in _FORBIDDEN_METADATA_IPS:
            return False, f"DNS Rebinding Blocked: '{clean_host}' resolved to forbidden metadata IP {ip_str}.", []
        if _is_private_or_reserved_ip(ip_obj) and not allow_private:
            return False, f"DNS Rebinding Blocked: '{clean_host}' resolved to private/loopback IP {ip_str} with allow_private_ips=False.", []
        for excl in scope.get("excluded_targets", []):
            if ip_str == excl or (_is_cidr_literal(excl) and ip_obj in ipaddress.ip_network(excl, strict=False)):
                return False, f"DNS Rebinding Blocked: '{clean_host}' resolved to excluded IP {ip_str}.", []

    return True, "DNS resolution validated.", resolved_ips


def validate_redirect_url(redirect_url: str, scope: Dict[str, Any]) -> Tuple[bool, str]:
    """Prevents out-of-scope HTTP redirects and subdomain expansion."""
    try:
        parsed = urlparse(redirect_url)
    except Exception:
        return False, "Malformed redirect URL."
    if parsed.scheme not in ("http", "https"):
        return False, f"Disallowed redirect scheme '{parsed.scheme}'."
    if not parsed.hostname:
        return False, "Redirect URL missing hostname."
    return validate_target_against_scope(parsed.hostname, scope)


def request_active_scan_approval(
    assessment_id: str,
    target: str,
    requested_by: str,
    reason: str = "Authorized active port and vulnerability assessment",
) -> int:
    """Stages a Human-in-the-Loop approval request in AgentShield's approvals queue."""
    now = now_iso()
    with connect() as db:
        cur = db.execute(
            """INSERT INTO approvals (
                agent_id, action, target, payload, reason, risk_score, status, created_at
            ) VALUES (?, ?, ?, ?, ?, 75, 'PENDING', ?)""",
            ("redteam-center", "REDTEAM_ACTIVE_SCAN", target, assessment_id, f"[{assessment_id}] {reason}", now)
        )
        approval_id = int(cur.lastrowid)
        db.execute(
            "UPDATE redteam_assessments SET approval_id = ?, approval_status = 'PENDING' WHERE assessment_id = ?",
            (approval_id, assessment_id)
        )
        record_audit_entry(
            db,
            actor=requested_by,
            action="REDTEAM_APPROVAL_REQUESTED",
            resource=f"assessment:{assessment_id}",
            details={"approval_id": approval_id, "target": target}
        )
    return approval_id


def check_approval_granted(approval_id: Optional[int]) -> Tuple[bool, str]:
    """Verifies that a human operator approved the request and it has not been rejected/revoked."""
    if not approval_id:
        return False, "NO_APPROVAL_ID"
    with connect() as db:
        row = db.execute("SELECT status, approver FROM approvals WHERE id = ?", (approval_id,)).fetchone()
    if not row:
        return False, "APPROVAL_NOT_FOUND"
    status = str(row["status"]).upper()
    approver = str(row["approver"] or "").lower()
    if status == "APPROVED":
        if "agent" in approver or "amoja" in approver:
            return False, "SELF_APPROVAL_REJECTED"
        return True, "APPROVED"
    return False, status


class RateBudgetTracker:
    """Enforces per-assessment rate limit (max_rps), request budget, and duration budget."""

    def __init__(self, max_rps: int, max_requests: int, max_duration_seconds: int):
        self.max_rps = max(1, max_rps)
        self.max_requests = max(1, max_requests)
        self.max_duration_seconds = max(5, max_duration_seconds)
        self.start_time = time.monotonic()
        self.request_count = 0
        self._last_request_ts = 0.0

    def acquire(self) -> Tuple[bool, str]:
        elapsed = time.monotonic() - self.start_time
        if elapsed > self.max_duration_seconds:
            return False, f"Assessment duration budget ({self.max_duration_seconds}s) exceeded."
        if self.request_count >= self.max_requests:
            return False, f"Assessment request budget ({self.max_requests}) exhausted."

        min_interval = 1.0 / float(self.max_rps)
        now_m = time.monotonic()
        wait_needed = min_interval - (now_m - self._last_request_ts)
        if wait_needed > 0:
            time.sleep(min(wait_needed, 1.0))

        self._last_request_ts = time.monotonic()
        self.request_count += 1
        return True, "OK"
