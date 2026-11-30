"""backend/app/services/redteam_orchestrator.py
Stage 21 Autonomous Red Team Scan Orchestrator.
Interprets natural-language requests, builds scope-validated scan plans,
selects installed tools (or safe native fallbacks), executes sequential/parallel
stages with rate limits, timeouts, retries, pause/resume/cancel, and audit logging.
"""

import asyncio
import json
import re
import socket
import ssl
import subprocess
import threading
import time
import urllib.error
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Callable

from ..db.database import connect, now_iso
from ..core.audit import record_audit_entry
from ..engines.nmap_engine import NetworkDiscoveryEngine
from ..engines.redteam_tool_registry import get_tool_registry, get_tool_entry
from ..engines.redteam_scope_gateway import (
    RateBudgetTracker,
    check_approval_granted,
    get_scope,
    normalize_target_host,
    request_active_scan_approval,
    resolve_and_validate_dns,
    validate_redirect_url,
    validate_target_against_scope,
)
from ..engines.redteam_findings_engine import (
    get_severity_distribution,
    list_findings,
    record_finding,
)


_DOMAIN_OR_URL_RE = re.compile(
    r"(https?://[a-zA-Z0-9\.\-:_/]+|\b(?:[a-zA-Z0-9\-]+\.)+[a-zA-Z]{2,}\b|\b(?:\d{1,3}\.){3}\d{1,3}\b|\blocalhost\b)",
    re.IGNORECASE,
)


def parse_nl_assessment_request(prompt: str) -> Dict[str, Any]:
    """Extracts target and assessment mode from EN/HI/MR/Hinglish natural language."""
    text = (prompt or "").strip()
    m = _DOMAIN_OR_URL_RE.search(text)
    raw_target = m.group(1) if m else ""
    target = ""
    if raw_target:
        try:
            target = normalize_target_host(raw_target)
        except ValueError:
            target = ""

    low = text.lower()
    if any(k in low for k in ("passive only", "osint only", "sirf passive", "फक्त पॅसिव्ह")):
        mode = "PASSIVE_ONLY"
    elif any(k in low for k in ("port scan", "service discovery", "services")):
        mode = "SERVICE_DISCOVERY"
    else:
        mode = "FULL_ASSESSMENT"

    wants_report = any(k in low for k in ("report", "रिपोर्ट", "अहवाल", "dossier", "summary"))
    return {
        "target": target,
        "raw_target": raw_target,
        "mode": mode,
        "generate_report": wants_report,
    }


def _append_log(assessment_id: str, stage: str, message: str, tool_name: str = "orchestrator", level: str = "INFO") -> None:
    with connect() as db:
        db.execute(
            """INSERT INTO redteam_assessment_logs (assessment_id, stage, tool_name, level, message, created_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (assessment_id, stage, tool_name, level, message, now_iso())
        )


def _record_asset(
    assessment_id: str,
    asset_type: str,
    host: str,
    source_tool: str,
    ip_address: Optional[str] = None,
    port: Optional[int] = None,
    protocol: Optional[str] = None,
    service_name: Optional[str] = None,
    service_version: Optional[str] = None,
    url: Optional[str] = None,
    tls_info: Optional[Dict[str, Any]] = None,
    technologies: Optional[List[str]] = None,
) -> None:
    with connect() as db:
        db.execute(
            """INSERT INTO redteam_discovered_assets (
                asset_id, assessment_id, asset_type, host, ip_address, port,
                protocol, service_name, service_version, url, tls_info_json,
                technologies_json, source_tool, discovered_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                f"rta-{uuid.uuid4().hex[:10]}", assessment_id, asset_type, host,
                ip_address, port, protocol, service_name, service_version, url,
                json.dumps(tls_info or {}), json.dumps(technologies or []),
                source_tool, now_iso()
            )
        )


def build_scan_plan(target: str, mode: str, scope: Dict[str, Any]) -> Dict[str, Any]:
    registry = {t["name"]: t for t in get_tool_registry()}
    stages: List[Dict[str, Any]] = []

    stages.append({
        "stage": "PASSIVE_RECON",
        "requires_approval": False,
        "execution_mode": "PARALLEL_SAFE",
        "tools": [
            {"tool": "subfinder", "installed": registry["subfinder"]["installed"], "fallback": registry["subfinder"]["fallback_module"]},
            {"tool": "dnsrecon", "installed": registry["dnsrecon"]["installed"], "fallback": registry["dnsrecon"]["fallback_module"]},
            {"tool": "whatweb", "installed": registry["whatweb"]["installed"], "fallback": registry["whatweb"]["fallback_module"]},
        ],
    })

    if mode in ("SERVICE_DISCOVERY", "FULL_ASSESSMENT"):
        stages.append({
            "stage": "SERVICE_DISCOVERY",
            "requires_approval": True,
            "execution_mode": "SEQUENTIAL",
            "tools": [
                {"tool": "nmap", "installed": registry["nmap"]["installed"], "fallback": registry["nmap"]["fallback_module"]},
                {"tool": "httpx", "installed": registry["httpx"]["installed"], "fallback": registry["httpx"]["fallback_module"]},
                {"tool": "testssl.sh", "installed": registry["testssl.sh"]["installed"], "fallback": registry["testssl.sh"]["fallback_module"]},
            ],
        })

    if mode == "FULL_ASSESSMENT":
        stages.append({
            "stage": "VULNERABILITY_ASSESSMENT",
            "requires_approval": True,
            "execution_mode": "SEQUENTIAL",
            "tools": [
                {"tool": "nuclei", "installed": registry["nuclei"]["installed"], "fallback": registry["nuclei"]["fallback_module"]},
            ],
        })

    return {
        "target": target,
        "scope_id": scope["scope_id"],
        "mode": mode,
        "requires_active_approval": mode != "PASSIVE_ONLY",
        "rate_limits": {
            "max_rps": scope["max_rps"],
            "max_concurrency": scope["max_concurrency"],
            "max_duration_seconds": scope["max_duration_seconds"],
            "max_requests": scope["max_requests"],
        },
        "stages": stages,
    }


def create_assessment(
    target: str,
    scope_id: str,
    created_by: str,
    task_prompt: str = "",
    mode: str = "FULL_ASSESSMENT",
) -> Dict[str, Any]:
    scope = get_scope(scope_id)
    if not scope:
        raise ValueError(f"Scope '{scope_id}' not found.")

    clean_target = normalize_target_host(target)
    ok, reason = validate_target_against_scope(clean_target, scope)
    if not ok:
        raise PermissionError(f"Scope Violation: {reason}")

    plan = build_scan_plan(clean_target, mode, scope)
    assessment_id = f"rt-{uuid.uuid4().hex[:10]}"
    now = now_iso()

    with connect() as db:
        db.execute(
            """INSERT INTO redteam_assessments (
                assessment_id, scope_id, target, task_prompt, requested_mode,
                status, current_stage, progress_pct, scan_plan_json,
                approval_status, created_by, created_at
            ) VALUES (?, ?, ?, ?, ?, 'PLANNED', 'PLANNING', 0, ?, 'NOT_REQUIRED', ?, ?)""",
            (assessment_id, scope_id, clean_target, task_prompt, mode, json.dumps(plan), created_by, now)
        )
        record_audit_entry(
            db,
            actor=created_by,
            action="REDTEAM_ASSESSMENT_CREATED",
            resource=f"assessment:{assessment_id}",
            details={"target": clean_target, "scope_id": scope_id, "mode": mode}
        )

    _append_log(assessment_id, "PLANNING", f"Assessment planned for '{clean_target}' under scope '{scope_id}' (mode={mode}).")

    if plan["requires_active_approval"]:
        request_active_scan_approval(
            assessment_id=assessment_id,
            target=clean_target,
            requested_by=created_by,
            reason=f"Authorized active service & vulnerability assessment for {clean_target}",
        )
        _append_log(assessment_id, "PLANNING", "Active stages require operator approval in AgentShield Approvals Queue.")

    return get_assessment(assessment_id)  # type: ignore[return-value]


def get_assessment(assessment_id: str) -> Optional[Dict[str, Any]]:
    with connect() as db:
        row = db.execute("SELECT * FROM redteam_assessments WHERE assessment_id = ?", (assessment_id,)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["scan_plan"] = json.loads(d.get("scan_plan_json") or "{}")
        d["active_tools"] = json.loads(d.get("active_tools_json") or "[]")
        logs = db.execute(
            "SELECT stage, tool_name, level, message, created_at FROM redteam_assessment_logs WHERE assessment_id = ? ORDER BY id ASC LIMIT 200",
            (assessment_id,)
        ).fetchall()
        assets = db.execute(
            "SELECT * FROM redteam_discovered_assets WHERE assessment_id = ? ORDER BY id ASC",
            (assessment_id,)
        ).fetchall()
    d["logs"] = [dict(l) for l in logs]
    d["assets"] = [dict(a) for a in assets]
    d["findings"] = list_findings(assessment_id)
    d["severity_distribution"] = get_severity_distribution(assessment_id)
    return d


def list_assessments() -> List[Dict[str, Any]]:
    with connect() as db:
        rows = db.execute("SELECT * FROM redteam_assessments ORDER BY id DESC LIMIT 100").fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["scan_plan"] = json.loads(d.get("scan_plan_json") or "{}")
        d["active_tools"] = json.loads(d.get("active_tools_json") or "[]")
        out.append(d)
    return out


def _check_control_flags(assessment_id: str) -> str:
    """Returns 'RUN', 'PAUSE', or 'CANCEL' from DB."""
    while True:
        with connect() as db:
            row = db.execute(
                "SELECT cancel_requested, pause_requested, approval_id, approval_status FROM redteam_assessments WHERE assessment_id = ?",
                (assessment_id,)
            ).fetchone()
        if not row or int(row["cancel_requested"] or 0) == 1:
            return "CANCEL"
        if row["approval_id"]:
            granted, st = check_approval_granted(row["approval_id"])
            if st == "REJECTED":
                return "CANCEL"
        if int(row["pause_requested"] or 0) == 1:
            time.sleep(0.3)
            continue
        return "RUN"


def _update_progress(
    assessment_id: str,
    status: Optional[str] = None,
    stage: Optional[str] = None,
    progress_pct: Optional[int] = None,
    active_tools: Optional[List[str]] = None,
    error_message: Optional[str] = None,
    completed: bool = False,
) -> None:
    sets = []
    vals: List[Any] = []
    if status is not None:
        sets.append("status = ?")
        vals.append(status)
    if stage is not None:
        sets.append("current_stage = ?")
        vals.append(stage)
    if progress_pct is not None:
        sets.append("progress_pct = ?")
        vals.append(max(0, min(100, int(progress_pct))))
    if active_tools is not None:
        sets.append("active_tools_json = ?")
        vals.append(json.dumps(active_tools))
    if error_message is not None:
        sets.append("error_message = ?")
        vals.append(error_message)
    if completed:
        sets.append("completed_at = ?")
        vals.append(now_iso())
    if not sets:
        return
    vals.append(assessment_id)
    with connect() as db:
        db.execute(f"UPDATE redteam_assessments SET {', '.join(sets)} WHERE assessment_id = ?", tuple(vals))


class _ScopeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, scope: Dict[str, Any]):
        self.scope = scope

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        ok, reason = validate_redirect_url(newurl, self.scope)
        if not ok:
            raise urllib.error.URLError(f"Out-of-scope redirect blocked: {reason}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _run_with_retry(fn: Callable[[], Any], assessment_id: str, stage: str, tool: str, retries: int = 1) -> Any:
    last_err = None
    for attempt in range(retries + 1):
        try:
            return fn()
        except Exception as e:
            last_err = e
            _append_log(assessment_id, stage, f"{tool} attempt {attempt + 1} failed: {e}", tool_name=tool, level="WARN")
            if attempt < retries:
                time.sleep(0.2)
    raise last_err  # type: ignore[misc]


def execute_assessment(
    assessment_id: str,
    actor: str = "operator",
    passive_only: bool = False,
    target_url_override: Optional[str] = None,
    target_port_override: Optional[int] = None,
    resolver_fn=None,
    tool_overrides: Optional[Dict[str, Callable[[str], Dict[str, Any]]]] = None,
) -> Dict[str, Any]:
    """
    Executes the autonomous 3-stage assessment pipeline synchronously or in background.
    Enforces scope, DNS rebinding, redirect validation, rate/duration budgets,
    and active-scan Human-in-the-Loop approval.
    """
    assess = get_assessment(assessment_id)
    if not assess:
        raise ValueError(f"Assessment '{assessment_id}' not found.")

    scope = get_scope(assess["scope_id"])
    if not scope:
        raise ValueError("Associated scope not found.")

    target = assess["target"]
    tool_overrides = tool_overrides or {}

    with connect() as db:
        db.execute(
            "UPDATE redteam_assessments SET started_at = COALESCE(started_at, ?), status = 'RUNNING' WHERE assessment_id = ?",
            (now_iso(), assessment_id)
        )
        record_audit_entry(
            db,
            actor=actor,
            action="REDTEAM_ASSESSMENT_STARTED",
            resource=f"assessment:{assessment_id}",
            details={"target": target, "passive_only": passive_only}
        )

    tracker = RateBudgetTracker(
        max_rps=int(scope["max_rps"]),
        max_requests=int(scope["max_requests"]),
        max_duration_seconds=int(scope["max_duration_seconds"]),
    )

    try:
        # Pre-flight scope + DNS rebinding check
        ok_scope, scope_msg = validate_target_against_scope(target, scope)
        if not ok_scope:
            _update_progress(assessment_id, status="BLOCKED", stage="SCOPE_CHECK", error_message=scope_msg, completed=True)
            _append_log(assessment_id, "SCOPE_CHECK", scope_msg, level="ERROR")
            return get_assessment(assessment_id)  # type: ignore[return-value]

        ok_dns, dns_msg, resolved_ips = resolve_and_validate_dns(target, scope, resolver_fn=resolver_fn)
        if not ok_dns:
            _update_progress(assessment_id, status="BLOCKED", stage="DNS_GUARD", error_message=dns_msg, completed=True)
            _append_log(assessment_id, "DNS_GUARD", dns_msg, level="ERROR")
            return get_assessment(assessment_id)  # type: ignore[return-value]

        _append_log(assessment_id, "DNS_GUARD", f"Validated target '{target}' -> {resolved_ips}.")

        # =====================================================================
        # STAGE A: PASSIVE RECONNAISSANCE (Safe parallel execution)
        # =====================================================================
        if _check_control_flags(assessment_id) == "CANCEL":
            _update_progress(assessment_id, status="CANCELLED", stage="PASSIVE_RECON", completed=True)
            return get_assessment(assessment_id)  # type: ignore[return-value]

        _update_progress(assessment_id, status="RUNNING", stage="PASSIVE_RECON", progress_pct=15, active_tools=["dnsrecon", "subfinder", "whatweb"])

        def _task_dns_recon() -> None:
            ok_b, b_msg = tracker.acquire()
            if not ok_b:
                raise RuntimeError(b_msg)
            if "dnsrecon" in tool_overrides:
                res = tool_overrides["dnsrecon"](target)
                for ip in res.get("ips", resolved_ips):
                    _record_asset(assessment_id, "DNS_RECORD", target, "dnsrecon", ip_address=ip)
                for f in res.get("findings", []):
                    record_finding(assessment_id, target, target, f["title"], f["description"], f.get("evidence", ""), "dnsrecon", f.get("severity", "INFO"), f.get("confidence", 0.8), finding_origin=f.get("finding_origin", "VERIFIED_TOOL"), remediation=f.get("remediation", ""))
            else:
                for ip in resolved_ips:
                    _record_asset(assessment_id, "DNS_RECORD", target, "native_dns_recon", ip_address=ip)

        def _task_subfinder() -> None:
            ok_b, b_msg = tracker.acquire()
            if not ok_b:
                raise RuntimeError(b_msg)
            if "subfinder" in tool_overrides:
                res = tool_overrides["subfinder"](target)
                for sub in res.get("subdomains", []):
                    ok_s, _ = validate_target_against_scope(sub, scope)
                    if ok_s:
                        _record_asset(assessment_id, "SUBDOMAIN", sub, "subfinder")
                    else:
                        _append_log(assessment_id, "PASSIVE_RECON", f"Blocked out-of-scope subdomain expansion: {sub}", tool_name="subfinder", level="WARN")

        with ThreadPoolExecutor(max_workers=min(2, int(scope["max_concurrency"]))) as pool:
            futs = [
                pool.submit(_run_with_retry, _task_dns_recon, assessment_id, "PASSIVE_RECON", "dnsrecon"),
                pool.submit(_run_with_retry, _task_subfinder, assessment_id, "PASSIVE_RECON", "subfinder"),
            ]
            for f in as_completed(futs):
                f.result()

        _update_progress(assessment_id, progress_pct=35, active_tools=[])
        _append_log(assessment_id, "PASSIVE_RECON", "Passive reconnaissance completed.")

        if passive_only or assess["requested_mode"] == "PASSIVE_ONLY":
            _update_progress(assessment_id, status="COMPLETED", stage="COMPLETED", progress_pct=100, completed=True)
            return get_assessment(assessment_id)  # type: ignore[return-value]

        # =====================================================================
        # APPROVAL GATE FOR ACTIVE STAGES (B & C)
        # =====================================================================
        granted, app_st = check_approval_granted(assess.get("approval_id"))
        if not granted:
            _update_progress(assessment_id, status="AWAITING_APPROVAL", stage="APPROVAL_GATE", progress_pct=35)
            _append_log(assessment_id, "APPROVAL_GATE", f"Active stages paused: approval status is {app_st}.", level="WARN")
            return get_assessment(assessment_id)  # type: ignore[return-value]

        # =====================================================================
        # STAGE B: SERVICE DISCOVERY (Nmap / HTTPX / TLS)
        # =====================================================================
        if _check_control_flags(assessment_id) == "CANCEL":
            _update_progress(assessment_id, status="CANCELLED", stage="SERVICE_DISCOVERY", completed=True)
            return get_assessment(assessment_id)  # type: ignore[return-value]

        _update_progress(assessment_id, status="RUNNING", stage="SERVICE_DISCOVERY", progress_pct=50, active_tools=["nmap", "httpx"])

        ok_b, b_msg = tracker.acquire()
        if not ok_b:
            raise RuntimeError(b_msg)

        if "nmap" in tool_overrides:
            nmap_res = _run_with_retry(lambda: tool_overrides["nmap"](target), assessment_id, "SERVICE_DISCOVERY", "nmap")
            for p in nmap_res.get("open_ports", []):
                _record_asset(
                    assessment_id, "OPEN_PORT", target, "nmap",
                    ip_address=resolved_ips[0], port=p.get("port"),
                    protocol=p.get("protocol", "tcp"), service_name=p.get("service"),
                    service_version=p.get("version")
                )
        elif target_port_override:
            # Localhost / scoped single-port probe for safe verification
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2.0)
            is_open = sock.connect_ex((resolved_ips[0], int(target_port_override))) == 0
            sock.close()
            if is_open:
                _record_asset(
                    assessment_id, "OPEN_PORT", target, "native_port_probe",
                    ip_address=resolved_ips[0], port=int(target_port_override), protocol="tcp", service_name="http"
                )
        else:
            scanner = NetworkDiscoveryEngine()
            scan_out = asyncio.run(scanner.execute_scan(resolved_ips[0], profile="quick_ports", user_confirmed=True, triggered_by=actor))
            for host_obj in scan_out.get("hosts", []):
                for p in host_obj.get("open_ports", []):
                    _record_asset(
                        assessment_id, "OPEN_PORT", target, scan_out.get("tool_used", "nmap"),
                        ip_address=host_obj.get("ip"), port=p.get("port"),
                        protocol=p.get("protocol", "tcp"), service_name=p.get("service"),
                        service_version=p.get("version")
                    )

        # HTTPX / Native HTTP probe with out-of-scope redirect blocking
        probe_url = target_url_override or (f"http://{target}:{target_port_override}" if target_port_override else f"https://{target}")
        observed_headers: Dict[str, str] = {}

        if "httpx" in tool_overrides:
            h_res = _run_with_retry(lambda: tool_overrides["httpx"](probe_url), assessment_id, "SERVICE_DISCOVERY", "httpx")
            observed_headers = {k.lower(): v for k, v in h_res.get("headers", {}).items()}
            _record_asset(assessment_id, "HTTP_ENDPOINT", target, "httpx", url=probe_url, technologies=h_res.get("technologies", []))
        elif target_url_override:
            ok_b, b_msg = tracker.acquire()
            if not ok_b:
                raise RuntimeError(b_msg)
            opener = urllib.request.build_opener(_ScopeRedirectHandler(scope))
            req = urllib.request.Request(probe_url, method="GET")
            with opener.open(req, timeout=4.0) as resp:
                observed_headers = {k.lower(): v for k, v in resp.headers.items()}
                _record_asset(assessment_id, "HTTP_ENDPOINT", target, "native_http_probe", url=probe_url)

        _update_progress(assessment_id, progress_pct=70, active_tools=[])
        _append_log(assessment_id, "SERVICE_DISCOVERY", "Service discovery completed.")

        if assess["requested_mode"] == "SERVICE_DISCOVERY":
            _update_progress(assessment_id, status="COMPLETED", stage="COMPLETED", progress_pct=100, completed=True)
            return get_assessment(assessment_id)  # type: ignore[return-value]

        # =====================================================================
        # STAGE C: VULNERABILITY ASSESSMENT (Safe Nuclei + Header Audits)
        # =====================================================================
        if _check_control_flags(assessment_id) == "CANCEL":
            _update_progress(assessment_id, status="CANCELLED", stage="VULNERABILITY_ASSESSMENT", completed=True)
            return get_assessment(assessment_id)  # type: ignore[return-value]

        _update_progress(assessment_id, status="RUNNING", stage="VULNERABILITY_ASSESSMENT", progress_pct=82, active_tools=["nuclei"])

        if "nuclei" in tool_overrides:
            nuc_res = _run_with_retry(lambda: tool_overrides["nuclei"](probe_url), assessment_id, "VULNERABILITY_ASSESSMENT", "nuclei")
            for f in nuc_res.get("findings", []):
                record_finding(
                    assessment_id=assessment_id,
                    target_asset=target,
                    url_ip_port=f.get("url_ip_port", probe_url),
                    title=f["title"],
                    description=f["description"],
                    evidence=f.get("evidence", ""),
                    source_tool="nuclei",
                    severity=f.get("severity", "MEDIUM"),
                    confidence=f.get("confidence", 0.85),
                    cve_cwe=f.get("cve_cwe"),
                    finding_origin=f.get("finding_origin", "VERIFIED_TOOL"),
                    verification_status=f.get("verification_status", "VERIFIED"),
                    remediation=f.get("remediation", ""),
                )

        # Native HTTP security header audit (heuristic/verified header checks)
        if observed_headers:
            for hdr, title, sev, rem in [
                ("x-content-type-options", "Missing X-Content-Type-Options Header", "LOW", "Set 'X-Content-Type-Options: nosniff' on all HTTP responses."),
                ("x-frame-options", "Missing X-Frame-Options Clickjacking Protection", "MEDIUM", "Set 'X-Frame-Options: DENY' or 'SAMEORIGIN'."),
                ("content-security-policy", "Missing Content-Security-Policy Header", "MEDIUM", "Define a strict Content-Security-Policy header."),
            ]:
                if hdr not in observed_headers:
                    record_finding(
                        assessment_id=assessment_id,
                        target_asset=target,
                        url_ip_port=probe_url,
                        title=title,
                        description=f"HTTP response from {probe_url} omitted the '{hdr}' security header.",
                        evidence=f"Observed headers: {', '.join(sorted(observed_headers.keys()))}",
                        source_tool="native_header_audit",
                        severity=sev,
                        confidence=0.9,
                        cve_cwe="CWE-693",
                        finding_origin="VERIFIED_TOOL",
                        verification_status="VERIFIED",
                        remediation=rem,
                    )

        _update_progress(assessment_id, status="COMPLETED", stage="COMPLETED", progress_pct=100, active_tools=[], completed=True)
        _append_log(assessment_id, "COMPLETED", "Autonomous assessment completed cleanly.")
        with connect() as db:
            db.execute("UPDATE redteam_assessments SET request_count = ? WHERE assessment_id = ?", (tracker.request_count, assessment_id))
            record_audit_entry(
                db,
                actor=actor,
                action="REDTEAM_ASSESSMENT_COMPLETED",
                resource=f"assessment:{assessment_id}",
                details={"requests": tracker.request_count}
            )
    except Exception as exc:
        _update_progress(assessment_id, status="FAILED", error_message=str(exc), active_tools=[], completed=True)
        _append_log(assessment_id, "ERROR", f"Assessment failed: {exc}", level="ERROR")

    return get_assessment(assessment_id)  # type: ignore[return-value]


def start_assessment_background(assessment_id: str, actor: str = "operator") -> None:
    t = threading.Thread(target=execute_assessment, args=(assessment_id, actor), daemon=True)
    t.start()


def control_assessment(assessment_id: str, action: str, actor: str = "operator") -> Dict[str, Any]:
    act = action.upper()
    with connect() as db:
        if act == "CANCEL":
            db.execute("UPDATE redteam_assessments SET cancel_requested = 1, status = 'CANCELLED' WHERE assessment_id = ?", (assessment_id,))
        elif act == "PAUSE":
            db.execute("UPDATE redteam_assessments SET pause_requested = 1, status = 'PAUSED' WHERE assessment_id = ?", (assessment_id,))
        elif act == "RESUME":
            db.execute("UPDATE redteam_assessments SET pause_requested = 0, status = 'RUNNING' WHERE assessment_id = ?", (assessment_id,))
        else:
            raise ValueError("Action must be CANCEL, PAUSE, or RESUME.")
        record_audit_entry(
            db,
            actor=actor,
            action=f"REDTEAM_ASSESSMENT_{act}",
            resource=f"assessment:{assessment_id}",
            details={"action": act}
        )
    _append_log(assessment_id, "CONTROL", f"Operator triggered {act}.")
    return get_assessment(assessment_id) or {"assessment_id": assessment_id, "status": act}
