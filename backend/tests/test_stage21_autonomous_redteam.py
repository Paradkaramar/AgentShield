"""backend/tests/test_stage21_autonomous_redteam.py
Stage 21 Autonomous Red Team Reconnaissance & Vulnerability Assessment Test Suite.
Uses mock tools and ephemeral localhost targets only. Never scans external websites.
"""

import http.server
import socket
import threading
from datetime import datetime, timedelta, timezone
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.db.database import init_db, connect
from app.core.auth import create_access_token
from app.engines.redteam_tool_registry import get_tool_registry
from app.engines.redteam_scope_gateway import (
    RateBudgetTracker,
    check_approval_granted,
    create_scope,
    resolve_and_validate_dns,
    validate_redirect_url,
    validate_target_against_scope,
)
from app.engines.redteam_findings_engine import list_findings, record_finding
from app.services.redteam_orchestrator import (
    control_assessment,
    create_assessment,
    execute_assessment,
    parse_nl_assessment_request,
)
from app.services.redteam_report_service import (
    generate_report_data,
    render_report_html,
    render_report_pdf,
)
from app.jarvis.jarvis_tools import TOOL_REGISTRY, dispatch_tool
from app.jarvis.multilingual_commands import parse_multilingual_intent


@pytest.fixture(scope="module", autouse=True)
def setup_db():
    init_db()


@pytest.fixture
def client():
    return TestClient(app)


@pytest.fixture
def admin_headers():
    tok = create_access_token({"sub": "admin", "username": "admin", "role": "admin"})
    return {"Authorization": f"Bearer {tok}"}


@pytest.fixture
def agent_headers():
    tok = create_access_token({"sub": "agent-bot", "username": "agent-bot", "role": "agent"})
    return {"Authorization": f"Bearer {tok}"}


def _make_scope(domains=None, cidrs=None, excluded=None, allow_private=False, max_rps=20, max_requests=200, valid_hours=24):
    now = datetime.now(timezone.utc)
    return create_scope(
        name="Test Authorized Scope",
        authorized_domains=domains if domains is not None else ["authorized.example.test"],
        authorized_cidrs=cidrs if cidrs is not None else [],
        excluded_targets=excluded or ["blocked.authorized.example.test"],
        allow_private_ips=allow_private,
        max_rps=max_rps,
        max_concurrency=2,
        max_duration_seconds=120,
        max_requests=max_requests,
        authorization_evidence="TICKET-RT-2026-001",
        valid_from=(now - timedelta(hours=1)).isoformat(),
        valid_until=(now + timedelta(hours=valid_hours)).isoformat(),
        created_by="admin",
    )


def test_01_tool_registry_and_rbac_enforcement(client, admin_headers, agent_headers):
    # Agent tokens must be rejected with HTTP 403
    r_agent = client.get("/api/redteam-center/tools", headers=agent_headers)
    assert r_agent.status_code == 403

    r_admin = client.get("/api/redteam-center/tools", headers=admin_headers)
    assert r_admin.status_code == 200
    names = {t["name"] for t in r_admin.json()["tools"]}
    for expected in ("subfinder", "amass", "dnsrecon", "httpx", "nmap", "nuclei", "spiderfoot", "testssl.sh", "whatweb"):
        assert expected in names


def test_02_scope_enforcement_and_out_of_scope_rejection():
    scope = _make_scope(domains=["authorized.example.test"], excluded=["secret.authorized.example.test"])
    ok, _ = validate_target_against_scope("app.authorized.example.test", scope)
    assert ok is True

    ok_out, msg_out = validate_target_against_scope("unauthorized-site.com", scope)
    assert ok_out is False
    assert "outside authorized" in msg_out

    ok_excl, msg_excl = validate_target_against_scope("secret.authorized.example.test", scope)
    assert ok_excl is False
    assert "excluded" in msg_excl

    # Expired scope must be rejected
    past = datetime.now(timezone.utc) - timedelta(hours=2)
    expired = create_scope(
        name="Expired Scope",
        authorized_domains=["expired.example.test"],
        authorized_cidrs=[],
        excluded_targets=[],
        allow_private_ips=False,
        max_rps=5,
        max_concurrency=1,
        max_duration_seconds=60,
        max_requests=50,
        authorization_evidence="TICKET-EXP-01",
        valid_from=(past - timedelta(hours=5)).isoformat(),
        valid_until=past.isoformat(),
        created_by="admin",
    )
    ok_exp, msg_exp = validate_target_against_scope("expired.example.test", expired)
    assert ok_exp is False
    assert "validity window" in msg_exp


def test_03_dns_rebinding_and_redirect_scope_validation():
    scope = _make_scope(domains=["authorized.example.test"], allow_private=False)

    # Mock DNS resolver returning private IP -> must block
    def mock_private_dns(host, port):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 0))]

    ok_priv, msg_priv, _ = resolve_and_validate_dns("authorized.example.test", scope, resolver_fn=mock_private_dns)
    assert ok_priv is False
    assert "DNS Rebinding Blocked" in msg_priv

    # Mock DNS returning cloud metadata IP even with allow_private=True -> must always block
    scope_priv = _make_scope(domains=["lab.internal"], cidrs=["127.0.0.1/32"], allow_private=True)
    def mock_meta_dns(host, port):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 0))]

    ok_meta, msg_meta, _ = resolve_and_validate_dns("lab.internal", scope_priv, resolver_fn=mock_meta_dns)
    assert ok_meta is False
    assert "metadata" in msg_meta.lower()

    # Redirect validation
    ok_red_in, _ = validate_redirect_url("https://api.authorized.example.test/v1", scope)
    assert ok_red_in is True
    ok_red_out, _ = validate_redirect_url("https://evil-attacker.org/callback", scope)
    assert ok_red_out is False


def test_04_rate_limiting_and_budget_enforcement():
    tracker = RateBudgetTracker(max_rps=50, max_requests=2, max_duration_seconds=30)
    assert tracker.acquire()[0] is True
    assert tracker.acquire()[0] is True
    ok3, msg3 = tracker.acquire()
    assert ok3 is False
    assert "budget" in msg3.lower()


def test_05_approval_gate_revocation_and_self_approval_block():
    scope = _make_scope(domains=["authorized.example.test"], allow_private=False)
    assess = create_assessment("app.authorized.example.test", scope["scope_id"], created_by="admin", mode="FULL_ASSESSMENT")
    assert assess["approval_id"] is not None
    assert assess["approval_status"] == "PENDING"

    def mock_pub_dns(host, port):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]

    # Without approval, active stages must pause at AWAITING_APPROVAL
    res = execute_assessment(assess["assessment_id"], actor="admin", resolver_fn=mock_pub_dns)
    assert res["status"] == "AWAITING_APPROVAL"

    # Simulate AI self-approval attempt -> must be rejected
    with connect() as db:
        db.execute("UPDATE approvals SET status = 'APPROVED', approver = 'amoja-agent' WHERE id = ?", (assess["approval_id"],))
    granted, reason = check_approval_granted(assess["approval_id"])
    assert granted is False
    assert reason == "SELF_APPROVAL_REJECTED"

    # Reject/revoke approval
    with connect() as db:
        db.execute("UPDATE approvals SET status = 'REJECTED', approver = 'admin' WHERE id = ?", (assess["approval_id"],))
    granted2, reason2 = check_approval_granted(assess["approval_id"])
    assert granted2 is False
    assert reason2 == "REJECTED"


def test_06_tool_failure_recovery_dedup_cancellation_and_reports():
    scope = _make_scope(domains=["authorized.example.test"], allow_private=False)
    assess = create_assessment("app.authorized.example.test", scope["scope_id"], created_by="admin", mode="FULL_ASSESSMENT")

    # Approve via human operator
    with connect() as db:
        db.execute("UPDATE approvals SET status = 'APPROVED', approver = 'admin' WHERE id = ?", (assess["approval_id"],))

    attempts = {"dns": 0}
    def flaky_dns(target):
        attempts["dns"] += 1
        if attempts["dns"] == 1:
            raise RuntimeError("Transient DNS timeout")
        return {
            "ips": ["93.184.216.34"],
            "findings": [{
                "title": "Weak SPF Record",
                "description": "SPF uses ~all softfail.",
                "evidence": "v=spf1 ~all",
                "severity": "LOW",
                "confidence": 0.75,
                "finding_origin": "VERIFIED_TOOL",
                "remediation": "Use -all hardfail.",
            }]
        }

    def mock_nuclei(url):
        return {
            "findings": [
                {
                    "title": "Weak SPF Record",
                    "description": "Duplicate SPF observation from nuclei.",
                    "evidence": "v=spf1 ~all",
                    "url_ip_port": "app.authorized.example.test",
                    "severity": "MEDIUM",
                    "confidence": 0.85,
                    "finding_origin": "VERIFIED_TOOL",
                    "remediation": "Use -all hardfail.",
                },
                {
                    "title": "Heuristic Missing HSTS",
                    "description": "HSTS header not observed.",
                    "evidence": "Headers checked",
                    "url_ip_port": url,
                    "severity": "MEDIUM",
                    "confidence": 0.65,
                    "finding_origin": "HEURISTIC_OBSERVATION",
                    "remediation": "Enable Strict-Transport-Security.",
                },
            ]
        }

    def mock_pub_dns(host, port):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]

    res = execute_assessment(
        assess["assessment_id"],
        actor="admin",
        resolver_fn=mock_pub_dns,
        tool_overrides={
            "dnsrecon": flaky_dns,
            "subfinder": lambda t: {"subdomains": ["api.authorized.example.test", "evil.outside.com"]},
            "nmap": lambda t: {"open_ports": [{"port": 443, "protocol": "tcp", "service": "https", "version": "nginx"}]},
            "httpx": lambda u: {"headers": {"Server": "nginx"}, "technologies": ["nginx"]},
            "nuclei": mock_nuclei,
        },
    )
    assert res["status"] == "COMPLETED"
    assert res["progress_pct"] == 100
    assert attempts["dns"] == 2  # Verified retry recovery

    # Verify deduplication merged Weak SPF Record across dnsrecon + nuclei
    findings = list_findings(assess["assessment_id"])
    spf_items = [f for f in findings if f["title"] == "Weak SPF Record"]
    assert len(spf_items) == 1
    assert set(spf_items[0]["contributing_tools"]) == {"dnsrecon", "nuclei"}

    # Verify Report JSON / HTML / PDF
    rep = generate_report_data(assess["assessment_id"])
    assert "do not guarantee" in rep["executive_summary"]["security_disclaimer"]
    html_out = render_report_html(rep)
    assert "Weak SPF Record" in html_out
    pdf_bytes = render_report_pdf(rep)
    assert pdf_bytes.startswith(b"%PDF-1.4")

    # Test cancellation API
    assess2 = create_assessment("app.authorized.example.test", scope["scope_id"], created_by="admin", mode="PASSIVE_ONLY")
    cancelled = control_assessment(assess2["assessment_id"], "CANCEL", actor="admin")
    assert cancelled["status"] == "CANCELLED"


def test_07_localhost_ephemeral_http_assessment():
    class QuietHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"OK")
        def log_message(self, format, *args):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), QuietHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        scope = _make_scope(domains=["localhost"], cidrs=["127.0.0.1/32"], allow_private=True)
        assess = create_assessment("127.0.0.1", scope["scope_id"], created_by="admin", mode="FULL_ASSESSMENT")
        with connect() as db:
            db.execute("UPDATE approvals SET status = 'APPROVED', approver = 'admin' WHERE id = ?", (assess["approval_id"],))

        res = execute_assessment(
            assess["assessment_id"],
            actor="admin",
            target_url_override=f"http://127.0.0.1:{port}/",
            target_port_override=port,
        )
        assert res["status"] == "COMPLETED"
        assert any(f["source_tool"] == "native_header_audit" for f in res["findings"])
    finally:
        srv.shutdown()
        srv.server_close()


def test_08_amoja_ai_tools_and_multilingual_dispatch():
    for tool_name in (
        "redteam_check_tool_status",
        "redteam_create_assessment",
        "redteam_get_scan_plan",
        "redteam_start_approved_scan",
        "redteam_get_scan_progress",
        "redteam_get_findings",
        "redteam_generate_report",
        "redteam_cancel_scan",
    ):
        assert tool_name in TOOL_REGISTRY

    user = {"username": "admin", "role": "admin"}
    t_tools = dispatch_tool("redteam_check_tool_status", {}, user)
    assert t_tools["status"] == "SUCCESS"

    # English NL command
    tool_en, args_en, nav_en, _ = parse_multilingual_intent(
        "Perform reconnaissance and vulnerability assessment on my authorized website example.com and generate a detailed report."
    )
    assert tool_en == "redteam_create_assessment"
    assert args_en["target"] == "example.com"
    assert nav_en == "Red Team Center"

    # Hindi / Marathi / Hinglish commands
    tool_hi, _, _, _ = parse_multilingual_intent("रेड टीम टूल्स दिखाओ")
    assert tool_hi == "redteam_check_tool_status"
    tool_mr, _, _, _ = parse_multilingual_intent("रेड टीम उपकरणे तपासा")
    assert tool_mr == "redteam_check_tool_status"
    tool_hg, _, _, _ = parse_multilingual_intent("authorized website example.com pe recon aur vulnerability check karo")
    assert tool_hg == "redteam_create_assessment"
