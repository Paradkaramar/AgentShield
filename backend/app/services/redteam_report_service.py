"""backend/app/services/redteam_report_service.py
Stage 21 Assessment Report Generator (JSON, HTML, and pure-Python PDF 1.4).
Explicitly distinguishes verified findings from heuristic/AI observations and
never claims a target is secure solely because zero vulnerabilities were detected.
"""

import html
from typing import Dict, Any, List

from ..db.database import now_iso
from ..engines.redteam_scope_gateway import get_scope
from .redteam_orchestrator import get_assessment


def generate_report_data(assessment_id: str) -> Dict[str, Any]:
    assess = get_assessment(assessment_id)
    if not assess:
        raise ValueError(f"Assessment '{assessment_id}' not found.")
    scope = get_scope(assess["scope_id"]) or {}
    findings = assess.get("findings", [])
    assets = assess.get("assets", [])
    dist = assess.get("severity_distribution", {})

    verified_count = sum(1 for f in findings if f.get("finding_origin") == "VERIFIED_TOOL")
    heuristic_count = sum(1 for f in findings if f.get("finding_origin") == "HEURISTIC_OBSERVATION")
    ai_count = sum(1 for f in findings if f.get("finding_origin") == "AI_ASSESSMENT")

    return {
        "report_title": f"AgentShield Red Team Assessment Report — {assess['target']}",
        "generated_at": now_iso(),
        "executive_summary": {
            "target": assess["target"],
            "status": assess["status"],
            "total_assets_discovered": len(assets),
            "total_findings": len(findings),
            "severity_distribution": dist,
            "origin_breakdown": {
                "verified_tool_findings": verified_count,
                "heuristic_observations": heuristic_count,
                "ai_assessments": ai_count,
            },
            "security_disclaimer": (
                "Zero or low findings do not guarantee that the target system is free from vulnerabilities. "
                "Exploitation, credential attacks, persistence, and DoS checks are intentionally disabled."
            ),
        },
        "scope_and_authorization": {
            "scope_id": assess["scope_id"],
            "scope_name": scope.get("name", "N/A"),
            "authorized_domains": scope.get("authorized_domains", []),
            "authorized_cidrs": scope.get("authorized_cidrs", []),
            "authorization_evidence": scope.get("authorization_evidence", "N/A"),
            "approval_id": assess.get("approval_id"),
            "approval_status": assess.get("approval_status"),
            "created_by": assess.get("created_by"),
        },
        "methodology": {
            "requested_mode": assess.get("requested_mode"),
            "stages": [s.get("stage") for s in assess.get("scan_plan", {}).get("stages", [])],
            "safety_controls": [
                "CIDR/Domain allowlist enforcement",
                "DNS rebinding & private-IP guard",
                "Out-of-scope redirect blocking",
                "Human-in-the-Loop approval gate for active scans",
                "Rate limiting and duration budgets",
            ],
        },
        "discovered_assets": assets,
        "open_services": [a for a in assets if a.get("asset_type") == "OPEN_PORT"],
        "findings": findings,
        "limitations": [
            "Non-destructive reconnaissance and safe template checks only; no exploitation or credential attacks were performed.",
            "Findings labeled HEURISTIC_OBSERVATION or AI_ASSESSMENT require analyst verification.",
            "Absence of findings does not prove absence of vulnerabilities.",
        ],
        "timestamps": {
            "created_at": assess.get("created_at"),
            "started_at": assess.get("started_at"),
            "completed_at": assess.get("completed_at"),
        },
    }


def render_report_html(report: Dict[str, Any]) -> str:
    summary = report["executive_summary"]
    scope = report["scope_and_authorization"]
    findings_rows = ""
    for f in report["findings"]:
        findings_rows += (
            f"<tr><td>{html.escape(str(f['severity']))}</td>"
            f"<td>{html.escape(str(f['title']))}</td>"
            f"<td>{html.escape(str(f['finding_origin']))}</td>"
            f"<td>{html.escape(str(f['source_tool']))}</td>"
            f"<td>{f['confidence']}</td>"
            f"<td>{html.escape(str(f['remediation']))}</td></tr>"
        )
    if not findings_rows:
        findings_rows = "<tr><td colspan='6'>No findings recorded. Note: Absence of findings does not guarantee security.</td></tr>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>{html.escape(report['report_title'])}</title>
<style>
  body {{ font-family: Segoe UI, Arial, sans-serif; margin: 32px; color: #0f172a; }}
  h1, h2 {{ color: #0f172a; border-bottom: 1px solid #cbd5e1; padding-bottom: 6px; }}
  .box {{ background: #f8fafc; border: 1px solid #cbd5e1; padding: 14px; border-radius: 6px; margin-bottom: 16px; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 10px; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 8px; text-align: left; font-size: 13px; }}
  th {{ background: #e2e8f0; }}
</style>
</head>
<body>
  <h1>{html.escape(report['report_title'])}</h1>
  <div class="box">
    <strong>Generated:</strong> {html.escape(str(report['generated_at']))}<br/>
    <strong>Target:</strong> {html.escape(str(summary['target']))} | <strong>Status:</strong> {html.escape(str(summary['status']))}<br/>
    <strong>Scope ID:</strong> {html.escape(str(scope['scope_id']))} | <strong>Auth Evidence:</strong> {html.escape(str(scope['authorization_evidence']))}<br/>
    <strong>Disclaimer:</strong> {html.escape(summary['security_disclaimer'])}
  </div>
  <h2>Findings ({summary['total_findings']})</h2>
  <table>
    <thead><tr><th>Severity</th><th>Title</th><th>Origin</th><th>Tool</th><th>Confidence</th><th>Remediation</th></tr></thead>
    <tbody>{findings_rows}</tbody>
  </table>
  <h2>Timestamps &amp; Limitations</h2>
  <div class="box">
    <strong>Started:</strong> {html.escape(str(report['timestamps'].get('started_at')))} |
    <strong>Completed:</strong> {html.escape(str(report['timestamps'].get('completed_at')))}
    <ul>{''.join(f'<li>{html.escape(x)}</li>' for x in report['limitations'])}</ul>
  </div>
</body>
</html>"""


def _pdf_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def render_report_pdf(report: Dict[str, Any]) -> bytes:
    """Generates a valid single/multi-line PDF 1.4 document using pure Python stdlib."""
    summary = report["executive_summary"]
    lines: List[str] = [
        report["report_title"][:85],
        f"Generated: {report['generated_at']}",
        f"Target: {summary['target']} | Status: {summary['status']}",
        f"Scope: {report['scope_and_authorization']['scope_id']} | Findings: {summary['total_findings']}",
        f"Severity: {summary['severity_distribution']}",
        "Disclaimer: Zero findings do not guarantee a target is secure.",
        "--- Findings ---",
    ]
    for f in report["findings"][:25]:
        lines.append(f"[{f['severity']}] ({f['finding_origin']}) {f['title']} - {f['source_tool']}")
        if f.get("remediation"):
            lines.append(f"  Fix: {f['remediation'][:80]}")
    if not report["findings"]:
        lines.append("No findings recorded within authorized scope.")

    y = 750
    stream_cmds = ["BT", "/F1 10 Tf"]
    for line in lines:
        if y < 50:
            break
        safe = _pdf_escape(line[:95])
        stream_cmds.append(f"1 0 0 1 40 {y} Tm ({safe}) Tj")
        y -= 15
    stream_cmds.append("ET")
    stream_data = "\n".join(stream_cmds).encode("latin-1", errors="replace")

    objs: List[bytes] = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n",
        f"4 0 obj << /Length {len(stream_data)} >> stream\n".encode("ascii") + stream_data + b"\nendstream endobj\n",
        b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
    ]

    pdf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objs:
        offsets.append(len(pdf))
        pdf.extend(obj)
    xref_pos = len(pdf)
    pdf.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        pdf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    pdf.extend(f"trailer << /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii"))
    return bytes(pdf)
