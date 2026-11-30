"""backend/app/engines/redteam_findings_engine.py
Stage 21 Findings Normalization, DLP Redaction, Cross-Tool Deduplication,
and Origin Attribution (VERIFIED_TOOL vs HEURISTIC_OBSERVATION vs AI_ASSESSMENT).
"""

import hashlib
import json
import uuid
from typing import Dict, Any, List, Optional

from ..db.database import connect, now_iso
from .dlp import redact_sensitive_string


VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
VALID_ORIGINS = {"VERIFIED_TOOL", "HEURISTIC_OBSERVATION", "AI_ASSESSMENT"}
SEVERITY_ORDER = {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 4, "INFO": 5}


def compute_finding_fingerprint(target_asset: str, url_ip_port: str, title: str, cve_cwe: Optional[str]) -> str:
    key_part = (cve_cwe or title).strip().lower()
    raw = f"{target_asset.strip().lower()}|{url_ip_port.strip().lower()}|{key_part}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def record_finding(
    assessment_id: str,
    target_asset: str,
    url_ip_port: str,
    title: str,
    description: str,
    evidence: str,
    source_tool: str,
    severity: str = "INFO",
    confidence: float = 0.8,
    cve_cwe: Optional[str] = None,
    finding_origin: str = "VERIFIED_TOOL",
    verification_status: str = "VERIFIED",
    remediation: str = "",
) -> Dict[str, Any]:
    sev = severity.upper() if severity.upper() in VALID_SEVERITIES else "INFO"
    origin = finding_origin.upper() if finding_origin.upper() in VALID_ORIGINS else "HEURISTIC_OBSERVATION"
    conf = max(0.0, min(1.0, float(confidence)))

    safe_desc = redact_sensitive_string(description or "")
    safe_evidence = redact_sensitive_string(evidence or "")
    safe_remediation = redact_sensitive_string(remediation or "")

    fp = compute_finding_fingerprint(target_asset, url_ip_port, title, cve_cwe)
    finding_id = f"rtf-{uuid.uuid4().hex[:10]}"
    now = now_iso()

    with connect() as db:
        existing = db.execute(
            "SELECT finding_id, contributing_tools_json, confidence, severity FROM redteam_findings WHERE assessment_id = ? AND fingerprint = ?",
            (assessment_id, fp)
        ).fetchone()

        if existing:
            tools = json.loads(existing["contributing_tools_json"] or "[]")
            if source_tool not in tools:
                tools.append(source_tool)
            new_conf = min(1.0, max(float(existing["confidence"]), conf) + (0.05 if len(tools) > 1 else 0.0))
            new_sev = existing["severity"] if SEVERITY_ORDER.get(existing["severity"], 5) <= SEVERITY_ORDER.get(sev, 5) else sev
            db.execute(
                """UPDATE redteam_findings
                   SET contributing_tools_json = ?, confidence = ?, severity = ?
                   WHERE finding_id = ?""",
                (json.dumps(tools), round(new_conf, 2), new_sev, existing["finding_id"])
            )
            return {"finding_id": existing["finding_id"], "deduplicated": True, "contributing_tools": tools}

        db.execute(
            """INSERT INTO redteam_findings (
                finding_id, assessment_id, fingerprint, target_asset, url_ip_port,
                title, description, evidence, source_tool, contributing_tools_json,
                cve_cwe, severity, confidence, finding_origin, verification_status,
                remediation, first_detected_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                finding_id, assessment_id, fp, target_asset, url_ip_port,
                title, safe_desc, safe_evidence, source_tool, json.dumps([source_tool]),
                cve_cwe, sev, round(conf, 2), origin, verification_status,
                safe_remediation, now
            )
        )
    return {"finding_id": finding_id, "deduplicated": False, "contributing_tools": [source_tool]}


def list_findings(assessment_id: str, severity: Optional[str] = None) -> List[Dict[str, Any]]:
    with connect() as db:
        sql = "SELECT * FROM redteam_findings WHERE assessment_id = ?"
        args: List[Any] = [assessment_id]
        if severity:
            sql += " AND severity = ?"
            args.append(severity.upper())
        sql += """ ORDER BY
                   CASE severity
                       WHEN 'CRITICAL' THEN 1
                       WHEN 'HIGH' THEN 2
                       WHEN 'MEDIUM' THEN 3
                       WHEN 'LOW' THEN 4
                       ELSE 5
                   END ASC, id ASC"""
        rows = db.execute(sql, tuple(args)).fetchall()

    results = []
    for r in rows:
        d = dict(r)
        d["contributing_tools"] = json.loads(d.get("contributing_tools_json") or "[]")
        results.append(d)
    return results


def get_severity_distribution(assessment_id: str) -> Dict[str, int]:
    dist = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    with connect() as db:
        rows = db.execute(
            "SELECT severity, COUNT(*) as cnt FROM redteam_findings WHERE assessment_id = ? GROUP BY severity",
            (assessment_id,)
        ).fetchall()
    for r in rows:
        sev = str(r["severity"]).upper()
        if sev in dist:
            dist[sev] = int(r["cnt"])
    return dist
