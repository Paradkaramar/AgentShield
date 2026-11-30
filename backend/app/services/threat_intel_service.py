# backend/app/services/threat_intel_service.py
"""Threat Intelligence Service for AgentShield Stage 18.
Provides authentic IP and domain reputation lookups backed by a local cached threat feed.
Strict zero-trust guarantees:
- Never fabricates threat intelligence or malicious ratings.
- Strictly guards private RFC 1918, loopback, and link-local addresses from being classified as external threats.
- Unmatched indicators return honest 'REPUTATION_UNKNOWN' with neutral baseline scores.
"""

import ipaddress
import json
import logging
from typing import Dict, Any, List, Optional

from ..db.database import connect, now_iso
from ..core.audit import record_audit_entry
from ..engines.geolocation import is_private_or_local_ip, get_ip_geolocation

logger = logging.getLogger("agentshield.threat_intel")


def classify_indicator_type(indicator: str) -> str:
    """Identifies whether an indicator string is an IPv4, IPv6, or domain name."""
    clean = indicator.strip()
    try:
        ip = ipaddress.ip_address(clean)
        return "IPV6" if ip.version == 6 else "IPV4"
    except ValueError:
        return "DOMAIN"


def lookup_indicator_reputation(indicator: str) -> Dict[str, Any]:
    """Retrieves authentic reputation intelligence for an IP or domain.
    Guarantees private RFC 1918 addresses are never classified as external threats.
    """
    clean = indicator.strip()
    if not clean:
        return {
            "indicator": "",
            "indicator_type": "UNKNOWN",
            "is_private": False,
            "threat_score": 0,
            "threat_category": "UNKNOWN",
            "confidence": 0.0,
            "is_malicious": False,
            "source": "None",
            "reputation": "INVALID_INPUT",
            "details": "Indicator string is empty."
        }

    ind_type = classify_indicator_type(clean)

    # 1. Private / Local IP boundary enforcement
    if ind_type in ("IPV4", "IPV6") and is_private_or_local_ip(clean):
        return {
            "indicator": clean,
            "indicator_type": ind_type,
            "is_private": True,
            "threat_score": 0,
            "threat_category": "INTERNAL_LAN",
            "confidence": 1.0,
            "is_malicious": False,
            "source": "RFC1918_Private_Enclave",
            "reputation": "BENIGN_INTERNAL",
            "metadata": {"enclave": "Internal LAN / Localhost", "routable": False},
            "details": "Private RFC 1918 / loopback address. Never classified as external threat."
        }

    # 2. Query verified local threat cache
    with connect() as db:
        row = db.execute(
            "SELECT * FROM threat_intelligence_indicators WHERE indicator = ? LIMIT 1",
            (clean,)
        ).fetchone()

        if row:
            d = dict(row)
            meta = json.loads(d.get("metadata_json") or "{}")
            is_mal = bool(d["is_malicious"])
            score = int(d["threat_score"])
            rep = "MALICIOUS" if is_mal else ("SUSPICIOUS" if score >= 40 else "BENIGN_VERIFIED")
            return {
                "indicator": clean,
                "indicator_type": d["indicator_type"],
                "is_private": False,
                "threat_score": score,
                "threat_category": d["threat_category"],
                "confidence": float(d["confidence"]),
                "is_malicious": is_mal,
                "source": d["source"],
                "reputation": rep,
                "metadata": meta,
                "first_seen": d["first_seen"],
                "last_reported": d["last_reported"],
                "details": f"Indicator verified in {d['source']} threat registry as {d['threat_category']}."
            }

    # 3. Indicator not found in threat database - honest neutral reporting
    geo = get_ip_geolocation(clean) if ind_type in ("IPV4", "IPV6") else {}
    return {
        "indicator": clean,
        "indicator_type": ind_type,
        "is_private": False,
        "threat_score": 0,
        "threat_category": "UNKNOWN",
        "confidence": 0.50,
        "is_malicious": False,
        "source": "LocalThreatCache",
        "reputation": "REPUTATION_UNKNOWN",
        "metadata": {
            "country": geo.get("country", "Unknown"),
            "city": geo.get("city", "Unknown"),
            "isp": geo.get("isp", "Unknown")
        },
        "details": "Indicator not present in verified threat intelligence feeds; no observed malicious reputation."
    }


def batch_lookup_reputations(indicators: List[str]) -> Dict[str, Dict[str, Any]]:
    """Performs bulk reputation lookups efficiently for network flows."""
    results: Dict[str, Dict[str, Any]] = {}
    for ind in indicators:
        clean = ind.strip()
        if clean and clean not in results:
            results[clean] = lookup_indicator_reputation(clean)
    return results


def record_threat_indicator(
    indicator: str,
    threat_category: str,
    threat_score: int,
    source: str = "OperatorManual",
    confidence: float = 0.85,
    metadata: Optional[Dict[str, Any]] = None,
    actor: str = "secops-operator"
) -> Dict[str, Any]:
    """Records or updates a verified threat indicator with audit logging."""
    clean = indicator.strip()
    ind_type = classify_indicator_type(clean)

    if ind_type in ("IPV4", "IPV6") and is_private_or_local_ip(clean):
        return {
            "status": "REJECTED",
            "message": "Cannot add private RFC 1918 / loopback addresses as external threat indicators."
        }

    score = max(0, min(100, int(threat_score)))
    is_mal = 1 if score >= 60 else 0
    now = now_iso()
    meta_json = json.dumps(metadata or {})

    with connect() as db:
        db.execute(
            """INSERT INTO threat_intelligence_indicators (
                   indicator, indicator_type, threat_score, threat_category,
                   confidence, source, is_malicious, metadata_json, first_seen, last_reported, updated_at
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(indicator) DO UPDATE SET
                   threat_score = excluded.threat_score,
                   threat_category = excluded.threat_category,
                   confidence = excluded.confidence,
                   source = excluded.source,
                   is_malicious = excluded.is_malicious,
                   metadata_json = excluded.metadata_json,
                   last_reported = excluded.last_reported,
                   updated_at = excluded.updated_at""",
            (clean, ind_type, score, threat_category.strip().upper(), confidence, source, is_mal, meta_json, now, now, now)
        )
        record_audit_entry(
            db,
            actor=actor,
            action="THREAT_INDICATOR_RECORDED",
            resource=f"indicator:{clean}",
            details={"threat_category": threat_category, "threat_score": score, "source": source}
        )

    return {"status": "SUCCESS", "indicator": clean, "threat_score": score, "is_malicious": bool(is_mal)}


def list_threat_indicators(
    category: Optional[str] = None,
    is_malicious: Optional[bool] = None,
    limit: int = 50
) -> List[Dict[str, Any]]:
    """Lists threat intelligence indicators with optional category/malicious filters."""
    with connect() as db:
        clauses = []
        params = []
        if category:
            clauses.append("threat_category = ?")
            params.append(category.strip().upper())
        if is_malicious is not None:
            clauses.append("is_malicious = ?")
            params.append(1 if is_malicious else 0)

        query = "SELECT * FROM threat_intelligence_indicators"
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY threat_score DESC, id DESC LIMIT ?"
        params.append(limit)

        rows = db.execute(query, tuple(params)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["metadata"] = json.loads(d.pop("metadata_json", "{}"))
            d["is_malicious"] = bool(d["is_malicious"])
            out.append(d)
        return out
