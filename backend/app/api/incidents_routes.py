from fastapi import APIRouter, HTTPException, Depends
from pydantic import BaseModel, Field
from typing import Dict, Any, List, Optional
import json
import secrets
from ..db.database import connect, now_iso
from ..core.auth import get_current_user
from ..core.audit import record_audit_entry

router = APIRouter(prefix="/api/incidents", tags=["Threat Alerts & Incident Response"])


class IncidentCreateRequest(BaseModel):
    title: str = Field(..., min_length=3)
    severity: str = "MEDIUM"
    agent_id: Optional[str] = "agent-windows-laptop"
    summary: str = ""
    evidence: Dict[str, Any] = Field(default_factory=dict)
    grouped_alert_ids: List[Any] = Field(default_factory=list)


class AnalystNoteRequest(BaseModel):
    note: str = Field(..., min_length=1)


class RemediationUpdateRequest(BaseModel):
    stage: str
    percent: int = Field(..., ge=0, le=100)
    note: str = ""


class GroupAlertsRequest(BaseModel):
    alert_ids: List[Any] = Field(default_factory=list)


def _hydrate_incident(r) -> Dict[str, Any]:
    item = dict(r)
    item["evidence"] = json.loads(item["evidence_json"]) if isinstance(item.get("evidence_json"), str) else (item.get("evidence_json") or {})
    item["grouped_alert_ids"] = json.loads(item.get("grouped_alert_ids_json") or "[]") if isinstance(item.get("grouped_alert_ids_json"), str) else []
    item["analyst_notes"] = json.loads(item.get("analyst_notes_json") or "[]") if isinstance(item.get("analyst_notes_json"), str) else []
    item["remediation_progress"] = json.loads(item.get("remediation_progress_json") or "{}") if isinstance(item.get("remediation_progress_json"), str) else {}
    return item


@router.get("")
def list_incidents():
    with connect() as db:
        rows = db.execute("SELECT * FROM incidents ORDER BY id DESC LIMIT 100").fetchall()
        return [_hydrate_incident(r) for r in rows]


@router.post("")
def create_incident(body: IncidentCreateRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    sev = body.severity.upper()
    if sev not in {"INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"}:
        sev = "MEDIUM"
    now = now_iso()
    inc_num = f"INC-{secrets.token_hex(4).upper()}"
    actor = current_user.get("username", "analyst")
    with connect() as db:
        cur = db.execute(
            """INSERT INTO incidents (
                   incident_number, title, severity, status, agent_id, summary,
                   evidence_json, grouped_alert_ids_json, analyst_notes_json, remediation_progress_json,
                   created_at, updated_at
               ) VALUES (?, ?, ?, 'OPEN', ?, ?, ?, ?, '[]', ?, ?, ?)""",
            (
                inc_num, body.title, sev, body.agent_id, body.summary or body.title,
                json.dumps(body.evidence), json.dumps(body.grouped_alert_ids),
                json.dumps({"stage": "OPEN", "percent": 0}), now, now
            )
        )
        inc_id = cur.lastrowid
        record_audit_entry(db, actor, "INCIDENT_CREATED", f"incident:{inc_id}", {"incident_number": inc_num, "severity": sev})
        row = db.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone()
        return _hydrate_incident(row)


@router.get("/{incident_id}")
def get_incident(incident_id: int):
    with connect() as db:
        row = db.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Incident not found")
        return _hydrate_incident(row)


@router.patch("/{incident_id}/status")
def update_incident_status(
    incident_id: int,
    body: Dict[str, str],
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    status_u = body.get("status", "").upper()
    if status_u not in {"OPEN", "INVESTIGATING", "CONTAINED", "RESOLVED", "CLOSED"}:
        raise HTTPException(status_code=400, detail="Invalid status. Must be OPEN, INVESTIGATING, CONTAINED, RESOLVED, or CLOSED")

    with connect() as db:
        now = now_iso()
        closed_at = now if status_u in {"CLOSED", "RESOLVED"} else None
        cur = db.execute("UPDATE incidents SET status=?, closed_at=COALESCE(?, closed_at), updated_at=? WHERE id=?", (status_u, closed_at, now, incident_id))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Incident not found")
        record_audit_entry(db, current_user.get("username", "analyst"), "INCIDENT_STATUS_CHANGE", f"incident:{incident_id}", {"new_status": status_u})
    return {"message": f"Incident {incident_id} status updated to {status_u}", "status": status_u}


@router.post("/{incident_id}/notes")
def add_analyst_note(incident_id: int, body: AnalystNoteRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    actor = current_user.get("username", "analyst")
    now = now_iso()
    with connect() as db:
        row = db.execute("SELECT analyst_notes_json FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Incident not found")
        notes = json.loads(row["analyst_notes_json"] or "[]")
        notes.append({"author": actor, "note": body.note.strip(), "timestamp": now})
        db.execute("UPDATE incidents SET analyst_notes_json = ?, updated_at = ? WHERE id = ?", (json.dumps(notes), now, incident_id))
        record_audit_entry(db, actor, "INCIDENT_NOTE_ADDED", f"incident:{incident_id}", {"note_count": len(notes)})
    return {"status": "ADDED", "incident_id": incident_id, "analyst_notes": notes}


@router.post("/{incident_id}/group-alerts")
def group_related_alerts(incident_id: int, body: GroupAlertsRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    now = now_iso()
    with connect() as db:
        row = db.execute("SELECT grouped_alert_ids_json FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Incident not found")
        existing = json.loads(row["grouped_alert_ids_json"] or "[]")
        merged = existing + [a for a in body.alert_ids if a not in existing]
        db.execute("UPDATE incidents SET grouped_alert_ids_json = ?, updated_at = ? WHERE id = ?", (json.dumps(merged), now, incident_id))
    return {"status": "UPDATED", "incident_id": incident_id, "grouped_alert_ids": merged}


@router.post("/{incident_id}/remediation")
def update_remediation_progress(incident_id: int, body: RemediationUpdateRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    now = now_iso()
    prog = {"stage": body.stage, "percent": body.percent, "note": body.note, "updated_by": current_user.get("username", "analyst"), "updated_at": now}
    with connect() as db:
        cur = db.execute("UPDATE incidents SET remediation_progress_json = ?, updated_at = ? WHERE id = ?", (json.dumps(prog), now, incident_id))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Incident not found")
    return {"status": "UPDATED", "incident_id": incident_id, "remediation_progress": prog}


@router.post("/{incident_id}/close")
def close_incident(incident_id: int, current_user: Dict[str, Any] = Depends(get_current_user)):
    now = now_iso()
    actor = current_user.get("username", "analyst")
    with connect() as db:
        cur = db.execute("UPDATE incidents SET status = 'CLOSED', closed_at = ?, updated_at = ? WHERE id = ?", (now, now, incident_id))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Incident not found")
        record_audit_entry(db, actor, "INCIDENT_CLOSED", f"incident:{incident_id}", {"closed_at": now})
    return {"status": "CLOSED", "incident_id": incident_id}


@router.post("/{incident_id}/reopen")
def reopen_incident(incident_id: int, current_user: Dict[str, Any] = Depends(get_current_user)):
    now = now_iso()
    actor = current_user.get("username", "analyst")
    with connect() as db:
        cur = db.execute("UPDATE incidents SET status = 'INVESTIGATING', reopened_count = COALESCE(reopened_count, 0) + 1, updated_at = ? WHERE id = ?", (now, incident_id))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Incident not found")
        record_audit_entry(db, actor, "INCIDENT_REOPENED", f"incident:{incident_id}", {"reopened_at": now})
    return {"status": "INVESTIGATING", "incident_id": incident_id}
