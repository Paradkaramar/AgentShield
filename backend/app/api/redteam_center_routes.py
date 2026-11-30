"""backend/app/api/redteam_center_routes.py
Stage 21 Autonomous Red Team Reconnaissance & Vulnerability Assessment REST API.
Enforces strict operator RBAC (rejecting autonomous AI agents with HTTP 403),
scope allowlists, Human-in-the-Loop approvals, and audit logging.
"""

from typing import Dict, Any, List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel, Field

from ..core.auth import get_current_user
from ..engines.redteam_tool_registry import get_tool_registry
from ..engines.redteam_scope_gateway import (
    create_scope,
    is_agent_actor,
    list_scopes,
)
from ..engines.redteam_findings_engine import list_findings
from ..services.redteam_orchestrator import (
    control_assessment,
    create_assessment,
    execute_assessment,
    get_assessment,
    list_assessments,
    parse_nl_assessment_request,
    start_assessment_background,
)
from ..services.redteam_report_service import (
    generate_report_data,
    render_report_html,
    render_report_pdf,
)


router = APIRouter(prefix="/api/redteam-center", tags=["Stage 21 Autonomous Red Team Assessment Center"])


def require_redteam_operator(current_user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
    if is_agent_actor(current_user):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Zero-Trust Violation: Autonomous AI agents cannot directly control Red Team assessments."
        )
    return current_user


class ScopeCreateRequest(BaseModel):
    name: str = Field(..., min_length=2)
    authorized_domains: List[str] = Field(default_factory=list)
    authorized_cidrs: List[str] = Field(default_factory=list)
    excluded_targets: List[str] = Field(default_factory=list)
    allow_private_ips: bool = False
    max_rps: int = Field(5, ge=1, le=50)
    max_concurrency: int = Field(2, ge=1, le=10)
    max_duration_seconds: int = Field(300, ge=10, le=3600)
    max_requests: int = Field(500, ge=10, le=5000)
    authorization_evidence: str = Field(..., min_length=5)
    valid_from: str
    valid_until: str


class AssessmentCreateRequest(BaseModel):
    scope_id: str
    target: Optional[str] = None
    task_prompt: str = ""
    mode: str = Field("FULL_ASSESSMENT", description="PASSIVE_ONLY, SERVICE_DISCOVERY, or FULL_ASSESSMENT")


class AssessmentControlRequest(BaseModel):
    action: str = Field(..., description="PAUSE, RESUME, or CANCEL")


@router.get("/tools")
def api_list_tools(current_user: Dict[str, Any] = Depends(require_redteam_operator)):
    return {"tools": get_tool_registry()}


@router.get("/scopes")
def api_list_scopes(current_user: Dict[str, Any] = Depends(require_redteam_operator)):
    return {"scopes": list_scopes()}


@router.post("/scopes", status_code=201)
def api_create_scope(req: ScopeCreateRequest, current_user: Dict[str, Any] = Depends(require_redteam_operator)):
    try:
        scope = create_scope(
            name=req.name,
            authorized_domains=req.authorized_domains,
            authorized_cidrs=req.authorized_cidrs,
            excluded_targets=req.excluded_targets,
            allow_private_ips=req.allow_private_ips,
            max_rps=req.max_rps,
            max_concurrency=req.max_concurrency,
            max_duration_seconds=req.max_duration_seconds,
            max_requests=req.max_requests,
            authorization_evidence=req.authorization_evidence,
            valid_from=req.valid_from,
            valid_until=req.valid_until,
            created_by=current_user.get("username", "operator"),
        )
        return {"status": "CREATED", "scope": scope}
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))


@router.get("/assessments")
def api_list_assessments(current_user: Dict[str, Any] = Depends(require_redteam_operator)):
    return {"assessments": list_assessments()}


@router.post("/assessments", status_code=201)
def api_create_assessment(req: AssessmentCreateRequest, current_user: Dict[str, Any] = Depends(require_redteam_operator)):
    target = req.target
    mode = req.mode
    if not target and req.task_prompt:
        parsed = parse_nl_assessment_request(req.task_prompt)
        target = parsed["target"]
        if parsed["mode"]:
            mode = parsed["mode"]
    if not target:
        raise HTTPException(status_code=400, detail="Target domain or IP could not be determined.")
    try:
        assess = create_assessment(
            target=target,
            scope_id=req.scope_id,
            created_by=current_user.get("username", "operator"),
            task_prompt=req.task_prompt,
            mode=mode,
        )
        return {"status": "CREATED", "assessment": assess}
    except PermissionError as pe:
        raise HTTPException(status_code=403, detail=str(pe))
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))


@router.post("/assessments/{assessment_id}/run")
def api_run_assessment(
    assessment_id: str,
    passive_only: bool = Query(default=False),
    background: bool = Query(default=True),
    current_user: Dict[str, Any] = Depends(require_redteam_operator),
):
    actor = current_user.get("username", "operator")
    if background:
        start_assessment_background(assessment_id, actor=actor)
        return {"status": "STARTED", "assessment_id": assessment_id}
    return execute_assessment(assessment_id, actor=actor, passive_only=passive_only)


@router.get("/assessments/{assessment_id}")
def api_get_assessment(assessment_id: str, current_user: Dict[str, Any] = Depends(require_redteam_operator)):
    assess = get_assessment(assessment_id)
    if not assess:
        raise HTTPException(status_code=404, detail="Assessment not found.")
    return assess


@router.post("/assessments/{assessment_id}/control")
def api_control_assessment(
    assessment_id: str,
    req: AssessmentControlRequest,
    current_user: Dict[str, Any] = Depends(require_redteam_operator),
):
    try:
        return control_assessment(assessment_id, req.action, actor=current_user.get("username", "operator"))
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))


@router.get("/assessments/{assessment_id}/findings")
def api_get_findings(
    assessment_id: str,
    severity: Optional[str] = Query(default=None),
    current_user: Dict[str, Any] = Depends(require_redteam_operator),
):
    return {"findings": list_findings(assessment_id, severity=severity)}


@router.get("/assessments/{assessment_id}/report")
def api_get_report(
    assessment_id: str,
    format: str = Query(default="json", description="json, html, or pdf"),
    current_user: Dict[str, Any] = Depends(require_redteam_operator),
):
    try:
        report = generate_report_data(assessment_id)
    except ValueError as ve:
        raise HTTPException(status_code=404, detail=str(ve))

    fmt = format.lower()
    if fmt == "html":
        return Response(content=render_report_html(report), media_type="text/html")
    if fmt == "pdf":
        return Response(
            content=render_report_pdf(report),
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="AgentShield-{assessment_id}-Report.pdf"'},
        )
    return report
