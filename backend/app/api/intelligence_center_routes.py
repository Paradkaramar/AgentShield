"""backend/app/api/intelligence_center_routes.py
Stage 25 AMOJA Proactive AI Intelligence & Personal Assistant REST API.
"""

from typing import Dict, Any, List, Optional
from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel

from ..core.auth import get_current_user
from ..services.intelligence_center_service import (
    evaluate_stage25_notifications,
    generate_context_aware_suggestions,
    generate_personalized_briefing,
    get_intelligence_center_dashboard,
    get_intelligence_preferences,
    save_intelligence_preferences,
)

router = APIRouter(prefix="/api/intelligence-center", tags=["Stage 25 AMOJA Intelligence Center"])


class IntelligencePrefsUpdate(BaseModel):
    briefing_time: Optional[str] = None
    interests: Optional[List[str]] = None
    notification_categories: Optional[Dict[str, bool]] = None
    preferred_language: Optional[str] = None
    spoken_briefing_enabled: Optional[bool] = None


class NotificationEvalRequest(BaseModel):
    category: str
    title: str
    message: str
    severity: str = "MEDIUM"


@router.get("/dashboard")
def api_intelligence_dashboard(
    language: Optional[str] = Query(default=None),
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    user_id = current_user.get("username", "admin")
    return get_intelligence_center_dashboard(user_id, language=language)


@router.get("/briefing")
def api_daily_briefing(
    language: Optional[str] = Query(default=None),
    include_audio: bool = Query(default=False),
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    user_id = current_user.get("username", "admin")
    return generate_personalized_briefing(user_id, language=language, include_audio=include_audio)


@router.get("/preferences")
def api_get_preferences(current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    return get_intelligence_preferences(user_id)


@router.post("/preferences")
def api_save_preferences(
    body: IntelligencePrefsUpdate,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    user_id = current_user.get("username", "admin")
    return save_intelligence_preferences(user_id, body.model_dump(exclude_none=True))


@router.get("/suggestions")
def api_get_suggestions(current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    return {"suggestions": generate_context_aware_suggestions(user_id)}


@router.post("/notifications/evaluate")
def api_evaluate_notification(
    body: NotificationEvalRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    user_id = current_user.get("username", "admin")
    return evaluate_stage25_notifications(user_id, body.category, body.title, body.message, body.severity)
