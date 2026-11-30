"""backend/app/api/productivity_routes.py
Stage 13 REST API Router for Personal Productivity & Workflow Automation:
- Calendar Integration (Google & Outlook OAuth 2.0, Events, Conflicts, Free Slots)
- Smart Reminders & Notification History (Timezone-aware, Recurring, Deduplicated)
- Task Management (Priorities, Deadlines, Progress, Confirm-Delete)
- Meeting Intelligence (Briefings, Notes, Action Items, Consent-gated Transcription)
- Email Productivity (Unread Digest, Natural Search, Approval-gated Follow-ups)
- Workflow Automation (Morning Briefing, Meeting Prep, Follow-Up, Cancellation)
"""

from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional
from fastapi import APIRouter, HTTPException, Depends, Query
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from ..core.auth import get_current_user
from ..services.calendar_service import (
    create_calendar_oauth_flow,
    exchange_calendar_oauth_code,
    get_calendar_accounts,
    disconnect_calendar_account,
    get_today_events,
    get_schedule_range,
    search_calendar_events,
    detect_scheduling_conflicts,
    suggest_available_slots,
    create_calendar_event,
    update_calendar_event,
    cancel_calendar_event
)
from ..services.productivity_service import (
    create_smart_reminder,
    list_smart_reminders,
    update_smart_reminder,
    evaluate_due_reminders,
    list_reminder_notifications,
    acknowledge_notification,
    create_task,
    update_task,
    delete_task,
    search_tasks,
    get_daily_task_summary,
    prepare_meeting_brief,
    save_meeting_notes,
    list_meeting_records,
    summarize_unread_emails,
    search_emails_natural_language,
    prepare_follow_up_email_approval
)
from ..services.workflow_automation import (
    run_productivity_workflow,
    cancel_productivity_workflow,
    list_productivity_workflows
)
from ..jarvis.personal_assistant import delete_reminder

router = APIRouter(prefix="/api/productivity", tags=["Productivity & Automation"])


# ==========================================
# Pydantic Schemas
# ==========================================

class CalendarOAuthCallbackRequest(BaseModel):
    code: str
    state: str


class CalendarEventCreateRequest(BaseModel):
    title: str
    start_time: str
    end_time: str
    description: str = ""
    location: str = ""
    attendees: List[str] = Field(default_factory=list)
    timezone: str = "Asia/Kolkata"
    provider: Optional[str] = None
    confirmed: bool = False


class CalendarEventUpdateRequest(BaseModel):
    title: Optional[str] = None
    start_time: Optional[str] = None
    end_time: Optional[str] = None
    description: Optional[str] = None
    location: Optional[str] = None
    confirmed: bool = False


class SmartReminderCreateRequest(BaseModel):
    title: str
    due_time: Optional[str] = None
    timezone: str = "Asia/Kolkata"
    recurrence_rule: str = "NONE"
    category: str = "general"
    remind_before_minutes: int = 0
    priority: str = "MEDIUM"


class SmartReminderUpdateRequest(BaseModel):
    title: Optional[str] = None
    due_time: Optional[str] = None
    recurrence_rule: Optional[str] = None
    priority: Optional[str] = None
    status: Optional[str] = None


class TaskCreateRequest(BaseModel):
    title: str
    priority: str = "MEDIUM"
    deadline: Optional[str] = None
    category: str = "general"
    description: str = ""


class TaskUpdateRequest(BaseModel):
    title: Optional[str] = None
    priority: Optional[str] = None
    deadline: Optional[str] = None
    category: Optional[str] = None
    progress_percent: Optional[int] = None
    completed: Optional[bool] = None
    description: Optional[str] = None


class MeetingPrepareRequest(BaseModel):
    event_id: Optional[str] = None
    title: Optional[str] = None


class MeetingNotesRequest(BaseModel):
    meeting_id: Optional[str] = None
    title: Optional[str] = None
    notes: str = ""
    participant_consent: bool = False
    transcription_enabled: bool = False


class FollowUpDraftRequest(BaseModel):
    recipient: str
    subject: str
    body: str
    account_email: Optional[str] = None


class WorkflowRunRequest(BaseModel):
    workflow_type: str
    params: Dict[str, Any] = Field(default_factory=dict)
    user_consent: bool = False
    trigger_type: str = "MANUAL"


# ==========================================
# 1. Calendar Endpoints
# ==========================================

@router.get("/calendar/accounts")
def api_get_calendar_accounts(current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    accounts = get_calendar_accounts(user_id)
    return {"count": len(accounts), "accounts": accounts}


@router.get("/calendar/auth/url")
def api_calendar_auth_url(
    provider: str = Query(default="google"),
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    user_id = current_user.get("username", "admin")
    try:
        return create_calendar_oauth_flow(user_id=user_id, provider=provider)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/calendar/oauth/callback")
async def api_calendar_oauth_callback(
    payload: CalendarOAuthCallbackRequest,
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    try:
        return await exchange_calendar_oauth_code(payload.code, payload.state)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/calendar/oauth/{provider}/callback", response_class=HTMLResponse)
async def api_calendar_oauth_callback_get(provider: str, code: str, state: str):
    try:
        res = await exchange_calendar_oauth_code(code, state)
        return f"<html><body><h3>{provider.capitalize()} Calendar Connected: {res.get('account_email')}</h3><p>You may close this tab and return to AgentShield.</p></body></html>"
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.delete("/calendar/accounts/{account_id}")
def api_disconnect_calendar(account_id: str, current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    if not disconnect_calendar_account(account_id, user_id):
        raise HTTPException(status_code=404, detail="Calendar account not found")
    return {"status": "DISCONNECTED", "account_id": account_id}


@router.get("/calendar/events")
def api_get_calendar_events(
    view: str = Query(default="today"),
    query: Optional[str] = Query(default=None),
    timezone: str = Query(default="Asia/Kolkata"),
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    user_id = current_user.get("username", "admin")
    if query:
        return search_calendar_events(user_id, query, tz_name=timezone)
    if view == "today":
        return get_today_events(user_id, tz_name=timezone)
    now = datetime.now(datetime.now().astimezone().tzinfo)
    days = 7 if view == "week" else 30
    end = (now + timedelta(days=days)).isoformat()
    start = (now - timedelta(days=1)).isoformat()
    return get_schedule_range(user_id, start, end, tz_name=timezone)


@router.post("/calendar/events")
def api_create_calendar_event(
    payload: CalendarEventCreateRequest,
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    user_id = current_user.get("username", "admin")
    return create_calendar_event(
        user_id=user_id,
        title=payload.title,
        start_time=payload.start_time,
        end_time=payload.end_time,
        description=payload.description,
        location=payload.location,
        attendees=payload.attendees,
        timezone_name=payload.timezone,
        provider=payload.provider,
        confirmed=payload.confirmed
    )


@router.patch("/calendar/events/{event_id}")
def api_update_calendar_event(
    event_id: str,
    payload: CalendarEventUpdateRequest,
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    user_id = current_user.get("username", "admin")
    return update_calendar_event(
        event_id=event_id,
        user_id=user_id,
        title=payload.title,
        start_time=payload.start_time,
        end_time=payload.end_time,
        description=payload.description,
        location=payload.location,
        confirmed=payload.confirmed
    )


@router.delete("/calendar/events/{event_id}")
def api_cancel_calendar_event(
    event_id: str,
    confirmed: bool = Query(default=False),
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    user_id = current_user.get("username", "admin")
    return cancel_calendar_event(event_id, user_id, confirmed=confirmed)


@router.get("/calendar/conflicts")
def api_check_calendar_conflicts(
    start_time: str = Query(...),
    end_time: str = Query(...),
    timezone: str = Query(default="Asia/Kolkata"),
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    user_id = current_user.get("username", "admin")
    conflicts = detect_scheduling_conflicts(user_id, start_time, end_time, tz_name=timezone)
    return {"has_conflicts": len(conflicts) > 0, "count": len(conflicts), "conflicts": conflicts}


@router.get("/calendar/free-slots")
def api_suggest_free_slots(
    date: str = Query(...),
    duration_minutes: int = Query(default=30, ge=15, le=240),
    timezone: str = Query(default="Asia/Kolkata"),
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    user_id = current_user.get("username", "admin")
    return suggest_available_slots(user_id, date, duration_minutes=duration_minutes, tz_name=timezone)


# ==========================================
# 2. Smart Reminders & Notifications Endpoints
# ==========================================

@router.get("/reminders")
def api_list_smart_reminders(
    include_completed: bool = Query(default=False),
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    user_id = current_user.get("username", "admin")
    rems = list_smart_reminders(user_id, include_completed=include_completed)
    return {"count": len(rems), "reminders": rems}


@router.post("/reminders")
def api_create_smart_reminder(
    payload: SmartReminderCreateRequest,
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    user_id = current_user.get("username", "admin")
    res = create_smart_reminder(
        user_id=user_id,
        title=payload.title,
        due_time=payload.due_time,
        timezone_name=payload.timezone,
        recurrence_rule=payload.recurrence_rule,
        category=payload.category,
        remind_before_minutes=payload.remind_before_minutes,
        priority=payload.priority
    )
    if "error" in res:
        raise HTTPException(status_code=400, detail=res["error"])
    return res


@router.patch("/reminders/{reminder_id}")
def api_update_smart_reminder(
    reminder_id: int,
    payload: SmartReminderUpdateRequest,
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    user_id = current_user.get("username", "admin")
    return update_smart_reminder(
        reminder_id=reminder_id,
        user_id=user_id,
        title=payload.title,
        due_time=payload.due_time,
        recurrence_rule=payload.recurrence_rule,
        priority=payload.priority,
        status=payload.status
    )


@router.delete("/reminders/{reminder_id}")
def api_delete_smart_reminder(reminder_id: int, current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    if not delete_reminder(reminder_id, user_id):
        raise HTTPException(status_code=404, detail="Reminder not found")
    return {"status": "DELETED", "id": reminder_id}


@router.post("/reminders/evaluate")
def api_evaluate_reminders(current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    return evaluate_due_reminders(user_id)


@router.get("/reminders/notifications")
def api_list_notifications(current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    notifs = list_reminder_notifications(user_id)
    return {"count": len(notifs), "notifications": notifs}


@router.post("/reminders/notifications/{notification_id}/ack")
def api_ack_notification(notification_id: int, current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    return acknowledge_notification(notification_id, user_id)


# ==========================================
# 3. Task Management Endpoints
# ==========================================

@router.get("/tasks")
def api_list_tasks(
    query: Optional[str] = Query(default=None),
    priority: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    include_completed: bool = Query(default=True),
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    user_id = current_user.get("username", "admin")
    tasks = search_tasks(user_id, query=query, priority=priority, category=category, include_completed=include_completed)
    return {"count": len(tasks), "tasks": tasks}


@router.post("/tasks")
def api_create_task(payload: TaskCreateRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    res = create_task(
        user_id=user_id,
        title=payload.title,
        priority=payload.priority,
        deadline=payload.deadline,
        category=payload.category,
        description=payload.description
    )
    if "error" in res:
        raise HTTPException(status_code=400, detail=res["error"])
    return res


@router.patch("/tasks/{task_id}")
def api_update_task(task_id: int, payload: TaskUpdateRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    return update_task(
        task_id=task_id,
        user_id=user_id,
        title=payload.title,
        priority=payload.priority,
        deadline=payload.deadline,
        category=payload.category,
        progress_percent=payload.progress_percent,
        completed=payload.completed,
        description=payload.description
    )


@router.delete("/tasks/{task_id}")
def api_delete_task(
    task_id: int,
    confirmed: bool = Query(default=False),
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    user_id = current_user.get("username", "admin")
    return delete_task(task_id, user_id, confirmed=confirmed)


@router.get("/tasks/summary")
def api_task_summary(current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    return get_daily_task_summary(user_id)


# ==========================================
# 4. Meeting Intelligence Endpoints
# ==========================================

@router.get("/meetings")
def api_list_meetings(current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    items = list_meeting_records(user_id)
    return {"count": len(items), "meetings": items}


@router.post("/meetings/prepare")
def api_prepare_meeting_brief(payload: MeetingPrepareRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    return prepare_meeting_brief(user_id, event_id=payload.event_id, title=payload.title)


@router.post("/meetings/notes")
def api_save_meeting_notes(payload: MeetingNotesRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    return save_meeting_notes(
        user_id=user_id,
        meeting_id=payload.meeting_id,
        title=payload.title,
        notes=payload.notes,
        participant_consent=payload.participant_consent,
        transcription_enabled=payload.transcription_enabled
    )


# ==========================================
# 5. Email Productivity Endpoints
# ==========================================

@router.get("/emails/summary")
def api_summarize_unread_emails(
    limit: int = Query(default=15, ge=1, le=50),
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    user_id = current_user.get("username", "admin")
    return summarize_unread_emails(user_id, limit=limit)


@router.get("/emails/search")
def api_search_emails_nl(
    query: str = Query(...),
    limit: int = Query(default=15, ge=1, le=50),
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    return search_emails_natural_language(query, limit=limit)


@router.post("/emails/follow-up-draft")
def api_prepare_follow_up_draft(payload: FollowUpDraftRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    return prepare_follow_up_email_approval(
        user_id=user_id,
        recipient=payload.recipient,
        subject=payload.subject,
        body=payload.body,
        account_email=payload.account_email
    )


# ==========================================
# 6. Workflow Automation Endpoints
# ==========================================

@router.get("/workflows")
def api_list_workflows(current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    items = list_productivity_workflows(user_id)
    return {"count": len(items), "workflows": items}


@router.post("/workflows/run")
def api_run_workflow(payload: WorkflowRunRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    return run_productivity_workflow(
        user_id=user_id,
        workflow_type=payload.workflow_type,
        params=payload.params,
        user_consent=payload.user_consent,
        trigger_type=payload.trigger_type
    )


@router.post("/workflows/{workflow_id}/cancel")
def api_cancel_workflow(workflow_id: str, current_user: Dict[str, Any] = Depends(get_current_user)):
    user_id = current_user.get("username", "admin")
    return cancel_productivity_workflow(workflow_id, user_id)


@router.post("/workflows/{workflow_id}/consent")
def api_consent_workflow(workflow_id: str, current_user: Dict[str, Any] = Depends(get_current_user)):
    """Grants explicit consent for a staged workflow and runs it."""
    user_id = current_user.get("username", "admin")
    items = [w for w in list_productivity_workflows(user_id, limit=50) if w["workflow_id"] == workflow_id]
    if not items:
        raise HTTPException(status_code=404, detail="Workflow not found")
    wf = items[0]
    return run_productivity_workflow(
        user_id=user_id,
        workflow_type=wf["workflow_type"],
        params=wf.get("trigger_config", {}),
        user_consent=True,
        trigger_type=wf.get("trigger_type", "MANUAL"),
        workflow_id_override=workflow_id
    )
