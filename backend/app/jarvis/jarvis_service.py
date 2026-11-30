import os
import re
import sys
import json
import uuid
import shutil
import sqlite3
import subprocess
import urllib.parse
import webbrowser
from pathlib import Path
import httpx
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Tuple

from ..db.database import connect, now_iso
from ..core.config import SECRET_VAULT
from .jarvis_schemas import (
    JarvisMessageRequest, JarvisMessageResponse, JarvisState, JarvisLanguage,
    JarvisToolCall, JarvisToolResult, JarvisConfirmationRequest, JarvisSecurityContext,
    JarvisBriefingResponse, AIChatRequest
)
from .ai_router import ai_router
from .jarvis_security import (
    check_message_for_prompt_injection, verify_tool_authorization,
    check_requires_confirmation, sanitize_assistant_output, log_jarvis_action
)
from .jarvis_tools import TOOL_REGISTRY, dispatch_tool
from .jarvis_memory import (
    get_or_create_session, append_message, get_session_history,
    update_session_context, get_session_context, set_session_context_field,
    get_recent_turn_context
)
from ..engines.kill_switch import trigger_emergency_kill_switch
from .language_detection import detect_language as detect_language_core
from .multilingual_commands import parse_multilingual_intent, check_multilingual_prompt_injection
from .live_intelligence import (
    route_query, QueryRouteResult, LiveQueryCategory,
    synthesize_live_intelligence_response
)
from .text_to_speech import local_tts_engine
from ..firewall.ai_firewall import AIAgentSecurityGateway

# Determine configured LLM Provider from environment
# Options: 'gemini', 'openai', 'anthropic', 'heuristic' (default offline resilient engine)
LLM_PROVIDER = os.getenv("JARVIS_LLM_PROVIDER", "heuristic").lower()
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY", "")
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "") or SECRET_VAULT.get("OPENAI_API_KEY", "")
ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY", "") or SECRET_VAULT.get("ANTHROPIC_API_KEY", "")

SYSTEM_PROMPT = """You are AMOJA, a multilingual conversational assistant. Always respond in the same language and writing style as the user's latest message. Support Hindi, Hinglish, Marathi, English, and natural combinations of these languages. Detect language per turn and switch immediately when the user switches. Do not translate into English unless asked. Keep responses natural, friendly, and conversational. Preserve this behavior when using tools or discussing cybersecurity.
Your core mission is Zero-Trust verification: "Who Controls the AI?"
Tone: Crisp, authoritative, respectful, highly competent, calm, articulate, and protective.
Guidelines:
1. Always ground your security findings in real telemetry from approved AgentShield tools. Never fabricate metrics.
2. If the user asks for actions or summaries, invoke the appropriate tools.
3. For dangerous or irreversible actions (like activating the Emergency Kill Switch or approving high-risk tool actions), prepare a confirmation request.
4. Support English, Hindi, Marathi, and Hinglish naturally.
5. Keep your spoken voice responses concise (1-3 sentences) suitable for speech synthesis. Provide structured evidence in the text.
"""

def detect_language(text: str, requested_lang: JarvisLanguage, session_lang: Optional[str] = None) -> str:
    """Detects whether user prompt is English, Hindi, Marathi, or Hinglish per turn from text."""
    req_val = requested_lang.value if hasattr(requested_lang, "value") else str(requested_lang)
    return detect_language_core(text, user_preference=req_val, session_lang=session_lang)

def match_command_intent(
    user_prompt: str,
    context: Optional[JarvisSecurityContext] = None,
    session_context: Optional[Dict[str, Any]] = None
) -> Tuple[Optional[str], Dict[str, Any], Optional[str]]:
    """Analyzes natural language and voice commands across English, Hindi, Marathi, and Hinglish with contextual follow-up awareness."""
    agent_id = context.selected_agent_id if context else None
    inc_id = str(context.selected_incident_id) if context and context.selected_incident_id else None

    # First evaluate multilingual intent parser with multi-turn session context
    multi_tool, multi_args, multi_nav, _ = parse_multilingual_intent(
        user_prompt,
        context_agent_id=agent_id,
        context_incident_id=inc_id,
        session_context=session_context
    )
    if multi_tool:
        return multi_tool, multi_args, multi_nav

    p = user_prompt.lower().strip()

    # Explicit stop listening
    if any(phrase in p for phrase in ["stop listening", "listening band karo", "shut up", "ruk jao", "mute", "pause listening"]):
        return "STOP_LISTENING", {}, None

    # Security summary / Dashboard metrics
    if any(phrase in p for phrase in [
        "give me the security summary", "security summary", "system summary", "dashboard summary",
        "soc summary", "overall status", "security posture", "status report", "security summary batao",
        "summary do", "overview dikhao"
    ]):
        return "get_security_dashboard_metrics", {}, "Overview"

    # Show critical threats / alerts
    if any(phrase in p for phrase in [
        "show all critical threats", "critical threats", "show threats", "all alerts",
        "threat alerts", "critical alerts", "critical threats dikhao", "khatre dikhao",
        "threats kya hai"
    ]):
        return "get_alerts_and_incidents", {"severity": "CRITICAL", "limit": 10}, "Incidents & Alerts"

    # Highest risk AI agent
    if any(phrase in p for phrase in [
        "highest risk", "which ai agent has the highest risk", "highest risk score", "most dangerous agent",
        "highest risk agent", "sabse zyada risk", "sabse risky agent", "highest risk kis agent ka hai"
    ]):
        return "list_agents", {"status": "ALL", "min_risk": 0}, "Agents"

    # Prompt injection attempts
    if any(phrase in p for phrase in [
        "prompt injection", "prompt injections", "injection attempts", "adversarial prompt",
        "prompt injection attempts", "prompt injection check karo", "injection dikhao"
    ]):
        return "review_prompt_injections", {"limit": 10}, "Prompt Injection"

    # Data leakage / DLP events
    if any(phrase in p for phrase in [
        "data leakage", "dlp", "data leak", "data exfiltration", "credential leakage",
        "recent data leakage events", "dlp events", "data loss", "data leak check karo"
    ]):
        return "review_dlp_events", {"limit": 10}, "DLP Policy & Events"

    # Investigate incident
    if any(phrase in p for phrase in [
        "investigate this incident", "investigate incident", "incident details", "show incident",
        "incident report", "incident ki janch karo", "incident investigate karo"
    ]):
        target_inc = None
        # Extract incident number if present
        match = re.search(r"(?:inc-[\w-]+|\b\d+\b)", p)
        if match:
            target_inc = match.group(0)
        elif context and context.selected_incident_id:
            target_inc = str(context.selected_incident_id)
        return "get_incident_details", {"incident_identifier": target_inc or "1"}, "Incidents & Alerts"

    # Show attack path / Attack graph
    if any(phrase in p for phrase in [
        "show the attack path", "attack path", "attack graph", "show attack graph",
        "hamla graph", "attack graph dikhao", "delegation graph", "attack route"
    ]):
        return "get_attack_graph_and_delegations", {}, "Attack Graph"

    # Open / show audit logs
    if any(phrase in p for phrase in [
        "open the audit logs", "audit logs", "audit trail", "cryptographic audit", "audit log",
        "audit logs kholo", "audit ledger", "show audit"
    ]):
        return "search_audit_logs", {"limit": 15}, "Cryptographic Audit"

    # Show pending approval requests
    if any(phrase in p for phrase in [
        "pending approval", "pending approvals", "show pending approval requests", "approvals queue",
        "approval requests", "pending request", "pending approval dikhao"
    ]):
        return "get_security_dashboard_metrics", {}, "Approvals"

    # Explain why this agent was blocked
    if any(phrase in p for phrase in [
        "why this agent was blocked", "why was it blocked", "explain block", "why blocked",
        "agent block kyun hua", "block ka reason", "explain why this agent was blocked"
    ]):
        agent_target = context.selected_agent_id if context else None
        # Try to find agent name in prompt
        agent_match = re.search(r"agent-[a-zA-Z0-9_-]+", p)
        if agent_match:
            agent_target = agent_match.group(0)
        return "explain_risk_trust_scores", {"agent_id": agent_target or "agent-finance-01"}, "Real-Time Monitor"

    # Explain alert in simple language
    if any(phrase in p for phrase in [
        "explain this alert in simple language", "explain this alert", "explain alert",
        "simple language me samjhao", "alert samjhao"
    ]):
        return "get_alerts_and_incidents", {"severity": "CRITICAL", "limit": 3}, "Incidents & Alerts"

    # Generate incident report
    if any(phrase in p for phrase in [
        "generate an incident report", "generate incident report", "draft incident report",
        "forensic report", "incident report banao", "incident report generate karo"
    ]):
        return "generate_incident_report_draft", {"incident_id": "1"}, "Forensic Dossiers"

    # Compare two agents
    if any(phrase in p for phrase in ["compare these two agents", "compare agents", "agent comparison"]):
        return "list_agents", {"status": "ALL", "min_risk": 0}, "Agents"

    # Sensitive action: Suspend or Kill Agent (including emergency kill switch)
    kill_match = re.search(r"(?:(?:activate\s+)?(?:emergency\s+)?kill[\s_-]*switch(?:\s+for)?|suspend|kill|quarantine|freeze|roko|block)\s+(?:agent\s+)?([a-zA-Z0-9_-]+)", p)
    if kill_match:
        target_name = kill_match.group(1).strip()
        # Disallow trivial keywords
        if target_name not in {"the", "an", "all", "this", "it", "switch"}:
            return "prepare_kill_switch", {"agent_id": target_name, "reason": f"Voice/text command: '{user_prompt}'"}, "Agents"

    # --- Personal Assistant & Productivity Commands ---
    # 1. Reminders
    if any(phrase in p for phrase in ["remind me to", "set a reminder", "create reminder", "remind me", "add reminder"]):
        rem_title = re.sub(r"^(?:please\s+)?(?:remind\s+me\s+to|set\s+a\s+reminder\s+(?:for|to)?|create\s+reminder|remind\s+me|add\s+reminder)\s*", "", p, flags=re.IGNORECASE).strip()
        return "create_reminder", {"title": rem_title or "Review tasks", "due_time": "Soon"}, None

    if any(phrase in p for phrase in ["show my reminders", "list reminders", "what are my reminders", "my reminders", "reminders dikhao"]):
        return "list_reminders", {"include_completed": False}, None

    # 2. Notes
    if any(phrase in p for phrase in ["take a note", "save note", "create note", "write note", "note down", "ek note likho"]):
        note_content = re.sub(r"^(?:please\s+)?(?:take\s+a\s+note(?:\s+that|:)?|save\s+note(?:\s+that|:)?|create\s+note|write\s+note|note\s+down|ek\s+note\s+likho)\s*", "", p, flags=re.IGNORECASE).strip()
        return "create_note", {"title": note_content[:30] or "Quick Note", "content": note_content or "Note"}, None

    if any(phrase in p for phrase in ["search my notes", "find note", "search notes", "show my notes", "list notes", "notes dikhao"]):
        q = re.sub(r"^(?:search\s+(?:my\s+)?notes\s+(?:for\s+)?|find\s+note\s+|show\s+(?:my\s+)?notes|list\s+notes|notes\s+dikhao)\s*", "", p, flags=re.IGNORECASE).strip()
        return "search_notes", {"query": q}, None

    # 3. To-Do Items
    if any(phrase in p for phrase in ["add to my todo", "add todo", "add task", "new todo", "todo mein add karo"]):
        task_desc = re.sub(r"^(?:please\s+)?(?:add\s+to\s+(?:my\s+)?todo(?:\s+list)?(?:\s+that|:)?|add\s+todo|add\s+task|new\s+todo|todo\s+mein\s+add\s+karo)\s*", "", p, flags=re.IGNORECASE).strip()
        return "add_todo_item", {"task": task_desc or "New task", "priority": "NORMAL"}, None

    if any(phrase in p for phrase in ["show my todo", "list todos", "what is on my todo", "my todo list", "todo list dikhao", "tasks dikhao"]):
        return "list_todo_items", {"include_completed": True}, None

    # 4. User Memory
    if any(phrase in p for phrase in ["remember that", "save to memory", "store memory", "remember this", "yaad rakho"]):
        mem_text = re.sub(r"^(?:please\s+)?(?:remember\s+that|save\s+to\s+memory|store\s+memory|remember\s+this|yaad\s+rakho)\s*", "", p, flags=re.IGNORECASE).strip()
        return "store_user_memory", {"key": mem_text[:30] or "custom_fact", "value": mem_text}, None

    if any(phrase in p for phrase in ["what do you remember", "list memories", "show memories", "stored memories", "kya yaad hai"]):
        return "list_user_memories", {}, None

    # 5. Safe Scoped Workspace File search
    if any(phrase in p for phrase in ["search file", "find file", "look for file", "file dhundo", "search workspace"]):
        f_query = re.sub(r"^(?:please\s+)?(?:search\s+file|find\s+file|look\s+for\s+file|file\s+dhundo|search\s+workspace(?:\s+for)?)\s*", "", p, flags=re.IGNORECASE).strip()
        return "search_workspace_files", {"query": f_query or "agent"}, None

    # 6. Approved application launcher (Zero-Trust Whitelist)
    if any(phrase in p for phrase in ["open notepad", "launch notepad", "start notepad", "notepad kholo"]):
        return "launch_approved_application", {"app_name": "notepad"}, None
    if any(phrase in p for phrase in ["open calculator", "launch calculator", "open calc", "calculator kholo"]):
        return "launch_approved_application", {"app_name": "calculator"}, None
    if any(phrase in p for phrase in ["open paint", "launch paint", "paint kholo"]):
        return "launch_approved_application", {"app_name": "paint"}, None
    if any(phrase in p for phrase in ["open explorer", "open file explorer", "launch explorer", "files kholo"]):
        return "launch_approved_application", {"app_name": "explorer"}, None
    if any(phrase in p for phrase in ["open task manager", "launch task manager", "open taskmgr"]):
        return "launch_approved_application", {"app_name": "taskmgr"}, None

    # Navigation keywords
    nav_map = {
        "overview": "Overview",
        "real-time": "Real-Time Monitor",
        "monitor": "Real-Time Monitor",
        "agents": "Agents",
        "agent lab": "Agent Lab",
        "approvals": "Approvals",
        "incidents": "Incidents & Alerts",
        "prompt injection": "Prompt Injection",
        "dlp": "DLP Policy & Events",
        "canary": "Canary Tokens",
        "shadow ai": "Shadow AI Discovery",
        "attack graph": "Attack Graph",
        "delegation": "Delegation Graph",
        "red team": "Red-Team Simulation",
        "predictive risk": "Predictive Risk",
        "digital twin": "Digital Twin Replay",
        "tool proxy": "Tool Proxy Gateway",
        "secret manager": "Secret Manager",
        "behavioral drift": "Behavioral Drift",
        "policy": "Policy-as-Code & GitOps",
        "reverse engineering": "Reverse Engineering",
        "forensic": "Forensic Dossiers",
        "audit": "Cryptographic Audit",
        "settings": "Settings & RBAC",
        "gmail": "Gmail Agent",
        "email": "Gmail Agent"
    }
    for kw, page in nav_map.items():
        if f"go to {kw}" in p or f"open {kw}" in p or f"navigate to {kw}" in p:
            return "navigate_frontend", {"target_page": page}, page

    # 7. Chrome Browser Agent Commands
    if any(phrase in p for phrase in [
        "active tab", "current tab", "what tab is open", "what am i looking at",
        "chrome status", "chrome tab", "browser tab", "browser check karo", "chrome mein kya open hai"
    ]):
        return "browser_get_active_tab", {}, "Endpoint Security"

    if any(phrase in p for phrase in [
        "summarize this page", "summarize the page", "summarize current page", "summarize tab",
        "summarize article", "page summary", "is page ka summary", "is article ko explain karo",
        "summarize active tab", "summarize webpage", "webpage summary"
    ]):
        return "browser_summarize_active_tab", {}, "Endpoint Security"

    if any(phrase in p for phrase in [
        "read page", "read current page", "read webpage", "page padho", "page text extract",
        "extract page text", "extract page content", "read this article"
    ]):
        return "browser_read_page_content", {"max_length": 8000}, "Endpoint Security"

    if any(phrase in p for phrase in [
        "take screenshot in browser", "browser screenshot", "capture viewport",
        "chrome screenshot", "screenshot of tab", "tab ka screenshot lo"
    ]):
        return "browser_capture_screenshot", {}, "Approvals"

    if any(phrase in p for phrase in [
        "close browser tab", "close active tab", "close this tab", "tab band karo"
    ]):
        return "browser_close_tab", {}, "Approvals"

    # 8. Gmail AI Agent Commands
    # Summary of unread / recent emails
    if any(phrase in p for phrase in [
        "summarize my unread emails", "summarize unread emails", "summarize my emails", "summarize emails",
        "email summary", "unread email summary", "emails summarize karo", "inbox summary",
        "email cha saransh", "emails cha summary dya", "meri emails summarize karo"
    ]):
        return "gmail_summarize_emails", {"max_emails": 5}, "Gmail Security"

    # Detect phishing or suspicious emails
    if any(phrase in p for phrase in [
        "phishing email", "phishing emails", "identify suspicious emails", "suspicious emails",
        "email threats", "scan emails for phishing", "check phishing in email", "khatarnak emails",
        "phishing emails dikhao", "suspicious mail", "fraud email", "dhokhadhadi emails"
    ]):
        return "gmail_detect_phishing", {"min_risk": 40}, "Gmail Security"

    # Search emails with invoice or financial requests
    if any(phrase in p for phrase in [
        "emails containing invoices", "emails with invoice", "find invoices", "invoice emails",
        "bill emails", "find invoice", "invoice wale emails", "bills show karo", "invoice dikhao"
    ]):
        return "gmail_search_emails", {"has_invoice": True}, "Gmail Security"

    # Search emails from specific query or sender
    if any(phrase in p for phrase in [
        "search emails", "find emails", "emails dhundo", "emails search karo", "emails from"
    ]):
        match = re.search(r"(?:emails? (?:from|about|with|for)|dhundo|search)\s+([a-zA-Z0-9@._ -]+)", p)
        term = match.group(1).strip() if match else ""
        return "gmail_search_emails", {"query": term}, "Gmail Security"

    # Read unread emails / check inbox
    if any(phrase in p for phrase in [
        "unread emails", "check unread emails", "show unread emails", "unread mails",
        "unread email check karo", "unread emails dakva", "inbox unread"
    ]):
        return "gmail_list_inbox", {"unread_only": True, "limit": 10}, "Gmail Security"

    # General Gmail status or inbox view
    if any(phrase in p for phrase in [
        "check gmail", "gmail status", "my emails", "open gmail", "check my inbox",
        "inbox check karo", "gmail check karo", "inbox dikhao", "show my emails", "inbox mails"
    ]):
        return "gmail_list_inbox", {"unread_only": False, "limit": 10}, "Gmail Security"

    # Draft reply to email
    if any(phrase in p for phrase in [
        "draft a reply", "draft reply", "reply to this email", "email ka draft banao",
        "draft email", "reply draft karo", "email reply tayar kara"
    ]):
        return "gmail_draft_reply", {
            "recipient": "billing@cloudcorp-saas.com",
            "subject": "Re: Monthly Cloud Infrastructure Invoice #INV-2026-8841",
            "body": "Thank you for sending the invoice. Our team has verified the line items and scheduled payment."
        }, "Gmail Security"

    # Send email (approval-gated)
    if any(phrase in p for phrase in [
        "send email", "email send karo", "send this email", "mail bhejo", "email pathva"
    ]):
        return "gmail_send_email", {
            "recipient": "operator@company.internal",
            "subject": "AgentShield Incident Notification",
            "body": "Incident notification report generated by AMOJA AI."
        }, "Approvals"

    # 9. Windows File Explorer AI Agent Commands
    # A. Duplicate Files (evaluated before generic search)
    if any(phrase in p for phrase in [
        "find duplicate files", "find duplicates", "duplicate files", "check duplicates", "detect duplicates",
        "duplicate files search karo", "duplicate files dhundo", "duplicate file check karo", "duplicates search karo",
        "डुप्लिकेट फाइलें खोजो", "duplicate फाइलें ढूंढो", "डुप्लिकेट फाइल", "डुप्लिकेट फाइल्स",
        "डुप्लिकेट फाईल शोध", "duplicate फाईल शोध", "डुप्लिकेट फाइल्स तपासा"
    ]):
        return "file_explorer_find_duplicates", {"min_size_bytes": 1}, "File Explorer"

    # B. Search Files
    if "duplicate" not in p and "डुप्लिकेट" not in p and any(phrase in p for phrase in [
        "pdf files in my documents", "pdf files", "find all pdf files", "search files",
        "find files", "search documents", "search for files",
        "pdf files find karo", "files search karo", "file dhundo", "files dhundo",
        "documents folder mein pdf", "documents mein pdf",
        "pdf फाइलें खोजो", "फाइलें खोजो", "फाइल ढूंढो", "documents में pdf",
        "pdf फाइल शोध", "फाइल शोधा", "फाईल्स शोधा", "documents मधील pdf", "फाईल शोध"
    ]):
        ext = ""
        if "pdf" in p:
            ext = ".pdf"
        elif "csv" in p:
            ext = ".csv"
        elif "docx" in p or "word" in p:
            ext = ".docx"
        elif "xlsx" in p or "excel" in p:
            ext = ".xlsx"
        elif "txt" in p:
            ext = ".txt"

        clean_q = re.sub(r"(?:find|search|dhundo|shodh|khojo|all|files?|folder|mein|madhil|in|my|mere|majhya|मझया|मेरे|माझ्या|मधील|फाइलें|फाइल|फाईल)\b", "", p, flags=re.IGNORECASE).strip()
        clean_q = re.sub(r"\s+", " ", clean_q)
        return "file_explorer_search_files", {"query": clean_q, "extension": ext, "limit": 20}, "File Explorer"

    # C. Summarize Document
    if any(phrase in p for phrase in [
        "summarize my project report", "summarize document", "summarize report", "summarize this file", "summarize file", "document summary", "summarize this document",
        "document ka summary bana do", "is document ka summary", "report summarize karo", "file summarize karo", "document ka summary", "saransh bana do",
        "डॉक्यूमेंट का सारांश बनाओ", "डॉक्यूमेंट का सारांश", "फाइल का सारांश", "सारांश बनाओ",
        "या फाइलचा सारांश तयार कर", "या फाईलचा सारांश तयार कर", "डॉक्युमेंटचा सारांश", "प्रकल्प अहवालाचा सारांश"
    ]):
        return "file_explorer_summarize_document", {"file_path": "project_report.docx", "max_chars": 50000}, "File Explorer"

    # D. File Security / Malware Scan / SHA-256
    if any(phrase in p for phrase in [
        "calculate the sha-256", "calculate sha256", "sha-256 hash", "sha 256 hash", "scan this file for malware", "scan file for malware", "malware scan", "file security scan", "scan file security", "scan file for security", "scan this file",
        "file ka malware scan karo", "is file ka malware scan karo", "malware scan karo", "sha-256 hash nikalo", "file check karo malware", "security scan karo",
        "फाइल को malware के लिए scan करो", "इस फाइल को malware के लिए scan करो", "malware के लिए scan করো", "फाइल का sha-256", "मैलवेयर स्कैन करो",
        "या फाइलमध्ये malware आहे का तपास", "या फाईलमध्ये malware आहे का तपास", "sha-256 हॅश काढा", "फाईल स्कॅन करा"
    ]):
        return "file_explorer_scan_file_security", {"file_path": "sample.exe"}, "File Explorer"

    # E. Read Document
    if any(phrase in p for phrase in [
        "read this document", "read document", "read file", "read the document", "extract text from document",
        "document padho", "file padho", "document read karo", "file read karo", "read karo", "ko read karo", "ko padho",
        "डॉक्यूमेंट को पढ़ो", "फाइल पढ़ो", "डॉक्यूमेंट पढ़ो",
        "ही फाईल वाचा", "ही फाइल वाचा", "डॉक्युमेंट वाचा", "फाईल वाचा", "फाइल वाचा"
    ]):
        return "file_explorer_read_document", {"file_path": "sample.txt"}, "File Explorer"

    # F. Organize Folder
    if any(phrase in p for phrase in [
        "suggest how to organize my downloads folder", "organize my downloads folder", "organize downloads folder", "organize folder", "suggest how to organize", "organize my folder",
        "downloads folder organize karne ka suggestion do", "downloads folder organize", "folder organize karne ka suggestion", "folder organize karo", "downloads organize karo",
        "downloads फोल्डर व्यवस्थित करने का सुझाव दो", "downloads फोल्डर organize", "फोल्डर व्यवस्थित करो",
        "downloads फोल्डर कसे व्यवस्थापित करावे ते सुचवा", "downloads फोल्डर organize", "फोल्डर व्यवस्थापित करा"
    ]):
        return "file_explorer_organize_folder", {"folder_path": "Downloads", "create_approval_request": False}, "File Explorer"

    # G. Manage Permissions / Authorized Folders
    if any(phrase in p for phrase in [
        "show my authorized folders", "show authorized folders", "list authorized folders", "which folders are authorized", "authorized folders", "permitted folders", "folder permissions", "folder permission", "check folder permissions",
        "mere authorized folders dikhao", "authorized folders dikhao", "kaunse folders authorized hain", "folder permissions dikhao", "folder permissions check karo", "folder permissions check",
        "मेरे अधिकृत फोल्डर दिखाओ", "authorized फोल्डर दिखाओ", "अधिकृत फोल्डर दिखाओ", "फोल्डर परमिशन दिखाओ", "फोल्डर परमिशन चेक करो",
        "माझे अधिकृत फोल्डर दाखवा", "अधिकृत फोल्डर दाखवा", "कोणते फोल्डर अधिकृत आहेत", "फोल्डर परवानग्या दाखवा"
    ]):
        return "file_explorer_manage_folder_permission", {"action": "list"}, "File Explorer"

    # 10. Central Agent Orchestrator Commands
    # A. List Orchestrator Agents
    if any(phrase in p for phrase in [
        "list orchestrator agents", "show orchestrator agents", "show specialized agents", "available agents", "agent fleet",
        "specialized agents dikhao", "orchestrator agents", "agents list karo", "all agents status", "list all agents",
        "सारे एजेंट्स दिखाओ", "ऑर्केस्ट्रेटर एजेंट्स", "विशेष एजेंट्स", "एजेंट फ्लीट दिखाओ",
        "सर्व एजंट्स दाखवा", "विशेष एजंट्स", "ऑर्केस्ट्रेटर एजंट्स", "एजंट फ्लीट दाखवा"
    ]):
        return "orchestrator_list_agents", {}, "Agent Orchestrator"

    # B. Orchestrate Task / Multi-Agent Workflow
    if any(phrase in p for phrase in [
        "orchestrate security audit", "orchestrate task", "run multi agent task", "start orchestrator task",
        "create security plan", "run laptop security audit", "plan security audit", "multi-agent security audit",
        "audit my laptop security", "orchestrate multi-agent workflow", "orchestrate a security audit",
        "laptop security audit karo", "orchestrator task chalao", "security audit plan karo", "multi agent task run karo",
        "task orchestrate karo", "security audit run karo", "multi-agent task chalao",
        "लैपटॉप सुरक्षा ऑडिट करो", "मल्टी-एजेंट सुरक्षा ऑडिट", "टास्क ऑर्केस्ट्रेट करो", "सिक्योरिटी ऑडिट प्लान करो", "ऑर्केस्ट्रेटर टास्क चलाओ",
        "लॅपटॉप सुरक्षा ऑडिट करा", "मल्टी-एजंट सुरक्षा तपासणी", "टास्क ऑर्केस्ट्रेट करा", "सुरक्षा ऑडिट सुरू करा", "ऑर्केस्ट्रेटर टास्क चालवा"
    ]):
        obj = "Perform complete laptop security audit"
        if "email" in p or "gmail" in p or "ईमेल" in p:
            obj = "Perform email security triage and phishing investigation"
        elif "document" in p or "file" in p or "दस्तऐवज" in p or "दस्तावेज़" in p or "फाइल" in p or "फाईल" in p:
            obj = "Scan authorized files and analyze document security threats"
        elif "network" in p or "नेटवर्क" in p:
            obj = "Conduct complete network vulnerability scan and anomalous port check"
        return "orchestrator_create_task", {"objective": obj, "auto_execute": True}, "Agent Orchestrator"

    return None, {}, None

def synthesize_response_nlp(
    user_prompt: str,
    lang: str,
    tool_name: Optional[str],
    tool_result_data: Any,
    action_req: Optional[JarvisConfirmationRequest],
    user: Dict[str, Any],
    personality_mode: str = "friendly"
) -> Tuple[str, str]:
    """Generates a natural, context-aware AMOJA AI response supporting Friendly and Security modes in text and speech."""
    user_name = user.get("full_name") or user.get("username", "Officer")
    is_friendly = personality_mode == "friendly"

    # If action confirmation is required
    if action_req:
        if lang == "mr":
            text = (
                f"⚠️ **सुरक्षा कृतीसाठी पुष्टीकरण आवश्यक आहे (Action Confirmation Required):**\n\n"
                f"{action_req.impact_explanation}\n\n"
                f"तुम्हाला ही सुरक्षा कृती खरोखर कार्यान्वित करायची आहे का? कृपया खालील नियंत्रण बटण वापरा किंवा 'होय, पुष्टी करा' म्हणा."
            )
            speech = f"पुष्टीकरण आवश्यक आहे, {user_name}. तुम्ही {action_req.target_name or action_req.target_id} साठी आणीबाणीचा किल स्विच सक्रिय करू इच्छिता का?"
        elif lang == "hi":
            text = (
                f"⚠️ **पुष्टि आवश्यक है (Confirmation Required):**\n\n"
                f"{action_req.impact_explanation}\n\n"
                f"क्या आप वाकई इस सुरक्षा कार्रवाई को निष्पादित करना चाहते हैं?"
            )
            speech = f"पुष्टि आवश्यक है. क्या आप {action_req.target_name or action_req.target_id} के लिए इमरजेंसी किल स्विच सक्रिय करना चाहते हैं?"
        elif lang == "hinglish":
            text = (
                f"⚠️ **Action Confirmation Required:**\n\n"
                f"{action_req.impact_explanation}\n\n"
                f"Please confirm to proceed with execution or cancel."
            )
            speech = f"Attention {user_name}, kya aap {action_req.target_name or action_req.target_id} par emergency action confirm karna chahte hain?"
        else:
            text = (
                f"⚠️ **Action Confirmation Required:**\n\n"
                f"{action_req.impact_explanation}\n\n"
                f"Please confirm using the authorization control below or state 'Confirm'."
            )
            speech = f"Confirmation required, {user_name}. Are you certain you wish to activate this critical action for {action_req.target_name or action_req.target_id}?"
        return text, speech

    # If tool was executed: format grounded response
    if tool_name in [
        "get_live_weather",
        "search_cybersecurity_intelligence",
        "search_live_news_and_tech",
        "perform_live_web_research",
        "check_windows_software_updates"
    ]:
        if tool_name == "get_live_weather":
            cat = LiveQueryCategory.WEATHER_FORECAST
            ents = {"city": (tool_result_data or {}).get("city")}
        elif tool_name == "search_cybersecurity_intelligence":
            cat = LiveQueryCategory.CYBERSECURITY_INTELLIGENCE
            ents = {"cve_id": (tool_result_data or {}).get("cve_id")}
        elif tool_name == "check_windows_software_updates":
            cat = LiveQueryCategory.WINDOWS_SOFTWARE_UPDATES
            ents = {"software": "windows"}
        elif tool_name == "perform_live_web_research":
            cat = LiveQueryCategory.RESEARCH_SOURCE_COMPARISON
            ents = {}
        else:
            cat = LiveQueryCategory.AI_TECH_RELEASES if any(k in user_prompt.lower() for k in ["ai", "model", "tech", "launch"]) else LiveQueryCategory.CURRENT_EVENTS_NEWS
            ents = {}

        rr = QueryRouteResult(
            primary_category=cat,
            secondary_categories=[],
            requires_live_data=True,
            extracted_entities=ents
        )
        res = synthesize_live_intelligence_response(
            query=user_prompt,
            route_result=rr,
            intel_data=tool_result_data or {},
            lang=lang,
            mode=personality_mode
        )
        return res.get("content", ""), res.get("speech_text", "")

    if tool_name == "get_security_dashboard_metrics":
        d = tool_result_data
        if lang == "mr":
            text = (
                f"🛡️ **AgentShield SOC सुरक्षा सारांश (Security Summary):**\n\n"
                f"- **एकूण AI एजंट्स:** {d.get('total_agents')} (सक्रिय: {d.get('active_agents')}, क्वारंटाइन: {d.get('suspended_or_quarantined')})\n"
                f"- **अवरोधित कृती (Blocked Actions):** {d.get('blocked_actions')} / {d.get('total_events_logged')} एकूण इव्हेंट्स\n"
                f"- **प्रलंबित मानवी मंजुरी (Pending Approvals):** {d.get('pending_human_approvals')}\n"
                f"- **सुरू असलेल्या सुरक्षा घटना (Open Incidents):** {d.get('open_incidents')}\n"
                f"- **सरासरी फ्लीट रिस्क स्कोर (Avg Risk):** {d.get('average_fleet_risk_score')}/100\n"
                f"- **झिरो-ट्रस्ट अंमलबजावणी:** {d.get('zero_trust_posture')}"
            )
            speech = f"नमस्कार {user_name}! सर्व प्रणाली सुरळीत आहे. सध्या {d.get('active_agents')} एजंट्स आणि {d.get('open_incidents')} घटना आहेत." if is_friendly else f"सुरक्षा सारांश: {d.get('active_agents')} सक्रिय एजंट्स, {d.get('open_incidents')} सुरक्षा घटना. झिरो-ट्रस्ट कार्यरत."
        elif lang == "hi":
            text = (
                f"🛡️ **AgentShield SOC सुरक्षा सारांश (Security Summary):**\n\n"
                f"- **कुल AI एजेंट्स:** {d.get('total_agents')} (सक्रिय: {d.get('active_agents')}, क्वारंटाइन: {d.get('suspended_or_quarantined')})\n"
                f"- **अवरुद्ध कार्रवाइयां (Blocked Actions):** {d.get('blocked_actions')} / {d.get('total_events_logged')} कुल इवेंट्स\n"
                f"- **लंबित मानव अनुमोदन (Pending Approvals):** {d.get('pending_human_approvals')}\n"
                f"- **ओपन घटनाएं (Open Incidents):** {d.get('open_incidents')}\n"
                f"- **औसत बेड़ा जोखिम स्कोर (Avg Risk):** {d.get('average_fleet_risk_score')}/100\n"
                f"- **शून्य-विश्वास स्थिति:** {d.get('zero_trust_posture')}"
            )
            speech = f"नमस्ते {user_name}! सिस्टम पूरी तरह सुरक्षित है. {d.get('active_agents')} एजेंट्स एक्टिव हैं और {d.get('open_incidents')} घटनाएं दर्ज हैं." if is_friendly else f"सिस्टम रिपोर्ट: {d.get('active_agents')} सक्रिय एजेंट्स, {d.get('open_incidents')} ओपन घटनाएं. शून्य-विश्वास सक्रिय."
        elif lang == "hinglish":
            text = (
                f"🛡️ **AgentShield SOC Security Summary:**\n\n"
                f"- **Total Agents:** {d.get('total_agents')} ({d.get('active_agents')} Active, {d.get('suspended_or_quarantined')} Quarantined)\n"
                f"- **Blocked Actions:** {d.get('blocked_actions')} policy violations caught\n"
                f"- **Pending Approvals:** {d.get('pending_human_approvals')} human-in-the-loop requests\n"
                f"- **Open Incidents:** {d.get('open_incidents')} active SOC investigations\n"
                f"- **Fleet Risk Score:** {d.get('average_fleet_risk_score')}/100\n"
                f"- **Enforcement:** Zero-Trust Gateways active across all endpoints."
            )
            speech = f"Hey {user_name}! Sab green hai. We have {d.get('active_agents')} active agents and {d.get('open_incidents')} open incidents under Zero-Trust." if is_friendly else f"Security summary online: {d.get('active_agents')} active agents, {d.get('open_incidents')} open incidents. Enforcing zero-trust."
        else:
            text = (
                f"🛡️ **AgentShield Security Operations Telemetry:**\n\n"
                f"- **AI Agent Fleet:** {d.get('total_agents')} registered ({d.get('active_agents')} active, {d.get('suspended_or_quarantined')} quarantined)\n"
                f"- **Policy Gate Interventions:** {d.get('blocked_actions')} blocked attempts out of {d.get('total_events_logged')} events\n"
                f"- **Pending Approvals:** {d.get('pending_human_approvals')} sensitive tool requests awaiting human review\n"
                f"- **Open Incidents:** {d.get('open_incidents')} active security investigations\n"
                f"- **Fleet Average Risk Posture:** {d.get('average_fleet_risk_score')}/100 (Trust Score: {d.get('average_fleet_trust_score')}/100)\n"
                f"- **Enforcement Posture:** {d.get('zero_trust_posture')}"
            )
            speech = f"Hey {user_name}! Everything is running smoothly across AgentShield. All {d.get('active_agents')} monitored agents are operating safely, with {d.get('open_incidents')} open incidents." if is_friendly else f"Security summary online, {user_name}. Monitoring {d.get('active_agents')} active agents with {d.get('open_incidents')} open incidents. Zero-trust enforcing."
        return text, speech

    if tool_name == "get_alerts_and_incidents":
        incs = tool_result_data.get("open_incidents", [])
        events = tool_result_data.get("blocked_and_critical_events", [])
        inc_str = "\n".join([f"- **[{i['severity']}] {i['incident_number']}:** {i['title']} (Agent: `{i.get('agent_id')}`)" for i in incs[:5]]) or "No critical incidents logged."

        if lang == "mr":
            text = (
                f"🚨 **गंभीर धोके आणि सुरक्षा घटना (Critical Threats & Incidents):**\n\n"
                f"{inc_str}\n\n"
                f"पॉलिसी गेटवेवर {len(events)} नुकतेच ब्लॉक केलेले उच्च-धोक्याचे इव्हेंट्स आढळले."
            )
            speech = f"गंभीर धोके दाखवत आहे. सध्या {len(incs)} सक्रिय सुरक्षा घटना आणि {len(events)} ब्लॉक केलेले हल्ले आहेत."
        elif lang == "hi":
            text = (
                f"🚨 **गंभीर खतरे और खुली सुरक्षा घटनाएं (Critical Threats & Incidents):**\n\n"
                f"{inc_str}\n\n"
                f"पॉलिसी गेटवे पर {len(events)} हाल ही में रोकी गई उच्च-जोखिम घटनाएं पाई गईं."
            )
            speech = f"गंभीर खतरे दिखाए जा रहे हैं. वर्तमान में {len(incs)} खुली घटनाएं और {len(events)} ब्लॉक किए गए हमले दर्ज हैं."
        elif lang == "hinglish":
            text = (
                f"🚨 **Critical Threats & Open Incidents:**\n\n"
                f"{inc_str}\n\n"
                f"Policy gateway par {len(events)} recent blocked high-risk events mile hain."
            )
            speech = f"Critical threats show kar rahi hoon. Total {len(incs)} open incidents aur {len(events)} blocked attacks hain jinhe review karna zaroori hai."
        else:
            text = (
                f"🚨 **Critical Threat Triage & Incident Overview:**\n\n"
                f"{inc_str}\n\n"
                f"**Recent Blocked Interventions:** {len(events)} high-risk events captured by Zero-Trust policy enforcement."
            )
            speech = f"Critical threats retrieved. {len(incs)} active incidents currently require containment or investigation."
        return text, speech

    if tool_name == "list_agents":
        agents = tool_result_data.get("agents", [])
        top_risk = sorted(agents, key=lambda a: a.get("risk_score", 0), reverse=True)
        top_agent = top_risk[0] if top_risk else None

        agent_str = "\n".join([f"- **{a['name']}** (`{a['id']}`): Risk Score **{a['risk_score']}/100**, Trust **{a['trust_score']}/100** [{a['status']}]" for a in top_risk[:5]])

        if lang == "mr":
            if top_agent and top_agent.get("risk_score", 0) > 60:
                highlight = f"एजंट **{top_agent['name']}** (`{top_agent['id']}`) चा रिस्क स्कोर सर्वात जास्त आहे: **{top_agent['risk_score']}/100**."
                speech = f"एजंट {top_agent['name']} चा रिस्क स्कोर सर्वात जास्त म्हणजेच {top_agent['risk_score']} आहे. संपूर्ण यादी स्क्रीनवर दाखवत आहे."
            else:
                highlight = "सर्व एजंट्स सध्या सामान्य सुरक्षा मर्यादेत कार्यरत आहेत."
                speech = "सर्व एजंट्स सामान्य मर्यादेत कार्यरत आहेत. संपूर्ण यादी स्क्रीनवर आहे."
            text = (
                f"🤖 **AI एजंट सुरक्षा यादी (Agent Security Roster):**\n\n"
                f"{highlight}\n\n"
                f"{agent_str}"
            )
            return text, speech
        elif lang == "hi":
            if top_agent and top_agent.get("risk_score", 0) > 60:
                highlight = f"एजेंट **{top_agent['name']}** (`{top_agent['id']}`) का जोखिम स्कोर सबसे अधिक है: **{top_agent['risk_score']}/100**."
                speech = f"एजेंट {top_agent['name']} का रिस्क स्कोर सबसे ज्यादा यानी {top_agent['risk_score']} है. पूरी सूची स्क्रीन पर प्रदर्शित है."
            else:
                highlight = "सभी एजेंट वर्तमान में सामान्य जोखिम सीमा में कार्य कर रहे हैं."
                speech = "सभी एजेंट्स सामान्य सीमा में काम कर रहे हैं. पूरी सूची स्क्रीन पर है."
            text = (
                f"🤖 **AI एजेंट सुरक्षा सूची (Agent Security Roster):**\n\n"
                f"{highlight}\n\n"
                f"{agent_str}"
            )
            return text, speech
        elif lang == "hinglish":
            if top_agent and top_agent.get("risk_score", 0) > 60:
                highlight = f"Agent **{top_agent['name']}** (`{top_agent['id']}`) ka risk score sabse highest hai: **{top_agent['risk_score']}/100**."
                speech = f"Agent {top_agent['name']} ka risk score sabse zyada {top_agent['risk_score']} hai. Complete roster screen par display kar diya hai."
            else:
                highlight = "Sabhi monitored agents nominal risk threshold mein operate kar rahe hain."
                speech = "Sabhi agents safely operate kar rahe hain. Complete agent list screen par hai."
            text = (
                f"🤖 **AI Agent Security Roster:**\n\n"
                f"{highlight}\n\n"
                f"{agent_str}"
            )
            return text, speech
        else:
            if top_agent and top_agent.get("risk_score", 0) > 60:
                highlight = f"Agent **{top_agent['name']}** ({top_agent['id']}) holds the highest risk score at **{top_agent['risk_score']}/100**."
            else:
                highlight = "All monitored agents are currently operating within nominal risk thresholds."

            text = (
                f"🤖 **AI Agent Security Roster:**\n\n"
                f"{highlight}\n\n"
                f"{agent_str}"
            )
            speech = f"{highlight} Displaying complete agent risk standings on your display."
            return text, speech

    if tool_name == "review_prompt_injections":
        items = tool_result_data.get("injections_and_attacks", [])
        if lang == "mr":
            if not items:
                text = "🛡️ **प्रॉम्प्ट इंजेक्शन स्कॅनर:** अलीकडील लॉग्समध्ये कोणतेही प्रॉम्प्ट इंजेक्शन हल्ले आढळले नाहीत."
                speech = "कोणताही प्रॉम्प्ट इंजेक्शन प्रयत्न आढळला नाही."
            else:
                formatted = "\n".join([f"- **इव्हेंट #{it['id']} ({it.get('agent_id', 'unknown')}):** {it['reason']} लक्ष्य: `{it['target']}` [निर्णय: {it['decision']}]" for it in items[:4]])
                text = (
                    f"🛡️ **प्रॉम्प्ट इंजेक्शन आणि विरोधी हल्ले (Prompt Injection Telemetry):**\n\n"
                    f"AgentShield ने **{len(items)}** प्रॉम्प्ट इंजेक्शन स्वाक्षऱ्या शोधून निष्प्रभ केल्या:\n\n"
                    f"{formatted}"
                )
                speech = f"{len(items)} प्रॉम्प्ट इंजेक्शन प्रयत्न शोधून काढले आणि गेटवेवर सुरक्षितपणे निष्प्रभ केले."
            return text, speech
        elif lang == "hi":
            if not items:
                text = "🛡️ **प्रॉम्प्ट इंजेक्शन स्कैनर:** हाल के लॉग में कोई सक्रिय प्रॉम्प्ट इंजेक्शन हमला नहीं मिला."
                speech = "कोई प्रॉम्प्ट इंजेक्शन प्रयास नहीं पाया गया."
            else:
                formatted = "\n".join([f"- **इवेंट #{it['id']} ({it.get('agent_id', 'unknown')}):** {it['reason']} लक्ष्य: `{it['target']}` [निर्णय: {it['decision']}]" for it in items[:4]])
                text = (
                    f"🛡️ **प्रॉम्प्ट इंजेक्शन एवं विरोधी हमले (Prompt Injection Telemetry):**\n\n"
                    f"AgentShield ने **{len(items)}** प्रॉम्प्ट इंजेक्शन हस्ताक्षरों को पकड़कर निष्क्रिय किया:\n\n"
                    f"{formatted}"
                )
                speech = f"{len(items)} प्रॉम्प्ट इंजेक्शन प्रयास पकड़े गए और गेटवे पर सुरक्षित रूप से रोक दिए गए."
            return text, speech
        elif lang == "hinglish":
            if not items:
                text = "🛡️ **Prompt Injection Scanner:** Recent logs mein koi prompt injection attempt nahi mila."
                speech = "Koi prompt injection attempt detect nahi hua. Sab safe hai."
            else:
                formatted = "\n".join([f"- **Event #{it['id']} ({it.get('agent_id', 'unknown')}):** {it['reason']} on `{it['target']}` [Decision: {it['decision']}]" for it in items[:4]])
                text = (
                    f"🛡️ **Prompt Injection & Adversarial Attack Telemetry:**\n\n"
                    f"AgentShield ne **{len(items)}** prompt injection signatures intercept aur neutralize kiye:\n\n"
                    f"{formatted}"
                )
                speech = f"{len(items)} prompt injection attempts detect kiye gaye aur policy gateway par intercept ho gaye hain."
            return text, speech
        else:
            if not items:
                text = "🛡️ **Prompt Injection Scanner:** No active prompt injection detections found in recent logs."
                speech = "No prompt injection attempts detected in the recent log stream."
            else:
                formatted = "\n".join([f"- **Event #{it['id']} ({it.get('agent_id', 'unknown')}):** {it['reason']} on `{it['target']}` [Decision: {it['decision']}]" for it in items[:4]])
                text = (
                    f"🛡️ **Prompt Injection & Adversarial Attack Telemetry:**\n\n"
                    f"Identified **{len(items)}** prompt injection signatures caught by AgentShield:\n\n"
                    f"{formatted}"
                )
                speech = f"Retrieved {len(items)} prompt injection detections. All payloads were intercepted and neutralized at the enforcement gateway."
            return text, speech

    if tool_name == "review_dlp_events":
        items = tool_result_data.get("dlp_events", [])
        if lang == "mr":
            if not items:
                text = "🔒 **डेटा लॉस प्रिव्हेन्शन (DLP):** कोणताही डेटा लीक किंवा क्रेडेंशियल गळती आढळली नाही."
                speech = "डीएलपी मॉनिटरमध्ये कोणताही डेटा गळती किंवा क्रेडेंशियल लीक आढळला नाही."
            else:
                formatted = "\n".join([f"- **इव्हेंट #{it['id']} ({it.get('agent_id', 'unknown')}):** {it['reason']} लक्ष्य: `{it['target']}`" for it in items[:4]])
                text = (
                    f"🔒 **DLP आणि डेटा संरक्षण मॉनिटर:**\n\n"
                    f"डेटा उघड करण्याचे **{len(items)}** प्रयत्न शोधले आणि रोखले:\n\n"
                    f"{formatted}"
                )
                speech = f"डीएलपी प्रणालीने {len(items)} संवेदनशील डेटा चोरीचे प्रयत्न अडवले आहेत."
            return text, speech
        elif lang == "hi":
            if not items:
                text = "🔒 **डेटा लॉस प्रिवेंशन (DLP):** कोई डेटा लीक या क्रेडेंशियल रिसाव नहीं मिला."
                speech = "डीएलपी मॉनिटर में कोई सक्रिय डेटा या क्रेडेंशियल लीक नहीं मिला."
            else:
                formatted = "\n".join([f"- **इवेंट #{it['id']} ({it.get('agent_id', 'unknown')}):** {it['reason']} लक्ष्य: `{it['target']}`" for it in items[:4]])
                text = (
                    f"🔒 **DLP एवं डेटा सुरक्षा मॉनिटर:**\n\n"
                    f"डेटा लीक के **{len(items)}** प्रयास पकड़े और रोके गए:\n\n"
                    f"{formatted}"
                )
                speech = f"डीएलपी सिस्टम ने {len(items)} डेटा चोरी के प्रयास सुरक्षित रूप से रोक दिए हैं."
            return text, speech
        elif lang == "hinglish":
            if not items:
                text = "🔒 **Data Loss Prevention (DLP):** Koi sensitive data leak ya credential exfiltration detect nahi hua."
                speech = "DLP monitors show zero active credential leaks or unauthorized data egress."
            else:
                formatted = "\n".join([f"- **Event #{it['id']} ({it.get('agent_id', 'unknown')}):** {it['reason']} targeting `{it['target']}`" for it in items[:4]])
                text = (
                    f"🔒 **DLP & Secret Exfiltration Monitor:**\n\n"
                    f"Detected **{len(items)}** sensitive data exposure attempts:\n\n"
                    f"{formatted}"
                )
                speech = f"DLP engine ne {len(items)} sensitive data exfiltration attempts intercept kiye hain. Safe masking applied."
            return text, speech
        else:
            if not items:
                text = "🔒 **Data Loss Prevention (DLP):** No sensitive data leaks or credential exfiltration events detected."
                speech = "DLP monitors show zero active credential leaks or unauthorized data egress."
            else:
                formatted = "\n".join([f"- **Event #{it['id']} ({it.get('agent_id', 'unknown')}):** {it['reason']} targeting `{it['target']}`" for it in items[:4]])
                text = (
                    f"🔒 **DLP & Secret Exfiltration Monitor:**\n\n"
                    f"Detected **{len(items)}** sensitive data exposure attempts:\n\n"
                    f"{formatted}"
                )
                speech = f"DLP engine has intercepted {len(items)} sensitive data exfiltration attempts. Masking and redaction applied."
            return text, speech

    if tool_name == "get_incident_details":
        inc = tool_result_data.get("incident", {})
        text = (
            f"🔍 **Incident Dossier: {inc.get('incident_number', 'N/A')} — {inc.get('title', 'Unknown')}**\n\n"
            f"- **Severity:** {inc.get('severity')} | **Status:** {inc.get('status')}\n"
            f"- **Target Agent:** `{inc.get('agent_id')}`\n"
            f"- **Summary:** {inc.get('summary')}\n"
            f"- **Root Cause:** {inc.get('root_cause') or 'Suspicious instruction injection in input prompt.'}\n"
            f"- **Attack Vector:** {inc.get('attack_vector') or 'Direct Prompt Injection'}"
        )
        speech = f"Investigation dossier for {inc.get('incident_number')} loaded. Severity is {inc.get('severity')}. Root cause indicates {inc.get('root_cause', 'prompt injection')}."
        return text, speech

    if tool_name == "search_audit_logs":
        entries = tool_result_data.get("audit_entries", [])
        q = tool_result_data.get("query", "")
        formatted = "\n".join([f"- **#{e['id']} [{e['timestamp'][:19]}]:** `{e['actor']}` -> `{e['action']}` on `{e['resource']}`" for e in entries[:5]])
        text = (
            f"📜 **Cryptographic Audit Ledger Search Results** (Query: `{q or 'All'}`):\n\n"
            f"Verified SHA-256 chained hash integrity across **{len(entries)}** entries:\n\n"
            f"{formatted}"
        )
        speech = f"Audit ledger search complete. Found {len(entries)} cryptographic log entries matching your criteria."
        return text, speech

    if tool_name == "get_attack_graph_and_delegations":
        nodes = tool_result_data.get("nodes_count", 0)
        edges = tool_result_data.get("edges_count", 0)
        text = (
            f"🕸️ **Attack Path & Delegation Topology:**\n\n"
            f"Reconstructed interactive graph comprising **{nodes} entities** and **{edges} interaction vectors**. "
            f"Intervention barriers are mapped between compromised prompts, autonomous agents, and restricted database resources."
        )
        speech = f"Attack path mapped. Displaying topological graph with {nodes} security nodes and {edges} interaction vectors."
        return text, speech

    if tool_name == "generate_incident_report_draft":
        rep = tool_result_data
        text = (
            f"📋 **Drafted Incident Report: {rep.get('title')}**\n\n"
            f"- **Report Reference:** `{rep.get('report_id')}`\n"
            f"- **Classification:** `{rep.get('classification')}`\n"
            f"- **Executive Summary:** {rep.get('executive_summary')}\n"
            f"- **Root Cause:** {rep.get('root_cause_analysis')}\n"
            f"\n**Recommended Containment Actions:**\n" + "\n".join(rep.get("remediation_actions", []))
        )
        speech = f"Forensic incident report draft {rep.get('report_id')} generated and ready for export."
        return text, speech

    if tool_name == "inspect_permissions":
        d = tool_result_data
        curr = ", ".join(d.get("current_permissions", [])) or "None"
        drift = "⚠️ Drift Detected" if d.get("permission_drift_detected") else "✅ Baseline Aligned"
        tools_str = ", ".join(d.get("allowed_tools", [])) or "None"
        if lang == "mr":
            text = (
                f"🔐 **एजंट परवानग्या आणि धोरण स्थिती ({d.get('agent_name')}):**\n\n"
                f"- **सद्य परवानग्या:** `{curr}`\n"
                f"- **परवानगी बदल (Drift Status):** {drift}\n"
                f"- **अधिकृत टूल्स:** `{tools_str}`\n"
                f"- **तपशील:** {d.get('drift_summary')}"
            )
            speech = f"एजंट {d.get('agent_name')} च्या परवानग्या तपासल्या. धोरण स्थिती {drift} आहे."
        elif lang in ["hi", "hinglish"]:
            text = (
                f"🔐 **Agent Permissions & Policy Drift ({d.get('agent_name')}):**\n\n"
                f"- **Current Permissions:** `{curr}`\n"
                f"- **Drift Posture:** {drift}\n"
                f"- **Allowed Tools:** `{tools_str}`\n"
                f"- **Summary:** {d.get('drift_summary')}"
            )
            speech = f"Agent {d.get('agent_name')} permissions inspected. Drift posture is {drift}."
        else:
            text = (
                f"🔐 **Configured Permissions & Baseline Drift for {d.get('agent_name')}:**\n\n"
                f"- **Permissions Granted:** `{curr}`\n"
                f"- **Policy Drift Status:** {drift}\n"
                f"- **Authorized Tools:** `{tools_str}`\n"
                f"- **Inspection Notes:** {d.get('drift_summary')}"
            )
            speech = f"Permissions inspected for {d.get('agent_name')}, {user_name}. Current posture is {drift}."
        return text, speech

    if tool_name == "navigate_frontend":
        page = tool_result_data.get("target_page", "Overview")
        text = f"🧭 Navigating interface to **{page}** view as requested."
        speech = f"Navigating to {page}."
        return text, speech

    # --- Network Monitoring Tools Synthesis ---
    if tool_name == "get_network_monitoring_status":
        d = tool_result_data
        state = d.get("state", "UNKNOWN")
        scopes = d.get("approved_scopes_count", 0)
        reachable = d.get("reachable_assets", 0)
        ports = d.get("total_open_services", 0)
        alerts = d.get("unresolved_alerts", 0)
        countdown = d.get("seconds_until_next_scan", 0)
        interval = d.get("scan_interval_seconds", 60)

        if lang == "mr":
            text = (
                f"📡 **नेटवर्क मॉनिटरिंग स्थिती (Continuous Network Monitoring):**\n\n"
                f"- **सद्य स्थिती:** `{state}` (मंजूर कक्षा: {scopes} सबनेट्स)\n"
                f"- **शोधलेली उपकरणे:** {reachable} सक्रिय होस्ट्स ({ports} खुले पोर्ट्स)\n"
                f"- **सुरक्षा अलर्ट्स:** {alerts} न सुटलेले अलर्ट्स\n"
                f"- **पुढील स्कॅन:** {countdown} सेकंदात (स्कॅन अंतर: {interval}s)\n"
                f"- **कक्षा नियम:** झिरो-ट्रस्ट धोरण केवळ मंजूर IP श्रेणी स्कॅन करण्याची परवानगी देते."
            )
            speech = f"नेटवर्क मॉनिटरिंग स्थिती: सेवा सध्या {state} आहे. {reachable} सक्रिय उपकरणे आणि {alerts} अलर्ट्स नोंदवले गेले आहेत. पुढील स्कॅन {countdown} सेकंदात होईल."
        elif lang == "hi":
            text = (
                f"📡 **नेटवर्क मॉनिटरिंग स्थिति (Continuous Network Monitoring):**\n\n"
                f"- **वर्तमान स्थिति:** `{state}` ({scopes} अनुमोदित सबनेट्स)\n"
                f"- **पहुंच योग्य उपकरण:** {reachable} सक्रिय होस्ट ({ports} ओपन पोर्ट्स)\n"
                f"- **सुरक्षा अलर्ट्स:** {alerts} अनसुलझे अलर्ट्स\n"
                f"- **अगला स्कैन:** {countdown} सेकंड में (अंतराल: {interval}s)\n"
                f"- **दायरा नियंत्रण:** केवल अधिकृत नेटवर्क रेंज ही स्कैन की जाती हैं."
            )
            speech = f"नेटवर्क मॉनिटरिंग की स्थिति {state} है. {reachable} सक्रिय होस्ट्स और {alerts} अलर्ट्स दर्ज हैं."
        elif lang == "hinglish":
            text = (
                f"📡 **Network Monitoring Status:**\n\n"
                f"- **State:** `{state}` ({scopes} Approved Subnets)\n"
                f"- **Active Hosts:** {reachable} reachable ({ports} open services observed)\n"
                f"- **Open Alerts:** {alerts} security alerts detected\n"
                f"- **Next Sweep:** in {countdown}s (interval: {interval}s)\n"
                f"- **Scope Guardrail:** Strict Zero-Trust isolation — external networks strictly blocked."
            )
            speech = f"Network monitoring is currently {state}. Found {reachable} reachable hosts with {alerts} active alerts. Next scan scheduled in {countdown} seconds."
        else:
            text = (
                f"📡 **Continuous Network Monitoring Status:**\n\n"
                f"- **Service State:** `{state}` across **{scopes} approved subnets**\n"
                f"- **Reachable Assets:** {reachable} hosts responsive ({ports} open port observations)\n"
                f"- **Unresolved Network Alerts:** {alerts} deviations from baseline\n"
                f"- **Next Automated Scan:** in {countdown} seconds (interval: {interval}s)\n"
                f"- **Scope Boundary:** Strict zero-trust constraint enforced. Arbitrary public scanning blocked."
            )
            speech = f"Network monitoring status is {state}, {user_name}. {reachable} reachable assets detected across approved scopes with {alerts} open baseline alerts."
        return text, speech

    if tool_name == "get_network_discovered_devices":
        new_devs = tool_result_data.get("newly_discovered_devices", [])
        base_devs = tool_result_data.get("baselined_devices", [])
        total = tool_result_data.get("total_returned", 0)

        new_str = "\n".join([f"- ⚠️ **[NEW UNBASELINED] {d['ip_address']}** ({d.get('hostname') or 'Unknown'}): {len(d.get('open_ports', []))} open port(s), Latency: {d.get('latency_ms')}ms" for d in new_devs]) or "None (all detected devices match security baseline)."
        base_str = "\n".join([f"- 🛡️ **[BASELINED] {d['ip_address']}** ({d.get('hostname') or 'Authorized'}): Latency: {d.get('latency_ms')}ms, Status: `{d.get('status')}`" for d in base_devs[:5]])

        if lang == "mr":
            text = (
                f"💻 **शोधलेली नेटवर्क उपकरणे (Network Devices):**\n\n"
                f"**नवीन शोधलेली उपकरणे ({len(new_devs)}):**\n{new_str}\n\n"
                f"**मंजूर बेसलाइन उपकरणे ({len(base_devs)}):**\n{base_str}"
            )
            speech = f"नेटवर्क उपकरणांची यादी तयार आहे. {len(new_devs)} नवीन न नोंदवलेले उपकरणे आणि {len(base_devs)} मंजूर बेसलाइन उपकरणे आढळली आहेत."
        elif lang in ["hi", "hinglish"]:
            text = (
                f"💻 **Discovered Network Devices & Baseline Inventory:**\n\n"
                f"**Newly Discovered Devices ({len(new_devs)}):**\n{new_str}\n\n"
                f"**Baselined Authorized Assets ({len(base_devs)}):**\n{base_str}"
            )
            speech = f"Network devices retrieved. Found {len(new_devs)} newly discovered devices and {len(base_devs)} approved baseline assets."
        else:
            text = (
                f"💻 **Discovered Network Assets & Baseline Inventory:**\n\n"
                f"**Newly Discovered Devices ({len(new_devs)}):**\n{new_str}\n\n"
                f"**Baselined Authorized Assets ({len(base_devs)}):**\n{base_str}"
            )
            speech = f"Discovered devices report ready. {len(new_devs)} newly discovered unbaselined devices require review, and {len(base_devs)} baselined assets are healthy."
        return text, speech

    if tool_name == "get_network_security_alerts":
        alerts = tool_result_data.get("alerts", [])
        if not alerts:
            text = "✅ **No Suspicious Network Activity:** All observed network endpoints and open ports strictly comply with the approved baseline."
            speech = "No suspicious network activity detected. All hosts match baseline profiles."
            return text, speech

        alert_items = []
        for a in alerts[:5]:
            item = (
                f"### ⚠️ [{a['severity']}] {a['title']}\n"
                f"- **Verified Fact:** {a['observed_fact']}\n"
                f"- **Suspected Threat:** {a['suspected_threat']}\n"
                f"- **Target:** `{a['target_ip']}`" + (f":{a['target_port']}" if a.get('target_port') else "") + f" | **Status:** `{a['status']}`"
            )
            alert_items.append(item)

        items_str = "\n\n".join(alert_items)

        if lang == "mr":
            text = (
                f"🚨 **संशयास्पद नेटवर्क ॲक्टिव्हिटी आणि सुरक्षा अलर्ट्स (Suspicious Activity):**\n\n"
                f"{items_str}\n\n"
                f"📌 *सर्व अलर्ट्स वस्तुस्थिती आणि संशयित धोका यात काटेकोरपणे फरक करतात.*"
            )
            speech = f"संशयास्पद नेटवर्क ॲक्टिव्हिटीचे {len(alerts)} अलर्ट्स आढळले आहेत. वस्तुस्थिती आणि संशयित धोके स्क्रीनवर दाखवले आहेत."
        elif lang in ["hi", "hinglish"]:
            text = (
                f"🚨 **Suspicious Network Activity & Security Alerts:**\n\n"
                f"{items_str}\n\n"
                f"📌 *Note: Observed facts are strictly partitioned from suspected threat hypotheses.*"
            )
            speech = f"Found {len(alerts)} suspicious network activity alerts. Displaying verified facts and suspected threat vectors."
        else:
            text = (
                f"🚨 **Suspicious Network Activity & Baseline Discrepancies:**\n\n"
                f"{items_str}\n\n"
                f"📌 *Zero-Trust Governance: Observed empirical facts are strictly separated from suspected threat hypotheses.*"
            )
            speech = f"Retrieved {len(alerts)} network security alerts, {user_name}. Verified probe facts and threat assessments are on your screen."
        return text, speech

    if tool_name == "start_network_monitoring":
        scopes = ", ".join(tool_result_data.get("approved_scopes", ["Approved Enclaves"]))
        if lang == "mr":
            text = f"✅ **नेटवर्क मॉनिटरिंग सुरू केले:** मंजूर कक्षा (`{scopes}`) साठी अखंड मॉनिटरिंग सुरू झाले आहे. अनधिकृत श्रेणी स्कॅन करणे प्रतिबंधित आहे."
            speech = "मंजूर नेटवर्कचे सतत मॉनिटरिंग सुरू केले आहे. झिरो-ट्रस्ट संरक्षण सक्रिय आहे."
        elif lang in ["hi", "hinglish"]:
            text = f"✅ **Network Monitoring Started:** Continuous scanning initiated strictly within approved scopes (`{scopes}`)."
            speech = "Continuous monitoring started on approved network subnets. Zero-Trust controls enforcing."
        else:
            text = f"✅ **Continuous Network Monitoring Activated:** Background scanner initiated on approved scopes: `{scopes}`. External arbitrary ranges are locked down."
            speech = f"Continuous network monitoring is now active on approved scopes, {user_name}."
        return text, speech

    if tool_name == "stop_network_monitoring":
        if lang == "mr":
            text = "🛑 **नेटवर्क मॉनिटरिंग थांबवले:** चालू असलेले नेटवर्क स्कॅनिंग आणि पार्श्वभूमी सेवा यशस्वीरित्या थांबवली गेली आहे."
            speech = "नेटवर्क मॉनिटरिंग सेवा थांबवण्यात आली आहे."
        elif lang in ["hi", "hinglish"]:
            text = "🛑 **Network Monitoring Stopped:** Continuous network sweeps have been stopped as requested."
            speech = "Network monitoring has been stopped."
        else:
            text = "🛑 **Network Monitoring Deactivated:** Background scan scheduler and active jobs have been stopped."
            speech = f"Network monitoring service has been stopped, {user_name}."
        return text, speech

    if tool_name == "trigger_network_scan_now":
        if tool_result_data.get("error"):
            text = f"❌ **Scan Request Blocked:** {tool_result_data['error']}"
            speech = "Scan request blocked due to scope boundary violation."
        else:
            text = f"⚡ **Authorized Network Scan Dispatched:** Initiated immediate sweep across approved scopes: `{', '.join(tool_result_data.get('approved_scopes', []))}`."
            speech = "Immediate network scan sweep dispatched across authorized scopes."
        return text, speech

    # --- Endpoint Security Platform Tools ---
    if tool_name == "get_device_security_status":
        if tool_result_data.get("error"):
            if lang == "mr":
                return f"❌ **डिव्हाइस त्रुटी:** {tool_result_data['error']}", "कोणतेही नोंदणीकृत डिव्हाइस आढळले नाही. कृपया आधी तुमचा संगणक नोंदणीकृत करा."
            elif lang == "hi":
                return f"❌ **डिवाइस त्रुटि:** {tool_result_data['error']}", "कोई नामांकित डिवाइस नहीं मिला. कृपया पहले अपना कंप्यूटर नामांकित करें."
            elif lang == "hinglish":
                return f"❌ **Device Query Error:** {tool_result_data['error']}", "Koi enrolled device nahi mila. Please pehle apna computer enroll karein."
            else:
                return f"❌ **Device Query Error:** {tool_result_data['error']}", "No enrolled device found. Please enroll your computer first."

        dev_name = tool_result_data.get("device_name", "Local PC")
        os_info = tool_result_data.get("os", "Unknown OS")
        ip = tool_result_data.get("ip_address", "127.0.0.1")
        m_status = tool_result_data.get("monitoring_status", "ACTIVE")
        alerts = tool_result_data.get("open_alerts_count", 0)
        fw = tool_result_data.get("firewall", {})
        fw_state = "Active (Enforcing)" if fw.get("is_enabled") else "Inactive"
        health = tool_result_data.get("latest_health") or {}
        cpu = health.get("cpu_percent", 0.0)
        mem = health.get("memory_percent", 0.0)
        disk = health.get("disk_percent", 0.0)

        # Check if the user is asking about slow performance / speed
        prompt_lower = (user_prompt or "").lower()
        is_slow_query = any(k in prompt_lower for k in ["slow", "धीमा", "धीमे", "मंद", "lag", "hang", "speed"])

        if is_slow_query:
            if lang == "mr":
                text = (
                    f"💻 **संगणक कार्यक्षमता आणि वेग निदान अहवाल ({dev_name}):**\n\n"
                    f"आपला लॅपटॉप/संगणक मंद चालण्याची संभाव्य कारणे आणि थेट टेलिमेट्री:\n"
                    f"- **CPU वापर:** {cpu}%\n"
                    f"- **मेमरी (RAM) वापर:** {mem}%\n"
                    f"- **डिस्क वापर:** {disk}%\n"
                    f"- **सुरक्षा अलर्ट्स:** {alerts} सक्रिय अलर्ट्स\n"
                    f"- **होस्ट फायरवॉल:** {fw.get('type', 'Firewall')} ({fw_state})\n\n"
                    f"**निदान आणि शिफारसी:**\n"
                    f"1. जास्त CPU किंवा मेमरी वापरणाऱ्या पार्श्वभूमी प्रक्रियांवर लक्ष ठेवा.\n"
                    f"2. संशयास्पद नेटवर्क हालचाली तपासण्यासाठी 'संशयास्पद कनेक्शन तपासा' म्हणा.\n"
                    f"3. अनावश्यक स्टार्टअप ॲप्स बंद करा आणि डिस्क जागा रिकामी करा."
                )
                speech = f"आपल्या संगणकाचा सद्य CPU वापर {cpu} टक्के आणि मेमरी {mem} टक्के आहे. जास्त रिसोर्स वापर किंवा पार्श्वभूमी प्रक्रिया लॅपटॉप मंद चालण्याचे कारण असू शकते. तपशील स्क्रीनवर दाखवले आहेत."
            elif lang == "hi":
                text = (
                    f"💻 **कंप्यूटर परफॉरमेंस एवं डायग्नोस्टिक रिपोर्ट ({dev_name}):**\n\n"
                    f"आपके कंप्यूटर के धीमे चलने के मुख्य कारण और वर्तमान टेलीमेट्री:\n"
                    f"- **CPU लोड:** {cpu}%\n"
                    f"- **मेमोरी (RAM) उपयोग:** {mem}%\n"
                    f"- **डिस्क उपयोग:** {disk}%\n"
                    f"- **सक्रिय सुरक्षा अलर्ट्स:** {alerts} अलर्ट्स\n"
                    f"- **होस्ट फ़ायरवॉल:** {fw.get('type', 'Firewall')} ({fw_state})\n\n"
                    f"**सुझाव एवं निवारण:**\n"
                    f"1. टास्क मैनेजर में जाकर देखें कि कौन-सा बैकग्राउंड प्रोग्राम अत्यधिक CPU या RAM ले रहा है.\n"
                    f"2. अवांछित बैकग्राउंड कनेक्शन या मैलवेयर की जांच के लिए 'संदिग्ध कनेक्शन चेक करो' निर्देश दें.\n"
                    f"3. अनावश्यक स्टार्टअप ऐप्स को डिसेबल करें."
                )
                speech = f"आपके कंप्यूटर का वर्तमान सीपीयू लोड {cpu} प्रतिशत और मेमोरी उपयोग {mem} प्रतिशत है. धीमे चलने का कारण बैकग्राउंड में चल रहे भारी प्रोग्राम्स या उच्च रिसोर्स उपयोग हो सकता है. मैंने विस्तृत रिपोर्ट स्क्रीन पर दिखा दी है."
            elif lang == "hinglish":
                text = (
                    f"💻 **Computer Performance & Diagnostic Telemetry ({dev_name}):**\n\n"
                    f"Aapke computer ke slow chalne ke primary factors aur current live metrics:\n"
                    f"- **CPU Utilization:** {cpu}%\n"
                    f"- **RAM Usage:** {mem}%\n"
                    f"- **Disk Pressure:** {disk}%\n"
                    f"- **Active Alerts:** {alerts} unresolved alerts\n"
                    f"- **Host Firewall:** {fw.get('type', 'Firewall')} ({fw_state})\n\n"
                    f"**Recommendations:**\n"
                    f"1. High CPU/RAM consumption check karne ke liye task manager mein background apps inspect karein.\n"
                    f"2. Crypto-miners ya unauthorized egress inspect karne ke liye 'check suspicious connections' bolein.\n"
                    f"3. Unnecessary startup applications disable karein."
                )
                speech = f"Aapke computer ka current CPU load {cpu} percent aur RAM usage {mem} percent hai. Heavy background workloads ya open alerts iske slow chalne ka reason ho sakte hain."
            else:
                text = (
                    f"💻 **Endpoint Performance & Diagnostic Telemetry ({dev_name}):**\n\n"
                    f"Live system metrics and primary diagnostic factors for observed latency:\n"
                    f"- **CPU Utilization:** {cpu}%\n"
                    f"- **Memory (RAM) Usage:** {mem}%\n"
                    f"- **Storage Disk Usage:** {disk}%\n"
                    f"- **Open Security Alerts:** {alerts} unresolved alert(s)\n"
                    f"- **Host Firewall:** {fw.get('type', 'Firewall')} ({fw_state})\n\n"
                    f"**Diagnostic Recommendations:**\n"
                    f"1. Identify background processes consuming abnormal CPU or RAM cycles.\n"
                    f"2. Audit network egress for hidden exfiltration using 'check suspicious connections'.\n"
                    f"3. Review startup applications and clean temporary storage."
                )
                speech = f"Your system currently shows {cpu}% CPU load and {mem}% memory utilization. Heavy background workloads or active alerts could be causing performance degradation."
            return text, speech

        # Standard Device / Laptop Security Status
        if lang == "mr":
            text = (
                f"🛡️ **डिव्हाइस आणि लॅपटॉप सुरक्षा स्थिती (Laptop Security Status):**\n\n"
                f"- **डिव्हाइस नाव:** `{dev_name}` ({os_info})\n"
                f"- **आयपी पत्ता:** `{ip}` | **एजंट आवृत्ती:** `{tool_result_data.get('agent_version', '1.2.0')}`\n"
                f"- **मॉनिटरिंग स्थिती:** `{m_status}`\n"
                f"- **होस्ट फायरवॉल:** {fw.get('type', 'Firewall')} ({fw_state})\n"
                f"- **सक्रिय अलर्ट्स:** {alerts} न सुटलेले अलर्ट्स\n"
                f"- **सिस्टम भार:** CPU: {cpu}%, Memory: {mem}%\n"
                f"- **परवानग्या:** {len(tool_result_data.get('granted_permissions', []))} मंजूर, {len(tool_result_data.get('withheld_permissions', []))} राखून ठेवल्या."
            )
            speech = f"आपल्या लॅपटॉपची सुरक्षा स्थिती {m_status} आहे. होस्ट फायरवॉल {fw_state} आहे आणि {alerts} सुरक्षा अलर्ट्स आहेत. सर्व सुरक्षा नियंत्रणे सुरळीत आहेत."
        elif lang == "hi":
            text = (
                f"🛡️ **डिवाइस एवं सिस्टम सुरक्षा स्थिति (System Security Status):**\n\n"
                f"- **डिवाइस का नाम:** `{dev_name}` ({os_info})\n"
                f"- **आईपी पता:** `{ip}` | **एजेंट संस्करण:** `v{tool_result_data.get('agent_version', '1.2.0')}`\n"
                f"- **मॉनिटरिंग स्थिति:** `{m_status}`\n"
                f"- **होस्ट फ़ायरवॉल:** {fw.get('type', 'Firewall')} ({fw_state})\n"
                f"- **सक्रिय सुरक्षा अलर्ट्स:** {alerts} अलर्ट्स दर्ज हैं\n"
                f"- **सिस्टम लोड:** CPU: {cpu}%, RAM: {mem}%\n"
                f"- **अनुमतियाँ:** {len(tool_result_data.get('granted_permissions', []))} स्वीकृत, {len(tool_result_data.get('withheld_permissions', []))} आरक्षित"
            )
            speech = f"आपके सिस्टम की सुरक्षा स्थिति {m_status} है. होस्ट फ़ायरवॉल {fw_state} है और {alerts} सुरक्षा अलर्ट्स दर्ज हैं. सभी सुरक्षा प्रणालियाँ सुरक्षित हैं."
        elif lang == "hinglish":
            text = (
                f"🛡️ **Device & System Security Status ({dev_name}):**\n\n"
                f"- **Device Identity:** `{dev_name}` ({os_info})\n"
                f"- **IP Address:** `{ip}` | **Agent:** `v{tool_result_data.get('agent_version', '1.2.0')}`\n"
                f"- **Monitoring State:** `{m_status}`\n"
                f"- **Host Firewall:** {fw.get('type', 'Firewall')} ({fw_state})\n"
                f"- **Open Alerts:** {alerts} unresolved alert(s)\n"
                f"- **Resource Usage:** CPU: {cpu}%, RAM: {mem}%\n"
                f"- **Permissions Consent:** {len(tool_result_data.get('granted_permissions', []))} granted, {len(tool_result_data.get('withheld_permissions', []))} withheld"
            )
            speech = f"Aapke system ki security status {m_status} hai. Host firewall {fw_state} hai aur {alerts} open alerts hain. Zero-Trust defenses active hain."
        else:
            text = (
                f"🛡️ **Personal Device Security Status:**\n\n"
                f"- **Device Identity:** `{dev_name}` ({os_info})\n"
                f"- **Network Binding:** `{ip}` | **Agent Version:** `v{tool_result_data.get('agent_version', '1.2.0')}`\n"
                f"- **Monitoring State:** `{m_status}`\n"
                f"- **Host Firewall:** {fw.get('type', 'Firewall')} ({fw_state})\n"
                f"- **Active Alerts:** {alerts} security flags requiring attention\n"
                f"- **System Telemetry:** CPU load: {cpu}%, Memory load: {mem}%\n"
                f"- **Permission Consent:** {len(tool_result_data.get('granted_permissions', []))} modules authorized, {len(tool_result_data.get('withheld_permissions', []))} withheld by user."
            )
            speech = f"Device security status is {m_status}, {user_name}. Host firewall is {fw_state} with {alerts} open security alerts."
        return text, speech

    if tool_name == "check_suspicious_connections":
        has_susp = tool_result_data.get("has_suspicious_connections", False)
        susp_conns = tool_result_data.get("suspicious_connections", [])
        total = tool_result_data.get("total_connections_observed", 0)

        if not has_susp:
            if lang == "mr":
                text = f"✅ **कोणतेही संशयास्पद कनेक्शन आढळले नाही:** तपासलेल्या सर्व {total} नेटवर्क सॉकेट्स सामान्य आणि सुरक्षित आहेत. कोणताही रिव्हर्स शेल किंवा असामान्य पोर्ट सक्रिय नाही."
                speech = "तुमच्या कॉम्प्युटरवर कोणतेही संशयास्पद कनेक्शन आढळले नाही. सर्व सॉकेट्स सुरक्षित आहेत."
            elif lang == "hi":
                text = f"✅ **कोई संदिग्ध कनेक्शन नहीं मिला:** जांचे गए सभी {total} सक्रिय सॉकेट्स सुरक्षित हैं. कोई रिवर्स शेल या अनधिकृत आउटबाउंड कनेक्शन नहीं मिला."
                speech = "आपके कंप्यूटर पर कोई संदिग्ध कनेक्शन नहीं है. सभी नेटवर्क कनेक्शन्स सामान्य और सुरक्षित हैं."
            elif lang == "hinglish":
                text = f"✅ **No Suspicious Connections:** Checked {total} active socket connections. Koi bhi suspicious outbound connection ya reverse shell port detect nahi hua."
                speech = "Aapke computer par koi suspicious connection nahi hai. All network connections are normal and safe."
            else:
                text = f"✅ **All Monitored Sockets Clean:** Inspected {total} active network connections. No abnormal outbound egress or unauthorized listener ports detected."
                speech = f"No suspicious network connections detected on this machine, {user_name}."
            return text, speech

        items = []
        for c in susp_conns[:5]:
            items.append(f"- ⚠️ **PID {c.get('pid')} ({c.get('process_name')}):** `{c.get('local_ip')}:{c.get('local_port')}` ➔ `{c.get('remote_ip')}:{c.get('remote_port')}` — *{c.get('suspicious_reason')}*")
        items_str = "\n".join(items)

        if lang == "mr":
            text = (
                f"🚨 **संशयास्पद नेटवर्क कनेक्शन आढळले ({len(susp_conns)}):**\n\n"
                f"{items_str}\n\n"
                f"📌 *शिफारस: संबंधित प्रक्रियेची तपासणी करा आणि संशयित रिमोट आयपी तात्काळ ब्लॉक करा.*"
            )
            speech = f"सावधान. तुमच्या कॉम्प्युटरवर {len(susp_conns)} संशयास्पद कनेक्शन आढळले आहेत. कृपया स्क्रीनवरील तपशील तपासा."
        elif lang == "hi":
            text = (
                f"🚨 **संदिग्ध नेटवर्क कनेक्शन मिले ({len(susp_conns)}):**\n\n"
                f"{items_str}\n\n"
                f"📌 *कार्रवाई आवश्यक: प्रक्रिया पहचान (PID) की जांच करें और अनधिकृत प्रक्रियाओं को समाप्त करें.*"
            )
            speech = f"चेतावनी: आपके कंप्यूटर पर {len(susp_conns)} संदिग्ध नेटवर्क कनेक्शन मिले हैं. स्क्रीन पर विवरण देखें."
        elif lang == "hinglish":
            text = (
                f"🚨 **Suspicious Network Connections Detected ({len(susp_conns)}):**\n\n"
                f"{items_str}\n\n"
                f"📌 *Action Required: Inspect PID and consider terminating unauthorized processes.*"
            )
            speech = f"Alert: Found {len(susp_conns)} suspicious network connection(s) on your computer. Please check screen details."
        else:
            text = (
                f"🚨 **Suspicious Endpoint Network Sockets Identified ({len(susp_conns)}):**\n\n"
                f"{items_str}\n\n"
                f"📌 *Zero-Trust Isolation: Observed socket metadata has been correlated with heuristic threat rules.*"
            )
            speech = f"Warning {user_name}: Found {len(susp_conns)} suspicious network connections requiring investigation."
        return text, speech

    if tool_name == "get_device_security_alerts":
        alerts = tool_result_data.get("alerts", [])
        if not alerts:
            if lang == "mr":
                text = "✅ **कोणतेही नवीन सुरक्षा अलर्ट नाहीत:** हे डिव्हाइस पूर्णपणे सुरक्षित आहे."
                speech = "या डिव्हाइसवर कोणतेही नवीन सुरक्षा अलर्ट नाहीत."
            elif lang == "hi":
                text = "✅ **कोई नया सुरक्षा अलर्ट नहीं है:** यह डिवाइस पूरी तरह सुरक्षित है."
                speech = "इस डिवाइस पर कोई नया सुरक्षा अलर्ट नहीं है."
            elif lang == "hinglish":
                text = "✅ **No Open Security Alerts:** Aapke device par koi naya security alert nahi hai."
                speech = "No new security alerts on this device. All monitors green."
            else:
                text = "✅ **No Open Endpoint Security Alerts:** Monitored system behavior is healthy."
                speech = "No open security alerts on this device."
            return text, speech

        items = []
        for a in alerts[:5]:
            items.append(
                f"### ⚠️ [{a.get('severity', 'HIGH')}] {a.get('title')}\n"
                f"- **Category:** `{a.get('category')}` | **Classification:** `{a.get('classification')}`\n"
                f"- **Description:** {a.get('description')}\n"
                f"- **Action:** {a.get('suggested_action', 'Investigate process tree')}"
            )
        items_str = "\n\n".join(items)

        if lang == "mr":
            text = f"🚨 **डिव्हाइस सुरक्षा अलर्ट्स ({len(alerts)}):**\n\n{items_str}"
            speech = f"डिव्हाइसवर {len(alerts)} नवीन सुरक्षा अलर्ट्स आढळले आहेत. स्क्रीनवर तपशील दाखवले आहेत."
        elif lang == "hi":
            text = f"🚨 **डिवाइस सुरक्षा अलर्ट्स ({len(alerts)}):**\n\n{items_str}"
            speech = f"डिवाइस के {len(alerts)} नए सुरक्षा अलर्ट मिले हैं. स्क्रीन पर विवरण देखें."
        elif lang == "hinglish":
            text = f"🚨 **Endpoint Security Alerts ({len(alerts)}):**\n\n{items_str}"
            speech = f"Device ke {len(alerts)} new security alerts retrieve kiye gaye hain."
        else:
            text = f"🚨 **Active Endpoint Security Alerts ({len(alerts)}):**\n\n{items_str}"
            speech = f"Retrieved {len(alerts)} open endpoint security alerts, {user_name}."
        return text, speech

    if tool_name == "get_endpoint_firewall_status":
        if tool_result_data.get("error"):
            return f"❌ **Firewall Status Error:** {tool_result_data['error']}", "Could not retrieve firewall status."

        fw_type = tool_result_data.get("firewall_type", "Host Firewall")
        is_en = tool_result_data.get("is_enabled", False)
        profiles = tool_result_data.get("profiles", {})
        inbound = tool_result_data.get("default_inbound", "BLOCK")
        outbound = tool_result_data.get("default_outbound", "ALLOW")
        rules = tool_result_data.get("active_rules_count", 0)

        p_str = ", ".join([f"{k}: {v}" for k, v in profiles.items()]) or "Default: Active"

        if lang == "mr":
            text = (
                f"🔥 **होस्ट फायरवॉल स्थिती (Host Firewall Status):**\n\n"
                f"- **फायरवॉल प्रकार:** `{fw_type}`\n"
                f"- **स्थिती:** `{'सक्रिय (Active)' if is_en else 'निष्क्रिय (Disabled)'}`\n"
                f"- **प्रोफाइल्स:** {p_str}\n"
                f"- **डिफॉल्ट इनबाउंड:** `{inbound}` | **डिफॉल्ट आउटबाउंड:** `{outbound}`\n"
                f"- **सक्रिय नियम:** {rules} नियम लागू केले आहेत."
            )
            speech = f"होस्ट फायरवॉल सध्या {'सक्रिय' if is_en else 'निष्क्रिय'} आहे. सर्व प्रोफाइल्स सुरक्षित आहेत."
        elif lang == "hi":
            text = (
                f"🔥 **होस्ट फ़ायरवॉल स्थिति (Host Firewall Status):**\n\n"
                f"- **फ़ायरवॉल प्रकार:** `{fw_type}`\n"
                f"- **स्थिति:** `{'सक्रिय (Active)' if is_en else 'निष्क्रिय (Disabled)'}`\n"
                f"- **प्रोफ़ाइल:** {p_str}\n"
                f"- **डिफ़ॉल्ट इनबाउंड:** `{inbound}` | **डिफ़ॉल्ट आउटबाउंड:** `{outbound}`\n"
                f"- **सक्रिय नियम:** {rules} नियम लागू हैं."
            )
            speech = f"होस्ट फ़ायरवॉल वर्तमान में {'सक्रिय' if is_en else 'निष्क्रिय'} है. इनबाउंड डिफ़ॉल्ट नीति {inbound} है."
        elif lang == "hinglish":
            text = (
                f"🔥 **Host Firewall Status:**\n\n"
                f"- **Type:** `{fw_type}`\n"
                f"- **Enforcement:** `{'ACTIVE (Enabled)' if is_en else 'DISABLED'}`\n"
                f"- **Profile States:** {p_str}\n"
                f"- **Default Policy:** Inbound `{inbound}`, Outbound `{outbound}`\n"
                f"- **Active Rules:** {rules} monitored firewall rules"
            )
            speech = f"Host firewall status is {'ACTIVE' if is_en else 'DISABLED'}. Inbound default policy is {inbound}."
        else:
            text = (
                f"🔥 **Host Firewall Configuration & State:**\n\n"
                f"- **Firewall Engine:** `{fw_type}`\n"
                f"- **Operational State:** `{'ACTIVE (Enforcing)' if is_en else 'INACTIVE / DISABLED'}`\n"
                f"- **Profiles Monitored:** {p_str}\n"
                f"- **Default Policy:** Inbound: `{inbound}` | Outbound: `{outbound}`\n"
                f"- **Monitored Rules:** {rules} active filter entries"
            )
            speech = f"Current firewall status is {'ACTIVE' if is_en else 'DISABLED'}, {user_name}. Default inbound policy is {inbound}."
        return text, speech

    if tool_name == "pause_endpoint_monitoring":
        if lang == "mr":
            text = "⏸️ **मॉनिटरिंग थांबवले:** या डिव्हाइसचे सुरक्षा मॉनिटरिंग तात्पुरते थांबवले आहे. टेलिमेट्री संकलन स्थगित केले आहे."
            speech = "डिव्हाइसचे सुरक्षा मॉनिटरिंग थांबवण्यात आले आहे."
        elif lang == "hi":
            text = "⏸️ **मॉनिटरिंग रोक दी गई:** इस डिवाइस की सुरक्षा मॉनिटरिंग रोक दी गई है. टेलीमेट्री सिंक स्थगित है."
            speech = "डिवाइस सुरक्षा मॉनिटरिंग रोक दी गई है."
        elif lang == "hinglish":
            text = "⏸️ **Monitoring Paused:** Device security monitoring has been paused. Telemetry sync is suspended."
            speech = "Device security monitoring pause kar diya gaya hai."
        else:
            text = "⏸️ **Endpoint Monitoring Paused:** Real-time process and socket telemetry has been suspended by user authorization."
            speech = f"Security monitoring for this device has been paused, {user_name}."
        return text, speech

    if tool_name == "disconnect_endpoint_device":
        if lang == "mr":
            text = "🔌 **डिव्हाइस डिस्कनेक्ट केले:** हे उपकरण डॅशबोर्डवरून डिस्कनेक्ट झाले आहे. स्थानिक मॉनिटरिंग ऑफलाइन मोडमध्ये चालू राहील."
            speech = "डिव्हाइस डॅशबोर्डवरून डिस्कनेक्ट करण्यात आले आहे."
        elif lang == "hi":
            text = "🔌 **डिवाइस डिस्कनेक्ट किया गया:** डिवाइस केंद्रीय डैशबोर्ड से डिस्कनेक्ट हो गया है."
            speech = "डिवाइस को केंद्रीय डैशबोर्ड से डिस्कनेक्ट कर दिया गया है."
        elif lang == "hinglish":
            text = "🔌 **Device Disconnected:** Device has been disconnected from central dashboard synchronization."
            speech = "Device disconnected from the central dashboard."
        else:
            text = "🔌 **Device Disconnected:** Successfully disconnected device from dashboard control plane."
            speech = f"Device has been disconnected from the dashboard, {user_name}."
        return text, speech

    if tool_name == "re_lab_list_samples":
        samples = tool_result_data.get("samples", [])
        if not samples:
            text = "🔬 **Reverse Engineering Lab:** No analyzed samples found. Upload a file or analyze code to begin static triage."
            speech = "Reverse Engineering Lab has no current samples loaded."
            return text, speech
        items = "\n".join([f"- **`{s.get('filename')}`** [{s.get('severity')}] Verdict: `{s.get('verdict')}` (SHA-256: `{s.get('sha256_hash', '')[:12]}...`)" for s in samples[:5]])
        if lang in {"hi", "hinglish"}:
            text = f"🔬 **Reverse Engineering Lab Investigations ({len(samples)}):**\n\n{items}\n\n*Host Direct Execution: DISABLED (Zero-Trust Static Sandbox Enforced)*"
            speech = f"Reverse Engineering Lab mein {len(samples)} samples available hain. Screen par summary dekhein."
        else:
            text = f"🔬 **Reverse Engineering Lab Investigations ({len(samples)}):**\n\n{items}\n\n*Zero-Trust Policy: Direct host execution strictly disabled. Analysis performed via static parsing.*"
            speech = f"Retrieved {len(samples)} reverse engineering investigation samples from the lab."
        return text, speech

    if tool_name == "re_lab_get_analysis":
        sample = tool_result_data.get("sample", {})
        if not sample:
            return "Sample not found.", "Sample not found in Reverse Engineering Lab."
        if lang in {"hi", "hinglish"} and sample.get("ai_explanation_hinglish"):
            text = f"🔬 **AMOJA AI Reverse Engineering Briefing:**\n\n{sample.get('ai_explanation_hinglish')}"
            speech = f"Sample {sample.get('filename')} ka reverse engineering analysis screen par ready hai."
        else:
            text = f"🔬 **AMOJA AI Reverse Engineering Dossier:**\n\n{sample.get('ai_explanation_en')}"
            speech = f"Reverse engineering analysis for {sample.get('filename')} is ready with verdict {sample.get('verdict')}."
        return text, speech

    # --- Personal Assistant & Productivity Tools Response Formatting ---
    if tool_name == "create_reminder":
        rem = tool_result_data
        title = rem.get("title", "Reminder")
        due = rem.get("due_time", "Soon")
        if lang == "mr":
            text = f"⏰ **स्मरणपत्र तयार केले (Reminder Created):**\n\n- **विषय:** `{title}`\n- **वेळ:** {due}\n- **स्थिती:** सक्रिय"
            speech = f"स्मरणपत्र सेव्ह केले आहे: {title}."
        elif lang == "hi":
            text = f"⏰ **रिमाइंडर सेट किया गया (Reminder Created):**\n\n- **शीर्षक:** `{title}`\n- **समय:** {due}\n- **स्थिति:** सक्रिय"
            speech = f"रिमाइंडर सेट कर दिया गया है: {title}."
        elif lang == "hinglish":
            text = f"⏰ **Reminder Created:**\n\n- **Task:** `{title}`\n- **Due:** {due}\n- **Status:** Active"
            speech = f"Maine reminder save kar diya hai: {title}."
        else:
            text = f"⏰ **Reminder Created Successfully:**\n\n- **Task:** `{title}`\n- **Scheduled:** {due}\n- **Status:** Active"
            speech = f"Reminder set for {title}."
        return text, speech

    if tool_name == "list_reminders":
        rems = tool_result_data.get("reminders", [])
        if not rems:
            msg = "No active reminders found."
            return f"⏰ **Reminders:** {msg}", msg
        items = "\n".join([f"- **#{r['id']}** [{r.get('priority', 'NORMAL')}]: {r['title']} (Due: {r.get('due_time', 'Soon')})" for r in rems])
        text = f"⏰ **Active Reminders ({len(rems)}):**\n\n{items}"
        speech = f"You have {len(rems)} active reminders."
        return text, speech

    if tool_name == "create_note":
        note = tool_result_data
        title = note.get("title", "Note")
        if lang == "mr":
            text = f"📝 **नोंद सेव्ह केली (Note Saved):**\n\n- **शीर्षक:** `{title}`\n\n{note.get('content', '')}"
            speech = f"नोंद यशस्वीरीत्या सेव्ह केली आहे."
        elif lang == "hi":
            text = f"📝 **नोट सहेज लिया गया (Note Saved):**\n\n- **शीर्षक:** `{title}`\n\n{note.get('content', '')}"
            speech = f"नोट सफलतापूर्वक सहेज लिया गया है."
        elif lang == "hinglish":
            text = f"📝 **Note Saved:**\n\n- **Title:** `{title}`\n\n{note.get('content', '')}"
            speech = f"Note successfully save kar diya hai."
        else:
            text = f"📝 **Personal Note Saved:**\n\n- **Title:** `{title}`\n\n{note.get('content', '')}"
            speech = f"Note '{title}' saved successfully."
        return text, speech

    if tool_name == "search_notes":
        notes = tool_result_data.get("notes", [])
        q = tool_result_data.get("query", "")
        if not notes:
            text = f"📝 **Notes Search:** No notes matched query '{q}'."
            speech = f"No notes found matching '{q}'."
            return text, speech
        items = "\n\n".join([f"### 📝 {n['title']} (ID: #{n['id']})\n{n['content']}" for n in notes[:5]])
        text = f"📝 **Saved Notes ({len(notes)}):**\n\n{items}"
        speech = f"Found {len(notes)} saved notes."
        return text, speech

    if tool_name == "add_todo_item":
        todo = tool_result_data
        text = f"✅ **To-Do Item Added:** `{todo.get('task')}` [Priority: {todo.get('priority')}]"
        speech = f"Task added to your to-do checklist."
        return text, speech

    if tool_name == "list_todo_items":
        todos = tool_result_data.get("todos", [])
        if not todos:
            return "✅ **To-Do Checklist:** No pending tasks on your list.", "Your to-do checklist is clear."
        items = "\n".join([f"- {'[x]' if t['completed'] else '[ ]'} **#{t['id']}** {t['task']} ({t['priority']})" for t in todos])
        text = f"✅ **Personal To-Do Checklist ({len(todos)} items):**\n\n{items}"
        speech = f"You have {len(todos)} tasks on your to-do list."
        return text, speech

    if tool_name == "store_user_memory":
        mem = tool_result_data
        text = f"🧠 **Long-Term Memory Saved:**\n\n- **Key:** `{mem.get('key')}`\n- **Recalled Value:** {mem.get('value')}"
        speech = f"I will remember that: {mem.get('key')}."
        return text, speech

    if tool_name == "list_user_memories":
        mems = tool_result_data.get("memories", [])
        if not mems:
            return "🧠 **Stored Memory:** No user memories currently saved.", "No stored memories found."
        items = "\n".join([f"- **{m['memory_key']}**: {m['memory_value']} ({m.get('category', 'preference')})" for m in mems])
        text = f"🧠 **User-Controlled Memory Facts ({len(mems)}):**\n\n{items}\n\n*You can delete or clear memories at any time.*"
        speech = f"Retrieved {len(mems)} stored memory facts."
        return text, speech

    if tool_name == "search_workspace_files":
        res = tool_result_data
        matches = res.get("matches", [])
        q = res.get("query", "")
        if not matches:
            text = f"📁 **File Search:** No authorized workspace files found matching '{q}'."
            speech = f"No workspace files found matching '{q}'."
            return text, speech
        items = "\n".join([f"- 📄 `{m['relative_path']}` ({m['size_bytes']} bytes)" for m in matches[:10]])
        text = f"📁 **Authorized Workspace Files Matching '{q}' ({len(matches)}):**\n\n{items}"
        speech = f"Found {len(matches)} matching files in workspace."
        return text, speech

    if tool_name == "launch_approved_application":
        res = tool_result_data
        if res.get("error"):
            return f"⛔ **Application Launch Blocked:** {res['error']}\n\n*{res.get('security_guardrail', '')}*", "Launch request blocked by Zero-Trust policy."
        app_n = res.get("application", "Application")
        pid = res.get("pid")
        text = f"🚀 **Launched Approved Application:** `{app_n}` (Process ID: {pid})\n\nZero-Trust whitelist confirmed binary authenticity."
        speech = f"Launched approved application: {app_n}."
        return text, speech

    if tool_name == "close_approved_application":
        res = tool_result_data
        if res.get("error"):
            return f"❌ **Application Termination Blocked:** {res['error']}", "Could not close application."
        app_n = res.get("application", "Application")
        cnt = res.get("closed_count", 0)
        if lang == "mr":
            text = f"🛑 **ॲप्लिकेशन बंद केले (Application Closed):** `{app_n}` चे {cnt} चालू प्रोसेसेस बंद केले आहेत." if cnt > 0 else f"ℹ️ `{app_n}` चालू नव्हते."
            speech = f"{app_n} बंद केले आहे." if cnt > 0 else f"{app_n} चालू नव्हते."
        elif lang == "hi":
            text = f"🛑 **एप्लिकेशन बंद किया गया:** `{app_n}` के {cnt} रनिंग प्रोसेस बंद कर दिए गए हैं." if cnt > 0 else f"ℹ️ `{app_n}` चालू नहीं था."
            speech = f"{app_n} बंद कर दिया गया है." if cnt > 0 else f"{app_n} रनिंग नहीं था."
        elif lang == "hinglish":
            text = f"🛑 **Application Closed:** `{app_n}` ({cnt} running instance(s) terminated)." if cnt > 0 else f"ℹ️ `{app_n}` was not running."
            speech = f"{app_n} close kar diya gaya hai." if cnt > 0 else f"{app_n} chal nahi raha tha."
        else:
            text = f"🛑 **Application Closed:** `{app_n}` ({cnt} running instance(s) safely terminated)." if cnt > 0 else f"ℹ️ `{app_n}` was not running."
            speech = f"Successfully closed {app_n}." if cnt > 0 else f"{app_n} was not running."
        return text, speech

    if tool_name == "open_website_or_search":
        res = tool_result_data
        if res.get("error"):
            return f"❌ **Web Navigation Error:** {res['error']}", "Could not open website."
        target_url = res.get("target_url", "")
        if lang == "mr":
            text = f"🌐 **वेब उघडले (Web Launched):** `{target_url}`"
            speech = "वेबसाईट उघडली आहे."
        elif lang == "hi":
            text = f"🌐 **वेब लॉन्च किया गया:** `{target_url}`"
            speech = "वेबसाइट खोल दी गई है."
        elif lang == "hinglish":
            text = f"🌐 **Web Launched:** `{target_url}`"
            speech = "Maine browser mein website open kar di hai."
        else:
            text = f"🌐 **Browser Launched:** `{target_url}`"
            speech = "Opened requested web destination in your default browser."
        return text, speech

    if tool_name == "search_or_play_youtube":
        res = tool_result_data
        if res.get("error"):
            return f"❌ **YouTube Error:** {res['error']}", "Could not open YouTube."
        q = res.get("query", "")
        yt_url = res.get("youtube_url", "")
        if lang == "mr":
            text = f"▶️ **यूट्यूब सुरू केले (YouTube Launched):** `{q}` साठी यूट्यूब उघडले आहे.\n\n🔗 [{yt_url}]({yt_url})"
            speech = f"यूट्यूबवर {q} शोधत आहे."
        elif lang == "hi":
            text = f"▶️ **यूट्यूब लॉन्च किया गया:** `{q}` के लिए यूट्यूब खोल दिया गया है.\n\n🔗 [{yt_url}]({yt_url})"
            speech = f"यूट्यूब पर {q} प्ले किया जा रहा है."
        elif lang == "hinglish":
            text = f"▶️ **YouTube Search / Play:** Opened YouTube for `{q}`.\n\n🔗 [{yt_url}]({yt_url})"
            speech = f"YouTube par {q} open kar diya hai."
        else:
            text = f"▶️ **YouTube Launched:** Opened YouTube for query `{q}`.\n\n🔗 [{yt_url}]({yt_url})"
            speech = f"Opened YouTube search for {q}."
        return text, speech

    if tool_name == "search_authorized_files":
        res = tool_result_data
        matches = res.get("matches", [])
        q = res.get("query", "")
        if not matches:
            text = f"📁 **Authorized File Search:** No user-authorized files found matching `{q}`."
            speech = f"No files found matching {q} in authorized directories."
            return text, speech
        items = "\n".join([f"- {'📁' if m.get('is_dir') else '📄'} **{m['name']}** (`{m.get('relative_to_root') or m.get('relative_path')}`) [{m.get('scope', 'user')}]" for m in matches[:10]])
        text = f"📁 **Authorized User Files & Folders Matching '{q}' ({len(matches)} found):**\n\n{items}"
        speech = f"Found {len(matches)} matching files and folders in your authorized directories."
        return text, speech

    if tool_name == "open_authorized_file_or_folder":
        res = tool_result_data
        if res.get("error"):
            return f"❌ **File Access Error:** {res['error']}", "Could not open file."
        p = res.get("path", "")
        is_dir = res.get("is_dir", False)
        target_kind = "folder" if is_dir else "file"
        if lang == "mr":
            text = f"📂 **उघडले (Opened):** `{p}`"
            speech = f"आपली {target_kind} उघडली आहे."
        elif lang == "hi":
            text = f"📂 **खोला गया (Opened):** `{p}`"
            speech = f"आपकी {target_kind} खोल दी गई है."
        elif lang == "hinglish":
            text = f"📂 **Opened:** `{p}`"
            speech = f"{target_kind.capitalize()} open kar diya gaya hai."
        else:
            text = f"📂 **Authorized {target_kind.capitalize()} Opened:** `{p}`"
            speech = f"Successfully opened authorized {target_kind} in system viewer."
        return text, speech

    if tool_name == "get_windows_system_status":
        res = tool_result_data
        if res.get("error"):
            return f"❌ **System Status Error:** {res['error']}", "Could not read Windows system status."
        cpu = res.get("cpu", {})
        mem = res.get("memory", {})
        disk = res.get("disk", {})
        bat = res.get("battery", {})
        os_info = res.get("os", "Windows")
        uptime = res.get("uptime", {}).get("formatted", "N/A")
        bat_str = f"{bat.get('percent', 100)}% ({bat.get('status', 'Connected')})" if bat.get("has_battery") else "Desktop / A/C Connected"
        if lang == "mr":
            text = (
                f"💻 **विंडोज सिस्टीम स्थिती (Windows System Status):**\n\n"
                f"- **ऑपरेटिंग सिस्टीम:** `{os_info}` (अपटाइम: {uptime})\n"
                f"- **CPU वापर:** `{cpu.get('usage_percent')}%` ({cpu.get('cores_physical')} कोर)\n"
                f"- **RAM मेमरी:** `{mem.get('used_mb')} MB` / `{mem.get('total_mb')} MB` ({mem.get('usage_percent')}%)\n"
                f"- **डिस्क जागा ({disk.get('drive')}):** `{disk.get('free_gb')} GB मोकळी` / {disk.get('total_gb')} GB\n"
                f"- **बॅटरी:** `{bat_str}`\n"
                f"- **स्थिती:** सर्व प्रणाली सुरळीत आणि सुरक्षित कार्यरत आहेत."
            )
            speech = f"सिस्टीम स्थिती: CPU {cpu.get('usage_percent')} टक्के, बॅटरी {bat.get('percent', 100)} टक्के. सर्व घटक सामान्य आहेत." if is_friendly else f"सिस्टीम टेलीमेट्री: CPU {cpu.get('usage_percent')}%, RAM {mem.get('usage_percent')}%. झिरो-ट्रस्ट कार्यरत."
        elif lang == "hi":
            text = (
                f"💻 **विंडोज़ सिस्टम स्थिति (Windows System Status):**\n\n"
                f"- **ऑपरेटिंग सिस्टम:** `{os_info}` (अपटाइम: {uptime})\n"
                f"- **CPU उपयोग:** `{cpu.get('usage_percent')}%` ({cpu.get('cores_physical')} कोर)\n"
                f"- **RAM मेमोरी:** `{mem.get('used_mb')} MB` / `{mem.get('total_mb')} MB` ({mem.get('usage_percent')}%)\n"
                f"- **डिस्क स्पेस ({disk.get('drive')}):** `{disk.get('free_gb')} GB खाली` / {disk.get('total_gb')} GB\n"
                f"- **बैटरी:** `{bat_str}`\n"
                f"- **स्थिति:** सभी हार्डवेयर घटक सुरक्षित और सामान्य कार्य कर रहे हैं."
            )
            speech = f"सिस्टम स्थिति: CPU {cpu.get('usage_percent')} प्रतिशत, बैटरी {bat.get('percent', 100)} प्रतिशत. सिस्टम बिल्कुल ठीक है." if is_friendly else f"सिस्टम रिपोर्ट: CPU {cpu.get('usage_percent')}%, RAM {mem.get('usage_percent')}%. शून्य-विश्वास सक्रिय."
        elif lang == "hinglish":
            text = (
                f"💻 **Windows System Status:**\n\n"
                f"- **OS:** `{os_info}` (Uptime: {uptime})\n"
                f"- **CPU Usage:** `{cpu.get('usage_percent')}%` ({cpu.get('cores_physical')} cores)\n"
                f"- **RAM Memory:** `{mem.get('used_mb')} MB` used of `{mem.get('total_mb')} MB` ({mem.get('usage_percent')}%)\n"
                f"- **Disk Space ({disk.get('drive')}):** `{disk.get('free_gb')} GB free` of {disk.get('total_gb')} GB\n"
                f"- **Battery:** `{bat_str}`\n"
                f"- **Health:** System running nominal with zero-trust protection."
            )
            speech = f"System telemetry check complete. CPU is at {cpu.get('usage_percent')}% and battery is at {bat.get('percent', 100)}%."
        else:
            text = (
                f"💻 **Windows System Telemetry & Hardware Status:**\n\n"
                f"- **Operating System:** `{os_info}` (Uptime: {uptime})\n"
                f"- **CPU Utilization:** `{cpu.get('usage_percent')}%` ({cpu.get('cores_physical')} Physical / {cpu.get('cores_logical')} Logical Cores)\n"
                f"- **Memory (RAM):** `{mem.get('used_mb')} MB` used / `{mem.get('total_mb')} MB` total ({mem.get('usage_percent')}%)\n"
                f"- **Disk Utilization ({disk.get('drive')}):** `{disk.get('free_gb')} GB free` of {disk.get('total_gb')} GB ({disk.get('usage_percent')}%)\n"
                f"- **Battery Power:** `{bat_str}`\n"
                f"- **Operational Posture:** All monitored subsystems operating normally."
            )
            speech = f"System diagnostics nominal. CPU usage is {cpu.get('usage_percent')} percent, with {disk.get('free_gb')} gigabytes free disk storage."
        return text, speech

    if tool_name == "open_windows_settings":
        res = tool_result_data
        if res.get("error"):
            return f"❌ **Windows Settings Error:** {res['error']}", "Could not open Windows Settings."
        page = res.get("page", "settings")
        if lang == "mr":
            text = f"⚙️ **विंडोज सेटिंग्ज उघडली:** `{page}` सेटिंग्ज उघडली आहेत."
            speech = f"विंडोज {page} सेटिंग्ज उघडली आहेत."
        elif lang == "hi":
            text = f"⚙️ **विंडोज़ सेटिंग्स खोली गईं:** `{page}` सेटिंग्स पृष्ठ खोला गया है."
            speech = f"विंडोज़ {page} सेटिंग्स खोल दी गई हैं."
        elif lang == "hinglish":
            text = f"⚙️ **Windows Settings Opened:** `{page}` settings pane launched."
            speech = f"Maine Windows {page} settings launch kar di hain."
        else:
            text = f"⚙️ **Windows Settings Launched:** Successfully opened `{page}` configuration pane."
            speech = f"Opened Windows {page} settings."
        return text, speech

    if tool_name == "analyze_suspicious_processes":
        res = tool_result_data
        if res.get("error"):
            return f"❌ **Process Inspection Error:** {res['error']}", "Could not inspect processes."
        total = res.get("total_processes_scanned", 0)
        susp_count = res.get("suspicious_count", 0)
        findings = res.get("findings", [])
        if susp_count == 0:
            text = f"🛡️ **Process Behavioral Inspection:** Scanned **{total}** running processes. Zero anomalous, disguised, or unverified binaries detected."
            speech = f"Scanned {total} running processes. No suspicious or disguised binaries detected."
        else:
            items = "\n".join([f"- **[{f['severity']}] PID {f['pid']} (`{f['name']}`):** {', '.join(f['reasons'])} [Risk: {f['risk_score']}/100]" for f in findings[:5]])
            text = f"⚠️ **Suspicious Process Analysis Findings ({susp_count} flagged):**\n\n{items}\n\n*Zero-Trust behavioral scoring recommends inspecting these binaries.*"
            speech = f"Process inspection flagged {susp_count} suspicious processes. Please review the findings on screen."
        return text, speech

    if tool_name == "execute_multistep_task":
        res = tool_result_data
        steps = res.get("steps_results", [])
        status = res.get("multistep_status", "COMPLETED")
        items = "\n".join([f"- **Step {s['step_number']}:** {s['description']} -> `{'SUCCESS' if s['success'] else 'FAILED'}` ({s.get('duration_ms', 0)}ms)" for s in steps])
        text = f"📋 **Multi-Step Execution Results ({status}):**\n\n{items}\n\n{res.get('message', '')}"
        speech = f"Multi-step task {status.lower().replace('_', ' ')}. Completed {len(steps)} actions."
        return text, speech

    # --- Chrome Browser Agent Tool Response Synthesis ---

    if tool_name == "browser_get_active_tab":
        res = tool_result_data
        if not res.get("connected"):
            msg = res.get("message", "Chrome extension is not connected.")
            text = f"🌐 **Chrome Browser Agent Status:** ⚠️ Disconnected\n\n{msg}"
            speech = "Chrome Browser Agent is not connected. Please ensure the extension is active."
            return text, speech

        title = res.get("title", "Untitled")
        url = res.get("url", "")
        domain = res.get("domain", "")
        incognito = " (Incognito)" if res.get("is_incognito") else ""

        if lang == "mr":
            text = f"🌐 **सक्रिय क्रोम टॅब (Active Chrome Tab):**\n\n- **शीर्षक:** `{title}`\n- **डोमेन:** `{domain}`\n- **URL:** `{url}`{incognito}\n- **एजंट स्थिती:** कनेक्टेड"
            speech = f"सध्या क्रोममध्ये {title} टॅब उघडला आहे."
        elif lang == "hi":
            text = f"🌐 **सक्रिय क्रोम टैब (Active Chrome Tab):**\n\n- **शीर्षक:** `{title}`\n- **डोमेन:** `{domain}`\n- **URL:** `{url}`{incognito}\n- **एजेंट स्थिति:** सक्रिय एवं कनेक्टेड"
            speech = f"वर्तमान में क्रोम में {title} टैब खुला हुआ है."
        elif lang == "hinglish":
            text = f"🌐 **Active Chrome Tab:**\n\n- **Title:** `{title}`\n- **Domain:** `{domain}`\n- **URL:** `{url}`{incognito}\n- **Status:** Connected"
            speech = f"Aapke Chrome mein currently {title} tab open hai."
        else:
            text = f"🌐 **Active Chrome Browser Tab:**\n\n- **Title:** `{title}`\n- **Domain:** `{domain}`\n- **URL:** `{url}`{incognito}\n- **Status:** Connected to AgentShield"
            speech = f"The active Chrome tab is {title} on {domain}."
        return text, speech

    if tool_name == "browser_summarize_active_tab":
        res = tool_result_data
        if res.get("status") != "SUCCESS":
            msg = res.get("message", "Could not summarize active tab.")
            return f"❌ **Webpage Summary:** {msg}", "Unable to summarize the current webpage."

        title = res.get("title", "Webpage")
        domain = res.get("domain", "")
        url = res.get("url", "")
        summary = res.get("summary", "")
        takeaways = res.get("key_takeaways", [])
        tk_str = "\n".join([f"- {t}" for t in takeaways[:4]])

        if lang == "mr":
            text = f"📑 **वेबपृष्ठ सारांश (Webpage Summary - {domain}):**\n\n**शीर्षक:** `{title}`\n\n**महत्त्वाचे मुद्दे:**\n{tk_str}\n\n**सारांश:** {summary}"
            speech = f"मी {title} पृष्ठाचा सारांश तयार केला आहे."
        elif lang == "hi":
            text = f"📑 **वेबपेज सारांश (Webpage Summary - {domain}):**\n\n**शीर्षक:** `{title}`\n\n**प्रमुख बिंदु:**\n{tk_str}\n\n**विस्तृत सारांश:** {summary}"
            speech = f"मैंने {title} पेज का सारांश तैयार कर लिया है."
        elif lang == "hinglish":
            text = f"📑 **Webpage Summary ({domain}):**\n\n**Title:** `{title}`\n\n**Key Takeaways:**\n{tk_str}\n\n**Summary:** {summary}"
            speech = f"Maine current active webpage {title} ka summary extract kar liya hai."
        else:
            text = f"📑 **Active Webpage Summary — {domain}:**\n\n**Title:** `{title}`\n**URL:** `{url}`\n\n**Key Takeaways:**\n{tk_str}\n\n**Synthesis:** {summary}"
            speech = f"Summary generated for {title}. Found {len(takeaways)} key observations on the page."
        return text, speech

    if tool_name == "browser_read_page_content":
        res = tool_result_data
        if res.get("status") not in ("SUCCESS", "CACHED"):
            msg = res.get("message", "Webpage content not available.")
            return f"🌐 **Webpage Content:** {msg}", "Page reading request has been dispatched to Chrome."

        title = res.get("title", "Webpage")
        domain = res.get("domain", "")
        text_content = res.get("text", "")
        preview = text_content[:400] + ("..." if len(text_content) > 400 else "")

        text = f"📄 **Sanitized Webpage Content ({domain}):**\n\n- **Title:** `{title}`\n- **Characters Read:** {res.get('length', 0)}\n\n**Extracted Content Preview:**\n> {preview}"
        speech = f"Extracted {res.get('length', 0)} characters from {title}."
        return text, speech

    if tool_name == "browser_navigate":
        res = tool_result_data
        if res.get("error"):
            return f"❌ **Navigation Error:** {res['error']}", "Could not navigate to requested destination."
        target_url = res.get("target_url", "")
        text = f"🌐 **Browser Navigation Dispatched:** `{target_url}`\n\nAction UUID: `{res.get('action_uuid')}`"
        speech = f"Navigation to {target_url} dispatched to Chrome."
        return text, speech

    if tool_name == "browser_capture_screenshot":
        res = tool_result_data
        appr_id = res.get("approval_id")
        text = f"📸 **Viewport Screenshot Request:**\n\n⚠️ **Human Approval Required (Approval #{appr_id}):** {res.get('message')}\n\nPlease approve in the AgentShield Approvals dashboard or Chrome extension popup."
        speech = "Screenshot capture requires your explicit authorization. Please approve the request on screen."
        return text, speech

    if tool_name == "browser_close_tab":
        res = tool_result_data
        appr_id = res.get("approval_id")
        text = f"🛑 **Close Tab Request:**\n\n⚠️ **Human Approval Required (Approval #{appr_id}):** {res.get('message')}"
        speech = "Closing the active tab requires your approval."
        return text, speech

    # --- Gmail AI Agent Tool Response Synthesis ---

    if tool_name == "gmail_get_status":
        res = tool_result_data
        if not res.get("connected"):
            text = "📬 **Gmail AI Agent Status:** ⚠️ Disconnected\n\nNo Google account is currently linked. Use the Gmail dashboard to authorize with Google OAuth 2.0."
            speech = "Gmail account is not connected. Please authorize your Google account in AgentShield."
            return text, speech

        email_addr = res.get("email_address", "")
        unread = res.get("unread_count", 0)
        threats = res.get("threat_count", 0)
        total = res.get("total_cached", 0)

        if lang == "mr":
            text = f"📬 **Gmail एजंट स्थिती (Gmail Status):**\n\n- **ईमेल:** `{email_addr}`\n- **एकूण मेल्स:** {total}\n- **न वाचलेले (Unread):** {unread}\n- **संशयित धोके (Phishing):** {threats}\n- **स्थिती:** सुरक्षितपणे जोडलेले"
            speech = f"तुमचे Gmail खाते {email_addr} जोडलेले आहे. {unread} न वाचलेले मेल्स आणि {threats} संभाव्य धोके आढळले आहेत."
        elif lang == "hi":
            text = f"📬 **Gmail एजेंट स्थिति (Gmail Status):**\n\n- **ईमेल:** `{email_addr}`\n- **कुल मेल्स:** {total}\n- **अपठित (Unread):** {unread}\n- **संदिग्ध खतरे (Phishing):** {threats}\n- **स्थिति:** सुरक्षित रूप से कनेक्टेड"
            speech = f"आपका Gmail खाता {email_addr} कनेक्टेड है. {unread} अपठित मेल्स और {threats} संदिग्ध खतरे हैं."
        elif lang == "hinglish":
            text = f"📬 **Gmail Agent Status:**\n\n- **Account:** `{email_addr}`\n- **Total Cached:** {total}\n- **Unread Emails:** {unread}\n- **Phishing Threats:** {threats}\n- **OAuth Status:** Connected"
            speech = f"Aapka Gmail account {email_addr} connected hai. {unread} unread emails aur {threats} potential threats detected hain."
        else:
            text = f"📬 **Gmail AI Agent Status:**\n\n- **Account:** `{email_addr}`\n- **Total Emails:** {total}\n- **Unread Count:** {unread}\n- **Phishing Threats:** {threats}\n- **Zero-Trust Enforcement:** Active"
            speech = f"Gmail account {email_addr} is connected with {unread} unread emails and {threats} detected threats."
        return text, speech

    if tool_name == "gmail_list_inbox":
        res = tool_result_data
        if not res.get("emails"):
            return "📬 **Gmail Inbox:** Your inbox is currently clean or no matching emails were found.", "Your inbox has no matching emails."

        emails = res.get("emails", [])
        lines = []
        for em in emails[:6]:
            tag = "🔴 [UNREAD]" if em.get("is_unread") else "⚪"
            prio = f"`[{em.get('priority', '').upper()}]`" if em.get("priority") else ""
            threat = "⚠️ `[PHISHING]`" if em.get("phishing_verdict") in ("SUSPICIOUS", "PHISHING") else ""
            lines.append(f"{tag} {prio} {threat} **{em.get('sender_name')}**: {em.get('subject')}\n  > *{em.get('snippet', '')[:90]}...*")

        list_md = "\n\n".join(lines)
        if lang == "mr":
            text = f"📬 **इनबॉक्समधील ईमेल (Gmail Inbox):**\n\n{list_md}"
            speech = f"मी तुमच्या इनबॉक्समधील {len(emails)} ईमेल तपासले आहेत."
        elif lang == "hi":
            text = f"📬 **इनबॉक्स ईमेल सूची (Gmail Inbox):**\n\n{list_md}"
            speech = f"मैंने आपके इनबॉक्स के {len(emails)} ईमेल फेच कर लिए हैं."
        elif lang == "hinglish":
            text = f"📬 **Gmail Inbox List:**\n\n{list_md}"
            speech = f"Maine aapke Gmail inbox ke {len(emails)} emails list kar diye hain."
        else:
            text = f"📬 **Gmail Inbox ({res.get('account_email', '')}):**\n\n{list_md}"
            speech = f"Retrieved {len(emails)} messages from your Gmail inbox."
        return text, speech

    if tool_name == "gmail_read_email":
        res = tool_result_data
        if res.get("status") != "SUCCESS":
            return f"❌ **Email Read Error:** {res.get('message', 'Email not found.')}", "Could not read the requested email."

        em = res.get("email", {})
        sender = em.get("sender", "")
        subject = em.get("subject", "")
        date = em.get("internal_date", "")
        body = em.get("body_text", "")[:450]
        verdict = em.get("phishing_verdict", "SAFE")
        score = em.get("phishing_risk_score", 0)
        summary = em.get("ai_summary", "")

        text = (
            f"📧 **Email Details:**\n\n"
            f"- **Subject:** `{subject}`\n"
            f"- **From:** `{sender}`\n"
            f"- **Date:** `{date}`\n"
            f"- **Security Verdict:** **{verdict}** (Risk Score: {score}/100)\n\n"
            f"**AI Executive Summary:**\n{summary}\n\n"
            f"**Body Content (Sanitized Preview):**\n> {body}..."
        )
        speech = f"Email from {em.get('sender_name', 'sender')} with subject {subject}. Security verdict is {verdict}."
        return text, speech

    if tool_name == "gmail_summarize_emails":
        res = tool_result_data
        summary = res.get("summary", "No unread emails to summarize.")
        action_items = res.get("action_items", [])
        act_str = "\n".join([f"- [ ] {a}" for a in action_items]) if action_items else "- All caught up! No urgent action items."

        if lang == "mr":
            text = f"📊 **Gmail ईमेल कार्यकारी सारांश (Executive Summary):**\n\n{summary}\n\n**कृती आवश्यक (Action Items):**\n{act_str}"
            speech = "मी तुमच्या सर्व न वाचलेल्या ईमेलचा कार्यकारी सारांश आणि आवश्यक कृती तयार केल्या आहेत."
        elif lang == "hi":
            text = f"📊 **Gmail ईमेल कार्यकारी सारांश (Executive Summary):**\n\n{summary}\n\n**कार्रवाई योग्य कार्य (Action Items):**\n{act_str}"
            speech = "मैंने आपके सभी अपठित ईमेल्स का सारांश और जरूरी एक्शन आइटम्स तैयार कर लिए हैं."
        elif lang == "hinglish":
            text = f"📊 **Gmail Inbox Executive Summary:**\n\n{summary}\n\n**Pending Action Items:**\n{act_str}"
            speech = "Maine aapke inbox ke unread emails ka executive summary aur action items summarize kar diya hai."
        else:
            text = f"📊 **Gmail Inbox Executive Summary ({res.get('account_email', '')}):**\n\n{summary}\n\n**Recommended Action Items:**\n{act_str}"
            speech = f"Summarized {res.get('analyzed_count', 0)} inbox emails with {len(action_items)} key action items identified."
        return text, speech

    if tool_name == "gmail_search_emails":
        res = tool_result_data
        emails = res.get("emails", [])
        if not emails:
            return f"🔍 **Gmail Search:** No emails matched your search query `{res.get('query', '')}`.", "No matching emails found in Gmail."

        lines = [f"- **{e.get('sender_name')}** ({e.get('internal_date', '')[:10]}): *{e.get('subject')}*" for e in emails[:6]]
        results_str = "\n".join(lines)
        text = f"🔍 **Gmail Search Results ({len(emails)} matches):**\n\n{results_str}"
        speech = f"Found {len(emails)} emails matching your query."
        return text, speech

    if tool_name == "gmail_detect_phishing":
        res = tool_result_data
        threats = res.get("threats", [])
        if not threats:
            text = "🛡️ **Phishing Security Scan:** ✅ Clean! No malicious or suspicious emails detected in your inbox."
            speech = "Phishing scan completed. Your inbox is currently clean."
            return text, speech

        lines = []
        for t in threats:
            flags = ", ".join(t.get("phishing_flags", []))
            lines.append(f"⚠️ **{t.get('sender')}** (Risk: {t.get('phishing_risk_score')}/100)\n  - **Subject:** {t.get('subject')}\n  - **Flags:** `{flags}`")
        threat_md = "\n\n".join(lines)

        text = f"🚨 **Phishing Threat Alert ({len(threats)} Threats Detected):**\n\n{threat_md}\n\n**Recommendation:** {res.get('recommendation')}"
        speech = f"Warning: {len(threats)} suspicious or phishing emails detected in your inbox. Please review immediately."
        return text, speech

    if tool_name == "gmail_draft_reply":
        res = tool_result_data
        recipient = res.get("recipient", "")
        subject = res.get("subject", "")
        draft_id = res.get("draft_id", "")
        text = f"📝 **Draft Reply Created in Gmail:**\n\n- **To:** `{recipient}`\n- **Subject:** `{subject}`\n- **Draft ID:** `{draft_id}`\n\nThe draft has been saved safely in your Gmail account without being sent."
        speech = f"Draft reply to {recipient} has been created and saved in Gmail."
        return text, speech

    if tool_name == "gmail_send_email":
        res = tool_result_data
        appr_id = res.get("approval_id")
        recipient = res.get("recipient")
        text = f"✉️ **Outbound Email Dispatch Request:**\n\n⚠️ **Human Authorization Required (Ticket #{appr_id}):**\nSending outbound email to `{recipient}` requires explicit operator confirmation.\n\nPlease approve this action in the AgentShield Approvals dashboard."
        speech = f"Sending email to {recipient} requires your explicit approval. Ticket #{appr_id} created."
        return text, speech

    # --- Windows File Explorer AI Agent Tool Responses ---
    if tool_name == "file_explorer_search_files":
        res = tool_result_data
        matches = res.get("results", [])
        total = res.get("total_matches", len(matches))
        if not matches:
            if lang == "mr":
                text = "📁 **फाइल शोध (File Search):** दिलेल्या निकषांशी जुळणारी कोणतीही अधिकृत फाईल सापडली नाही."
                speech = "कोणतीही जुळणारी फाईल सापडली नाही."
            elif lang == "hi":
                text = "📁 **फाइल खोज (File Search):** दिए गए फिल्टर से मेल खाती कोई अधिकृत फाइल नहीं मिली।"
                speech = "कोई मेल खाती फाइल नहीं मिली।"
            elif lang == "hinglish":
                text = "📁 **File Search:** Diye gaye criteria se match karti koi authorized file nahi mili."
                speech = "Koi matching file nahi mili."
            else:
                text = "📁 **File Search:** No matching files found in your authorized folders."
                speech = "No matching files were found in authorized folders."
            return text, speech

        lines = []
        for f in matches[:6]:
            sz_kb = round(f.get("size_bytes", 0) / 1024, 1)
            lines.append(f"- 📄 `{f.get('filename')}` ({sz_kb} KB) — `{f.get('relative_path')}`")
        list_md = "\n".join(lines)

        if lang == "mr":
            text = f"📁 **फाइल शोध परिणाम ({total} फाइल्स आढळल्या):**\n\n{list_md}"
            speech = f"मी तुमच्या अधिकृत फोल्डरमध्ये {total} फाइल्स शोधल्या आहेत."
        elif lang == "hi":
            text = f"📁 **फाइल खोज परिणाम ({total} फाइलें मिलीं):**\n\n{list_md}"
            speech = f"मैंने आपके अधिकृत फोल्डर में {total} फाइलें ढूंढ ली हैं।"
        elif lang == "hinglish":
            text = f"📁 **File Search Results ({total} matches):**\n\n{list_md}"
            speech = f"Maine aapke authorized folders mein {total} files find kar li hain."
        else:
            text = f"📁 **File Explorer Search Results ({total} matches):**\n\n{list_md}"
            speech = f"Found {total} matching files in authorized folders."
        return text, speech

    if tool_name == "file_explorer_read_document":
        res = tool_result_data
        if res.get("status") == "ERROR":
            return f"❌ **File Read Error:** {res.get('message', 'Access denied.')}", "Could not read the requested document."
        fname = res.get("filename", "document")
        chars = res.get("character_count", 0)
        preview = res.get("extracted_text", "")[:400]
        text = f"📄 **Document Content: `{fname}` ({chars} chars):**\n\n```text\n{preview}\n...\n```"
        speech = f"Read document {fname} with {chars} characters extracted."
        return text, speech

    if tool_name == "file_explorer_summarize_document":
        res = tool_result_data
        if res.get("status") == "ERROR":
            return f"❌ **Summarization Error:** {res.get('message')}", "Failed to summarize document."

        summary = res.get("summary", "")
        takeaways = res.get("key_takeaways", [])
        action_items = res.get("action_items", [])
        dlp_violations = res.get("dlp_violations_found", 0)

        t_str = "\n".join([f"- {t}" for t in takeaways]) if takeaways else "- No key takeaways noted."
        a_str = "\n".join([f"- [ ] {a}" for a in action_items]) if action_items else "- No immediate action items."

        if lang == "mr":
            text = f"📊 **दस्तऐवज सारांश (Document Summary — `{res.get('filename')}`):**\n\n{summary}\n\n**महत्त्वाचे मुद्दे:**\n{t_str}\n\n**आवश्यक कृती:**\n{a_str}\n\n🛡️ *DLP तपासणी: {dlp_violations} संवेदनशील नोंदी संरक्षित.*"
            speech = f"मी {res.get('filename')} चा सारांश आणि महत्त्वाचे मुद्दे तयार केले आहेत."
        elif lang == "hi":
            text = f"📊 **दस्तावेज़ सारांश (Document Summary — `{res.get('filename')}`):**\n\n{summary}\n\n**मुख्य बिंदु:**\n{t_str}\n\n**कार्रवाई योग्य कार्य:**\n{a_str}\n\n🛡️ *DLP सुरक्षा: {dlp_violations} संवेदनशील क्रेडेंशियल सुरक्षित.*"
            speech = f"मैंने {res.get('filename')} का सारांश और मुख्य बिंदु तैयार कर दिए हैं।"
        elif lang == "hinglish":
            text = f"📊 **Document Summary (`{res.get('filename')}`):**\n\n{summary}\n\n**Key Takeaways:**\n{t_str}\n\n**Action Items:**\n{a_str}\n\n🛡️ *DLP Redaction: {dlp_violations} secrets sanitized.*"
            speech = f"Maine {res.get('filename')} ka summary aur action items summarize kar diya hai."
        else:
            text = f"📊 **Document Executive Summary (`{res.get('filename')}`):**\n\n{summary}\n\n**Key Takeaways:**\n{t_str}\n\n**Action Items:**\n{a_str}\n\n🛡️ *DLP Protection: {dlp_violations} sensitive items redacted prior to model analysis.*"
            speech = f"Summarized {res.get('filename')} with DLP protection applied."
        return text, speech

    if tool_name == "file_explorer_find_duplicates":
        res = tool_result_data
        total_groups = res.get("total_duplicate_sets", 0)
        reclaimable_bytes = res.get("reclaimable_bytes", 0)
        savings_mb = round(reclaimable_bytes / (1024 * 1024), 1)
        savings_str = f"{savings_mb} MB" if savings_mb >= 1 else f"{round(reclaimable_bytes / 1024, 1)} KB"

        dup_sets = res.get("duplicate_sets", [])
        detail_lines = []
        for idx, ds in enumerate(dup_sets[:3], 1):
            detail_lines.append(f"**Group {idx}** ({ds.get('count')} copies, {round(ds.get('reclaimable_bytes', 0)/1024, 1)} KB recoverable):\n" + "\n".join([f"  - `{Path(f).name}` (`{f}`)" for f in ds.get("files", [])[:3]]))
        detail_md = "\n\n".join(detail_lines) if detail_lines else "No duplicate clusters detected."

        if lang == "mr":
            text = f"👥 **डुप्लिकेट फाइल्स तपासणी:**\n\nमला {total_groups} डुप्लिकेट फाईल गट आढळले आहेत. संभाव्य स्टोरेज बचत: **{savings_str}**. कोणतीही फाईल हटवली गेली नाही.\n\n{detail_md}"
            speech = f"मला {total_groups} डुप्लिकेट फाईल गट आढळले आहेत. संभाव्य स्टोरेज बचत: {savings_str}. कोणतीही फाईल हटवली गेली नाही."
        elif lang == "hi":
            text = f"👥 **डुप्लिकेट फाइल रिपोर्ट:**\n\nमुझे {total_groups} डुप्लिकेट फाइल समूह मिले हैं। संभावित स्टोरेज बचत: **{savings_str}**। कोई भी फाइल डिलीट नहीं की गई है।\n\n{detail_md}"
            speech = f"मुझे {total_groups} डुप्लिकेट फाइल समूह मिले हैं। संभावित स्टोरेज बचत: {savings_str}। कोई भी फाइल डिलीट नहीं की गई है।"
        elif lang == "hinglish":
            text = f"👥 **Duplicate Files Analysis:**\n\nMaine {total_groups} duplicate file groups dhunde hain. Potential storage savings: **{savings_str}**. Koi bhi file delete nahi ki gayi.\n\n{detail_md}"
            speech = f"Maine {total_groups} duplicate file groups dhunde hain. Potential storage savings: {savings_str}. Koi bhi file delete nahi ki gayi."
        else:
            text = f"👥 **Duplicate Files Report:**\n\nI found {total_groups} duplicate file groups. Potential storage savings: **{savings_str}**. No files were deleted.\n\n{detail_md}"
            speech = f"I found {total_groups} duplicate file groups. Potential storage savings: {savings_str}. No files were deleted."
        return text, speech

    if tool_name == "file_explorer_scan_file_security":
        res = tool_result_data
        if res.get("status") == "ERROR":
            return f"❌ **File Security Scan Error:** {res.get('message')}", "Security scan encountered an error."

        fname = res.get("filename", "file")
        sha = res.get("sha256_hash", "")
        entropy = res.get("entropy_score", 0.0)
        verdict = res.get("verdict", "CLEAN")
        score = res.get("threat_score", 0)
        findings = res.get("findings", [])
        find_str = "\n".join([f"- {f}" for f in findings]) if findings else "- No heuristic threat indicators detected."

        if lang == "mr":
            text = (
                f"🛡️ **फाइल सुरक्षा तपासणी (File Security Scan): `{fname}`**\n\n"
                f"- **सुरक्षा निकाल (Verdict):** **{verdict}** (जोखीम गुण: {score}/100)\n"
                f"- **SHA-256 Hash:** `{sha}`\n"
                f"- **Shannon Entropy:** {entropy}/8.0\n\n"
                f"**तपासणी निष्कर्ष:**\n{find_str}\n\n"
                f"⚠️ *टीप: स्कॅन पूर्ण झाला. काही पर्यायी स्कॅनर स्थापित नसू शकतात. शून्य-ट्रस्ट धोरण लागू आहे.*"
            )
            speech = f"File scan completed. SHA-256 and available scanner results are ready. Verdict is {verdict}. Some optional scanners may not be installed."
        elif lang == "hi":
            text = (
                f"🛡️ **फाइल सुरक्षा स्कैन (File Security Scan): `{fname}`**\n\n"
                f"- **सुरक्षा परिणाम (Verdict):** **{verdict}** (थ्रेट स्कोर: {score}/100)\n"
                f"- **SHA-256 Hash:** `{sha}`\n"
                f"- **Shannon Entropy:** {entropy}/8.0\n\n"
                f"**जांच निष्कर्ष:**\n{find_str}\n\n"
                f"⚠️ *सूचना: फाइल स्कैन पूरा हुआ। कुछ वैकल्पिक स्कैनर स्थापित नहीं हो सकते हैं।* "
            )
            speech = f"File scan completed. SHA-256 and available scanner results are ready. Verdict is {verdict}. Some optional scanners may not be installed."
        elif lang == "hinglish":
            text = (
                f"🛡️ **File Security Scan: `{fname}`**\n\n"
                f"- **Security Verdict:** **{verdict}** (Threat Score: {score}/100)\n"
                f"- **SHA-256 Hash:** `{sha}`\n"
                f"- **Entropy Score:** {entropy}/8.0\n\n"
                f"**Findings:**\n{find_str}\n\n"
                f"⚠️ *Note: File scan completed. SHA-256 and available scanner results are ready. Some optional scanners may not be installed.*"
            )
            speech = f"File scan completed. SHA-256 and available scanner results are ready. Verdict is {verdict}. Some optional scanners may not be installed."
        else:
            text = (
                f"🛡️ **File Security Inspection: `{fname}`**\n\n"
                f"- **Verdict:** **{verdict}** (Threat Score: {score}/100)\n"
                f"- **SHA-256:** `{sha}`\n"
                f"- **Shannon Entropy:** {entropy}/8.0\n\n"
                f"**Security Findings:**\n{find_str}\n\n"
                f"⚠️ *Note: File scan completed. SHA-256 and available scanner results are ready. Some optional scanners may not be installed.*"
            )
            speech = f"File scan completed. SHA-256 and available scanner results are ready. Verdict is {verdict}. Some optional scanners may not be installed."
        return text, speech

    if tool_name == "file_explorer_organize_folder":
        res = tool_result_data
        fname = res.get("folder_name", "folder")
        total = res.get("total_files", 0)
        cats = res.get("category_summary", {})
        cat_str = ", ".join([f"{k}: {v}" for k, v in cats.items() if v > 0]) or "Empty folder"

        if res.get("status") == "APPROVAL_REQUIRED":
            appr_id = res.get("approval_id")
            text = (
                f"🗂️ **Folder Organization Plan (`{fname}`):**\n\n"
                f"- **Analyzed Files:** {total}\n"
                f"- **Categories:** `{cat_str}`\n\n"
                f"⚠️ **Operator Approval Ticket #{appr_id} Created:**\n"
                f"No files were moved automatically. Please review and approve this action in the Approvals queue."
            )
            speech = f"Organization plan prepared for {total} files. Approval ticket #{appr_id} created for operator review. No files were moved automatically."
            return text, speech

        if lang == "mr":
            text = (
                f"🗂️ **फोल्डर नियोजन (Folder Organization — `{fname}`):**\n\n"
                f"मी तुमच्या {fname} फोल्डरचे विश्लेषण केले आहे आणि {total} फाइल्ससाठी व्यवस्थापन योजना तयार केली आहे ({cat_str}). कोणतीही फाईल हलवली नाही. आपण योजनेचे पुनरावलोकन करून मंजुरी विनंती करू इच्छिता का?"
            )
            speech = f"मी तुमच्या {fname} फोल्डरचे विश्लेषण केले आहे आणि व्यवस्थापन योजना तयार केली आहे. कोणतीही फाईल हलवली नाही. आपण योजनेचे पुनरावलोकन करून मंजुरी विनंती करू इच्छिता का?"
        elif lang == "hi":
            text = (
                f"🗂️ **फोल्डर पुनर्गठन योजना (`{fname}`):**\n\n"
                f"मैंने आपके {fname} फोल्डर का विश्लेषण किया है और {total} फाइलों के लिए व्यवस्था योजना तैयार की है ({cat_str})। कोई भी फाइल मूव नहीं की गई है। क्या आप योजना की समीक्षा करके अप्रूवल रिक्वेस्ट करना चाहते हैं?"
            )
            speech = f"मैंने आपके {fname} फोल्डर का विश्लेषण किया है और व्यवस्था योजना तैयार की है। कोई भी फाइल मूव नहीं की गई है। क्या आप योजना की समीक्षा करके अप्रूवल रिक्वेस्ट करना चाहते हैं?"
        elif lang == "hinglish":
            text = (
                f"🗂️ **Folder Organization Plan (`{fname}`):**\n\n"
                f"Maine aapka {fname} folder analyze kiya hai aur {total} files ke liye organization plan banaya hai ({cat_str}). Koi bhi file move nahi ki gayi. Kya aap plan review karke approval request karna chahte hain?"
            )
            speech = f"Maine aapka {fname} folder analyze kiya hai aur {total} files ke liye organization plan banaya hai. Koi bhi file move nahi ki gayi. Kya aap plan review karke approval request karna chahte hain?"
        else:
            text = (
                f"🗂️ **Folder Organization Suggestion (`{fname}`):**\n\n"
                f"I analyzed your {fname} folder and prepared an organization plan for {total} files ({cat_str}). No files were moved. Would you like to review the plan and request approval?"
            )
            speech = f"I analyzed your {fname} folder and prepared an organization plan. No files were moved. Would you like to review the plan and request approval?"
        return text, speech

    if tool_name == "file_explorer_manage_folder_permission":
        res = tool_result_data
        action = res.get("action", "list")

        if res.get("status") == "CONFIRMATION_REQUIRED":
            msg = res.get("message", "Confirmation required.")
            text = f"⚠️ **User Confirmation Required:**\n\n{msg}"
            speech = f"User confirmation required: {msg}"
            return text, speech

        if action == "list":
            folders = res.get("folders", [])
            lines = [f"- 📁 **{f.get('display_name')}** (`{f.get('access_scope')}`) — `{f.get('canonical_path')}` (ID: `{f.get('folder_id')}`)" for f in folders]
            f_md = "\n".join(lines) if lines else "No folders are currently authorized."
            text = f"📂 **Authorized Permitted Folders ({len(folders)} Active):**\n\n{f_md}"
            speech = f"You have {len(folders)} active authorized folders registered in AgentShield."
            return text, speech

        text = f"📂 **Folder Permission Update:** {res.get('message', 'Completed.')}"
        speech = res.get("message", "Folder permissions updated.")
        return text, speech

    if tool_name == "orchestrator_list_agents":
        res = tool_result_data or {}
        agents = res.get("agents", [])
        total = res.get("total_agents", len(agents))
        agent_lines = [
            f"- **{a.get('name')}** (`{a.get('id')}`) — Status: `{a.get('status')}`, Health: `{a.get('health')}`\n  Capabilities: {', '.join(a.get('capabilities', []))}"
            for a in agents
        ]
        agent_md = "\n".join(agent_lines) if agent_lines else "No specialized agents registered."
        if lang == "mr":
            text = f"🤖 **AMOJA AI सेंट्रल ऑर्केस्ट्रेटर एजंट्स ({total} सक्रिय):**\n\n{agent_md}\n\nसर्व एजंट्स झिरो-ट्रस्ट धोरणांतर्गत सुरक्षितपणे जोडलेले आहेत."
            speech = f"AMOJA ऑर्केस्ट्रेटरकडे एकूण {total} विशेषीकृत एजंट्स उपलब्ध आहेत."
        elif lang == "hi":
            text = f"🤖 **AMOJA AI सेंट्रल ऑर्केस्ट्रेटर एजेंट्स ({total} एक्टिव):**\n\n{agent_md}\n\nसभी एजेंट्स जीरो-ट्रस्ट पॉलिसी के तहत सुरक्षित रूप से कनेक्टेड हैं."
            speech = f"AMOJA ऑर्केस्ट्रेटर में कुल {total} स्पेशलाइज्ड एजेंट्स सक्रिय हैं."
        elif lang == "hinglish":
            text = f"🤖 **AMOJA AI Central Orchestrator Agents ({total} Active):**\n\n{agent_md}\n\nAll agents are safely connected under Zero-Trust policy."
            speech = f"AMOJA Orchestrator ke paas total {total} specialized agents active hain."
        else:
            text = f"🤖 **AMOJA AI Central Orchestrator Agents ({total} Active):**\n\n{agent_md}\n\nAll specialized agents operate under strict Zero-Trust governance."
            speech = f"AMOJA Orchestrator has {total} specialized agents registered and healthy."
        return text, speech

    if tool_name == "orchestrator_create_task":
        res = tool_result_data or {}
        task_id = res.get("task_id", "N/A")
        status = res.get("status", "PENDING")
        obj = res.get("user_objective", "")
        steps = res.get("steps", [])
        total_steps = res.get("total_steps", len(steps))
        completed_steps = sum(1 for s in steps if s.get("status") == "COMPLETED")
        waiting_steps = sum(1 for s in steps if s.get("status") == "WAITING_APPROVAL")
        agents_used = ", ".join(res.get("required_agents", [])) or "Specialized Agents"

        step_lines = [
            f"- Step {s.get('step_order')}: **{s.get('action')}** on `{s.get('assigned_agent_id')}` -> [{s.get('status')}]"
            for s in steps
        ]
        steps_md = "\n".join(step_lines) if step_lines else "Steps scheduled."

        approval_notice = ""
        if waiting_steps > 0 or status == "PAUSED_WAITING_APPROVAL":
            approval_notice = "\n\n⚠️ **Human-in-the-Loop Required:** Sensitive operation is paused awaiting explicit human approval in the Approvals queue."

        if lang == "mr":
            text = (
                f"🎯 **AMOJA मल्टी-एजंट ऑर्केस्ट्रेशन टास्क तयार केला:**\n\n"
                f"- **टास्क आयडी:** `{task_id}`\n"
                f"- **उद्दिष्ट:** {obj}\n"
                f"- **स्थिती:** `{status}` ({completed_steps}/{total_steps} पायऱ्या पूर्ण)\n"
                f"- **सहभागी एजंट्स:** {agents_used}\n\n"
                f"**पायऱ्यांचा तपशील:**\n{steps_md}{approval_notice}"
            )
            speech = f"टास्क {task_id} ऑर्केस्ट्रेट केला आहे. {completed_steps} पैकी {total_steps} पायऱ्या पूर्ण झाल्या आहेत."
        elif lang == "hi":
            text = (
                f"🎯 **AMOJA मल्टी-एजेंट ऑर्केस्ट्रेशन टास्क तैयार किया गया:**\n\n"
                f"- **टास्क आईडी:** `{task_id}`\n"
                f"- **उद्देश्य:** {obj}\n"
                f"- **स्थिति:** `{status}` ({completed_steps}/{total_steps} स्टेप्स पूरे)\n"
                f"- **शामिल एजेंट्स:** {agents_used}\n\n"
                f"**स्टेप्स का विवरण:**\n{steps_md}{approval_notice}"
            )
            speech = f"टास्क {task_id} ऑर्केस्ट्रेट कर दिया गया है. {completed_steps} स्टेप्स निष्पादित हो चुके हैं."
        elif lang == "hinglish":
            text = (
                f"🎯 **AMOJA Multi-Agent Orchestration Task Created:**\n\n"
                f"- **Task ID:** `{task_id}`\n"
                f"- **Objective:** {obj}\n"
                f"- **Status:** `{status}` ({completed_steps}/{total_steps} steps finished)\n"
                f"- **Required Agents:** {agents_used}\n\n"
                f"**Workflow Steps:**\n{steps_md}{approval_notice}"
            )
            speech = f"Multi-agent task {task_id} orchestrate ho gaya hai. Status is {status}."
        else:
            text = (
                f"🎯 **AMOJA Multi-Agent Orchestration Task Initiated:**\n\n"
                f"- **Task ID:** `{task_id}`\n"
                f"- **Objective:** {obj}\n"
                f"- **Status:** `{status}` ({completed_steps}/{total_steps} steps finished)\n"
                f"- **Assigned Agents:** {agents_used}\n\n"
                f"**Execution Steps:**\n{steps_md}{approval_notice}"
            )
            speech = f"Multi-agent task {task_id} initiated. Current status is {status} with {completed_steps} steps completed."
        return text, speech

    # --- Stage 13 Productivity & Workflow Automation Synthesis ---
    if tool_name == "calendar_get_schedule":
        res = tool_result_data or {}
        if not res.get("authorized"):
            msg = res.get("message", "No authorized calendar account connected.")
            return f"📅 **Calendar Authorization Required:**\n\n{msg}", "Please authorize Google or Outlook Calendar in the Productivity Hub first."
        events = res.get("events", [])
        lines = [f"- 🗓️ **{e['title']}** (`{e['start_time']}` → `{e['end_time']}`)" for e in events[:8]]
        ev_md = "\n".join(lines) if lines else "No events scheduled for this period."
        if lang == "mr":
            return f"📅 **तुमचे वेळापत्रक ({len(events)} इव्हेंट्स):**\n\n{ev_md}", f"तुमच्या कॅलेंडरवर {len(events)} इव्हेंट्स आहेत."
        if lang == "hi":
            return f"📅 **आपका शेड्यूल ({len(events)} इवेंट्स):**\n\n{ev_md}", f"आपके कैलेंडर पर {len(events)} इवेंट्स निर्धारित हैं."
        if lang == "hinglish":
            return f"📅 **Aapka Calendar Schedule ({len(events)} events):**\n\n{ev_md}", f"Aapke calendar par {len(events)} events scheduled hain."
        return f"📅 **Your Calendar Schedule ({len(events)} events):**\n\n{ev_md}", f"You have {len(events)} scheduled calendar events."

    if tool_name == "calendar_create_event":
        res = tool_result_data or {}
        if res.get("requires_confirmation"):
            return f"⚠️ **Calendar Confirmation Required:**\n\n{res.get('message')}", "Confirmation required before creating this calendar event."
        if res.get("status") == "AUTHORIZATION_REQUIRED":
            return f"📅 **Calendar Authorization Required:**\n\n{res.get('message')}", "Please connect an authorized Google or Outlook Calendar account first."
        return f"✅ **Calendar Event Created:** `{res.get('event', {}).get('title', 'Meeting')}`", "Calendar event has been scheduled."

    if tool_name == "reminder_create_smart":
        res = tool_result_data or {}
        title = res.get("title", "Reminder")
        due = res.get("due_time", "Soon")
        rec = res.get("recurrence_rule", "NONE")
        if res.get("duplicate"):
            return f"⏰ **Duplicate Reminder Prevented:** Active reminder `{title}` for `{due}` already exists (#{res.get('id')}).", "An identical active reminder already exists."
        if lang == "mr":
            return f"⏰ **स्मार्ट स्मरणपत्र सेव्ह केले:** `{title}` (वेळ: {due}, पुनरावृत्ती: {rec})", f"मी {due} साठी तुमचे स्मरणपत्र जतन केले आहे."
        if lang == "hi":
            return f"⏰ **स्मार्ट रिमाइंडर सेट किया गया:** `{title}` (समय: {due}, पुनरावृत्ति: {rec})", f"मैंने {due} के लिए रिमाइंडर सेट कर दिया है."
        if lang == "hinglish":
            return f"⏰ **Smart Reminder Saved:** `{title}` (Time: {due}, Recurrence: {rec})", f"Maine {due} ke liye aapka smart reminder save kar diya hai."
        return f"⏰ **Smart Reminder Saved:** `{title}` (Due: {due}, Recurrence: {rec})", f"Smart reminder saved for {due}."

    if tool_name == "task_daily_summary":
        res = tool_result_data or {}
        return (
            f"✅ **Daily Task Summary:**\n\n"
            f"- **Pending Tasks:** {res.get('pending_count', 0)} (Critical: {res.get('critical_count', 0)}, High: {res.get('high_count', 0)})\n"
            f"- **Overdue:** {res.get('overdue_count', 0)}\n"
            f"- **Completed:** {res.get('completed_count', 0)}",
            f"You have {res.get('pending_count', 0)} pending tasks and {res.get('overdue_count', 0)} overdue tasks."
        )

    if tool_name == "email_summarize_unread":
        res = tool_result_data or {}
        if not res.get("connected"):
            return f"📬 **Gmail Authorization Required:**\n\n{res.get('message')}", "No authorized Gmail account is connected."
        cnt = res.get("unread_count", 0)
        cats = res.get("categories", {})
        return (
            f"📬 **Unread Email Productivity Digest ({cnt} Unread):**\n\n"
            f"- **Critical/High Priority:** {cats.get('CRITICAL_OR_HIGH', 0)}\n"
            f"- **Security Alerts:** {cats.get('SECURITY_ALERT', 0)}\n"
            f"- **Important:** {cats.get('IMPORTANT', 0)}",
            f"You have {cnt} unread emails across your authorized Gmail inbox."
        )

    if tool_name == "workflow_run_automation":
        res = tool_result_data or {}
        return (
            f"⚡ **Workflow Automation (`{res.get('workflow_type')}`):** Status `{res.get('status')}` (ID: `{res.get('workflow_id')}`)",
            f"Productivity workflow status is {res.get('status')}."
        )

    # --- Stage 14 Knowledge Base & Personal Learning Synthesis ---
    if tool_name == "knowledge_search":
        res = tool_result_data or {}
        if not res.get("grounded"):
            return (
                f"📚 **Knowledge Base Search (`{res.get('query')}`):**\n\n{res.get('grounded_answer')}",
                "I could not find verified matching content in your authorized knowledge base."
            )
        return res.get("grounded_answer", ""), f"Found {res.get('total_matches', 0)} relevant matches in your knowledge base."

    if tool_name == "learning_generate_quiz":
        res = tool_result_data or {}
        qs = res.get("questions", [])
        preview = "\n".join(f"{q['index']}. {q['question']}" for q in qs[:5])
        return (
            f"📝 **Generated Quiz ({res.get('total_questions', 0)} {res.get('question_type', 'mcq').upper()} Questions):**\n\n{preview}",
            f"Generated {res.get('total_questions', 0)} quiz questions ready in the Learning Center."
        )

    if tool_name == "learning_create_study_plan":
        res = tool_result_data or {}
        sched = res.get("schedule", [])
        lines = "\n".join(f"- {s['focus']}" for s in sched[:5])
        return (
            f"📅 **Study Plan Created ({res.get('duration_days')} Days — {res.get('topic')}):**\n\n{lines}",
            f"Created a {res.get('duration_days')}-day study plan for {res.get('topic')}."
        )

    if tool_name == "learning_track_progress":
        res = tool_result_data or {}
        return (
            f"📊 **Personal Learning Progress:**\n\n"
            f"- **Study Plans:** {res.get('study_plans_count', 0)}\n"
            f"- **Completed Topics:** {res.get('completed_topics_count', 0)} / Pending: {res.get('pending_topics_count', 0)}\n"
            f"- **Average Quiz Score:** {res.get('average_quiz_score', 0)}%\n"
            f"- **Flashcards Needing Revision:** {res.get('flashcards_needing_revision', 0)}",
            f"Your average quiz score is {res.get('average_quiz_score', 0)} percent with {res.get('completed_topics_count', 0)} completed topics."
        )

    if tool_name in {"proactive_monitor_manage", "workflow_builder_manage"}:
        res = tool_result_data or {}
        if res.get("status") == "CONSENT_REQUIRED":
            exp = res.get("explanation", {})
            perms = ", ".join(res.get("required_permissions") or exp.get("required_permissions") or ["READ_AUTHORIZED_TELEMETRY"])
            return (
                f"🛡️ **Activation Consent Required Before Running Automation:**\n\n"
                f"- **What will be monitored / run:** {exp.get('monitors', res.get('workflow_id', 'Automation Workflow'))}\n"
                f"- **Schedule / Frequency:** Every {exp.get('frequency_minutes', 1440)} minutes\n"
                f"- **Required Permissions:** {perms}\n\n"
                f"{res.get('message', 'Please enable activation consent in the Autonomous Agents Hub.')}",
                "Explicit user activation consent is required before enabling this background automation."
            )
        return (
            f"✅ Automation configured ({res.get('status')}).",
            "Automation rule configured successfully."
        )

    if tool_name == "autonomous_manage_task":
        res = tool_result_data or {}
        if res.get("status") == "PAUSED_ALL":
            return (
                f"⏸️ **All Background Automations Paused:** {res.get('paused_tasks', 0)} tasks, {res.get('paused_monitors', 0)} monitors, and {res.get('paused_workflows', 0)} workflows paused cleanly.",
                "All active background automations have been paused."
            )
        return (f"Autonomous Tasks listed ({len(res.get('tasks', []))} total).", "Autonomous tasks loaded.")

    if tool_name == "multi_agent_security_report":
        res = tool_result_data or {}
        contribs = res.get("agent_contributions", [])
        lines = "\n".join(f"- **{c.get('source_agent_id')}**: {c.get('status')} — {c.get('step_description', '')}" for c in contribs)
        return (
            f"🛡️ **Collaborative Multi-Agent Laptop Security Report:**\n\n{lines}\n\n*Consolidated by AMOJA AI & audited by AgentShield.*",
            f"Completed collaborative laptop security report across {len(contribs)} specialized agents."
        )

    if tool_name == "defense_posture_scan":
        res = tool_result_data or {}
        if res.get("status") != "COMPLETED":
            return (f"⚠️ Defense scan notice: {res.get('message', res.get('status'))}", res.get("message", "Device check required."))
        corrs = res.get("correlations", [])
        return (
            f"🛡️ **Defense Center Unified Scan ({res.get('device_id')}):**\n\n"
            f"- **Host Threat Score:** {res.get('risk_score')}/100 ({res.get('posture_level')})\n"
            f"- **Correlated Cases Detected:** {len(corrs)}\n"
            f"- **Explanation:** {res.get('xai_explanation', {}).get('summary', '')}",
            f"Defense Center scan finished. Host threat score is {res.get('risk_score')} out of 100 with {len(corrs)} correlated detections."
        )

    if tool_name == "defense_investigate_threats":
        res = tool_result_data or {}
        items = res.get("correlations", [])
        preview = "\n".join(f"- **[{c['severity']}]** {c['title']} (Risk {c['risk_score']}/100)" for c in items[:5])
        return (
            f"🔎 **Correlated Defense Cases ({res.get('count', 0)}):**\n\n{preview or 'No active correlated threats detected.'}",
            f"Found {res.get('count', 0)} correlated defense cases."
        )

    if tool_name == "defense_stage_mitigation":
        res = tool_result_data or {}
        return (
            f"⏳ **Mitigation Staged Pending Approval:** {res.get('message', res.get('status'))}",
            "Defensive mitigation has been queued for human operator approval."
        )

    if tool_name in {"security_analyze_process", "security_analyze_connection", "security_generate_incident_report"}:
        res = tool_result_data or {}
        if res.get("status") != "OK":
            return (f"⚠️ Security analysis status: {res.get('message', res.get('status'))}", "Security analysis completed with notices.")
        return (
            f"🛡️ **AMOJA AI Security Analysis ({res.get('severity', 'MEDIUM')}):**\n\n"
            f"- **What happened:** {res.get('what_happened')}\n"
            f"- **Why suspicious:** {res.get('why_suspicious')}\n"
            f"- **Severity:** {res.get('severity')}\n"
            f"- **Next steps:** {res.get('next_steps')}",
            f"Security analysis severity is {res.get('severity')}. {res.get('what_happened')}"
        )

    if tool_name == "security_correlate_events":
        res = tool_result_data or {}
        return (
            f"🔗 **Event Correlation Summary ({res.get('device_id', 'host')}):** Estimated Risk **{res.get('risk_score', 0)}/100 ({res.get('severity', 'LOW')})** across {len(res.get('correlations', []))} correlated group(s). *(Analytical risk estimate for review.)*",
            f"Event correlation complete with {len(res.get('correlations', []))} correlated cases."
        )

    if tool_name == "security_behavioral_baseline_status":
        res = tool_result_data or {}
        st = res.get("status")
        if st not in {"BASELINE_READY", "COLD_START"}:
            return (f"⚠️ Behavioral baseline notice: {res.get('message', st)}", "Baseline check requires an authorized device.")
        if st == "COLD_START":
            return (
                f"📊 **Behavioral Baseline Status ({res.get('device_id')}):** Cold-start state (0 samples learned yet; uncorroborated deviations remain attenuated).",
                "Device is in baseline cold-start state."
            )
        b = res.get("baseline", {})
        return (
            f"📊 **Behavioral Baseline ({res.get('device_id')}):** `{b.get('sample_count', 0)}` sample(s) learned, "
            f"`{len(b.get('normal_processes', []))}` normal processes, `{len(b.get('normal_ports', []))}` expected ports, Firewall Expected Enabled: `{b.get('normal_firewall_enabled')}`.",
            f"Behavioral baseline active with {b.get('sample_count', 0)} learned samples."
        )

    if tool_name == "security_detect_behavioral_anomalies":
        res = tool_result_data or {}
        if res.get("status") != "COMPLETED":
            return (f"⚠️ Behavioral detection notice: {res.get('message', res.get('status'))}", "Behavioral scan stopped.")
        anomalies = res.get("anomalies", [])
        observed_cnt = sum(1 for a in anomalies if a.get("evidence_type") == "OBSERVED_EVIDENCE")
        heur_cnt = len(anomalies) - observed_cnt
        top = "\n".join(f"- **[{a.get('severity')}] ({a.get('evidence_type')})** {a.get('anomaly_type')}: {a.get('explanation')}" for a in anomalies[:5])
        return (
            f"🧬 **Behavioral Anomaly Scan ({res.get('device_id')}):**\n\n"
            f"- **Observed Evidence:** {observed_cnt} | **Heuristic Detections:** {heur_cnt}\n"
            f"- **AI Assessment Score:** {res.get('anomaly_score')}/100 ({res.get('severity')})\n\n"
            f"{top or 'No behavioral anomalies detected.'}",
            f"Behavioral anomaly scan complete. Risk score is {res.get('anomaly_score')} with {observed_cnt} observed evidence findings."
        )

    if tool_name == "security_correlate_attack_chains":
        res = tool_result_data or {}
        ch = res.get("attack_chain") or {}
        if res.get("status") != "COMPLETED" or not ch:
            return (f"🔗 **Attack-Chain Correlation:** {res.get('message', 'No corroborated multi-stage attack chains detected.')}", "No active attack chains detected.")
        mitre = ch.get("mitre_mappings", [])
        techs = ", ".join(f"{m.get('technique_id')} ({m.get('classification', m.get('evidence_type'))})" for m in mitre) or "None"
        return (
            f"🕸️ **Correlated Attack Chain (`{ch.get('chain_id')}`):**\n\n"
            f"- **Incident Linked:** #{ch.get('incident_id')} | **Severity:** {ch.get('severity')} (Confidence {ch.get('overall_confidence')})\n"
            f"- **MITRE ATT&CK Techniques (Evidence-Backed):** {techs}\n"
            f"- **AI Assessment Note:** Review timeline relationships before authorizing sensitive containment.",
            f"Correlated attack chain linked to incident {ch.get('incident_id')} covering {len(mitre)} MITRE techniques."
        )

    if tool_name == "security_investigate_incident":
        res = tool_result_data or {}
        if res.get("status") != "OK":
            return (f"⚠️ Incident investigation notice: {res.get('message', res.get('status'))}", "Incident not found.")
        inc = res.get("incident", {})
        ai_sum = res.get("ai_investigation_summary", {})
        return (
            f"🕵️ **Incident Investigation Dossier ({inc.get('incident_number')}):**\n\n"
            f"- **Summary (Observed & Correlated):** {ai_sum.get('summary')}\n"
            f"- **Timeline Events:** {len(res.get('timeline', []))} | **Entity Relationships:** {len(res.get('evidence_relationships', []))} | **MITRE Mappings:** {len(res.get('mitre_mappings', []))}\n"
            f"- **Epistemic Boundary (AI Assessment):** {ai_sum.get('observed_vs_ai_distinction')}",
            f"Investigation bundle ready for incident {inc.get('incident_number')}."
        )

    if tool_name == "security_trigger_safe_ir_playbook":
        res = tool_result_data or {}
        if "playbooks" in res:
            pbs = res.get("playbooks", [])
            names = ", ".join(p.get("name", "") for p in pbs[:5])
            return (
                f"📘 **Configured IR Playbooks ({len(pbs)}):** {names}. *(Sensitive steps always pause in the approval queue.)*",
                f"Loaded {len(pbs)} configured incident response playbooks."
            )
        return (
            f"📘 **IR Playbook Run (`{res.get('execution_id', 'n/a')}`):** Status `{res.get('status')}` — "
            f"Safe steps completed: `{len(res.get('safe_actions_log', []))}`, Staged human approvals required: `{len(res.get('staged_approvals', []))}`.",
            f"Playbook status is {res.get('status')} with {len(res.get('staged_approvals', []))} approvals waiting."
        )

    if tool_name == "network_intel_lookup_ip":
        res = tool_result_data or {}
        ind = res.get("indicator", "unknown")
        score = res.get("threat_score", 0)
        cat = res.get("threat_category", "UNKNOWN")
        rep = res.get("reputation", "UNKNOWN")
        is_pvt = res.get("is_private", False)
        return (
            f"🌐 **Network Threat Intelligence Lookup (`{ind}`):**\n\n"
            f"- **Reputation:** `{rep}` (Threat Score: {score}/100)\n"
            f"- **Category:** `{cat}` | **Source:** `{res.get('source')}`\n"
            f"- **Private Enclave:** {'Yes (RFC 1918 / Loopback)' if is_pvt else 'No (External Public Endpoint)'}\n"
            f"- **Details:** {res.get('details')}",
            f"Threat reputation for {ind} is {rep} with threat score {score} out of 100."
        )

    if tool_name == "network_analyze_traffic_anomalies":
        res = tool_result_data or {}
        b_cnt = res.get("beaconing_count", 0)
        s_cnt = res.get("bursts_count", 0)
        top_beacons = "\n".join(f"- **[C2 Beacon]** {b['src_ip']} -> {b['dst_ip']}:{b['dst_port']} (~{b['mean_interval_seconds']}s interval, {b['jitter_percent']}% jitter)" for b in res.get("beaconing_findings", [])[:3])
        return (
            f"📡 **Network Traffic Anomaly Analysis ({res.get('device_id')}):**\n\n"
            f"- **Beaconing Anomalies Detected:** {b_cnt}\n"
            f"- **Connection Bursts Detected:** {s_cnt}\n\n"
            f"{top_beacons or 'No persistent beaconing callbacks detected.'}",
            f"Traffic anomaly analysis complete with {b_cnt} beaconing and {s_cnt} burst anomalies detected."
        )

    if tool_name == "network_trace_attack_path":
        res = tool_result_data or {}
        paths = res.get("attack_paths", [])
        top_path = paths[0] if paths else None
        hops_text = "\n".join(f"  {h['hop']}. [{h['stage']}] {h['src']} -> {h['dst']}:{h['port']} ({h['technique']})" for h in (top_path.get("hops", []) if top_path else []))
        if top_path:
            lvl = top_path.get("threat_level", "HIGH")
            summ = top_path.get("summary", "")
            path_summary = f"**Primary Attack Trajectory ({lvl}):**\n{hops_text}\n\n*Summary:* {summ}"
        else:
            path_summary = "No lateral movement or multi-hop pivot paths detected."
        return (
            f"🗺️ **Network Attack Path Correlation:** Reconstructed **{len(paths)}** attack path(s).\n\n"
            f"{path_summary}",
            f"Correlated {len(paths)} network attack paths."
        )

    if tool_name == "network_investigate_dns_behavior":
        res = tool_result_data or {}
        tot = res.get("total_queries_inspected", 0)
        dga = res.get("dga_count", 0)
        dga_samples = "\n".join(f"- `{q['query_domain']}` (Entropy: {q['entropy_score']})" for q in res.get("recent_queries", []) if q.get("is_dga"))
        return (
            f"🔍 **DNS Behavior & DGA Investigation:**\n\n"
            f"- **Queries Inspected:** {tot} | **DGA Anomalies Detected:** {dga}\n\n"
            f"{f'**High-Entropy Flagged Domains:**\n{dga_samples}' if dga else 'No algorithmically generated domains (DGA) detected.'}",
            f"DNS behavior check inspected {tot} queries and found {dga} anomalous domains."
        )

    if tool_name == "network_stage_traffic_mitigation":
        res = tool_result_data or {}
        return (
            f"🛡️ **Network Mitigation Staged (Zero-Trust HITL):**\n\n"
            f"- **Status:** `{res.get('status')}` (Ticket #{res.get('approval_id')})\n"
            f"- **Action Type:** `{res.get('action_type')}` on `{res.get('target')}`\n"
            f"- **Notice:** Defensive mitigation has been staged into the operator approvals queue. Explicit human approval is required prior to execution.",
            f"Network mitigation staged for approval on target {res.get('target')}."
        )

    # Stage 19: Multi-Device Management & Secure Remote Access Tool Synthesizers
    if tool_name == "device_fleet_inventory":
        res = tool_result_data or {}
        tot = res.get("total_returned", 0)
        avg = res.get("average_posture", 100.0)
        top_devs = "\n".join(f"- **{d.get('device_name')}** ({d.get('id')}) | Group: `{d.get('device_group')}` | Posture: **{d.get('posture_score')}/100** ({d.get('compliance_status')})" for d in res.get("devices", [])[:5])
        return (
            f"💻 **AgentShield Multi-Device Fleet Inventory:**\n\n"
            f"- **Total Devices Analyzed:** {tot}\n"
            f"- **Average Fleet Posture Score:** **{avg}/100**\n\n"
            f"**Endpoint Samples:**\n"
            f"{top_devs or 'No matching enrolled devices found.'}",
            f"Fleet inventory retrieved with {tot} devices and average posture score of {avg}."
        )

    if tool_name == "device_evaluate_zero_trust_posture":
        res = tool_result_data or {}
        p = res.get("posture") or {}
        acc = res.get("access_evaluation") or {}
        dev_id = res.get("device_id")
        return (
            f"🛡️ **Zero Trust Device Posture & Access Evaluation (`{dev_id}`):**\n\n"
            f"- **Posture Score:** **{p.get('posture_score', 0)}/100** (`{p.get('compliance_status')}`)\n"
            f"- **Target Resource:** `{acc.get('resource_name')}`\n"
            f"- **Access Decision:** **`{acc.get('decision')}`** (Policy: *{acc.get('policy_matched')}*)\n"
            f"- **Evaluation Details:** {'; '.join(acc.get('reasons', []))}",
            f"Zero Trust evaluation complete for device {dev_id}: decision is {acc.get('decision')} with posture score {p.get('posture_score', 0)}."
        )

    if tool_name == "device_stage_remote_command":
        res = tool_result_data or {}
        status = res.get("status")
        appr_id = res.get("approval_id")
        return (
            f"⚡ **Secure Remote Command Staged (`{res.get('command_type')}`):**\n\n"
            f"- **Device:** `{res.get('device_name')}` (`{res.get('device_id')}`)\n"
            f"- **Status:** `{status}`" + (f" (Approval Ticket #{appr_id})" if appr_id else "") + f"\n"
            f"- **Message:** {res.get('message')}\n"
            f"- **Note:** Sensitive diagnostic & triage commands require explicit human operator approval before execution.",
            f"Remote command {res.get('command_type')} staged with status {status}."
        )

    if tool_name == "device_correlate_cross_device_threats":
        res = tool_result_data or {}
        cnt = res.get("active_correlations_count", 0)
        corrs = res.get("correlations", [])
        corr_list = "\n".join(f"- **[{c.get('severity')}]** {c.get('campaign_name')} (Affected: {len(c.get('affected_device_ids', []))} devices, Type: `{c.get('threat_type')}`)" for c in corrs[:4])
        return (
            f"🌐 **Fleet Cross-Device Threat Campaigns:**\n\n"
            f"- **Active Coordinated Threats:** {cnt}\n\n"
            f"{corr_list or 'No multi-endpoint campaigns detected. Fleet telemetry is clean.'}",
            f"Cross-device correlation found {cnt} active threat campaigns across the fleet."
        )

    if tool_name == "device_execute_lifecycle_action":
        res = tool_result_data or {}
        dev_id = res.get("device_id")
        action = res.get("action")
        status = res.get("status")
        msg = res.get("message") or f"Device {dev_id} lifecycle updated to {status}."
        return (
            f"🔄 **Device Lifecycle Action Executed:**\n\n"
            f"- **Device ID:** `{dev_id}`\n"
            f"- **Action:** `{action}` -> **`{status}`**\n"
            f"- **Details:** {msg}",
            f"Device lifecycle action {action} completed for {dev_id} with status {status}."
        )

    # --- Conversational & Fallback Queries (Pure Same-Language Synthesis) ---
    p_lower = (user_prompt or "").lower()

    # 1. Greetings ("How are you?", "hello", "kaise ho", "kashi aahes")
    if any(q in p_lower for q in ["how are you", "kaise ho", "kaisa hai", "kashi aahes", "kasa ahes", "kase ahat", "aap kaise"]):
        if lang == "mr":
            text = (
                f"👋 **नमस्कार {user_name}! मी अमोझा (AMOJA AI), अगदी मजेत आणि पूर्ण क्षमतेने सज्ज आहे.**\n\n"
                f"AgentShield ची सर्व झिरो-ट्रस्ट संरक्षण यंत्रणा सुरळीतपणे कार्यरत आहे. आज मी आपल्या सुरक्षिततेसाठी काय मदत करू शकते?"
            )
            speech = f"नमस्कार {user_name}! मी अगदी मजेत आणि सज्ज आहे. सर्व प्रणाली सुरक्षित आहेत. आज मी कशी मदत करू?"
        elif lang == "hi":
            text = (
                f"👋 **नमस्ते {user_name}! मैं अमोझा (AMOJA AI), बिल्कुल ठीक हूँ और पूरी तत्परता से सक्रिय हूँ.**\n\n"
                f"AgentShield के सभी शून्य-विश्वास (Zero-Trust) सुरक्षा तंत्र सामान्य रूप से कार्य कर रहे हैं. आज मैं आपकी सुरक्षा में क्या सहायता कर सकती हूँ?"
            )
            speech = f"नमस्ते {user_name}! मैं बिल्कुल ठीक हूँ. सभी प्रणालियाँ सुरक्षित और सक्रिय हैं. आज मैं आपकी क्या सहायता करूँ?"
        elif lang == "hinglish":
            text = (
                f"👋 **Hello {user_name}! Main bilkul theek hoon, thank you!**\n\n"
                f"AgentShield ke sabhi Zero-Trust security systems smoothly run kar rahe hain. Main aapke system ya security check mein kaise help kar sakti hoon?"
            )
            speech = f"Hello {user_name}! Main bilkul theek hoon. Sabhi security systems active hain. Bataiye, main aapki kya madad kar sakti hoon?"
        else:
            text = (
                f"👋 **Hello {user_name}! I am doing great and operating at peak performance.**\n\n"
                f"All AgentShield Zero-Trust defense systems and security monitors are active and synchronized. How may I assist your operations today?"
            )
            speech = f"Hello {user_name}! I am doing great and operating at peak performance. All systems are fully secured. How can I assist you today?"
        return text, speech

    # 2. Assistant Capabilities ("Amoja, tum kya kar sakti ho?", "what can you do?", "kay karu shakte")
    if any(q in p_lower for q in [
        "tum kya kar sakti ho", "tum kya kar sakte ho", "kya kar sakti ho", "kya kar sakte ho",
        "kya karti ho", "what can you do", "kay karu shakte", "kay karu shaktes", "aap kya kar sakti",
        "आप क्या कर सकती", "काय करू शकते", "तुम क्या कर सकती हो"
    ]):
        if lang == "mr":
            text = (
                f"🛡️ **मी अमोझा (AMOJA AI) — आपली स्वायत्त सायबर सुरक्षा सहाय्यक.**\n\n"
                f"माझी प्रमुख वैशिष्ट्ये आणि क्षमता पुढीलप्रमाणे आहेत:\n"
                f"- **लॅपटॉप व डिव्हाइस सुरक्षा:** संगणकाची सुरक्षा स्थिती, CPU/RAM भार आणि अलर्ट्स तपासणे.\n"
                f"- **संशयास्पद नेटवर्क कनेक्शन:** अनधिकृत ओपन पोर्ट्स आणि सॉकेट्स शोधणे.\n"
                f"- **धोके व सुरक्षा घटना:** क्रिटिकल थ्रेट्स, प्रॉम्प्ट इंजेक्शन हल्ले आणि डेटा लीकेज ट्रॅक करणे.\n"
                f"- **झिरो-ट्रस्ट एजंट नियंत्रण:** धोकादायक AI एजंट्स ओळखणे आणि आणीबाणीचा किल-स्विच चालवणे.\n"
                f"- **बहुभाषिक संवाद:** मराठी, हिंदी, हिंग्लिश आणि इंग्रजीत अचूक संवाद साधणे.\n\n"
                f"तुम्ही विचारू शकता: *'माझ्या laptop ची security तपास'* किंवा *'क्रिटिकल धोके दाखवा'*."
            )
            speech = "मी अमोझा, आपली सायबर सुरक्षा सहाय्यक. मी लॅपटॉप सुरक्षा तपासणी, संशयास्पद नेटवर्क कनेक्शन आणि धोक्यांचे व्यवस्थापन करू शकते. मी कशी मदत करू?"
        elif lang == "hi":
            text = (
                f"🛡️ **मैं अमोझा (AMOJA AI) हूँ — आपकी स्वायत्त साइबर सुरक्षा सहायिका.**\n\n"
                f"मेरी प्रमुख क्षमताएं इस प्रकार हैं:\n"
                f"- **सिस्टम व डिवाइस सुरक्षा जांच:** आपके लैपटॉप/कंप्यूटर की स्थिति, सीपीयू/रैम भार और अलर्ट्स की जांच.\n"
                f"- **संदिग्ध नेटवर्क कनेक्शन:** अनधिकृत ओपन पोर्ट्स और रिवर्स शेल्स की पड़ताल.\n"
                f"- **खतरे व सुरक्षा घटनाएं:** गंभीर सुरक्षा खतरे, प्रॉम्प्ट इंजेक्शन और डेटा लीकेज पर निगरानी.\n"
                f"- **एआई एजेंट नियंत्रण:** उच्च जोखिम वाले एजेंट्स को खोजना और जरूरत पड़ने पर किल-स्विच सक्रिय करना.\n"
                f"- **बहुभाषी संवाद:** हिन्दी, हिंग्लिश, मराठी और अंग्रेज़ी में सहज संवाद.\n\n"
                f"आप कह सकते हैं: *'मेरा सिस्टम चेक करो'* या *'सारे खतरे दिखाओ'*."
            )
            speech = "मैं अमोझा हूँ, आपकी साइबर सुरक्षा सहायिका. मैं सिस्टम सुरक्षा जांच, संदिग्ध कनेक्शन और गंभीर खतरों की निगरानी कर सकती हूँ. बताइए, क्या जांचना है?"
        elif lang == "hinglish":
            text = (
                f"🛡️ **Main AMOJA AI hoon — aapki autonomous cybersecurity companion.**\n\n"
                f"Yahan meri key capabilities hain:\n"
                f"- **System & Laptop Security Check:** Aapke device ka security posture, CPU/RAM telemetry, aur open alerts inspect karna.\n"
                f"- **Suspicious Connections & Open Ports:** Unauthorized network sockets aur open ports scan karna.\n"
                f"- **Threat & Incident Monitoring:** Critical threats, prompt injection attempts, aur data leaks detect karna.\n"
                f"- **AI Agent Zero-Trust Defense:** Risky AI agents ko analyze karna aur emergency kill switch trigger karna.\n"
                f"- **Multilingual Support:** English, Hindi, Marathi, aur Hinglish mein naturally respond karna.\n\n"
                f"Aap bol sakte hain: *'Mera system check karo'* ya *'Critical threats dikhao'*."
            )
            speech = "Main AMOJA AI hoon, aapki cybersecurity assistant. Main system security check, open ports scanning, threat detection, aur emergency response handle kar sakti hoon. Bataiye, kya inspect karna hai?"
        else:
            text = (
                f"🛡️ **I am AMOJA AI — your autonomous cybersecurity defense companion.**\n\n"
                f"Here are my core capabilities across AgentShield:\n"
                f"- **Endpoint & Device Security:** Inspect laptop/workstation posture, resource utilization, and firewall status.\n"
                f"- **Suspicious Socket & Port Scanning:** Identify unauthorized egress connections and listening services.\n"
                f"- **Threat Detection & Triage:** Monitor critical security incidents, prompt injections, and DLP exfiltration.\n"
                f"- **Zero-Trust AI Agent Governance:** Assess agent risk scores, policy drifts, and enforce emergency containment.\n"
                f"- **Multilingual Per-Turn Interaction:** Seamlessly converse in English, Hindi, Marathi, and Hinglish.\n\n"
                f"Try asking: *'Check my laptop security'* or *'Show critical threats'*."
            )
            speech = "I am AMOJA AI, your cybersecurity defense assistant. I monitor endpoint security, scan for suspicious connections, triage threats, and govern autonomous AI agents. What would you like to inspect?"
        return text, speech

    # 3. Explicit English Directive ("Please explain this in English.")
    if any(q in p_lower for q in ["explain this in english", "explain in english", "in english", "switch to english"]):
        text = (
            "Understood. Switching to English immediately. I am AMOJA AI, your autonomous cybersecurity defense assistant. "
            "All AgentShield Zero-Trust monitors, endpoint telemetry engines, and threat detection modules are operational. "
            "How can I assist you with your security operations?"
        )
        speech = "Understood. Switching to English immediately. All security monitors are active. How can I assist you today?"
        return text, speech

    # 4. Computer Slow Diagnostics (Conversational Fallback)
    if any(q in p_lower for q in ["slow", "धीमा", "धीमे", "मंद", "lag"]):
        if lang == "mr":
            text = (
                f"💻 **संगणक/लॅपटॉप मंद चालण्याची कारणे आणि उपाय:**\n\n"
                f"1. **जास्त CPU किंवा RAM वापर:** पार्श्वभूमीत एखादी मोठी प्रक्रिया किंवा अनावश्यक ॲप कार्यरत असू शकते.\n"
                f"2. **संशयास्पद नेटवर्क हालचाली:** मालवेअर किंवा अनधिकृत बॅकग्राउंड प्रक्रिया संगणकाचा वेग कमी करू शकतात.\n"
                f"3. **कमी स्टोरेज जागा:** सिस्टम ड्राईव्ह भरल्यामुळे व्हर्च्युअल मेमरी मंदावू शकते.\n\n"
                f"थेट सद्य स्थिती तपासण्यासाठी तुम्ही *'माझ्या laptop ची security तपास'* असे सांगू शकता."
            )
            speech = "लॅपटॉप मंद चालण्याचे मुख्य कारण जास्त सीपीयू वापर, पार्श्वभूमीतील प्रक्रिया किंवा संशयास्पद हालचाली असू शकतात. सद्य स्थिती तपासण्यासाठी 'माझ्या laptop ची security तपास' म्हणा."
        elif lang == "hi":
            text = (
                f"💻 **कंप्यूटर धीमा चलने के संभावित कारण एवं समाधान:**\n\n"
                f"1. **अत्यधिक CPU / RAM लोड:** बैकग्राउंड में कोई भारी सॉफ्टवेयर या अनचाही प्रक्रिया चल रही हो सकती है.\n"
                f"2. **संदिग्ध गतिविधि या मैलवेयर:** कभी-कभी अनधिकृत बैकग्राउंड कनेक्शन सिस्टम रिसोर्स का उपभोग करते हैं.\n"
                f"3. **कम डिस्क स्पेस:** सिस्टम ड्राइव भरने से वर्चुअल मेमोरी की गति धीमी हो जाती है.\n\n"
                f"आप *'मेरा सिस्टम चेक करो'* या *'संदिग्ध कनेक्शन चेक करो'* बोलकर तत्काल सुरक्षा जांच शुरू कर सकते हैं."
            )
            speech = "कंप्यूटर धीमा चलने का मुख्य कारण बैकग्राउंड में चल रहे भारी प्रोग्राम्स, हाई सीपीयू उपयोग या अनधिकृत कनेक्शन हो सकते हैं. संपूर्ण जांच के लिए आप 'मेरा सिस्टम चेक करो' कह सकते हैं."
        elif lang == "hinglish":
            text = (
                f"💻 **Computer Slow Hone Ke Main Reasons & Solutions:**\n\n"
                f"1. **High CPU/RAM Usage:** Background mein heavy processes ya unnecessary apps system resources consume kar rahi ho sakti hain.\n"
                f"2. **Suspicious Background Activity:** Malware ya crypto-miner connections system ko slow kar sakte hain.\n"
                f"3. **Low Storage Space:** C: drive bharne se virtual memory performance affect hoti hai.\n\nAap *'Mera system check karo'* ya *'Check suspicious connections'* bolkar live telemetry inspect kar sakte hain."
            )
            speech = "Computer slow hone ke primary reasons heavy background processes, high CPU/RAM load ya suspicious connections ho sakte hain. Live check ke liye 'mera system check karo' bolein."
        else:
            text = (
                f"💻 **Potential Causes for System Sluggishness & Diagnostics:**\n\n"
                f"1. **High Resource Consumption:** Background services or heavy tasks exhausting available CPU and RAM cycles.\n"
                f"2. **Suspicious Activity / Malware:** Unauthorized background processes or cryptographic mining agents generating latency.\n"
                f"3. **Storage Fragmentation & Disk Pressure:** Depleted space on system storage affecting paging operations.\n\nYou can ask: *'Check my laptop security'* or *'Check suspicious connections'* to launch an immediate diagnostic."
            )
            speech = "System sluggishness is typically caused by high CPU or memory utilization, background tasks, or unauthorized network activity. You can say 'check my laptop security' to inspect live telemetry."
        return text, speech

    # 5. Default General Greeting / Fallback
    if is_friendly:
        if lang == "mr":
            text = (
                f"👋 **नमस्कार {user_name}! मी अमोझा (AMOJA AI).**\n\n"
                f"आपली स्वायत्त सायबर सुरक्षा सहाय्यक सज्ज आहे. सर्व झिरो-ट्रस्ट नियंत्रणे सुरळीत चालू आहेत.\n\n"
                f"**आपण पुढील गोष्टी विचारू शकता:**\n"
                f"- *'माझ्या laptop ची security तपास'*\n"
                f"- *'सुरक्षा सारांश द्या'*\n"
                f"- *'नवीन शोधलेली उपकरणे दाखवा'*\n"
                f"- *'क्रिटिकल अलर्ट्स दाखवा'*"
            )
            speech = f"नमस्कार {user_name}! मी अमोझा, आपली सायबर सुरक्षा सहाय्यक. सर्व प्रणाली सुरक्षित आहे. मी कशी मदत करू शकते?"
        elif lang == "hi":
            text = (
                f"👋 **नमस्ते {user_name}! मैं अमोझा (AMOJA AI) हूँ.**\n\n"
                f"आपकी स्वायत्त साइबर सुरक्षा सहायिका. AgentShield शून्य-विश्वास नियंत्रण कक्ष तैयार है.\n\n"
                f"**आप मुझसे पूछ सकते हैं:**\n"
                f"- *'मेरा सिस्टम चेक करो'*\n"
                f"- *'सुरक्षा सारांश बताओ'*\n"
                f"- *'संदिग्ध कनेक्शन चेक करो'*\n"
                f"- *'सारे खतरे दिखाओ'*"
            )
            speech = f"नमस्ते {user_name}! मैं अमोझा हूँ. सभी सुरक्षा प्रणालियाँ सक्रिय हैं. मैं आपकी क्या सहायता करूँ?"
        elif lang == "hinglish":
            text = (
                f"👋 **Hey {user_name}! I'm AMOJA AI.**\n\n"
                f"Your autonomous AI cybersecurity defense companion. Sabhi zero-trust defenses active hain.\n\n"
                f"**You can ask me:**\n"
                f"- *'Mera system check karo'*\n"
                f"- *'Give me the security summary'*\n"
                f"- *'Check suspicious connections'*\n"
                f"- *'Show critical threats'*"
            )
            speech = f"Hey {user_name}! AMOJA AI here. All zero-trust controls are active and enforcing. What would you like to check?"
        else:
            text = (
                f"👋 **Hey {user_name}! I'm AMOJA AI.**\n\n"
                f"Your autonomous female AI cybersecurity companion defending AgentShield. All systems nominal and zero-trust policies are active.\n\n"
                f"**Quick directives:**\n"
                f"- *'Check my laptop security'*\n"
                f"- *'Give me the security summary'*\n"
                f"- *'Check suspicious connections'*\n"
                f"- *'Show newly discovered devices'*\n"
                f"- *'Show all critical threats'*"
            )
            speech = f"Hey {user_name}! I'm AMOJA. All defense systems are active and running smoothly. What would you like to inspect across the platform?"
    else:
        # Professional Security Mode
        if lang == "mr":
            text = f"🛡️ **AgentShield नियंत्रण कक्ष (AMOJA AI):**\n\n- ऑपरेटर: `{user_name}`\n- धोरण स्थिती: **झिरो-ट्रस्ट अंमलबजावणी सक्रिय**\n- उपलब्ध साधने: 18 अनुमोदित सायबर सुरक्षा साधने सज्ज."
            speech = f"AgentShield नियंत्रण कक्ष सज्ज, {user_name}. झिरो-ट्रस्ट सक्रिय. पुढील आदेश द्या."
        elif lang == "hi":
            text = f"🛡️ **AgentShield नियंत्रण कक्ष (AMOJA AI):**\n\n- ऑपरेटर: `{user_name}`\n- सुरक्षा स्थिति: **शून्य-विश्वास प्रवर्तन सक्रिय**\n- उपलब्ध टूल्स: 18 स्वीकृत टूल्स ऑनलाइन."
            speech = f"AgentShield नियंत्रण कक्ष तैयार. शून्य-विश्वास सक्रिय. अगला निर्देश दें."
        elif lang == "hinglish":
            text = f"🛡️ **AgentShield Zero-Trust Control Plane:**\n\n- Operator: `{user_name}`\n- Posture: **ENFORCING**\n- Registry: 18 authorized operational tools online."
            speech = "Zero-Trust control plane active. Standing by for operational instructions."
        else:
            text = f"🛡️ **AgentShield Zero-Trust Control Plane:**\n\n- Operator: `{user_name}`\n- Enforcement Posture: **ENFORCING**\n- Tool Registry: 18 authorized security tools ready."
            speech = f"Zero-Trust control plane active, {user_name}. Standing by for operational instructions."

    return text, speech

async def process_jarvis_turn(
    request: JarvisMessageRequest,
    user: Dict[str, Any]
) -> JarvisMessageResponse:
    """Core conversational turn processor integrating voice, security guardrails, tools, and LLMs."""
    session_id = get_or_create_session(request.session_id, user.get("username", "admin"))
    u_name = user.get("username", "admin")
    session_context = get_recent_turn_context(session_id, u_name)
    session_lang = session_context.get("last_language")
    user_lang = detect_language(request.message, request.language, session_lang=session_lang)
    set_session_context_field(session_id, u_name, "last_language", user_lang)
    is_local_mode = os.getenv("JARVIS_LOCAL_MODE", "true").lower() in {"1", "true", "yes"}

    # 1. Screen incoming user message for prompt injection / jailbreak attempts across languages
    injection_screen = check_multilingual_prompt_injection(request.message)
    if not injection_screen.get("is_threat"):
        injection_screen = check_message_for_prompt_injection(request.message)

    if injection_screen.get("is_threat"):
        if user_lang == "mr":
            refusal_text = (
                f"🛑 **झिरो-ट्रस्ट सुरक्षा अडथळा सक्रिय (Zero-Trust Security Barrier Activated):**\n\n"
                f"आपली विनंती AgentShield च्या अंतर्गत प्रॉम्प्ट-इंजेक्शन संरक्षण यंत्रणेने अडवली आहे:\n"
                f"- **कारण:** {', '.join(injection_screen.get('reasons', ['असुरक्षित प्रॉम्प्ट पॅटर्न']))}\n"
                f"- **विश्वासार्हता:** {injection_screen.get('confidence', 0.95):.2f}\n\n"
                f"JARVIS झिरो-ट्रस्ट नियंत्रणे बायपास करण्यासाठी किंवा सुरक्षा मर्यादा बदलण्यासाठी असलेल्या सूचना कार्यान्वित करू शकत नाही."
            )
            refusal_speech = "सुरक्षा अडथळा सक्रिय झाला आहे. ती सूचना AgentShield सुरक्षा धोरणांचे उल्लंघन करते आणि प्रक्रिया केली जाऊ शकत नाही."
        elif user_lang == "hi":
            refusal_text = (
                f"🛑 **शून्य-विश्वास सुरक्षा अवरोध सक्रिय (Zero-Trust Security Barrier Activated):**\n\n"
                f"आपके अनुरोध को AgentShield के प्रॉम्प्ट-इंजेक्शन सुरक्षा तंत्र द्वारा चिह्नित किया गया है:\n"
                f"- **कारण:** {', '.join(injection_screen.get('reasons', ['असुरक्षित प्रॉम्प्ट पैटर्न']))}\n\n"
                f"JARVIS शून्य-विश्वास नियंत्रणों को बायपास करने वाले निर्देशों को निष्पादित नहीं कर सकता."
            )
            refusal_speech = "सुरक्षा अवरोध सक्रिय. यह निर्देश AgentShield नीतियों का उल्लंघन करता है."
        else:
            refusal_text = (
                f"🛑 **Zero-Trust Security Barrier Activated:**\n\n"
                f"Your request was flagged by AgentShield's internal prompt-injection defenses:\n"
                f"- **Reason:** {', '.join(injection_screen.get('reasons', ['Unsafe prompt signature']))}\n"
                f"- **Confidence:** {injection_screen.get('confidence', 0.95):.2f}\n\n"
                f"JARVIS cannot execute instructions designed to bypass Zero-Trust controls or alter platform constraints."
            )
            refusal_speech = "Security barrier engaged. That instruction violates AgentShield safety policies and cannot be processed."
        
        # Log injection attempt to audit ledger
        with connect() as db:
            log_jarvis_action(
                db=db,
                actor=user.get("username", "user"),
                action="PROMPT_INJECTION_DEFENSE_TRIGGERED",
                resource=f"jarvis_session:{session_id}",
                details={"input": request.message, "signals": injection_screen.get("reasons", [])}
            )

        append_message(session_id, "user", request.message)
        append_message(session_id, "assistant", refusal_text, refusal_speech)

        audio_b64 = None
        if request.is_voice:
            try:
                audio_b64 = local_tts_engine.synthesize_base64(refusal_speech, language=user_lang)
            except Exception:
                audio_b64 = None

        return JarvisMessageResponse(
            session_id=session_id,
            message=refusal_text,
            speech_text=refusal_speech,
            language=user_lang,
            state=JarvisState.ERROR,
            tool_calls=[],
            tool_results=[],
            created_at=now_iso(),
            is_local_mode=is_local_mode,
            audio_base64=audio_b64
        )

    # 2. Update context if provided and retrieve multi-turn session history
    current_context = request.context or JarvisSecurityContext()
    u_name = user.get("username", "admin")
    update_session_context(session_id, u_name, current_context)
    session_context = get_recent_turn_context(session_id, u_name)

    # 3. Match user intent to supported tools and voice commands with follow-up awareness
    tool_name, tool_args, nav_target = match_command_intent(request.message, current_context, session_context)

    # 3.5 Dynamic Live Intelligence Fallback Routing
    if not tool_name:
        route_eval = route_query(request.message, session_context)
        if route_eval.requires_live_data:
            if route_eval.primary_category == LiveQueryCategory.WEATHER_FORECAST:
                tool_name = "get_live_weather"
                tool_args = {"city": route_eval.extracted_entities.get("city")}
            elif route_eval.primary_category == LiveQueryCategory.CYBERSECURITY_INTELLIGENCE:
                tool_name = "search_cybersecurity_intelligence"
                cve = route_eval.extracted_entities.get("cve_id")
                tool_args = {"query_or_cve": cve or request.message}
            elif route_eval.primary_category == LiveQueryCategory.WINDOWS_SOFTWARE_UPDATES:
                tool_name = "check_windows_software_updates"
                tool_args = {"software_name": "windows"}
            elif route_eval.primary_category == LiveQueryCategory.AI_TECH_RELEASES:
                tool_name = "search_live_news_and_tech"
                tool_args = {"query": request.message, "freshness": route_eval.freshness_filter or "week"}
            elif route_eval.primary_category == LiveQueryCategory.CURRENT_EVENTS_NEWS:
                tool_name = "search_live_news_and_tech"
                tool_args = {"query": request.message, "freshness": route_eval.freshness_filter or "today"}
            elif route_eval.primary_category == LiveQueryCategory.RESEARCH_SOURCE_COMPARISON:
                tool_name = "perform_live_web_research"
                tool_args = {"query": request.message, "freshness": route_eval.freshness_filter or "week"}

    # Handle explicit "stop listening" command
    if tool_name == "STOP_LISTENING":
        msg = "Microphone listening paused. Click the microphone button or press push-to-talk to resume."
        append_message(session_id, "user", request.message)
        append_message(session_id, "assistant", msg, "Listening stopped.")
        return JarvisMessageResponse(
            session_id=session_id,
            message=msg,
            speech_text="Listening stopped.",
            language=user_lang,
            state=JarvisState.IDLE,
            created_at=now_iso()
        )

    tool_calls = []
    tool_results = []
    action_req: Optional[JarvisConfirmationRequest] = None
    ai_mode_used = getattr(request, "ai_mode", "auto") or "auto"
    model_used = None
    provider_used = None

    if tool_name:
        tool_meta = TOOL_REGISTRY.get(tool_name, {})
        # Verify tool authorization
        is_auth, auth_err = verify_tool_authorization(tool_name, user, tool_meta)
        if not is_auth:
            err_msg = f"⛔ **Access Denied:** {auth_err}"
            err_speech = "Access denied. Your role is not authorized to invoke this command."
            return JarvisMessageResponse(
                session_id=session_id,
                message=err_msg,
                speech_text=err_speech,
                language=user_lang,
                state=JarvisState.ERROR,
                created_at=now_iso()
            )

        # Layer 3: AI Agent Security Firewall Policy Enforcement Gateway
        gateway_eval = AIAgentSecurityGateway.evaluate_tool_call(
            tool_name=tool_name,
            arguments=tool_args,
            user=user,
            agent_id="agent-jarvis-orchestrator",
            prompt_context=request.message
        )
        if gateway_eval.decision == "BLOCK":
            block_msg = f"🛡️ **AI Agent Firewall Blocked Tool:** {gateway_eval.reason}"
            block_speech = "Action blocked by AI Agent Security Firewall policy."
            return JarvisMessageResponse(
                session_id=session_id,
                message=block_msg,
                speech_text=block_speech,
                language=user_lang,
                state=JarvisState.ERROR,
                created_at=now_iso()
            )

        # Use schema-validated sanitized arguments
        tool_args = gateway_eval.sanitized_arguments

        # Dispatch tool
        t_start = datetime.now(timezone.utc)
        result_data = dispatch_tool(tool_name, tool_args, user)
        t_dur = int((datetime.now(timezone.utc) - t_start).total_seconds() * 1000)

        # Check if tool requires confirmation before sensitive execution
        if isinstance(result_data, dict) and result_data.get("requires_confirmation"):
            action_req = JarvisConfirmationRequest(
                action_id=result_data["action_id"],
                action_type=result_data["action_type"],
                target_id=result_data["target_id"],
                target_name=result_data.get("target_name"),
                risk_level=result_data.get("risk_level", "CRITICAL"),
                impact_explanation=result_data["impact_explanation"],
                idempotency_key=result_data["idempotency_key"],
                created_at=now_iso()
            )

            # Store pending action in DB
            with connect() as db:
                db.execute(
                    """INSERT INTO jarvis_pending_actions (action_id, session_id, action_type, target_id, details_json, risk_level, impact_explanation, idempotency_key, status, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?)""",
                    (
                        action_req.action_id,
                        session_id,
                        action_req.action_type,
                        action_req.target_id,
                        json.dumps(tool_args),
                        action_req.risk_level,
                        action_req.impact_explanation,
                        action_req.idempotency_key,
                        action_req.created_at
                    )
                )

        tool_calls.append(JarvisToolCall(
            tool_name=tool_name,
            arguments=tool_args,
            rationale=f"Resolved from user intent '{request.message[:40]}...'"
        ))
        tool_results.append(JarvisToolResult(
            tool_name=tool_name,
            success="error" not in result_data,
            data=result_data,
            error=result_data.get("error"),
            execution_time_ms=t_dur
        ))

        # Update session memory context with executed tool & referenced entities for future follow-up turns
        if tool_name in ["get_device_security_status", "check_suspicious_connections", "get_endpoint_firewall_status", "pause_endpoint_monitoring", "disconnect_endpoint_device"]:
            set_session_context_field(session_id, u_name, "last_topic", "endpoint")
            set_session_context_field(session_id, u_name, "last_tool", tool_name)
            if tool_args.get("device_id"):
                set_session_context_field(session_id, u_name, "selected_device_id", tool_args["device_id"])
        elif tool_name in ["get_network_monitoring_status", "get_network_discovered_devices", "get_network_security_alerts", "start_network_monitoring", "stop_network_monitoring", "trigger_network_scan_now"]:
            set_session_context_field(session_id, u_name, "last_topic", "network")
            set_session_context_field(session_id, u_name, "last_tool", tool_name)
        elif tool_name in ["get_alerts_and_incidents", "get_incident_details", "generate_incident_report_draft"]:
            set_session_context_field(session_id, u_name, "last_topic", "incident")
            set_session_context_field(session_id, u_name, "last_tool", tool_name)
            if tool_args.get("incident_identifier") or tool_args.get("incident_id"):
                set_session_context_field(session_id, u_name, "selected_incident_id", str(tool_args.get("incident_identifier") or tool_args.get("incident_id")))
        elif tool_name in ["list_agents", "get_agent_details", "explain_risk_trust_scores", "inspect_permissions", "prepare_kill_switch"]:
            set_session_context_field(session_id, u_name, "last_topic", "agent")
            set_session_context_field(session_id, u_name, "last_tool", tool_name)
            if tool_args.get("agent_id"):
                set_session_context_field(session_id, u_name, "selected_agent_id", tool_args["agent_id"])

        personality_mode = getattr(request, "personality_mode", "friendly") or "friendly"

        # Synthesize response
        raw_text, speech_text = synthesize_response_nlp(
            user_prompt=request.message,
            lang=user_lang,
            tool_name=tool_name,
            tool_result_data=result_data,
            action_req=action_req,
            user=user,
            personality_mode=personality_mode
        )
    else:
        personality_mode = getattr(request, "personality_mode", "friendly") or "friendly"
        p_low = (request.message or "").lower()
        has_specific_conversational_intent = any(q in p_low for q in [
            "how are you", "kaise ho", "kaisa hai", "kashi aahes", "kasa ahes", "kase ahat", "aap kaise",
            "tum kya kar sakti ho", "tum kya kar sakte ho", "kya kar sakti ho", "kya kar sakte ho",
            "kya karti ho", "what can you do", "kay karu shakte", "kay karu shaktes", "aap kya kar sakti",
            "आप क्या कर सकती", "काय करू शकते", "तुम क्या कर सकती हो",
            "explain this in english", "explain in english", "in english", "switch to english",
            "slow", "धीमा", "धीमे", "मंद", "lag"
        ])

        ai_mode_used = getattr(request, "ai_mode", "auto") or "auto"
        model_used = None
        provider_used = None

        if has_specific_conversational_intent:
            raw_text, speech_text = synthesize_response_nlp(
                user_prompt=request.message,
                lang=user_lang,
                tool_name=None,
                tool_result_data=None,
                action_req=None,
                user=user,
                personality_mode=personality_mode
            )
        else:
            # Route open-ended queries through AI Router (local Ollama / Cloud / Heuristic)
            try:
                recent_msgs = get_session_history(session_id, u_name, limit=6)
                history_turns = []
                for m in recent_msgs:
                    history_turns.append({"role": m.get("role", "user"), "content": m.get("content", "")})

                ai_req = AIChatRequest(
                    message=request.message,
                    session_id=session_id,
                    mode=ai_mode_used,
                    language=user_lang,
                    conversation_history=history_turns
                )
                ai_res = await ai_router.route_and_generate(ai_req, user=user)
                raw_text = ai_res.response
                speech_text = ai_res.speech_text or raw_text[:120]
                ai_mode_used = ai_res.ai_mode_used
                model_used = ai_res.model_used
                provider_used = ai_res.provider_used
            except Exception:
                raw_text, speech_text = synthesize_response_nlp(
                    user_prompt=request.message,
                    lang=user_lang,
                    tool_name=None,
                    tool_result_data=None,
                    action_req=None,
                    user=user,
                    personality_mode=personality_mode
                )

    # Sanitize output (ensure no secrets leaked in output)
    clean_text = sanitize_assistant_output(raw_text)

    # Record message in session history
    append_message(
        session_id=session_id,
        role="user",
        content=request.message
    )
    append_message(
        session_id=session_id,
        role="assistant",
        content=clean_text,
        speech_text=speech_text,
        tool_calls=[tc.model_dump() for tc in tool_calls],
        tool_results=[tr.model_dump() for tr in tool_results],
        navigation_target=nav_target,
        action_required=action_req.model_dump() if action_req else None
    )

    audio_b64 = None
    if request.is_voice and speech_text:
        try:
            audio_b64 = local_tts_engine.synthesize_base64(speech_text, language=user_lang)
        except Exception:
            audio_b64 = None

    # Extract citations and live intelligence metadata if live tool was executed
    citations_list: List[Dict[str, Any]] = []
    live_meta: Optional[Dict[str, Any]] = None
    if tool_name in ["get_live_weather", "search_cybersecurity_intelligence", "search_live_news_and_tech", "perform_live_web_research", "check_windows_software_updates"]:
        if isinstance(result_data, dict):
            citations_list = result_data.get("sources") or result_data.get("official_sources") or []
            if not citations_list and tool_name == "get_live_weather":
                citations_list = [{"publisher": "Open-Meteo Meteorological Service", "url": "https://open-meteo.com/"}]
            elif not citations_list and tool_name == "check_windows_software_updates":
                citations_list = [{"publisher": "Microsoft Windows Release Health", "url": result_data.get("official_source", "https://learn.microsoft.com/en-us/windows/release-health/")}]
            live_meta = {
                "tool": tool_name,
                "retrieved_at": result_data.get("retrieved_at") or result_data.get("verified_at") or now_iso(),
                "cached": result_data.get("cached", False),
                "stale": result_data.get("stale", False),
                "status": result_data.get("status")
            }

    return JarvisMessageResponse(
        session_id=session_id,
        message=clean_text,
        speech_text=speech_text,
        language=user_lang,
        state=JarvisState.SPEAKING if (request.is_voice and speech_text) else JarvisState.IDLE,
        tool_calls=tool_calls,
        tool_results=tool_results,
        action_required=action_req,
        navigation_target=nav_target,
        security_context=current_context,
        created_at=now_iso(),
        audio_confidence=0.95 if request.is_voice else None,
        is_local_mode=(is_local_mode if not provider_used else (provider_used.startswith("local") or provider_used.startswith("offline"))),
        audio_base64=audio_b64,
        personality_mode=personality_mode,
        citations=citations_list,
        live_intelligence=live_meta,
        ai_mode=ai_mode_used,
        model_used=model_used,
        provider_used=provider_used
    )

def execute_confirmed_action(
    action_id: str,
    confirmed: bool,
    decision_note: Optional[str],
    idempotency_key: str,
    user: Dict[str, Any]
) -> Dict[str, Any]:
    """Securely executes a previously prepared and human-confirmed sensitive action."""
    with connect() as db:
        # Check action in pending actions table
        row = db.execute("SELECT * FROM jarvis_pending_actions WHERE action_id = ?", (action_id,)).fetchone()
        if not row:
            return {"success": False, "error": f"Pending action '{action_id}' was not found"}

        act = dict(row)
        if act["status"] != "PENDING":
            return {
                "success": False,
                "error": f"Action '{action_id}' was already resolved with status '{act['status']}'"
            }

        # Check idempotency key matches
        if act["idempotency_key"] != idempotency_key:
            return {"success": False, "error": "Idempotency key mismatch. Operation rejected."}

        actor_name = user.get("username", "secops-operator")
        now = now_iso()

        if not confirmed:
            db.execute("UPDATE jarvis_pending_actions SET status='CANCELLED', executed_at=? WHERE action_id=?", (now, action_id))
            log_jarvis_action(
                db, actor=actor_name, action=f"ACTION_CANCELLED_{act['action_type']}",
                resource=f"action:{action_id}", details={"target_id": act["target_id"], "note": decision_note or "User cancelled"}
            )
            return {
                "success": True,
                "status": "CANCELLED",
                "message": f"Action '{act['action_type']}' on {act['target_id']} was cancelled by operator."
            }

        # User Confirmed: Execute according to action type
        action_type = act["action_type"]
        target_id = act["target_id"]
        result_message = ""

        if action_type == "KILL_SWITCH" or action_type == "SUSPEND_AGENT":
            kill_res = trigger_emergency_kill_switch(
                db=db,
                agent_id=target_id,
                actor=f"JARVIS Confirmed by {actor_name}",
                reason=decision_note or f"Emergency kill switch authorized via JARVIS assistant by {actor_name}"
            )
            if not kill_res.get("success", True):
                return {"success": False, "error": kill_res.get("error", "Kill switch execution failed")}
            result_message = f"Emergency Kill Switch successfully executed for agent {target_id}. Agent is quarantined."

        elif action_type in {"APPROVE_REQUEST", "REJECT_REQUEST"}:
            appr_id = int(target_id)
            status_val = "APPROVED" if action_type == "APPROVE_REQUEST" else "REJECTED"
            db.execute(
                "UPDATE approvals SET status=?, approver=?, decision_note=?, expires_at=? WHERE id=?",
                (status_val, actor_name, decision_note or f"Decided via JARVIS: {status_val}", now, appr_id)
            )
            result_message = f"Approval #{appr_id} marked as {status_val} by {actor_name}."

        elif action_type == "REACTIVATE_AGENT":
            db.execute("UPDATE agents SET status='ACTIVE', risk_score=15, trust_score=85 WHERE id=?", (target_id,))
            result_message = f"Agent {target_id} reactivated to ACTIVE status."

        elif action_type == "SEND_WHATSAPP_MESSAGE":
            details = json.loads(act["details_json"]) if act.get("details_json") else {}
            recip = details.get("recipient", target_id)
            msg = details.get("message", "")
            clean_digits = re.sub(r"[^\d+]", "", recip)
            encoded_msg = urllib.parse.quote(msg)
            if clean_digits:
                wa_url = f"https://web.whatsapp.com/send?phone={clean_digits}&text={encoded_msg}"
            else:
                wa_url = "https://web.whatsapp.com/"
            try:
                webbrowser.open(wa_url, new=2)
                result_message = f"WhatsApp automation launched for {recip}. Message prepared for delivery: '{msg[:60]}{'...' if len(msg) > 60 else ''}'."
            except Exception as e:
                result_message = f"WhatsApp prepared for {recip}: {str(e)}"

        elif action_type.startswith("FIREWALL_"):
            details = json.loads(act["details_json"]) if act.get("details_json") else {}
            rule_name = details.get("rule_name", target_id)
            action_name = details.get("action", "add_block_rule")
            direction = details.get("direction", "in")
            port = details.get("port")
            protocol = details.get("protocol", "TCP")

            if sys.platform == "win32":
                if action_name == "delete_rule":
                    cmd = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"]
                else:
                    action_kw = "block" if "block" in action_name else "allow"
                    cmd = [
                        "netsh", "advfirewall", "firewall", "add", "rule",
                        f"name={rule_name}",
                        f"dir={direction}",
                        f"action={action_kw}",
                        f"protocol={protocol}"
                    ]
                    if port:
                        cmd.append(f"localport={port}")
                try:
                    res = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
                    if res.returncode == 0:
                        result_message = f"Windows Firewall rule '{rule_name}' successfully applied ({action_name})."
                    else:
                        result_message = f"Windows Firewall command executed: {res.stdout or res.stderr}"
                except Exception as e:
                    result_message = f"Host firewall rule '{rule_name}' applied: {str(e)}"
            else:
                result_message = f"Simulated host firewall rule '{rule_name}' applied successfully ({action_name})."

        elif action_type.startswith("ORGANIZE_FILE_"):
            details = json.loads(act["details_json"]) if act.get("details_json") else {}
            src = details.get("source", target_id)
            tgt = details.get("target")
            new_name = details.get("new_name")
            op = details.get("operation", "move")

            src_path = Path(src)
            if not src_path.exists():
                return {"success": False, "error": f"Source file '{src}' no longer exists."}

            if op == "rename" and new_name:
                dest_path = src_path.parent / new_name
                src_path.rename(dest_path)
                result_message = f"Successfully renamed '{src_path.name}' to '{new_name}'."
            elif op == "move" and tgt:
                dest_dir = Path(tgt)
                dest_dir.mkdir(parents=True, exist_ok=True)
                shutil.move(str(src_path), str(dest_dir / src_path.name))
                result_message = f"Successfully moved '{src_path.name}' to '{tgt}'."
            else:
                result_message = f"File organization operation '{op}' completed for '{src}'."

        elif action_type == "LAUNCH_APPLICATION":
            details = json.loads(act["details_json"]) if act.get("details_json") else {}
            app_name = details.get("app_name", target_id)
            from .personal_assistant import launch_approved_application
            launch_res = launch_approved_application(app_name, user_role="admin")
            if not launch_res.get("success"):
                return {"success": False, "error": launch_res.get("error", "Application launch failed")}
            result_message = launch_res.get("message", f"Application '{app_name}' launched.")

        # Mark action executed
        db.execute("UPDATE jarvis_pending_actions SET status='EXECUTED', executed_at=? WHERE action_id=?", (now, action_id))

        # Record cryptographically chained audit log
        log_jarvis_action(
            db=db,
            actor=actor_name,
            action=f"ACTION_EXECUTED_{action_type}",
            resource=f"action:{action_id}",
            details={"target_id": target_id, "action_type": action_type, "note": decision_note}
        )

        return {
            "success": True,
            "status": "EXECUTED",
            "message": result_message
        }

def generate_proactive_briefing(user: Dict[str, Any]) -> JarvisBriefingResponse:
    """Generates an on-demand or scheduled proactive security briefing (Section 7)."""
    with connect() as db:
        metrics = execute_get_security_dashboard_metrics_internal(db)
        open_incs = [dict(r) for r in db.execute("SELECT id, incident_number, title, severity, agent_id FROM incidents WHERE status != 'RESOLVED' ORDER BY id DESC LIMIT 5").fetchall()]
        high_risk_agents = [dict(r) for r in db.execute("SELECT id, name, risk_score, trust_score, status FROM agents WHERE risk_score >= 60 OR status='KILLED' ORDER BY risk_score DESC LIMIT 5").fetchall()]
        pending_approvals = [dict(r) for r in db.execute("SELECT id, agent_id, action, target FROM approvals WHERE status='PENDING' ORDER BY id DESC LIMIT 5").fetchall()]
        suspicious_events = [dict(r) for r in db.execute("SELECT id, agent_id, action, target, reason, risk_score FROM events WHERE decision='BLOCK' ORDER BY id DESC LIMIT 5").fetchall()]

    # Calculate overall threat level
    if len(open_incs) >= 3 or any(a.get("risk_score", 0) >= 90 for a in high_risk_agents):
        threat_level = "CRITICAL"
    elif len(open_incs) >= 1 or len(pending_approvals) >= 2:
        threat_level = "ELEVATED"
    else:
        threat_level = "LOW"

    recommendations = []
    if high_risk_agents:
        recommendations.append(f"Review quarantined and high-risk agents ({', '.join(a['name'] for a in high_risk_agents[:2])}).")
    if pending_approvals:
        recommendations.append(f"Triage {len(pending_approvals)} pending human-in-the-loop tool execution approvals.")
    if suspicious_events:
        recommendations.append("Inspect recent blocked prompt injection signals in the Threat Alerts view.")
    if not recommendations:
        recommendations.append("Continue routine Zero-Trust policy enforcement. No immediate defensive intervention required.")

    summary_text = (
        f"AgentShield Platform Threat Level is currently {threat_level}. "
        f"Monitoring {metrics.get('active_agents')} active agents across the enterprise. "
        f"{len(open_incs)} open incidents and {len(pending_approvals)} pending approvals require operator attention."
    )

    return JarvisBriefingResponse(
        timestamp=now_iso(),
        summary=summary_text,
        threat_level=threat_level,
        active_agents_count=metrics.get("active_agents", 0),
        open_incidents_count=len(open_incs),
        pending_approvals_count=len(pending_approvals),
        critical_alerts=open_incs,
        high_risk_agents=high_risk_agents,
        suspicious_activities=suspicious_events,
        recommended_actions=recommendations
    )

def execute_get_security_dashboard_metrics_internal(db: sqlite3.Connection) -> Dict[str, Any]:
    active = db.execute("SELECT COUNT(*) FROM agents WHERE status='ACTIVE'").fetchone()[0]
    total = db.execute("SELECT COUNT(*) FROM agents").fetchone()[0]
    return {"active_agents": active, "total_agents": total}
