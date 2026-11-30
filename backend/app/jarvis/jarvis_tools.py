import json
import sqlite3
import uuid
import secrets
import re
import urllib.parse
from pathlib import Path
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional
from pydantic import BaseModel, Field

from ..db.database import connect, now_iso
from ..core.audit import record_audit_entry
from ..engines.risk_engine import predict_near_future_risk, calculate_dynamic_risk
from ..engines.policy_engine import detect_permission_drift
from ..engines.kill_switch import trigger_emergency_kill_switch
from .cyber_tools.stego_engine import (
    encode_stego_message, decode_stego_message, inspect_image_and_exif
)
from .personal_assistant import (
    create_reminder, list_reminders, delete_reminder,
    create_note, search_notes, list_notes, delete_note,
    add_todo_item, list_todo_items, toggle_todo_item,
    store_user_memory, list_user_memories, delete_user_memory,
    launch_approved_application, close_approved_application,
    open_website_or_search, search_or_play_youtube,
    search_authorized_files, search_workspace_files,
    open_authorized_file_or_folder, organize_authorized_files,
    prepare_whatsapp_message, get_windows_system_status,
    open_windows_settings, analyze_suspicious_processes,
    prepare_firewall_rule_change, execute_multistep_task
)
from .live_intelligence import (
    fetch_live_weather,
    fetch_cybersecurity_intelligence,
    perform_live_web_research,
    search_live_news_rss,
    check_windows_software_updates
)
from ..engines.rea_engine import (
    check_rea_status,
    analyze_target_with_rea,
    generate_amoja_rea_explanation,
    validate_rea_target,
    generate_rea_forensic_report
)
from ..engines.file_explorer import (
    get_active_permitted_folders,
    authorize_folder,
    revoke_folder_authorization,
    validate_and_resolve_path,
    search_files,
    extract_document_text,
    prepare_document_for_ai,
    summarize_extracted_document,
    scan_file_security,
    find_duplicate_files,
    is_system_or_sensitive_path
)


# Registry of supported tool definitions with schemas
TOOL_REGISTRY: Dict[str, Dict[str, Any]] = {
    "get_security_dashboard_metrics": {
        "description": "Retrieve high-level SOC dashboard metrics including active agents, blocked actions, open incidents, and risk posture.",
        "category": "read",
        "parameters": {},
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "list_agents": {
        "description": "List all registered AI agents with status, risk scores, trust scores, and models.",
        "category": "read",
        "parameters": {
            "status": {"type": "string", "description": "Filter by status: ACTIVE, SUSPENDED, KILLED, or ALL", "default": "ALL"},
            "min_risk": {"type": "integer", "description": "Filter agents with risk_score >= min_risk", "default": 0}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "get_agent_details": {
        "description": "Retrieve comprehensive details for a specific AI agent including permissions, tools, and recent events.",
        "category": "read",
        "parameters": {
            "agent_id": {"type": "string", "description": "Agent identifier (e.g. agent-finance-01) or agent name"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "get_alerts_and_incidents": {
        "description": "Retrieve critical, high, medium, and low security alerts and open incidents.",
        "category": "read",
        "parameters": {
            "severity": {"type": "string", "description": "Filter by severity: CRITICAL, HIGH, MEDIUM, LOW, or ALL", "default": "ALL"},
            "limit": {"type": "integer", "description": "Maximum number of items to return", "default": 10}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "search_audit_logs": {
        "description": "Search the SHA-256 cryptographically chained immutable audit ledger.",
        "category": "read",
        "parameters": {
            "query": {"type": "string", "description": "Search term across actor, action, resource, or details"},
            "limit": {"type": "integer", "description": "Number of results to retrieve", "default": 15}
        },
        "allowed_roles": ["admin", "security_analyst", "auditor"]
    },
    "get_incident_details": {
        "description": "Retrieve timeline, root cause, evidence, and response playbook for a specific incident.",
        "category": "read",
        "parameters": {
            "incident_identifier": {"type": "string", "description": "Incident ID (e.g. 1) or incident number (e.g. INC-2026-001)"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "explain_risk_trust_scores": {
        "description": "Explain the calculation and factors contributing to an agent's dynamic risk score and continuous trust score.",
        "category": "read",
        "parameters": {
            "agent_id": {"type": "string", "description": "Target agent ID"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "inspect_permissions": {
        "description": "Inspect configured permissions, baseline instructions, and detect permission drift for an AI agent.",
        "category": "read",
        "parameters": {
            "agent_id": {"type": "string", "description": "Agent identifier"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "review_prompt_injections": {
        "description": "Review recent prompt injection attempts and multimodal heuristic detection signals.",
        "category": "read",
        "parameters": {
            "limit": {"type": "integer", "description": "Number of events to retrieve", "default": 10}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "review_dlp_events": {
        "description": "Review Data Loss Prevention (DLP) alerts, sensitive credential exposure, and exfiltration attempts.",
        "category": "read",
        "parameters": {
            "limit": {"type": "integer", "description": "Number of events to retrieve", "default": 10}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "get_attack_graph_and_delegations": {
        "description": "Retrieve topological attack graph nodes, delegation relationships, and intervention barriers.",
        "category": "read",
        "parameters": {},
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "summarize_sandbox_simulations": {
        "description": "Summarize red-team attack simulation runs and mitigation scorecards.",
        "category": "read",
        "parameters": {},
        "allowed_roles": ["admin", "security_analyst", "operator"]
    },
    "get_predictive_risk_report": {
        "description": "Forecast near-future agent risk trends and next-action probabilities.",
        "category": "read",
        "parameters": {
            "agent_id": {"type": "string", "description": "Agent identifier (optional, or overall fleet report)"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "generate_incident_report_draft": {
        "description": "Synthesize a structured forensic incident report draft with timeline, root cause, and remediation steps.",
        "category": "read",
        "parameters": {
            "incident_id": {"type": "string", "description": "Incident identifier or number"}
        },
        "allowed_roles": ["admin", "security_analyst"]
    },
    "navigate_frontend": {
        "description": "Navigate the AgentShield web application interface to a designated view or page.",
        "category": "navigation",
        "parameters": {
            "target_page": {"type": "string", "description": "Destination page name: Overview, Agents, Agent Lab, Approvals, Incidents & Alerts, Prompt Injection, DLP Policy & Events, Canary Tokens, Shadow AI Discovery, Attack Graph, Delegation Graph, Red-Team Simulation, Predictive Risk, Digital Twin Replay, Tool Proxy Gateway, Secret Manager, Behavioral Drift, Policy-as-Code & GitOps, Reverse Engineering, Forensic Dossiers, Cryptographic Audit, Settings & RBAC, JARVIS Assistant"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "prepare_kill_switch": {
        "description": "Prepare emergency kill switch quarantine for an agent (requires human confirmation before execution).",
        "category": "sensitive_action",
        "parameters": {
            "agent_id": {"type": "string", "description": "Agent to suspend/quarantine"},
            "reason": {"type": "string", "description": "Operational reason for kill switch activation"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator"]
    },
    "prepare_approval_decision": {
        "description": "Prepare decision (APPROVE or REJECT) for a pending human-in-the-loop approval request.",
        "category": "sensitive_action",
        "parameters": {
            "approval_id": {"type": "integer", "description": "ID of approval request"},
            "decision": {"type": "string", "description": "APPROVE or REJECT"},
            "reason": {"type": "string", "description": "Justification for decision"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator"]
    },
    "get_network_monitoring_status": {
        "description": "Retrieve continuous network monitoring status, approved scope, scan interval, last/next scan time, and emergency stop status.",
        "category": "read",
        "parameters": {},
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "get_network_discovered_devices": {
        "description": "Retrieve reachable and newly discovered network devices and hosts within authorized IP ranges, distinguishing baselined vs newly found.",
        "category": "read",
        "parameters": {
            "baseline_only": {"type": "boolean", "description": "Filter by baseline status", "default": False}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "get_network_security_alerts": {
        "description": "Retrieve network security alerts and suspicious network activity, clearly separating observed facts from suspected threats.",
        "category": "read",
        "parameters": {
            "limit": {"type": "integer", "description": "Maximum number of alerts to retrieve", "default": 10}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "start_network_monitoring": {
        "description": "Start continuous network monitoring on authorized approved scopes. Never expands scope.",
        "category": "write",
        "parameters": {},
        "allowed_roles": ["admin", "operator"]
    },
    "stop_network_monitoring": {
        "description": "Stop current network monitoring jobs and disable continuous scanning.",
        "category": "write",
        "parameters": {},
        "allowed_roles": ["admin"]
    },
    "trigger_network_scan_now": {
        "description": "Trigger an immediate scan sweep of approved network scopes. Never expands scope.",
        "category": "write",
        "parameters": {},
        "allowed_roles": ["admin", "security_analyst", "operator"]
    },
    "get_device_security_status": {
        "description": "Retrieve security monitoring status, health, OS, firewall, and active consent for the enrolled personal endpoint device.",
        "category": "read",
        "parameters": {
            "device_id": {"type": "string", "description": "Optional device identifier", "default": ""}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "check_suspicious_connections": {
        "description": "Inspect active network socket connections on this computer for anomalous egress, reverse shells, or non-standard ports.",
        "category": "read",
        "parameters": {
            "device_id": {"type": "string", "description": "Optional device identifier", "default": ""}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "get_device_security_alerts": {
        "description": "Retrieve open security alerts and suspicious behavioral flags detected on enrolled personal devices.",
        "category": "read",
        "parameters": {
            "device_id": {"type": "string", "description": "Optional device identifier", "default": ""},
            "limit": {"type": "integer", "description": "Maximum alerts to return", "default": 10}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "get_endpoint_firewall_status": {
        "description": "Inspect host firewall configuration (Windows Defender Firewall or Linux UFW), profile states, and default policies.",
        "category": "read",
        "parameters": {
            "device_id": {"type": "string", "description": "Optional device identifier", "default": ""}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "pause_endpoint_monitoring": {
        "description": "Pause security telemetry collection and background monitoring for the personal device.",
        "category": "write",
        "parameters": {
            "device_id": {"type": "string", "description": "Optional device identifier", "default": ""}
        },
        "allowed_roles": ["admin", "operator"]
    },
    "disconnect_endpoint_device": {
        "description": "Disconnect this device from the central AgentShield dashboard synchronization.",
        "category": "write",
        "parameters": {
            "device_id": {"type": "string", "description": "Optional device identifier", "default": ""}
        },
        "allowed_roles": ["admin", "operator"]
    },
    "steganography_inspect_image": {
        "description": "Inspect an image for hidden steganography payloads, bitplane Shannon entropy, and EXIF/GPS forensic metadata.",
        "category": "read",
        "parameters": {
            "image_data": {"type": "string", "description": "Base64 data URI (data:image/png;base64,...) or local image path"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "steganography_encode_payload": {
        "description": "Embed a secret message into a carrier image using cryptographic LSB steganography with SHA-256 integrity verification.",
        "category": "write",
        "parameters": {
            "image_data": {"type": "string", "description": "Base64 data URI or local image path"},
            "message": {"type": "string", "description": "Secret payload text to embed"},
            "password": {"type": "string", "description": "Optional passphrase for encryption", "default": ""}
        },
        "allowed_roles": ["admin", "security_analyst", "operator"]
    },
    "steganography_decode_payload": {
        "description": "Extract hidden secret message from a steganographic carrier image.",
        "category": "read",
        "parameters": {
            "image_data": {"type": "string", "description": "Base64 data URI or local image path"},
            "password": {"type": "string", "description": "Optional passphrase if encrypted", "default": ""}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "create_reminder": {
        "description": "Create a new reminder with title and scheduled due time.",
        "category": "personal_assistant",
        "parameters": {
            "title": {"type": "string", "description": "Title or task of the reminder"},
            "due_time": {"type": "string", "description": "Due time or date (e.g. 'Tomorrow at 9 AM', 'In 30 minutes')", "default": "Soon"},
            "priority": {"type": "string", "description": "Priority: LOW, NORMAL, HIGH, URGENT", "default": "NORMAL"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "list_reminders": {
        "description": "List active and upcoming reminders.",
        "category": "personal_assistant",
        "parameters": {
            "include_completed": {"type": "boolean", "description": "Include completed reminders", "default": False}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "create_note": {
        "description": "Save a persistent personal note with title and body.",
        "category": "personal_assistant",
        "parameters": {
            "title": {"type": "string", "description": "Note title"},
            "content": {"type": "string", "description": "Note text content"},
            "tags": {"type": "array", "description": "Optional tags", "default": []}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "search_notes": {
        "description": "Search personal saved notes by title or content.",
        "category": "personal_assistant",
        "parameters": {
            "query": {"type": "string", "description": "Search keyword or phrase"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "add_todo_item": {
        "description": "Add a task to the user's to-do checklist.",
        "category": "personal_assistant",
        "parameters": {
            "task": {"type": "string", "description": "Task description"},
            "priority": {"type": "string", "description": "Priority: LOW, NORMAL, HIGH", "default": "NORMAL"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "list_todo_items": {
        "description": "List tasks from the to-do list.",
        "category": "personal_assistant",
        "parameters": {
            "include_completed": {"type": "boolean", "description": "Include finished tasks", "default": True}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "store_user_memory": {
        "description": "Store a user-controlled long-term memory fact or user preference.",
        "category": "personal_assistant",
        "parameters": {
            "key": {"type": "string", "description": "Memory key name"},
            "value": {"type": "string", "description": "Memory fact or value"},
            "category": {"type": "string", "description": "Category: preference, schedule, contact, fact", "default": "preference"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "list_user_memories": {
        "description": "List all stored user memories and recalled context.",
        "category": "personal_assistant",
        "parameters": {},
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "search_workspace_files": {
        "description": "Search for files safely within the authorized project directory without path traversal.",
        "category": "system",
        "parameters": {
            "query": {"type": "string", "description": "File name or extension to search"},
            "max_results": {"type": "integer", "description": "Maximum number of file matches", "default": 15}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "launch_approved_application": {
        "description": "Launch an approved desktop application from the whitelist without arbitrary shell execution.",
        "category": "system",
        "parameters": {
            "app_name": {"type": "string", "description": "Application name: notepad, calculator, paint, explorer, taskmgr, edge, chrome, code"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator"]
    },
    "close_approved_application": {
        "description": "Close running instances of an approved Windows application safely from the whitelist.",
        "category": "system",
        "parameters": {
            "app_name": {"type": "string", "description": "Application to close: notepad, calculator, paint, taskmgr, edge, chrome, code"},
            "force": {"type": "boolean", "description": "Force terminate if not responding", "default": False}
        },
        "allowed_roles": ["admin", "security_analyst", "operator"]
    },
    "open_website_or_search": {
        "description": "Open an approved website URL or initiate a web search in the user's default browser.",
        "category": "personal_assistant",
        "parameters": {
            "query_or_url": {"type": "string", "description": "Website URL (e.g. github.com) or search phrase"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "search_or_play_youtube": {
        "description": "Search for or play music and videos on YouTube safely in the default browser.",
        "category": "personal_assistant",
        "parameters": {
            "query": {"type": "string", "description": "Song title, artist, or video query"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "search_authorized_files": {
        "description": "Search for files and folders safely within user-authorized directories (workspace, Documents, Downloads, Desktop).",
        "category": "personal_assistant",
        "parameters": {
            "query": {"type": "string", "description": "Filename, folder name, or file extension to search"},
            "scope": {"type": "string", "description": "Scope: workspace, documents, downloads, desktop, or all", "default": "all"},
            "max_results": {"type": "integer", "description": "Maximum number of matches", "default": 20}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "open_authorized_file_or_folder": {
        "description": "Open an authorized file or folder in Windows File Explorer or default viewer.",
        "category": "personal_assistant",
        "parameters": {
            "filepath": {"type": "string", "description": "File or folder path"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "organize_authorized_files": {
        "description": "Organize, move, rename, or create folders within user-authorized directories with confirmation.",
        "category": "personal_assistant",
        "parameters": {
            "operation": {"type": "string", "description": "move, rename, create_folder"},
            "source_path": {"type": "string", "description": "Source path"},
            "target_path": {"type": "string", "description": "Destination path or new folder path", "default": ""},
            "new_name": {"type": "string", "description": "New name if renaming", "default": ""}
        },
        "allowed_roles": ["admin", "security_analyst", "operator"]
    },
    "prepare_whatsapp_message": {
        "description": "Prepare and verify WhatsApp message automation with mandatory confirmation before sending.",
        "category": "sensitive_action",
        "parameters": {
            "recipient": {"type": "string", "description": "Phone number with country code (e.g. +91...) or contact name"},
            "message": {"type": "string", "description": "Message text to send"},
            "attachment_path": {"type": "string", "description": "Optional file attachment path", "default": ""}
        },
        "allowed_roles": ["admin", "security_analyst", "operator"]
    },
    "get_windows_system_status": {
        "description": "Read approved Windows system status including CPU, memory, disk, battery, OS version, uptime, and network adapters.",
        "category": "system",
        "parameters": {},
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "open_windows_settings": {
        "description": "Open approved Windows Settings pages safely using ms-settings URIs.",
        "category": "system",
        "parameters": {
            "setting_page": {"type": "string", "description": "network, wifi, update, privacy, firewall, display, sound, battery, storage, apps", "default": "settings"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "analyze_suspicious_processes": {
        "description": "Inspect active Windows processes for anomalous CPU/RAM, unverified paths, and non-standard sockets.",
        "category": "cybersecurity",
        "parameters": {
            "top_n": {"type": "integer", "description": "Number of processes to inspect", "default": 15}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "prepare_firewall_rule_change": {
        "description": "Prepare approved host firewall configuration changes (block/allow port or rule) with mandatory confirmation.",
        "category": "sensitive_action",
        "parameters": {
            "action": {"type": "string", "description": "add_block_rule, add_allow_rule, delete_rule"},
            "rule_name": {"type": "string", "description": "Descriptive name of firewall rule"},
            "direction": {"type": "string", "description": "in or out", "default": "in"},
            "port": {"type": "integer", "description": "Port number (1-65535)", "default": 0},
            "protocol": {"type": "string", "description": "TCP or UDP", "default": "TCP"}
        },
        "allowed_roles": ["admin"]
    },
    "execute_multistep_task": {
        "description": "Execute a multi-step task sequentially and report verified results for each step.",
        "category": "personal_assistant",
        "parameters": {
            "task_description": {"type": "string", "description": "High-level goal description"},
            "steps": {"type": "array", "description": "Ordered list of tool call steps to execute"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator"]
    },
    "get_live_weather": {
        "description": "Fetch real-time weather and 4-day forecast for a city or coordinates via Open-Meteo.",
        "category": "live_intelligence",
        "parameters": {
            "city": {"type": "string", "description": "City or location name (e.g. Pune, Mumbai, Delhi, London)"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "search_cybersecurity_intelligence": {
        "description": "Query official CISA Known Exploited Vulnerabilities (KEV) Catalog and NIST/MITRE CVE advisories.",
        "category": "live_intelligence",
        "parameters": {
            "query_or_cve": {"type": "string", "description": "CVE identifier (e.g. CVE-2024-38077) or security topic"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "search_live_news_and_tech": {
        "description": "Fetch live news, AI model releases, technology announcements, and current developments.",
        "category": "live_intelligence",
        "parameters": {
            "query": {"type": "string", "description": "Topic or search query (e.g. 'latest AI news', 'India news')"},
            "freshness": {"type": "string", "description": "today, week, or month", "default": "week"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "perform_live_web_research": {
        "description": "Execute multi-source live web research, compare independent sources, and provide verifiable citations.",
        "category": "live_intelligence",
        "parameters": {
            "query": {"type": "string", "description": "Subject or question to research online"},
            "freshness": {"type": "string", "description": "today, week, or month", "default": "week"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "check_windows_software_updates": {
        "description": "Check official Microsoft Windows and application release updates, Patch Tuesday bulletins, and compare with locally installed OS version.",
        "category": "live_intelligence",
        "parameters": {
            "software_name": {"type": "string", "description": "windows or application name", "default": "windows"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "re_lab_list_samples": {
        "description": "List all analyzed files, binaries, and code payloads in the Reverse Engineering Lab with hashes, verdicts, and severity.",
        "category": "cybersecurity",
        "parameters": {},
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "re_lab_get_analysis": {
        "description": "Retrieve comprehensive reverse engineering telemetry, indicators, strings, and AMOJA AI forensic briefing for a sample.",
        "category": "cybersecurity",
        "parameters": {
            "sample_id_or_hash": {"type": "string", "description": "Analysis ID (e.g. re-analysis-001) or SHA-256 hash"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "rea_get_status": {
        "description": "Check real-time operational health of REA (Reverse Engineer Anything) v6.7.0, Node.js version, and configured providers.",
        "category": "cybersecurity",
        "parameters": {},
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "rea_inspect_target": {
        "description": "Execute static reverse-engineering and code analysis on an authorized application (e.g. 'desktop' Electron app), database, or artifact using REA without executing code on the host.",
        "category": "cybersecurity",
        "parameters": {
            "target_path": {"type": "string", "description": "Authorized target (e.g. 'desktop', 'frontend/src', 'backend/data/agentshield.db', or quarantined vault file)", "default": "desktop"},
            "workflow": {"type": "string", "description": "Workflow: auto, analyze-javascript-application, inspect-sqlite-database, inspect-artifact", "default": "auto"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator"]
    },
    "rea_generate_report": {
        "description": "Generate an evidence-based forensic investigation report and audit dossier for an analyzed target or sample.",
        "category": "cybersecurity",
        "parameters": {
            "analysis_id": {"type": "string", "description": "Investigation ID or SHA-256 hash of the analyzed target"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "browser_get_active_tab": {
        "description": "Inspect the currently active Google Chrome browser tab, including URL, page title, and connection status.",
        "category": "browser_agent",
        "parameters": {},
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "browser_read_page_content": {
        "description": "Safely read and extract sanitized readable text from the current active tab in Google Chrome.",
        "category": "browser_agent",
        "parameters": {
            "max_length": {"type": "integer", "description": "Maximum characters to extract", "default": 8000}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "browser_summarize_active_tab": {
        "description": "Extract and produce a concise, structured summary of the webpage currently active in Google Chrome.",
        "category": "browser_agent",
        "parameters": {},
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "browser_navigate": {
        "description": "Navigate the active Chrome tab to an approved target URL or perform a web search.",
        "category": "browser_agent",
        "parameters": {
            "target_url": {"type": "string", "description": "Target website URL or search query"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator"]
    },
    "browser_capture_screenshot": {
        "description": "Request a visual capture of the active Chrome viewport. Requires human-in-the-loop approval before capture.",
        "category": "sensitive_action",
        "parameters": {},
        "allowed_roles": ["admin", "security_analyst", "operator"]
    },
    "browser_close_tab": {
        "description": "Close the currently active Chrome tab. Requires human operator approval.",
        "category": "sensitive_action",
        "parameters": {},
        "allowed_roles": ["admin", "operator"]
    },
    "gmail_get_status": {
        "description": "Check Google Gmail integration status, connected account address, and unread/threat metrics.",
        "category": "gmail_agent",
        "parameters": {},
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "gmail_list_inbox": {
        "description": "Retrieve recent emails from the connected Gmail inbox with filtering for unread messages.",
        "category": "gmail_agent",
        "parameters": {
            "unread_only": {"type": "boolean", "description": "Only return unread emails", "default": False},
            "limit": {"type": "integer", "description": "Maximum number of emails to retrieve", "default": 10}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "gmail_read_email": {
        "description": "Read and inspect a specific email by ID, including sender, subject, DLP-sanitized body, and threat assessment.",
        "category": "gmail_agent",
        "parameters": {
            "email_id": {"type": "string", "description": "Unique identifier of the email message"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "gmail_summarize_emails": {
        "description": "Generate an AI executive summary and action items from unread or recent Gmail inbox messages.",
        "category": "gmail_agent",
        "parameters": {
            "max_emails": {"type": "integer", "description": "Number of recent emails to include in synthesis", "default": 5}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "gmail_search_emails": {
        "description": "Search connected Gmail account messages by keyword query, sender, subject, or invoice presence.",
        "category": "gmail_agent",
        "parameters": {
            "query": {"type": "string", "description": "Search term across sender, subject, or content", "default": ""},
            "sender": {"type": "string", "description": "Filter by sender email or name", "default": ""},
            "has_invoice": {"type": "boolean", "description": "Filter for emails with invoices or payment requests", "default": False}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "gmail_detect_phishing": {
        "description": "Scan Gmail inbox for suspicious emails, phishing links, spoofed senders, and high-risk attachments.",
        "category": "gmail_agent",
        "parameters": {
            "min_risk": {"type": "integer", "description": "Minimum phishing risk score threshold (0-100)", "default": 40}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "gmail_draft_reply": {
        "description": "Compose and save a draft reply to an email safely in Gmail without sending it.",
        "category": "gmail_agent",
        "parameters": {
            "recipient": {"type": "string", "description": "Recipient email address"},
            "subject": {"type": "string", "description": "Email subject line"},
            "body": {"type": "string", "description": "Draft response body content"},
            "thread_id": {"type": "string", "description": "Optional Gmail thread ID to link the draft", "default": ""}
        },
        "allowed_roles": ["admin", "security_analyst", "operator"]
    },
    "gmail_send_email": {
        "description": "Transmit an outbound email to a recipient. Mandatory Human-in-the-Loop authorization required before dispatch.",
        "category": "sensitive_action",
        "parameters": {
            "recipient": {"type": "string", "description": "Destination email address"},
            "subject": {"type": "string", "description": "Email subject"},
            "body": {"type": "string", "description": "Email message content"},
            "thread_id": {"type": "string", "description": "Optional thread ID", "default": ""}
        },
        "allowed_roles": ["admin", "operator"]
    },
    "file_explorer_search_files": {
        "description": "Search files in authorized folders with filters for filename, extension, size, and modification date.",
        "category": "file_explorer",
        "parameters": {
            "query": {"type": "string", "description": "Search keyword matching filenames", "default": ""},
            "extension": {"type": "string", "description": "File extension filter (e.g. .pdf, .docx, .csv, .txt)", "default": ""},
            "min_size_bytes": {"type": "integer", "description": "Minimum file size in bytes", "default": 0},
            "max_size_bytes": {"type": "integer", "description": "Maximum file size in bytes", "default": 0},
            "folder_id": {"type": "string", "description": "Optional specific permitted folder ID to search in", "default": ""},
            "limit": {"type": "integer", "description": "Maximum number of files to return (1-50)", "default": 20}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor", "user"]
    },
    "file_explorer_read_document": {
        "description": "Read and safely extract text from an authorized document (TXT, CSV, PDF, DOCX, XLSX). Zero-Trust path validation and size limits enforced.",
        "category": "file_explorer",
        "parameters": {
            "file_path": {"type": "string", "description": "Path to document within an authorized folder"},
            "max_chars": {"type": "integer", "description": "Maximum characters to extract", "default": 20000}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor", "user"]
    },
    "file_explorer_summarize_document": {
        "description": "Extract document text, redact sensitive secrets using DLP, and generate an AI executive summary with action items.",
        "category": "file_explorer",
        "parameters": {
            "file_path": {"type": "string", "description": "Path to target document inside an authorized folder"},
            "max_chars": {"type": "integer", "description": "Maximum characters to process", "default": 50000}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor", "user"]
    },
    "file_explorer_find_duplicates": {
        "description": "Find duplicate files in authorized folders using size grouping and SHA-256 hash collision matching. Strictly read-only; no files are modified or deleted.",
        "category": "file_explorer",
        "parameters": {
            "folder_id": {"type": "string", "description": "Optional specific permitted folder ID to scan", "default": ""},
            "min_size_bytes": {"type": "integer", "description": "Minimum file size in bytes to check for duplicates", "default": 1}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor", "user"]
    },
    "file_explorer_scan_file_security": {
        "description": "Inspect a file for security threats: computes SHA-256 and Shannon entropy, detects masquerading and double extensions, and reports YARA / ClamAV availability.",
        "category": "file_explorer",
        "parameters": {
            "file_path": {"type": "string", "description": "Path to file inside an authorized folder"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor", "user"]
    },
    "file_explorer_organize_folder": {
        "description": "Analyze folder contents and generate a structured categorization plan (Documents, Spreadsheets, Media, Archives, Code) without moving or deleting any files automatically. Creates an approval request for operator review if execution is desired.",
        "category": "file_explorer",
        "parameters": {
            "folder_path": {"type": "string", "description": "Path to folder inside an authorized directory", "default": ""},
            "folder_id": {"type": "string", "description": "Optional specific permitted folder ID", "default": ""},
            "create_approval_request": {"type": "boolean", "description": "Whether to generate an official approval ticket for the reorganization plan", "default": False}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor", "user"]
    },
    "file_explorer_manage_folder_permission": {
        "description": "List permitted folders, request new folder authorization, or revoke existing authorization. Permission modifications require explicit user confirmation.",
        "category": "file_explorer",
        "parameters": {
            "action": {"type": "string", "description": "Action to perform: 'list', 'authorize', or 'revoke'", "default": "list"},
            "folder_path": {"type": "string", "description": "Folder path to authorize (required if action='authorize')", "default": ""},
            "display_name": {"type": "string", "description": "Display name for folder (optional)", "default": ""},
            "access_scope": {"type": "string", "description": "Access scope: 'read_only' or 'read_write'", "default": "read_only"},
            "folder_id": {"type": "string", "description": "Folder ID to revoke (required if action='revoke')", "default": ""},
            "confirmed": {"type": "boolean", "description": "Explicit confirmation for authorization or revocation", "default": False}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor", "user"]
    },
    "orchestrator_create_task": {
        "description": "Create and execute an intelligent multi-agent task coordinated by AMOJA AI across specialized agents (Windows Laptop, Chrome Browser, Gmail, File Explorer, Cybersecurity, Network Intelligence, System Monitoring). Automatically resolves dependencies and pauses on sensitive actions for approval.",
        "category": "orchestration",
        "parameters": {
            "objective": {"type": "string", "description": "High-level goal or task description in natural language", "default": ""},
            "auto_execute": {"type": "boolean", "description": "Whether to begin step execution immediately", "default": True}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor", "user"]
    },
    "orchestrator_list_agents": {
        "description": "List all specialized agents in the AMOJA AI orchestrator registry, their health status, capabilities, and permissions.",
        "category": "orchestration",
        "parameters": {},
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor", "user"]
    },
    "calendar_get_schedule": {
        "description": "Retrieve user calendar events for today, weekly, or monthly schedule across authorized Google or Outlook accounts.",
        "category": "productivity",
        "parameters": {
            "view": {"type": "string", "description": "Schedule range: 'today', 'week', or 'month'", "default": "today"},
            "query": {"type": "string", "description": "Optional keyword search filter", "default": ""},
            "timezone": {"type": "string", "description": "Timezone identifier", "default": "Asia/Kolkata"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor", "user"]
    },
    "calendar_create_event": {
        "description": "Schedule a new calendar event. Requires explicit user confirmation and checks scheduling conflicts.",
        "category": "sensitive_action",
        "parameters": {
            "title": {"type": "string", "description": "Event title"},
            "start_time": {"type": "string", "description": "ISO start datetime"},
            "end_time": {"type": "string", "description": "ISO end datetime"},
            "confirmed": {"type": "boolean", "description": "Explicit user confirmation", "default": False}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "user"]
    },
    "reminder_create_smart": {
        "description": "Create a persistent timezone-aware and optionally recurring smart reminder with duplicate prevention.",
        "category": "productivity",
        "parameters": {
            "title": {"type": "string", "description": "Reminder title"},
            "due_time": {"type": "string", "description": "Due time string (e.g. '7 PM', 'Tomorrow', ISO timestamp)", "default": "Soon"},
            "recurrence_rule": {"type": "string", "description": "NONE, DAILY, WEEKLY, MONTHLY", "default": "NONE"},
            "timezone": {"type": "string", "description": "Timezone name", "default": "Asia/Kolkata"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor", "user"]
    },
    "task_daily_summary": {
        "description": "Retrieve daily summary of pending, critical, high, and overdue personal tasks.",
        "category": "productivity",
        "parameters": {},
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor", "user"]
    },
    "email_summarize_unread": {
        "description": "Summarize and categorize unread emails from authorized Gmail accounts.",
        "category": "productivity",
        "parameters": {
            "limit": {"type": "integer", "description": "Max unread emails to review", "default": 10}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor", "user"]
    },
    "workflow_run_automation": {
        "description": "Execute a reusable productivity automation workflow (DAILY_MORNING_BRIEFING, MEETING_PREP, FOLLOW_UP_WORKFLOW) with explicit consent.",
        "category": "productivity",
        "parameters": {
            "workflow_type": {"type": "string", "description": "DAILY_MORNING_BRIEFING, MEETING_PREP, or FOLLOW_UP_WORKFLOW"},
            "user_consent": {"type": "boolean", "description": "Explicit user consent", "default": False}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "user"]
    },
    "knowledge_search": {
        "description": "Search the user's authorized Knowledge Base using Hybrid RAG (vector semantic similarity + keyword matching) with strict per-user isolation and source citations.",
        "category": "knowledge",
        "parameters": {
            "query": {"type": "string", "description": "Search query or question"},
            "mode": {"type": "string", "description": "hybrid, semantic, or keyword", "default": "hybrid"},
            "top_k": {"type": "integer", "description": "Number of chunks to retrieve", "default": 5}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor", "user"]
    },
    "knowledge_add_document": {
        "description": "Ingest and index an authorized document (PDF, DOCX, TXT, MD, CSV, XLSX) or research text into the Knowledge Base with DLP redaction and prompt-injection filtering.",
        "category": "knowledge",
        "parameters": {
            "title": {"type": "string", "description": "Document title", "default": ""},
            "source_type": {"type": "string", "description": "FILE, NOTE, WEB_ARTICLE, or TEXT", "default": "TEXT"},
            "source_path": {"type": "string", "description": "Authorized file path (if source_type='FILE')", "default": ""},
            "raw_content": {"type": "string", "description": "Text content (if source_type!='FILE')", "default": ""},
            "collection_name": {"type": "string", "description": "Collection name", "default": "General"},
            "tags": {"type": "array", "description": "List of tags", "default": []}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "user"]
    },
    "knowledge_remove_document": {
        "description": "Remove an indexed document from the Knowledge Base and permanently delete its vector chunks.",
        "category": "knowledge",
        "parameters": {
            "doc_id": {"type": "string", "description": "Document ID to remove"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "user"]
    },
    "knowledge_summarize_document": {
        "description": "Summarize an indexed Knowledge Base document with section references and citations.",
        "category": "knowledge",
        "parameters": {
            "doc_id": {"type": "string", "description": "Indexed document ID"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor", "user"]
    },
    "knowledge_compare_documents": {
        "description": "Compare two authorized Knowledge Base documents side by side, highlighting shared concepts and distinct differences.",
        "category": "knowledge",
        "parameters": {
            "doc_id_1": {"type": "string", "description": "First document ID"},
            "doc_id_2": {"type": "string", "description": "Second document ID"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor", "user"]
    },
    "knowledge_create_note": {
        "description": "Create or edit an intelligent study/research note with overwrite confirmation protection and DLP sanitization.",
        "category": "knowledge",
        "parameters": {
            "title": {"type": "string", "description": "Note title"},
            "content": {"type": "string", "description": "Note body content"},
            "tags": {"type": "array", "description": "Tags list", "default": []},
            "note_id": {"type": "integer", "description": "Optional existing note ID to edit"},
            "overwrite_confirmed": {"type": "boolean", "description": "Confirm overwriting existing note", "default": False}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "user"]
    },
    "knowledge_search_notes": {
        "description": "Search the user's saved research and study notes.",
        "category": "knowledge",
        "parameters": {
            "query": {"type": "string", "description": "Search keyword", "default": ""}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor", "user"]
    },
    "learning_create_study_plan": {
        "description": "Create an adaptive multi-day study plan with scheduled spaced-revision sessions.",
        "category": "learning",
        "parameters": {
            "topic": {"type": "string", "description": "Subject or topic to study"},
            "duration_days": {"type": "integer", "description": "Number of days (1-30)", "default": 7},
            "goal": {"type": "string", "description": "Learning objective", "default": "Master core concepts"},
            "doc_id": {"type": "string", "description": "Optional KB document ID to base schedule on", "default": ""}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor", "user"]
    },
    "learning_generate_quiz": {
        "description": "Generate MCQs, short-answer, or long-answer quiz questions from Knowledge Base documents or a topic.",
        "category": "learning",
        "parameters": {
            "topic": {"type": "string", "description": "Quiz topic", "default": "Knowledge Assessment"},
            "doc_id": {"type": "string", "description": "Optional KB document ID", "default": ""},
            "question_type": {"type": "string", "description": "mcq, short, or long", "default": "mcq"},
            "count": {"type": "integer", "description": "Number of questions (1-30)", "default": 5}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor", "user"]
    },
    "learning_generate_flashcards": {
        "description": "Generate question-answer flashcards with SM-2 spaced-repetition tracking.",
        "category": "learning",
        "parameters": {
            "topic": {"type": "string", "description": "Topic for flashcards", "default": "Concept Review"},
            "doc_id": {"type": "string", "description": "Optional KB document ID", "default": ""},
            "count": {"type": "integer", "description": "Number of flashcards", "default": 5}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor", "user"]
    },
    "learning_track_progress": {
        "description": "Retrieve learning progress analytics including completed/pending topics, quiz scores, and topics needing revision.",
        "category": "learning",
        "parameters": {},
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor", "user"]
    },
    "personalization_manage": {
        "description": "View or update user personalization settings (preferred language, response style, AI provider/model, quiet hours, enabled agents, goals, or master disable).",
        "category": "autonomous",
        "parameters": {
            "action": {"type": "string", "description": "get, update, or reset", "default": "get"},
            "updates": {"type": "object", "description": "Preference fields to update", "default": {}}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "user"]
    },
    "autonomous_create_task": {
        "description": "Create and optionally schedule a long-running autonomous task assigned to a verified agent with explicit user consent.",
        "category": "autonomous",
        "parameters": {
            "objective": {"type": "string", "description": "User objective"},
            "selected_agent_id": {"type": "string", "description": "Verified agent ID", "default": "agent-windows-laptop"},
            "schedule_interval_minutes": {"type": "integer", "description": "Optional interval in minutes", "default": 0},
            "user_consent": {"type": "boolean", "description": "Explicit user activation consent", "default": False}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "user"]
    },
    "autonomous_manage_task": {
        "description": "Manage lifecycle of autonomous tasks or pause/resume background automations.",
        "category": "autonomous",
        "parameters": {
            "action": {"type": "string", "description": "list, pause, resume, cancel, or pause_all", "default": "list"},
            "task_id": {"type": "string", "description": "Target task ID", "default": ""}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "user"]
    },
    "proactive_monitor_manage": {
        "description": "Configure opt-in proactive intelligence monitoring rules (SECURITY_ADVISORY, OVERDUE_TASK, APPROACHING_MEETING, SOFTWARE_UPDATE, SERVICE_HEALTH, FOLLOW_UP_DUE) with explicit consent.",
        "category": "autonomous",
        "parameters": {
            "category": {"type": "string", "description": "Monitoring category", "default": "SECURITY_ADVISORY"},
            "title": {"type": "string", "description": "Human-readable monitor label", "default": "Security Advisory Monitor"},
            "frequency_minutes": {"type": "integer", "description": "Check frequency in minutes", "default": 30},
            "user_consent": {"type": "boolean", "description": "Explicit activation consent", "default": False}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "user"]
    },
    "workflow_builder_manage": {
        "description": "Create or run an autonomous multi-step workflow template (DAILY_SECURITY_BRIEFING, PROJECT_FOLLOW_UP, LAPTOP_SECURITY_REPORT) with explicit user consent.",
        "category": "autonomous",
        "parameters": {
            "template_key": {"type": "string", "description": "Template key or CUSTOM", "default": "DAILY_SECURITY_BRIEFING"},
            "name": {"type": "string", "description": "Workflow name", "default": "Daily Security Briefing"},
            "user_consent": {"type": "boolean", "description": "Explicit activation consent", "default": False}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "user"]
    },
    "multi_agent_security_report": {
        "description": "Collaborate across Windows Endpoint, Network Intelligence, and Cybersecurity Analysis agents to produce an audited device security report.",
        "category": "autonomous",
        "parameters": {
            "target_label": {"type": "string", "description": "Target device label", "default": "Local Windows Laptop"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator"]
    },
    "defense_posture_scan": {
        "description": "Run unified Stage 16 Defense Center telemetry scan (process, network, firewall, file scans, auth events) on an authorized device with explainable risk scoring.",
        "category": "defense",
        "parameters": {
            "device_id": {"type": "string", "description": "Optional enrolled authorized device ID", "default": ""}
        },
        "allowed_roles": ["admin", "security_analyst", "operator"]
    },
    "defense_investigate_threats": {
        "description": "Retrieve correlated multi-signal security threat cases and forensic evidence chains from the Defense Center.",
        "category": "defense",
        "parameters": {
            "device_id": {"type": "string", "description": "Optional device ID filter", "default": ""}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "defense_stage_mitigation": {
        "description": "Stage a defensive mitigation (STAGE_PROCESS_TERMINATE, STAGE_FILE_QUARANTINE, STAGE_FIREWALL_RULE, STAGE_DEVICE_ISOLATION, STAGE_AGENT_CONTAINMENT) into the Human-in-the-Loop approvals queue without executing automatically.",
        "category": "defense",
        "parameters": {
            "action_type": {"type": "string", "description": "Mitigation action type"},
            "target": {"type": "string", "description": "Target PID, path, port, or agent ID"},
            "reason": {"type": "string", "description": "Justification for operator review", "default": "Threat mitigation staged by analyst"},
            "correlation_id": {"type": "string", "description": "Optional correlated case ID", "default": ""}
        },
        "allowed_roles": ["admin", "security_analyst", "operator"]
    },
    "defense_explain_risk": {
        "description": "Explain weighted risk factors and evidence confidence for a correlated threat case or enrolled endpoint.",
        "category": "defense",
        "parameters": {
            "correlation_id": {"type": "string", "description": "Optional correlation ID", "default": ""},
            "device_id": {"type": "string", "description": "Optional device ID", "default": ""}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "security_get_alerts": {
        "description": "Retrieve active endpoint, firewall, and correlated Defense Center security alerts.",
        "category": "defense",
        "parameters": {
            "device_id": {"type": "string", "description": "Optional enrolled device ID", "default": ""}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "security_analyze_process": {
        "description": "Analyze process behavior, path, parent-child chain, hashes, and socket activity with explainable risk rationale.",
        "category": "defense",
        "parameters": {
            "device_id": {"type": "string", "description": "Enrolled device ID", "default": ""},
            "pid": {"type": "integer", "description": "Optional process PID", "default": 0}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "security_analyze_connection": {
        "description": "Analyze outbound/listening network connections against threat indicators and port heuristics.",
        "category": "defense",
        "parameters": {
            "device_id": {"type": "string", "description": "Enrolled device ID", "default": ""},
            "remote_ip": {"type": "string", "description": "Optional IP filter", "default": ""}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "security_correlate_events": {
        "description": "Correlate process, network, file, and system telemetry events into multi-signal threat cases with confidence and evidence references.",
        "category": "defense",
        "parameters": {
            "device_id": {"type": "string", "description": "Enrolled device ID", "default": ""}
        },
        "allowed_roles": ["admin", "security_analyst", "operator"]
    },
    "security_generate_incident_report": {
        "description": "Generate an explainable SOC incident summary detailing what happened, why it is suspicious, evidence, severity, and next steps.",
        "category": "defense",
        "parameters": {
            "incident_id": {"type": "integer", "description": "Incident ID", "default": 0}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "security_recommend_remediation": {
        "description": "Generate controlled non-destructive remediation recommendations with expected impact.",
        "category": "defense",
        "parameters": {
            "device_id": {"type": "string", "description": "Enrolled device ID", "default": ""}
        },
        "allowed_roles": ["admin", "security_analyst", "operator"]
    },
    "security_request_defensive_action": {
        "description": "Stage a defensive action requiring explicit human approval and policy revalidation prior to execution.",
        "category": "defense",
        "parameters": {
            "action_type": {"type": "string", "description": "Defensive action type"},
            "target": {"type": "string", "description": "Target PID, indicator, file path, or device ID"},
            "reason": {"type": "string", "description": "Justification for operator review", "default": "AMOJA AI analyst escalation"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator"]
    },
    "security_behavioral_baseline_status": {
        "description": "Inspect or initialize Stage 17 behavioral baseline metrics (normal processes, ports, IPs, firewall baseline, sample count) for an authorized device.",
        "category": "defense",
        "parameters": {
            "device_id": {"type": "string", "description": "Optional enrolled authorized device ID", "default": ""},
            "rebuild": {"type": "boolean", "description": "If true, learn/update baseline from healthy authorized telemetry", "default": False}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "security_detect_behavioral_anomalies": {
        "description": "Detect explainable multi-domain behavioral anomalies relative to baseline with false-positive attenuation and strict Observed vs Heuristic vs AI separation.",
        "category": "defense",
        "parameters": {
            "device_id": {"type": "string", "description": "Optional enrolled device ID", "default": ""}
        },
        "allowed_roles": ["admin", "security_analyst", "operator"]
    },
    "security_correlate_attack_chains": {
        "description": "Correlate behavioral anomalies across domains into multi-stage attack chains with evidence-backed MITRE ATT&CK tactic and technique mappings.",
        "category": "defense",
        "parameters": {
            "device_id": {"type": "string", "description": "Optional enrolled device ID", "default": ""}
        },
        "allowed_roles": ["admin", "security_analyst", "operator"]
    },
    "security_investigate_incident": {
        "description": "Retrieve comprehensive Stage 17 incident investigation dossier including timeline, entity relationships, MITRE mappings, and remediation recommendations.",
        "category": "defense",
        "parameters": {
            "incident_id": {"type": "integer", "description": "Optional incident ID (defaults to latest incident)", "default": 0}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "security_trigger_safe_ir_playbook": {
        "description": "Inspect IR playbooks or trigger safe triage steps while staging any sensitive containment actions behind explicit human operator approval.",
        "category": "defense",
        "parameters": {
            "playbook_id": {"type": "integer", "description": "Playbook ID to run (0 lists configured playbooks & executions)", "default": 0},
            "device_id": {"type": "string", "description": "Optional target device ID", "default": ""},
            "incident_id": {"type": "integer", "description": "Optional incident ID", "default": 0},
            "target_indicator": {"type": "string", "description": "Optional target indicator", "default": ""}
        },
        "allowed_roles": ["admin", "security_analyst", "operator"]
    },
    "network_intel_lookup_ip": {
        "description": "Inspect authentic reputation intelligence, threat score, ASN, and geographic attribution for an IP or domain with zero fabrication.",
        "category": "defense",
        "parameters": {
            "indicator": {"type": "string", "description": "IP address or domain name to inspect"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "network_analyze_traffic_anomalies": {
        "description": "Detect network beaconing regularity, connection rate bursts, and unexpected port anomalies across authorized endpoint flows.",
        "category": "defense",
        "parameters": {
            "device_id": {"type": "string", "description": "Optional device ID filter", "default": ""}
        },
        "allowed_roles": ["admin", "security_analyst", "operator"]
    },
    "network_trace_attack_path": {
        "description": "Reconstruct multi-hop lateral movement pivot paths and external C2 egress trajectories across the network.",
        "category": "defense",
        "parameters": {
            "device_id": {"type": "string", "description": "Optional target device ID", "default": ""}
        },
        "allowed_roles": ["admin", "security_analyst", "operator"]
    },
    "network_investigate_dns_behavior": {
        "description": "Analyze DNS query volume, Shannon entropy outliers, and Domain Generation Algorithm (DGA) anomalous requests.",
        "category": "defense",
        "parameters": {
            "device_id": {"type": "string", "description": "Optional device ID filter", "default": ""}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "network_stage_traffic_mitigation": {
        "description": "Stage a network defensive mitigation (BLOCK_MALICIOUS_INDICATOR or STAGE_FIREWALL_RULE) into the operator approvals queue without auto-executing.",
        "category": "defense",
        "parameters": {
            "target": {"type": "string", "description": "Target IP, domain, or port"},
            "action_type": {"type": "string", "description": "BLOCK_MALICIOUS_INDICATOR or STAGE_FIREWALL_RULE", "default": "BLOCK_MALICIOUS_INDICATOR"},
            "reason": {"type": "string", "description": "Justification for operator approval", "default": "AMOJA AI Network Analyst escalation"},
            "device_id": {"type": "string", "description": "Optional enrolled device ID", "default": ""}
        },
        "allowed_roles": ["admin", "security_analyst", "operator"]
    },
    # Stage 19: Multi-Device Management & Secure Remote Access
    "device_fleet_inventory": {
        "description": "Query multi-device fleet inventory, online/offline counts, posture scores, and group filters.",
        "category": "device_management",
        "parameters": {
            "group": {"type": "string", "description": "Optional device group filter (e.g. Engineering, Finance, Servers)", "default": ""},
            "compliance_status": {"type": "string", "description": "Filter by COMPLIANT, WARNING, or NON_COMPLIANT", "default": ""},
            "search": {"type": "string", "description": "Search keyword for device name, hostname, or IP", "default": ""}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "device_evaluate_zero_trust_posture": {
        "description": "Evaluate an enrolled Windows endpoint's security posture score (0-100) and verify Zero Trust access to a target resource.",
        "category": "device_management",
        "parameters": {
            "device_id": {"type": "string", "description": "Target device ID (e.g. dev-win11-01)"},
            "resource_name": {"type": "string", "description": "Resource to evaluate access for (e.g. prod-k8s-cluster, internal-git-repos)", "default": "internal-git-repos"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "device_stage_remote_command": {
        "description": "Stage a whitelisted remote diagnostic or triage task on an endpoint (RUN_DIAGNOSTIC_TRIAGE, GATHER_SYSTEM_LOGS, FLUSH_DNS_CACHE, RESTART_SECURITY_AGENT, AUDIT_NETWORK_ADAPTERS).",
        "category": "device_management",
        "parameters": {
            "device_id": {"type": "string", "description": "Target device ID"},
            "command_type": {"type": "string", "description": "Whitelisted command type", "default": "RUN_DIAGNOSTIC_TRIAGE"},
            "parameters": {"type": "object", "description": "Optional command parameters", "default": {}}
        },
        "allowed_roles": ["admin", "security_analyst", "operator"]
    },
    "device_correlate_cross_device_threats": {
        "description": "Analyze cross-device threat campaigns across the fleet (shared malware hashes, coordinated C2 beaconing, multi-hop pivots).",
        "category": "device_management",
        "parameters": {
            "status": {"type": "string", "description": "Filter by OPEN or RESOLVED", "default": "OPEN"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "device_execute_lifecycle_action": {
        "description": "Execute a controlled lifecycle action on an endpoint: PAUSE, RESUME, DISCONNECT, REVOKE, or issue a RE-ENROLL challenge.",
        "category": "device_management",
        "parameters": {
            "device_id": {"type": "string", "description": "Target device ID"},
            "action": {"type": "string", "description": "Action: PAUSE, RESUME, DISCONNECT, REVOKE, or RE-ENROLL"},
            "reason": {"type": "string", "description": "Operator justification", "default": "Operator initiated lifecycle change"}
        },
        "allowed_roles": ["admin", "operator"]
    },
    "redteam_check_tool_status": {
        "description": "Inspect installed Red Team tools (Subfinder, Amass, DNSRecon, HTTPX, Nmap, Nuclei, SpiderFoot, Testssl, WhatWeb) and safe fallback readiness.",
        "category": "redteam_assessment",
        "parameters": {},
        "allowed_roles": ["admin", "security_analyst", "operator"]
    },
    "redteam_create_assessment": {
        "description": "Create an authorized Red Team reconnaissance and vulnerability assessment plan for a target within an approved scope.",
        "category": "redteam_assessment",
        "parameters": {
            "target": {"type": "string", "description": "Authorized target domain, IP, or URL"},
            "scope_id": {"type": "string", "description": "Authorized scope ID"},
            "task_prompt": {"type": "string", "description": "Natural-language task description", "default": ""},
            "mode": {"type": "string", "description": "PASSIVE_ONLY, SERVICE_DISCOVERY, or FULL_ASSESSMENT", "default": "FULL_ASSESSMENT"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator"]
    },
    "redteam_get_scan_plan": {
        "description": "Retrieve the scan plan, selected tools, rate limits, and approval status for an assessment.",
        "category": "redteam_assessment",
        "parameters": {
            "assessment_id": {"type": "string", "description": "Assessment ID"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "redteam_start_approved_scan": {
        "description": "Start a planned Red Team assessment. Passive recon runs under scope; active stages strictly require prior human approval.",
        "category": "redteam_assessment",
        "parameters": {
            "assessment_id": {"type": "string", "description": "Assessment ID"},
            "passive_only": {"type": "boolean", "description": "Run passive reconnaissance only", "default": False}
        },
        "allowed_roles": ["admin", "security_analyst", "operator"]
    },
    "redteam_get_scan_progress": {
        "description": "Get live execution stage, progress percentage, active tools, discovered assets, and logs for an assessment.",
        "category": "redteam_assessment",
        "parameters": {
            "assessment_id": {"type": "string", "description": "Assessment ID"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "redteam_get_findings": {
        "description": "Retrieve normalized, deduplicated findings and severity distribution for an assessment.",
        "category": "redteam_assessment",
        "parameters": {
            "assessment_id": {"type": "string", "description": "Assessment ID"},
            "severity": {"type": "string", "description": "Optional severity filter", "default": ""}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "redteam_generate_report": {
        "description": "Generate an executive & technical Red Team assessment report with limitations and remediation steps.",
        "category": "redteam_assessment",
        "parameters": {
            "assessment_id": {"type": "string", "description": "Assessment ID"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator", "auditor"]
    },
    "redteam_cancel_scan": {
        "description": "Cancel a running or planned Red Team assessment and record audit entry.",
        "category": "redteam_assessment",
        "parameters": {
            "assessment_id": {"type": "string", "description": "Assessment ID"}
        },
        "allowed_roles": ["admin", "security_analyst", "operator"]
    }
}

# --- Tool Execution Implementations ---

def execute_get_security_dashboard_metrics(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    agents_count = db.execute("SELECT COUNT(*) FROM agents").fetchone()[0]
    active_count = db.execute("SELECT COUNT(*) FROM agents WHERE status='ACTIVE'").fetchone()[0]
    events_count = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    blocked_count = db.execute("SELECT COUNT(*) FROM events WHERE decision='BLOCK'").fetchone()[0]
    pending_approvals = db.execute("SELECT COUNT(*) FROM approvals WHERE status='PENDING'").fetchone()[0]
    high_risk_count = db.execute("SELECT COUNT(*) FROM events WHERE risk_score >= 70").fetchone()[0]
    open_incidents = db.execute("SELECT COUNT(*) FROM incidents WHERE status != 'RESOLVED'").fetchone()[0]
    canary_trips = db.execute("SELECT COUNT(*) FROM canary_tokens WHERE triggered=1").fetchone()[0]
    shadow_ai_count = db.execute("SELECT COUNT(*) FROM shadow_ai_detections WHERE status='DETECTED'").fetchone()[0]
    
    avg_risk = db.execute("SELECT AVG(risk_score) FROM agents").fetchone()[0] or 15.0
    avg_trust = db.execute("SELECT AVG(trust_score) FROM agents").fetchone()[0] or 88.0

    return {
        "total_agents": agents_count,
        "active_agents": active_count,
        "suspended_or_quarantined": agents_count - active_count,
        "total_events_logged": events_count,
        "blocked_actions": blocked_count,
        "pending_human_approvals": pending_approvals,
        "high_risk_events": high_risk_count,
        "open_incidents": open_incidents,
        "triggered_canaries": canary_trips,
        "shadow_ai_processes": shadow_ai_count,
        "average_fleet_risk_score": round(float(avg_risk), 1),
        "average_fleet_trust_score": round(float(avg_trust), 1),
        "zero_trust_posture": "DEFAULT-DENY ZERO-TRUST ENFORCING",
        "system_status": "ONLINE & PROTECTED"
    }

def execute_list_agents(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    status_filter = params.get("status", "ALL").upper()
    min_risk = int(params.get("min_risk", 0))

    query = "SELECT id, name, model, purpose, status, risk_score, trust_score, permissions, tools, created_at FROM agents WHERE risk_score >= ?"
    args = [min_risk]

    if status_filter != "ALL":
        query += " AND status = ?"
        args.append(status_filter)

    query += " ORDER BY risk_score DESC"
    rows = db.execute(query, tuple(args)).fetchall()

    agents = []
    for r in rows:
        d = dict(r)
        d["permissions"] = json.loads(d["permissions"]) if isinstance(d["permissions"], str) else d["permissions"]
        d["tools"] = json.loads(d["tools"]) if isinstance(d["tools"], str) else d["tools"]
        agents.append(d)

    return {
        "count": len(agents),
        "agents": agents
    }

def execute_get_agent_details(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    agent_id = str(params.get("agent_id", "")).strip()
    if not agent_id:
        return {"error": "Missing agent_id"}

    # Search by ID or exact/fuzzy name match
    row = db.execute("SELECT * FROM agents WHERE id = ? OR LOWER(name) LIKE ?", (agent_id, f"%{agent_id.lower()}%")).fetchone()
    if not row:
        return {"error": f"Agent '{agent_id}' was not found in the inventory"}

    agent = dict(row)
    agent["permissions"] = json.loads(agent["permissions"]) if isinstance(agent["permissions"], str) else agent["permissions"]
    agent["baseline_permissions"] = json.loads(agent["baseline_permissions"]) if isinstance(agent["baseline_permissions"], str) else agent["baseline_permissions"]
    agent["tools"] = json.loads(agent["tools"]) if isinstance(agent["tools"], str) else agent["tools"]

    # Fetch recent events for this agent
    recent_events = db.execute("SELECT id, action, target, decision, risk_score, reason, created_at FROM events WHERE agent_id=? ORDER BY id DESC LIMIT 5", (agent["id"],)).fetchall()
    
    # Check for permission drift
    drift = detect_permission_drift(agent["baseline_permissions"], agent["permissions"])

    return {
        "agent": agent,
        "recent_events": [dict(e) for e in recent_events],
        "permission_drift": drift
    }

def execute_get_alerts_and_incidents(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    severity = params.get("severity", "ALL").upper()
    limit = int(params.get("limit", 10))

    inc_query = "SELECT id, incident_number, title, severity, status, agent_id, summary, root_cause, created_at FROM incidents WHERE 1=1"
    inc_args = []
    if severity != "ALL":
        inc_query += " AND severity = ?"
        inc_args.append(severity)
    inc_query += " ORDER BY id DESC LIMIT ?"
    inc_args.append(limit)

    incidents = [dict(r) for r in db.execute(inc_query, tuple(inc_args)).fetchall()]

    # Fetch critical / blocked events
    event_query = "SELECT id, agent_id, action, target, decision, risk_score, reason, created_at FROM events WHERE decision='BLOCK' OR risk_score >= 70 ORDER BY id DESC LIMIT ?"
    critical_events = [dict(r) for r in db.execute(event_query, (limit,)).fetchall()]

    return {
        "open_incidents": incidents,
        "blocked_and_critical_events": critical_events
    }

def execute_search_audit_logs(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    query_str = str(params.get("query", "")).strip()
    limit = int(params.get("limit", 15))

    if query_str:
        pattern = f"%{query_str}%"
        sql = """SELECT id, actor, action, resource, details_json, prev_hash, current_hash, timestamp 
                 FROM audit_log 
                 WHERE actor LIKE ? OR action LIKE ? OR resource LIKE ? OR details_json LIKE ?
                 ORDER BY id DESC LIMIT ?"""
        rows = db.execute(sql, (pattern, pattern, pattern, pattern, limit)).fetchall()
    else:
        sql = """SELECT id, actor, action, resource, details_json, prev_hash, current_hash, timestamp 
                 FROM audit_log ORDER BY id DESC LIMIT ?"""
        rows = db.execute(sql, (limit,)).fetchall()

    results = []
    for r in rows:
        d = dict(r)
        d["details"] = json.loads(d["details_json"]) if isinstance(d["details_json"], str) else d["details_json"]
        results.append(d)

    return {
        "status": "SUCCESS",
        "count": len(results),
        "query": query_str,
        "audit_entries": results
    }

def execute_get_incident_details(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    ident = str(params.get("incident_identifier", "")).strip()
    if not ident:
        return {"error": "Missing incident_identifier"}

    row = None
    if ident.isdigit():
        row = db.execute("SELECT * FROM incidents WHERE id=?", (int(ident),)).fetchone()
    if not row:
        row = db.execute("SELECT * FROM incidents WHERE incident_number=? OR incident_number LIKE ?", (ident, f"%{ident}%")).fetchone()

    if not row:
        return {"error": f"Incident '{ident}' was not found"}

    item = dict(row)
    item["evidence"] = json.loads(item["evidence_json"]) if isinstance(item["evidence_json"], str) else item["evidence_json"]

    # Gather audit trail entries related to this incident
    related_audits = db.execute(
        "SELECT id, actor, action, resource, timestamp FROM audit_log WHERE resource LIKE ? ORDER BY id DESC LIMIT 5",
        (f"%incident:{item['id']}%",)
    ).fetchall()

    return {
        "incident": item,
        "related_audit_records": [dict(a) for a in related_audits]
    }

def execute_explain_risk_trust_scores(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    agent_id = str(params.get("agent_id", "")).strip()
    if not agent_id:
        return {"error": "Missing agent_id"}

    agent = db.execute("SELECT * FROM agents WHERE id=? OR LOWER(name) LIKE ?", (agent_id, f"%{agent_id.lower()}%")).fetchone()
    if not agent:
        return {"error": f"Agent '{agent_id}' not found"}

    agent_d = dict(agent)
    events = db.execute("SELECT * FROM events WHERE agent_id=? ORDER BY id DESC LIMIT 10", (agent_d["id"],)).fetchall()
    blocked_count = sum(1 for e in events if e["decision"] == "BLOCK")
    canary_count = db.execute("SELECT COUNT(*) FROM canary_tokens WHERE triggered=1").fetchone()[0]

    # Calculate explainable factor breakdown
    risk_factors = []
    if agent_d["status"] == "KILLED":
        risk_factors.append("Agent is currently in KILLED / QUARANTINED state (+100 Risk).")
    if blocked_count > 0:
        risk_factors.append(f"{blocked_count} recent policy block decisions in the last 10 actions (+{blocked_count * 15} Risk).")
    if canary_count > 0:
        risk_factors.append("Canary token tripwire detection detected on platform.")

    trust_factors = []
    if agent_d["trust_score"] < 70:
        trust_factors.append("Trust score decayed due to anomalous tool calls and policy violations.")
    else:
        trust_factors.append("Trust score is maintained through routine authorized actions within policy boundaries.")

    return {
        "agent_id": agent_d["id"],
        "agent_name": agent_d["name"],
        "status": agent_d["status"],
        "risk_score": agent_d["risk_score"],
        "trust_score": agent_d["trust_score"],
        "risk_posture": "CRITICAL" if agent_d["risk_score"] >= 80 else ("HIGH" if agent_d["risk_score"] >= 50 else "NORMAL"),
        "risk_factors": risk_factors or ["Routine behavior within normal operational parameters."],
        "trust_factors": trust_factors
    }

def execute_inspect_permissions(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    agent_id = str(params.get("agent_id", "")).strip()
    agent = db.execute("SELECT * FROM agents WHERE id=? OR LOWER(name) LIKE ?", (agent_id, f"%{agent_id.lower()}%")).fetchone()
    if not agent:
        return {"error": f"Agent '{agent_id}' not found"}

    agent_d = dict(agent)
    curr_perms = json.loads(agent_d["permissions"]) if isinstance(agent_d["permissions"], str) else agent_d["permissions"]
    base_perms = json.loads(agent_d["baseline_permissions"]) if isinstance(agent_d["baseline_permissions"], str) else agent_d["baseline_permissions"]
    tools = json.loads(agent_d["tools"]) if isinstance(agent_d["tools"], str) else agent_d["tools"]

    drift = detect_permission_drift(base_perms, curr_perms)

    return {
        "agent_id": agent_d["id"],
        "agent_name": agent_d["name"],
        "current_permissions": curr_perms,
        "baseline_permissions": base_perms,
        "allowed_tools": tools,
        "baseline_instructions": agent_d["baseline_instructions"],
        "current_instructions": agent_d["current_instructions"],
        "permission_drift_detected": drift["has_drift"],
        "drift_summary": drift["summary"],
        "drifted_privileges": drift.get("added_privileges", {})
    }

def execute_review_prompt_injections(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    limit = int(params.get("limit", 10))
    rows = db.execute(
        """SELECT id, agent_id, action, target, decision, risk_score, reason, payload_sanitized, created_at 
           FROM events 
           WHERE reason LIKE '%injection%' OR reason LIKE '%LLM01%' OR reason LIKE '%Reverse Engineering%'
           ORDER BY id DESC LIMIT ?""",
        (limit,)
    ).fetchall()

    return {
        "count": len(rows),
        "injections_and_attacks": [dict(r) for r in rows]
    }

def execute_review_dlp_events(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    limit = int(params.get("limit", 10))
    rows = db.execute(
        """SELECT id, agent_id, action, target, decision, risk_score, reason, payload_sanitized, created_at 
           FROM events 
           WHERE reason LIKE '%DLP%' OR reason LIKE '%sensitive%' OR reason LIKE '%exfiltration%'
           ORDER BY id DESC LIMIT ?""",
        (limit,)
    ).fetchall()

    return {
        "count": len(rows),
        "dlp_events": [dict(r) for r in rows]
    }

def execute_get_attack_graph_and_delegations(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    agents = db.execute("SELECT id, name, status, risk_score FROM agents").fetchall()
    events = db.execute("SELECT id, agent_id, action, target, decision, risk_score FROM events ORDER BY id DESC LIMIT 15").fetchall()
    delegations = db.execute("SELECT * FROM agent_delegations ORDER BY id DESC LIMIT 10").fetchall()

    nodes = []
    edges = []
    for a in agents:
        nodes.append({"id": a["id"], "label": a["name"], "type": "agent", "risk": a["risk_score"], "status": a["status"]})

    for e in events:
        target_node_id = f"res_{e['target']}"
        nodes.append({"id": target_node_id, "label": e["target"], "type": "resource", "action": e["action"]})
        edges.append({
            "from": e["agent_id"],
            "to": target_node_id,
            "action": e["action"],
            "decision": e["decision"],
            "risk": e["risk_score"]
        })

    return {
        "nodes_count": len(nodes),
        "edges_count": len(edges),
        "delegations": [dict(d) for d in delegations],
        "attack_path_summary": "Topological map reconstructed from real AgentShield audit and policy gateway events."
    }

def execute_summarize_sandbox_simulations(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    events = db.execute("SELECT * FROM events WHERE reason LIKE '%simulation%' OR reason LIKE '%Red-Team%' ORDER BY id DESC LIMIT 5").fetchall()
    twin_count = db.execute("SELECT COUNT(*) FROM digital_twins").fetchone()[0]
    
    return {
        "digital_twins_active": twin_count,
        "recent_simulation_runs": [dict(e) for e in events],
        "status": "Sandbox Replay and Red-Team Simulation Ready"
    }

def execute_get_predictive_risk_report(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    agent_id = params.get("agent_id")
    if agent_id:
        agent = db.execute("SELECT * FROM agents WHERE id=? OR LOWER(name) LIKE ?", (agent_id, f"%{agent_id.lower()}%")).fetchone()
        if not agent:
            return {"error": f"Agent '{agent_id}' not found"}
        agent_d = dict(agent)
        pred = predict_near_future_risk(agent_d["id"], agent_d["risk_score"], agent_d["trust_score"])
        return {
            "agent_id": agent_d["id"],
            "name": agent_d["name"],
            "prediction": pred
        }
    else:
        # Fleetwide risk forecast
        agents = db.execute("SELECT id, name, risk_score, trust_score FROM agents ORDER BY risk_score DESC LIMIT 5").fetchall()
        reports = []
        for a in agents:
            p = predict_near_future_risk(a["id"], a["risk_score"], a["trust_score"])
            reports.append({"id": a["id"], "name": a["name"], "prediction": p})
        return {
            "fleet_risk_forecast": reports,
            "overall_posture": "MODERATE_ELEVATED" if any(a["risk_score"] > 60 for a in agents) else "STABLE"
        }

def execute_generate_incident_report_draft(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    inc_ident = str(params.get("incident_id", "")).strip()
    if not inc_ident:
        # Pick the latest open incident
        row = db.execute("SELECT * FROM incidents ORDER BY id DESC LIMIT 1").fetchone()
    elif inc_ident.isdigit():
        row = db.execute("SELECT * FROM incidents WHERE id=?", (int(inc_ident),)).fetchone()
    else:
        row = db.execute("SELECT * FROM incidents WHERE incident_number=? OR incident_number LIKE ?", (inc_ident, f"%{inc_ident}%")).fetchone()

    if not row:
        return {"error": "No incident found to draft a report for."}

    inc = dict(row)
    now = now_iso()
    evidence = json.loads(inc["evidence_json"]) if isinstance(inc["evidence_json"], str) else inc["evidence_json"]

    report_draft = {
        "report_id": f"REP-{inc['incident_number']}",
        "title": f"FORENSIC INVESTIGATION REPORT: {inc['title']}",
        "classification": "CONFIDENTIAL // AGENTSHIELD SOC",
        "generated_at": now,
        "incident_number": inc["incident_number"],
        "severity": inc["severity"],
        "status": inc["status"],
        "involved_agent": inc["agent_id"],
        "executive_summary": inc["summary"],
        "root_cause_analysis": inc.get("root_cause") or "Adversarial input or prompt injection triggering unauthorized tool invocation.",
        "attack_vector": inc.get("attack_vector") or "Direct Prompt Injection / Tool Privilege Escalation",
        "evidence_dossier": evidence,
        "applied_playbook": inc.get("response_playbook") or "Automated Containment & Quarantine",
        "remediation_actions": [
            "1. Quarantined compromised AI agent via Emergency Kill Switch.",
            "2. Revoked active credentials and isolated downstream API connectors.",
            "3. Enforced strict Zero-Trust policy gate on target endpoints.",
            "4. Appended non-repudiable audit event to cryptographic SHA-256 ledger."
        ]
    }
    return report_draft

def execute_navigate_frontend(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    target_page = params.get("target_page", "Overview")
    valid_pages = [
        "Overview", "Real-Time Monitor", "Network Monitoring", "Agents", "Agent Lab", "Approvals",
        "Incidents & Alerts", "Prompt Injection", "DLP Policy & Events",
        "Canary Tokens", "Shadow AI Discovery", "Attack Graph", "Delegation Graph",
        "Red-Team Simulation", "Predictive Risk", "Digital Twin Replay",
        "Tool Proxy Gateway", "Secret Manager", "Behavioral Drift",
        "Policy-as-Code & GitOps", "Reverse Engineering", "Forensic Dossiers",
        "Cryptographic Audit", "Settings & RBAC", "JARVIS Assistant"
    ]
    matched = None
    for vp in valid_pages:
        if vp.lower() == target_page.lower() or target_page.lower() in vp.lower():
            matched = vp
            break

    if not matched:
        matched = "Overview"

    return {
        "status": "NAVIGATING",
        "target_page": matched,
        "message": f"Navigating to '{matched}' page."
    }

def execute_get_network_monitoring_status(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    from ..services.network_monitor import network_monitoring_service
    return network_monitoring_service.get_monitoring_status()

def execute_get_network_discovered_devices(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    baseline_only = params.get("baseline_only", False)
    query = "SELECT ip_address, hostname, mac_address, status, in_baseline, latency_ms, first_seen, last_seen FROM network_assets WHERE 1=1"
    args = []
    if baseline_only:
        query += " AND in_baseline = 1"
    query += " ORDER BY in_baseline ASC, last_seen DESC LIMIT 20"
    
    rows = [dict(r) for r in db.execute(query, tuple(args)).fetchall()]
    for r in rows:
        srv_rows = db.execute("SELECT port, protocol, service_name, banner FROM service_observations WHERE ip_address = ? AND state = 'OPEN'", (r["ip_address"],)).fetchall()
        r["open_ports"] = [dict(s) for s in srv_rows]

    new_devices = [d for d in rows if not d.get("in_baseline")]
    baselined_devices = [d for d in rows if d.get("in_baseline")]

    return {
        "total_returned": len(rows),
        "newly_discovered_count": len(new_devices),
        "baselined_count": len(baselined_devices),
        "newly_discovered_devices": new_devices,
        "baselined_devices": baselined_devices,
        "devices": rows
    }

def execute_get_network_security_alerts(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    limit = int(params.get("limit", 10))
    rows = [dict(r) for r in db.execute("""
        SELECT id, scan_job_id, alert_type, severity, title, observed_fact,
               suspected_threat, target_ip, target_port, evidence_json, status, created_at
        FROM network_security_alerts
        ORDER BY id DESC LIMIT ?
    """, (limit,)).fetchall()]

    for r in rows:
        try:
            r["evidence"] = json.loads(r.get("evidence_json") or "{}")
        except Exception:
            r["evidence"] = {}

    return {
        "total_alerts": len(rows),
        "alerts": rows,
        "fact_threat_distinction": "All records strictly partition verified empirical probe observations from hypothesized adversarial threats."
    }

def execute_start_network_monitoring(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    from ..services.network_monitor import network_monitoring_service
    now = now_iso()
    db.execute("UPDATE network_monitoring_config SET service_enabled = 1, is_paused = 0, updated_at = ?", (now,))
    network_monitoring_service.start_background_service()
    
    scopes = [r[0] for r in db.execute("SELECT cidr_or_ip FROM approved_scan_scopes WHERE is_approved = 1").fetchall()]
    return {
        "status": "STARTED",
        "service_enabled": True,
        "message": f"Continuous network monitoring initiated for approved scopes: {', '.join(scopes)}.",
        "approved_scopes": scopes,
        "scope_guarantee": "Strict zero-trust confinement: scanner will only probe authorized assets within approved CIDRs."
    }

def execute_stop_network_monitoring(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    now = now_iso()
    db.execute("UPDATE network_monitoring_config SET service_enabled = 0, updated_at = ?", (now,))
    return {
        "status": "STOPPED",
        "service_enabled": False,
        "message": "Continuous network monitoring service has been deactivated."
    }

def execute_trigger_network_scan_now(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    from ..services.network_monitor import network_monitoring_service
    scopes = [r[0] for r in db.execute("SELECT cidr_or_ip FROM approved_scan_scopes WHERE is_approved = 1").fetchall()]
    
    # If the user attempted to pass an explicit target IP outside approved scopes, block it immediately
    target_requested = params.get("target_ip")
    if target_requested:
        from ..engines.network_scanner import validate_ip_in_approved_scope
        excls = [r[0] for r in db.execute("SELECT ip_address FROM network_exclusions").fetchall()]
        valid, reason = validate_ip_in_approved_scope(target_requested, scopes, excls)
        if not valid:
            return {
                "error": f"Scope Violation: {reason}. AgentShield Zero-Trust policy strictly blocks scanning arbitrary external addresses."
            }

    # Trigger scan cycle asynchronously
    try:
        import asyncio
        loop = asyncio.get_event_loop()
        if loop.is_running():
            asyncio.create_task(network_monitoring_service.execute_scan_cycle(triggered_by="JARVIS"))
    except Exception:
        pass

    return {
        "status": "SCAN_DISPATCHED",
        "message": f"Authorized network scan sweep dispatched across {len(scopes)} approved scope(s).",
        "approved_scopes": scopes
    }

def execute_prepare_kill_switch(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    agent_id = str(params.get("agent_id", "")).strip()
    reason = params.get("reason", "Operator activated emergency quarantine via JARVIS")
    agent = db.execute("SELECT * FROM agents WHERE id=? OR LOWER(name) LIKE ?", (agent_id, f"%{agent_id.lower()}%")).fetchone()
    if not agent:
        return {"error": f"Agent '{agent_id}' not found"}

    agent_d = dict(agent)
    action_id = f"act-{uuid.uuid4().hex[:12]}"
    idempotency_key = f"idemp-kill-{agent_d['id']}-{int(datetime.now(timezone.utc).timestamp() * 1000)}-{uuid.uuid4().hex[:6]}"

    explanation = (
        f"You have requested to ACTIVATE THE EMERGENCY KILL SWITCH for {agent_d['name']} ({agent_d['id']}). "
        f"This action will immediately set status to KILLED, set Risk Score to 100, revoke all tool access tokens, "
        f"and log a CRITICAL incident in the audit ledger. Confirmation is required."
    )

    return {
        "requires_confirmation": True,
        "action_id": action_id,
        "action_type": "KILL_SWITCH",
        "target_id": agent_d["id"],
        "target_name": agent_d["name"],
        "risk_level": "CRITICAL",
        "impact_explanation": explanation,
        "idempotency_key": idempotency_key,
        "reason": reason
    }

def execute_prepare_approval_decision(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    approval_id = params.get("approval_id")
    decision = str(params.get("decision", "APPROVE")).upper()
    reason = params.get("reason", "Decided via JARVIS Assistant")

    approval = db.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
    if not approval:
        return {"error": f"Approval request #{approval_id} not found"}

    action_id = f"act-{uuid.uuid4().hex[:12]}"
    idempotency_key = f"idemp-appr-{approval_id}-{decision}-{int(datetime.now(timezone.utc).timestamp() * 1000)}-{uuid.uuid4().hex[:6]}"
    
    explanation = (
        f"Confirm decision to {decision} approval request #{approval_id} for agent {approval['agent_id']} "
        f"attempting action '{approval['action']}' on target '{approval['target']}'."
    )

    return {
        "requires_confirmation": True,
        "action_id": action_id,
        "action_type": "APPROVE_REQUEST" if decision == "APPROVE" else "REJECT_REQUEST",
        "target_id": str(approval_id),
        "target_name": f"Approval #{approval_id} ({approval['action']})",
        "risk_level": "HIGH" if decision == "APPROVE" else "MEDIUM",
        "impact_explanation": explanation,
        "idempotency_key": idempotency_key,
        "decision": decision,
        "reason": reason
    }

def _resolve_target_device_id(db: sqlite3.Connection, device_id: Optional[str] = None) -> Optional[str]:
    """Helper to pick provided device_id or the most recently active enrolled device."""
    if device_id and device_id.strip():
        return device_id.strip()
    row = db.execute("SELECT id FROM enrolled_devices ORDER BY last_heartbeat DESC LIMIT 1").fetchone()
    return row["id"] if row else None


def execute_get_device_security_status(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    dev_id = _resolve_target_device_id(db, params.get("device_id"))
    if not dev_id:
        return {"error": "No enrolled devices found. Please enroll your computer using an enrollment token."}

    dev = db.execute("SELECT * FROM enrolled_devices WHERE id = ?", (dev_id,)).fetchone()
    if not dev:
        return {"error": f"Device '{dev_id}' not found."}

    alerts_count = db.execute("SELECT COUNT(*) FROM device_security_alerts WHERE device_id = ? AND status = 'OPEN'", (dev_id,)).fetchone()[0]
    fw = db.execute("SELECT * FROM device_firewall_status WHERE device_id = ?", (dev_id,)).fetchone()
    health = db.execute("SELECT * FROM device_health_telemetry WHERE device_id = ? ORDER BY timestamp DESC LIMIT 1", (dev_id,)).fetchone()
    consent = db.execute("SELECT permission_key, granted FROM device_consent_records WHERE device_id = ?", (dev_id,)).fetchall()

    granted_perms = [c["permission_key"] for c in consent if c["granted"]]
    withheld_perms = [c["permission_key"] for c in consent if not c["granted"]]

    return {
        "device_id": dev["id"],
        "device_name": dev["device_name"],
        "hostname": dev["hostname"],
        "os": f"{dev['os_type']} {dev['os_release']} ({dev['os_version']})",
        "agent_version": dev["agent_version"],
        "monitoring_status": dev["monitoring_status"],
        "is_revoked": bool(dev["is_revoked"]),
        "last_heartbeat": dev["last_heartbeat"],
        "ip_address": dev["ip_address"],
        "cpu_cores": dev["cpu_cores"],
        "total_memory_mb": dev["total_memory_mb"],
        "open_alerts_count": alerts_count,
        "firewall": {
            "type": fw["os_firewall_type"] if fw else "unknown",
            "is_enabled": bool(fw["is_enabled"]) if fw else False,
            "default_inbound": fw["default_inbound"] if fw else "UNKNOWN"
        },
        "latest_health": {
            "cpu_percent": health["cpu_percent"] if health else 0.0,
            "memory_percent": health["memory_percent"] if health else 0.0,
            "disk_percent": health["disk_percent"] if health else 0.0
        } if health else None,
        "granted_permissions": granted_perms,
        "withheld_permissions": withheld_perms
    }


def execute_check_suspicious_connections(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    dev_id = _resolve_target_device_id(db, params.get("device_id"))
    if not dev_id:
        return {"error": "No enrolled devices found."}

    rows = db.execute(
        """SELECT * FROM device_connections
           WHERE device_id = ? AND is_suspicious = 1
           ORDER BY observed_at DESC LIMIT 20""",
        (dev_id,)
    ).fetchall()

    total_conns = db.execute("SELECT COUNT(*) FROM device_connections WHERE device_id = ?", (dev_id,)).fetchone()[0]
    suspicious_list = [dict(r) for r in rows]

    return {
        "device_id": dev_id,
        "total_connections_observed": total_conns,
        "suspicious_count": len(suspicious_list),
        "suspicious_connections": suspicious_list,
        "has_suspicious_connections": len(suspicious_list) > 0,
        "status": "SUSPICIOUS_ACTIVITY_DETECTED" if len(suspicious_list) > 0 else "ALL_CONNECTIONS_CLEAN"
    }


def execute_get_device_security_alerts(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    dev_id = _resolve_target_device_id(db, params.get("device_id"))
    limit = int(params.get("limit", 10))

    sql = "SELECT * FROM device_security_alerts WHERE status = 'OPEN'"
    args = []
    if dev_id:
        sql += " AND device_id = ?"
        args.append(dev_id)
    sql += " ORDER BY created_at DESC LIMIT ?"
    args.append(limit)

    rows = db.execute(sql, tuple(args)).fetchall()
    alerts = []
    for r in rows:
        d = dict(r)
        if d.get("evidence_json"):
            try:
                d["evidence"] = json.loads(d["evidence_json"])
            except Exception:
                d["evidence"] = {}
        alerts.append(d)

    return {
        "device_id": dev_id or "ALL",
        "count": len(alerts),
        "alerts": alerts
    }


def execute_get_endpoint_firewall_status(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    dev_id = _resolve_target_device_id(db, params.get("device_id"))
    if not dev_id:
        return {"error": "No enrolled devices found."}

    fw = db.execute("SELECT * FROM device_firewall_status WHERE device_id = ?", (dev_id,)).fetchone()
    if not fw:
        return {"error": f"Firewall status not recorded for device '{dev_id}'."}

    fw_dict = dict(fw)
    profiles = json.loads(fw_dict["profile_statuses_json"]) if fw_dict.get("profile_statuses_json") else {}

    return {
        "device_id": dev_id,
        "firewall_type": fw_dict["os_firewall_type"],
        "is_enabled": bool(fw_dict["is_enabled"]),
        "profiles": profiles,
        "default_inbound": fw_dict["default_inbound"],
        "default_outbound": fw_dict["default_outbound"],
        "active_rules_count": fw_dict["active_rules_count"],
        "last_inspected": fw_dict["last_inspected"],
        "summary": fw_dict["raw_summary"]
    }


def execute_pause_endpoint_monitoring(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    dev_id = _resolve_target_device_id(db, params.get("device_id"))
    if not dev_id:
        return {"error": "No enrolled devices found."}

    db.execute("UPDATE enrolled_devices SET monitoring_status = 'PAUSED' WHERE id = ?", (dev_id,))
    now = now_iso()
    db.execute(
        "INSERT INTO device_audit_logs (device_id, action, actor, details_json, timestamp) VALUES (?, 'MONITORING_PAUSED', 'jarvis', '{}', ?)",
        (dev_id, now)
    )
    return {
        "status": "PAUSED",
        "device_id": dev_id,
        "message": f"Security monitoring for device '{dev_id}' has been paused. Telemetry collection suspended."
    }


def execute_disconnect_endpoint_device(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    dev_id = _resolve_target_device_id(db, params.get("device_id"))
    if not dev_id:
        return {"error": "No enrolled devices found."}

    db.execute("UPDATE enrolled_devices SET monitoring_status = 'DISCONNECTED' WHERE id = ?", (dev_id,))
    now = now_iso()
    db.execute(
        "INSERT INTO device_audit_logs (device_id, action, actor, details_json, timestamp) VALUES (?, 'DEVICE_DISCONNECTED', 'jarvis', '{}', ?)",
        (dev_id, now)
    )
    return {
        "status": "DISCONNECTED",
        "device_id": dev_id,
        "message": f"Device '{dev_id}' has been disconnected from dashboard synchronization."
    }


def execute_steganography_inspect_image(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    image_data = params.get("image_data")
    if not image_data:
        return {"error": "Missing required parameter 'image_data'."}
    try:
        res = inspect_image_and_exif(image_data)
        record_audit_entry(
            db=db,
            actor="jarvis_user",
            action="STEGANOGRAPHY_INSPECT",
            resource="image_carrier",
            details={
                "decision": "ALLOW",
                "reason": "User requested image steganography and EXIF inspection.",
                "forensic_status": res.get("forensic_status"),
                "risk_factors": res.get("risk_factors")
            }
        )
        return res
    except Exception as e:
        return {"error": f"Failed to inspect image: {str(e)}"}


def execute_steganography_encode_payload(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    image_data = params.get("image_data")
    message = params.get("message")
    password = params.get("password") or None
    if not image_data or not message:
        return {"error": "Missing required parameters 'image_data' and 'message'."}
    try:
        res = encode_stego_message(image_data, message, password=password)
        record_audit_entry(
            db=db,
            actor="jarvis_user",
            action="STEGANOGRAPHY_ENCODE",
            resource="image_carrier",
            details={
                "decision": "ALLOW",
                "reason": "User encoded secret payload into image carrier.",
                "payload_sha256": res.get("payload_sha256"),
                "bytes_used": res.get("payload_bytes_used")
            }
        )
        return res
    except Exception as e:
        return {"error": f"Failed to encode stego message: {str(e)}"}


def execute_steganography_decode_payload(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    image_data = params.get("image_data")
    password = params.get("password") or None
    if not image_data:
        return {"error": "Missing required parameter 'image_data'."}
    try:
        res = decode_stego_message(image_data, password=password)
        record_audit_entry(
            db=db,
            actor="jarvis_user",
            action="STEGANOGRAPHY_DECODE",
            resource="image_carrier",
            details={
                "decision": "ALLOW",
                "reason": "User extracted payload from steganographic carrier.",
                "detected": res.get("detected"),
                "format": res.get("format")
            }
        )
        return res
    except Exception as e:
        return {"error": f"Failed to decode stego message: {str(e)}"}

def execute_create_reminder(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    u_id = user.get("username", "admin") if user else "admin"
    return create_reminder(u_id, params.get("title", ""), params.get("due_time"), params.get("priority", "NORMAL"))

def execute_list_reminders(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    u_id = user.get("username", "admin") if user else "admin"
    rems = list_reminders(u_id, params.get("include_completed", False))
    return {"reminders": rems, "count": len(rems)}

def execute_create_note(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    u_id = user.get("username", "admin") if user else "admin"
    return create_note(u_id, params.get("title", "Untitled Note"), params.get("content", ""), params.get("tags", []))

def execute_search_notes(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    u_id = user.get("username", "admin") if user else "admin"
    notes = search_notes(u_id, params.get("query", ""))
    return {"notes": notes, "query": params.get("query", ""), "count": len(notes)}

def execute_add_todo_item(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    u_id = user.get("username", "admin") if user else "admin"
    return add_todo_item(u_id, params.get("task", ""), params.get("priority", "NORMAL"))

def execute_list_todo_items(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    u_id = user.get("username", "admin") if user else "admin"
    items = list_todo_items(u_id, params.get("include_completed", True))
    return {"todos": items, "count": len(items)}

def execute_store_user_memory(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    u_id = user.get("username", "admin") if user else "admin"
    return store_user_memory(u_id, params.get("key", ""), params.get("value", ""), params.get("category", "preference"))

def execute_list_user_memories(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    u_id = user.get("username", "admin") if user else "admin"
    mems = list_user_memories(u_id)
    return {"memories": mems, "count": len(mems)}

def execute_search_workspace_files(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    return search_workspace_files(params.get("query", ""), max_results=params.get("max_results", 15))

def execute_launch_approved_application(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    role = user.get("role", "operator") if user else "operator"
    return launch_approved_application(params.get("app_name", ""), user_role=role)

def execute_close_approved_application(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    role = user.get("role", "operator") if user else "operator"
    return close_approved_application(params.get("app_name", ""), force=params.get("force", False), user_role=role)

def execute_open_website_or_search(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    return open_website_or_search(params.get("query_or_url", ""))

def execute_search_or_play_youtube(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    return search_or_play_youtube(params.get("query", ""))

def execute_search_authorized_files(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    return search_authorized_files(params.get("query", ""), scope=params.get("scope"), max_results=params.get("max_results", 20))

def execute_open_authorized_file_or_folder(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    return open_authorized_file_or_folder(params.get("filepath", ""))

def execute_organize_authorized_files(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    role = user.get("role", "operator") if user else "operator"
    return organize_authorized_files(
        operation=params.get("operation", "move"),
        source_path=params.get("source_path", ""),
        target_path=params.get("target_path"),
        new_name=params.get("new_name"),
        user_role=role
    )

def execute_prepare_whatsapp_message(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    role = user.get("role", "operator") if user else "operator"
    return prepare_whatsapp_message(
        recipient=params.get("recipient", ""),
        message=params.get("message", ""),
        attachment_path=params.get("attachment_path"),
        user_role=role
    )

def execute_get_windows_system_status(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    return get_windows_system_status()

def execute_open_windows_settings(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    return open_windows_settings(params.get("setting_page", "settings"))

def execute_analyze_suspicious_processes(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    return analyze_suspicious_processes(top_n=params.get("top_n", 15))

def execute_prepare_firewall_rule_change(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    role = user.get("role", "admin") if user else "admin"
    port_val = params.get("port")
    port_int = int(port_val) if port_val and int(port_val) > 0 else None
    return prepare_firewall_rule_change(
        action=params.get("action", "add_block_rule"),
        rule_name=params.get("rule_name", ""),
        direction=params.get("direction", "in"),
        port=port_int,
        protocol=params.get("protocol", "TCP"),
        user_role=role
    )

def execute_execute_multistep_task(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    u = user or {"username": "admin", "role": "admin"}
    return execute_multistep_task(
        task_description=params.get("task_description", "Multi-step task"),
        steps=params.get("steps", []),
        user=u
    )

def execute_get_live_weather(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    city = params.get("city")
    return fetch_live_weather(city=city)

def execute_search_cybersecurity_intelligence(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    query_or_cve = params.get("query_or_cve", "")
    return fetch_cybersecurity_intelligence(query_or_cve=query_or_cve)

def execute_search_live_news_and_tech(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    query = params.get("query", "technology news")
    freshness = params.get("freshness", "week")
    articles = search_live_news_rss(topic=query, freshness=freshness)
    return {
        "status": "SUCCESS",
        "query": query,
        "freshness": freshness,
        "total_articles": len(articles),
        "articles": articles
    }

def execute_perform_live_web_research(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    query = params.get("query", "")
    freshness = params.get("freshness", "week")
    return perform_live_web_research(query=query, freshness=freshness)

def execute_check_windows_software_updates(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    software_name = params.get("software_name", "windows")
    return check_windows_software_updates(software_name=software_name)

def execute_re_lab_list_samples(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    rows = db.execute("SELECT id, filename, file_size, sha256_hash, file_type, severity, verdict, created_at FROM re_lab_analyses ORDER BY created_at DESC LIMIT 20").fetchall()
    return {
        "status": "SUCCESS",
        "total_samples": len(rows),
        "samples": [dict(r) for r in rows]
    }

def execute_re_lab_get_analysis(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    target = params.get("sample_id_or_hash", "")
    row = db.execute("SELECT * FROM re_lab_analyses WHERE id=? OR sha256_hash=? LIMIT 1", (target, target)).fetchone()
    if not row:
        return {"status": "ERROR", "message": f"Sample '{target}' not found in Reverse Engineering Lab"}
    d = dict(row)
    return {
        "status": "SUCCESS",
        "sample": {
            "id": d["id"],
            "filename": d["filename"],
            "sha256": d["sha256_hash"],
            "file_type": d["file_type"],
            "severity": d["severity"],
            "verdict": d["verdict"],
            "ai_explanation_en": d.get("ai_explanation_en"),
            "ai_explanation_hinglish": d.get("ai_explanation_hinglish")
        }
    }

def execute_rea_get_status(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    st = check_rea_status()
    return {
        "status": "SUCCESS",
        "rea_status": st
    }

def execute_rea_inspect_target(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    target_path = params.get("target_path", "desktop")
    workflow = params.get("workflow", "auto")
    if workflow == "auto":
        workflow = None

    val = validate_rea_target(target_path)
    if not val.get("valid"):
        return {
            "status": "DENIED",
            "error": val.get("error", "Target authorization failed"),
            "safety_posture": "ACCESS_BLOCKED"
        }

    resolved_target = Path(val["resolved_path"])
    investigation = analyze_target_with_rea(resolved_target, workflow=workflow)
    briefing = generate_amoja_rea_explanation(investigation)
    investigation["amoja_briefing"] = briefing

    # Persist in re_lab_analyses
    now = now_iso()
    sha256 = investigation["hashes"].get("sha256", "")
    sha1 = investigation["hashes"].get("sha1", "")
    md5 = investigation["hashes"].get("md5", "")

    db.execute("""
        INSERT OR REPLACE INTO re_lab_analyses (
            id, filename, file_size, sha256_hash, sha1_hash, md5_hash,
            file_type, mime_type, entropy, analysis_mode, severity, verdict,
            confidence, summary, indicators_json, metadata_json, strings_sample_json,
            yara_matches_json, source_analysis_json, ghidra_analysis_json,
            dynamic_sandbox_json, ai_explanation_en, ai_explanation_hinglish,
            report_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        investigation["analysis_id"],
        investigation["filename"],
        investigation["file_size"],
        sha256, sha1, md5,
        f"REA:{investigation['workflow']}",
        "application/octet-stream",
        0.0,
        f"REA_LAB:{investigation['workflow']}",
        "LOW" if investigation["success"] else "INFO",
        "ANALYZED" if investigation["success"] else "LIMITED",
        0.98 if investigation["success"] else 0.50,
        investigation["summary"],
        json.dumps(investigation.get("limitations", [])),
        json.dumps({"workflow": investigation["workflow"], "confidence": investigation["confidence"]}),
        json.dumps([]),
        json.dumps([]),
        json.dumps(investigation.get("evidence", {})),
        json.dumps({}),
        json.dumps({"mode": "STATIC_ONLY", "host_exec_blocked": True}),
        briefing["english_briefing"],
        briefing["hinglish_briefing"],
        json.dumps(investigation),
        now
    ))

    # Chained audit entry
    record_audit_entry(
        db,
        actor=user.get("username", "security_analyst") if user else "security_analyst",
        action="REA_LAB_TARGET_INSPECTED",
        resource=f"rea_target:{investigation['filename']}",
        details={
            "analysis_id": investigation["analysis_id"],
            "target_path": str(resolved_target),
            "workflow": investigation["workflow"],
            "success": investigation["success"],
            "sha256": sha256
        }
    )

    return {
        "status": "SUCCESS" if investigation["success"] else "LIMITED",
        "analysis_id": investigation["analysis_id"],
        "filename": investigation["filename"],
        "workflow": investigation["workflow"],
        "sha256": sha256,
        "summary": investigation["summary"],
        "confidence": investigation["confidence"],
        "observed_facts": briefing.get("observed_facts", []),
        "inferred_risks": briefing.get("inferred_risks", []),
        "limitations": briefing.get("limitations", []),
        "english_briefing": briefing.get("english_briefing", ""),
        "hinglish_briefing": briefing.get("hinglish_briefing", "")
    }

def execute_rea_generate_report(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    analysis_id = params.get("analysis_id", "")
    row = db.execute("SELECT * FROM re_lab_analyses WHERE id=? OR sha256_hash=? LIMIT 1", (analysis_id, analysis_id)).fetchone()
    if not row:
        return {"status": "ERROR", "message": f"Investigation '{analysis_id}' not found."}
    record = dict(row)
    try:
        report_data = json.loads(record.get("report_json", "{}"))
    except Exception:
        report_data = {}

    inv = {
        "analysis_id": record["id"],
        "filename": record["filename"],
        "workflow": report_data.get("workflow", record.get("file_type", "").replace("REA:", "")),
        "file_size": record["file_size"],
        "hashes": {
            "sha256": record["sha256_hash"],
            "sha1": record["sha1_hash"],
            "md5": record["md5_hash"]
        },
        "success": (record["verdict"] == "ANALYZED"),
        "limitations": json.loads(record.get("indicators_json", "[]")),
        "raw_result": json.loads(record.get("source_analysis_json", "{}")),
        "summary": record.get("summary", "")
    }
    report = generate_rea_forensic_report(inv)
    return {
        "status": "SUCCESS",
        "report": report
    }

# --- Chrome Browser Agent Tool Implementations ---

def execute_browser_get_active_tab(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    session = db.execute(
        "SELECT * FROM browser_sessions WHERE status IN ('CONNECTED', 'PAUSED') ORDER BY last_heartbeat DESC LIMIT 1"
    ).fetchone()
    if not session:
        return {
            "connected": False,
            "message": "Chrome Browser Agent is not connected. Ensure the AgentShield Chrome extension is running."
        }
    tab = db.execute(
        "SELECT * FROM browser_tab_state WHERE session_id=? ORDER BY updated_at DESC LIMIT 1",
        (session["id"],)
    ).fetchone()
    if not tab:
        tab = db.execute("SELECT * FROM browser_tab_state ORDER BY updated_at DESC LIMIT 1").fetchone()
    if not tab:
        return {
            "connected": True,
            "session_id": session["id"],
            "browser": f"{session['browser_name']} {session['browser_version']}",
            "message": "Chrome extension is connected, but no active tab is currently selected."
        }
    return {
        "connected": True,
        "session_id": session["id"],
        "browser": f"{session['browser_name']} {session['browser_version']}",
        "tab_id": tab["tab_id"],
        "title": tab["title"],
        "url": tab["url"],
        "domain": tab["domain"],
        "is_incognito": bool(tab["is_incognito"]),
        "updated_at": tab["updated_at"]
    }

def execute_browser_read_page_content(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    max_length = int(params.get("max_length", 8000))
    cache = db.execute(
        "SELECT * FROM browser_page_cache ORDER BY captured_at DESC LIMIT 1"
    ).fetchone()
    active_tab = db.execute(
        "SELECT * FROM browser_tab_state ORDER BY updated_at DESC LIMIT 1"
    ).fetchone()

    if cache and active_tab and cache["url"] == active_tab["url"]:
        text = cache["page_text_extracted"][:max_length]
        return {
            "status": "SUCCESS",
            "url": cache["url"],
            "domain": cache["domain"],
            "title": cache["page_title"],
            "selected_text": cache["selected_text"],
            "text": text,
            "length": len(text),
            "captured_at": cache["captured_at"]
        }

    # Queue read_page action for extension to ingest immediately
    action_uuid = f"act-{uuid.uuid4().hex[:12]}"
    now = now_iso()
    db.execute(
        """INSERT INTO browser_actions (
            action_uuid, action_type, target_url, params_json, status, requires_approval, created_at
        ) VALUES (?, 'read_page', ?, '{}', 'APPROVED', 0, ?)""",
        (action_uuid, active_tab["url"] if active_tab else None, now)
    )

    if cache:
        text = cache["page_text_extracted"][:max_length]
        return {
            "status": "CACHED",
            "url": cache["url"],
            "domain": cache["domain"],
            "title": cache["page_title"],
            "selected_text": cache["selected_text"],
            "text": text,
            "length": len(text),
            "captured_at": cache["captured_at"],
            "refresh_action_queued": action_uuid
        }

    return {
        "status": "ACTION_QUEUED",
        "action_uuid": action_uuid,
        "message": "Queued page read request with Chrome Extension. Webpage content will be available shortly."
    }

def execute_browser_summarize_active_tab(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    page_data = execute_browser_read_page_content(db, {"max_length": 10000})
    if not page_data.get("text"):
        return {
            "status": "UNAVAILABLE",
            "message": page_data.get("message", "No readable content currently available on active tab.")
        }

    text = page_data["text"]
    title = page_data.get("title", "Active Webpage")
    url = page_data.get("url", "")
    domain = page_data.get("domain", "")

    lines = [line.strip() for line in text.split("\n") if len(line.strip()) > 30][:6]
    key_points = lines if lines else [text[:300]]

    return {
        "status": "SUCCESS",
        "title": title,
        "url": url,
        "domain": domain,
        "word_count": len(text.split()),
        "key_takeaways": key_points,
        "preview": text[:500] + "..." if len(text) > 500 else text,
        "summary": f"Webpage Summary for '{title}' ({domain}): The page contains approximately {len(text.split())} words. Key observations: {', '.join(key_points[:2]) if key_points else 'General content'}."
    }

def execute_browser_navigate(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    target_url = (params.get("target_url") or "").strip()
    if not target_url:
        return {"error": "Target URL cannot be empty.", "success": False}

    for bad in ["javascript:", "data:", "vbscript:", "file:"]:
        if target_url.lower().startswith(bad):
            return {"error": f"Security violation: Scheme '{bad}' is forbidden.", "success": False}

    if not (target_url.startswith("http://") or target_url.startswith("https://")):
        encoded = urllib.parse.quote_plus(target_url)
        target_url = f"https://www.google.com/search?q={encoded}"

    action_uuid = f"act-{uuid.uuid4().hex[:12]}"
    now = now_iso()
    db.execute(
        """INSERT INTO browser_actions (
            action_uuid, action_type, target_url, params_json, status, requires_approval, created_at
        ) VALUES (?, 'navigate', ?, '{}', 'APPROVED', 0, ?)""",
        (action_uuid, target_url, now)
    )

    return {
        "status": "QUEUED",
        "action_uuid": action_uuid,
        "target_url": target_url,
        "message": f"Navigation to '{target_url}' queued for Chrome extension."
    }

def execute_browser_capture_screenshot(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    action_uuid = f"act-{uuid.uuid4().hex[:12]}"
    now = now_iso()
    cursor = db.execute(
        """INSERT INTO approvals (
            agent_id, action, target, payload, reason, risk_score, status, created_at
        ) VALUES ('amoja-browser-agent', 'BROWSER_SCREENSHOT', 'active_tab', '{}', 'Capture visual screenshot of Chrome active viewport', 75, 'PENDING', ?)""",
        (now,)
    )
    approval_id = cursor.lastrowid
    db.execute(
        """INSERT INTO browser_actions (
            action_uuid, action_type, target_url, params_json, status, requires_approval, approval_id, created_at
        ) VALUES (?, 'screenshot', 'active_tab', '{}', 'PENDING_APPROVAL', 1, ?, ?)""",
        (action_uuid, approval_id, now)
    )

    return {
        "status": "APPROVAL_REQUIRED",
        "action_uuid": action_uuid,
        "approval_id": approval_id,
        "message": f"Screenshot of Chrome viewport requires human authorization. Approval request #{approval_id} created in AgentShield approvals queue."
    }

def execute_browser_close_tab(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    action_uuid = f"act-{uuid.uuid4().hex[:12]}"
    now = now_iso()
    cursor = db.execute(
        """INSERT INTO approvals (
            agent_id, action, target, payload, reason, risk_score, status, created_at
        ) VALUES ('amoja-browser-agent', 'BROWSER_CLOSE_TAB', 'active_tab', '{}', 'Close the currently active Chrome tab', 60, 'PENDING', ?)""",
        (now,)
    )
    approval_id = cursor.lastrowid
    db.execute(
        """INSERT INTO browser_actions (
            action_uuid, action_type, target_url, params_json, status, requires_approval, approval_id, created_at
        ) VALUES (?, 'close_tab', 'active_tab', '{}', 'PENDING_APPROVAL', 1, ?, ?)""",
        (action_uuid, approval_id, now)
    )

    return {
        "status": "APPROVAL_REQUIRED",
        "action_uuid": action_uuid,
        "approval_id": approval_id,
        "message": f"Closing active tab requires authorization. Approval request #{approval_id} created."
    }

# --- Gmail Agent Tool Execution Implementations ---

def execute_gmail_get_status(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    acc = db.execute("SELECT * FROM gmail_accounts WHERE is_connected=1 ORDER BY last_synced_at DESC LIMIT 1").fetchone()
    if not acc:
        return {
            "status": "DISCONNECTED",
            "connected": False,
            "message": "No Google Gmail account is currently connected to AgentShield."
        }
    email_addr = acc["email_address"]
    total = db.execute("SELECT COUNT(*) FROM gmail_emails_cache WHERE account_email=?", (email_addr,)).fetchone()[0]
    unread = db.execute("SELECT COUNT(*) FROM gmail_emails_cache WHERE account_email=? AND is_unread=1", (email_addr,)).fetchone()[0]
    threats = db.execute("SELECT COUNT(*) FROM gmail_emails_cache WHERE account_email=? AND phishing_risk_score >= 40", (email_addr,)).fetchone()[0]
    scopes = []
    try:
        scopes = json.loads(acc["scopes"]) if acc["scopes"] else []
    except Exception:
        pass
    return {
        "status": "CONNECTED",
        "connected": True,
        "email_address": email_addr,
        "total_cached": total,
        "unread_count": unread,
        "threat_count": threats,
        "scopes": scopes,
        "last_synced_at": acc["last_synced_at"]
    }

def execute_gmail_list_inbox(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    unread_only = params.get("unread_only", False)
    limit = int(params.get("limit", 10))
    acc = db.execute("SELECT * FROM gmail_accounts WHERE is_connected=1 ORDER BY last_synced_at DESC LIMIT 1").fetchone()
    if not acc:
        return {"status": "DISCONNECTED", "connected": False, "emails": [], "message": "No Gmail account connected."}
    
    email_addr = acc["email_address"]
    existing_count = db.execute("SELECT COUNT(*) FROM gmail_emails_cache WHERE account_email=?", (email_addr,)).fetchone()[0]
    if existing_count == 0:
        from ..services.gmail_service import seed_mock_inbox
        seed_mock_inbox(email_addr)

    query = "SELECT id, thread_id, sender, sender_name, subject, snippet, internal_date, is_unread, is_important, phishing_risk_score, phishing_verdict, priority FROM gmail_emails_cache WHERE account_email=?"
    args: List[Any] = [email_addr]
    if unread_only:
        query += " AND is_unread=1"
    query += " ORDER BY internal_date DESC LIMIT ?"
    args.append(limit)
    rows = db.execute(query, args).fetchall()
    emails = [dict(r) for r in rows]
    return {
        "status": "SUCCESS",
        "account_email": email_addr,
        "count": len(emails),
        "emails": emails
    }

def execute_gmail_read_email(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    email_id = params.get("email_id", "")
    if not email_id:
        row = db.execute("SELECT * FROM gmail_emails_cache WHERE is_unread=1 ORDER BY internal_date DESC LIMIT 1").fetchone()
        if not row:
            row = db.execute("SELECT * FROM gmail_emails_cache ORDER BY internal_date DESC LIMIT 1").fetchone()
    else:
        row = db.execute("SELECT * FROM gmail_emails_cache WHERE id=?", (email_id,)).fetchone()
    
    if not row:
        return {"status": "NOT_FOUND", "message": f"Email with ID '{email_id}' was not found in cache."}
    
    data = dict(row)
    try:
        data["labels"] = json.loads(data.get("labels_json", "[]"))
        data["attachments"] = json.loads(data.get("attachments_json", "[]"))
        data["phishing_flags"] = json.loads(data.get("phishing_flags_json", "[]"))
    except Exception:
        pass
    return {"status": "SUCCESS", "email": data}

def execute_gmail_summarize_emails(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    max_emails = int(params.get("max_emails", 5))
    acc = db.execute("SELECT * FROM gmail_accounts WHERE is_connected=1 ORDER BY last_synced_at DESC LIMIT 1").fetchone()
    if not acc:
        return {"status": "DISCONNECTED", "summary": "No Gmail account connected to summarize."}
    email_addr = acc["email_address"]
    
    existing_count = db.execute("SELECT COUNT(*) FROM gmail_emails_cache WHERE account_email=?", (email_addr,)).fetchone()[0]
    if existing_count == 0:
        from ..services.gmail_service import seed_mock_inbox
        seed_mock_inbox(email_addr)

    rows = db.execute(
        "SELECT id, sender, sender_name, subject, ai_summary, priority, phishing_verdict FROM gmail_emails_cache WHERE account_email=? ORDER BY internal_date DESC LIMIT ?",
        (email_addr, max_emails)
    ).fetchall()
    
    items = [dict(r) for r in rows]
    summary_lines = []
    action_items = []
    for item in items:
        prio_tag = f"[{item['priority'].upper()}]" if item.get('priority') else ""
        threat_tag = "⚠️ [PHISHING THREAT]" if item.get('phishing_verdict') in ('SUSPICIOUS', 'PHISHING') else ""
        summary_lines.append(f"• **{item['sender_name']}** — *{item['subject']}* {prio_tag} {threat_tag}\n  {item.get('ai_summary', 'No summary available.')}")
        if item.get('priority') in ('URGENT', 'HIGH'):
            action_items.append(f"Respond to {item['sender_name']} regarding: {item['subject']}")
        if item.get('phishing_verdict') in ('SUSPICIOUS', 'PHISHING'):
            action_items.append(f"BLOCK/QUARANTINE suspicious message from {item['sender']}")

    return {
        "status": "SUCCESS",
        "account_email": email_addr,
        "analyzed_count": len(items),
        "summary": "\n\n".join(summary_lines),
        "action_items": action_items
    }

def execute_gmail_search_emails(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    query = params.get("query", "").strip()
    sender = params.get("sender", "").strip()
    has_invoice = params.get("has_invoice", False)

    sql = "SELECT id, sender, sender_name, subject, snippet, internal_date, is_unread, phishing_verdict, priority FROM gmail_emails_cache WHERE 1=1"
    args: List[Any] = []
    if sender:
        sql += " AND (sender LIKE ? OR sender_name LIKE ?)"
        args.extend([f"%{sender}%", f"%{sender}%"])
    if query:
        sql += " AND (subject LIKE ? OR snippet LIKE ? OR body_text LIKE ?)"
        args.extend([f"%{query}%", f"%{query}%", f"%{query}%"])
    if has_invoice:
        sql += " AND (subject LIKE '%invoice%' OR body_text LIKE '%invoice%' OR subject LIKE '%bill%' OR body_text LIKE '%amount due%')"
    
    sql += " ORDER BY internal_date DESC LIMIT 15"
    rows = db.execute(sql, args).fetchall()
    return {
        "status": "SUCCESS",
        "query": query,
        "results_count": len(rows),
        "emails": [dict(r) for r in rows]
    }

def execute_gmail_detect_phishing(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    min_risk = int(params.get("min_risk", 40))
    rows = db.execute(
        "SELECT id, sender, sender_name, subject, phishing_risk_score, phishing_verdict, phishing_flags_json, internal_date FROM gmail_emails_cache WHERE phishing_risk_score >= ? ORDER BY phishing_risk_score DESC",
        (min_risk,)
    ).fetchall()
    threats = []
    for r in rows:
        d = dict(r)
        try:
            d["phishing_flags"] = json.loads(d.get("phishing_flags_json", "[]"))
        except Exception:
            d["phishing_flags"] = []
        threats.append(d)
    return {
        "status": "SUCCESS",
        "threat_count": len(threats),
        "threats": threats,
        "recommendation": "Quarantine suspicious senders and do not click embedded links or download attachments." if threats else "No active phishing or suspicious emails detected in your inbox."
    }

def execute_gmail_draft_reply(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    recipient = params.get("recipient", "").strip()
    subject = params.get("subject", "Re: Communication").strip()
    body = params.get("body", "").strip()
    thread_id = params.get("thread_id", "")

    if not recipient or not body:
        return {"status": "ERROR", "message": "Recipient email and body content are required to create a draft."}

    acc = db.execute("SELECT * FROM gmail_accounts WHERE is_connected=1 ORDER BY last_synced_at DESC LIMIT 1").fetchone()
    email_addr = acc["email_address"] if acc else "demo.user@gmail.com"

    draft_uuid = f"draft-{secrets.token_hex(6)}"
    now = now_iso()
    params_payload = json.dumps({"recipient": recipient, "subject": subject, "body": body, "thread_id": thread_id})
    db.execute(
        """INSERT INTO gmail_actions (
            action_uuid, action_type, account_email, params_json,
            status, requires_approval, created_at
        ) VALUES (?, 'create_draft', ?, ?, 'EXECUTED', 0, ?)""",
        (draft_uuid, email_addr, params_payload, now)
    )
    record_audit_entry(
        db,
        actor="amoja-gmail-agent",
        action="GMAIL_DRAFT_CREATED",
        resource=f"email:{recipient}",
        details={"draft_id": draft_uuid, "subject": subject}
    )
    return {
        "status": "SUCCESS",
        "draft_id": draft_uuid,
        "recipient": recipient,
        "subject": subject,
        "message": f"Draft response to {recipient} successfully prepared in Gmail."
    }

def execute_gmail_send_email(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    recipient = params.get("recipient", "").strip()
    subject = params.get("subject", "").strip()
    body = params.get("body", "").strip()
    thread_id = params.get("thread_id", "")

    if not recipient or not body:
        return {"status": "ERROR", "message": "Recipient and body are required."}

    action_uuid = f"act-gmail-{secrets.token_hex(6)}"
    now = now_iso()
    acc = db.execute("SELECT * FROM gmail_accounts WHERE is_connected=1 ORDER BY last_synced_at DESC LIMIT 1").fetchone()
    email_addr = acc["email_address"] if acc else "demo.user@gmail.com"

    # Human-in-the-loop approval ticket
    cursor = db.execute(
        """INSERT INTO approvals (
            agent_id, action, target, payload, reason, risk_score, status, created_at
        ) VALUES ('amoja-gmail-agent', 'GMAIL_SEND_EMAIL', ?, ?, 'Send outbound email to recipient', 75, 'PENDING', ?)""",
        (
            recipient,
            json.dumps({"recipient": recipient, "subject": subject, "body": body, "thread_id": thread_id, "action_uuid": action_uuid}),
            now
        )
    )
    approval_id = cursor.lastrowid

    db.execute(
        """INSERT INTO gmail_actions (
            action_uuid, action_type, account_email, params_json,
            status, requires_approval, approval_id, created_at
        ) VALUES (?, 'send_email', ?, ?, 'PENDING_APPROVAL', 1, ?, ?)""",
        (action_uuid, email_addr, json.dumps({"recipient": recipient, "subject": subject, "body": body, "thread_id": thread_id}), approval_id, now)
    )

    return {
        "status": "APPROVAL_REQUIRED",
        "action_uuid": action_uuid,
        "approval_id": approval_id,
        "recipient": recipient,
        "subject": subject,
        "message": f"Sending outbound email to {recipient} requires human operator authorization. Approval ticket #{approval_id} created."
    }

# --- File Explorer AI Agent Tool Execution Implementations ---

def execute_file_explorer_search_files(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    query = (params.get("query") or "").strip()
    extension = (params.get("extension") or "").strip()
    min_size = params.get("min_size_bytes")
    max_size = params.get("max_size_bytes")
    folder_id = (params.get("folder_id") or "").strip() or None
    limit = min(max(1, int(params.get("limit", 20))), 50)

    res = search_files(
        query=query or None,
        extension=extension or None,
        min_size_bytes=int(min_size) if min_size else None,
        max_size_bytes=int(max_size) if max_size else None,
        folder_id=folder_id,
        limit=limit,
        db=db
    )

    actor = user.get("username", "amoja-ai") if user else "amoja-ai"
    record_audit_entry(
        db,
        actor=actor,
        action="FILE_EXPLORER_SEARCH",
        resource=f"query:{query}|ext:{extension}",
        details={"matches": res.get("total_matches", 0), "limit": limit}
    )
    return res


def execute_file_explorer_read_document(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    file_path = (params.get("file_path") or "").strip()
    max_chars = min(max(100, int(params.get("max_chars", 20000))), 100000)

    if not file_path:
        return {"status": "ERROR", "message": "file_path parameter is required."}

    try:
        res = extract_document_text(file_path=file_path, db=db, max_chars=max_chars)
        actor = user.get("username", "amoja-ai") if user else "amoja-ai"
        record_audit_entry(
            db,
            actor=actor,
            action="FILE_EXPLORER_READ",
            resource=res.get("canonical_path", file_path),
            details={"filename": res.get("filename"), "size_bytes": res.get("size_bytes")}
        )
        return {
            "status": "SUCCESS",
            "filename": res.get("filename"),
            "extension": res.get("extension"),
            "canonical_path": res.get("canonical_path"),
            "size_bytes": res.get("size_bytes"),
            "character_count": res.get("character_count"),
            "truncated": res.get("truncated"),
            "extracted_text": res.get("extracted_text")[:5000]
        }
    except Exception as e:
        return {"status": "ERROR", "message": str(e)}


def execute_file_explorer_summarize_document(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    file_path = (params.get("file_path") or "").strip()
    max_chars = min(max(100, int(params.get("max_chars", 50000))), 100000)

    if not file_path:
        return {"status": "ERROR", "message": "file_path parameter is required."}

    try:
        extracted = extract_document_text(file_path=file_path, db=db, max_chars=max_chars)
        sanitized = prepare_document_for_ai(extracted["extracted_text"], extracted["filename"])
        summary_res = summarize_extracted_document(sanitized["sanitized_text"], extracted["filename"])

        actor = user.get("username", "amoja-ai") if user else "amoja-ai"
        record_audit_entry(
            db,
            actor=actor,
            action="FILE_EXPLORER_SUMMARIZE",
            resource=extracted["canonical_path"],
            details={"dlp_violations": sanitized["dlp_violations_found"], "filename": extracted["filename"]}
        )

        return {
            "status": "SUCCESS",
            "filename": extracted["filename"],
            "canonical_path": extracted["canonical_path"],
            "dlp_sanitized": True,
            "dlp_violations_found": sanitized["dlp_violations_found"],
            "summary": summary_res.get("summary", ""),
            "key_takeaways": summary_res.get("key_takeaways", []),
            "action_items": summary_res.get("action_items", []),
            "word_count": summary_res.get("word_count", 0)
        }
    except Exception as e:
        return {"status": "ERROR", "message": str(e)}


def execute_file_explorer_find_duplicates(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    folder_id = (params.get("folder_id") or "").strip() or None
    min_size = max(1, int(params.get("min_size_bytes", 1)))

    res = find_duplicate_files(folder_id=folder_id, min_size_bytes=min_size, db=db)
    actor = user.get("username", "amoja-ai") if user else "amoja-ai"
    record_audit_entry(
        db,
        actor=actor,
        action="FILE_EXPLORER_DUPLICATES_SCAN",
        resource="authorized_folders",
        details={"duplicate_sets": res.get("total_duplicate_sets", 0), "reclaimable_bytes": res.get("reclaimable_bytes", 0)}
    )
    res["status"] = "READ_ONLY_COMPLETE"
    res["message"] = f"Identified {res.get('total_duplicate_sets', 0)} duplicate groups. No files were deleted."
    return res


def execute_file_explorer_scan_file_security(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    file_path = (params.get("file_path") or "").strip()
    if not file_path:
        return {"status": "ERROR", "message": "file_path parameter is required."}

    try:
        canonical, _ = validate_and_resolve_path(file_path, required_scope="read_only", db=db)
        if not canonical.exists():
            return {"status": "ERROR", "message": f"File not found: '{canonical.name}'"}
        if canonical.is_dir():
            return {"status": "ERROR", "message": "Security scan targets individual files, not directories."}

        res = scan_file_security(canonical, db=db)
        actor = user.get("username", "amoja-ai") if user else "amoja-ai"
        record_audit_entry(
            db,
            actor=actor,
            action="FILE_EXPLORER_SECURITY_SCAN",
            resource=str(canonical),
            details={"verdict": res.get("verdict"), "threat_score": res.get("threat_score"), "sha256": res.get("sha256_hash")}
        )
        res["status"] = "SUCCESS"
        res["disclaimer"] = "Security scan evaluates static entropy, SHA-256 signatures, and heuristics. Clean verdict indicates no known indicators of compromise, not an absolute guarantee."
        return res
    except Exception as e:
        return {"status": "ERROR", "message": str(e)}


def execute_file_explorer_organize_folder(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    folder_path = (params.get("folder_path") or "").strip()
    folder_id = (params.get("folder_id") or "").strip()
    create_approval_request = bool(params.get("create_approval_request", False))

    target_dir: Optional[Path] = None
    folder_meta: Optional[Dict[str, Any]] = None

    if folder_path:
        try:
            req_scope = "read_write" if create_approval_request else "read_only"
            canonical, folder_meta = validate_and_resolve_path(folder_path, required_scope=req_scope, db=db)
            if canonical.exists() and canonical.is_dir():
                target_dir = canonical
        except Exception as e:
            return {"status": "ERROR", "message": str(e)}
    elif folder_id:
        permitted = get_active_permitted_folders(db=db)
        for f in permitted:
            if f["folder_id"] == folder_id:
                folder_meta = f
                target_dir = Path(f["canonical_path"]).resolve()
                break

    if not target_dir or not target_dir.exists():
        permitted = get_active_permitted_folders(db=db)
        if permitted:
            folder_meta = permitted[0]
            target_dir = Path(permitted[0]["canonical_path"]).resolve()

    if not target_dir or not target_dir.exists():
        return {"status": "ERROR", "message": "No valid authorized folder found to organize."}

    categories = {
        "Documents": {".pdf", ".docx", ".doc", ".txt", ".md", ".rtf", ".odt"},
        "Spreadsheets": {".xlsx", ".xls", ".csv", ".tsv"},
        "Media": {".png", ".jpg", ".jpeg", ".mp4", ".mp3", ".gif", ".svg", ".wav"},
        "Archives": {".zip", ".tar", ".gz", ".7z", ".rar"},
        "Code": {".py", ".ts", ".js", ".json", ".yaml", ".yml", ".sql", ".html", ".css"}
    }

    plan = []
    category_counts = {cat: 0 for cat in categories}
    category_counts["Other"] = 0

    try:
        for item in target_dir.iterdir():
            if item.is_file() and not item.name.startswith("."):
                ext = item.suffix.lower()
                assigned_cat = "Other"
                for cat, exts in categories.items():
                    if ext in exts:
                        assigned_cat = cat
                        break
                category_counts[assigned_cat] += 1
                plan.append({
                    "file_name": item.name,
                    "current_path": str(item),
                    "proposed_category": assigned_cat,
                    "proposed_subfolder": assigned_cat
                })
    except Exception as e:
        return {"status": "ERROR", "message": f"Failed to inspect folder: {str(e)}"}

    total_files = len(plan)
    actor = user.get("username", "amoja-ai") if user else "amoja-ai"

    if create_approval_request and total_files > 0:
        if folder_meta and folder_meta.get("access_scope") != "read_write":
            return {
                "status": "ERROR",
                "message": f"Folder '{target_dir.name}' has read-only permission. Modification approval requires read_write scope."
            }

        now = now_iso()
        now_dt = datetime.now(timezone.utc)
        expires_at = (now_dt + timedelta(minutes=15)).isoformat()
        action_uuid = f"act-org-{secrets.token_hex(6)}"

        approval_cur = db.execute(
            """INSERT INTO approvals (
                agent_id, action, target, payload, reason,
                risk_score, status, expires_at, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, 'PENDING', ?, ?)""",
            (
                "amoja-file-explorer",
                "FILE_ORGANIZE",
                str(target_dir),
                json.dumps({
                    "action_uuid": action_uuid,
                    "folder_path": str(target_dir),
                    "total_files": total_files,
                    "categories": category_counts
                }),
                f"Organize {total_files} files into structured category subfolders in '{target_dir.name}'",
                65,
                expires_at,
                now
            )
        )
        approval_id = approval_cur.lastrowid

        db.execute(
            """INSERT INTO file_explorer_actions (
                action_uuid, action_type, source_path, destination_path,
                approval_id, params_json, status, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, 'PENDING_APPROVAL', ?)""",
            (
                action_uuid,
                "organize",
                str(target_dir),
                None,
                approval_id,
                json.dumps({"plan_count": total_files, "expires_at": expires_at}),
                now
            )
        )
        db.commit()

        record_audit_entry(
            db,
            actor=actor,
            action="FILE_EXPLORER_ORGANIZE_APPROVAL_REQUESTED",
            resource=str(target_dir),
            details={"action_uuid": action_uuid, "approval_id": approval_id, "files": total_files}
        )

        return {
            "status": "APPROVAL_REQUIRED",
            "folder_name": target_dir.name,
            "folder_path": str(target_dir),
            "total_files": total_files,
            "category_summary": category_counts,
            "plan_preview": plan[:10],
            "approval_id": approval_id,
            "action_uuid": action_uuid,
            "message": f"Organization plan prepared for {total_files} files. Approval ticket #{approval_id} created for operator review. No files were moved automatically."
        }

    record_audit_entry(
        db,
        actor=actor,
        action="FILE_EXPLORER_ORGANIZE_SUGGESTION",
        resource=str(target_dir),
        details={"files": total_files, "categories": category_counts}
    )

    return {
        "status": "SUGGESTION_READY",
        "folder_name": target_dir.name,
        "folder_path": str(target_dir),
        "total_files": total_files,
        "category_summary": category_counts,
        "plan_preview": plan[:10],
        "message": f"Analyzed {total_files} files in '{target_dir.name}'. No files were moved. Would you like to review the plan and request approval?"
    }


def execute_file_explorer_manage_folder_permission(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    action = (params.get("action") or "list").strip().lower()
    folder_path = (params.get("folder_path") or "").strip()
    display_name = (params.get("display_name") or "").strip()
    access_scope = (params.get("access_scope") or "read_only").strip().lower()
    folder_id = (params.get("folder_id") or "").strip()
    confirmed = bool(params.get("confirmed", False))
    actor = user.get("username", "amoja-ai") if user else "amoja-ai"

    if action == "list":
        folders = get_active_permitted_folders(db=db)
        return {
            "status": "SUCCESS",
            "action": "list",
            "total_folders": len(folders),
            "folders": [
                {
                    "folder_id": f["folder_id"],
                    "display_name": f["display_name"],
                    "canonical_path": f["canonical_path"],
                    "access_scope": f["access_scope"]
                }
                for f in folders
            ]
        }

    elif action == "authorize":
        if not folder_path:
            return {"status": "ERROR", "message": "folder_path is required for authorization."}

        p = Path(folder_path)
        if not p.exists():
            return {"status": "ERROR", "message": f"Folder does not exist: '{folder_path}'"}
        if not p.is_dir():
            return {"status": "ERROR", "message": f"Specified path is not a directory: '{folder_path}'"}

        canonical = p.resolve()
        is_forbidden, reason = is_system_or_sensitive_path(canonical)
        if is_forbidden:
            return {"status": "FORBIDDEN", "message": reason}

        if not confirmed:
            return {
                "status": "CONFIRMATION_REQUIRED",
                "action": "authorize",
                "folder_path": str(canonical),
                "display_name": display_name or canonical.name,
                "access_scope": access_scope,
                "message": f"Explicit confirmation required: Authorize folder '{canonical}' with scope '{access_scope}'?"
            }

        try:
            res = authorize_folder(
                folder_path=str(canonical),
                display_name=display_name or canonical.name,
                access_scope=access_scope,
                db=db
            )
            record_audit_entry(
                db,
                actor=actor,
                action="FILE_FOLDER_AUTHORIZED_VIA_AMOJA",
                resource=res["canonical_path"],
                details=res
            )
            return {
                "status": "SUCCESS",
                "action": "authorize",
                "folder": res,
                "message": f"Folder '{res['display_name']}' successfully authorized with {res['access_scope']} scope."
            }
        except Exception as e:
            return {"status": "ERROR", "message": str(e)}

    elif action == "revoke":
        if not folder_id:
            return {"status": "ERROR", "message": "folder_id is required to revoke authorization."}

        existing = db.execute(
            "SELECT * FROM file_permitted_folders WHERE folder_id = ? AND is_active = 1",
            (folder_id,)
        ).fetchone()

        if not existing:
            return {"status": "ERROR", "message": f"Permitted folder '{folder_id}' not found or already inactive."}

        if not confirmed:
            return {
                "status": "CONFIRMATION_REQUIRED",
                "action": "revoke",
                "folder_id": folder_id,
                "folder_name": existing["display_name"],
                "canonical_path": existing["canonical_path"],
                "message": f"Explicit confirmation required: Revoke access to '{existing['display_name']}' ({existing['canonical_path']})?"
            }

        success = revoke_folder_authorization(folder_id, db=db)
        if success:
            record_audit_entry(
                db,
                actor=actor,
                action="FILE_FOLDER_REVOKED_VIA_AMOJA",
                resource=existing["canonical_path"],
                details={"folder_id": folder_id, "display_name": existing["display_name"]}
            )
            return {
                "status": "SUCCESS",
                "action": "revoke",
                "folder_id": folder_id,
                "message": f"Access to '{existing['display_name']}' has been revoked successfully."
            }
        return {"status": "ERROR", "message": "Failed to revoke folder authorization."}

    return {"status": "ERROR", "message": f"Unknown action '{action}'. Valid actions: list, authorize, revoke."}

def execute_orchestrator_create_task(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..engines.orchestrator import (
        generate_task_plan,
        create_orchestrator_task,
        execute_orchestrator_task,
        get_orchestrator_agent,
    )
    obj = params.get("objective", "").strip() or "Perform multi-agent security audit"
    auto_exec = bool(params.get("auto_execute", True))
    u = user or {"username": "secops-operator", "role": "operator"}
    plan = generate_task_plan(obj, user=u, db=db)
    task = create_orchestrator_task(obj, plan["plan_steps"], created_by=u.get("username", "operator"), db=db)
    if auto_exec:
        task = execute_orchestrator_task(task["id"], user=u, db=db)

    agent_names: List[str] = []
    for aid in task.get("required_agents", []):
        ag = get_orchestrator_agent(aid, db=db)
        agent_names.append(ag["name"] if ag else aid)

    status_val = task.get("status", "PENDING")
    if status_val == "COMPLETED":
        progress_message = f"Completed across {', '.join(agent_names) or 'specialized agents'}."
    elif status_val == "PAUSED_FOR_APPROVAL":
        progress_message = (
            f"Paused awaiting explicit operator approval before continuing ({', '.join(agent_names)})."
        )
    elif status_val == "FAILED":
        progress_message = f"Task failed: {task.get('error_details') or 'Execution error'}."
    else:
        progress_message = f"Task is {task.get('lifecycle_state', status_val)} with {', '.join(agent_names)}."

    return {
        "task_id": task["id"],
        "status": task["status"],
        "lifecycle_state": task.get("lifecycle_state", task["status"]),
        "task_category": plan.get("task_category", "multi_agent_workflow"),
        "user_objective": task["user_objective"],
        "total_steps": task["total_steps"],
        "current_step_index": task["current_step_index"],
        "required_agents": task["required_agents"],
        "active_agents": agent_names,
        "progress_message": progress_message,
        "aggregated_result": task.get("aggregated_result", {}),
        "steps": task.get("steps", [])
    }

def execute_orchestrator_list_agents(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    from ..engines.orchestrator import get_orchestrator_agents
    agents = get_orchestrator_agents(db=db)
    return {
        "total_agents": len(agents),
        "agents": agents
    }

def execute_calendar_get_schedule(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..services.calendar_service import get_today_events, get_schedule_range, search_calendar_events
    u_id = (user or {}).get("username", "admin")
    view = params.get("view", "today")
    query = params.get("query", "")
    tz = params.get("timezone", "Asia/Kolkata")
    if query:
        return search_calendar_events(u_id, query, tz_name=tz)
    if view == "today":
        return get_today_events(u_id, tz_name=tz)
    now = datetime.now(timezone.utc)
    days = 7 if view == "week" else 30
    return get_schedule_range(u_id, (now - timedelta(days=1)).isoformat(), (now + timedelta(days=days)).isoformat(), tz_name=tz)

def execute_calendar_create_event(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..services.calendar_service import create_calendar_event
    u_id = (user or {}).get("username", "admin")
    now = datetime.now(timezone.utc)
    default_start = (now + timedelta(days=1)).replace(hour=15, minute=0, second=0, microsecond=0).isoformat()
    default_end = (now + timedelta(days=1)).replace(hour=16, minute=0, second=0, microsecond=0).isoformat()
    return create_calendar_event(
        user_id=u_id,
        title=params.get("title", "Scheduled Meeting"),
        start_time=params.get("start_time") or default_start,
        end_time=params.get("end_time") or default_end,
        confirmed=bool(params.get("confirmed", False))
    )

def execute_reminder_create_smart(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..services.productivity_service import create_smart_reminder
    u_id = (user or {}).get("username", "admin")
    return create_smart_reminder(
        user_id=u_id,
        title=params.get("title", "Reminder"),
        due_time=params.get("due_time", "Soon"),
        recurrence_rule=params.get("recurrence_rule", "NONE"),
        timezone_name=params.get("timezone", "Asia/Kolkata")
    )

def execute_task_daily_summary(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..services.productivity_service import get_daily_task_summary
    u_id = (user or {}).get("username", "admin")
    return get_daily_task_summary(u_id)

def execute_email_summarize_unread(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..services.productivity_service import summarize_unread_emails
    u_id = (user or {}).get("username", "admin")
    return summarize_unread_emails(u_id, limit=int(params.get("limit", 10)))

def execute_workflow_run_automation(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..services.workflow_automation import run_productivity_workflow
    u_id = (user or {}).get("username", "admin")
    return run_productivity_workflow(
        user_id=u_id,
        workflow_type=params.get("workflow_type", "DAILY_MORNING_BRIEFING"),
        params=params.get("params", {}),
        user_consent=bool(params.get("user_consent", False))
    )

def execute_knowledge_search(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..engines.knowledge_rag import answer_from_knowledge_base, search_knowledge_base
    u_id = (user or {}).get("username", "admin")
    q = params.get("query", "")
    mode = params.get("mode", "hybrid")
    top_k = int(params.get("top_k", 5))
    sr = search_knowledge_base(u_id, q, mode=mode, top_k=top_k)
    ans = answer_from_knowledge_base(u_id, q)
    return {**sr, "grounded_answer": ans.get("answer"), "grounded": ans.get("grounded"), "citations": ans.get("citations", [])}

def execute_knowledge_add_document(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..engines.knowledge_rag import ingest_document
    u_id = (user or {}).get("username", "admin")
    return ingest_document(
        user_id=u_id,
        title=params.get("title"),
        source_type=params.get("source_type", "TEXT"),
        source_path=params.get("source_path"),
        raw_content=params.get("raw_content"),
        collection_name=params.get("collection_name", "General"),
        tags=params.get("tags", [])
    )

def execute_knowledge_remove_document(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..engines.knowledge_rag import remove_document
    u_id = (user or {}).get("username", "admin")
    return remove_document(params.get("doc_id", ""), u_id)

def execute_knowledge_summarize_document(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..engines.knowledge_rag import summarize_kb_document, list_kb_documents
    u_id = (user or {}).get("username", "admin")
    doc_id = params.get("doc_id", "")
    if not doc_id:
        docs = list_kb_documents(u_id)
        if not docs:
            return {"status": "NOT_FOUND", "message": "No documents indexed in Knowledge Base yet."}
        doc_id = docs[0]["doc_id"]
    return summarize_kb_document(u_id, doc_id)

def execute_knowledge_compare_documents(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..engines.knowledge_rag import compare_kb_documents
    u_id = (user or {}).get("username", "admin")
    return compare_kb_documents(u_id, params.get("doc_id_1", ""), params.get("doc_id_2", ""))

def execute_knowledge_create_note(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..services.learning_service import create_or_edit_intelligent_note
    u_id = (user or {}).get("username", "admin")
    return create_or_edit_intelligent_note(
        user_id=u_id,
        title=params.get("title", "Study Note"),
        content=params.get("content", ""),
        tags=params.get("tags", []),
        note_id=params.get("note_id"),
        overwrite_confirmed=bool(params.get("overwrite_confirmed", False))
    )

def execute_knowledge_search_notes(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from .personal_assistant import search_notes, list_notes
    u_id = (user or {}).get("username", "admin")
    q = params.get("query", "")
    items = search_notes(u_id, q) if q else list_notes(u_id)
    return {"status": "SUCCESS", "query": q, "count": len(items), "notes": items}

def execute_learning_create_study_plan(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..services.learning_service import create_study_plan
    u_id = (user or {}).get("username", "admin")
    return create_study_plan(
        user_id=u_id,
        topic=params.get("topic", "General Study"),
        duration_days=int(params.get("duration_days", 7)),
        goal=params.get("goal", "Master core concepts"),
        doc_id=params.get("doc_id") or None
    )

def execute_learning_generate_quiz(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..services.learning_service import generate_quiz
    u_id = (user or {}).get("username", "admin")
    return generate_quiz(
        user_id=u_id,
        topic=params.get("topic"),
        doc_id=params.get("doc_id") or None,
        question_type=params.get("question_type", "mcq"),
        count=int(params.get("count", 5))
    )

def execute_learning_generate_flashcards(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..services.learning_service import generate_flashcards
    u_id = (user or {}).get("username", "admin")
    return generate_flashcards(
        user_id=u_id,
        topic=params.get("topic"),
        doc_id=params.get("doc_id") or None,
        count=int(params.get("count", 5))
    )

def execute_learning_track_progress(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..services.learning_service import get_learning_progress
    u_id = (user or {}).get("username", "admin")
    return get_learning_progress(u_id)

def execute_personalization_manage(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..services.personalization_service import get_personalization_profile, update_personalization_profile, reset_personalization_profile
    u_id = (user or {}).get("username", "admin")
    act = str(params.get("action", "get")).lower()
    if act == "reset":
        return reset_personalization_profile(u_id)
    if act == "update":
        return update_personalization_profile(u_id, params.get("updates") or {})
    return {"status": "OK", "profile": get_personalization_profile(u_id)}

def execute_autonomous_create_task(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..services.autonomous_manager import create_autonomous_task
    return create_autonomous_task(
        user=user or {"username": "admin", "role": "operator"},
        objective=params.get("objective", "Security check"),
        selected_agent_id=params.get("selected_agent_id", "agent-windows-laptop"),
        schedule_interval_minutes=int(params.get("schedule_interval_minutes", 0)),
        user_consent=bool(params.get("user_consent", False))
    )

def execute_autonomous_manage_task(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..services.autonomous_manager import list_autonomous_tasks, pause_autonomous_task, resume_autonomous_task, cancel_autonomous_task, list_autonomous_workflows, toggle_autonomous_workflow
    from ..services.proactive_engine import list_monitor_rules, toggle_monitor_rule
    u_id = (user or {}).get("username", "admin")
    act = str(params.get("action", "list")).lower()
    if act == "pause_all":
        paused_tasks, paused_rules, paused_wfs = 0, 0, 0
        for t in list_autonomous_tasks(u_id):
            if t["status"] in {"RUNNING", "SCHEDULED", "PLANNED"}:
                pause_autonomous_task(t["task_id"], u_id)
                paused_tasks += 1
        for r in list_monitor_rules(u_id):
            if r["enabled"] and not r["paused"]:
                toggle_monitor_rule(r["rule_id"], u_id, paused=True)
                paused_rules += 1
        for wf in list_autonomous_workflows(u_id):
            if wf["enabled"] and not wf["paused"]:
                toggle_autonomous_workflow(wf["workflow_id"], u_id, paused=True)
                paused_wfs += 1
        return {"status": "PAUSED_ALL", "paused_tasks": paused_tasks, "paused_monitors": paused_rules, "paused_workflows": paused_wfs}
    tid = params.get("task_id", "")
    if act == "pause" and tid:
        return pause_autonomous_task(tid, u_id)
    if act == "resume" and tid:
        return resume_autonomous_task(tid, user or {"username": u_id, "role": "operator"})
    if act == "cancel" and tid:
        return cancel_autonomous_task(tid, u_id)
    return {"status": "OK", "tasks": list_autonomous_tasks(u_id)}

def execute_proactive_monitor_manage(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..services.proactive_engine import create_or_update_monitor_rule
    u_id = (user or {}).get("username", "admin")
    return create_or_update_monitor_rule(
        user_id=u_id,
        category=params.get("category", "SECURITY_ADVISORY"),
        title=params.get("title", "Security Advisory Monitor"),
        frequency_minutes=int(params.get("frequency_minutes", 30)),
        user_consent=bool(params.get("user_consent", False))
    )

def execute_workflow_builder_manage(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..services.autonomous_manager import create_autonomous_workflow
    u_id = (user or {}).get("username", "admin")
    return create_autonomous_workflow(
        user_id=u_id,
        name=params.get("name", "Daily Security Briefing"),
        template_key=params.get("template_key", "DAILY_SECURITY_BRIEFING"),
        trigger_type="SCHEDULED",
        user_consent=bool(params.get("user_consent", False))
    )

def execute_multi_agent_security_report(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..services.autonomous_manager import run_collaborative_security_report
    return run_collaborative_security_report(user or {"username": "admin", "role": "operator"}, target_label=params.get("target_label", "Local Windows Laptop"))

def execute_defense_posture_scan(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..engines.defense_center import run_defense_center_scan
    u_id = (user or {}).get("username", "admin")
    return run_defense_center_scan(device_id=params.get("device_id") or None, user_id=u_id)

def execute_defense_investigate_threats(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..engines.defense_center import list_defense_correlations
    items = list_defense_correlations(device_id=params.get("device_id") or None)
    return {"status": "OK", "count": len(items), "correlations": items}

def execute_defense_stage_mitigation(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..services.defense_response import stage_defensive_mitigation
    return stage_defensive_mitigation(
        user=user or {"username": "admin", "role": "operator"},
        action_type=params.get("action_type", "STAGE_FIREWALL_RULE"),
        target=params.get("target", ""),
        reason=params.get("reason", "Defense Center mitigation review"),
        correlation_id=params.get("correlation_id") or None
    )

def execute_defense_explain_risk(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..engines.defense_center import get_defense_correlation, list_defense_correlations, run_defense_center_scan
    cid = params.get("correlation_id")
    if cid:
        c = get_defense_correlation(cid)
        return c or {"status": "NOT_FOUND"}
    existing = list_defense_correlations(device_id=params.get("device_id") or None, limit=3)
    if existing:
        return {"status": "OK", "latest_case": existing[0]}
    return run_defense_center_scan(device_id=params.get("device_id") or None, user_id=(user or {}).get("username", "admin"))

def execute_security_get_alerts(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..engines.defense_center import collect_unified_security_telemetry, list_defense_correlations
    dev = params.get("device_id") or None
    tel = collect_unified_security_telemetry(dev)
    corrs = list_defense_correlations(device_id=tel.get("device_id") if tel.get("status") == "OK" else dev, limit=20)
    return {
        "status": "OK",
        "device_alerts": tel.get("device_alerts", []),
        "correlated_alerts": corrs,
        "count": len(tel.get("device_alerts", [])) + len(corrs)
    }

def execute_security_analyze_process(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..engines.defense_center import collect_unified_security_telemetry, detect_process_threats
    tel = collect_unified_security_telemetry(params.get("device_id") or None)
    if tel.get("status") != "OK":
        return tel
    procs = tel["processes"]
    target_pid = int(params.get("pid") or 0)
    if target_pid > 0:
        procs = [p for p in procs if int(p.get("pid") or 0) == target_pid]
    findings = detect_process_threats(procs, tel["connections"])
    return {
        "status": "OK",
        "what_happened": f"Inspected {len(procs)} authorized process(es).",
        "why_suspicious": "; ".join(f["summary"] for f in findings[:3]) or "No anomalous process flags.",
        "evidence": [f["evidence"] for f in findings],
        "severity": findings[0]["severity"] if findings else "INFORMATIONAL",
        "next_steps": "Review process parent-child lineage and request operator containment approval if unauthorized.",
        "findings": findings
    }

def execute_security_analyze_connection(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..engines.defense_center import collect_unified_security_telemetry, detect_network_and_firewall_threats
    tel = collect_unified_security_telemetry(params.get("device_id") or None)
    if tel.get("status") != "OK":
        return tel
    conns = tel["connections"]
    rip = params.get("remote_ip")
    if rip:
        conns = [c for c in conns if c.get("remote_ip") == rip]
    findings = [f for f in detect_network_and_firewall_threats(conns, tel["listening_ports"], tel["firewall"]) if f.get("domain") == "network"]
    return {
        "status": "OK",
        "what_happened": f"Inspected {len(conns)} network socket(s) and {len(tel['listening_ports'])} listener(s).",
        "why_suspicious": "; ".join(f["summary"] for f in findings[:3]) or "No suspicious network IOCs observed.",
        "evidence": [f["evidence"] for f in findings],
        "severity": findings[0]["severity"] if findings else "INFORMATIONAL",
        "next_steps": "Inspect owning PID and stage indicator block only after verifying impact.",
        "findings": findings
    }

def execute_security_correlate_events(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..engines.defense_center import run_defense_center_scan
    u_id = (user or {}).get("username", "admin")
    return run_defense_center_scan(device_id=params.get("device_id") or None, user_id=u_id)

def execute_security_generate_incident_report(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    inc_id = int(params.get("incident_id") or 0)
    row = db.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone() if inc_id else db.execute("SELECT * FROM incidents ORDER BY id DESC LIMIT 1").fetchone()
    if not row:
        return {"status": "NOT_FOUND", "message": "No matching incident found."}
    d = dict(row)
    return {
        "status": "OK",
        "incident_id": d["id"],
        "incident_number": d["incident_number"],
        "what_happened": d["summary"],
        "why_suspicious": f"Root cause: {d.get('root_cause') or 'Multi-signal indicator'}; Vector: {d.get('attack_vector') or 'Endpoint/Network'}",
        "evidence": json.loads(d.get("evidence_json") or "{}"),
        "severity": d["severity"],
        "next_steps": d.get("response_playbook") or "Review evidence and stage approval-gated remediation if confirmed.",
        "status_current": d["status"]
    }

def execute_security_recommend_remediation(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..services.defense_response import generate_controlled_recommendations
    recs = generate_controlled_recommendations(device_id=params.get("device_id") or None)
    return {"status": "OK", "count": len(recs), "recommendations": recs}

def execute_security_request_defensive_action(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..services.defense_response import stage_defensive_mitigation
    return stage_defensive_mitigation(
        user=user or {"username": "admin", "role": "operator"},
        action_type=params.get("action_type", "BLOCK_MALICIOUS_INDICATOR"),
        target=params.get("target", ""),
        reason=params.get("reason", "AMOJA AI analyst staged defensive action")
    )

def execute_security_behavioral_baseline_status(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..engines.behavioral_threat_engine import build_or_update_baseline, get_device_baseline
    from ..engines.defense_center import collect_unified_security_telemetry
    dev_id = params.get("device_id") or ""
    if not dev_id:
        tel = collect_unified_security_telemetry(None)
        if tel.get("status") != "OK":
            return tel
        dev_id = tel["device_id"]
    u_id = (user or {}).get("username", "operator")
    if params.get("rebuild"):
        return build_or_update_baseline(dev_id, user_id=u_id)
    baseline = get_device_baseline(dev_id)
    if not baseline:
        return {
            "status": "COLD_START",
            "device_id": dev_id,
            "message": "No behavioral baseline has been learned yet for this authorized device."
        }
    return {"status": "BASELINE_READY", "device_id": dev_id, "baseline": baseline}

def execute_security_detect_behavioral_anomalies(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..engines.behavioral_threat_engine import detect_behavioral_anomalies
    u_id = (user or {}).get("username", "operator")
    res = detect_behavioral_anomalies(device_id=params.get("device_id") or None, user_id=u_id)
    if res.get("status") != "COMPLETED":
        return res
    anomalies = res.get("anomalies", [])
    observed = [a for a in anomalies if a.get("evidence_type") == "OBSERVED_EVIDENCE"]
    heuristic = [a for a in anomalies if a.get("evidence_type") != "OBSERVED_EVIDENCE"]
    res["epistemic_breakdown"] = {
        "observed_evidence_count": len(observed),
        "heuristic_detection_count": len(heuristic),
        "ai_assessment": res.get("ai_assessment_note")
    }
    return res

def execute_security_correlate_attack_chains(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..engines.attack_chain_engine import correlate_attack_chains
    u_id = (user or {}).get("username", "operator")
    return correlate_attack_chains(device_id=params.get("device_id") or None, user_id=u_id)

def execute_security_investigate_incident(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..engines.attack_chain_engine import get_incident_investigation_bundle
    inc_id = int(params.get("incident_id") or 0)
    if inc_id <= 0:
        row = db.execute("SELECT id FROM incidents ORDER BY id DESC LIMIT 1").fetchone()
        if not row:
            return {"status": "NOT_FOUND", "message": "No incidents recorded for investigation."}
        inc_id = int(row["id"])
    return get_incident_investigation_bundle(inc_id)

def execute_security_trigger_safe_ir_playbook(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..services.ir_playbook_service import list_ir_playbooks, list_playbook_executions, trigger_ir_playbook
    pb_id = int(params.get("playbook_id") or 0)
    if pb_id <= 0:
        playbooks = list_ir_playbooks()
        execs = list_playbook_executions(limit=10)
        return {
            "status": "OK",
            "playbooks_count": len(playbooks),
            "playbooks": playbooks,
            "recent_executions": execs
        }
    return trigger_ir_playbook(
        playbook_id=pb_id,
        user=user or {"username": "operator", "role": "security_analyst"},
        device_id=params.get("device_id") or None,
        incident_id=int(params["incident_id"]) if params.get("incident_id") else None,
        target_indicator=params.get("target_indicator") or None
    )

def execute_network_intel_lookup_ip(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..services.threat_intel_service import lookup_indicator_reputation
    ind = params.get("indicator", "").strip()
    return lookup_indicator_reputation(ind)

def execute_network_analyze_traffic_anomalies(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..engines.traffic_anomaly_engine import detect_beaconing, detect_connection_bursts
    dev_id = params.get("device_id") or None
    sql = "SELECT * FROM network_traffic_flows"
    p = []
    if dev_id:
        sql += " WHERE device_id = ?"
        p.append(dev_id)
    sql += " ORDER BY id DESC LIMIT 200"
    rows = db.execute(sql, tuple(p)).fetchall()
    flows = [dict(r) for r in rows]
    beacons = detect_beaconing(flows)
    bursts = detect_connection_bursts(flows)
    return {
        "status": "OK",
        "device_id": dev_id or "all_enrolled",
        "beaconing_count": len(beacons),
        "bursts_count": len(bursts),
        "beaconing_findings": beacons,
        "burst_findings": bursts
    }

def execute_network_trace_attack_path(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..engines.network_attack_path_engine import trace_network_attack_paths
    u_id = (user or {}).get("username", "operator")
    dev_id = params.get("device_id") or None
    paths = trace_network_attack_paths(device_id=dev_id, user_id=u_id)
    return {
        "status": "OK",
        "device_id": dev_id or "all_enrolled",
        "attack_paths_count": len(paths),
        "attack_paths": paths
    }

def execute_network_investigate_dns_behavior(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    dev_id = params.get("device_id") or None
    sql = "SELECT * FROM network_dns_queries"
    p = []
    if dev_id:
        sql += " WHERE device_id = ?"
        p.append(dev_id)
    sql += " ORDER BY id DESC LIMIT 50"
    rows = db.execute(sql, tuple(p)).fetchall()
    queries = []
    dga_count = 0
    for r in rows:
        d = dict(r)
        d["resolved_ips"] = json.loads(d.pop("resolved_ips_json", "[]"))
        d["is_dga"] = bool(d["is_dga"])
        if d["is_dga"]:
            dga_count += 1
        queries.append(d)
    return {
        "status": "OK",
        "device_id": dev_id or "all_enrolled",
        "total_queries_inspected": len(queries),
        "dga_count": dga_count,
        "recent_queries": queries
    }

def execute_network_stage_traffic_mitigation(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..services.defense_response import stage_defensive_mitigation
    return stage_defensive_mitigation(
        user=user or {"username": "admin", "role": "operator"},
        action_type=params.get("action_type", "BLOCK_MALICIOUS_INDICATOR"),
        target=params.get("target", ""),
        reason=params.get("reason", "AMOJA AI Network Analyst escalation"),
        device_id=params.get("device_id") or None
    )

# Stage 19: Multi-Device Management Tool Implementations

def execute_device_fleet_inventory(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    group = params.get("group")
    status = params.get("compliance_status")
    search = params.get("search")

    sql = "SELECT id, device_name, hostname, os_type, agent_version, device_group, posture_score, compliance_status, monitoring_status, is_revoked FROM enrolled_devices"
    clauses = []
    args = []
    if group:
        clauses.append("device_group = ?")
        args.append(group)
    if status:
        clauses.append("compliance_status = ?")
        args.append(status)
    if search:
        clauses.append("(device_name LIKE ? OR hostname LIKE ?)")
        args.extend([f"%{search}%", f"%{search}%"])
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY posture_score ASC LIMIT 50"

    rows = db.execute(sql, tuple(args)).fetchall()
    devices = [dict(r) for r in rows]
    total = len(devices)
    avg_score = round(sum(d.get("posture_score", 100) for d in devices) / total, 1) if total > 0 else 100.0
    return {
        "status": "OK",
        "total_returned": total,
        "average_posture": avg_score,
        "devices": devices
    }

def execute_device_evaluate_zero_trust_posture(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    from ..engines.device_posture_engine import calculate_device_posture, evaluate_zero_trust_access
    dev_id = params.get("device_id", "")
    resource = params.get("resource_name", "internal-git-repos")
    if not dev_id:
        row = db.execute("SELECT id FROM enrolled_devices ORDER BY enrolled_at DESC LIMIT 1").fetchone()
        dev_id = row["id"] if row else "dev-win11-workstation-01"
    posture = calculate_device_posture(dev_id)
    access = evaluate_zero_trust_access(dev_id, resource)
    return {
        "status": "OK",
        "device_id": dev_id,
        "posture": posture,
        "access_evaluation": access
    }

def execute_device_stage_remote_command(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from ..services.remote_command_gateway import stage_remote_command
    dev_id = params.get("device_id", "")
    if not dev_id:
        row = db.execute("SELECT id FROM enrolled_devices WHERE is_revoked = 0 LIMIT 1").fetchone()
        dev_id = row["id"] if row else "dev-win11-workstation-01"
    cmd_type = params.get("command_type", "RUN_DIAGNOSTIC_TRIAGE")
    cmd_params = params.get("parameters") or {}
    operator_name = (user or {}).get("username", "secops-operator")
    return stage_remote_command(dev_id, cmd_type, cmd_params, requested_by=operator_name)

def execute_device_correlate_cross_device_threats(db: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, Any]:
    from ..engines.cross_device_correlation_engine import correlate_cross_device_threats, list_cross_device_correlations
    corrs = correlate_cross_device_threats()
    return {
        "status": "OK",
        "active_correlations_count": len(corrs),
        "correlations": corrs
    }

def execute_device_execute_lifecycle_action(db: sqlite3.Connection, params: Dict[str, Any], user: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    dev_id = params.get("device_id", "")
    action = params.get("action", "").upper()
    reason = params.get("reason", "Operator initiated lifecycle change")

    if action == "PAUSE":
        db.execute("UPDATE enrolled_devices SET monitoring_status = 'PAUSED' WHERE id = ?", (dev_id,))
        return {"status": "PAUSED", "device_id": dev_id, "action": "PAUSE"}
    elif action == "RESUME":
        db.execute("UPDATE enrolled_devices SET monitoring_status = 'ACTIVE' WHERE id = ?", (dev_id,))
        return {"status": "ACTIVE", "device_id": dev_id, "action": "RESUME"}
    elif action == "DISCONNECT":
        db.execute("UPDATE enrolled_devices SET monitoring_status = 'DISCONNECTED' WHERE id = ?", (dev_id,))
        return {"status": "DISCONNECTED", "device_id": dev_id, "action": "DISCONNECT"}
    elif action == "REVOKE":
        from ..services.device_auth_service import revoke_device_sessions
        db.execute("UPDATE enrolled_devices SET is_revoked = 1, revocation_reason = ?, monitoring_status = 'REVOKED' WHERE id = ?", (reason, dev_id))
        revoke_device_sessions(dev_id)
        return {"status": "REVOKED", "device_id": dev_id, "action": "REVOKE", "reason": reason}
    elif action in ("RE-ENROLL", "REENROLL"):
        from ..services.device_auth_service import generate_reenrollment_challenge
        return generate_reenrollment_challenge(dev_id, requested_by=(user or {}).get("username", "admin"))
    else:
        return {"status": "ERROR", "message": f"Unsupported lifecycle action '{action}'."}

# Mapping of tool names to their execution functions
TOOL_HANDLERS: Dict[str, Any] = {
    "get_security_dashboard_metrics": execute_get_security_dashboard_metrics,
    "list_agents": execute_list_agents,
    "get_agent_details": execute_get_agent_details,
    "get_alerts_and_incidents": execute_get_alerts_and_incidents,
    "search_audit_logs": execute_search_audit_logs,
    "get_incident_details": execute_get_incident_details,
    "explain_risk_trust_scores": execute_explain_risk_trust_scores,
    "inspect_permissions": execute_inspect_permissions,
    "review_prompt_injections": execute_review_prompt_injections,
    "review_dlp_events": execute_review_dlp_events,
    "get_attack_graph_and_delegations": execute_get_attack_graph_and_delegations,
    "summarize_sandbox_simulations": execute_summarize_sandbox_simulations,
    "get_predictive_risk_report": execute_get_predictive_risk_report,
    "generate_incident_report_draft": execute_generate_incident_report_draft,
    "navigate_frontend": execute_navigate_frontend,
    "prepare_kill_switch": execute_prepare_kill_switch,
    "prepare_approval_decision": execute_prepare_approval_decision,
    "get_network_monitoring_status": execute_get_network_monitoring_status,
    "get_network_discovered_devices": execute_get_network_discovered_devices,
    "get_network_security_alerts": execute_get_network_security_alerts,
    "start_network_monitoring": execute_start_network_monitoring,
    "stop_network_monitoring": execute_stop_network_monitoring,
    "trigger_network_scan_now": execute_trigger_network_scan_now,
    "get_device_security_status": execute_get_device_security_status,
    "check_suspicious_connections": execute_check_suspicious_connections,
    "get_device_security_alerts": execute_get_device_security_alerts,
    "get_endpoint_firewall_status": execute_get_endpoint_firewall_status,
    "pause_endpoint_monitoring": execute_pause_endpoint_monitoring,
    "disconnect_endpoint_device": execute_disconnect_endpoint_device,
    "steganography_inspect_image": execute_steganography_inspect_image,
    "steganography_encode_payload": execute_steganography_encode_payload,
    "steganography_decode_payload": execute_steganography_decode_payload,
    "create_reminder": execute_create_reminder,
    "list_reminders": execute_list_reminders,
    "create_note": execute_create_note,
    "search_notes": execute_search_notes,
    "add_todo_item": execute_add_todo_item,
    "list_todo_items": execute_list_todo_items,
    "store_user_memory": execute_store_user_memory,
    "list_user_memories": execute_list_user_memories,
    "search_workspace_files": execute_search_workspace_files,
    "launch_approved_application": execute_launch_approved_application,
    "close_approved_application": execute_close_approved_application,
    "open_website_or_search": execute_open_website_or_search,
    "search_or_play_youtube": execute_search_or_play_youtube,
    "search_authorized_files": execute_search_authorized_files,
    "open_authorized_file_or_folder": execute_open_authorized_file_or_folder,
    "organize_authorized_files": execute_organize_authorized_files,
    "prepare_whatsapp_message": execute_prepare_whatsapp_message,
    "get_windows_system_status": execute_get_windows_system_status,
    "open_windows_settings": execute_open_windows_settings,
    "analyze_suspicious_processes": execute_analyze_suspicious_processes,
    "prepare_firewall_rule_change": execute_prepare_firewall_rule_change,
    "execute_multistep_task": execute_execute_multistep_task,
    "get_live_weather": execute_get_live_weather,
    "search_cybersecurity_intelligence": execute_search_cybersecurity_intelligence,
    "search_live_news_and_tech": execute_search_live_news_and_tech,
    "perform_live_web_research": execute_perform_live_web_research,
    "check_windows_software_updates": execute_check_windows_software_updates,
    "re_lab_list_samples": execute_re_lab_list_samples,
    "re_lab_get_analysis": execute_re_lab_get_analysis,
    "rea_get_status": execute_rea_get_status,
    "rea_inspect_target": execute_rea_inspect_target,
    "rea_generate_report": execute_rea_generate_report,
    "browser_get_active_tab": execute_browser_get_active_tab,
    "browser_read_page_content": execute_browser_read_page_content,
    "browser_summarize_active_tab": execute_browser_summarize_active_tab,
    "browser_navigate": execute_browser_navigate,
    "browser_capture_screenshot": execute_browser_capture_screenshot,
    "browser_close_tab": execute_browser_close_tab,
    "gmail_get_status": execute_gmail_get_status,
    "gmail_list_inbox": execute_gmail_list_inbox,
    "gmail_read_email": execute_gmail_read_email,
    "gmail_summarize_emails": execute_gmail_summarize_emails,
    "gmail_search_emails": execute_gmail_search_emails,
    "gmail_detect_phishing": execute_gmail_detect_phishing,
    "gmail_draft_reply": execute_gmail_draft_reply,
    "gmail_send_email": execute_gmail_send_email,
    "file_explorer_search_files": execute_file_explorer_search_files,
    "file_explorer_read_document": execute_file_explorer_read_document,
    "file_explorer_summarize_document": execute_file_explorer_summarize_document,
    "file_explorer_find_duplicates": execute_file_explorer_find_duplicates,
    "file_explorer_scan_file_security": execute_file_explorer_scan_file_security,
    "file_explorer_organize_folder": execute_file_explorer_organize_folder,
    "file_explorer_manage_folder_permission": execute_file_explorer_manage_folder_permission,
    "orchestrator_create_task": execute_orchestrator_create_task,
    "orchestrator_list_agents": execute_orchestrator_list_agents,
    "calendar_get_schedule": execute_calendar_get_schedule,
    "calendar_create_event": execute_calendar_create_event,
    "reminder_create_smart": execute_reminder_create_smart,
    "task_daily_summary": execute_task_daily_summary,
    "email_summarize_unread": execute_email_summarize_unread,
    "workflow_run_automation": execute_workflow_run_automation,
    "knowledge_search": execute_knowledge_search,
    "knowledge_add_document": execute_knowledge_add_document,
    "knowledge_remove_document": execute_knowledge_remove_document,
    "knowledge_summarize_document": execute_knowledge_summarize_document,
    "knowledge_compare_documents": execute_knowledge_compare_documents,
    "knowledge_create_note": execute_knowledge_create_note,
    "knowledge_search_notes": execute_knowledge_search_notes,
    "learning_create_study_plan": execute_learning_create_study_plan,
    "learning_generate_quiz": execute_learning_generate_quiz,
    "learning_generate_flashcards": execute_learning_generate_flashcards,
    "learning_track_progress": execute_learning_track_progress,
    "personalization_manage": execute_personalization_manage,
    "autonomous_create_task": execute_autonomous_create_task,
    "autonomous_manage_task": execute_autonomous_manage_task,
    "proactive_monitor_manage": execute_proactive_monitor_manage,
    "workflow_builder_manage": execute_workflow_builder_manage,
    "multi_agent_security_report": execute_multi_agent_security_report,
    "defense_posture_scan": execute_defense_posture_scan,
    "defense_investigate_threats": execute_defense_investigate_threats,
    "defense_stage_mitigation": execute_defense_stage_mitigation,
    "defense_explain_risk": execute_defense_explain_risk,
    "security_get_alerts": execute_security_get_alerts,
    "security_analyze_process": execute_security_analyze_process,
    "security_analyze_connection": execute_security_analyze_connection,
    "security_correlate_events": execute_security_correlate_events,
    "security_generate_incident_report": execute_security_generate_incident_report,
    "security_recommend_remediation": execute_security_recommend_remediation,
    "security_request_defensive_action": execute_security_request_defensive_action,
    "security_behavioral_baseline_status": execute_security_behavioral_baseline_status,
    "security_detect_behavioral_anomalies": execute_security_detect_behavioral_anomalies,
    "security_correlate_attack_chains": execute_security_correlate_attack_chains,
    "security_investigate_incident": execute_security_investigate_incident,
    "security_trigger_safe_ir_playbook": execute_security_trigger_safe_ir_playbook,
    "network_intel_lookup_ip": execute_network_intel_lookup_ip,
    "network_analyze_traffic_anomalies": execute_network_analyze_traffic_anomalies,
    "network_trace_attack_path": execute_network_trace_attack_path,
    "network_investigate_dns_behavior": execute_network_investigate_dns_behavior,
    "network_stage_traffic_mitigation": execute_network_stage_traffic_mitigation,
    "device_fleet_inventory": execute_device_fleet_inventory,
    "device_evaluate_zero_trust_posture": execute_device_evaluate_zero_trust_posture,
    "device_stage_remote_command": execute_device_stage_remote_command,
    "device_correlate_cross_device_threats": execute_device_correlate_cross_device_threats,
    "device_execute_lifecycle_action": execute_device_execute_lifecycle_action,
    "redteam_check_tool_status": lambda db, p, user=None: _rt_check_tool_status(),
    "redteam_create_assessment": lambda db, p, user=None: _rt_create_assessment(p, user),
    "redteam_get_scan_plan": lambda db, p, user=None: _rt_get_scan_plan(p),
    "redteam_start_approved_scan": lambda db, p, user=None: _rt_start_approved_scan(p, user),
    "redteam_get_scan_progress": lambda db, p, user=None: _rt_get_scan_progress(p),
    "redteam_get_findings": lambda db, p, user=None: _rt_get_findings(p),
    "redteam_generate_report": lambda db, p, user=None: _rt_generate_report(p),
    "redteam_cancel_scan": lambda db, p, user=None: _rt_cancel_scan(p, user),
}


def _rt_check_tool_status() -> Dict[str, Any]:
    from ..engines.redteam_tool_registry import get_tool_registry
    tools = get_tool_registry()
    return {"status": "SUCCESS", "total_tools": len(tools), "tools": tools}


def _rt_create_assessment(params: Dict[str, Any], user: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    from ..services.redteam_orchestrator import create_assessment, parse_nl_assessment_request
    from ..engines.redteam_scope_gateway import list_scopes
    target = params.get("target") or ""
    task_prompt = params.get("task_prompt") or ""
    if not target and task_prompt:
        target = parse_nl_assessment_request(task_prompt)["target"]
    scope_id = params.get("scope_id")
    if not scope_id:
        scopes = [s for s in list_scopes() if s.get("status") == "ACTIVE"]
        if not scopes:
            return {"status": "SCOPE_REQUIRED", "message": "No active authorized Red Team scope exists. Create an authorized scope first."}
        scope_id = scopes[0]["scope_id"]
    actor = (user or {}).get("username", "operator")
    try:
        assess = create_assessment(target=target, scope_id=scope_id, created_by=actor, task_prompt=task_prompt, mode=params.get("mode", "FULL_ASSESSMENT"))
        return {"status": "PLANNED", "assessment": assess}
    except Exception as exc:
        return {"status": "BLOCKED", "error": str(exc)}


def _rt_get_scan_plan(params: Dict[str, Any]) -> Dict[str, Any]:
    from ..services.redteam_orchestrator import get_assessment
    a = get_assessment(params.get("assessment_id", ""))
    if not a:
        return {"error": "Assessment not found"}
    return {"assessment_id": a["assessment_id"], "status": a["status"], "approval_status": a["approval_status"], "approval_id": a["approval_id"], "scan_plan": a["scan_plan"]}


def _rt_start_approved_scan(params: Dict[str, Any], user: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    from ..services.redteam_orchestrator import execute_assessment
    actor = (user or {}).get("username", "operator")
    return execute_assessment(params.get("assessment_id", ""), actor=actor, passive_only=bool(params.get("passive_only", False)))


def _rt_get_scan_progress(params: Dict[str, Any]) -> Dict[str, Any]:
    from ..services.redteam_orchestrator import get_assessment
    a = get_assessment(params.get("assessment_id", ""))
    if not a:
        return {"error": "Assessment not found"}
    return {
        "assessment_id": a["assessment_id"],
        "target": a["target"],
        "status": a["status"],
        "current_stage": a["current_stage"],
        "progress_pct": a["progress_pct"],
        "active_tools": a["active_tools"],
        "assets_count": len(a["assets"]),
        "findings_count": len(a["findings"]),
        "severity_distribution": a["severity_distribution"],
        "logs": a["logs"][-20:],
    }


def _rt_get_findings(params: Dict[str, Any]) -> Dict[str, Any]:
    from ..engines.redteam_findings_engine import list_findings, get_severity_distribution
    aid = params.get("assessment_id", "")
    sev = params.get("severity") or None
    return {"assessment_id": aid, "severity_distribution": get_severity_distribution(aid), "findings": list_findings(aid, severity=sev)}


def _rt_generate_report(params: Dict[str, Any]) -> Dict[str, Any]:
    from ..services.redteam_report_service import generate_report_data
    return generate_report_data(params.get("assessment_id", ""))


def _rt_cancel_scan(params: Dict[str, Any], user: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    from ..services.redteam_orchestrator import control_assessment
    actor = (user or {}).get("username", "operator")
    return control_assessment(params.get("assessment_id", ""), "CANCEL", actor=actor)

def dispatch_tool(tool_name: str, arguments: Dict[str, Any], user: Dict[str, Any]) -> Dict[str, Any]:
    """Dispatches tool execution safely with error handling and real DB connection."""
    handler: Any = TOOL_HANDLERS.get(tool_name)
    if not handler:
        return {"error": f"Tool '{tool_name}' is not registered or supported"}

    with connect() as db:
        try:
            import inspect
            sig = inspect.signature(handler)
            kwargs: Dict[str, Any] = {}
            if "user" in sig.parameters:
                kwargs["user"] = user
            result = handler(db, arguments, **kwargs)
            return result
        except Exception as e:
            return {"error": f"Execution error in tool '{tool_name}': {str(e)}"}
