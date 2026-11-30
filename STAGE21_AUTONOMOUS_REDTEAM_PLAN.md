# STAGE21_AUTONOMOUS_REDTEAM_PLAN.md

**Document Status:** Implementation Plan (Awaiting Approval — No Code Modified)  
**Date:** November 30, 2026  
**Target Platform:** AgentShield v1.0.0 (Windows 10/11, Electron + React + TypeScript + FastAPI + AMOJA AI)  
**Reference:** `https://github.com/A-poc/RedTeam-Tools`  

> **Core Principles:**
> - **AMOJA AI** is the central natural-language orchestrator (supporting English, Hindi, Marathi, and Hinglish), but **cannot** approve its own active scans or bypass scope/policy checks.
> - **Reuse, Don't Duplicate:** Integrates directly with existing `nmap_engine.py`, `approvals` queue, `policy_engine.py`, `dlp.py`, `defense_center.py`, and SHA-256 `audit_log`.
> - **Zero Fabrication & Safe Defaults:** No mock progress/findings; active port/vulnerability scans require explicit Human-in-the-Loop approval; never claims a website is secure merely because 0 findings were detected.

---

## 1. Architecture Overview

```mermaid
flowchart TB
    User["Operator (UI / AMOJA AI: EN, HI, MR, Hinglish)"]
    AMOJA["AMOJA AI Orchestrator (jarvis_service + multilingual_commands + jarvis_tools)"]
    
    subgraph Gateway ["Authorization & Scope Gateway (redteam_scope_gateway.py)"]
        Scope["Domain/IP/CIDR Allowlist + Operator Auth Evidence"]
        DNSGuard["DNS Rebinding & Private IP Guard"]
        RedirectGuard["Out-of-Scope Redirect & Subdomain Blocker"]
        Approvals["AgentShield Human Approval Queue (approvals)"]
        RateBudget["Rate Limits, Concurrency & Duration Budgets"]
    end

    subgraph Orchestrator ["Autonomous Scan Orchestrator (redteam_orchestrator.py)"]
        Planner["NL Task Interpreter & Scan Plan Builder"]
        Registry["Tool Registry (Subfinder, Amass, DNSRecon, HTTPX, Nmap, Nuclei, SpiderFoot, Testssl, WhatWeb)"]
        Runner["Sequential / Safe Parallel Executor (Pause, Resume, Cancel, Timeouts, Retries)"]
    end

    subgraph Pipeline ["3-Stage Scan Pipeline"]
        StageA["A. Passive Recon (DNS, CT Logs, Subdomains, OSINT, Tech Fingerprint)"]
        StageB["B. Service Discovery (Approval-Gated Nmap + HTTPX + TLS Checks)"]
        StageC["C. Vulnerability Assessment (Approval-Gated Safe Nuclei + Headers + Misconfig)"]
    end

    subgraph Outputs ["Findings, Reports & Defense Sync"]
        Findings["Findings Engine (Normalize, Deduplicate, Verified vs Heuristic vs AI)"]
        Reports["Report Generator (PDF, HTML, JSON + Limitations)"]
        Dashboard["Live Progress Dashboard (RedTeamAssessmentCenterPage.tsx)"]
        Audit["SHA-256 Audit Ledger + Defense Center"]
    end

    User --> AMOJA --> Planner
    User --> Dashboard --> Planner
    Planner --> Scope --> DNSGuard --> RedirectGuard
    Scope -->|"Active Stages (B & C)"| Approvals
    Approvals -->|"Human Approved"| Runner
    Scope -->|"Passive Stage (A)"| Runner
    Runner <--> Registry
    Runner --> StageA --> Findings
    Runner --> StageB --> Findings
    Runner --> StageC --> Findings
    Findings --> Reports
    Findings --> Dashboard
    Findings --> Audit
```

---

## 2. Detailed Component Design

### 2.1 Tool Registry (`backend/app/engines/redteam_tool_registry.py`)
- Discovers and tracks tool availability dynamically (never auto-installs unverified binaries or executes downloaded code):
  - **Tools Tracked:** `subfinder`, `amass`, `dnsrecon`, `httpx`, `nmap` (reusing `nmap_engine.find_nmap_executable()`), `nuclei`, `spiderfoot`, `testssl.sh`, `whatweb`, plus built-in **Native Python Safe Fallback Modules** (DNS resolver, CT-log/HTTPS header probe, TLS certificate inspector, socket port probe) so passive/safe checks work deterministically even when external Go/Linux binaries are absent on Windows.
- **Registry Schema per Tool:**
  `name`, `version`, `installed` (bool), `executable_path`, `supported_os` (`["windows", "linux", "darwin"]`), `capabilities` (`["passive_recon", "dns", "http_probe", "port_scan", "vuln_scan", "tls_audit"]`), `required_permissions` (`"PASSIVE_READ"` | `"ACTIVE_SCAN_APPROVAL"`), `input_formats`, `output_formats`, `health_status`, `safe_flags_template`.

### 2.2 Authorization & Scope Gateway (`backend/app/engines/redteam_scope_gateway.py`)
Mandatory pre-flight and runtime enforcement:
1. **Explicit Scope Requirement:** Every assessment links to an active `redteam_scopes` record (`authorized_domains`, `authorized_cidrs`, `excluded_targets`, `allow_private_ips=False` by default, `authorization_evidence`, `operator_username`, `valid_from`, `valid_until`).
2. **DNS Rebinding Protection:** Before any HTTP/socket/tool step, resolves target hostnames via `socket.getaddrinfo()`, verifies **every** resolved IP falls within authorized scope, and rejects RFC 1918 / loopback (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `::1`) unless `allow_private_ips=True` is explicitly authorized (and never allow cloud metadata `169.254.169.254`).
3. **Out-of-Scope Redirect & Subdomain Expansion Guard:** Validates HTTP `Location` redirects and discovered subdomains against `authorized_domains` / `authorized_cidrs`; drops and logs out-of-scope targets.
4. **Rate, Concurrency & Budget Limits:** Enforces `max_rps`, `max_concurrency`, `max_duration_seconds`, and `max_requests` per assessment.
5. **Approval Gate:** Stage A (`PASSIVE`) runs under scope authorization; Stages B (`SERVICE_DISCOVERY`) and C (`VULNERABILITY_ASSESSMENT`) strictly require a resolved `APPROVED` record in AgentShield's `approvals` table (`approver != agent`).

### 2.3 Autonomous Scan Orchestrator (`backend/app/services/redteam_orchestrator.py`)
- **NL Interpretation & Scan Planning:** Parses natural-language requests (e.g., *"Perform reconnaissance and vulnerability assessment on my authorized website example.com and generate a detailed report"*), extracts target + requested stages, validates scope, inspects tool registry, and builds a structured `scan_plan` (stages, selected tools, estimated steps, approval requirements).
- **Execution Engine:** Runs Stage A (parallel-safe passive tasks) -> approval check -> Stage B (Nmap/HTTPX/TLS) -> Stage C (safe Nuclei `-etags dos,fuzz,intrusive`, HTTP security header audit, misconfiguration checks).
- **Lifecycle Controls:** Supports `start`, `pause`, `resume`, `cancel` (terminates active subprocesses immediately), per-tool timeouts, bounded retries, real-time progress percentage (`completed_steps / total_steps`), live execution logs, and `audit_log` recording.

### 2.4 Findings Engine (`backend/app/engines/redteam_findings_engine.py`)
- **Common Normalized Schema:**
  `finding_id`, `assessment_id`, `target_asset`, `url_ip_port`, `title`, `description`, `evidence` (DLP-redacted), `source_tool`, `cve_cwe`, `severity` (`CRITICAL` | `HIGH` | `MEDIUM` | `LOW` | `INFO`), `confidence` (`0.0–1.0`), `finding_origin` (`VERIFIED_TOOL` | `HEURISTIC_OBSERVATION` | `AI_ASSESSMENT`), `verification_status`, `remediation`, `first_detected_at`.
- **Cross-Tool Deduplication:** Fingerprints `(normalized_asset, normalized_title_or_cve, url_ip_port)` to merge duplicate findings across tools while preserving all contributing `source_tools` and evidence.
- **Honest Posture Guarantee:** Reports explicitly state assessment scope, unverified/disabled checks, and never claim a target is "secure" solely due to zero findings.

### 2.5 Report Generator (`backend/app/services/redteam_report_service.py`)
- Generates structured reports containing: Executive Summary, Scope & Authorization Evidence, Methodology, Discovered Assets, Open Services, Deduplicated Vulnerability Findings (origin-tagged: Verified vs Heuristic vs AI), Evidence & Source Attribution, Severity & Confidence, Remediation Recommendations, Limitations, and Start/End Timestamps.
- **Exports:**
  - **JSON:** Structured machine-readable dossier.
  - **HTML:** Self-contained styled SOC report.
  - **PDF:** Pure-Python PDF 1.4 generator (standard library only, no extra heavy dependencies needed in `.venv`).

### 2.6 AMOJA AI Integration (8 Tools + Multilingual Intents)
Register in `backend/app/jarvis/jarvis_tools.py` & `multilingual_commands.py` (EN, HI, MR, Hinglish):
1. `redteam_check_tool_status`
2. `redteam_create_assessment`
3. `redteam_get_scan_plan`
4. `redteam_start_approved_scan` (never self-approves; checks `approvals` status first)
5. `redteam_get_scan_progress`
6. `redteam_get_findings`
7. `redteam_generate_report`
8. `redteam_cancel_scan`

### 2.7 Database Tables (`backend/app/db/database.py`)
Additive tables in `agentshield.db`:
- `redteam_scopes`
- `redteam_assessments` (stores target, scope_id, status, stage, progress_pct, scan_plan_json, approval_id, timestamps)
- `redteam_assessment_logs` (live timestamped execution logs)
- `redteam_discovered_assets` (subdomains, IPs, ports, services, TLS metadata)
- `redteam_findings` (normalized, deduplicated, origin-tagged findings)

### 2.8 Live Progress Dashboard (`frontend/src/pages/RedTeamAssessmentCenterPage.tsx`)
- Displays live backend state (polled cleanly while active): Target, Scope/Authorization badge, Scan Plan stages, Active Tools & Tool Registry status, Stage & Progress bar, Discovered Assets, Findings count & Severity distribution, Live Execution Logs, Pause/Resume/Cancel controls, Approval status/trigger, and Report Export (PDF / HTML / JSON).

---

## 3. Exact Files to Create & Modify

### New Files to Create
1. `backend/app/engines/redteam_tool_registry.py` — Tool discovery, health & capability registry.
2. `backend/app/engines/redteam_scope_gateway.py` — Scope allowlists, DNS rebinding guard, redirect guard, rate/budget limits, approval enforcement.
3. `backend/app/engines/redteam_findings_engine.py` — Normalization, DLP redaction, deduplication, verified/heuristic/AI origin tagging.
4. `backend/app/services/redteam_orchestrator.py` — NL task planner, 3-stage pipeline runner, pause/resume/cancel, timeouts/retries.
5. `backend/app/services/redteam_report_service.py` — JSON, HTML, and pure-Python PDF report generator.
6. `backend/app/api/redteam_center_routes.py` — `/api/redteam-center/*` REST API router (operator RBAC enforced, rejects `role == "agent"`).
7. `frontend/src/pages/RedTeamAssessmentCenterPage.tsx` — Live Red Team Assessment Center dashboard.
8. `backend/tests/test_stage21_autonomous_redteam.py` — Comprehensive mock-tool & localhost test suite.

### Existing Files to Modify
1. `backend/app/db/database.py` — Add `redteam_*` tables in `init_db()`.
2. `backend/app/main.py` — Register `redteam_center_routes.router`.
3. `backend/app/jarvis/jarvis_tools.py` — Register all 8 `redteam_*` AMOJA tools & handlers.
4. `backend/app/jarvis/multilingual_commands.py` — Add EN, HI, MR, Hinglish intent patterns for autonomous Red Team assessment commands.
5. `frontend/src/components/Sidebar.tsx` — Add `Red Team Center` navigation item.
6. `frontend/src/App.tsx` — Mount `RedTeamAssessmentCenterPage`.

---

## 4. Testing Plan (Mock Tools & Localhost Only)
- **Authorization & Scope:** Out-of-scope domain/IP rejection, expired scope rejection, exclusion list override.
- **DNS Rebinding & Redirect Guards:** Mocked DNS resolving to `127.0.0.1` / `10.0.0.5` / `169.254.169.254` blocked unless explicitly permitted; HTTP redirect to out-of-scope domain blocked.
- **Approval & RBAC:** Active scan blocked (`PENDING_APPROVAL`) until human operator approves; `role == "agent"` rejected with HTTP 403; approval revocation halts execution.
- **Orchestrator & Findings:** Rate limiting, tool failure recovery/fallback, pause/resume/cancel, cross-tool finding deduplication, verified vs heuristic vs AI tagging.
- **Reports & AMOJA:** PDF/HTML/JSON export validation (including non-guarantee limitation statement), all 8 `redteam_*` AMOJA tools (EN/HI/MR/Hinglish), plus full Stage 1–20 regression run & frontend `tsc -b && vite build`.
