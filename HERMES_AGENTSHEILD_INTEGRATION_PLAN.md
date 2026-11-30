# HERMES_AGENTSHEILD_INTEGRATION_PLAN.md

**Document Status:** Phase 1 — Complete Architecture Audit & Integration Proposal (Awaiting Approval)  
**Date:** November 30, 2026  
**Upstream Audited:** `https://github.com/NousResearch/hermes-agent.git` (MIT License)  
**Target Platform:** AgentShield v1.0.0 (Windows 10/11, Electron 33 + React/Vite + Python 3.14 FastAPI)  

> **Design Principle:** **AMOJA AI** remains the central orchestrator, user-facing assistant, and security policy decision point. **Hermes Agent** is integrated strictly as a **specialized, isolated AI execution runtime** for complex multi-step reasoning, document/skill workflows, and controlled sub-tasks. Hermes **cannot** bypass AgentShield's Permission Gateway, Policy Engine, Approval Queue, or Audit Ledger.

---

## 1. Hermes Architecture Analysis

Inspection of the official `NousResearch/hermes-agent` repository reveals a modular, mixin-composed agent runtime:

- **Core Execution Loop (`run_agent.py` — `AIAgent`):**
  - Composed via 14 mixins (`ClientLifecycleMixin`, `StreamDeliveryMixin`, `SessionPersistenceMixin`, `CompressionFacadeMixin`, `TurnFacadeMixin`, etc.) with `init_agent` in `agent/agent_init.py`.
  - Supports multi-turn tool calling, segmented parallel/sequential tool dispatch (`_execute_tool_calls`, `_plan_tool_batch_segments`), context compression (`context_compressor`), and run/iteration budgets (`iteration_budget`, `run_budget_seconds`).
- **Tool Registry & Toolsets (`tools/registry.py`, `toolsets.py`):**
  - Thread-safe registry (`register`, `deregister`) with JSON Schema validation, `check_fn` gating, `execution_timeout`, and profile scoping.
  - Named toolsets (`_HERMES_CORE_TOOLS`, `_CODING_TOOLS`, `_HERMES_WEBHOOK_SAFE_TOOLS`, `web`, `file`, `terminal`, `skills`, `browser`, `cronjob`, `memory`, `mcp-*`).
- **Provider & Model Routing (`agent/`, `providers/`, `agent/agent_init_ollama.py`):**
  - Supports OpenAI-compatible endpoints, Anthropic adapter (`agent/anthropic_adapter.py`), and local Ollama servers (`query_ollama_num_ctx`, `is_local_server`, compressor clamping to `num_ctx`).
- **Skills, Plugins & Persistent Memory (`tools/memory_tool.py`, `skills/`, `hermes_state.py`):**
  - Experience-driven skill creation/editing (`skills_list`, `skill_view`, `skill_manage`), persistent memory (`memory`), SQLite session recall (`session_search`, `hermes_state.py`).
- **Subagents & Cron (`tools/delegate_tool.py`, `cron/`):**
  - Background/joined subagent delegation (`_dispatch_delegate_task`) with depth limits (`_delegate_depth`) and `croniter`-based scheduled jobs (`cron/scheduler.py`).
- **Terminal Execution Backends (`tools/environments/`):**
  - Pluggable execution targets: `local.py` (host spawn-per-call with Windows `_IS_WINDOWS` support and env sanitization), `docker.py`, `ssh.py`, `modal.py`, `daytona.py`, `vercel_sandbox.py`.
- **Messaging Gateway & MCP (`gateway/`, `optional-mcps/`):**
  - Built-in adapters for external chat platforms (Telegram, Matrix, Weixin, QQBot, etc.) and external MCP subprocesses.
- **Hermes Security Model (`SECURITY.md`, `tools/approval.py`, `tools/approval_yolo.py`):**
  - `SECURITY.md` §2.2 explicitly states: *"The only security boundary against an adversarial LLM is the operating system. Nothing inside the agent process constitutes containment — not the approval gate, not output redaction, not any pattern scanner, not any tool allowlist."*
  - Includes `HERMES_YOLO_MODE` (`_YOLO_MODE_FROZEN`) and per-session `/yolo` toggles (`tools/approval_yolo.py`) which bypass approval checks if enabled.
- **Dependencies & License (`pyproject.toml`, `LICENSE`):**
  - **License:** MIT License (`Copyright (c) 2025 Nous Research`).
  - **Python:** `requires-python = ">=3.11,<3.15"` (explicitly targets **Python 3.14** with pinned wheels such as `openai==2.54.0`, `pydantic==2.14.1`, `httpx[socks]==0.28.1`, `cryptography==50.0.2`, `croniter==6.2.4`, `firecrawl-anydoc==0.2.4`, `ruamel.yaml==0.18.16`).
  - **Windows Setup (`setup-hermes.ps1`):** Uses `uv` + `pm` (`pm/lock.json`) to provision an isolated Python environment under `%USERPROFILE%\.hermes\tools`.

---

## 2. Existing AgentShield Components to Reuse

AgentShield v1.0.0 already provides enterprise-grade governance and security primitives that must wrap Hermes without duplication:

| Component | AgentShield Module | Reuse Role in Hermes Integration |
|:---|:---|:---|
| **Central Orchestrator** | `backend/app/engines/orchestrator.py` | Registers Hermes as a specialized runtime agent (`hermes-runtime-01`) in `orchestrator_agents`; routes multi-step plans from AMOJA AI to Hermes. |
| **AMOJA AI Service & Tools** | `backend/app/jarvis/jarvis_service.py`, `jarvis_tools.py`, `multilingual_commands.py` | Remains the sole user-facing NLP/voice interface (EN/HI/MR/Hinglish); decides when to delegate specialized tasks to Hermes. |
| **Approval Engine** | `backend/app/api/approvals_routes.py`, `approvals` table | Enforces Human-in-the-Loop approval for any sensitive Hermes action, file write, or generated skill activation (`approved = 1` required). |
| **Policy & WAF Engine** | `backend/app/api/policy_routes.py`, `backend/app/engines/policy_engine.py`, `backend/app/firewall/app_firewall.py` | Evaluates Zero-Trust policies and scans all inputs/outputs for prompt injection and OWASP patterns. |
| **DLP & Redaction** | `backend/app/engines/dlp.py` | Redacts PII, API keys, and tokens from context passed to Hermes and results returned from Hermes. |
| **Cryptographic Audit** | `backend/app/core/audit.py`, `audit_log` table | Records SHA-256 hash-chained audit entries for every delegation, tool request, approval, skill review, and kill-switch event. |
| **Auth & Device Identity** | `backend/app/core/auth.py`, `backend/app/services/device_auth_service.py` | Revalidates user JWT and RBAC roles (`admin`, `security_analyst`, `operator`) before any Hermes execution. |
| **Desktop Lifecycle** | `desktop/main.js`, `desktop/preload.js` | Supervises local loopback child processes and enforces Electron `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`. |

---

## 3. Hermes Capabilities to Integrate

1. **Multi-Step `AIAgent` Reasoning Loop:** Complex analytical, research, and code/document synthesis tasks delegated by AMOJA AI with strict `iteration_budget` and `run_budget_seconds`.
2. **Document Extraction (`firecrawl-anydoc` / `read_file`):** Read-only parsing of approved files (PDF, Office, Markdown, logs) within AgentShield-whitelisted directories.
3. **Structured Subagent Planning (`todo_list`, `delegate_task` with depth cap):** Internal task decomposition returning structured JSON summaries to AMOJA AI.
4. **Scoped Local Ollama & Provider Routing:** Reuse AgentShield's configured local Ollama (`127.0.0.1:11434`) or operator-configured provider settings without importing external credentials.
5. **Skill Drafting (Read/Draft-Only Mode):** Hermes may *propose* a new skill draft into a quarantine staging area; execution/installation requires explicit AgentShield operator approval.
6. **Isolated Session Memory:** Hermes-only working memory stored in a separate Hermes SQLite database (`hermes_runtime.db`), completely isolated from AgentShield security/audit tables.

---

## 4. Capabilities That Should Remain Disabled

To satisfy Zero-Trust and Windows release security requirements, the following Hermes capabilities **must be hard-disabled** at runtime initialization and via `disabled_toolsets`:

1. **YOLO Mode & Self-Approval (`HERMES_YOLO_MODE`, `/yolo`, `tools/approval_yolo.py`):** Hard-locked to `false`; stripped from environment and blocked in runtime wrapper.
2. **Unrestricted Terminal & Process Tools (`terminal`, `process_manage`, `execute_code`):** Disabled by default (`disabled_toolsets: ["terminal", "code_execution"]`). Any future command execution must route through AgentShield's Permission Gateway and Approval Queue.
3. **Browser Automation & Computer Use (`browser_*`, `computer_use`):** Disabled by default to prevent unauthorized desktop/browser control or credential vault access (`browser_vault`).
4. **External Messaging Gateway (`gateway/platforms/*`):** Telegram, Matrix, Weixin, QQBot, and webhook listeners disabled; zero external listeners or public ports.
5. **Unrestricted MCP Subprocesses (`mcp-*`):** Disabled by default unless an MCP server is explicitly allowlisted and approved by an administrator.
6. **Autonomous Cron (`cronjob_manage`) & Self-Modifying Skill Execution (`skill_manage` write/exec):** Disabled from unattended execution; skill drafts require human approval before activation.
7. **Automatic Credential Harvesting:** Hermes must never auto-import `~/.ssh`, browser profiles, `.env` secrets, or AgentShield `SECRET_VAULT` entries.

---

## 5. Integration Architecture Diagram

```mermaid
flowchart TB
    User["Operator / Analyst (Electron UI / Voice / REST)"]
    
    subgraph Electron ["Electron Desktop Shell (Sandbox + ContextIsolation)"]
        UI["React + Vite Control Plane (127.0.0.1:5173)"]
    end

    subgraph AgentShieldCore ["AgentShield FastAPI Control Plane (127.0.0.1:8000 | Backend .venv)"]
        Auth["Auth & RBAC Revalidation"]
        AMOJA["AMOJA AI Central Orchestrator (jarvis_service + orchestrator)"]
        Gateway["AgentShield Permission & DLP Gateway"]
        Policy["Policy Engine + Prompt Injection / WAF"]
        Approvals["Human-in-the-Loop Approval Queue"]
        Audit["SHA-256 Cryptographic Audit Ledger"]
        Supervisor["Hermes Process Supervisor & Kill Switch"]
    end

    subgraph HermesIsolated ["Hermes Isolated Runtime (Separate Process & .venv_hermes | 127.0.0.1:8010)"]
        IPCServer["Authenticated Localhost Worker API (HMAC/Bearer Ephemeral Token)"]
        HermesAgent["Hermes AIAgent (Disabled: terminal, browser, gateway, yolo, mcp)"]
        HermesMem["Isolated Hermes Memory DB (hermes_runtime.db)"]
        SkillQuarantine["Skill Draft Quarantine Folder"]
    end

    User --> UI --> Auth --> AMOJA
    AMOJA -->|"1. Delegate Complex Task"| Gateway
    Gateway --> Policy
    Gateway -->|"2. Redacted Prompt + Scoped Dir"| IPCServer
    IPCServer --> HermesAgent
    HermesAgent <--> HermesMem
    HermesAgent -->|"Propose Sensitive Action / Skill"| Gateway
    Gateway -->|"Risk >= Threshold"| Approvals
    Approvals -->|"Operator Approve/Reject"| Gateway
    HermesAgent -->|"3. Structured JSON Result"| Gateway
    Gateway -->|"DLP Scan + Audit"| Audit
    Gateway -->|"4. Synthesized Multilingual Reply"| AMOJA
    Supervisor -.->|"Health / SIGTERM / Kill Switch"| HermesIsolated
```

---

## 6. API and IPC Design

### 6.1 AgentShield Public-to-Localhost REST API (`backend/app/api/hermes_routes.py`, port `8000`)
All endpoints require valid AgentShield JWT + RBAC (`admin`, `security_analyst`, or `operator`):
- `GET /api/hermes/status`: Returns runtime process health, PID, uptime, active toolsets, disabled toolsets, and kill-switch state.
- `POST /api/hermes/delegate`: Submits a scoped task from AMOJA AI (or UI) with `task_prompt`, `allowed_paths[]`, `max_iterations`, `timeout_sec`. Revalidates user permissions and DLP-redacts inputs before forwarding.
- `GET /api/hermes/tasks/{task_id}`: Polls task progress, structured output, and any pending AgentShield approval requests.
- `POST /api/hermes/skills/pending`: Lists skill drafts staged in quarantine awaiting operator approval.
- `POST /api/hermes/skills/{draft_id}/decision`: Approves or rejects a quarantined skill draft (creates `audit_log` entry).
- `POST /api/hermes/kill-switch`: Immediately terminates the Hermes worker process (`taskkill /T /F`), cancels active tasks, and records a `CRITICAL` audit event.

### 6.2 Internal Loopback IPC (`AgentShield <-> Hermes Worker`, `127.0.0.1:8010` or ephemeral loopback port)
- **Authentication:** Ephemeral 256-bit random HMAC/Bearer secret generated in-memory by AgentShield's `HermesProcessSupervisor` at spawn time and passed via stdin/inherited pipe (never written to disk or `.env`).
- **Transport:** Loopback HTTP (`127.0.0.1`) or named pipe with strict request schema:
  - `POST /internal/run`: Executes `AIAgent.run_conversation(...)` with `disabled_toolsets`, `cwd` locked to an approved workspace subfolder, and `HERMES_YOLO_MODE=0`.
  - `GET /internal/health`: Returns worker readiness and memory usage.
  - `POST /internal/shutdown`: Graceful shutdown trigger.
- **Tool Callback Interception:** Any Hermes tool call attempting filesystem write or sensitive action intercepts via a custom `AgentShieldToolProxy` callback inside the worker, returning `PENDING_APPROVAL:<approval_id>` to pause rather than executing locally.

---

## 7. Runtime Installation and Lifecycle Design

1. **Separate Python Virtual Environment:**
   - AgentShield production stays in `backend\.venv`.
   - Hermes runs in a dedicated `hermes_runtime\.venv` provisioned separately (pinned to Python 3.14, matching Hermes's `>=3.11,<3.15` requirement and AgentShield's Python 3.14.7 runtime).
2. **Process Lifecycle (`HermesProcessSupervisor`):**
   - **Lazy or Supervised Start:** Started on-demand when AMOJA AI delegates a Hermes task (or via Settings toggle) to preserve RAM on startup.
   - **Startup Hardening:** Launches with stripped environment (`local_env_policy` + stripping `AGENTSHIELD_JWT_SECRET`, `SECRET_VAULT`, cloud keys), `HERMES_HOME` pointed to `%LOCALAPPDATA%\AgentShield\hermes_home` (isolated from user `~/.hermes`), and `HERMES_YOLO_MODE=0`.
   - **Kill Switch & Shutdown:** `before-quit` in `desktop/main.js` and FastAPI `lifespan` shutdown terminate `hermes_runtime` process tree cleanly.

---

## 8. Database Changes (AgentShield `agentshield.db` vs. Isolated `hermes_runtime.db`)

- **Strict Separation:** Hermes conversational memory and trajectory logs remain in `%LOCALAPPDATA%\AgentShield\hermes_home\hermes_runtime.db` so Hermes never queries or mutates `agentshield.db`.
- **Additive Tables in `agentshield.db` (non-breaking):**
  1. `hermes_delegated_tasks` (`task_id`, `requested_by`, `session_id`, `goal`, `allowed_paths_json`, `status`, `approval_id`, `result_summary`, `created_at`, `completed_at`).
  2. `hermes_skill_quarantine` (`draft_id`, `skill_name`, `content_sha256`, `file_path`, `status` [`PENDING` | `APPROVED` | `REJECTED`], `reviewed_by`, `created_at`, `reviewed_at`).
- **Existing `orchestrator_agents` Table:** Seed 1 row for `hermes-runtime-01` (`role="specialized_reasoning"`, `enabled=1`).

---

## 9. Frontend Dashboard Design

Add a dedicated **"Hermes Runtime"** panel/tab under Control Plane (plus status badge inside **AMOJA AI Assistant**):
1. **Runtime Status & Kill Switch Card:** Live PID, memory usage, active/disabled toolsets list, Start/Stop button, and red **Emergency Kill Switch** button.
2. **Delegated Tasks Monitor:** Table of tasks delegated by AMOJA AI to Hermes with status (`RUNNING`, `PAUSED_FOR_APPROVAL`, `COMPLETED`, `KILLED`), duration, and structured result preview.
3. **Quarantined Skill Review Queue:** Diff/content viewer for any Hermes-proposed skill with **Approve** / **Reject** buttons tied directly to `/api/approvals`.
4. **Scoped Directory Policy Control:** UI to view/set approved read-only directories passed to Hermes.

---

## 10. Security Threat Model

| Threat Vector | Impact | Mitigation in Proposed Architecture |
|:---|:---|:---|
| **Prompt Injection via External Document** | Attacker embeds instructions in a PDF/HTML to exfiltrate files or run shell commands. | `terminal`, `browser`, `execute_code`, `gateway`, and `mcp` are disabled; path allowlist enforced by AgentShield; DLP scans all outputs. |
| **Privilege Escalation / Self-Approval** | Hermes attempts to set `HERMES_YOLO_MODE=1` or approve its own `approvals` row. | Hermes runs in an OS-isolated process with no write access to `agentshield.db`; `approvals` decisions require an authenticated human JWT. |
| **Credential Theft from Host / AgentShield** | Hermes reads `SECRET_VAULT`, `.env`, or `~/.ssh` and leaks them in output. | Worker spawns with stripped environment variables; filesystem scoped to approved dirs only; DLP redacts `sk-*`, `Bearer`, passwords. |
| **Supply-Chain / Dependency Conflict** | Merging Hermes's pinned packages (`pydantic==2.14.1`, `httpx==0.28.1`) breaks AgentShield. | Separate `hermes_runtime\.venv` prevents all dependency conflicts and supply-chain cross-contamination. |
| **Runaway Loop / Resource Exhaustion** | Recursive subagent or infinite tool loop consumes CPU/RAM/LLM quota. | Enforce `iteration_budget`, `run_budget_seconds`, `_delegate_depth` cap, and one-click Kill Switch (`taskkill /T /F`). |
| **Unauthorized Network Exposure** | Hermes gateway opens a public webhook or bot listener. | `gateway` and `cron` disabled; IPC binds strictly to `127.0.0.1` with ephemeral in-memory auth token. |

---

## 11. Testing Strategy

1. **Unit & Contract Tests (`backend/tests/test_hermes_integration.py`):**
   - Verify `HermesProcessSupervisor` spawns with `HERMES_YOLO_MODE=0`, stripped secrets, and ephemeral auth token.
   - Verify disabled toolsets (`terminal`, `browser`, `computer_use`, `cronjob`, `gateway`) are rejected if invoked.
   - Verify path traversal outside `allowed_paths` is blocked before reaching Hermes.
   - Verify Hermes cannot approve its own `approvals` or `hermes_skill_quarantine` records.
2. **Integration & Kill-Switch Tests:**
   - AMOJA AI delegates a benign document/reasoning task -> receives structured JSON -> DLP-scans -> logs to `audit_log`.
   - Trigger `/api/hermes/kill-switch` mid-task -> verify worker PID terminates within 2 seconds and `audit_log` records `HERMES_KILL_SWITCH`.
3. **Regression Suite:**
   - Re-run all 541+ existing AgentShield tests + frontend `tsc -b && vite build` to ensure zero regressions.

---

## 12. Performance Impact

- **Disk / Installer Size:**
  - Separate `hermes_runtime\.venv` + `hermes-agent` source adds ~180–260 MB uncompressed (~70–100 MB compressed in installer). Recommend **optional/on-demand runtime download or modular installer component** to keep core `AgentShield-Setup-1.0.0.exe` lean.
- **Startup Time:**
  - **0 ms impact** on core AgentShield startup if Hermes uses lazy on-demand launch (starts only when AMOJA AI delegates a task or operator clicks Start).
- **RAM Footprint:**
  - Idle (lazy): 0 MB.
  - Active Hermes worker process: ~150–300 MB Python RSS (plus Ollama VRAM/RAM if local LLM is active).

---

## 13. Phased Implementation Plan

1. **Phase A — Isolated Runtime & Supervisor:** Provision `hermes_runtime\.venv`, create `hermes_bridge/worker.py` (locking down `disabled_toolsets`, `HERMES_YOLO_MODE=0`, loopback HMAC auth), and build `HermesProcessSupervisor` in `backend/app/services/hermes_supervisor.py`.
2. **Phase B — Database, Gateway & AMOJA Delegation:** Add `hermes_delegated_tasks` and `hermes_skill_quarantine` tables, register `hermes-runtime-01` in `orchestrator.py`, add `delegate_to_hermes` tool in `jarvis_tools.py`, and implement `backend/app/api/hermes_routes.py`.
3. **Phase C — Frontend Dashboard & Electron Shutdown Hooks:** Build `HermesRuntimePage.tsx`, wire into `Sidebar.tsx` / `App.tsx`, and add Hermes process cleanup to `desktop/main.js` `before-quit`.
4. **Phase D — Security Audit, Testing & Packaging Review:** Execute unit/integration/kill-switch tests, verify zero regressions on existing 541 backend tests, and evaluate optional installer bundling.

---

## 14. Risks & Unresolved Compatibility Issues

1. **Upstream Pinning & Windows Wheels:** Hermes pins exact versions (`ruamel.yaml.clib==0.2.15`, `cryptography==50.0.2`, `pydantic==2.14.1`) for Python 3.14; offline/air-gapped installation requires pre-cached wheels or `uv.lock` mirroring.
2. **Windows Terminal & Signal Handling:** Even with `terminal` disabled, Python subprocess tree termination on Windows requires `taskkill /PID <pid> /T /F` (since `SIGTERM` does not reliably propagate to child trees on Win32).
3. **Installer Size Growth:** Bundling a second Python `.venv` inside `AgentShield-Setup-1.0.0.exe` would push the installer from 162.5 MB to ~240–260 MB unless packaged as an optional post-install module.
4. **MIT Attribution Notice:** `NousResearch/hermes-agent` is MIT-licensed (`Copyright (c) 2025 Nous Research`); `THIRD_PARTY_NOTICES.md` must include the MIT license text upon integration.
