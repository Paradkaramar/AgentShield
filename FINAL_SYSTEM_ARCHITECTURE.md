# AgentShield — Final Enterprise System Architecture

**Document Version:** 1.0.0 (Enterprise GA)  
**System:** AgentShield Zero-Trust AI Agent Security & Fleet Control Plane  
**Architecture Classification:** Multi-Tier Distributed Security & Governance Engine  

---

## 1. System Overview

AgentShield provides real-time defense, behavioral monitoring, zero-trust access control, and compliance governance for enterprise AI agents and distributed endpoint devices. It addresses the complete lifecycle of autonomous systems—from local device telemetry and network egress inspection to LLM prompt guardrails and forensic reverse engineering.

```mermaid
flowchart TD
    subgraph Clients["Presentation & Client Layer"]
        UI["Web Dashboard\n(React 18 + TS + Vite)"]
        DESK["Desktop Agent\n(Electron + Tray + IPC)"]
        EXT["Browser Shield\n(Chrome Extension)"]
    end

    subgraph SecurityGate["Ingress & Perimeter Defense"]
        WAF["Layer 2: Application Firewall\n(OWASP CRS, Rate Limiter, CSP)"]
        AUTH["Auth & Session Gateway\n(JWT, Device HMAC, RBAC)"]
    end

    subgraph CoreServices["Control Plane Services (FastAPI)"]
        ENDP["Endpoint & Multi-Device Manager"]
        ZT["Zero Trust Policy Engine"]
        NET["Network Intelligence & Live Threat Map"]
        AMOJA["AMOJA AI Multilingual Orchestrator"]
        IR["Behavioral Threat & Incident Response"]
        BACKUP["Disaster Recovery & Backup Engine"]
    end

    subgraph StorageLayer["Data & Reliability Layer"]
        DB[(SQLite WAL Database\nCompound Indexes)]
        BACKUPS[(Atomic Snapshot Backups\nSHA-256 Catalog)]
        AUDIT[(Cryptographic Hash Ledger\nBlockchain-Style Audit Trail)]
    end

    Clients --> WAF
    WAF --> AUTH
    AUTH --> CoreServices
    CoreServices --> StorageLayer
```

---

## 2. Layer-by-Layer Architectural Breakdown

### 2.1 Presentation & Client Layer
1. **Web Dashboard (`frontend/`):**
   - Built with **React 18**, **TypeScript**, and **Vite**.
   - Modular navigation across 20 functional views: Dashboard, Fleet Management, Live Threat Map, AI Defense Center, Behavioral IR, File Explorer, Policy Engine, Incident Timeline, Knowledge Base, and Audit Log.
   - **Performance Optimized:** Configured with Rollup `manualChunks` code splitting (`vendor-react`, `vendor-icons`), reducing initial chunk footprint.
2. **Desktop Endpoint Agent (`desktop/`):**
   - Built with **Electron**, providing background system tray integration and auto-start capability.
   - Secure IPC communication (`contextBridge` and preload scripts) preventing renderer privilege escalation.
   - Local device telemetry agent collecting CPU, memory, active network interfaces, listening sockets, and process hash observations.
3. **Browser Shield (`extension/`):**
   - Manifest V3 Chrome Extension monitoring browser tab activity, credential injection vectors, and unauthorized cloud LLM usage.

### 2.2 Ingress & Perimeter Defense Layer
1. **Application Firewall (`backend/app/firewall/app_firewall.py`):**
   - Real-time ASGI middleware inspecting incoming requests for OWASP Top 10 injection vectors (SQLi, XSS, Path Traversal, OS Command Injection).
   - URL-decoding evasion prevention (`urllib.parse.unquote`).
   - Sliding-window rate limiting per IP (`WAFRateLimiter`).
   - Hardened defensive response headers: HSTS, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, strict CSP.
   - Sensitive header and payload scrubbing (passwords, JWTs, API keys).
2. **Authentication & Authorization Gateway:**
   - User authentication via Argon2/bcrypt hashed credentials and HS256 JWT tokens.
   - Device enrollment with one-time registration tokens and HMAC-SHA256 authenticated sessions.
   - Role-Based Access Control (RBAC): `admin`, `security_analyst`, `compliance_auditor`, `device_operator`.

### 2.3 Control Plane & Core Security Engines
1. **Multi-Device Management & Fleet Posture (`multi_device_routes.py`, `device_posture_engine.py`):**
   - Centralized device inventory tracking OS version, hardware specs, network interfaces, and compliance status.
   - Dynamic posture scoring (0–100) evaluating OS health, disk space, listening ports, and unhandled security alerts.
2. **Zero Trust Access Governance (`evaluate_zero_trust_access`):**
   - Policy-driven access gating for critical enterprise resources (`prod-k8s-cluster`, `finance-database-core`, `internal-git-repos`).
   - Evaluates device posture score, device group membership, authorized CIDR subnets, and step-up operator approval requirements.
3. **Network Intelligence & Live Threat Map (`network_intel_routes.py`, `network_monitor.py`):**
   - Authorized passive connection monitoring without inspecting private payload contents.
   - IP and domain reputation scoring using threat intelligence feeds.
   - GeoIP geolocation resolution (latitude, longitude, country, ISP/ASN).
   - Attack path graph correlation and interactive Threat Map visualization.
4. **Behavioral Threat Detection & Incident Response (`behavioral_ir_routes.py`):**
   - Endpoint process anomaly detection (unusual parent-child relationships, unexpected high-privilege execution).
   - Automated incident containment: process suspension, interface isolation, credential suspension.
5. **AMOJA AI & Multilingual Defense Orchestrator (`jarvis_routes.py`, `multilingual_commands.py`):**
   - Multi-model router supporting local Ollama models (e.g. `dolphinlabs/qwen3.5-uncensored:latest`) and secure cloud fallbacks.
   - Native multilingual natural-language understanding across English, Marathi, Hindi, and Hinglish.
   - Prompt-injection screening and canary token leak tracking.
   - Human-in-the-Loop approval queues for privileged actions.

### 2.4 Data Persistence & Reliability Layer
1. **High-Throughput SQLite Storage (`agentshield.db`):**
   - Configured with Write-Ahead Logging (`PRAGMA journal_mode = WAL`) and `PRAGMA synchronous = NORMAL`.
   - `busy_timeout = 5000ms` and `timeout = 30.0s` preventing lock contention under concurrent multi-threaded workloads.
   - **Enterprise Compound Indexes:**
     - `idx_dev_health_ts`: `(device_id, timestamp)`
     - `idx_dev_alerts_status`: `(device_id, status, severity)`
     - `idx_dev_procs_susp`: `(device_id, is_suspicious, observed_at)`
     - `idx_dev_conns_susp`: `(device_id, is_suspicious, observed_at)`
     - `idx_events_agent_time`: `(agent_id, created_at)`
     - `idx_audit_time`: `(timestamp, actor)`
     - `idx_flows_device_proto`: `(device_id, protocol, first_seen)`
     - `idx_fw_events_time`: `(action, timestamp)`
2. **Disaster Recovery & Atomic Backup Engine (`app.db.backup`):**
   - Point-in-time zero-downtime snapshots using SQLite's online backup API.
   - Automatic SHA-256 integrity verification and metadata cataloging.
   - Pre-restore safety snapshot creation prior to executing any database restore.
3. **Cryptographic Audit Ledger (`audit_log`):**
   - Chained SHA-256 blockchain ledger ensuring mathematical proof of log non-tampering.

---

## 3. API Route Topology

The AgentShield backend exposes over 30 modular REST API routers:

| Router Prefix | Primary Responsibility |
|:---|:---|
| `/api/auth` | User login, registration, token refresh, and password management |
| `/api/agents` | Agent registration, tool bindings, instruction baselines, and drift checks |
| `/api/actions` | Agent action execution, risk assessment, and policy enforcement |
| `/api/approvals` | Human-in-the-Loop pending approval queue and authorization decisions |
| `/api/endpoint` | Device enrollment, heartbeat telemetry, granular consent, and host controls |
| `/api/devices` | Multi-device fleet inventory, Zero Trust evaluations, and remote commands |
| `/api/network` | Live network monitoring, active connections, and traffic anomalies |
| `/api/network-intel` | Geolocation, IP reputation intelligence, attack paths, and threat map |
| `/api/firewall` | 3-Layer firewall configuration, rule management, and event history |
| `/api/defense` | AI Defense Center: canary tokens, prompt injection, and shadow AI |
| `/api/behavioral-ir` | Behavioral threat detection, anomaly scoring, and incident containment |
| `/api/jarvis` | AMOJA AI assistant tools, multilingual intent, and voice commands |
| `/api/backup` | Database backup creation, integrity verification, and disaster restore |
| `/api/audit` | Cryptographic audit ledger query and blockchain verification |

---

## 4. Security Boundaries & Zero Trust Verification

1. **Least-Privilege Authorization:** No component operates with unconstrained administrative privileges. Every remote action requires matching granular consent, compliant posture score, and explicit operator approval.
2. **Network Isolation:** Sensitive endpoints (database, remote command dispatch) are bound strictly to localhost loopback interfaces (`127.0.0.1`) and private management subnets.
3. **Fail-Closed Design:** In the event of network disruption, sensor failure, or ambiguous policy match, Zero Trust gates default to `BLOCK` rather than permissive allow.
