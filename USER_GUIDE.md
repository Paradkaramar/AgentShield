# AgentShield — Enterprise User & Operator Guide

**Document Version:** 1.0.0 (Enterprise GA)  
**Date:** November 2026  
**Audience:** Security Operations Center (SOC) Analysts, AI Safety Engineers, IT Administrators  

---

## 1. Getting Started

AgentShield provides an intuitive single-pane-of-glass dashboard for monitoring autonomous AI agents, enterprise endpoints, and network threat activity.

### Logging In
1. Open your browser and navigate to the AgentShield dashboard (default: `http://localhost:5173`).
2. Log in with your authorized operator credentials:
   - **Default Admin Account:** `admin` / `admin123` (or configured via environment)
   - **Default Analyst Account:** `analyst` / `analyst123`
3. After logging in, you will land on the **Executive Security Dashboard**, presenting high-level fleet posture, active threat alerts, and AI guardrail telemetry.

---

## 2. Navigating Core Workspaces

### 2.1 Multi-Device Management & Fleet Posture
- **Accessing Fleet Inventory:** Navigate to **Fleet Management** in the sidebar.
- **Viewing Device Details:** Click on any enrolled device (e.g. `dev-win11-workstation-01`) to inspect:
  - Hardware specs (CPU cores, RAM, OS build)
  - Live posture score (0–100) and compliance tier (`COMPLIANT`, `WARNING`, `NON_COMPLIANT`)
  - Active listening ports, running processes, and open security alerts.
- **Zero Trust Access Evaluation:**
  - View resource-specific access gates (`prod-k8s-cluster`, `finance-database-core`).
  - Devices below the policy threshold (e.g., posture score < 85) are automatically blocked from accessing production assets.
- **Device Lifecycle Controls:**
  - **Pause:** Temporarily suspend telemetry collection without revoking credentials.
  - **Resume:** Reactivate monitoring for a paused device.
  - **Disconnect:** Decouple device from dashboard synchronization.
  - **Revoke:** Permanently revoke device credentials and bar all network access.
- **Staging Whitelisted Remote Commands:**
  - Select **Actions -> Execute Remote Command**.
  - Choose an authorized action (`RUN_DIAGNOSTIC_TRIAGE`, `GATHER_SYSTEM_LOGS`, `FLUSH_DNS_CACHE`, etc.).
  - Read-only diagnostics run immediately; modifying commands are forwarded to the **Approvals Queue** for operator authorization.

### 2.2 Live Threat Map & Network Intelligence
- **Interactive Threat Map:** Displays real-time inbound and outbound network flows plotted on a global geographic map.
- **Threat Intelligence & Reputation:**
  - Each external connection is categorized by reputation score and classification (`BENIGN_CLOUD`, `MALICIOUS_C2`, `TOR_EXIT_NODE`, `SUSPICIOUS_SCANNER`).
  - View autonomous system details (ASN), ISP, and country of origin.
- **Filtering Flows:** Filter network connections by:
  - Direction (`INBOUND`, `OUTBOUND`)
  - Protocol (`TCP`, `UDP`, `DNS`, `HTTPS`)
  - Severity / Anomaly status (`All Flows`, `Suspicious Only`, `Critical`).
- **Attack Path Graph:** Visualizes multi-hop lateral movement chains across internal nodes and external C2 targets.

### 2.3 AI Defense Center & Guardrails
- **Prompt Injection Defense:** Live monitoring of prompt inputs to AI agents. Malicious prompt patterns and indirect injections are intercepted and logged.
- **Canary Token Monitoring:** Monitors agent outputs for canary tokens (e.g., `CANARY-SHIELD-SEC-9941`). If an agent attempts to leak confidential system prompts, an immediate CRITICAL incident is raised.
- **Instruction Drift Analysis:** Compares an agent's current instructions against its approved baseline prompt. Alerts when drift exceeds 15%.
- **Shadow AI Discovery:** Identifies unauthorized consumer LLM usage (unapproved browser tabs or CLI processes querying public AI models).

### 2.4 Behavioral Incident Response (IR)
- **MITRE ATT&CK Mapping:** Security alerts are mapped directly to MITRE ATT&CK tactics (Execution, Persistence, Defense Evasion, Exfiltration).
- **Incident Playbooks & Containment:**
  - When an endpoint is compromised, operators can execute one-click containment:
    - **Isolate Network Interface:** Disconnects host from local network while maintaining management tunnel.
    - **Suspend Malicious Process:** Freezes offending process PID.
    - **Quarantine File:** Moves suspicious executable to secure quarantine vault.

### 2.5 Human-in-the-Loop Approval Queue
- **Privileged Action Gating:** Actions exceeding risk threshold 70 or modifying firewall rules are routed to **Approvals**.
- **Reviewing a Request:**
  - Inspect agent name, requested tool, target resource, and calculated risk score.
  - Review the AI's justification and safety evaluation.
- **Decision:** Click **Approve** (with optional operator notes) or **Reject**. Actions never execute silently without this explicit step.

### 2.6 AMOJA AI Assistant & Multilingual Investigation
- **Opening AMOJA:** Click the floating AMOJA assistant button or navigate to **AMOJA AI**.
- **Multilingual Support:** Interact naturally in English, Marathi (मराठी), Hindi (हिंदी), or Hinglish:
  - *"Check multi-device security fleet posture"*
  - *"सर्व नेटवर्क धोके आणि सतर्कता दाखवा"*
  - *"सिस्टम सुरक्षा स्थिति बताओ"*
- **Assisted Threat Investigation:** Ask AMOJA to investigate specific devices, explain attack paths in plain language, or suggest containment playbooks.

### 2.7 Disaster Recovery & Database Backups
- **Accessing Backups:** Navigate to **System -> Backup & Recovery** or use `/api/backup`.
- **Creating a Snapshot:** Click **Create Backup**; enter an optional descriptive label.
- **Verifying Integrity:** Select any cataloged backup and click **Verify Integrity** to confirm SHA-256 checksum and SQLite structure health.
- **Restoring from Backup:** In the event of catastrophic failure, enter confirmation code `CONFIRM_RESTORE` to roll back the database to a verified historical snapshot.

### 2.8 Cryptographic Audit Log
- **Viewing Log Entries:** Navigate to **Audit Ledger**.
- **Immutable Proof:** Each record displays timestamp, actor, action, target resource, and SHA-256 block hash.
- **Verify Ledger:** Click **Verify Audit Integrity** to recompute the entire blockchain from Genesis to the latest block.
