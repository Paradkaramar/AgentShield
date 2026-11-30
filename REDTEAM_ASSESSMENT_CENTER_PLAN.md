# REDTEAM_ASSESSMENT_CENTER_PLAN.md

**Document Status:** Phase 1–4 Architecture & Integration Plan (Awaiting Operator Approval)  
**Date:** November 30, 2026  
**Reference Repository:** `https://github.com/A-poc/RedTeam-Tools` (150+ categorized tools & tips)  
**Target Platform:** AgentShield v1.0.0 RC (Windows 10/11, FastAPI + React/TypeScript + Electron + AMOJA AI)  

> **Strict Defensive & Authorization Mandate:** This extension provides **authorized, scope-locked, read-only/passive-first** security posture validation and vulnerability assessment to strengthen AgentShield's Defense Center. Credential theft, phishing frameworks, persistence, C2 deployment, EDR evasion, and exfiltration tools are **explicitly excluded and blocked**.

---

## 1. Phase 1: Existing vs. Missing Functionality in AgentShield

### 1.1 Existing Reusable Capabilities
| Module | Existing Implementation | Current Scope |
|:---|:---|:---|
| **Authorized Network Discovery** | `backend/app/engines/nmap_engine.py`, `globe_routes.py` | Safe Nmap profiles (`ping_sweep`, `quick_ports`, `service_discovery`) with `validate_target_scope()`, RFC 1918 / loopback enforcement, and async socket fallback. |
| **Synthetic Red-Team Lab** | `backend/app/api/simulation_routes.py`, `engines/simulation.py`, `frontend/src/pages/RedTeamPage.tsx` | Runs synthetic prompt-injection/policy scenarios against registered AI agents (`evaluate_action`). |
| **Network Intelligence** | `backend/app/api/network_intel_routes.py`, `threat_intel_service.py`, `traffic_anomaly_engine.py` | Threat reputation lookup, DNS/flow anomaly detection, attack-path correlation, operator-only RBAC (`require_network_operator`). |
| **Endpoint & Multi-Device** | `backend/app/engines/defense_center.py`, `device_posture_engine.py`, `endpoint_routes.py` | Enrolled device posture scoring, process/port telemetry, consent verification (`device_consent_records`). |
| **Behavioral IR & Playbooks** | `backend/app/api/behavioral_ir_routes.py`, `attack_chain_engine.py` | Attack-chain correlation and approval-gated defensive containment playbooks. |
| **Governance & Audit** | `approvals_routes.py`, `policy_routes.py`, `core/audit.py` | Human-in-the-Loop `approvals` queue, Policy-as-Code YAML validation, and SHA-256 hash-chained `audit_log`. |

### 1.2 Missing Functionality (To Be Built in Red Team Assessment Center)
1. **Formal Assessment Scope & Authorization Manager:** Signed CIDR/domain allowlists, time-bound authorization windows (`valid_from` / `valid_until`), rate-limit/concurrency budgets, and active-scan approval gates.
2. **Passive OSINT & Attack-Surface Discovery:** Read-only DNS/WHOIS/CT-log (`crt.sh` / `dnsrecon` / `spoofcheck` SPF/DMARC) and asset-surface correlation without touching unauthorized external hosts.
3. **Authorized Vulnerability Assessment:** Safe, non-destructive template scanning (ProjectDiscovery `nuclei` with `-severity info,low,medium,high` and rate-limiting, excluding DoS/exploit templates).
4. **Windows Security Posture Audit:** Read-only host configuration checks (unquoted service paths, AppLocker rules, SMB signing, Defender status, UAC/RDP posture) via `Seatbelt`-style WMI/registry inspection.
5. **Active Directory Security Assessment:** Read-only AD posture ingestion (`PingCastle` / `BloodHound` JSON/SharpHound read-only collector ingestion) for misconfiguration scoring without Kerberoasting or token forgery.
6. **Evidence, Findings & Remediation Reporting:** Normalized CVSS/risk-scored findings linked to evidence artifacts, remediation playbooks, and direct Defense Center correlation.
7. **AMOJA AI Assessment Assistant:** Multilingual explanation, scope pre-flight validation, and executive remediation summaries (strictly blocked from self-approving active scans).

---

## 2. Phase 2: Classification of `A-poc/RedTeam-Tools` & Compatibility Matrix

### 2.1 Classification into Assessment Categories

| Category | Reference Tools in `A-poc/RedTeam-Tools` | Assessment Policy |
|:---|:---|:---|
| **1. Passive Reconnaissance** | `crt.sh`, `certSniff`, `dnsrecon`, `spoofcheck`, `AORT`, `Shodan.io` | **Integrate (Safe Read-Only)** — DNS, CT logs, SPF/DMARC checks, and passive Shodan API metadata within authorized domains. |
| **2. OSINT** | `spiderfoot`, `Metabigor`, `truffleHog`, `Gitrob`, `GitHarvester` | **Integrate Selectively (Read-Only)** — `truffleHog` / `spoofcheck` for *authorized internal repo secret hygiene* and domain posture only. |
| **3. Vulnerability Assessment** | `nuclei`, `subzy`, `Dismap`, `gowitness`, `httprobe` | **Integrate (Approval-Gated Active)** — `nuclei` (safe non-destructive templates + strict rate limit) and `subzy` (read-only subdomain takeover check). |
| **4. Windows Security Auditing** | `Seatbelt`, `WinPEAS`, `Watson`, `SharpUp`, `PowerZure` | **Integrate Read-Only Equivalent** — `Seatbelt`-style host posture checks (read-only WMI/Registry/Service checks); exclude exploit payloads. |
| **5. Active Directory Assessment** | `PingCastle`, `BloodHound`, `ADRecon`, `adidnsdump`, `Certify`, `Snaffler`, `linWinPwn` | **Integrate Read-Only Posture** — `PingCastle` (HTML/XML health report ingestion) and `BloodHound` graph ingestion for attack-path defense. |
| **6. Network Assessment** | `Live off the land port scanner`, `skanuvaty`, `enum4linux`, `smtp-user-enum`, `SQLRecon` | **Reuse Existing Nmap Engine** — Already covered safely by `nmap_engine.py` (`ping_sweep`, `quick_ports`, `service_discovery`). |
| **7. Credential Auditing** | `Mimikatz`, `LaZagne`, `nanodump`, `hashcat`, `John the Ripper`, `secretsdump`, `dploot`, `SharpChromium`, `CredMaster`, `TREVORspray`, `kerbrute`, `Hydra` | **STRICTLY EXCLUDED / BLOCKED** — No LSASS dumping, password spraying, brute-forcing, or credential extraction. |
| **8. Payload & Exploitation Frameworks** | `msfvenom`, `Metasploit`, `Shellter`, `Freeze`, `Donut`, `Chimera`, `OffensiveVBA`, `evil-winrm`, `Coercer`, `ADFSpoof` | **STRICTLY EXCLUDED / BLOCKED** — No exploit delivery, shellcode generation, or coercion attacks. |
| **9. Persistence, Evasion & C2** | `Havoc`, `Covenant`, `Merlin`, `Brute Ratel`, `Pupy`, `NimPlant`, `Hoaxshell`, `Empire`, `SharPersist`, `SharpBlock`, `ScareCrow`, `AMSI Fail`, `Invoke-Obfuscation`, `moonwalk` | **STRICTLY EXCLUDED / BLOCKED** — No C2 frameworks, persistence implants, or AV/EDR bypasses. |
| **10. Exfiltration & Impact** | `Dnscat2`, `Cloakify`, `PyExfil`, `GD-Thief`, `goshs`, `EvilGoPhish`, `King Phisher`, `SET`, `Conti Leak` | **STRICTLY EXCLUDED / BLOCKED** — No phishing, data exfiltration, or destructive impact tools. |

### 2.2 Compatibility & Risk Matrix for Recommended Integrations

| Tool / Engine | Upstream Project | License | Windows 10/11 | Dependencies & Install | Maintenance | Security Risks | Safe Read-Only Integration? |
|:---|:---|:---|:---:|:---|:---:|:---|:---:|
| **Nmap** *(Existing)* | `nmap/nmap` | NPSL (GPLv2-derived) | Native `.exe` | Optional binary + native async socket fallback | Active | Aggressive flags (`-A`, `--script=exploit`) | **Yes** (locked to `SAFE_SCAN_PROFILES`) |
| **Nuclei** | `projectdiscovery/nuclei` | MIT | Native Go `.exe` | Single static Go binary + curated YAML templates | Very Active | DoS/fuzzing templates if unfiltered | **Yes** (exclude `dos`/`fuzz`/`intrusive` tags; rate-limited + approval) |
| **spoofcheck** | `BishopFox/spoofcheck` | MIT | Python 3 | `dnspython`, `emailprotectionslib` | Moderate | Low (DNS TXT lookup only) | **Yes** (100% passive DNS check) |
| **truffleHog** | `trufflesecurity/trufflehog` | AGPL-3.0 | Native Go `.exe` | Single binary (check AGPL-3.0 boundary via CLI subprocess) | Very Active | May print discovered secrets in raw stdout | **Yes** (DLP-redacted findings; never store raw secrets) |
| **Seatbelt** | `GhostPack/Seatbelt` | BSD-3-Clause | Native .NET `.exe` | .NET Framework 4.x (built into Windows 10/11) | Stable | Requires careful command allowlisting | **Yes** (read-only host audit modules only, or native Python/WMI equivalent) |
| **PingCastle** | `vletoux/PingCastle` | Non-Commercial / Custom | Native .NET `.exe` | .NET Framework + Domain-joined host | Active | License restriction for commercial MSPs; AD query load | **Yes (Ingestion/Read-Only)** — ingest XML/JSON reports or run `--healthcheck` with approval |
| **BloodHound** | `SpecterOps/BloodHound` | Apache-2.0 | Cross-platform | JSON graph parser (no Neo4j required for path ingestion) | Very Active | Exposes full AD attack paths if leaked | **Yes** (read-only graph/JSON ingestion into Defense Center) |

---

## 3. Phase 3: Proposed Red Team Assessment Center Architecture

```mermaid
flowchart TB
    Op["Authorized Operator (admin / security_analyst)"]
    UI["React Red Team Assessment Center Dashboard"]
    AMOJA["AMOJA AI Assessment Assistant (Multilingual Explanations & Summaries)"]

    subgraph ControlPlane ["AgentShield FastAPI Control Plane (127.0.0.1:8000)"]
        RBAC["Operator RBAC (Rejects role=='agent' with 403)"]
        ScopeMgr["1. Scope & Authorization Manager (CIDR/Domain Allowlist + Expiry + Rate Limit)"]
        ApprovalGate["AgentShield Approval Queue (Required for Active Scans)"]
        Policy["Policy Engine + DLP Redactor"]
        Audit["SHA-256 Cryptographic Audit Ledger"]
    end

    subgraph AssessmentEngines ["Assessment Execution Layer (Allowlisted & Timeout-Bounded)"]
        PassiveOSINT["2-3. Passive OSINT & Asset Discovery (DNS, CT Logs, SPF/DMARC)"]
        NmapVuln["4. Scoped Nmap + Safe Nuclei Runner"]
        WinAudit["5. Read-Only Windows Posture Auditor"]
        ADIngest["6. Read-Only AD Assessment / PingCastle & BloodHound Parser"]
    end

    subgraph ReportingDefense ["Findings & Defense Feedback"]
        Evidence["7. Evidence & Findings Store (DLP-Sanitized)"]
        Reports["8. CVSS Risk Scoring & Remediation Reports"]
        DefenseSync["10. Defense Center & Behavioral IR Correlation"]
    end

    Op --> UI --> RBAC --> ScopeMgr
    Op <--> AMOJA
    AMOJA -.->|"Read-only Summaries / Scope Checks"| ScopeMgr
    ScopeMgr -->|"Passive Checks"| PassiveOSINT
    ScopeMgr -->|"Active Checks"| ApprovalGate
    ApprovalGate -->|"Human Approved"| Policy
    Policy --> NmapVuln
    Policy --> WinAudit
    Policy --> ADIngest
    PassiveOSINT --> Evidence
    NmapVuln --> Evidence
    WinAudit --> Evidence
    ADIngest --> Evidence
    Evidence --> Reports
    Evidence --> DefenseSync
    ScopeMgr --> Audit
    ApprovalGate --> Audit
```

### 3.1 Core Components
1. **Assessment Scope & Authorization Manager:** Requires signed scope record (`target_cidrs`, `target_domains`, `excluded_targets`, `valid_from`, `valid_until`, `max_rps`, `authorization_ticket`). Rejects expired or out-of-scope targets at API and engine layers.
2. **Asset Inventory & Attack-Surface Discovery:** Reuses `nmap_engine.py` + `network_intel_routes.py` to map live hosts, listening services, and exposed ports within approved CIDRs.
3. **Passive OSINT Module:** Performs passive DNS, SPF/DMARC (`spoofcheck`-equivalent), and CT-log metadata queries for authorized domains only.
4. **Authorized Vulnerability Assessment:** Runs `nuclei` in a strict subprocess with `-rl` (rate limit), `-timeout`, `-etags dos,fuzz,intrusive`, and **mandatory Human-in-the-Loop approval** before execution.
5. **Windows Security Posture Audit:** Read-only local/enrolled-device checks (unquoted service paths, SMB signing, firewall profiles, AppLocker policy, Defender status) reusing `device_consent_records` and `device_posture_engine.py`.
6. **Active Directory Security Assessment:** Read-only ingestion of `PingCastle` XML / `SharpHound` JSON exports to identify Kerberos/ACL/GPO weaknesses and feed attack paths into `network_attack_path_engine.py`.
7. **Evidence & Findings Management:** Normalizes findings (`severity`, `cvss_score`, `cwe_id`, `affected_asset`, `evidence_hash`, `remediation_steps`) with automatic DLP redaction.
8. **Risk Scoring & Remediation Reports:** Computes posture impact and exports JSON/Markdown executive & technical remediation dossiers.
9. **AMOJA AI Assessment Assistant:** Explains findings in EN/HI/MR, suggests defensive fixes, and drafts assessment scopes—never allowed to trigger active scans or approve requests.
10. **Defense Center Integration:** Automatically correlates confirmed findings with `defense_center.py` and `ir_playbook_service.py` to stage defensive mitigations.

---

## 4. APIs & Database Design

### 4.1 Database Schema Additions (`backend/app/db/database.py`)
1. `redteam_scopes` (`scope_id`, `name`, `authorized_cidrs_json`, `authorized_domains_json`, `excluded_targets_json`, `max_rps`, `valid_from`, `valid_until`, `created_by`, `status`, `created_at`)
2. `redteam_assessments` (`assessment_id`, `scope_id`, `mode` [`PASSIVE` | `ACTIVE`], `module`, `target`, `status` [`PENDING_APPROVAL` | `RUNNING` | `COMPLETED` | `BLOCKED` | `FAILED`], `approval_id`, `started_by`, `started_at`, `completed_at`)
3. `redteam_findings` (`finding_id`, `assessment_id`, `scope_id`, `title`, `category`, `severity`, `cvss_score`, `affected_asset`, `remediation`, `status` [`OPEN` | `MITIGATED` | `ACCEPTED`], `created_at`)
4. `redteam_evidence` (`evidence_id`, `finding_id`, `assessment_id`, `artifact_type`, `sanitized_payload_json`, `sha256_hash`, `collected_at`)

### 4.2 REST API Endpoints (`backend/app/api/redteam_center_routes.py`, `/api/redteam-center/*`)
All endpoints enforce `require_redteam_operator` (rejecting `role == "agent"` with HTTP 403):
- `POST /api/redteam-center/scopes` & `GET /api/redteam-center/scopes` — Create/list authorized scopes.
- `POST /api/redteam-center/assessments/run` — Validates scope + expiry; runs passive checks immediately or stages an `approvals` entry (`PENDING_APPROVAL`) for active scans.
- `GET /api/redteam-center/assessments/{assessment_id}` — Status, progress, and sanitized results.
- `POST /api/redteam-center/ad/ingest` — Upload/ingest read-only PingCastle XML or BloodHound JSON for offline analysis.
- `GET /api/redteam-center/findings` & `PATCH /api/redteam-center/findings/{finding_id}` — List/triage findings and sync with Defense Center.
- `GET /api/redteam-center/reports/{assessment_id}` — Generate risk-scored remediation report.

---

## 5. Dashboard Design (`RedTeamAssessmentCenterPage.tsx`)
1. **Scope & Authorization Banner:** Active scope selector, countdown to `valid_until`, CIDR/domain allowlist badges, and rate-limit cap indicator.
2. **Assessment Launcher:** Two clear modes: **Passive / Read-Only** (OSINT, DNS, Windows Posture, AD Report Ingestion) and **Active (Approval-Required)** (Scoped Nmap, Safe Nuclei).
3. **Findings & Evidence Table:** Filterable by severity (`CRITICAL`..`INFO`), CVSS score, asset, and Defense Center mitigation link.
4. **Remediation & Report Export:** One-click JSON/Markdown remediation report + "Ask AMOJA AI to Explain & Plan Remediation" button.

---

## 6. Security Threat Model

| Threat | Risk | Control |
|:---|:---|:---|
| **Unauthorized External Scanning** | Scanning third-party IPs/domains without permission. | `validate_target_scope()` + `redteam_scopes` allowlist + expiry check + `excluded_targets` enforced before every subprocess/socket call. |
| **AI Agent Self-Authorizing Active Scan** | Prompt-injected AI triggers active Nuclei/Nmap scans. | `role == "agent"` rejected with HTTP 403; active scans require human JWT approval in `approvals`. |
| **Command Injection via Target String** | Malicious target/domain injects shell arguments. | Strict IP/CIDR/hostname regex validation; `subprocess.run([...], shell=False)` with fixed allowlisted flags only. |
| **Secret Exposure in Evidence** | TruffleHog or config audits capture raw credentials. | `dlp.redact_sensitive_string()` runs on all evidence before DB persistence and UI/AMOJA display. |
| **Denial of Service on Internal Assets** | Unbounded scan speed overwhelms production hosts. | Hard `max_rps` ceiling, host timeouts, and exclusion of `dos`/`fuzz`/`exploit` Nuclei templates. |

---

## 7. Phased Implementation Plan

1. **Phase 1 — Database, Scope Manager & RBAC:** Add `redteam_*` tables, `ScopeAuthorizationManager`, and `/api/redteam-center/scopes` with audit logging.
2. **Phase 2 — Passive OSINT & Windows/AD Read-Only Auditors:** Implement passive DNS/SPF/DMARC checks, read-only Windows posture checks, and PingCastle/BloodHound JSON/XML ingestor.
3. **Phase 3 — Approval-Gated Active Runners & Defense Sync:** Integrate safe Nuclei wrapper (optional external binary with graceful fallback) + existing `nmap_engine.py`, wired to `approvals` and `defense_center.py`.
4. **Phase 4 — Frontend Dashboard & AMOJA AI Assistant:** Build `RedTeamAssessmentCenterPage.tsx`, add read-only AMOJA assessment tools, and publish remediation reports.

---

## 8. Phase 4: Testing Strategy
- **Unit Tests:** Scope CIDR/domain matching, expiry rejection, exclusion override, shell-metacharacter rejection, DLP redaction of evidence.
- **Authorization & RBAC Tests:** Verify `role == "agent"` receives HTTP 403; verify active assessment stays `PENDING_APPROVAL` until human operator approves.
- **Safety & Exclusion Tests:** Verify blocked/excluded tool categories (credential dumping, C2, phishing, DoS templates) cannot be registered or invoked.
- **Integration & Regression Tests:** End-to-end passive assessment -> finding -> remediation report -> Defense Center correlation, plus full 541+ existing backend test suite regression pass.

---

## 9. Known Limitations
1. **External Binaries Optional:** Tools like `nuclei`, `truffleHog`, and `PingCastle` are external binaries/licenses (including AGPL-3.0 for `truffleHog` and non-commercial terms for `PingCastle`); AgentShield must treat them as optional operator-installed plugins invoked via constrained subprocesses, with native Python fallbacks for core checks.
2. **AD Assessment Scope:** Live Active Directory enumeration requires a domain-joined Windows host; non-domain machines rely on offline PingCastle/BloodHound report ingestion.
3. **No Exploit Verification:** Because exploitation, credential theft, and persistence are strictly prohibited, findings represent configuration/version/template indicators rather than exploited proof-of-compromise.
