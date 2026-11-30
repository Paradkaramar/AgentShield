# AgentShield v1.0.0 — Release Notes (Windows Release Candidate)

**Release Version:** 1.0.0  
**Release Date:** November 30, 2026  
**Target Platform:** Windows 10 / Windows 11 / Windows Server 2022 (x64)  
**Code-Signing Status:** Unsigned Release Candidate (for internal enterprise verification)

---

## Highlights

AgentShield v1.0.0 brings all 20 Enterprise Security & Autonomous AI Control Plane stages into a single, zero-privilege installable Windows desktop application (`AgentShield-Setup-1.0.0.exe`).

### 1. Enterprise AI & Endpoint Security Control Plane
- **Three-Layer Firewall:** Application WAF (SQLi, XSS, Path Traversal, Command Injection), AI Prompt Injection Defense, and Network Firewall.
- **Zero Trust Multi-Device Management (Stage 19):** Device enrollment, short-lived HMAC session tokens, posture scoring, remote command approvals, and cross-device threat correlation.
- **Behavioral Threat Detection & Incident Response (Stages 16–17):** Real-time behavioral anomaly scoring, automated containment playbooks, and attack-chain correlation.
- **Live Threat Map & Network Intelligence (Stage 18):** Interactive global threat map, IP/domain reputation intelligence, and DNS/socket metadata analysis.
- **Cryptographic Audit Ledger & Atomic Backup (Stage 20):** Append-only SHA-256 hash-chained audit trail and point-in-time SQLite WAL snapshot/restore.

### 2. AMOJA AI Personal Assistant
- Multilingual natural language & voice command orchestrator (English, Hindi, Marathi, Hinglish).
- Local Ollama LLM integration (`dolphinlabs/qwen3.5-uncensored:latest`) with automatic offline deterministic fallback when Ollama or internet access is unavailable.

### 3. Windows Desktop Packaging (v1.0.0)
- **Standard-User Installer (`AgentShield-Setup-1.0.0.exe`):** Installs cleanly into `%LOCALAPPDATA%\AgentShield` without requiring UAC / administrator privileges.
- **Supervised Loopback Lifecycle:** Automatically starts and monitors the FastAPI backend on `127.0.0.1:8000`, serves compiled frontend assets locally on loopback, and terminates child processes cleanly on exit.
- **Hardened Electron Shell:** Enforces `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, `webSecurity: true`, strict IPC channel allowlisting, and untrusted-navigation blocking.
- **Upgrade Data Preservation:** Re-running the installer over an existing installation preserves `backend\agentshield.db` and `%USERPROFILE%\.agentshield`.
- **In-App Release Notes & Health Diagnostics:** New **Release Notes** view in the sidebar providing live backend, Electron, and Ollama health checks.

---

## Known Limitations
- **Code Signing:** This v1.0.0 Release Candidate executable is currently **unsigned** (no third-party Authenticode CA certificate). Windows SmartScreen may display an informational prompt on first launch; click **More info → Run anyway** for internal evaluation.
- **Local LLM Dependency:** Full generative AI chat requires a local Ollama instance (`http://127.0.0.1:11434`); without it, AMOJA AI automatically falls back to deterministic command routing.
- **Single-Node Storage:** Uses SQLite in WAL mode; large multi-region fleets should migrate to PostgreSQL.
