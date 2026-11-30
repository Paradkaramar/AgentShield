# AgentShield v1.0.0 — Windows Release Candidate Packaging Plan

**Document Version:** 1.0.0 (Release Candidate Distribution Specification)  
**Date:** November 29, 2026  
**Target OS:** Windows 10 / Windows 11 / Windows Server 2022 (x64)  
**Deliverable:** `AgentShield-Setup-1.0.0.exe` (Self-extracting, zero-privilege desktop installer & runtime bundle)  

---

## 1. Executive Architecture & Inspection Findings

### 1.1 Existing Architecture Summary
- **Desktop Shell (`desktop/`):**
  - Electron 33.4.11 (`electron.exe` verified present in `desktop/node_modules/electron/dist`).
  - Preload script (`desktop/preload.js`) enforces `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, and `webSecurity: true`.
  - Exposes strict, safe IPC methods: status query, enrollment, pause/resume, microphone permission checks, and backend/Ollama health monitoring.
  - Currently loads `http://localhost:5173` with fallback to `../frontend/dist/index.html` or loopback backend.
- **Frontend (`frontend/`):**
  - React 18, Vite 6, TypeScript 5. Clean production build verified (2,062 modules in 15.54s). Output located in `frontend/dist`.
- **Backend (`backend/`):**
  - FastAPI on Python 3.14.7 virtual environment (`backend/.venv`), verified with 541 passed tests (100% pass rate).
  - Binds strictly to `127.0.0.1:8000` (loopback only; no external network exposure).
  - SQLite with WAL mode, cryptographic audit ledger, 3-layer firewall, and human-in-the-loop approvals.
- **Packaging Tools Status:**
  - `electron` binaries (v33.4.11 x64) are locally present in `desktop/node_modules/electron/dist`.
  - No global NSIS/Inno Setup or `electron-builder` installed on host; Windows built-in tools (`powershell.exe`, `makecab.exe`, `IExpress`) and Electron distribution binaries are available.
  - Pillow (`PIL`) is installed and verified in Python virtual environment for procedural generation of high-resolution `.ico` and multi-size `.png` app and tray icons.

---

## 2. Packaging Strategy: The Professional Standalone Windows Release

To deliver an installable **`AgentShield-Setup-1.0.0.exe`** without depending on fragile external cloud build services or uninstalled third-party utilities, we will construct a robust, production-grade Windows packaging pipeline:

```mermaid
flowchart TD
    subgraph Assets ["1. Assets & Metadata"]
        A1[Generate High-Res App Icon .ico & tray_icon.png via Pillow]
        A2[Update package.json and preload.js to v1.0.0]
        A3[Add In-App Release Notes Page & Modal]
    end

    subgraph DesktopShell ["2. Hardened Electron App Shell"]
        B1[Integrate Frontend Production Dist into Electron App]
        B2[Backend Process Lifecycle Supervisor in main.js]
        B3[Strict IPC Whitelist & Graceful Shutdown Hooks]
    end

    subgraph DistributionPackage ["3. Windows Distribution Staging"]
        C1[Stage Electron v33 binaries + app package into release directory]
        C2[Package Python runtime & backend service orchestrator]
        C3[Create Windows Setup & Uninstall Scripts]
    end

    subgraph InstallerArtifact ["4. Release Deliverable"]
        D1[Generate Self-Extracting / Guided Executable Installer: AgentShield-Setup-1.0.0.exe]
        D2[Author Release Notes, Installation Guide, Uninstallation Guide, and Build Instructions]
        D3[Run Full Release Candidate Verification Test Suite]
    end

    Assets --> DesktopShell
    DesktopShell --> DistributionPackage
    DistributionPackage --> InstallerArtifact
```

---

## 3. Detailed Implementation Phases

### Phase 1: Application Branding, Icons & Release Metadata
1. **App & Tray Icons (`desktop/assets/icon.ico`, `desktop/tray_icon.png`):**
   - Use Pillow to procedurally generate crisp, official AgentShield vector-style brand graphics (shield emblem with emerald-to-cyan cyber gradient and central lock/AI nexus).
   - Generate multi-resolution Windows icon file (`16x16`, `32x32`, `48x48`, `64x64`, `128x128`, `256x256`) embedded in `.ico`.
   - Generate `tray_icon.png` (32x32 and 16x16) for Windows system tray notifications.
2. **Version Synchronization:**
   - Standardize application version to **`1.0.0`** across `desktop/package.json`, `frontend/package.json`, `desktop/main.js`, and `desktop/preload.js`.
3. **In-App Release Notes Screen (`frontend/src/pages/ReleaseNotesPage.tsx`):**
   - Create a dedicated Release Notes & System Diagnostics view displaying v1.0.0 highlights:
     - 20 Enterprise Defense Stages overview
     - Zero Trust Multi-Device Hub
     - AMOJA AI Voice & Natural Language Assistant
     - Three-Layer WAF & Behavioral Threat Detection
     - Local Ollama AI & offline operation readiness
     - System health checklist and version diagnostics
   - Add "Release Notes" route and link in Sidebar and Topbar.

### Phase 2: Desktop Process Lifecycle & Electron Hardening
1. **Automated Backend Lifecycle Management (`desktop/main.js`):**
   - When Electron launches:
     1. Probes `http://127.0.0.1:8000/health`. If backend is already running (e.g., service or background daemon), connects immediately.
     2. If not running, launches the local backend using `backend/.venv/Scripts/python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000` as a supervised child process (`agentProcess`).
     3. Waits for health endpoint readiness before rendering window.
   - On application exit / tray quit:
     - Sends graceful termination signal (`SIGTERM` / `taskkill`) to ensure SQLite WAL checkpointing and socket releases.
2. **Frontend Production Asset Integration:**
   - Direct Electron to load the local compiled bundle `frontend/dist/index.html` via `mainWindow.loadFile()` by default, with automatic dev-server fallback when running in development mode.
3. **Hardened Electron Security:**
   - `nodeIntegration: false`
   - `contextIsolation: true`
   - `sandbox: true`
   - `webSecurity: true`
   - Navigation guards: prevent navigation outside `localhost` / `127.0.0.1` and open external links strictly via `shell.openExternal()`.
   - Permission handlers: only permit `media` and `microphone` for local voice analysis.

### Phase 3: Windows Installer Creation (`AgentShield-Setup-1.0.0.exe`)
1. **Distribution Staging Directory (`dist/agentshield-win32-x64/`):**
   - Bundle the Electron 33 runtime executable renamed to `AgentShield.exe`.
   - Embed app code into `resources/app/` (with `main.js`, `preload.js`, production frontend `dist/`, assets, and backend orchestrator).
   - Bundle self-contained launcher and health checker.
2. **Installer Executable Construction:**
   - Package the distribution into a standalone Windows installer **`AgentShield-Setup-1.0.0.exe`** using a native Windows self-extracting archive (via PowerShell / Windows IExpress / Cab package generator).
   - Features:
     - Professional GUI setup wizard.
     - Destination directory selection (default: `%LOCALAPPDATA%\AgentShield` — standard user privilege, zero UAC prompt required).
     - Start Menu shortcut and Desktop shortcut creation with custom icon.
     - Registration of Windows Add/Remove Programs uninstall entry.
     - Preserves user database and telemetry cache (`%USERPROFILE%\.agentshield`) during upgrades.
3. **Uninstaller Support:**
   - Includes `Uninstall-AgentShield.exe` (and companion batch uninstaller) that cleanly closes running instances, removes desktop/start menu shortcuts, removes program binaries, and prompts whether to retain local audit logs and encryption keys.

### Phase 4: Verification, Quality Assurance & Security Audit
1. **Fresh Installation Verification:**
   - Execute installer into a clean target directory; verify file integrity, icons, and shortcut creation.
2. **Application Startup & Health Check:**
   - Launch `AgentShield.exe`; verify that backend spins up on `127.0.0.1:8000`, frontend loads `index.html` cleanly, and system tray icon renders.
3. **Authentication & AMOJA AI Test:**
   - Verify login with demo/analyst credentials (`admin` / `analyst`).
   - Verify AMOJA AI status and endpoint security HUD.
4. **Offline Resilience:**
   - Verify that all core dashboards, logs, threat maps, and regex intent engines operate seamlessly without active internet access.
5. **Clean Uninstallation:**
   - Run uninstaller; verify removal of program files and shortcuts while preserving user databases if requested.
6. **Code-Signing Disclosure:**
   - Disclose code-signing status honestly (self-signed test certificate / unsigned test release candidate for internal enterprise deployment).

---

## 4. Deliverables Catalog

1. **`AgentShield-Setup-1.0.0.exe`** — The standalone Windows installer executable.
2. **`RELEASE_NOTES_v1.0.0.md`** — Comprehensive release notes covering all 20 stages, features, and fixes.
3. **`INSTALLATION_GUIDE_WINDOWS.md`** — Step-by-step installation instructions for enterprise analysts.
4. **`UNINSTALLATION_GUIDE_WINDOWS.md`** — Clean removal and data preservation guide.
5. **`BUILD_INSTRUCTIONS.md`** — Reproducible build guide for creating the release binary from source.
6. **`FINAL_PACKAGING_TEST_REPORT.md`** — Test execution results covering fresh install, launch, authentication, and uninstallation.

---

## 5. Security & Safety Commitments
- **Zero UAC Elevation:** Installs to `%LOCALAPPDATA%\AgentShield` without requiring administrative elevation.
- **Strict Network Boundary:** Backend remains bound strictly to `127.0.0.1:8000`.
- **Zero Hardcoded Secrets:** Authentication secrets remain dynamically configured or sourced from local secure vaults.
- **Data Preservation:** User databases (`agentshield.db` and `%USERPROFILE%\.agentshield`) are never deleted during upgrades.
- **Honest Code Signing:** Clearly documented as an internal Release Candidate build without third-party CA certificate.
