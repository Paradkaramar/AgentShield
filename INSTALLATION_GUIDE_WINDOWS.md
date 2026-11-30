# AgentShield v1.0.0 — Windows Installation Guide

**Version:** 1.0.0  
**Supported OS:** Windows 10 (64-bit), Windows 11 (64-bit), Windows Server 2022  
**Privileges Required:** Standard User (no Administrator / UAC elevation required)

---

## 1. Prerequisites
- **RAM:** 8 GB minimum (16 GB recommended if running local Ollama LLMs)
- **Disk Space:** ~500 MB free space
- **Python Runtime:** Installed environment compatible with the bundled `.venv` (Python 3.14 x64)
- **Optional Local AI:** [Ollama](https://ollama.com) running at `http://127.0.0.1:11434`

---

## 2. Interactive GUI Installation
1. Locate `AgentShield-Setup-1.0.0.exe` (located in `release\AgentShield-Setup-1.0.0.exe`).
2. Double-click `AgentShield-Setup-1.0.0.exe`.
   - *Note on Code Signing:* Because this Release Candidate is unsigned, Windows SmartScreen may appear. Select **More info → Run anyway** if authorized by your organization.
3. Choose the destination folder (defaults to `%LOCALAPPDATA%\AgentShield`).
4. Select optional shortcuts:
   - `[x] Create Desktop Shortcut`
   - `[x] Create Start Menu Shortcut`
   - `[x] Launch AgentShield v1.0.0 after installation`
5. Click **Install**. Setup extracts the Electron runtime, compiled frontend, and backend, creates shortcuts, and registers the uninstaller under **Windows Settings → Apps → Installed apps**.

---

## 3. Silent / Automated Installation
For enterprise deployment or automated QA:

```powershell
# Silent install to default %LOCALAPPDATA%\AgentShield
.\AgentShield-Setup-1.0.0.exe /S

# Silent install to a custom directory
.\AgentShield-Setup-1.0.0.exe /S /D=C:\Apps\AgentShield
```

Installation progress and diagnostics are written to `%TEMP%\AgentShield-Setup-1.0.0.log`.

---

## 4. First-Run Verification
1. Launch **AgentShield** from the Desktop or Start Menu shortcut.
2. AgentShield automatically starts the loopback FastAPI backend (`127.0.0.1:8000`) and loads the compiled UI.
3. Sign in with your operator credentials and open **Release Notes** in the sidebar to confirm:
   - FastAPI Control Plane: **Online at 127.0.0.1:8000**
   - Desktop Security Posture: `contextIsolation: true | nodeIntegration: false | sandbox: true`
4. Enroll the local Windows endpoint under **Device Security** or **Multi-Device Hub** using your enrollment token.

---

## 5. Upgrading an Existing Installation
Re-running `AgentShield-Setup-1.0.0.exe` over an existing installation directory automatically:
- Stops running `AgentShield.exe` instances.
- Preserves `backend\agentshield.db` (database, users, incidents, audit ledger).
- Preserves `%USERPROFILE%\.agentshield` (device identity and diagnostic logs).
