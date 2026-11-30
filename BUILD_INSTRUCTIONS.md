# AgentShield v1.0.0 — Windows Release Build Instructions

This guide documents how to reproduce **`AgentShield-Setup-1.0.0.exe`** cleanly from source on Windows.

---

## 1. Build Prerequisites
- **Windows 10 / 11 (x64)**
- **Node.js 18–24 LTS** & **npm**
- **Python 3.14** virtual environment at `backend\.venv` with `backend\requirements.txt` installed
- **Electron 33** installed in `desktop\node_modules` (`npm install --prefix desktop`)
- **.NET Framework 4.0 C# Compiler** (`C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe` — built into Windows 10/11)

---

## 2. Step-by-Step Build Process

### Step 1: Generate Branding Icons
```powershell
backend\.venv\Scripts\python.exe scripts\generate_icons.py
```
Outputs `desktop\assets\icon.ico`, `desktop\assets\icon.png`, and `desktop\tray_icon.png`.

### Step 2: Build Production Frontend Assets
```powershell
npm run build --prefix frontend
```
Verifies TypeScript (`tsc -b`) with 0 errors and emits compiled assets to `frontend\dist\`.

### Step 3: Syntax-Check Desktop Electron Scripts
```powershell
node -c desktop\main.js
node -c desktop\preload.js
node -c desktop\run_desktop.js
```

### Step 4: Build Installer Executable
```powershell
powershell -ExecutionPolicy Bypass -File scripts\build_windows_release.ps1
```

This script:
1. Stages the Electron v33 runtime as `AgentShield.exe` (removing `default_app.asar`).
2. Copies hardened `desktop\main.js`, `preload.js`, `package.json`, and `assets\`.
3. Stages `frontend\dist\` and `backend\{app, .venv, requirements.txt}` (excluding `__pycache__`, `.pytest_cache`, and dev databases).
4. Compiles `Uninstall-AgentShield.exe` using `csc.exe`.
5. Compresses the staged runtime into `release_build\payload.zip`.
6. Compiles `release\AgentShield-Setup-1.0.0.exe` (and copies to `AgentShield-Setup-1.0.0.exe`) with the embedded icon and `payload.zip` resource.

---

## 3. Code Signing (Production Distribution)
The generated `AgentShield-Setup-1.0.0.exe` is an **unsigned Release Candidate**. For public enterprise distribution, sign both `AgentShield.exe`, `Uninstall-AgentShield.exe`, and `AgentShield-Setup-1.0.0.exe` with an organization EV/OV Authenticode certificate via `signtool.exe`:

```powershell
signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /a release\AgentShield-Setup-1.0.0.exe
```
