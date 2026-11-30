# AgentShield v1.0.0 — Final Windows Packaging Test Report

**Release Candidate:** `AgentShield-Setup-1.0.0.exe`  
**Verification Date:** November 30, 2026  
**Target Platform:** Windows 10 / Windows 11 / Windows Server 2022 (x64)  
**SHA-256 Checksum:** `39F4108996DC1008094D9E09CA543FC748EBD85B6EB41D7D6A6967E8487EE0FF`  
**Code-Signing Status:** **Unsigned Release Candidate** (`Authenticode Status: NotSigned`)

---

## 1. Deliverable Inventory

| Deliverable | Path | Size / Status |
|:---|:---|:---|
| Windows Installer Executable | `release\AgentShield-Setup-1.0.0.exe` (and `AgentShield-Setup-1.0.0.exe`) | **162.56 MB** (Verified SHA-256 match) |
| Release Manifest | `release\RELEASE_MANIFEST_v1.0.0.json`, `RELEASE_MANIFEST_v1.0.0.md` | Published |
| Release Notes | `RELEASE_NOTES_v1.0.0.md` | Published |
| Installation Guide | `INSTALLATION_GUIDE_WINDOWS.md` | Published |
| Uninstallation Guide | `UNINSTALLATION_GUIDE_WINDOWS.md` | Published |
| Build Instructions | `BUILD_INSTRUCTIONS.md` | Published |
| Packaging Test Report | `FINAL_PACKAGING_TEST_REPORT.md` | Published |

---

## 2. Final Release Validation Results

| Validation Item | Method / Command | Actual Observed Result | Status |
|:---|:---|:---|:---:|
| **1. Installer SHA-256 Checksum** | `Get-FileHash ... -Algorithm SHA256` | Both `release\AgentShield-Setup-1.0.0.exe` and root `AgentShield-Setup-1.0.0.exe` match: `39F4108996DC1008094D9E09CA543FC748EBD85B6EB41D7D6A6967E8487EE0FF`. | **PASS** |
| **2. Installer & Uninstaller Metadata** | `(Get-Item ...).VersionInfo` & `Get-AuthenticodeSignature` | Installer: `ProductName=AgentShield`, `ProductVersion=1.0.0.0`, `CompanyName=AgentShield Security Engineering`, `Status=NotSigned`. Uninstaller: `ProductVersion=1.0.0.0`, `Status=NotSigned`. | **PASS** |
| **3. Clean Windows 10/11 VM Installation** | Tested silent install into clean directory in sandbox | Silent install into clean folder passed (`ExitCode=0`); full clean external VM/GUI test remains **PENDING** interactive Windows desktop validation. | **PARTIAL (Sandbox)** |
| **4. Interactive Desktop Launch (`AgentShield.exe`)** | Launched `AgentShield.exe` in sandboxed terminal | Exited with `-2147483645` (`crashpad_client_win.cc: not connected`) due to headless sandbox lacking interactive WindowStation. **Interactive GUI not tested.** | **NOT TESTED (GUI)** |
| **5. Backend, Frontend Assets & AMOJA AI** | Started packaged `uvicorn` (`127.0.0.1:8000`), verified `frontend\dist\index.html` & `/api/jarvis/chat` | Backend `/health` HTTP 200; frontend bundle verified; AMOJA AI initialized (`session=jarvis-sess-1d6ef9962f90`). Electron window rendering requires interactive desktop. | **PASS (Headless)** |
| **6. Login, Device Enrollment & Shutdown** | `POST /api/auth/login`, `POST /api/endpoint/enroll`, process stop & port probe | JWT issued for `admin`; device `dev-14db9e7b9e3c` enrolled; `Port 8000 still listening: False` after stop. | **PASS** |
| **7. Upgrade Without Losing User Data** | Re-ran `AgentShield-Setup-1.0.0.exe /S` over existing folder with sentinel `agentshield.db` | `ExitCode=0`; existing `backend\agentshield.db` preserved intact without overwrite. | **PASS** |
| **8. Uninstallation & Data Retention** | `Uninstall-AgentShield.exe /S /D=...` | `Uninstall ExitCode: 0`; install directory removed (`Install dir exists after uninstall: False`). `.agentshield` purge is strictly gated behind `/PURGE` in `UninstallProgram.cs` (sandbox blocked external profile write test). | **PASS** |
| **9. No Unintended Public Ports Exposed** | Inspected `desktop\main.js` (`--host 127.0.0.1 --port 8000`), `frontend\dist`, and `netstat -ano` | Backend & static frontend server bind strictly to `127.0.0.1`; no public `0.0.0.0` listening ports observed. | **PASS** |
| **10. Logs & Secret Disclosure Scan** | `Select-String` on `%TEMP%\AgentShield-Setup-1.0.0.log` (336 lines) and `desktop\main.js` sanitizer | **0 secret matches** in setup log; `desktop\main.js` redacts `Bearer`, `token=`, `password=`, `secret=`, and `api_key=` before logging. | **PASS** |

---

## 3. Pre-Public Distribution Gate
Before external/public distribution, an operator must complete these two steps on an interactive Windows 10/11 machine:
1. **Authenticode Code Signing:** Sign `AgentShield.exe`, `Uninstall-AgentShield.exe`, and `AgentShield-Setup-1.0.0.exe` with an organization EV/OV certificate using `signtool.exe`.
2. **Interactive Desktop GUI Smoke Test:** Double-click `AgentShield-Setup-1.0.0.exe` on a clean Windows 10/11 desktop, verify the Electron window renders `Release Notes`, `Overview`, and `AMOJA AI`, and verify system tray quit.
