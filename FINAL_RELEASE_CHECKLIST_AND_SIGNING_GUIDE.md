# AgentShield v1.0.0 — Final Release Checklist & Authenticode Signing Guide

**Release Version:** `1.0.0` (Windows Release Candidate)  
**Current Status:** **PENDING MANUAL CLOSURE** (Code Signing + Interactive Windows 10/11 GUI Verification)  
**Code-Signing Status:** **Unsigned (`NotSigned`)** — Do not distribute publicly until signed and verified.

---

## 1. Obtaining & Configuring a Trusted Code-Signing Certificate

To eliminate Windows SmartScreen warnings and establish publisher trust, obtain an **Authenticode Code-Signing Certificate** from a Microsoft-trusted Certificate Authority (CA):

### Supported Certificate Options
1. **OV or EV Code-Signing Certificate (Hardware Token / HSM):**
   - Issued by trusted CAs (e.g., DigiCert, Sectigo, GlobalSign, SSL.com).
   - Since June 2023 (CA/Browser Forum rules), private keys for standard OV/EV code-signing certificates are stored on a FIPS 140-2 Level 2+ USB token or cloud HSM and accessed via the Windows Certificate Store (`Cert:\CurrentUser\My` or `Cert:\LocalMachine\My`).
2. **Azure Trusted Signing (Recommended for CI/CD):**
   - Cloud-based signing with short-lived certificates and Windows SmartScreen reputation.

### Prerequisites on the Build Machine
1. Install the **Windows 10/11 SDK** (provides `signtool.exe`, typically under `C:\Program Files (x86)\Windows Kits\10\bin\<version>\x64\signtool.exe`).
2. Insert your hardware token (or configure your CA client software) so the certificate appears in `Cert:\CurrentUser\My`.
3. Inspect your installed code-signing certificates safely (without exporting private keys):
   ```powershell
   Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Format-List Subject, Issuer, Thumbprint, NotAfter
   ```

---

## 2. Safe Authenticode Signing Procedure

> [!IMPORTANT]
> Sign **`AgentShield.exe`** and **`Uninstall-AgentShield.exe`** inside `release_build\stage\` **before** compressing `payload.zip` and compiling `AgentShield-Setup-1.0.0.exe`, and then sign **`AgentShield-Setup-1.0.0.exe`** after compilation.

### Option A: Automated Operator Script (Recommended)
Once your certificate is present in `Cert:\CurrentUser\My`, run:
```powershell
powershell -ExecutionPolicy Bypass -File scripts\sign_and_finalize_release.ps1 -CertThumbprint "<YOUR_CERT_THUMBPRINT>"
```
This script signs `AgentShield.exe`, `Uninstall-AgentShield.exe`, rebuilds `AgentShield-Setup-1.0.0.exe`, signs the installer, verifies all 3 signatures with `Get-AuthenticodeSignature`, recalculates SHA-256 checksums, and regenerates `release\RELEASE_MANIFEST_v1.0.0.json` and `RELEASE_MANIFEST_v1.0.0.md` (without uploading or publishing anything).

### Option B: Manual `signtool.exe` Commands
Replace `<THUMBPRINT>` with your actual certificate thumbprint and `<SIGNTOOL>` with the path to `signtool.exe`:

```powershell
# 1. Sign staged application and uninstaller binaries
& "<SIGNTOOL>" sign /fd SHA256 /sha1 "<THUMBPRINT>" /tr http://timestamp.digicert.com /td SHA256 /d "AgentShield" "release_build\stage\AgentShield.exe"
& "<SIGNTOOL>" sign /fd SHA256 /sha1 "<THUMBPRINT>" /tr http://timestamp.digicert.com /td SHA256 /d "AgentShield Uninstaller" "release_build\stage\Uninstall-AgentShield.exe"

# 2. Re-pack payload.zip and compile AgentShield-Setup-1.0.0.exe (via scripts\build_windows_release.ps1 or csc.exe)
#    (Ensure build_windows_release.ps1 does not overwrite the signed stage binaries if running manually)

# 3. Sign the final installer executable
& "<SIGNTOOL>" sign /fd SHA256 /sha1 "<THUMBPRINT>" /tr http://timestamp.digicert.com /td SHA256 /d "AgentShield v1.0.0 Setup" "release\AgentShield-Setup-1.0.0.exe"
Copy-Item "release\AgentShield-Setup-1.0.0.exe" "AgentShield-Setup-1.0.0.exe" -Force
```

---

## 3. Signature Verification & Post-Signing Manifest Update

### 3.1 Verify All 3 Signatures
```powershell
Get-AuthenticodeSignature "release_build\stage\AgentShield.exe", "release_build\stage\Uninstall-AgentShield.exe", "release\AgentShield-Setup-1.0.0.exe" |
  Format-Table Path, Status, @{Name="Signer";Expression={$_.SignerCertificate.Subject}}, @{Name="Timestamp";Expression={$_.TimeStamperCertificate.Subject}}
```
All three must report `Status : Valid`.

### 3.2 Recalculate Post-Signing SHA-256 Checksum
```powershell
Get-FileHash "release\AgentShield-Setup-1.0.0.exe" -Algorithm SHA256 | Format-List Path, Hash
```

### 3.3 Regenerate Release Manifests
Update `release\RELEASE_MANIFEST_v1.0.0.json` and `RELEASE_MANIFEST_v1.0.0.md` with:
- New post-signing `sha256` hash and `installer_size_bytes`
- `code_signing_status.signed: true` and `authenticode_status: "Valid"`
- Signer subject and timestamp authority details (no private keys or passwords)

---

## 4. Interactive Windows 10/11 GUI Smoke Test Checklist

Execute the following tests on a clean **interactive Windows 10 or Windows 11** desktop/VM:

- [ ] **1. SmartScreen & Installer Wizard:** Double-click `AgentShield-Setup-1.0.0.exe`. Confirm publisher name displays cleanly and the dark-themed setup wizard launches without UAC elevation.
- [ ] **2. Clean Installation:** Install to `%LOCALAPPDATA%\AgentShield`. Confirm Desktop and Start Menu shortcuts are created with the AgentShield shield icon.
- [ ] **3. Electron Window & Branding:** Launch **AgentShield**. Confirm the Electron window opens (`1360x880`), displays the custom taskbar/window icon, and creates the system tray icon.
- [ ] **4. Release Notes & Health Diagnostics:** Navigate to **Release Notes** in the sidebar. Confirm:
  - Application Version: `v1.0.0`
  - FastAPI Control Plane: `Online at 127.0.0.1:8000`
  - Desktop Security Posture: `contextIsolation: true | nodeIntegration: false | sandbox: true`
- [ ] **5. Authentication & AMOJA AI:** Log in as `admin`, open **AMOJA AI Assistant**, and verify interactive chat/command routing.
- [ ] **6. Device Enrollment:** Enroll the test Windows host under **Device Security** / **Multi-Device Hub** and verify it appears in the fleet inventory.
- [ ] **7. Clean Shutdown:** Right-click the system tray icon and click **Quit AgentShield**. Confirm `AgentShield.exe` and the supervised Python backend exit cleanly and port `8000` is released.
- [ ] **8. Upgrade Preservation:** Re-run `AgentShield-Setup-1.0.0.exe` over the existing installation. Confirm enrolled devices, users, and `agentshield.db` are preserved.
- [ ] **9. GUI Uninstallation:** Open **Windows Settings → Apps → Installed apps → AgentShield v1.0.0 → Uninstall**. Confirm shortcuts, registry entry, and install directory are removed while `%USERPROFILE%\.agentshield` is retained by default.

---

## 5. Operator Handoff
Awaiting operator input for:
1. Code-signing certificate configuration (thumbprint / token availability).
2. Completion of the interactive Windows 10/11 GUI smoke test checklist above.
