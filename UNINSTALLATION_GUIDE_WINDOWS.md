# AgentShield v1.0.0 — Windows Uninstallation Guide

**Version:** 1.0.0  
**Applies to:** Windows 10, Windows 11, Windows Server 2022

---

## 1. Standard Uninstallation (Windows Settings / Start Menu)
1. Close AgentShield (or right-click the AgentShield system tray icon and click **Quit AgentShield**).
2. Open **Windows Settings → Apps → Installed apps**, search for **AgentShield v1.0.0**, and click **Uninstall** (or open **Start Menu → AgentShield → Uninstall AgentShield**).
3. Confirm the uninstallation prompt.

### What Is Removed
- `AgentShield.exe` and the Electron runtime
- Bundled frontend & backend application files inside the install directory
- Desktop shortcut (`AgentShield.lnk`)
- Start Menu folder (`AgentShield`)
- Windows `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\AgentShield` registry entry

### What Is Preserved by Default
- `%USERPROFILE%\.agentshield` (device identity cache and diagnostic logs) is **preserved** by default so audit logs and device identity are not lost accidentally.

---

## 2. Silent / Automated Uninstallation

```powershell
# Uninstall application binaries & shortcuts while preserving %USERPROFILE%\.agentshield
& "$env:LOCALAPPDATA\AgentShield\Uninstall-AgentShield.exe" /S

# Complete removal including %USERPROFILE%\.agentshield cache and logs
& "$env:LOCALAPPDATA\AgentShield\Uninstall-AgentShield.exe" /S /PURGE
```

---

## 3. Removing Residual Local Scheduled Tasks (If Configured)
If you previously registered the standalone endpoint daemon scheduled task via `scripts\install_windows.ps1 -RegisterScheduledTask`, remove it with:

```powershell
schtasks /delete /tn "AgentShieldEndpointAgent" /f
```
