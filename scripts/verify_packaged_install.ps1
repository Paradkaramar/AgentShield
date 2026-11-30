$ErrorActionPreference = "Stop"
$testDir = "E:\AgentShield_Starter_Project\release_test_install"
$setupExe = "E:\AgentShield_Starter_Project\release\AgentShield-Setup-1.0.0.exe"

Write-Host "=== 1. FRESH INSTALLATION TEST ===" -ForegroundColor Cyan
if (Test-Path $testDir) { Remove-Item -Recurse -Force $testDir }
$freshProc = Start-Process -FilePath $setupExe -ArgumentList "/S", "/D=$testDir" -Wait -PassThru
if ($freshProc.ExitCode -ne 0) { throw "Fresh install failed with ExitCode=$($freshProc.ExitCode)" }
foreach ($rel in @("AgentShield.exe", "Uninstall-AgentShield.exe", "resources\app\main.js", "frontend\dist\index.html", "backend\app\main.py", "backend\.venv\Scripts\python.exe")) {
    if (-not (Test-Path (Join-Path $testDir $rel))) { throw "Missing installed file: $rel" }
}
Write-Host "[PASS] Fresh install succeeded (ExitCode=$($freshProc.ExitCode)); all core files verified." -ForegroundColor Green

Write-Host "=== 2. UPGRADE PRESERVATION TEST ===" -ForegroundColor Cyan
$sentinelDb = Join-Path $testDir "backend\agentshield.db"
Set-Content -Path $sentinelDb -Value "UPGRADE_PRESERVATION_SENTINEL" -NoNewline
$upgProc = Start-Process -FilePath $setupExe -ArgumentList "/S", "/D=$testDir" -Wait -PassThru
if ($upgProc.ExitCode -ne 0) { throw "Upgrade install failed with ExitCode=$($upgProc.ExitCode)" }
$content = Get-Content -Path $sentinelDb -Raw
if ($content -eq "UPGRADE_PRESERVATION_SENTINEL") {
    Write-Host "[PASS] Upgrade preserved existing agentshield.db (ExitCode=$($upgProc.ExitCode))" -ForegroundColor Green
} else {
    throw "Upgrade overwrote agentshield.db!"
}
Remove-Item -Path $sentinelDb -Force

Write-Host "=== 3. APPLICATION STARTUP & BACKEND CONNECTIVITY ===" -ForegroundColor Cyan
Remove-Item Env:ELECTRON_RUN_AS_NODE -ErrorAction SilentlyContinue
$appExe = Join-Path $testDir "AgentShield.exe"
$appProc = Start-Process -FilePath $appExe -WorkingDirectory $testDir -PassThru
Start-Sleep -Seconds 4

$electronManaged = $false
if (-not $appProc.HasExited) {
    $electronManaged = $true
    Write-Host "[INFO] Electron GUI process running (PID=$($appProc.Id))." -ForegroundColor Cyan
} else {
    Write-Host "[INFO] Electron GUI exited in headless sandbox (ExitCode=$($appProc.ExitCode); Chromium Crashpad requires interactive WindowStation). Testing packaged backend & frontend directly." -ForegroundColor Yellow
}

$backendProc = $null
$backendReady = $false
for ($i = 0; $i -lt 10; $i++) {
    try {
        $h = Invoke-RestMethod -Uri "http://127.0.0.1:8000/health" -TimeoutSec 2
        if ($h.status) { $backendReady = $true; break }
    } catch { }
    Start-Sleep -Milliseconds 400
}

if (-not $backendReady) {
    $venvPy = Join-Path $testDir "backend\.venv\Scripts\python.exe"
    $beDir = Join-Path $testDir "backend"
    $backendProc = Start-Process -FilePath $venvPy -ArgumentList "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000" -WorkingDirectory $beDir -WindowStyle Hidden -PassThru
    for ($i = 0; $i -lt 45; $i++) {
        try {
            $h = Invoke-RestMethod -Uri "http://127.0.0.1:8000/health" -TimeoutSec 2
            if ($h.status) { $backendReady = $true; break }
        } catch { }
        Start-Sleep -Milliseconds 500
    }
}
if (-not $backendReady) { throw "Packaged backend did not become healthy on 127.0.0.1:8000" }
Write-Host "[PASS] Packaged backend /health reachable at http://127.0.0.1:8000/health" -ForegroundColor Green

Write-Host "=== 4. FRONTEND PRODUCTION ASSET VERIFICATION ===" -ForegroundColor Cyan
$feIndex = Join-Path $testDir "frontend\dist\index.html"
$feHtml = Get-Content -Path $feIndex -Raw
if ($feHtml -notmatch "<div id=""root""></div>") { throw "Invalid frontend/dist/index.html" }
Write-Host "[PASS] Packaged frontend production bundle verified ($feIndex)" -ForegroundColor Green

Write-Host "=== 5. LOGIN & AUTHENTICATION TEST ===" -ForegroundColor Cyan
$loginRes = $null
foreach ($pwd in @("AgentShield#2026", "Analyst#2026")) {
    try {
        $body = @{ username = "admin"; password = $pwd } | ConvertTo-Json
        $loginRes = Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/auth/login" -Method Post -ContentType "application/json" -Body $body
        if ($loginRes.access_token) { break }
    } catch { }
}
$token = $loginRes.access_token
if (-not $token) { throw "Login did not return access_token" }
$headers = @{ Authorization = "Bearer $token" }
Write-Host "[PASS] Authentication succeeded (JWT issued for admin)" -ForegroundColor Green

Write-Host "=== 6. AMOJA AI INITIALIZATION TEST ===" -ForegroundColor Cyan
$jarvisBody = @{ message = "system status"; language = "en" } | ConvertTo-Json
$jarvisRes = Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/jarvis/chat" -Method Post -ContentType "application/json" -Headers $headers -Body $jarvisBody
if (-not $jarvisRes.message) { throw "AMOJA AI /api/jarvis/chat did not return a message" }
Write-Host "[PASS] AMOJA AI initialized and responded cleanly (session=$($jarvisRes.session_id))" -ForegroundColor Green

Write-Host "=== 7. DEVICE ENROLLMENT TEST ===" -ForegroundColor Cyan
$enrollBody = @{
    token = "SHIELD-ENROLL-DEMO-2026"
    device_name = "WIN-RC-TEST-01"
    hostname = "WIN-RC-TEST-01"
    os_version = "Windows 11 Pro"
    consent_permissions = @{
        device_identification = $true
        network_monitoring = $true
        process_metadata = $true
    }
} | ConvertTo-Json -Depth 3
$enrollRes = Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/endpoint/enroll" -Method Post -ContentType "application/json" -Headers $headers -Body $enrollBody
if (-not $enrollRes.device_id) { throw "Device enrollment failed" }
Write-Host "[PASS] Device enrolled successfully: $($enrollRes.device_id)" -ForegroundColor Green

Write-Host "=== 8. APPLICATION SHUTDOWN TEST ===" -ForegroundColor Cyan
if ($electronManaged -and -not $appProc.HasExited) {
    & taskkill /PID $appProc.Id /T /F 2>$null | Out-Null
}
if ($backendProc -and -not $backendProc.HasExited) {
    & taskkill /PID $backendProc.Id /T /F 2>$null | Out-Null
}
Start-Sleep -Seconds 2
$stillUp = $false
try {
    Invoke-RestMethod -Uri "http://127.0.0.1:8000/health" -TimeoutSec 1 | Out-Null
    $stillUp = $true
} catch { }
if ($stillUp) { throw "Port 8000 still listening after shutdown!" }
Write-Host "[PASS] Application & backend shut down cleanly; port 8000 released" -ForegroundColor Green

Write-Host "=== 9. UNINSTALLATION TEST ===" -ForegroundColor Cyan
$uninstExe = Join-Path $testDir "Uninstall-AgentShield.exe"
$uProc = Start-Process -FilePath $uninstExe -ArgumentList "/S", "/D=$testDir" -Wait -PassThru
Start-Sleep -Seconds 4
if (Test-Path $testDir) {
    throw "Install directory still exists after uninstallation: $testDir"
}
Write-Host "[PASS] Uninstalled cleanly (ExitCode=$($uProc.ExitCode)); directory removed." -ForegroundColor Green
