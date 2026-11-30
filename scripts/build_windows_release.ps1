<#
.SYNOPSIS
    AgentShield v1.0.0 — Windows Release Candidate Build Script
.DESCRIPTION
    Stages Electron runtime, hardened desktop shell, production React frontend,
    FastAPI backend + venv, compiles Uninstall-AgentShield.exe, packages payload.zip,
    and builds standalone AgentShield-Setup-1.0.0.exe.
#>

$ErrorActionPreference = "Stop"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$rootDir = (Resolve-Path "$scriptDir\..").Path
$buildDir = Join-Path $rootDir "release_build"
$stageDir = Join-Path $buildDir "stage"
$releaseDir = Join-Path $rootDir "release"
$csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"

if (-not (Test-Path $csc)) {
    throw ".NET Framework 4.0 C# compiler not found at $csc"
}

Write-Host "[1/6] Cleaning build directories..." -ForegroundColor Cyan
if (Test-Path $buildDir) { Remove-Item -Recurse -Force $buildDir }
New-Item -ItemType Directory -Path $stageDir -Force | Out-Null
New-Item -ItemType Directory -Path $releaseDir -Force | Out-Null

Write-Host "[2/6] Staging Electron v33 runtime -> AgentShield.exe..." -ForegroundColor Cyan
$electronDist = Join-Path $rootDir "desktop\node_modules\electron\dist"
if (-not (Test-Path "$electronDist\electron.exe")) {
    throw "Electron runtime not found at $electronDist"
}
Copy-Item -Path "$electronDist\*" -Destination $stageDir -Recurse -Force
Rename-Item -Path (Join-Path $stageDir "electron.exe") -NewName "AgentShield.exe"
$defaultAsar = Join-Path $stageDir "resources\default_app.asar"
if (Test-Path $defaultAsar) { Remove-Item -Path $defaultAsar -Force }

$appStage = Join-Path $stageDir "resources\app"
New-Item -ItemType Directory -Path $appStage -Force | Out-Null
Copy-Item -Path "$rootDir\desktop\main.js" -Destination $appStage -Force
Copy-Item -Path "$rootDir\desktop\preload.js" -Destination $appStage -Force
Copy-Item -Path "$rootDir\desktop\package.json" -Destination $appStage -Force
Copy-Item -Path "$rootDir\desktop\tray_icon.png" -Destination $appStage -Force
Copy-Item -Path "$rootDir\desktop\assets" -Destination "$appStage\assets" -Recurse -Force

Write-Host "[3/6] Staging compiled Frontend (frontend/dist)..." -ForegroundColor Cyan
$feDist = Join-Path $rootDir "frontend\dist"
if (-not (Test-Path "$feDist\index.html")) {
    throw "Frontend production build missing. Run 'npm run build --prefix frontend' first."
}
$feStage = Join-Path $stageDir "frontend\dist"
New-Item -ItemType Directory -Path $feStage -Force | Out-Null
Copy-Item -Path "$feDist\*" -Destination $feStage -Recurse -Force

Write-Host "[4/6] Staging FastAPI Backend and Python venv..." -ForegroundColor Cyan
$beStage = Join-Path $stageDir "backend"
New-Item -ItemType Directory -Path $beStage -Force | Out-Null
Copy-Item -Path "$rootDir\backend\app" -Destination "$beStage\app" -Recurse -Force
Copy-Item -Path "$rootDir\backend\requirements.txt" -Destination $beStage -Force
Copy-Item -Path "$rootDir\backend\.venv" -Destination "$beStage\.venv" -Recurse -Force

# Remove caches and dev databases from fresh installer payload
Get-ChildItem -Path $beStage -Include "__pycache__",".pytest_cache" -Recurse -Directory | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
Get-ChildItem -Path $beStage -Filter "*.pyc" -Recurse -File | Remove-Item -Force -ErrorAction SilentlyContinue

Write-Host "[5/6] Compiling Uninstall-AgentShield.exe..." -ForegroundColor Cyan
$icoPath = Join-Path $rootDir "desktop\assets\icon.ico"
$uninstallExe = Join-Path $stageDir "Uninstall-AgentShield.exe"
& $csc /nologo /target:winexe /optimize+ `
    "/win32icon:$icoPath" `
    "/out:$uninstallExe" `
    /reference:System.Windows.Forms.dll `
    /reference:System.Drawing.dll `
    "$rootDir\installer\UninstallProgram.cs"
if ($LASTEXITCODE -ne 0) { throw "Failed to compile Uninstall-AgentShield.exe" }

Write-Host "[6/6] Compressing payload.zip and compiling AgentShield-Setup-1.0.0.exe..." -ForegroundColor Cyan
$payloadZip = Join-Path $buildDir "payload.zip"
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory($stageDir, $payloadZip, [System.IO.Compression.CompressionLevel]::Optimal, $false)

$setupExeRelease = Join-Path $releaseDir "AgentShield-Setup-1.0.0.exe"
$setupExeRoot = Join-Path $rootDir "AgentShield-Setup-1.0.0.exe"

& $csc /nologo /target:winexe /optimize+ `
    "/win32icon:$icoPath" `
    "/out:$setupExeRelease" `
    "/resource:$payloadZip,payload.zip" `
    /reference:System.Windows.Forms.dll `
    /reference:System.Drawing.dll `
    /reference:System.IO.Compression.dll `
    /reference:System.IO.Compression.FileSystem.dll `
    /reference:Microsoft.CSharp.dll `
    "$rootDir\installer\SetupProgram.cs"
if ($LASTEXITCODE -ne 0) { throw "Failed to compile AgentShield-Setup-1.0.0.exe" }

Copy-Item -Path $setupExeRelease -Destination $setupExeRoot -Force
$sizeMb = (Get-Item $setupExeRelease).Length / 1MB
Write-Host ("SUCCESS: Built {0} ({1:N2} MB)" -f $setupExeRelease, $sizeMb) -ForegroundColor Green
