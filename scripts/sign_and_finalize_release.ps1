<#
.SYNOPSIS
    AgentShield v1.0.0 — Operator Authenticode Signing & Manifest Finalization Script
.DESCRIPTION
    Signs AgentShield.exe, Uninstall-AgentShield.exe, rebuilds AgentShield-Setup-1.0.0.exe,
    signs the installer, verifies signatures via Get-AuthenticodeSignature, recalculates
    SHA-256 checksums, and regenerates JSON & Markdown release manifests.
    Does NOT upload or publish any files.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$CertThumbprint,
    [string]$TimestampUrl = "http://timestamp.digicert.com",
    [string]$SignToolPath = ""
)

$ErrorActionPreference = "Stop"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$rootDir = (Resolve-Path "$scriptDir\..").Path
$buildDir = Join-Path $rootDir "release_build"
$stageDir = Join-Path $buildDir "stage"
$releaseDir = Join-Path $rootDir "release"
$csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"

if (-not $SignToolPath) {
    $kitRoot = "${env:ProgramFiles(x86)}\Windows Kits\10\bin"
    $found = Get-ChildItem -Path $kitRoot -Filter "signtool.exe" -Recurse -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match "\\x64\\" } |
        Sort-Object FullName -Descending |
        Select-Object -First 1
    if (-not $found) { throw "signtool.exe not found. Install Windows 10/11 SDK or pass -SignToolPath." }
    $SignToolPath = $found.FullName
}

if (-not (Test-Path "$stageDir\AgentShield.exe")) {
    throw "Staged binaries not found in $stageDir. Run scripts\build_windows_release.ps1 first."
}

Write-Host "[1/5] Signing AgentShield.exe and Uninstall-AgentShield.exe..." -ForegroundColor Cyan
& $SignToolPath sign /fd SHA256 /sha1 $CertThumbprint /tr $TimestampUrl /td SHA256 /d "AgentShield" "$stageDir\AgentShield.exe"
if ($LASTEXITCODE -ne 0) { throw "Failed to sign AgentShield.exe" }

& $SignToolPath sign /fd SHA256 /sha1 $CertThumbprint /tr $TimestampUrl /td SHA256 /d "AgentShield Uninstaller" "$stageDir\Uninstall-AgentShield.exe"
if ($LASTEXITCODE -ne 0) { throw "Failed to sign Uninstall-AgentShield.exe" }

Write-Host "[2/5] Rebuilding payload.zip and AgentShield-Setup-1.0.0.exe with signed binaries..." -ForegroundColor Cyan
$payloadZip = Join-Path $buildDir "payload.zip"
if (Test-Path $payloadZip) { Remove-Item $payloadZip -Force }
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory($stageDir, $payloadZip, [System.IO.Compression.CompressionLevel]::Optimal, $false)

$icoPath = Join-Path $rootDir "desktop\assets\icon.ico"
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

Write-Host "[3/5] Signing AgentShield-Setup-1.0.0.exe..." -ForegroundColor Cyan
& $SignToolPath sign /fd SHA256 /sha1 $CertThumbprint /tr $TimestampUrl /td SHA256 /d "AgentShield v1.0.0 Setup" $setupExeRelease
if ($LASTEXITCODE -ne 0) { throw "Failed to sign AgentShield-Setup-1.0.0.exe" }
Copy-Item -Path $setupExeRelease -Destination $setupExeRoot -Force

Write-Host "[4/5] Verifying Authenticode signatures..." -ForegroundColor Cyan
$targets = @("$stageDir\AgentShield.exe", "$stageDir\Uninstall-AgentShield.exe", $setupExeRelease)
foreach ($t in $targets) {
    $sig = Get-AuthenticodeSignature $t
    if ($sig.Status -ne "Valid") {
        throw "Signature verification failed for $t (Status=$($sig.Status))"
    }
    Write-Host ("[OK] {0} -> {1} ({2})" -f $t, $sig.Status, $sig.SignerCertificate.Subject) -ForegroundColor Green
}

Write-Host "[5/5] Recalculating SHA-256 and regenerating release manifests..." -ForegroundColor Cyan
$hash = (Get-FileHash $setupExeRelease -Algorithm SHA256).Hash
$sizeBytes = (Get-Item $setupExeRelease).Length
$buildDate = (Get-Date).ToString("yyyy-MM-dd")
$installerSig = Get-AuthenticodeSignature $setupExeRelease
$signerSubject = $installerSig.SignerCertificate.Subject

$manifestObj = [ordered]@{
    product = "AgentShield"
    version = "1.0.0"
    release_channel = "General Availability"
    installer_filename = "AgentShield-Setup-1.0.0.exe"
    installer_size_bytes = $sizeBytes
    sha256 = $hash
    build_date = $buildDate
    supported_windows_versions = @(
        "Windows 10 (64-bit, Version 1909 or later)",
        "Windows 11 (64-bit)",
        "Windows Server 2022 (64-bit)"
    )
    code_signing_status = [ordered]@{
        signed = $true
        authenticode_status = "$($installerSig.Status)"
        signer_subject = $signerSubject
    }
    network_exposure = [ordered]@{
        backend_bind_host = "127.0.0.1"
        backend_port = 8000
        frontend_loopback_port = 5173
        public_ports_exposed = $false
    }
}

$manifestJsonPath = Join-Path $releaseDir "RELEASE_MANIFEST_v1.0.0.json"
$manifestObj | ConvertTo-Json -Depth 5 | Set-Content -Path $manifestJsonPath -Encoding UTF8

$manifestMdPath = Join-Path $rootDir "RELEASE_MANIFEST_v1.0.0.md"
@"
# AgentShield v1.0.0 — Release Manifest

- **Version:** `1.0.0` (Signed Release)
- **Installer Filename:** `AgentShield-Setup-1.0.0.exe`
- **SHA-256 Checksum:** `$hash`
- **Build Date:** `$buildDate`
- **Supported Windows Versions:** Windows 10 (64-bit, 1909+), Windows 11 (64-bit), Windows Server 2022 (64-bit)
- **Code-Signing Status:** **Signed & Verified** (`Authenticode Status: $($installerSig.Status)`, Signer: `$signerSubject`)
"@ | Set-Content -Path $manifestMdPath -Encoding UTF8

Write-Host "Release manifests regenerated. No files were uploaded or published." -ForegroundColor Green
