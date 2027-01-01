<#
.SYNOPSIS
    Local Windows release builder for FreeTG.exe with bundled BloodCore native engine.
.PARAMETER SkipBloodCore
    Skip rebuilding bloodcore\freetg-bloodcore.exe (uses existing binary if present).
.PARAMETER SkipTests
    Skip Blood/Python test suites before building.
#>
param(
    [switch]$SkipBloodCore,
    [switch]$SkipTests
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot

try {
    $llvmBin = "C:\Program Files\LLVM\bin"
    $bloodBin = Join-Path $env:LOCALAPPDATA "Programs\Blood\bin"
    if (Test-Path $llvmBin) { $env:PATH = "$llvmBin;$env:PATH" }
    if (Test-Path $bloodBin) { $env:PATH = "$bloodBin;$env:PATH" }

    if (-not $SkipBloodCore) {
        if (-not (Get-Command blood -ErrorAction SilentlyContinue)) {
            throw "Blood compiler not found on PATH (expected in $bloodBin)."
        }
        Write-Host "==> Building BloodCore native engine..." -ForegroundColor Cyan
        Push-Location (Join-Path $RepoRoot "bloodcore")
        try {
            blood check
            if ($LASTEXITCODE -ne 0) { throw "blood check failed" }
            blood lint
            if ($LASTEXITCODE -ne 0) { throw "blood lint failed" }
            if (-not $SkipTests) {
                blood test freetg --engine vm
                if ($LASTEXITCODE -ne 0) { throw "blood VM tests failed" }
                blood test freetg_awslc --engine native
                if ($LASTEXITCODE -ne 0) { throw "blood AWS-LC native tests failed" }
            }
            blood build freetg.main -o freetg-bloodcore.exe --release
            if ($LASTEXITCODE -ne 0) { throw "blood release build failed" }
            .\freetg-bloodcore.exe --version
            .\freetg-bloodcore.exe --selftest
            if ($LASTEXITCODE -ne 0) { throw "freetg-bloodcore.exe --selftest failed" }
        } finally {
            Pop-Location
        }
    }

    if (-not $SkipTests) {
        Write-Host "==> Running Privacy Gate & Python tests..." -ForegroundColor Cyan
        python scripts/privacy_gate.py
        if ($LASTEXITCODE -ne 0) { throw "privacy_gate.py failed" }
        python -m unittest test_freetg.CryptoUnitTests test_freetg.BloodCoreBridgeTests -v
        if ($LASTEXITCODE -ne 0) { throw "Python unit tests failed" }
    }

    Write-Host "==> Building standalone FreeTG.exe via PyInstaller..." -ForegroundColor Cyan
    python -m PyInstaller --noconfirm --clean FreeTG.spec
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller build failed" }

    $coreExe = Join-Path $RepoRoot "bloodcore\freetg-bloodcore.exe"
    if (Test-Path $coreExe) {
        Copy-Item $coreExe (Join-Path $RepoRoot "dist\freetg-bloodcore-windows-x86_64.exe") -Force
    }

    Write-Host "==> Verifying dist\FreeTG.exe --selftest..." -ForegroundColor Cyan
    $p = Start-Process -FilePath (Join-Path $RepoRoot "dist\FreeTG.exe") -ArgumentList "--selftest" -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "FreeTG.exe --selftest failed with exit code $($p.ExitCode)" }

    $hashExe = (Get-FileHash -Algorithm SHA256 (Join-Path $RepoRoot "dist\FreeTG.exe")).Hash.ToLowerInvariant()
    $lines = @("$hashExe  FreeTG.exe")
    $distCore = Join-Path $RepoRoot "dist\freetg-bloodcore-windows-x86_64.exe"
    if (Test-Path $distCore) {
        $hashCore = (Get-FileHash -Algorithm SHA256 $distCore).Hash.ToLowerInvariant()
        $lines += "$hashCore  freetg-bloodcore-windows-x86_64.exe"
    }
    ($lines -join "`n") + "`n" | Set-Content -Encoding ascii -NoNewline (Join-Path $RepoRoot "dist\SHA256SUMS.txt")
    Get-Content (Join-Path $RepoRoot "dist\SHA256SUMS.txt")
    Write-Host "==> Build complete: dist\FreeTG.exe" -ForegroundColor Green
} finally {
    Pop-Location
}
