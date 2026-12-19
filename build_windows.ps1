# Builds the hardened Windows onefile binary (JioSTB-Toolkit.exe) with Nuitka.
# Mirrors the flags in ci/build-release-binaries.yml (windows-x64 job).
# Usage:  powershell -ExecutionPolicy Bypass -File build_windows.ps1
# Output: build_win\JioSTB-Toolkit.exe

$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
$venvPy = Join-Path $root ".venv\Scripts\python.exe"

if (-not (Test-Path $venvPy)) {
    Write-Error "Virtualenv not found at $venvPy. Create it and install: nuitka ordered-set zstandard pycryptodome requests urllib3"
}

Set-Location (Join-Path $root "src")

& $venvPy -m nuitka `
    --onefile `
    --lto=yes `
    --assume-yes-for-downloads `
    --enable-plugin=tk-inter `
    --python-flag=no_docstrings `
    --python-flag=no_asserts `
    --msvc=latest `
    --windows-console-mode=attach `
    --windows-uac-admin `
    --include-module=mock_acs `
    --include-module=captive_lab `
    --include-module=captive_wifi_lab `
    --include-module=fota_captive_lab `
    --include-module=fota_monitor_acs `
    --include-module=dump_credentials `
    --include-module=post_adb_setup `
    --include-module=query_acs_direct `
    --include-module=doctor_lab `
    --include-module=proxy_server `
    --include-module=parse_pcap `
    --include-module=cert_vault `
    --include-module=network_manager `
    --include-module=runtime_paths `
    --include-module=secret_store `
    --include-raw-dir=../staged_tools/windows/platform-tools=platform-tools `
    --output-dir=../build_win `
    --output-filename="JioSTB-Toolkit.exe" `
    jiostb_suite.py

if ($LASTEXITCODE -ne 0) {
    Write-Error "Nuitka build failed with exit code $LASTEXITCODE"
}

Write-Host ""
Write-Host "Build complete:" (Join-Path $root "build_win\JioSTB-Toolkit.exe")
