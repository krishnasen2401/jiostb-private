#Requires -RunAsAdministrator
param(
    [string]$AcsScript = 'mock_acs_universal.py',
    [string]$Model = 'auto',
    [switch]$LockCert,
    [switch]$Relay,
    [switch]$FerroStb,
    [switch]$Local401,
    [switch]$NoSsl,
    [string]$UpstreamHost = '',
    [string]$UpstreamPort = '',
    [string]$ProxyUrl = '',
    [string]$CustomCert = ''
)
$ErrorActionPreference = 'Continue'
if (-not $PSScriptRoot) {
    $PSScriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Definition
}
if (-not $PSScriptRoot) {
    $PSScriptRoot = (Get-Location).Path
}
. (Join-Path $PSScriptRoot 'lab-helpers.ps1')
$base = Resolve-LabBaseDir -ScriptDir $PSScriptRoot
$adapterName = 'Ethernet'
$labAddress = '192.168.50.1'
$labPrefix = 24

Write-Host "Cleaning up lingering lab / mock ACS processes..."
Stop-LabPortProcesses -UdpPorts @(53,67,123) -TcpPorts @(53,80,443,7443,7547,8080,8443,9443) -ScriptPatterns @('captive_lab', 'mock_acs', 'fota_captive')
Stop-LabPidFiles -BaseDir $base -FileNames @('captive-lab.pid')

Write-Host "Stopping Windows Time Service (w32time) to free Port 123..."
Stop-Service w32time -Force -ErrorAction SilentlyContinue
Set-Service w32time -StartupType Disabled -ErrorAction SilentlyContinue

Write-Host "Stopping Windows Mobile Hotspot / ICS service (SharedAccess) to free Port 53..."
Stop-Service -Name "SharedAccess" -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 1

Show-QuickHealWarningIfPresent -ActionHint 'Re-run this unlock script.'

# Detect Ethernet / USB-to-Ethernet Adapter
Write-Host "Detecting Ethernet / USB-to-Ethernet Adapter..."
$adapter = Select-LabEthernetAdapter
if (-not $adapter) {
    Read-Host "Press Enter to exit..."
    exit 1
}

$adapterName = $adapter.Name
Write-Host "[+] Using Ethernet Adapter: $adapterName ($($adapter.InterfaceDescription))" -ForegroundColor Green
if ($adapter.Status -eq "Disconnected") {
    Write-Host "[!] Warning: Ethernet Adapter shows 'Disconnected'. Please ensure the RJ45 cable is plugged firmly into both PC and Jio STB!" -ForegroundColor Yellow
}
Set-LabAdapterStaticAndAliases -Adapter $adapter -PrimaryIP $labAddress -PrefixLength $labPrefix -AliasIPs @('8.8.8.8', '142.250.190.46', '49.44.112.10')
Start-Sleep -Seconds 2

Set-LabFirewallRules -Prefix 'LocalLab' -AllowIcmp -IsolateSubnet

$env:STB_MODEL = $Model
$env:LOCK_CERT = if ($LockCert) { '1' } else { '0' }
$env:ENABLE_UPSTREAM_RELAY = if ($Relay) { '1' } else { '0' }
$env:ENABLE_401_CHALLENGE = if ($Relay) { '1' } else { '0' }
$env:FERROSTB_MODE = if ($FerroStb) { '1' } else { '0' }
$env:LOCAL_401 = if ($Local401) { '1' } else { '0' }
$env:NO_SSL = if ($NoSsl) { '1' } else { '0' }
if ($UpstreamHost) { $env:REAL_ACS_IP = $UpstreamHost }
if ($UpstreamPort) { $env:REAL_ACS_PORT = $UpstreamPort }
if ($ProxyUrl) { $env:UPSTREAM_PROXY = $ProxyUrl }
$python = (Get-Command python -ErrorAction Stop).Source
$env:CAPTIVE_BIND_IP = '0.0.0.0'
$acsArgs = @($AcsScript, '--model', $Model)
if ($LockCert) { $acsArgs += '--lock-cert' }
if ($Relay) { $acsArgs += @('--relay', '--challenge-401') }
if ($FerroStb) { $acsArgs += '--ferrostb' }
if ($Local401) { $acsArgs += '--local-401' }
if ($NoSsl) { $acsArgs += '--no-ssl' }
if ($UpstreamHost) { $acsArgs += @('--upstream-host', "`"$UpstreamHost`"") }
if ($UpstreamPort) { $acsArgs += @('--upstream-port', $UpstreamPort) }
if ($ProxyUrl) { $acsArgs += @('--proxy', "`"$ProxyUrl`"") }
if ($CustomCert) { $acsArgs += @('--cert', "`"$CustomCert`"") }
$acsArgString = $acsArgs -join ' '
Write-Host "Starting Mock ACS Server ($acsArgString)..."
Start-Process -FilePath (Join-Path $base 'scripts\run-acs-window.bat') -ArgumentList $acsArgString -WorkingDirectory $base
Write-Host ""
Write-Host "==========================================================" -ForegroundColor Green
Write-Host ">>> ACTION: POWER-CYCLE (REBOOT) THE JIO STB NOW! <<<" -ForegroundColor Yellow
Write-Host "1. Unplug the power cable from the back of the STB." -ForegroundColor Cyan
Write-Host "2. Connect Ethernet cable between PC and STB." -ForegroundColor Cyan
Write-Host "3. Plug power back in. The STB TR-069 client only connects on boot!" -ForegroundColor Cyan
Write-Host "==========================================================`n" -ForegroundColor Green
Write-Host "Starting isolated captive lab (captive_lab.py) on '$adapterName' at $labAddress"
& $python (Join-Path $base 'captive_lab.py')
