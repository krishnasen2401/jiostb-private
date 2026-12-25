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
if (-not $PSScriptRoot) { $PSScriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Definition }
. (Join-Path $PSScriptRoot 'lab-helpers.ps1')
$base = Resolve-LabBaseDir -ScriptDir $PSScriptRoot
$labAddress = '192.168.137.1'
$labPrefix = 24

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "       JIO STB WI-FI HOTSPOT CAPTIVE LAB INITIALIZER       " -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

# 1. Clean up lingering lab / mock ACS processes
Write-Host "`n[1/5] Cleaning up old processes & freeing ports..." -ForegroundColor Yellow
Stop-LabPortProcesses -UdpPorts @(53,67,123) -TcpPorts @(53,80,443,7443,7547,8080,8443,9443) -ScriptPatterns @('captive_wifi_lab', 'mock_acs')
Stop-LabPidFiles -BaseDir $base -FileNames @('captive-wifi-lab.pid', 'captive-lab.pid')

# 2. Stop w32time so our NTP server can bind to UDP 123
Write-Host "[2/5] Stopping Windows Time Service (w32time) for Port 123..." -ForegroundColor Yellow
Stop-Service w32time -Force -ErrorAction SilentlyContinue
Set-Service w32time -StartupType Disabled -ErrorAction SilentlyContinue

Show-QuickHealWarningIfPresent -ActionHint 'Re-run this Wi-Fi unlock script.'

# 3. Configure Virtual Hotspot / Hosted Network
Write-Host "[3/5] Checking Wi-Fi Hotspot configuration..." -ForegroundColor Yellow

$hasLabIp = Test-LabHasIP -IPAddress $labAddress
if (-not $hasLabIp) {
    & netsh.exe wlan set hostednetwork mode=allow ssid="JioSTB-Setup" key="password123" | Out-Null
    & netsh.exe wlan start hostednetwork | Out-Null
    Start-Sleep -Seconds 2
}

$hotspotAdapter = Get-LabHotspotAdapter -LabAddress $labAddress

if (-not $hotspotAdapter) {
    Write-Host "[!] Note: Could not find an active Wi-Fi Hotspot adapter automatically." -ForegroundColor Yellow
    Write-Host "    If you are using Windows Mobile Hotspot:" -ForegroundColor Cyan
    Write-Host "    1. Open Windows Settings -> Network & internet -> Mobile hotspot" -ForegroundColor Cyan
    Write-Host "    2. Toggle Mobile hotspot to ON (SSID: JioSTB-Setup, Pass: password123)" -ForegroundColor Cyan
    Write-Host "    * Windows 11 Tip: Windows requires an active internet connection to enable Hotspot." -ForegroundColor DarkYellow
    Write-Host "      (Workaround: Connect PC to phone hotspot first, turn Mobile Hotspot ON, then proceed)" -ForegroundColor DarkYellow
    Write-Host "    * HP Victus / AMD / MediaTek MT7921 Tip: If Wi-Fi loops ON/OFF, use Direct Ethernet!" -ForegroundColor DarkYellow
    Write-Host "    The server will still bind to 0.0.0.0 and listen for connections!`n" -ForegroundColor Yellow
} else {
    Write-Host "[+] Found Hotspot Adapter: $($hotspotAdapter.Name) ($($hotspotAdapter.InterfaceDescription))" -ForegroundColor Green
    Add-LabHotspotIPs -Adapter $hotspotAdapter -LabAddress $labAddress -PrefixLength $labPrefix -AliasIPs @('8.8.8.8', '142.250.190.46', '49.44.112.10')
}

# 4. Configure Windows Firewall
Write-Host "[4/5] Updating Windows Firewall rules for Wi-Fi Lab..." -ForegroundColor Yellow
Set-LabFirewallRules -Prefix 'LocalLab-WifiHotspot' -AllowIcmp

# 5. Launch Servers
Write-Host "[5/5] Launching Mock ACS Server ($AcsScript) and Captive Lab..." -ForegroundColor Green
$python = (Get-Command python -ErrorAction Stop).Source
$env:CAPTIVE_BIND_IP = '0.0.0.0'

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
# Start selected mock ACS script in a separate console window so logs are clearly visible
Write-Host "Starting Mock ACS Server ($acsArgString)..."
Start-Process -FilePath (Join-Path $base 'scripts\run-acs-window.bat') -ArgumentList $acsArgString -WorkingDirectory $base

Write-Host "`n>>> Starting captive_wifi_lab.py..." -ForegroundColor Cyan
& $python (Join-Path $base 'captive_wifi_lab.py')
