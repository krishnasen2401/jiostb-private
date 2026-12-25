@echo off
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo Requesting Administrator privileges...
    powershell -NoProfile -Command "Start-Process cmd.exe -ArgumentList '/k \"\"%~f0\"\"' -Verb RunAs"
    exit /b
)
cd /d "%~dp0"
call "%~dp0scripts\ensure-python.bat"
if %errorlevel% neq 0 exit /b 1

echo ==========================================================
echo Starting Jio STB Wi-Fi Hotspot ADB Unlock Lab (Universal)
echo ==========================================================
echo [*] If this tool helps you, please star our GitHub repo:
echo     https://github.com/krishnasen2401/jiostb
echo ==========================================================
echo.
echo Select your Jio STB Attack / Certificate Mode:
echo   [1] Auto-Detect (All Models): Offline Zero-401 (eMudhra -^> RILROOTCA auto-switch) [RECOMMENDED]
echo   [2] Manual: eMudhra Only (JHS Series: JHSB200/JHSC200/JHSD200 - Locked Cert)
echo   [3] Manual: RILROOTCA Only (JMS Series: JMSC200A/JMSD200A/Legacy - Locked Cert)
echo   [4] JMS Priority (Start RILROOTCA first, auto-fallback to eMudhra)
echo   [5] JHS Priority (Start eMudhra first, auto-fallback to RILROOTCA)
echo   [6] Online Relay Hijack (Forward Inform/401 to Real Jio ACS or Tunnel/Proxy -^> Hijack Empty POST)
echo   [7] FerroSTB Parity Mode (Win7 Safe: GenieACS Headers + Single Session Cookie)
echo   [8] Offline Local 401 Digest Mode (Simulated CPEDigestLogin 401 Challenge)
echo   [9] Disable SSL / No Keys (Plain HTTP Fallback - rejects TLS, waits for HTTP CWMP)
echo   [10] Manual: RILROOTCA 2024+2009 Only (2024 rootca.crt + 2009 RILROOTCA - Locked Cert)
echo.
set MODEL_CHOICE=1
set /p MODEL_CHOICE="Enter choice [1-10, default 1]: "

set STB_MODEL=auto
set EXTRA_PS_FLAGS=

if "%MODEL_CHOICE%"=="2" goto :MODE_2
if "%MODEL_CHOICE%"=="3" goto :MODE_3
if "%MODEL_CHOICE%"=="4" goto :MODE_4
if "%MODEL_CHOICE%"=="5" goto :MODE_5
if "%MODEL_CHOICE%"=="6" goto :MODE_6
if "%MODEL_CHOICE%"=="7" goto :MODE_7
if "%MODEL_CHOICE%"=="8" goto :MODE_8
if "%MODEL_CHOICE%"=="9" goto :MODE_9
if "%MODEL_CHOICE%"=="10" goto :MODE_10
echo [+] Configured for Auto-Detect Zero-401 (Dual Auto-Switching eMudhra + RILROOTCA + GenieACS Headers)
goto :MODE_DONE

:MODE_2
set STB_MODEL=emudhra
set EXTRA_PS_FLAGS=-LockCert
echo [+] Manual Mode: Locked to eMudhra chain (forged_chain.pem)
goto :MODE_DONE

:MODE_3
set STB_MODEL=rilrootca
set EXTRA_PS_FLAGS=-LockCert
echo [+] Manual Mode: Locked to RILROOTCA chain (acs_chain.pem)
goto :MODE_DONE

:MODE_4
set STB_MODEL=jms
echo [+] JMS Priority: Starting with RILROOTCA (auto-fallback to eMudhra)
goto :MODE_DONE

:MODE_5
set STB_MODEL=jhs
echo [+] JHS Priority: Starting with eMudhra (auto-fallback to RILROOTCA)
goto :MODE_DONE

:MODE_6
echo.
echo Select certificate for Online Relay Hijack:
echo   [1] Auto-Detect (eMudhra ^<-^> RILROOTCA) [default]
echo   [2] Manual eMudhra Only (JHS)
echo   [3] Manual RILROOTCA Only (JMS)
set RELAY_CERT=1
set /p RELAY_CERT="Enter relay cert choice [1-3, default 1]: "
set EXTRA_PS_FLAGS=-Relay
if "%RELAY_CERT%"=="2" (
    set STB_MODEL=emudhra
    set EXTRA_PS_FLAGS=-Relay -LockCert
) else if "%RELAY_CERT%"=="3" (
    set STB_MODEL=rilrootca
    set EXTRA_PS_FLAGS=-Relay -LockCert
) else (
    set STB_MODEL=auto
)
echo.
echo Optional TCP Tunnel / Proxy Override (press Enter for direct JioFiber 49.40.134.113:8443):
set UPSTREAM_TARGET=
set /p UPSTREAM_TARGET="  Upstream host:port (e.g. 0.tcp.in.ngrok.io:12345, or blank): "
if "%UPSTREAM_TARGET%"=="" goto :SKIP_UPSTREAM
for /f "tokens=1,2 delims=:" %%A in ("%UPSTREAM_TARGET%") do call :APPEND_UPSTREAM "%%A" "%%B"
:SKIP_UPSTREAM
set PROXY_TARGET=
set /p PROXY_TARGET="  HTTP CONNECT proxy URL (e.g. http://host:port, or blank): "
if not "%PROXY_TARGET%"=="" set EXTRA_PS_FLAGS=%EXTRA_PS_FLAGS% -ProxyUrl %PROXY_TARGET%
echo [+] Online Relay Mode enabled (forwarding Inform/401 when upstream is reachable, auto-fallback offline)
goto :MODE_DONE

:APPEND_UPSTREAM
if not "%~1"=="" set EXTRA_PS_FLAGS=%EXTRA_PS_FLAGS% -UpstreamHost %~1
if not "%~2"=="" set EXTRA_PS_FLAGS=%EXTRA_PS_FLAGS% -UpstreamPort %~2
exit /b 0

:MODE_7
echo.
echo Select hardware priority for FerroSTB Parity Mode:
echo   [1] Auto-Detect (Dual Auto-Switch: eMudhra ^<-^> RILROOTCA) [default]
echo   [2] JMS Series (JMSC200A / JMSB200A / JMSD200A - RILROOTCA first + auto-fallback)
echo   [3] JHS Series (JHSB200 / JHSC200 / JHSD200 - eMudhra first + auto-fallback)
set FERRO_FAM=1
set /p FERRO_FAM="Enter choice [1-3, default 1]: "
set EXTRA_PS_FLAGS=-FerroStb
if "%FERRO_FAM%"=="2" (
    set STB_MODEL=jms
) else if "%FERRO_FAM%"=="3" (
    set STB_MODEL=jhs
) else (
    set STB_MODEL=auto
)
echo [+] FerroSTB Parity Mode enabled (Win7 Safe: GenieACS/1.2.9 + SOAPServer + single session cookie)
goto :MODE_DONE

:MODE_8
set STB_MODEL=auto
set EXTRA_PS_FLAGS=-Local401
echo [+] Offline Local 401 Digest Mode enabled (issues CPEDigestLogin 401 challenge + GenieACS headers)
goto :MODE_DONE

:MODE_9
set STB_MODEL=auto
set EXTRA_PS_FLAGS=-NoSsl
echo [+] Disable SSL / No Keys Mode enabled (rejects TLS ClientHello; serves plain HTTP CWMP on fallback)
goto :MODE_DONE

:MODE_10
set STB_MODEL=rilrootca_2024
set EXTRA_PS_FLAGS=-LockCert
echo [+] Manual Mode: Locked to RILROOTCA 2024+2009 chain (acs_chain_2024_and_2009.pem)

:MODE_DONE

echo.
echo [*] IPv6 Blocker Active: IPv6 DNS sinkhole + RA/DHCPv6 block rules enabled.
echo [*] Tip: If STB never contacts the lab, temporarily turn OFF Windows Firewall
echo     (or pause Quick Heal/McAfee) as AV firewalls can drop incoming port 9443/8443 packets.
echo [*] PRO-TIP: If STB loops on /generate_204 or fails TLS (CERTIFICATE_UNKNOWN),
echo     perform a FACTORY RESET on the STB (Settings -^> Device Preferences -^> Reset).
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\start-adb-wifi.ps1" -AcsScript "mock_acs.py" -Model "%STB_MODEL%" %EXTRA_PS_FLAGS%
pause
