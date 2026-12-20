import ctypes
import json
import os
import platform
import subprocess
import sys
from typing import Dict, List, Tuple

IS_WIN = platform.system().lower().startswith("win")
IS_MAC = platform.system().lower() == "darwin"
IS_LINUX = platform.system().lower() == "linux"

LAB_ALIAS_IPS = ["8.8.8.8", "142.250.190.46", "49.44.112.10"]


def is_admin() -> bool:
    if IS_WIN:
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


def relaunch_as_admin() -> bool:
    if not IS_WIN:
        return False
    try:
        params = " ".join(f'"{a}"' for a in sys.argv[1:])
        if getattr(sys, "frozen", False) or "__compiled__" in globals():
            exe = sys.executable if os.path.isfile(sys.executable) else os.path.abspath(sys.argv[0])
            rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1)
        else:
            script = os.path.abspath(sys.argv[0])
            arg_str = f'"{script}" {params}'.strip()
            rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, arg_str, None, 1)
        return int(rc) > 32
    except Exception:
        return False


def _run_ps(ps_script: str, timeout: int = 30) -> Tuple[int, str, str]:
    res = subprocess.run(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
        capture_output=True,
        text=True,
        timeout=timeout,
        # GUI (no-console) launches inherit invalid std handles; never inherit them.
        stdin=subprocess.DEVNULL,
    )
    return res.returncode, res.stdout.strip(), res.stderr.strip()


def _run_cmd(args: List[str], timeout: int = 20) -> Tuple[int, str, str]:
    res = subprocess.run(args, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
    return res.returncode, res.stdout.strip(), res.stderr.strip()


def list_adapters() -> List[Dict[str, str]]:
    """Return physical/wired/Wi-Fi adapters across Windows, Linux, and macOS."""
    adapters: List[Dict[str, str]] = []
    if IS_WIN:
        ps = r"""
$ErrorActionPreference='SilentlyContinue'
$list = Get-NetAdapter | Where-Object {
    $_.InterfaceDescription -notmatch 'Loopback|Hyper-V|VirtualBox|VMware|WSL|Bluetooth|Tunnel|Teredo|ISATAP|Wi-Fi Direct'
} | ForEach-Object {
    $ips = (Get-NetIPAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4 | Select-Object -ExpandProperty IPAddress) -join ', '
    $dhcp = (Get-NetIPInterface -InterfaceIndex $_.ifIndex -AddressFamily IPv4 | Select-Object -First 1 -ExpandProperty Dhcp)
    [PSCustomObject]@{
        name = $_.Name
        desc = $_.InterfaceDescription
        status = [string]$_.Status
        media = [string]$_.PhysicalMediaType
        ifIndex = [string]$_.ifIndex
        ips = $ips
        dhcp = [string]$dhcp
    }
}
$list | ConvertTo-Json -Compress
"""
        rc, out, _ = _run_ps(ps)
        if rc == 0 and out:
            try:
                parsed = json.loads(out)
                if isinstance(parsed, dict):
                    parsed = [parsed]
                return [
                    {
                        "name": str(x.get("name", "")),
                        "desc": str(x.get("desc", "")),
                        "status": str(x.get("status", "")),
                        "media": str(x.get("media", "")),
                        "ifIndex": str(x.get("ifIndex", "")),
                        "ips": str(x.get("ips", "")),
                        "dhcp": str(x.get("dhcp", "")),
                    }
                    for x in parsed
                ]
            except Exception:
                pass
    elif IS_LINUX:
        rc, out, _ = _run_cmd(["ip", "-j", "addr", "show"])
        if rc == 0 and out:
            try:
                for iface in json.loads(out):
                    name = iface.get("ifname", "")
                    if name in ("lo", "docker0") or name.startswith(("veth", "br-")):
                        continue
                    ips = [
                        a.get("local", "")
                        for a in iface.get("addr_info", [])
                        if a.get("family") == "inet"
                    ]
                    adapters.append(
                        {
                            "name": name,
                            "desc": iface.get("link_type", "ether"),
                            "status": iface.get("operstate", "UNKNOWN"),
                            "media": "Linux",
                            "ifIndex": str(iface.get("ifindex", "")),
                            "ips": ", ".join(ips),
                            "dhcp": "?",
                        }
                    )
            except Exception:
                pass
    elif IS_MAC:
        rc, out, _ = _run_cmd(["networksetup", "-listallnetworkservices"])
        if rc == 0 and out:
            for line in out.splitlines()[1:]:
                svc = line.strip().lstrip("*")
                if not svc:
                    continue
                adapters.append(
                    {
                        "name": svc,
                        "desc": "macOS Network Service",
                        "status": "Disabled" if line.startswith("*") else "Enabled",
                        "media": "macOS",
                        "ifIndex": svc,
                        "ips": "",
                        "dhcp": "?",
                    }
                )
    return adapters


def setup_ethernet_lab(adapter_name: str, lab_ip: str = "192.168.50.1") -> Tuple[bool, str]:
    """Configure wired Ethernet interface with 192.168.50.1/24 + Jio STB intercept aliases."""
    logs: List[str] = []
    if IS_WIN:
        safe_name = adapter_name.replace("'", "''")
        aliases_ps = ", ".join(f"'{ip}'" for ip in LAB_ALIAS_IPS)
        ps = f"""
$ErrorActionPreference='Continue'
Stop-Service w32time -Force -ErrorAction SilentlyContinue
Stop-Service SharedAccess -Force -ErrorAction SilentlyContinue
& netsh.exe interface portproxy reset | Out-Null
$ad = Get-NetAdapter -Name '{safe_name}' -ErrorAction SilentlyContinue
if (-not $ad) {{ throw "Adapter '{safe_name}' not found" }}
Set-NetIPInterface -InterfaceIndex $ad.ifIndex -AddressFamily IPv6 -Forwarding Disabled -RouterDiscovery Disabled -ManagedAddressConfiguration Disabled -OtherStatefulConfiguration Disabled -Advertising Disabled -ErrorAction SilentlyContinue
Set-NetIPInterface -InterfaceIndex $ad.ifIndex -AddressFamily IPv4 -Forwarding Disabled -Dhcp Disabled -ErrorAction SilentlyContinue
Get-NetRoute -InterfaceIndex $ad.ifIndex -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
Get-NetIPAddress -InterfaceIndex $ad.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object {{ $_.IPAddress -ne '127.0.0.1' }} | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
New-NetIPAddress -InterfaceIndex $ad.ifIndex -IPAddress '{lab_ip}' -PrefixLength 24 -ErrorAction SilentlyContinue | Out-Null
foreach ($ip in @({aliases_ps})) {{
    New-NetIPAddress -InterfaceIndex $ad.ifIndex -IPAddress $ip -PrefixLength 32 -ErrorAction SilentlyContinue | Out-Null
}}
foreach ($p in @(53, 67, 123)) {{
    $rn = "JioSTB-Suite-UDP-$p"
    Remove-NetFirewallRule -DisplayName $rn -ErrorAction SilentlyContinue
    New-NetFirewallRule -DisplayName $rn -Direction Inbound -Protocol UDP -LocalPort $p -Action Allow | Out-Null
}}
foreach ($p in @(53, 80, 443, 7443, 7547, 8080, 8443, 9443, 8888)) {{
    $rn = "JioSTB-Suite-TCP-$p"
    Remove-NetFirewallRule -DisplayName $rn -ErrorAction SilentlyContinue
    New-NetFirewallRule -DisplayName $rn -Direction Inbound -Protocol TCP -LocalPort $p -Action Allow | Out-Null
}}
Write-Output "[+] Configured {safe_name} -> {lab_ip}/24 + aliases ({', '.join(LAB_ALIAS_IPS)})"
"""
        rc, out, err = _run_ps(ps, timeout=40)
        if out:
            logs.append(out)
        if err:
            logs.append(err)
        return rc == 0, "\n".join(logs)

    if IS_LINUX:
        try:
            _run_cmd(["ip", "addr", "flush", "dev", adapter_name])
            rc, _, err = _run_cmd(["ip", "addr", "add", f"{lab_ip}/24", "dev", adapter_name])
            for ip in LAB_ALIAS_IPS:
                _run_cmd(["ip", "addr", "add", f"{ip}/32", "dev", adapter_name])
            _run_cmd(["ip", "link", "set", adapter_name, "up"])
            return rc == 0, f"[+] Linux {adapter_name} -> {lab_ip}/24 + aliases" if rc == 0 else err
        except Exception as e:
            return False, str(e)

    if IS_MAC:
        try:
            rc, _, err = _run_cmd(["networksetup", "-setmanual", adapter_name, lab_ip, "255.255.255.0", lab_ip])
            return rc == 0, f"[+] macOS {adapter_name} -> {lab_ip}/24" if rc == 0 else err
        except Exception as e:
            return False, str(e)

    return False, "Unsupported OS"


def scan_adb_lan(port: int = 5555, timeout: float = 0.35) -> List[str]:
    """Probe active local /24 IPv4 LAN subnets for hosts listening on ADB TCP port 5555."""
    import ipaddress
    import socket
    from concurrent.futures import ThreadPoolExecutor

    prefixes = []
    for ad in list_adapters():
        for raw_ip in (ad.get("ips") or "").split(","):
            ip = raw_ip.strip()
            if not ip or ip.startswith(("127.", "169.254.")):
                continue
            try:
                net = ipaddress.ip_network(f"{ip}/24", strict=False)
                if net not in prefixes:
                    prefixes.append((net, ip))
            except ValueError:
                pass

    targets: List[str] = []
    for net, local_ip in prefixes[:3]:
        for host in net.hosts():
            hs = str(host)
            if hs != local_ip:
                targets.append(hs)
    for extra in ("192.168.50.2", "192.168.137.2"):
        if extra not in targets:
            targets.append(extra)

    found: List[str] = []
    if not targets:
        return found

    def _probe(ip: str) -> str | None:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            if s.connect_ex((ip, port)) == 0:
                return f"{ip}:{port}"
        except OSError:
            pass
        finally:
            s.close()
        return None

    with ThreadPoolExecutor(max_workers=64) as ex:
        for res in ex.map(_probe, targets):
            if res:
                found.append(res)
    return found


def start_windows_hotspot(ssid: str = "JioSTB-Setup", passphrase: str = "password123") -> Tuple[bool, str]:
    """Start Windows Mobile Hotspot / HostedNetwork fallback and attach 192.168.137.1 aliases."""
    if not IS_WIN:
        if IS_LINUX:
            rc, out, err = _run_cmd(["nmcli", "device", "wifi", "hotspot", "ifname", "wlan0", "ssid", ssid, "password", passphrase])
            return rc == 0, out or err
        return False, "Automatic Wi-Fi Hotspot creation is Windows/Linux(nmcli) only; use System Settings Internet Sharing on macOS."

    ps = f"""
$ErrorActionPreference='Continue'
Stop-Service w32time -Force -ErrorAction SilentlyContinue
$started = $false
try {{
    [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime] | Out-Null
    $profile = [Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]::GetInternetConnectionProfile()
    if ($profile) {{
        $tm = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::CreateFromConnectionProfile($profile)
        $cfg = $tm.GetCurrentAccessPointConfiguration()
        $cfg.Ssid = '{ssid}'
        $cfg.Passphrase = '{passphrase}'
        $null = $tm.ConfigureAccessPointAsync($cfg)
        Start-Sleep -Milliseconds 500
        if ($tm.TetheringOperationalState.ToString() -ne 'On') {{
            $op = $tm.StartTetheringAsync()
            for ($i=0; $i -lt 30; $i++) {{
                if ($op.Status.ToString() -ne 'Started') {{ break }}
                Start-Sleep -Milliseconds 300
            }}
        }}
        if ($tm.TetheringOperationalState.ToString() -eq 'On') {{ $started = $true }}
    }}
}} catch {{}}
if (-not $started) {{
    & netsh.exe wlan set hostednetwork mode=allow ssid="{ssid}" key="{passphrase}" | Out-Null
    & netsh.exe wlan start hostednetwork | Out-Null
    Start-Sleep -Seconds 2
}}
$hs = Get-NetIPAddress -IPAddress '192.168.137.1' -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1
if ($hs) {{
    foreach ($ip in @('8.8.8.8', '142.250.190.46', '49.44.112.10')) {{
        New-NetIPAddress -InterfaceIndex $hs.InterfaceIndex -IPAddress $ip -PrefixLength 32 -ErrorAction SilentlyContinue | Out-Null
    }}
    Write-Output "[+] Hotspot active on interface index $($hs.InterfaceIndex) (192.168.137.1 + aliases)"
}} else {{
    Write-Output "[!] Hotspot adapter 192.168.137.1 not detected yet; servers still bind 0.0.0.0."
}}
"""
    rc, out, err = _run_ps(ps, timeout=45)
    return rc == 0, "\n".join(x for x in (out, err) if x)


def reset_all_adapters(adapter_names: List[str] | None = None) -> Tuple[bool, str]:
    """Stop ICS/Hotspot, remove lab static/alias IPs, restore DHCP + Auto DNS + firewall + w32time."""
    if IS_WIN:
        explicit = ", ".join(f"'{n.replace(chr(39), chr(39)*2)}'" for n in (adapter_names or []))
        ps = f"""
$ErrorActionPreference='Continue'
Write-Output "[*] Stopping Windows Mobile Hotspot / ICS / pktmon..."
try {{
    [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime] | Out-Null
    $profile = [Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]::GetInternetConnectionProfile()
    if ($profile) {{
        $tm = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::CreateFromConnectionProfile($profile)
        if ($tm.TetheringOperationalState.ToString() -eq 'On') {{
            $op = $tm.StopTetheringAsync()
            for ($i=0; $i -lt 20; $i++) {{
                if ($op.Status.ToString() -ne 'Started') {{ break }}
                Start-Sleep -Milliseconds 250
            }}
        }}
    }}
}} catch {{}}
& netsh.exe wlan stop hostednetwork 2>$null | Out-Null
Stop-Service -Name 'icssvc' -Force -ErrorAction SilentlyContinue
try {{
    $netShare = New-Object -ComObject HNetCfg.HNetShare
    foreach ($conn in $netShare.EnumEveryConnection) {{
        try {{
            $cfg = $netShare.INetSharingConfigurationForINetConnection($conn)
            if ($cfg.SharingEnabled) {{ $cfg.DisableSharing() }}
        }} catch {{}}
    }}
}} catch {{}}
Stop-Service -Name 'SharedAccess' -Force -ErrorAction SilentlyContinue
& netsh.exe interface portproxy reset | Out-Null

$targets = @()
$explicitNames = @({explicit})
if ($explicitNames.Count -gt 0) {{
    foreach ($nm in $explicitNames) {{
        $ad = Get-NetAdapter -Name $nm -ErrorAction SilentlyContinue
        if ($ad) {{ $targets += $ad }}
    }}
}}
if ($targets.Count -eq 0) {{
    $targets = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {{
        $_.InterfaceDescription -notmatch 'Loopback|Hyper-V|VirtualBox|VMware|WSL|Bluetooth|Tunnel|Teredo|ISATAP|Wi-Fi Direct'
    }})
}}
foreach ($ad in $targets) {{
    $hasLab = Get-NetIPAddress -InterfaceIndex $ad.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object {{
        $_.IPAddress -in @('192.168.50.1', '8.8.8.8', '142.250.190.46', '49.44.112.10')
    }}
    if ($hasLab -or ($explicitNames -contains $ad.Name)) {{
        foreach ($ip in @('192.168.50.1', '8.8.8.8', '142.250.190.46', '49.44.112.10')) {{
            Get-NetIPAddress -InterfaceIndex $ad.ifIndex -IPAddress $ip -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
        }}
        Set-NetIPInterface -InterfaceIndex $ad.ifIndex -AddressFamily IPv4 -Dhcp Enabled -ErrorAction SilentlyContinue
        Set-NetIPInterface -InterfaceIndex $ad.ifIndex -AddressFamily IPv6 -RouterDiscovery Enabled -ErrorAction SilentlyContinue
        Set-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -ResetServerAddresses -ErrorAction SilentlyContinue
        Write-Output "[+] Restored DHCP & Auto-DNS on: $($ad.Name)"
    }}
}}
Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object {{
    $_.DisplayName -match '^(Jio-|JioSTB-Suite|LocalLab|HotspotToolkit)'
}} | Remove-NetFirewallRule -ErrorAction SilentlyContinue
& pktmon.exe stop 2>$null | Out-Null
& pktmon.exe filter remove 2>$null | Out-Null
Set-Service w32time -StartupType Manual -ErrorAction SilentlyContinue
Start-Service w32time -ErrorAction SilentlyContinue
Write-Output "[+] Adapters, firewall rules, portproxy, and w32time restored."
"""
        rc, out, err = _run_ps(ps, timeout=45)
        return rc == 0, "\n".join(x for x in (out, err) if x)

    if IS_LINUX:
        msgs = []
        targets = adapter_names or [a["name"] for a in list_adapters()]
        for dev in targets:
            for ip in ["192.168.50.1/24"] + [f"{x}/32" for x in LAB_ALIAS_IPS]:
                _run_cmd(["ip", "addr", "del", ip, "dev", dev])
            _run_cmd(["nmcli", "device", "reapply", dev])
            msgs.append(f"[+] Reset Linux adapter {dev}")
        return True, "\n".join(msgs)

    if IS_MAC:
        msgs = []
        targets = adapter_names or [a["name"] for a in list_adapters()]
        for svc in targets:
            _run_cmd(["networksetup", "-setdhcp", svc])
            _run_cmd(["networksetup", "-setdnsservers", svc, "Empty"])
            msgs.append(f"[+] Restored DHCP & DNS on macOS service {svc}")
        return True, "\n".join(msgs)

    return False, "Unsupported OS"


def scan_adb_lan(port: int = 5555, timeout: float = 0.35) -> List[str]:
    """Probe active local /24 IPv4 LAN subnets for hosts listening on ADB TCP port 5555."""
    import ipaddress
    import socket
    from concurrent.futures import ThreadPoolExecutor

    prefixes = []
    for ad in list_adapters():
        for raw_ip in (ad.get("ips") or "").split(","):
            ip = raw_ip.strip()
            if not ip or ip.startswith(("127.", "169.254.")):
                continue
            try:
                net = ipaddress.ip_network(f"{ip}/24", strict=False)
                if net not in prefixes:
                    prefixes.append((net, ip))
            except ValueError:
                pass

    targets: List[str] = []
    for net, local_ip in prefixes[:3]:
        for host in net.hosts():
            hs = str(host)
            if hs != local_ip:
                targets.append(hs)
    for extra in ("192.168.50.2", "192.168.137.2"):
        if extra not in targets:
            targets.append(extra)

    found: List[str] = []
    if not targets:
        return found

    def _probe(ip: str) -> str | None:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            if s.connect_ex((ip, port)) == 0:
                return f"{ip}:{port}"
        except OSError:
            pass
        finally:
            s.close()
        return None

    with ThreadPoolExecutor(max_workers=64) as ex:
        for res in ex.map(_probe, targets):
            if res:
                found.append(res)
    return found
