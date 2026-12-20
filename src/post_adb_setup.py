"""
Jio STB 1-Click Post-ADB Setup & Debloater Tool
Automates complete lockdown, debloating, custom launcher deployment,
hotkey remapping, and system optimizations on unlocked Reliance Jio STBs.

Compatible with:
- JHS D200 v1 / v2 (SDMC / franklin / Amlogic S905X2)
- JHS C200 v1 / v2 / v3 (Skyworth)
- JHS B200 / JMS B200A (Bluebank)
- Android 9 (TeleOS 1.x) & Android 11 (TeleOS 2.x)
"""

import os
import sys
import time
import json
import base64
import hashlib
import subprocess
import re

# Vendor secret keys are resolved at runtime from the XOR-obfuscated secret_store.
from secret_store import manufacturer_keys, default_acsdata, dns_hint_hosts

MANUFACTURER_KEYS = manufacturer_keys()

# Essential bloatware to disable/freeze (Safe for all models)
# NOTE: com.jio.tr069client and com.jio.store are NOW disabled by default
# because leaving TR-069 + JioStore enabled on 11.3.46 allowed silent 11.4.5 updates!
# Use Action [6] (Package Manager) or Action [5] anytime to restore any package individually.
SAFE_DEBLOAT_PACKAGES = [
    # Iwedia OTA updaters (Freezes background OTAs on JHS series)
    "com.iwedia.updateservice",
    "com.iwedia.httpupdate",
    "com.iwedia.pvodupdateservice",
    "com.iwedia.updatercuotaservice",
    # Jio FOTA updaters (Freezes background OTAs on JMS series: JMSC200, JMSD200, JMSB200)
    "com.jio.httpupdate",
    "com.jio.usbupdate",
    "com.rjil.jio.stb.commandreceiver",
    # TR-069 & JioStore (Disabled by default to prevent silent 11.3.46 -> 11.4.5 OTA pushes)
    "com.jio.tr069client",
    "insight.tr069.client",
    "com.jio.store",
    # Jio Ads & Content injection / Promo screensavers / Inactivity sleep popup
    "com.jio.stbadservice",
    "com.jio.bioscopecontentservice",
    "com.jio.screensaver",
    "com.jio.stb.screensaver",
    "com.jio.stb.screens",
    "com.jiostb.inactivitytimer",
    "com.jio.stb.bot",
    "com.jio.stb.hotellauncher",
    # Telemetry, trackers & background schedulers
    "com.jio.jiobackgroundscheduler",
    "com.jio.backgroundscheduler",
    "com.jio.appoptimizer",
    "com.jio.adc.embedded",
    "com.jio.adc.aka",
    "com.jio.systemstats",
    "com.rjil.jiostblogservice",
    "com.rjil.podlogservice",
    "com.jio.stb.remotediagnose",
    "com.jio.universalsetup",
    "com.netflix.partnertoken",
]

# Packages that must NEVER be disabled on JHS/JMS boxes
PROTECTED_PACKAGES = [
    "com.media.jio.sso.stb",     # Required for JioTV+ & LiveTV login!
]

from runtime_paths import (
    APP_DIR,
    APKS_DIR,
    CREDS_PATH,
    find_adb_binary,
    find_apks_dir,
    get_writable_apks_dir,
)
def get_adb_binary():
    return find_adb_binary()

ADB_BIN = get_adb_binary()
TARGET_ADB_SERIAL = None
_GLOBAL_ADB_CMDS = {"devices", "connect", "disconnect", "version", "start-server", "kill-server", "help"}


def set_adb_target(serial=None):
    """Pin subsequent device ADB commands to a specific USB serial or IP:port target."""
    global TARGET_ADB_SERIAL
    s = (serial or "").strip()
    TARGET_ADB_SERIAL = s if s and s != "(auto)" else None
    return TARGET_ADB_SERIAL


def get_connected_devices():
    """Return list of (serial, detail) for ready ADB devices (USB and TCP/IP)."""
    devs = run_adb(["devices", "-l"])
    found = []
    for line in devs.splitlines()[1:]:
        parts = line.strip().split(None, 2)
        if len(parts) >= 2 and parts[1] == "device":
            found.append((parts[0], parts[2] if len(parts) > 2 else ""))
    return found


def run_adb(cmd, timeout=10):
    try:
        prefix = [ADB_BIN]
        use_target = TARGET_ADB_SERIAL
        if isinstance(cmd, list):
            if use_target and cmd and cmd[0] not in _GLOBAL_ADB_CMDS and cmd[0] != "-s":
                prefix = [ADB_BIN, "-s", use_target]
            full_cmd = prefix + cmd
        else:
            first_tok = (cmd.strip().split(None, 1) or [""])[0]
            if use_target and first_tok not in _GLOBAL_ADB_CMDS and not cmd.strip().startswith("-s "):
                full_cmd = f'"{ADB_BIN}" -s "{use_target}" {cmd}'
            else:
                full_cmd = f'"{ADB_BIN}" {cmd}'
        res = subprocess.run(full_cmd, capture_output=True, text=True, timeout=timeout, shell=not isinstance(cmd, list), stdin=subprocess.DEVNULL)
        return res.stdout.strip()
    except Exception as e:
        return ""

def run_adb_shell(shell_cmd, timeout=10):
    return run_adb(["shell", shell_cmd], timeout=timeout)

def is_package_enabled(pkg):
    res = run_adb_shell(f"pm list packages -e {pkg}")
    return any(line.strip() == f"package:{pkg}" for line in res.splitlines())

def is_package_disabled(pkg):
    res = run_adb_shell(f"pm list packages -d {pkg}")
    return any(line.strip() == f"package:{pkg}" for line in res.splitlines())

def is_package_installed(pkg):
    res = run_adb_shell(f"pm list packages {pkg}")
    return any(line.strip() == f"package:{pkg}" for line in res.splitlines())

def get_installed_packages():
    """Returns a set of all package names installed on the device (including uninstalled system packages)."""
    res = run_adb_shell("pm list packages -u")
    pkgs = set()
    for line in res.splitlines():
        line = line.strip()
        if line.startswith("package:"):
            pkgs.add(line[8:].strip())
    return pkgs

def get_installed_home_packages():
    """Dynamically finds all packages on the device that declare android.intent.category.HOME."""
    out = run_adb_shell("cmd package query-activities -a android.intent.action.MAIN -c android.intent.category.HOME")
    home_pkgs = set()
    for line in out.splitlines():
        line = line.strip()
        m = re.search(r'([a-zA-Z0-9_\.]+)/[a-zA-Z0-9_\.]+', line)
        if m:
            pkg = m.group(1)
            if pkg not in ["com.spocky.projengmenu", "com.klevico.monet", "com.atroc.tvhome"]:
                home_pkgs.add(pkg)
    # Also include known stock launcher candidates if present on this hardware model
    known_candidates = [
        "com.iwedia.ui.rjio.launcher.reliance",
        "com.jio.media.stblauncher",
        "com.jio.jiolauncher",
        "com.google.android.tvlauncher",
        "com.jio.media.ondemand",
        "com.jio.stb.screens",
    ]
    installed = get_installed_packages()
    for k in known_candidates:
        if k in installed:
            home_pkgs.add(k)
    for pkg in installed:
        if "bluebank" in pkg.lower() and "launcher" in pkg.lower():
            home_pkgs.add(pkg)
    return home_pkgs

def check_connection():
    devs = run_adb(["devices"])
    lines = [line.strip() for line in devs.splitlines() if line.strip()]
    active_devices = [l for l in lines[1:] if "device" in l and "offline" not in l and "unauthorized" not in l]
    return len(active_devices) > 0

def get_candidate_ips():
    candidates = ["192.168.50.2"]
    from runtime_paths import LOGS_DIR
    log_path = str(LOGS_DIR / "mock_acs.log")
    if os.path.exists(log_path):
        try:
            with open(log_path, "r", encoding="utf-8", errors="ignore") as lf:
                lines = lf.readlines()[-200:]
            for line in reversed(lines):
                m = re.search(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):\d+", line)
                if m:
                    ip = m.group(1)
                    if not ip.startswith("127.") and ip not in candidates:
                        candidates.append(ip)
        except Exception:
            pass
    return candidates

def connect_device():
    active = get_connected_devices()
    if active:
        if len(active) > 1 and not TARGET_ADB_SERIAL:
            # Prefer Jio STB IP or USB hardware over arbitrary endpoints when multiple exist
            preferred = next((s for s, _ in active if s.startswith("192.168.50.")), active[0][0])
            set_adb_target(preferred)
        return True

    # Automatically probe discovered candidate IPs from lab and mock_acs.log
    candidates = get_candidate_ips()
    try:
        import network_manager as nm
        for host in nm.scan_adb_lan(port=5555, timeout=0.25):
            ip_only = host.split(":", 1)[0]
            if ip_only not in candidates:
                candidates.append(ip_only)
    except Exception:
        pass
    for ip in candidates:
        target = f"{ip}:5555"
        print(f"[*] Probing ADB at {target}...", end=" ", flush=True)
        run_adb(["connect", target])
        time.sleep(1.5)
        if check_connection():
            print("CONNECTED!")
            return True
        print("Not reached")

    print("\n[!] No active ADB device found.")
    print("    If your STB is on Wi-Fi/Ethernet, enter its IP address below:")
    ip = input("    STB IP address (e.g. 192.168.29.10) [Enter to skip]: ").strip()
    if not ip:
        return False

    target = f"{ip}:5555" if ":" not in ip else ip
    print(f"[*] Connecting to {target}...")
    run_adb(["connect", target])
    time.sleep(2)
    return check_connection()

def detect_device_info():
    model = run_adb_shell("getprop ro.product.model")
    device = run_adb_shell("getprop ro.product.device")
    manufacturer = run_adb_shell("getprop ro.product.manufacturer")
    build_id = run_adb_shell("getprop ro.build.display.id")
    serial = run_adb_shell("getprop ro.serialno")
    if not serial:
        serial = run_adb(["get-serialno"])
    acsdata = run_adb_shell("getprop ro.acsdata") or default_acsdata()

    combined = f"{model} {device} {manufacturer}".upper()
    if any(k in combined for k in ["JHSD", "JMSD", "SDMC"]):
        vendor = "SDMC"
    elif any(k in combined for k in ["JHSC", "JMSC", "SKYWORTH"]):
        vendor = "Skyworth"
    elif any(k in combined for k in ["JHSB", "JMSB", "BLUEBANK"]):
        vendor = "Bluebank"
    else:
        vendor = "SDMC"

    return {
        "model": model or "JioSTB",
        "device": device or "unknown",
        "manufacturer": manufacturer or "Reliance Jio",
        "vendor": vendor,
        "build_id": build_id or "unknown",
        "serial": serial or "unknown",
        "acsdata": acsdata
    }

def step_debloat():
    print("\n" + "=" * 60)
    print("  STEP 1: Freezing OTA Updaters & Disabling Jio Ads / Telemetry")
    print("=" * 60)

    installed = get_installed_packages()

    for pkg in SAFE_DEBLOAT_PACKAGES:
        if pkg not in installed:
            # Normal: different hardware models (JMSC vs JHSD vs JHSB) ship different packages
            continue

        print(f"  [-] Disabling {pkg}...", end=" ", flush=True)
        try:
            run_adb_shell(f"pm suspend --user 0 {pkg}")
        except Exception: pass
        out = run_adb_shell(f"pm disable-user --user 0 {pkg}")
        try:
            run_adb_shell(f"am force-stop {pkg}")
        except Exception: pass
        if "disabled" in out.lower() or "new state" in out.lower():
            print("OK")
        else:
            print("OK (suspended)")

    # Clear OTA download caches (safe if package not present on this model)
    for ota_pkg in ["com.iwedia.httpupdate", "com.iwedia.updateservice", "com.jio.httpupdate", "com.jio.usbupdate"]:
        if ota_pkg in installed:
            try: run_adb_shell(f"pm clear {ota_pkg}")
            except Exception: pass

    run_adb_shell("settings put global ota_disable_automatic_update 1")
    run_adb_shell("settings put global package_verifier_enable 0")
    run_adb_shell("settings put global package_verifier_user_consent 0")
    run_adb_shell("settings put secure screensaver_enabled 0")
    run_adb_shell("settings put secure screensaver_activate_on_dock 0")
    run_adb_shell("settings put secure screensaver_activate_on_sleep 0")
    print("[+] OTA Updaters, com.jio.tr069client, and com.jio.store frozen (blocks silent 11.4.5 updates).")
    print("[+] Package Verifier deadlock & promo screensaver timers disabled.")
    print("[*] Tip: Use Action [6] Package Manager anytime if you want to restore any package individually.")

def enable_accessibility_service(service_name):
    """Safely appends an accessibility service without overwriting or disabling existing services."""
    cur_a11y = run_adb_shell("settings get secure enabled_accessibility_services").strip()
    services = [s.strip() for s in cur_a11y.split(":") if s.strip() and s.strip() != "null"] if cur_a11y else []
    if service_name not in services:
        services.append(service_name)
    new_a11y = ":".join(services)
    run_adb_shell("settings put secure accessibility_enabled 0")
    run_adb_shell(f'settings put secure enabled_accessibility_services "{new_a11y}"')
    run_adb_shell("settings put secure accessibility_enabled 1")
    return new_a11y

def disable_accessibility_service(service_name):
    """Safely removes an accessibility service from enabled_accessibility_services."""
    cur_a11y = run_adb_shell("settings get secure enabled_accessibility_services").strip()
    services = [s.strip() for s in cur_a11y.split(":") if s.strip() and s.strip() != "null"] if cur_a11y else []
    if service_name in services:
        services.remove(service_name)
    new_a11y = ":".join(services) if services else "null"
    run_adb_shell(f'settings put secure enabled_accessibility_services "{new_a11y}"')

INSTALL_PERMISSION_PKGS = [
    "io.github.wingedpanther.openshelf",  # OpenShelf
    "cm.aptoidetv.pt",                    # Aptoide TV
    "com.phlox.tvwebbrowser",             # TV Bro
    "com.hamondev.shevery",               # Shevery
    "com.shevery",                        # Shevery (alt package ID)
    "com.aurora.store",                   # Aurora Store
    "dev.imranr.obtainium",               # Obtainium
    "org.fdroid.fdroid",                  # F-Droid
    "org.localsend.localsend_app",        # LocalSend
    "com.aefyr.sai",                      # SAI Split Installer
    "com.rhythm.installer",               # Universal Installer
    "com.cxinventor.file.explorer",       # Cx File Explorer
    "com.lonelycatgames.Xplore",          # X-plore File Manager
    "com.mixplorer",                      # MiXplorer
    "com.liskovsoft.smarttubetv",         # SmartTube (self-updates)
    "com.liskovsoft.smarttubetv.beta",    # SmartTube Beta
    "com.google.android.documentsui",     # Files UI
    "com.android.documentsui",            # AOSP Files UI
]

_STORAGE_PERMS = [
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
]

PREGRANT_PERMISSIONS = {
    "io.github.wingedpanther.openshelf": {"pm": _STORAGE_PERMS, "appops": ["REQUEST_INSTALL_PACKAGES"]},
    "cm.aptoidetv.pt": {"pm": _STORAGE_PERMS, "appops": ["REQUEST_INSTALL_PACKAGES"]},
    "com.phlox.tvwebbrowser": {"pm": _STORAGE_PERMS, "appops": ["REQUEST_INSTALL_PACKAGES"]},
    "com.hamondev.shevery": {
        "pm": _STORAGE_PERMS + ["android.permission.WRITE_SECURE_SETTINGS"],
        "appops": ["REQUEST_INSTALL_PACKAGES", "SYSTEM_ALERT_WINDOW", "GET_USAGE_STATS", "MANAGE_EXTERNAL_STORAGE", "WRITE_SETTINGS"],
        "whitelist": True,
    },
    "com.shevery": {
        "pm": _STORAGE_PERMS + ["android.permission.WRITE_SECURE_SETTINGS"],
        "appops": ["REQUEST_INSTALL_PACKAGES", "SYSTEM_ALERT_WINDOW", "GET_USAGE_STATS", "MANAGE_EXTERNAL_STORAGE", "WRITE_SETTINGS"],
        "whitelist": True,
    },
    "com.spocky.projengmenu": {
        "pm": _STORAGE_PERMS + ["android.permission.WRITE_SECURE_SETTINGS"],
        "appops": ["SYSTEM_ALERT_WINDOW", "GET_USAGE_STATS", "WRITE_SETTINGS"],
        "whitelist": True,
    },
    "com.klevico.monet": {
        "pm": _STORAGE_PERMS + ["android.permission.WRITE_SECURE_SETTINGS"],
        "appops": ["SYSTEM_ALERT_WINDOW", "GET_USAGE_STATS"],
        "whitelist": True,
    },
    "com.atroc.tvhome": {
        "pm": ["android.permission.WRITE_SECURE_SETTINGS"],
        "appops": ["SYSTEM_ALERT_WINDOW", "GET_USAGE_STATS"],
        "whitelist": True,
    },
    "io.github.sds100.keymapper": {
        "pm": ["android.permission.WRITE_SECURE_SETTINGS"],
        "appops": ["SYSTEM_ALERT_WINDOW"],
        "whitelist": True,
    },
    "dev.dedsec.micbridge": {"appops": ["SYSTEM_ALERT_WINDOW"], "whitelist": True},
    "com.google.android.apps.mediashell": {
        "pm": [
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_COARSE_LOCATION",
            "android.permission.RECORD_AUDIO",
        ],
        "whitelist": True,
    },
    "com.gathin.tvhome": {"pm": _STORAGE_PERMS, "appops": ["SYSTEM_ALERT_WINDOW"], "whitelist": True},
    "com.google.android.gms": {
        "pm": _STORAGE_PERMS + [
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_COARSE_LOCATION",
        ],
        "appops": ["REQUEST_INSTALL_PACKAGES", "SYSTEM_ALERT_WINDOW", "GET_USAGE_STATS", "MANAGE_EXTERNAL_STORAGE"],
        "whitelist": True,
    },
    "com.android.vending": {
        "pm": _STORAGE_PERMS,
        "appops": ["REQUEST_INSTALL_PACKAGES"],
        "whitelist": True,
    },
}

def grant_required_permissions(extra_pkgs=None):
    """Pre-grant install (REQUEST_INSTALL_PACKAGES), storage, overlay, and secure settings permissions."""
    installed = get_installed_packages()
    granted_pkgs = []

    for pkg in INSTALL_PERMISSION_PKGS:
        if pkg in installed:
            run_adb_shell(f"appops set {pkg} REQUEST_INSTALL_PACKAGES allow")
            for perm in _STORAGE_PERMS:
                run_adb_shell(f"pm grant {pkg} {perm}")
            granted_pkgs.append(pkg)

    for pkg, spec in PREGRANT_PERMISSIONS.items():
        if pkg not in installed:
            continue
        for perm in spec.get("pm", []):
            run_adb_shell(f"pm grant {pkg} {perm}")
        for op in spec.get("appops", []):
            run_adb_shell(f"appops set {pkg} {op} allow")
        if spec.get("whitelist"):
            run_adb_shell(f"dumpsys deviceidle whitelist +{pkg}")
        if pkg not in granted_pkgs:
            granted_pkgs.append(pkg)

    for pkg in (extra_pkgs or []):
        p = pkg.strip()
        if not p:
            continue
        run_adb_shell(f"appops set {p} REQUEST_INSTALL_PACKAGES allow")
        run_adb_shell(f"appops set {p} MANAGE_EXTERNAL_STORAGE allow")
        for perm in _STORAGE_PERMS:
            run_adb_shell(f"pm grant {p} {perm}")
        granted_pkgs.append(p)

    print(f"  [+] Pre-granted install & required permissions for {len(granted_pkgs)} installed app(s).")
    return granted_pkgs

def step_grant_permissions_menu():
    print("\n" + "=" * 65)
    print("  GRANT INSTALL & RUNTIME PERMISSIONS")
    print("=" * 65)
    print("  [1] Pre-grant Install & Runtime Permissions for ALL Required / Installed Apps")
    print("  [2] Grant Install Unknown Apps + Storage for a Custom Package Name")
    print("  [0] Return to Main Menu")
    sub = input("\nEnter choice [0-2, default: 1]: ").strip() or "1"
    if sub == "1":
        grant_required_permissions()
    elif sub == "2":
        pkg = input("  Enter package name (e.g. com.lonelycatgames.Xplore): ").strip()
        if pkg:
            grant_required_permissions(extra_pkgs=[pkg])

def install_apk_file(path, timeout=60):
    """Install a local APK via adb install -r -g, falling back to adb install -r."""
    res = run_adb(["install", "-r", "-g", path], timeout=timeout)
    if "Success" not in res:
        res = run_adb(["install", "-r", path], timeout=timeout)
    return ("Success" in res), res


def step_install_apks():
    print("\n" + "=" * 60)
    print("  STEP 2: Installing Essential Bundled Utilities")
    print("=" * 60)

    apks_dir = str(find_apks_dir())

    if not os.path.exists(apks_dir):
        print(f"[-] Directory {apks_dir} not found. Skipping APK installation.")
        return

    apk_files = [
        ("Projectivy Launcher (Premium Leanback UI)", "ProjectivyLauncher.apk"),
        ("Monet Launcher (Clean Ad-free UI)", "monet-launcher.apk"),
        ("TV Home (Fast Leanback TV Launcher with HomeKeeper)", "TVHome.apk"),
        ("Key Mapper (Open-Source Button Remapper)", "KeyMapper.apk"),
        ("OpenShelf (FOSS Android TV App Store)", "OpenShelf-0.7.0.apk"),
        ("Shevery (On-device Shizuku shell)", "shevery-release.apk"),
        ("Google Cast Receiver (Official Chromecast)", "mediashell.apk"),
        ("Aptoide TV (Android TV App Store)", "AptoideTV.apk"),
        ("TV Bro (TV Web Browser & Downloader)", "TVBro.apk"),
        ("SmartTube ATV Bridge (YouTube Remote Bridge)", "stn_bridge_atv.apk"),
        ("Android TV Settings Shortcut", "AndroidSettingsShortcut.apk"),
        ("Jio Settings Shortcut", "JioSettingsShortcut.apk"),
        ("MicBridge (Voice Input for Sideloaded Apps)", "micbridge.apk"),
    ]

    for label, filename in apk_files:
        path = os.path.join(apks_dir, filename)
        if not os.path.exists(path):
            continue

        print(f"  [*] Installing {label}...", end=" ", flush=True)
        ok, res = install_apk_file(path, timeout=35)
        if ok:
            print("SUCCESS")
        else:
            print(f"FAILED ({res})")

    grant_required_permissions()

    # Enable MicBridge accessibility service safely if installed
    mb_check = run_adb_shell("pm list packages dev.dedsec.micbridge")
    if "dev.dedsec.micbridge" in mb_check:
        enable_accessibility_service("dev.dedsec.micbridge/.MicA11yService")

LAUNCHER_CHOICES = {
    "1": ("com.spocky.projengmenu", "ProjectivyLauncher.apk"),
    "2": ("com.klevico.monet", "monet-launcher.apk"),
    "3": ("com.atroc.tvhome", "TVHome.apk"),
}


def ensure_launcher_installed(choice):
    """Install the chosen launcher APK from find_apks_dir() when the package is missing.

    Returns (ok: bool, message: str). No-op when already installed or choice == '4'.
    """
    if choice == "4":
        return True, "  [*] Keeping current launcher."
    pkg, apk = LAUNCHER_CHOICES.get(choice, LAUNCHER_CHOICES["1"])
    if is_package_installed(pkg):
        return True, f"  [+] {pkg} already installed."
    apks_dir = str(find_apks_dir())
    path = os.path.join(apks_dir, apk)
    if not os.path.exists(path):
        return False, (
            f"  [-] {pkg} is not installed and {apk} was not found in {apks_dir}.\n"
            f"      Place the apks\\ folder next to the executable (from the toolkit repo),\n"
            f"      or run 'Install All apks/' first, then retry."
        )
    ok, res = install_apk_file(path, timeout=60)
    if ok:
        return True, f"  [+] Installed {apk}."
    return False, f"  [-] Failed to install {apk}: {res[:200]}"


def configure_launcher(choice):
    """Non-interactive launcher setup: '1' Projectivy, '2' Monet, '3' TV Home, '4' keep current."""
    print("\n" + "=" * 60)
    print("  STEP 3: Configuring Default Launcher & Bypassing PMS Reboot Bug")
    print("=" * 60)

    if choice == "4":
        print("  [*] Keeping current launcher configuration.")
        return "com.spocky.projengmenu"

    print("  [*] Detecting active stock launchers on this box...")
    stock_launchers = get_installed_home_packages()

    if stock_launchers:
        for s_pkg in stock_launchers:
            print(f"  [-] Deactivating stock launcher: {s_pkg}...")
            # 1. Suspend app (persists across reboots)
            try: run_adb_shell(f"pm suspend --user 0 {s_pkg}")
            except Exception: pass
            # 2. Disable app for user 0
            try: run_adb_shell(f"pm disable-user --user 0 {s_pkg}")
            except Exception: pass
            # 3. Uninstall for user 0 (bypasses Jio's PMS Relax SCAN_REQUIRE_KNOWN re-activation)
            try: run_adb_shell(f"pm uninstall --user 0 {s_pkg}")
            except Exception: pass
            # 4. Clear data & stop process
            try: run_adb_shell(f"pm clear {s_pkg}")
            except Exception: pass
            try: run_adb_shell(f"am force-stop {s_pkg}")
            except Exception: pass
    else:
        print("  [+] No active stock launchers detected.")

    # Also freeze Jio background watchdogs that attempt to restore the stock launcher
    installed = get_installed_packages()
    watchdog_pkgs = [
        "com.jio.stbadservice",
        "com.jio.appoptimizer",
        "com.jio.jiobackgroundscheduler",
        "com.jio.backgroundscheduler",
        "com.jio.screensaver",
        "com.jio.bioscopecontentservice"
    ]
    for w_pkg in watchdog_pkgs:
        if w_pkg in installed:
            try: run_adb_shell(f"pm suspend --user 0 {w_pkg}")
            except Exception: pass
            try: run_adb_shell(f"pm disable-user --user 0 {w_pkg}")
            except Exception: pass
            try: run_adb_shell(f"am force-stop {w_pkg}")
            except Exception: pass

    if choice == "2":
        launcher_pkg = "com.klevico.monet"
        print("  [*] Setting Monet Launcher as default Home activity...")
        run_adb_shell("cmd package set-home-activity com.klevico.monet/.HomeActivity")
        run_adb_shell("pm grant com.klevico.monet android.permission.WRITE_SECURE_SETTINGS")
        enable_accessibility_service("com.klevico.monet/.LauncherAccessibilityService")
        run_adb_shell("am start -n com.klevico.monet/.HomeActivity")
        print("[+] Monet Launcher activated and running on TV screen!")
    elif choice == "3":
        launcher_pkg = "com.atroc.tvhome"
        print("  [*] Setting TV Home Launcher as default Home activity...")
        run_adb_shell("cmd package set-home-activity com.atroc.tvhome/.MainActivity")
        run_adb_shell("pm grant com.atroc.tvhome android.permission.WRITE_SECURE_SETTINGS")
        run_adb_shell("appops set com.atroc.tvhome SYSTEM_ALERT_WINDOW allow")
        enable_accessibility_service("com.atroc.tvhome/.HomeKeeper")
        run_adb_shell("am start -n com.atroc.tvhome/.MainActivity")
        print("[+] TV Home Launcher activated and running on TV screen!")
    else:
        launcher_pkg = "com.spocky.projengmenu"
        print("  [*] Setting Projectivy Launcher as default Home activity...")
        run_adb_shell("cmd package set-home-activity com.spocky.projengmenu/.ui.home.MainActivity")
        run_adb_shell("pm grant com.spocky.projengmenu android.permission.WRITE_SECURE_SETTINGS")
        run_adb_shell("appops set com.spocky.projengmenu SYSTEM_ALERT_WINDOW allow")
        enable_accessibility_service("com.spocky.projengmenu/.services.ProjectivyAccessibilityService")
        run_adb_shell("am start -n com.spocky.projengmenu/.ui.home.MainActivity")
        print("[+] Projectivy Launcher activated and running on TV screen!")

    run_adb_shell(f"dumpsys deviceidle whitelist +{launcher_pkg}")
    return launcher_pkg


def step_configure_launcher():
    print("\n  Select your preferred default launcher:")
    print("    [1] Projectivy Launcher (Recommended - Premium Leanback UI, Channels & Up Next)")
    print("    [2] Monet Launcher (Lightweight Minimalist Material UI)")
    print("    [3] TV Home Launcher (Fast Lightweight Leanback TV UI with HomeKeeper)")
    print("    [4] Keep Current Launcher (Skip)")
    choice = input("  Enter choice [1, 2, 3, or 4, default 1]: ").strip()
    return configure_launcher(choice or "1")


def step_configure_hotkeys(launcher_pkg="com.spocky.projengmenu"):
    print("\n" + "=" * 60)
    print("  STEP 4: Configuring Remote Hotkeys")
    print("=" * 60)

    # Check if CleanYourTV (com.gathin.tvhome) is installed on the box
    installed = run_adb_shell("pm list packages com.gathin.tvhome")
    if "com.gathin.tvhome" in installed:
        config_data = {
            "keys": [
                {"keyCode": 137, "action": "launch_app", "packageName": launcher_pkg},
                {"keyCode": 138, "action": "launch_app", "packageName": "cm.aptoidetv.pt"},
                {"keyCode": 134, "action": "launch_app", "packageName": "com.user.androidsettings"},
                {"keyCode": 141, "action": "launch_app", "packageName": "com.jio.media.jiotvplus"},
                {"keyCode": 142, "action": "launch_app", "packageName": "com.hamondev.shevery"}
            ]
        }

        tmp_path = str(APP_DIR / "config_tmp.json")
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(config_data, f, indent=2)

        remote_dir = "/sdcard/Android/data/com.gathin.tvhome/files"
        run_adb_shell(f"mkdir -p {remote_dir}")
        run_adb(["push", tmp_path, f"{remote_dir}/config.json"])
        if os.path.exists(tmp_path):
            os.remove(tmp_path)

        # Enable TVHome accessibility service safely without overwriting other services
        enable_accessibility_service("com.gathin.tvhome/.InputKeyService")
        run_adb_shell("am force-stop com.gathin.tvhome")
        print("[+] CleanYourTV hotkeys mapped (Netflix -> Launcher, Hotstar -> Aptoide TV, etc.)")
    else:
        print(f"[*] CleanYourTV key remapper not detected. Remote Home key is natively bound to {launcher_pkg}.")
    print("[+] Raw Mic key (231) preserved for native Bluetooth voice stack!")

def step_configure_ntp():
    """Repair Jio NTP settings so older/secondhand boxes always sync real-world time."""
    print("  [*] Configuring public NTP servers (fixing 19.x / missing ntp_server_list lockouts)...")
    run_adb_shell("settings put global auto_time 0")
    run_adb_shell("settings put global ntp_server time.google.com")
    run_adb_shell("settings put global ntp_server_list time.google.com,in.pool.ntp.org,2.in.pool.ntp.org")
    run_adb_shell("settings put global ntp_timeout 5000")
    run_adb_shell("settings put global auto_time_zone 1")
    run_adb_shell("settings put global auto_time 1")
    dev_date = run_adb_shell("date")
    if dev_date:
        print(f"  [+] STB System Clock: {dev_date}")

def step_system_tweaks():
    print("\n" + "=" * 60)
    print("  STEP 5: Applying System UI & Visual Optimizations")
    print("=" * 60)

    print("  [*] Bypassing Setup Wizards, package verifier & marking device as provisioned...")
    run_adb_shell("settings put secure user_setup_complete 1")
    run_adb_shell("settings put global device_provisioned 1")
    run_adb_shell("settings put global package_verifier_enable 0")
    run_adb_shell("settings put global package_verifier_user_consent 0")
    run_adb_shell("settings put secure screensaver_enabled 0")
    run_adb_shell("settings put secure screensaver_activate_on_dock 0")
    run_adb_shell("settings put secure screensaver_activate_on_sleep 0")

    step_configure_ntp()

    print("  [*] Enforcing Permanent Dark Mode across all menus...")
    run_adb_shell("cmd uimode night yes")
    run_adb_shell("settings put secure ui_night_mode 2")

    print("  [*] Optimizing Window Animation Scales for snappy navigation...")
    run_adb_shell("settings put global window_animation_scale 0.75")
    run_adb_shell("settings put global transition_animation_scale 0.75")
    run_adb_shell("settings put global animator_duration_scale 0.75")
    print("[+] Setup bypassed, dark mode and UI acceleration enabled!")

def step_save_credentials(dev_info):
    print("\n" + "=" * 60)
    print("  STEP 6: Saving TR-069 Credentials Profile")
    print("=" * 60)

    sk = MANUFACTURER_KEYS.get(dev_info["vendor"], MANUFACTURER_KEYS["SDMC"])
    combined = (dev_info["acsdata"] + sk).encode("utf-8")
    pw = base64.b64encode(hashlib.sha256(combined).digest()[:16]).decode("utf-8").strip()

    all_pw = {v: base64.b64encode(hashlib.sha256((dev_info["acsdata"] + k).encode("utf-8")).digest()[:16]).decode("utf-8").strip()
              for v, k in MANUFACTURER_KEYS.items()}

    creds = {
        "serial_number": dev_info["serial"],
        "ro_acsdata": dev_info["acsdata"],
        "vendor": dev_info["vendor"],
        "secret_key": sk,
        "cpe_password": pw,
        "all_vendor_passwords": all_pw,
        "model": dev_info["model"],
        "device": dev_info["device"],
        "software_version": dev_info["build_id"]
    }

    out_file = str(CREDS_PATH)
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(creds, f, indent=2)

    print(f"[+] Credentials saved to: {out_file}")
    print(f"[+] Derived Password ({dev_info['vendor']}): {pw}")
    print("[+] You can now query Jio ACS directly anytime via QUERY_JIO_ACS.bat!")

MICROG_LATEST_API = "https://api.github.com/repos/microg/GmsCore/releases/latest"


def _pick_local_apk(directory, prefix):
    """Return latest matching standard APK path (ignoring Huawei -hw and .asc files)."""
    if not directory or not os.path.isdir(directory):
        return None
    matches = []
    for name in sorted(os.listdir(directory)):
        low = name.lower()
        if not low.endswith(".apk") or "-hw." in low:
            continue
        if low.startswith(prefix.lower()):
            matches.append(os.path.join(directory, name))
    return matches[-1] if matches else None


def find_local_fakegms_apks():
    """Return (gms_apk_path, vending_apk_path) found locally in apks directories."""
    search_dirs = [str(find_apks_dir()), str(get_writable_apks_dir())]
    gms_path = None
    vending_path = None
    for d in search_dirs:
        if not gms_path:
            gms_path = _pick_local_apk(d, "com.google.android.gms") or _pick_local_apk(d, "fakegms") or _pick_local_apk(d, "microg")
        if not vending_path:
            vending_path = _pick_local_apk(d, "com.android.vending")
    return gms_path, vending_path


def _http_get_json(url, timeout=15):
    headers = {"User-Agent": "JioSTB-Toolkit", "Accept": "application/vnd.github+json"}
    try:
        import requests
        r = requests.get(url, headers=headers, timeout=timeout)
        r.raise_for_status()
        return r.json()
    except ImportError:
        import urllib.request
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))


def _download_file(url, dest_path, label):
    headers = {"User-Agent": "JioSTB-Toolkit"}
    tmp_path = dest_path + ".tmp"
    last_pct = -10
    try:
        try:
            import requests
            with requests.get(url, headers=headers, stream=True, timeout=180) as r:
                r.raise_for_status()
                total = int(r.headers.get("content-length") or 0)
                done = 0
                with open(tmp_path, "wb") as f:
                    for chunk in r.iter_content(chunk_size=1024 * 256):
                        if not chunk:
                            continue
                        f.write(chunk)
                        done += len(chunk)
                        if total > 0:
                            pct = int(done * 100 / total)
                            if pct >= last_pct + 20:
                                last_pct = pct
                                print(f"    -> {label}: {pct}% ({done // (1024 * 1024)}/{total // (1024 * 1024)} MB)")
        except ImportError:
            import urllib.request
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=180) as resp, open(tmp_path, "wb") as f:
                while True:
                    chunk = resp.read(1024 * 256)
                    if not chunk:
                        break
                    f.write(chunk)
        os.replace(tmp_path, dest_path)
        return True
    except Exception:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
        raise


def _installed_version_code(pkg):
    """Return installed Android versionCode string for pkg on the STB, or None."""
    out = run_adb_shell(f"dumpsys package {pkg}")
    m = re.search(r"\bversionCode=(\d+)\b", out)
    return m.group(1) if m else None


def _apk_version_code_from_name(apk_path):
    """Extract numeric versionCode from filenames like com.google.android.gms-252432036.apk."""
    if not apk_path:
        return None
    m = re.search(r"-(\d+)\.apk$", os.path.basename(apk_path), re.IGNORECASE)
    return m.group(1) if m else None


def download_fakegms_apks(include_fakestore=False, force=False, check_latest=True):
    """Check GitHub microG/GmsCore releases/latest and download when newer or missing locally.

    Falls back to locally cached APKs in apks/ when offline.
    Returns (gms_apk_path, vending_apk_path).
    """
    local_gms, local_vending = find_local_fakegms_apks()
    rel = None
    if check_latest or force or not local_gms or (include_fakestore and not local_vending):
        print("  [*] Checking latest microG GmsCore (FakeGMS) release on GitHub...")
        try:
            rel = _http_get_json(MICROG_LATEST_API, timeout=10)
        except Exception as ex:
            if not local_gms or (include_fakestore and not local_vending):
                raise RuntimeError(f"Unable to reach GitHub for microG release and no local APK cached: {ex}") from ex
            print(f"  [!] GitHub check unavailable ({ex}); using cached local APK(s).")
            return local_gms, local_vending

    tag = rel.get("tag_name", "latest")
    assets = rel.get("assets", [])

    def _find_asset(prefix):
        for a in assets:
            name = a.get("name", "")
            low = name.lower()
            if low.startswith(prefix) and low.endswith(".apk") and "-hw." not in low:
                return name, int(a.get("size") or 0), a.get("browser_download_url", "")
        return None, 0, None

    target_dir = str(get_writable_apks_dir())

    g_name, g_size, g_url = _find_asset("com.google.android.gms")
    if not g_url:
        raise RuntimeError(f"Could not find standard com.google.android.gms APK in microG {tag} assets")
    g_matches_cache = (
        not force
        and local_gms
        and os.path.basename(local_gms) == g_name
        and (g_size == 0 or os.path.getsize(local_gms) == g_size)
    )
    if g_matches_cache:
        print(f"  [+] Latest FakeGMS ({tag}) already cached: {local_gms}")
    else:
        dest = os.path.join(target_dir, g_name)
        print(f"  [*] Downloading {g_name} ({tag}) -> {dest}")
        _download_file(g_url, dest, g_name)
        local_gms = dest

    if include_fakestore:
        v_name, v_size, v_url = _find_asset("com.android.vending")
        if v_url:
            v_matches_cache = (
                not force
                and local_vending
                and os.path.basename(local_vending) == v_name
                and (v_size == 0 or os.path.getsize(local_vending) == v_size)
            )
            if v_matches_cache:
                print(f"  [+] Latest FakeStore ({tag}) already cached: {local_vending}")
            else:
                vdest = os.path.join(target_dir, v_name)
                print(f"  [*] Downloading {v_name} ({tag}) -> {vdest}")
                _download_file(v_url, vdest, v_name)
                local_vending = vdest

    return local_gms, local_vending


def install_fakegms(include_fakestore=False, force_download=False, download_only=False):
    """Auto-download latest FakeGMS (microG GmsCore) if newer/missing and install/upgrade on STB if needed."""
    print("\n" + "=" * 60)
    print("  FAKEGMS (microG GmsCore) DOWNLOAD & INSTALL")
    print("=" * 60)

    gms_apk, vend_apk = download_fakegms_apks(
        include_fakestore=include_fakestore,
        force=force_download,
        check_latest=True,
    )
    if download_only:
        print(f"  [+] Ready FakeGMS APK: {gms_apk}")
        if vend_apk:
            print(f"  [+] Ready FakeStore APK: {vend_apk}")
        return True

    target_gms_vc = _apk_version_code_from_name(gms_apk)
    cur_gms_vc = _installed_version_code("com.google.android.gms") if is_package_installed("com.google.android.gms") else None
    gms_needs_install = force_download or (cur_gms_vc is None) or (target_gms_vc and cur_gms_vc != target_gms_vc)

    ok_all = True
    if gms_needs_install and gms_apk:
        action = "Upgrading" if cur_gms_vc else "Installing"
        print(f"  [*] {action} FakeGMS ({os.path.basename(gms_apk)}) via ADB...")
        ok, res = install_apk_file(gms_apk, timeout=180)
        if ok:
            print("  [+] FakeGMS (com.google.android.gms) installed successfully!")
            run_adb_shell("pm enable com.google.android.gms")
        else:
            print(f"  [-] FakeGMS install failed: {res[:240]}")
            ok_all = False
    else:
        print(f"  [+] com.google.android.gms (FakeGMS / microG, vCode={cur_gms_vc}) is already up to date on STB.")
        run_adb_shell("pm enable com.google.android.gms")

    if include_fakestore and vend_apk:
        target_v_vc = _apk_version_code_from_name(vend_apk)
        cur_v_vc = _installed_version_code("com.android.vending") if is_package_installed("com.android.vending") else None
        if force_download or (cur_v_vc is None) or (target_v_vc and cur_v_vc != target_v_vc):
            action_v = "Upgrading" if cur_v_vc else "Installing"
            print(f"  [*] {action_v} FakeStore ({os.path.basename(vend_apk)}) via ADB...")
            ok_v, res_v = install_apk_file(vend_apk, timeout=120)
            if ok_v:
                print("  [+] FakeStore (com.android.vending) installed successfully!")
                run_adb_shell("pm enable com.android.vending")
            else:
                print(f"  [-] FakeStore install failed: {res_v[:240]}")
                ok_all = False
        else:
            print(f"  [+] com.android.vending (FakeStore, vCode={cur_v_vc}) is already up to date on STB.")
            run_adb_shell("pm enable com.android.vending")

    grant_required_permissions(extra_pkgs=["com.google.android.gms"] + (["com.android.vending"] if include_fakestore else []))
    return ok_all


def launch_jiostore_for_install():
    """Enable JioStore and open it on the TV screen for OTT app installation."""
    print("  [*] Enabling com.jio.store...")
    run_adb_shell("pm enable com.jio.store")
    print("  [*] Launching JioStore on TV screen...")
    return run_adb_shell("am start -n com.jio.store/.MainActivity")


def freeze_jiostore():
    """Freeze and force-stop JioStore to block silent app pushes/bloat."""
    print("  [*] Freezing JioStore to prevent background bloatware and auto-installs...")
    out = run_adb_shell("pm disable-user --user 0 com.jio.store")
    run_adb_shell("am force-stop com.jio.store")
    print("[+] SUCCESS: JioStore frozen!")
    return out


def step_manage_jiostore_apps():
    print("\n" + "=" * 60)
    print("  JIOSTORE & NON-GMS APP MANAGEMENT (Zee5, SonyLIV, Hotstar)")
    print("=" * 60)
    print("  The Non-GMS Problem:")
    print("  * Jio STBs run AOSP without Google Play Services (GMS).")
    print("  * Generic TV APKs from APKMirror or Play Store crash on startup")
    print("    because they call 'com.google.android.gms' APIs.")
    print("  * JioStore ('com.jio.store') distributes custom AOSP builds that")
    print("    run without GMS, but JioStore can silently push unwanted bloat")
    print("    and casual games in the background if left running indefinitely.")
    print("  * NOTE ON OTT SUBSCRIPTIONS: Bundled JioFiber OTT apps (Hotstar, Zee5,")
    print("    SonyLIV) require a periodic weekly heartbeat through JioStore / TR-069")
    print("    to refresh subscriber plan tokens. Do not permanently nuke them!")
    print("\n  Recommended Solutions:")
    print("  [1] Install & Freeze Workflow (Best of both worlds!)")
    print("      (Temporarily enables JioStore -> You install Zee5/SonyLIV ->")
    print("       Press Enter -> JioStore is frozen so it CANNOT auto-install bloat)")
    print("  [2] Enable JioStore permanently (Keep running in background)")
    print("  [3] Disable / Freeze JioStore (Blocks all background auto-installs & bloat)")
    print("  [4] Download & Install FakeGMS / microG GmsCore (Fix generic APKs without GMS)")
    print("  [5] Return to Main Menu")

    sub_choice = input("\nEnter choice [1-5, default: 1]: ").strip()
    if not sub_choice or sub_choice == "1":
        launch_jiostore_for_install()
        print("\n  >> Action on your TV: Use your remote to install your desired apps (Zee5, SonyLIV, etc.) <<")
        input("  >> Once finished installing, press Enter here to immediately re-freeze JioStore... << ")
        freeze_jiostore()
    elif sub_choice == "2":
        run_adb_shell("pm enable com.jio.store")
        print("[+] JioStore permanently enabled.")
    elif sub_choice == "3":
        freeze_jiostore()
        print("[+] JioStore disabled. All background app pushes and telemetry blocked.")
    elif sub_choice == "4":
        print("\n  --- FakeGMS / microG Companion (GmsCore) Universal Fix ---")
        print("  microG provides open-source stubs for Google Play Services (com.google.android.gms)")
        print("  so generic TV APKs from APKMirror/Aptoide TV (Zee5, SonyLIV, etc.) launch cleanly.")
        yn = input("  Download & install FakeGMS (microG GmsCore) automatically now? [Y/n]: ").strip().lower()
        if yn in ("", "y", "yes"):
            fs = input("  Also install FakeStore (com.android.vending) for Play licensing checks? [y/N]: ").strip().lower()
            try:
                install_fakegms(include_fakestore=(fs in ("y", "yes")))
            except Exception as ex:
                print(f"  [-] FakeGMS setup failed: {ex}")
        else:
            print("  Manual URL: https://github.com/microg/GmsCore/releases/latest")
        input("\n  Press Enter to return...")
    else:
        print("[*] Returning to main menu.")

def disable_package(pkg):
    """Safely suspend, disable for user 0, and force-stop a package."""
    try:
        run_adb_shell(f"pm suspend --user 0 {pkg}")
    except Exception:
        pass
    out = run_adb_shell(f"pm disable-user --user 0 {pkg}")
    try:
        run_adb_shell(f"am force-stop {pkg}")
    except Exception:
        pass
    return out

def restore_package(pkg):
    """Re-install existing system package (if user-0 uninstalled), unsuspend, and enable it."""
    try:
        run_adb_shell(f"cmd package install-existing {pkg}")
    except Exception:
        pass
    try:
        run_adb_shell(f"pm unsuspend --user 0 {pkg}")
    except Exception:
        pass
    out = run_adb_shell(f"pm enable {pkg}")
    return out

def get_disabled_or_uninstalled_packages():
    """Return sorted list of packages disabled for user 0 or uninstalled-but-present-in-system."""
    disabled = set()
    for line in run_adb_shell("pm list packages -d").splitlines():
        line = line.strip()
        if line.startswith("package:"):
            disabled.add(line[8:].strip())

    active = set()
    for line in run_adb_shell("pm list packages").splitlines():
        line = line.strip()
        if line.startswith("package:"):
            active.add(line[8:].strip())

    all_u = get_installed_packages()
    uninstalled_sys = all_u - active
    return sorted(disabled | uninstalled_sys)


KEY_PACKAGE_STATUS = [
    ("com.jio.tr069client", "TR-069 Client"),
    ("com.jio.store", "JioStore"),
    ("com.android.app.jio.voiceassist", "Voice Assistant"),
    ("com.google.android.gms", "FakeGMS (microG GmsCore)"),
    ("com.android.vending", "FakeStore (microG Companion)"),
    ("com.iwedia.updateservice", "Iwedia OTA Service"),
    ("com.jio.httpupdate", "Jio FOTA Updater"),
    ("com.jio.usbupdate", "Jio USB Updater"),
    ("com.iwedia.ui.rjio.launcher.reliance", "Stock Launcher (Reliance)"),
    ("com.jio.media.stblauncher", "Stock Launcher (STB)"),
    ("com.jio.jiolauncher", "Stock Launcher (Jio)"),
    ("com.spocky.projengmenu", "Projectivy Launcher"),
    ("com.klevico.monet", "Monet Launcher"),
    ("com.atroc.tvhome", "TV Home Launcher"),
]


def scan_key_packages_status():
    """Human-readable status table of the key Jio/Iwedia/launcher packages + all frozen ones."""
    lines = []
    for pkg, label in KEY_PACKAGE_STATUS:
        if not is_package_installed(pkg):
            state = "NOT INSTALLED"
        elif is_package_disabled(pkg):
            state = "DISABLED/FROZEN"
        else:
            state = "ACTIVE"
        lines.append(f"  {label:<32} {pkg:<48} {state}")
    frozen = get_disabled_or_uninstalled_packages()
    lines.append("")
    lines.append(f"  Disabled / uninstalled-but-present packages ({len(frozen)}):")
    for p in frozen:
        lines.append(f"    - {p}")
    return "\n".join(lines)


def restore_disabled_packages():
    """Restore every disabled/uninstalled-but-present package. Returns the list restored."""
    pkgs = get_disabled_or_uninstalled_packages()
    for p in pkgs:
        restore_package(p)
    return pkgs


def jiostore_set(enabled):
    """Enable (True) or freeze (False) JioStore (com.jio.store)."""
    if enabled:
        return run_adb_shell("pm enable com.jio.store")
    return run_adb_shell("pm disable-user --user 0 com.jio.store")


def _print_pkg_list_and_restore(pkgs, title):
    if not pkgs:
        print(f"\n  [+] No disabled/uninstalled packages found in {title}.")
        return
    print(f"\n  {title}:")
    for idx, p in enumerate(pkgs, 1):
        print(f"    [{idx}] {p}")
    raw = input("\n  Enter number(s) separated by comma (or package name, blank to cancel): ").strip()
    if not raw:
        return
    tokens = [t.strip() for t in raw.split(",") if t.strip()]
    for tok in tokens:
        if tok.isdigit():
            i = int(tok) - 1
            if 0 <= i < len(pkgs):
                target = pkgs[i]
                print(f"  [*] Restoring {target}...", end=" ", flush=True)
                restore_package(target)
                print("ENABLED")
            else:
                print(f"  [!] Invalid number: {tok}")
        else:
            print(f"  [*] Restoring {tok}...", end=" ", flush=True)
            restore_package(tok)
            print("DONE")

def step_package_manager():
    known_otas = [
        "com.iwedia.updateservice",
        "com.iwedia.httpupdate",
        "com.iwedia.pvodupdateservice",
        "com.iwedia.updatercuotaservice",
        "com.jio.httpupdate",
        "com.jio.usbupdate",
        "com.rjil.jio.stb.commandreceiver",
    ]
    known_launchers = [
        "com.iwedia.ui.rjio.launcher.reliance",
        "com.jio.media.stblauncher",
        "com.jio.jiolauncher",
    ]
    while True:
        st_tr69 = "DISABLED" if is_package_disabled("com.jio.tr069client") else ("ACTIVE" if is_package_enabled("com.jio.tr069client") else "N/A")
        st_store = "DISABLED" if is_package_disabled("com.jio.store") else ("ACTIVE" if is_package_enabled("com.jio.store") else "N/A")
        st_voice = "DISABLED" if is_package_disabled("com.android.app.jio.voiceassist") else ("ACTIVE" if is_package_enabled("com.android.app.jio.voiceassist") else "N/A")

        print("\n" + "=" * 65)
        print("  PACKAGE MANAGER & INDIVIDUAL RESTORE CENTER")
        print("=" * 65)
        print("  [1] Freeze / Disable ALL Bloatware + TR-069 + JioStore (Anti-11.4.5 Lock)")
        print("  [2] Restore ALL Stock Packages (Full Unfreeze)")
        print(f"  [3] Toggle / Restore JioStore (com.jio.store)            [{st_store}]")
        print(f"  [4] Toggle / Restore TR-069 Client (com.jio.tr069client) [{st_tr69}]")
        print(f"  [5] Toggle / Restore Voice Assistant (voiceassist)       [{st_voice}]")
        print("  [6] Restore ANY Disabled / Uninstalled Package Individually (Picker)")
        print("  [7] Restore OTA Updater or Stock Launcher Individually")
        print("  [8] Scan & Show Status of all Jio/Iwedia packages")
        print("  [9] On-Device Shizuku + Hail/Canta TV Management Guide (No PC needed)")
        print("  [0] Return to Main Menu")

        sub = input("\nEnter choice [0-9, default: 0]: ").strip()
        if not sub or sub == "0":
            break

        if sub == "1":
            print("\n  [*] Freezing all bloatware, TR-069, and JioStore...")
            installed = get_installed_packages()
            for pkg in SAFE_DEBLOAT_PACKAGES:
                if pkg in installed:
                    disable_package(pkg)
            run_adb_shell("settings put global ota_disable_automatic_update 1")
            print("  [+] All bloatware, TR-069, and JioStore disabled successfully!")
        elif sub == "2":
            print("\n  [*] Unfreezing/restoring all stock packages...")
            for pkg in SAFE_DEBLOAT_PACKAGES + ["com.android.app.jio.voiceassist"]:
                restore_package(pkg)
            print("  [+] All stock packages re-enabled successfully!")
        elif sub == "3":
            pkg = "com.jio.store"
            if is_package_disabled(pkg) or not is_package_enabled(pkg):
                print(f"  [*] Restoring {pkg}...")
                restore_package(pkg)
                print(f"  [+] {pkg} is now ENABLED.")
            else:
                print(f"  [*] Freezing {pkg}...")
                disable_package(pkg)
                print(f"  [+] {pkg} is now DISABLED (Frozen).")
        elif sub == "4":
            pkg = "com.jio.tr069client"
            if is_package_disabled(pkg) or not is_package_enabled(pkg):
                print("\n  [!] WARNING: Re-enabling TR-069 allows Jio ACS check-ins & possible forced 11.4.5 OTA!")
                confirm = input("      Restore com.jio.tr069client anyway? [y/N]: ").strip().lower()
                if confirm == "y":
                    restore_package(pkg)
                    if is_package_installed("insight.tr069.client"):
                        restore_package("insight.tr069.client")
                    print(f"  [+] {pkg} is now ENABLED.")
                else:
                    print("  [*] Cancelled.")
            else:
                print(f"  [*] Freezing {pkg} (blocks forced 11.4.5 OTA pushes)...")
                disable_package(pkg)
                if is_package_installed("insight.tr069.client"):
                    disable_package("insight.tr069.client")
                print(f"  [+] {pkg} is now DISABLED.")
        elif sub == "5":
            pkg = "com.android.app.jio.voiceassist"
            if is_package_disabled(pkg) or not is_package_enabled(pkg):
                print(f"  [*] Restoring {pkg}...")
                restore_package(pkg)
                print(f"  [+] {pkg} is now ENABLED.")
            else:
                print(f"  [*] Disabling {pkg}...")
                disable_package(pkg)
                print(f"  [+] {pkg} is now DISABLED.")
        elif sub == "6":
            candidates = get_disabled_or_uninstalled_packages()
            _print_pkg_list_and_restore(candidates, "Disabled / Uninstalled Packages on STB")
        elif sub == "7":
            _print_pkg_list_and_restore(known_otas + known_launchers, "OTA Updaters & Stock Launchers")
        elif sub == "8":
            print("\n  [*] Querying package status on STB...")
            packages_to_check = SAFE_DEBLOAT_PACKAGES + [
                "com.android.app.jio.voiceassist",
                "com.media.jio.sso.stb",
                "com.iwedia.ui.rjio.launcher.reliance",
                "com.jio.media.stblauncher",
            ]
            # Deduplicate while preserving order
            seen_chk = set()
            unique_chk = [p for p in packages_to_check if not (p in seen_chk or seen_chk.add(p))]
            print(f"\n  {'PACKAGE NAME':<42} {'STATUS'}")
            print("  " + "-" * 57)
            for pkg in unique_chk:
                if is_package_disabled(pkg):
                    status = "[DISABLED / FROZEN]"
                elif is_package_enabled(pkg):
                    status = "[ENABLED / ACTIVE]"
                elif is_package_installed(pkg):
                    status = "[UNINSTALLED FOR USER 0]"
                else:
                    status = "[NOT PRESENT]"
                print(f"  {pkg:<42} {status}")
            input("\n  Press Enter to continue...")
        elif sub == "9":
            print("\n  " + "=" * 60)
            print("  SHIZUKU / SHEVERY ON-DEVICE PACKAGE MANAGEMENT GUIDE")
            print("  " + "=" * 60)
            print("  You do NOT need a PC to freeze or unfreeze apps every week!")
            print("  You can do it directly from your TV sofa using your remote:")
            print("\n  1. Launch Shevery (Bundled in apks/shevery-release.apk):")
            print("     Shevery runs an on-device Shizuku ADB daemon with shell (uid=2000).")
            print("  2. Install 'Hail' or 'Canta' (Open-source App Freezers):")
            print("     - Hail is an open-source Android TV app freezer with full D-pad support.")
            print("     - In Hail settings, choose Working Mode: 'Shizuku'.")
            print("  3. Create App Tags / 1-Click Freezing on TV:")
            print("     - Add 'com.jio.store' to Hail.")
            print("     - Freeze JioStore when not in use to block forced updates/bloat.")
            print("     - Unfreeze JioStore with 1 remote click when you need to install an app")
            print("       or refresh your weekly JioFiber OTT subscriptions!")
            print("  " + "=" * 60)
            input("\n  Press Enter to continue...")

def diagnose_voice_status():
    """Print voice/CleanYourTV diagnostics and return (has_mic_intercept, clean_cfg)."""
    print("\n" + "=" * 65)
    print("  VOICE RECOGNITION & REMOTE DIAGNOSTIC / REPAIR TOOL")
    print("=" * 65)
    print("  Diagnosing Voice Assistant issues (Circle opens, but voice is null)...")

    int_srv = run_adb_shell("settings get secure voice_interaction_service")
    rec_srv = run_adb_shell("settings get secure voice_recognition_service")
    print(f"\n  [*] Current voice_interaction_service: {int_srv or 'null / unset'}")
    print(f"  [*] Current voice_recognition_service: {rec_srv or 'null / unset'}")

    va_pkg = "com.android.app.jio.voiceassist"
    va_enabled = is_package_enabled(va_pkg)
    print(f"  [*] Jio Voice Assistant ({va_pkg}): {'ENABLED' if va_enabled else 'DISABLED/FROZEN'}")

    print("\n  [*] Checking CleanYourTV / TVHome hotkey configuration...")
    clean_cfg = run_adb_shell("cat /sdcard/Android/data/com.gathin.tvhome/files/config.json")
    has_mic_intercept = ("231" in clean_cfg) or ("KEYCODE_VOICE_ASSIST" in clean_cfg) or ("84" in clean_cfg)
    if has_mic_intercept:
        print("  [!] WARNING: CleanYourTV is currently intercepting KeyCode 231 / Mic button!")
        print("      Intercepting KeyCode 231 breaks the Bluetooth Low Energy (BLE)")
        print("      GATT audio stream (ServiceBleVoiceRead), causing recognized text to be null.")
    else:
        print("  [+] CleanYourTV is NOT intercepting KeyCode 231 (Correct).")
    return has_mic_intercept, clean_cfg


def repair_voice_assistant():
    """Non-interactive voice assistant repair (safe for GUI and CLI)."""
    has_mic_intercept, clean_cfg = diagnose_voice_status()
    va_pkg = "com.android.app.jio.voiceassist"
    print("\n  [*] Applying Voice Repair...")
    run_adb_shell(f"pm enable {va_pkg}")
    run_adb_shell(f"pm grant {va_pkg} android.permission.RECORD_AUDIO")
    run_adb_shell("cmd package install-existing com.jio.profileutility")
    run_adb_shell("cmd package install-existing com.jio.universalsetup")
    run_adb_shell("settings put secure voice_recognition_service com.android.app.jio.voiceassist/.VoiceRecognitionService")
    run_adb_shell("settings put secure tts_default_synth com.svox.pico")

    if has_mic_intercept:
        print("  [*] Removing KeyCode 231 from CleanYourTV configuration...")
        try:
            cfg_obj = json.loads(clean_cfg)
            if "keys" in cfg_obj:
                cfg_obj["keys"] = [k for k in cfg_obj["keys"] if k.get("keyCode") not in [231, 84]]
            if "keyMappings" in cfg_obj:
                cfg_obj["keyMappings"] = [k for k in cfg_obj["keyMappings"] if k.get("keyCode") not in [231, 84]]
            tmp_cfg = str(APP_DIR / "config_fixed.json")
            with open(tmp_cfg, "w", encoding="utf-8") as f:
                json.dump(cfg_obj, f, indent=2)
            run_adb(f'push "{tmp_cfg}" /sdcard/Android/data/com.gathin.tvhome/files/config.json')
            if os.path.exists(tmp_cfg):
                os.remove(tmp_cfg)
            print("  [+] KeyCode 231 removed from CleanYourTV.")
        except Exception as e:
            print(f"  [-] Note: Could not auto-edit CleanYourTV config: {e}")

    print("\n  [+] System settings updated successfully!")
    print("\n  [CRITICAL FINAL STEP: BLUETOOTH BLE AUDIO RE-PAIRING]")
    print("  1. Press and hold 'Back' + 'Menu' simultaneously on your Jio Remote for 5 seconds.")
    print("  2. When the remote LED blinks, open TV Settings -> Remotes & Accessories and re-pair 'JioRemote'.")


def install_and_enable_micbridge():
    """Install MicBridge from find_apks_dir() and enable its Accessibility Service."""
    print("\n  [*] Installing & Enabling MicBridge for Sideloaded Apps...")
    apk_path = os.path.join(str(find_apks_dir()), "micbridge.apk")
    if not os.path.exists(apk_path):
        print(f"  [-] Error: {apk_path} not found!")
        return False
    ok, res = install_apk_file(apk_path, timeout=45)
    if not ok:
        print(f"  [-] MicBridge install failed: {res[:200]}")
        return False
    enable_accessibility_service("dev.dedsec.micbridge/.MicA11yService")
    print("  [+] MicBridge installed and Accessibility Service enabled!")
    return True


def step_voice_troubleshoot():
    diagnose_voice_status()

    print("\n  Available Actions:")
    print("  [1] Apply Complete Voice Repair")
    print("      (Re-enable Voice Assistant + Grant Mic Permission + Restore Profile Providers + Reset Voice Service)")
    print("  [2] Install & Enable MicBridge (Mic Input Fix for Sideloaded Apps: SmartTube, Stremio, Kodi, etc.)")
    print("  [3] Bluetooth Remote BLE GATT Re-Pairing Instructions")
    print("  [4] Return to Main Menu")

    act = input("\nEnter choice [1-4, default: 1]: ").strip()
    if not act or act == "1":
        repair_voice_assistant()
        input("\n  Press Enter to continue...")
    elif act == "2":
        if install_and_enable_micbridge():
            print("  How to use:")
            print("  1. Open any sideloaded app (SmartTube, Stremio, Kodi, TV Bro, etc.).")
            print("  2. Open its search box.")
            print("  3. Press the Mic button on the remote and speak.")
            print("  4. Jio voice overlay will capture speech, and MicBridge will auto-inject the text!")
        input("\n  Press Enter to continue...")
    elif act == "3":
        print("\n  --- BLUETOOTH BLE REMOTE RE-PAIRING GUIDE ---")
        print("  1. Press and hold 'Back' + 'Menu' simultaneously on your Jio Remote for 5 seconds.")
        print("  2. When the LED blinks, open Settings -> Remotes & Accessories on your TV.")
        print("  3. Re-pair 'JioRemote'. This resets the proprietary BLE GATT voice characteristics:")
        print("     - Service UUID: 8980f798-0614-11ea-8d71-362b9e155667")
        print("     - Audio Data:   8980f9fa-0614-11ea-8d71-362b9e155667")
        print("     - Audio Control:8980f9fb-0614-11ea-8d71-362b9e155667")
        input("\n  Press Enter to continue...")

def step_revert_stock():
    print("\n" + "=" * 60)
    print("  REVERT: Restoring Stock Jio Launcher & Services")
    print("=" * 60)

    print("  [*] Re-installing stock Jio launcher for user 0...")
    for s_pkg in ["com.iwedia.ui.rjio.launcher.reliance", "com.jio.media.stblauncher", "com.jio.jiolauncher"]:
        run_adb_shell(f"cmd package install-existing {s_pkg}")
        run_adb_shell(f"pm unsuspend --user 0 {s_pkg}")
        run_adb_shell(f"pm enable {s_pkg}")

    # Set default home to stock
    stock_home = run_adb_shell("cmd package resolve-activity -a android.intent.action.MAIN -c android.intent.category.HOME")
    for s_pkg in ["com.iwedia.ui.rjio.launcher.reliance", "com.jio.media.stblauncher", "com.jio.jiolauncher"]:
        if s_pkg in stock_home:
            run_adb_shell(f"cmd package set-home-activity {s_pkg}/.MainActivity")
            break

    print("  [*] Re-enabling Jio services...")
    for pkg in SAFE_DEBLOAT_PACKAGES:
        restore_package(pkg)

    run_adb_shell("cmd uimode night no")
    run_adb_shell("settings put secure ui_night_mode 1")
    print("[+] Device restored to stock Jio configuration.")

def _normalize_dot_host(raw):
    host = raw.strip()
    for prefix in ("tls://", "https://", "http://"):
        if host.lower().startswith(prefix):
            host = host[len(prefix):]
    return host.split("/", 1)[0].strip()

def get_private_dns_status():
    """Return (mode, specifier) currently configured via Android private_dns settings."""
    mode = (run_adb_shell("settings get global private_dns_mode") or "off/default").strip()
    spec = (run_adb_shell("settings get global private_dns_specifier") or "-").strip()
    return mode, spec


def apply_private_dns(host):
    run_adb_shell("settings put global private_dns_mode hostname")
    return run_adb_shell(f"settings put global private_dns_specifier {host}")


def clear_private_dns():
    return run_adb_shell("settings put global private_dns_mode off")


def step_private_dns_menu():
    """Configure Android system-wide Private DNS (DoT) for extra ACS/adblock/telemetry containment."""
    presets = {
        "1": "dns.adguard-dns.com",
        "2": "p2.freedns.controld.com",
        "3": "adblock.dns.mullvad.net",
        "5": "one.one.one.one",
        "6": "dns.google",
    }
    while True:
        cur_mode, cur_spec = get_private_dns_status()
        print("\n" + "=" * 65)
        print("  PRIVATE DNS (DNS-over-TLS) ADBLOCK & HARDENING MENU")
        print("=" * 65)
        print(f"  Current Mode: {cur_mode} | Host: {cur_spec}")
        print("  [1] AdGuard DNS (Blocks ads & trackers: dns.adguard-dns.com)")
        print("  [2] ControlD Free AdBlock (p2.freedns.controld.com - uBlock/Hagezi)")
        print("  [3] Mullvad AdBlock DNS (adblock.dns.mullvad.net)")
        print("  [4] NextDNS Custom Profile (<profile-id>.dns.nextdns.io)")
        print(f"      Tip: Add {dns_hint_hosts()}")
        print("  [5] Cloudflare Security DNS (one.one.one.one)")
        print("  [6] Google DNS (dns.google)")
        print("  [7] Custom Private DNS Hostname (DoT: ControlD custom ID / AdGuard Home / uBlock lists)")
        print("  [8] Turn Private DNS OFF (Use Router / Local Lab DNS)")
        print("  [0] Return to Main Menu")

        sub = input("\nEnter choice [0-8, default: 0]: ").strip()
        if not sub or sub == "0":
            break
        if sub in presets:
            host = presets[sub]
        elif sub == "4":
            pid = _normalize_dot_host(input("  Enter your NextDNS profile ID (e.g. a1b2c3): "))
            if not pid:
                print("  [!] Profile ID cannot be blank.")
                continue
            host = pid if "." in pid else f"{pid}.dns.nextdns.io"
        elif sub == "7":
            host = _normalize_dot_host(input("  Enter custom DoT hostname (e.g. x-ublock.dns.controld.com or my.dot.host): "))
            if not host or "." not in host or " " in host:
                print("  [!] Android Private DNS requires a valid DoT hostname (no IP addresses or spaces).")
                continue
        elif sub == "8":
            clear_private_dns()
            print("  [+] Private DNS turned OFF.")
            continue
        else:
            print("  [!] Invalid selection.")
            continue

        apply_private_dns(host)
        print(f"  [+] Private DNS set to '{host}'. Reboot STB to flush in-memory resolvedIpCache.")

def full_one_click_setup(launcher_choice="1", include_fakegms=False, include_fakestore=False):
    """Non-interactive equivalent of the original 'Full 1-Click Setup' menu option.

    Debloat + freeze OTAs -> install bundled APKs -> optional FakeGMS (microG) ->
    configure launcher + hotkeys -> system tweaks -> save TR-069 credentials.
    """
    info = detect_device_info()
    step_debloat()
    step_install_apks()
    if include_fakegms:
        try:
            install_fakegms(include_fakestore=include_fakestore)
        except Exception as ex:
            print(f"  [!] FakeGMS install skipped/failed: {ex}")
    if launcher_choice != "4":
        ok, msg = ensure_launcher_installed(launcher_choice)
        print(msg)
        if ok:
            chosen = configure_launcher(launcher_choice)
            step_configure_hotkeys(chosen)
        else:
            print("  [!] Launcher APK unavailable - keeping the current launcher.")
    else:
        print("  [*] Keeping current launcher configuration.")
    step_system_tweaks()
    step_save_credentials(info)
    return info


def run_cli_action(argv):
    """Headless CLI dispatcher for `JioSTB-Toolkit --cli post-adb <action> ...`."""
    if not argv or argv[0] in ("menu", "interactive"):
        main()
        return 0
    sub = argv[0].lower()
    rest = argv[1:]
    if sub in ("-h", "--help", "help"):
        print(
            "Usage: --cli post-adb <subcommand>\n"
            "  menu                    Interactive menu (default)\n"
            "  devices                 List connected USB / LAN ADB targets\n"
            "  lan-scan                Scan local LAN subnets for TCP :5555 ADB hosts\n"
            "  scan | status           Show key Jio/OTA/FakeGMS package status\n"
            "  debloat                 Debloat + freeze OTAs + NTP + save credentials\n"
            "  full [1|2|3|4] [--fakegms] [--fakestore]\n"
            "                          Full 1-Click setup (1=Projectivy,2=Monet,3=TVHome,4=Keep)\n"
            "  install-apks            Install bundled apks/\n"
            "  launcher [1|2|3|4]      Configure launcher + hotkeys + tweaks\n"
            "  fakegms [--with-fakestore] [--force] [--download-only]\n"
            "                          Download (if needed) and install microG GmsCore\n"
            "  voice-diag              Diagnose voice assistant / CleanYourTV keys\n"
            "  voice-repair            Apply voice assistant + CleanYourTV repair\n"
            "  micbridge               Install & enable MicBridge APK\n"
            "  jiostore [on|freeze|open]\n"
            "  dns [show|off|<host>]   Inspect or set Private DNS (DoT)\n"
            "  grant [pkg]             Grant install/runtime permissions\n"
            "  restore [all|<pkg>]     Restore all frozen or one package\n"
            "  revert                  Restore stock Jio launcher & services\n"
        )
        return 0

    if sub == "devices":
        devs = get_connected_devices()
        if not devs:
            print("[-] No connected USB or LAN ADB devices.")
            return 1
        for ser, det in devs:
            print(f"  {ser:<24} {det}")
        return 0

    if sub == "lan-scan":
        import network_manager as nm
        hits = nm.scan_adb_lan(port=5555, timeout=0.35)
        print(f"[+] LAN :5555 hosts found ({len(hits)}): {hits}")
        return 0 if hits else 1

    if sub == "fakegms" and "--download-only" in rest:
        install_fakegms(
            include_fakestore="--with-fakestore" in rest,
            force_download="--force" in rest,
            download_only=True,
        )
        return 0

    if not connect_device():
        print("[-] Error: Could not establish ADB connection with STB.")
        return 1

    if sub in ("scan", "status"):
        print(scan_key_packages_status())
    elif sub == "debloat":
        info = detect_device_info()
        step_debloat()
        step_configure_ntp()
        step_save_credentials(info)
    elif sub == "full":
        lc = next((a for a in rest if a in ("1", "2", "3", "4")), "1")
        full_one_click_setup(
            launcher_choice=lc,
            include_fakegms=("--fakegms" in rest or "--with-fakegms" in rest),
            include_fakestore=("--fakestore" in rest or "--with-fakestore" in rest),
        )
    elif sub == "install-apks":
        step_install_apks()
    elif sub == "launcher":
        lc = next((a for a in rest if a in ("1", "2", "3", "4")), "1")
        if lc != "4":
            ok, msg = ensure_launcher_installed(lc)
            print(msg)
            if not ok:
                return 1
            chosen = configure_launcher(lc)
            step_configure_hotkeys(chosen)
        else:
            configure_launcher("4")
        step_system_tweaks()
    elif sub == "fakegms":
        ok = install_fakegms(
            include_fakestore="--with-fakestore" in rest,
            force_download="--force" in rest,
            download_only=False,
        )
        return 0 if ok else 1
    elif sub == "voice-diag":
        diagnose_voice_status()
    elif sub == "voice-repair":
        repair_voice_assistant()
    elif sub == "micbridge":
        return 0 if install_and_enable_micbridge() else 1
    elif sub == "jiostore":
        act = rest[0].lower() if rest else "open"
        if act == "on":
            print(jiostore_set(True))
        elif act in ("off", "freeze"):
            freeze_jiostore()
        else:
            print(launch_jiostore_for_install())
    elif sub == "dns":
        act = rest[0] if rest else "show"
        if act == "show":
            m, s = get_private_dns_status()
            print(f"mode={m} specifier={s}")
        elif act.upper() == "OFF":
            print(clear_private_dns())
        else:
            print(apply_private_dns(_normalize_dot_host(act)))
    elif sub == "grant":
        grant_required_permissions(extra_pkgs=rest if rest else None)
    elif sub == "restore":
        if not rest or rest[0] == "all":
            print(f"[+] Restored {len(restore_disabled_packages())} package(s).")
        else:
            for p in rest:
                print(p, restore_package(p))
    elif sub == "revert":
        step_revert_stock()
    else:
        print(f"[-] Unknown post-adb subcommand: {sub}. Try --cli post-adb help")
        return 1
    return 0


def main():
    print("=" * 65)
    print("       Jio STB 1-Click Post-ADB Setup & Debloater Tool")
    print("=" * 65)

    if not connect_device():
        print("\n[-] Error: Could not establish ADB connection with STB.")
        print("    1. Ensure your STB is turned on and connected to the same network.")
        print("    2. Make sure ADB was already unlocked (e.g. via UNLOCK_ADB_ETHERNET.bat).")
        print("    3. Run: adb connect <STB_IP>:5555")
        input("\nPress Enter to exit...")
        sys.exit(1)

    info = detect_device_info()
    print("\n[+] STB Connected Successfully:")
    print(f"    - Model:        {info['model']} ({info['device']})")
    print(f"    - Manufacturer: {info['manufacturer']} [Vendor: {info['vendor']}]")
    print(f"    - Build:        {info['build_id']}")
    print(f"    - Serial:       {info['serial']}")

    print("\nSelect Action:")
    print("  1) Full 1-Click Setup (Recommended)")
    print("     [Freeze OTAs + Debloat Ads + Choose Projectivy/Monet + Dark Mode + Hotkeys]")
    print("  2) Debloat & Freeze OTAs Only (Keep current launcher & apps)")
    print("  3) Install Bundled Utility APKs Only")
    print("  4) Configure Launcher & Remote Hotkeys Only")
    print("  5) Manage JioStore & Non-GMS Apps (Fix Zee5/SonyLIV crashes)")
    print("  6) Package Manager & Individual Restore Center (Restore TR-069 / JioStore / Any App)")
    print("  7) Voice Recognition & Remote Diagnostic / Repair Tool")
    print("  8) Revert / Restore Stock Jio Launcher & Services")
    print("  9) Private DNS (DoT) Settings (AdGuard / ControlD / NextDNS / Custom / Off)")
    print(" 10) Grant Install & Runtime Permissions (Required Apps / Custom Package)")
    print(" 11) Download & Install FakeGMS (microG GmsCore / FakeStore)")
    print("  0) Exit")

    choice = input("\nEnter choice [0-11, default: 1]: ").strip()
    if not choice:
        choice = "1"

    if choice == "1":
        step_debloat()
        step_install_apks()
        chosen_launcher = step_configure_launcher()
        step_configure_hotkeys(chosen_launcher)
        step_system_tweaks()
        step_save_credentials(info)
        print("\n" + "=" * 65)
        print("  [SUCCESS] 1-Click Post-ADB Setup Completed Successfully!")
        print("  Your Jio STB is now fully debloated, ad-free, and customized.")
        print("=" * 65)
    elif choice == "2":
        step_debloat()
        step_configure_ntp()
        step_save_credentials(info)
    elif choice == "3":
        step_install_apks()
    elif choice == "4":
        chosen_launcher = step_configure_launcher()
        step_configure_hotkeys(chosen_launcher)
        step_system_tweaks()
    elif choice == "5":
        step_manage_jiostore_apps()
    elif choice == "6":
        step_package_manager()
    elif choice == "7":
        step_voice_troubleshoot()
    elif choice == "8":
        step_revert_stock()
    elif choice == "9":
        step_private_dns_menu()
    elif choice == "10":
        step_grant_permissions_menu()
    elif choice == "11":
        fs = input("Also install FakeStore (com.android.vending) for Play licensing checks? [y/N]: ").strip().lower()
        install_fakegms(include_fakestore=(fs in ("y", "yes")))
    elif choice == "0":
        print("Exiting.")
        sys.exit(0)
    else:
        print("[!] Invalid option selected.")

    input("\nPress Enter to finish...")

if __name__ == "__main__":
    main()
