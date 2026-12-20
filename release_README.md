# Jio STB Toolkit Pro (Compiled Release)

Hardened cross-platform native release binaries compiled with Nuitka (with embedded encrypted TLS certificate chains and official Google Android SDK `platform-tools` bundled **inside** the binary).

---

## Included Builds

- **`windows-x64/JioSTB-Toolkit.exe`** — single self-contained file. Official Google `platform-tools` (`adb.exe`, `AdbWinApi.dll`, `AdbWinUsbApi.dll`) are embedded in the binary; no companion folders required.
- **`linux-x64/JioSTB-Toolkit`** — single self-contained file (embedded `adb`).
- **macOS (`darwin` arm64 / x86_64):** Build natively on a Mac using `BUILD_MACOS.sh` or GitHub Actions `macos-latest` runner from the private source repository.

### ADB resolution order

1. `platform-tools/` folder next to the executable (optional override — lets you swap in a newer adb)
2. `bin/` folder next to the executable
3. **Embedded platform-tools** (extracted automatically into the per-launch temp folder)
4. `adb` on system `PATH`

---

## Quick Start (Windows — Ethernet Direct Recommended)

1. Run **`windows-x64\JioSTB-Toolkit.exe`** as **Administrator** (or click **Restart as Admin** inside the top bar).
2. In **Tab 1 (`1. Unlock & Mock ACS`)**:
   - Select **Ethernet Direct (`192.168.50.1`)** and pick your Ethernet / USB-Ethernet adapter.
   - Choose STB Family (`auto` handles `JHS` eMudhra + `JMS` RILROOTCA automatically).
   - Keep **Auto-extract `device_credentials.json` on unlock** and **Auto-reset adapters on stop/exit** checked.
   - Click **`START UNLOCK LAB`**, then power-cycle your Jio STB.
3. Logs (`mock_acs.log`, `mock_acs_packets.log`, `captive_lab.log`, `suite_app.log`) are automatically written to **`logs/`** next to the executable, and **`device_credentials.json`** is saved automatically beside the executable once ADB opens.
4. When done, click **`STOP LAB & RESET ADAPTERS`** (or **`Reset Adapters Back`** in the header / **Tab 4**) to remove lab IPs/hotspot/firewall rules and restore DHCP + Auto DNS + `w32time`.

## Headless CLI Mode

```bash
JioSTB-Toolkit.exe --cli doctor
JioSTB-Toolkit.exe --cli reset-adapters
JioSTB-Toolkit.exe --cli extract-creds
JioSTB-Toolkit.exe --cli mock-acs
JioSTB-Toolkit.exe --cli parse-pcap <capture.pcapng>
JioSTB-Toolkit.exe --cli post-adb [menu|scan|debloat|full|fakegms|voice-repair|...]
```

## Permissions, Firewall & First-Run Behavior

### Admin / UAC

- The exe **requires Administrator**: every launch (double-click, CLI, or the diagnostic bat) shows a **UAC consent prompt** — click **Yes**. The header then shows `Privileged (Admin/Root): YES`.
- This covers everything the toolkit does: network adapter IP/DNS configuration, Wi-Fi hotspot, `w32time` reset, `netsh` firewall changes (Tab 1 unlock lab, "Reset Adapters Back"), plus all ADB-side actions.
- If a launch is ever blocked by Windows (Smart App Control / reputation), use **`LAUNCH-DIAGNOSTIC.bat`** — it self-elevates, launches the toolkit, and reports the exact exit code plus any crash events. Every launch also writes an `exe launched ...` line to `logs\suite_app.log`, so you can always tell whether the binary started.

### Windows Firewall prompts

- **Mock ACS / captive lab (toolkit itself):** binds listening ports (TCP 7443/7547/8080/8443/9443, 80/443; UDP 53/67/123) when the lab starts. Windows may show a *"Windows Security Alert"* — click **Allow access** (Private networks checked). Because the compiled app runs from a per-launch temp folder, this prompt can reappear on later launches — always allow it.
- **adb:** the embedded `platform-tools` is copied once, on first run, to a `platform-tools\` folder **next to the exe** (stable path for firewall/AV allow-listing). adb mostly uses loopback (`127.0.0.1:5037`) plus outbound connections to the STB, so it normally needs no firewall rule at all. If a prompt ever appears for it, allow once — the rule then persists.
- **Outbound HTTPS** (ACS query, firmware relay): Windows Firewall does not block outbound by default.
- A folder `platform-tools\` placed next to the exe manually always **overrides** the embedded copy (useful to swap in a newer adb).

### Smart App Control / unsigned binary

The binary is **unsigned**. If **Smart App Control** (Windows Security → App & browser control) is ON, it silently blocks untrusted unsigned apps — the exe will appear to "do nothing" on launch. Either turn Smart App Control off (note: it cannot be re-enabled without a Windows reinstall) or code-sign the binary.

### Tab 2 feature map (ADB, Credentials & Debloat)

| Control | What it does |
|---|---|
| **Connect ADB / ADB Devices** | `adb connect <STB_IP>:5555`, list devices |
| **Extract device_credentials.json** | Pull serial + `ro.acsdata`, derive CPE password, save beside exe |
| **Safe Debloat + Freeze OTAs** | Debloat + freeze OTA updaters + NTP repair, **then automatically extracts `device_credentials.json`** (logs the saved path, or why it failed) |
| **1-Click Full Setup** | Debloat → install bundled `apks\` → optional FakeGMS (microG) → selected launcher + hotkeys → system tweaks/dark mode → credentials |
| **Install APK... / Install All apks/** | Sideload a single APK, or everything in the `apks\` folder |
| **Install FakeGMS (microG)** | Downloads latest `microg/GmsCore` (`com.google.android.gms`, plus optional `FakeStore`) into `apks\` if missing and installs via ADB |
| **Private DNS (DoT)** | Editable: presets (AdGuard/ControlD/Mullvad/Quad9/Cloudflare/Google) **or type any custom DoT hostname**, or `OFF`; **Show Current** reads the device state |
| **Grant All Pkgs / Grant Sel. Pkg** | Pre-grant install/storage/overlay/secure-settings permissions (all required apps, or the package typed in the Pkg field) |
| **Launcher dropdown + Apply Launcher** | Projectivy / Monet / TV Home / keep current — auto-installs the APK from `apks\` when missing, deactivates stock launchers + Jio watchdogs, maps remote hotkeys, applies system tweaks |
| **App Control: Scan** | Status table of TR-069/JioStore/Voice/FakeGMS/OTA/launcher packages + full list of disabled/uninstalled packages |
| **Restore Sel. Pkg / Restore ALL Frozen** | Re-enable a frozen/uninstalled package (typed in the Pkg field), or full unfreeze |
| **JioStore On / Freeze / Guided** | Enable, freeze, or launch JioStore on TV (`am start`) and re-freeze right after installing Zee5/SonyLIV/Hotstar |
| **Voice Diag / Repair / MicBridge** | Diagnose Voice Assistant & CleanYourTV key intercept, repair voice settings, or install/enable `micbridge.apk` |
| **Revert Stock Jio** | Restore stock Jio launcher & services |

> **Bundled APKs:** `dist\windows-x64\apks\` includes the utility/launcher APKs (and `build_windows.ps1 -EmbedApks` embeds them inside the single-file `.exe` if desired). Downloaded FakeGMS (`com.google.android.gms-*.apk`) is cached in `apks\` next to the executable.

### What gets written where (always next to the exe)

| Path | Content |
|---|---|
| `device_credentials.json` | Serial, `ro.acsdata`, vendor, secret key, derived CPE password, all vendor passwords — saved automatically after unlock (auto-extract), after Tab 2 *Safe Debloat*, or via `--cli extract-creds` |
| `logs\` | `mock_acs.log`, `mock_acs_packets.log`, `captive_lab.log`, `suite_app.log`, `fota_*.log`, `unlocked_devices.json` |
| `captures\` | packet captures / parsed reports |
| `platform-tools\` | auto-extracted on first run (see above) |
