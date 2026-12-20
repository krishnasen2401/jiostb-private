# ============================================================================
# Early startup / crash instrumentation (dependency-free; runs before everything
# so even import-time failures and silent GUI-mode exits leave a trace).
# ============================================================================
import os as _os
import sys as _sys


def _proc_chain_fingerprint(depth: int = 3) -> str:
    """Best-effort process chain (self <- parent <- grandparent ...) as process names.

    Distinguishes launch paths, e.g. 'JioSTB-Toolkit.exe<-explorer.exe' (double
    click) vs 'JioSTB-Toolkit.exe<-cmd.exe<-explorer.exe' (bat / terminal).
    """
    try:
        import ctypes
        from ctypes import wintypes

        class PROCESSENTRY32W(ctypes.Structure):
            _fields_ = [
                ("dwSize", wintypes.DWORD),
                ("cntUsage", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.c_size_t),
                ("th32ModuleID", wintypes.DWORD),
                ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD),
                ("pcPriClassBase", ctypes.c_long),
                ("dwFlags", wintypes.DWORD),
                ("szExeFile", ctypes.c_wchar * 260),
            ]

        kernel32 = ctypes.windll.kernel32
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.Process32FirstW.restype = wintypes.BOOL
        kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
        kernel32.Process32NextW.restype = wintypes.BOOL
        kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        snap = kernel32.CreateToolhelp32Snapshot(0x00000002, 0)  # TH32CS_SNAPPROCESS
        if snap in (None, -1, 0, 0xFFFFFFFFFFFFFFFF):
            return "?"
        mapping = {}
        pe = PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(pe)
        ok = kernel32.Process32FirstW(snap, ctypes.byref(pe))
        while ok:
            mapping[pe.th32ProcessID] = (pe.szExeFile, pe.th32ParentProcessID)
            pe.dwSize = ctypes.sizeof(pe)
            ok = kernel32.Process32NextW(snap, ctypes.byref(pe))
        kernel32.CloseHandle(snap)
        chain = []
        pid = _os.getpid()
        for _ in range(max(1, depth)):
            if pid in mapping:
                name, ppid = mapping[pid]
                chain.append(name)
                pid = ppid
            else:
                break
        return "<-".join(chain) if chain else "?"
    except Exception:
        return "?"


_crash_fh = None
_stderr_fh = None
try:
    import pathlib as _pl
    import datetime as _dt0

    _base0 = _pl.Path(_sys.argv[0] if _sys.argv else _sys.executable).resolve().parent
    _logs0 = _base0 / "logs"
    _logs0.mkdir(parents=True, exist_ok=True)
    with open(_logs0 / "suite_app.log", "a", encoding="utf-8") as _f0:
        _f0.write(
            f"[{_dt0.datetime.now().strftime('%H:%M:%S')}] module-load pid={_os.getpid()} "
            f"chain={_proc_chain_fingerprint()} cwd={_os.getcwd()} argv={_sys.argv}\n"
        )
    # Capture unhandled exceptions / tkinter callback errors that would otherwise
    # vanish silently in GUI (no-console) mode.
    _stderr_fh = open(_logs0 / "suite_stderr.log", "a", encoding="utf-8", buffering=1)
    _sys.stderr = _stderr_fh
    # Native crash tracebacks -> suite_crash.log
    import faulthandler as _fh

    _crash_fh = open(_logs0 / "suite_crash.log", "a", encoding="utf-8", buffering=1)
    _fh.enable(file=_crash_fh)
except Exception:
    pass
# ============================================================================

import argparse
import atexit
import datetime
import hashlib
import base64
import json
import os
import platform
import queue
import re
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

from runtime_paths import (
    APP_DIR,
    APKS_DIR,
    CAPTURES_DIR,
    CREDS_PATH,
    LOGS_DIR,
    ensure_runtime_dirs,
    find_adb_binary,
    find_apks_dir,
)
from secret_store import (
    acs_host_port,
    acs_ip,
    acs_url_ip,
    default_acsdata,
)
import network_manager as nm

ensure_runtime_dirs()

APP_LOG_PATH = LOGS_DIR / "suite_app.log"


def _write_crash_log(title: str, detail: str) -> None:
    """Append a full-crash record (always best-effort, never raises)."""
    try:
        with open(LOGS_DIR / "suite_crash.log", "a", encoding="utf-8") as f:
            f.write(
                f"\n===== {title} @ {datetime.datetime.now()} pid={os.getpid()} "
                f"chain={_proc_chain_fingerprint()} cwd={os.getcwd()} =====\n{detail}\n"
            )
    except Exception:
        pass


def app_log(msg: str, log_q: queue.Queue | None = None) -> None:
    ts = datetime.datetime.now().strftime("%H:%M:%S")
    line = f"[{ts}] {msg}"
    try:
        with open(APP_LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass
    if log_q is not None:
        log_q.put(line)
    else:
        print(line, flush=True)


def run_cli(args: argparse.Namespace) -> int:
    cmd = args.cmd
    if cmd == "doctor":
        import doctor_lab
        sys.argv = ["doctor_lab.py"] + (args.extra or [])
        doctor_lab.main()
        return 0
    if cmd == "reset-adapters":
        ok, out = nm.reset_all_adapters()
        print(out)
        return 0 if ok else 1
    if cmd == "extract-creds":
        import dump_credentials
        creds = dump_credentials.extract_credentials_to_file(silent=False)
        if creds:
            print(json.dumps(creds, indent=2))
            print(f"[+] Saved to {CREDS_PATH}")
            return 0
        print("[-] No connected ADB device found.")
        return 1
    if cmd == "mock-acs":
        sys.argv = ["mock_acs.py"] + (args.extra or [])
        import mock_acs
        mock_acs.main()
        return 0
    if cmd == "parse-pcap":
        import parse_pcap
        if not args.extra:
            print("Usage: --cli parse-pcap <file.pcapng>")
            return 1
        out_txt = str(LOGS_DIR / "packet_report.txt")
        sys.argv = ["parse_pcap.py", args.extra[0], out_txt]
        parse_pcap.main()
        return 0
    if cmd == "post-adb":
        import post_adb_setup
        return post_adb_setup.run_cli_action(args.extra or [])
    print(f"Unknown CLI subcommand: {cmd}")
    return 1


def launch_gui() -> None:
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox, scrolledtext

    BG = "#0f1419"
    PANEL = "#17202a"
    INPUT_BG = "#1f2b38"
    FG = "#e8eef5"
    MUTED = "#90a4b8"
    ACCENT = "#00c4a7"
    DANGER = "#e05260"
    WARN = "#e5a93c"

    class JioStbSuiteApp(tk.Tk):
        def __init__(self):
            super().__init__()
            self.title("Jio STB Toolkit Pro (Hardened Cross-Platform Edition)")
            self.geometry("1080x760")
            self.minsize(920, 640)
            self.configure(bg=BG)

            self.log_q: queue.Queue[str] = queue.Queue()
            self.lab_stop_event: threading.Event | None = None
            self.proxy_stop_event: threading.Event | None = None
            self.proxy_srv = None
            self.lab_running = False
            self.configured_adapters: list[str] = []
            self._mock_pos = 0
            self._captive_pos = 0

            self._init_styles()
            self._build_header()
            self._build_tabs()
            self._refresh_adapters()
            self._load_creds_to_form(silent=True)

            self.protocol("WM_DELETE_WINDOW", self._on_close)
            self.after(200, self._poll_logs)

        def _init_styles(self):
            s = ttk.Style(self)
            try:
                s.theme_use("clam")
            except Exception:
                pass
            s.configure("TFrame", background=BG)
            s.configure("Card.TFrame", background=PANEL)
            s.configure("TLabel", background=PANEL, foreground=FG, font=("Segoe UI", 10))
            s.configure("Header.TLabel", background=BG, foreground=FG, font=("Segoe UI", 11, "bold"))
            s.configure("Muted.TLabel", background=PANEL, foreground=MUTED, font=("Segoe UI", 9))
            s.configure("TNotebook", background=BG, borderwidth=0)
            s.configure("TNotebook.Tab", background=PANEL, foreground=MUTED, padding=(14, 8), font=("Segoe UI", 10, "bold"))
            s.map("TNotebook.Tab", background=[("selected", INPUT_BG)], foreground=[("selected", ACCENT)])
            s.configure("TCheckbutton", background=PANEL, foreground=FG, font=("Segoe UI", 9))
            s.configure("TRadiobutton", background=PANEL, foreground=FG, font=("Segoe UI", 9))

        def _make_btn(self, parent, text, cmd, bg=ACCENT, fg="#081014"):
            return tk.Button(
                parent,
                text=text,
                command=cmd,
                bg=bg,
                fg=fg,
                activebackground=bg,
                activeforeground=fg,
                relief="flat",
                bd=0,
                padx=12,
                pady=6,
                cursor="hand2",
                font=("Segoe UI", 9, "bold"),
            )

        def _build_header(self):
            hdr = tk.Frame(self, bg=BG, padx=14, pady=10)
            hdr.pack(fill="x")

            admin_ok = nm.is_admin()
            os_label = f"{platform.system()} {platform.machine()}"
            adb_bin = find_adb_binary()

            left = tk.Frame(hdr, bg=BG)
            left.pack(side="left", fill="x", expand=True)
            tk.Label(
                left,
                text="Jio STB Toolkit Pro",
                bg=BG,
                fg=ACCENT,
                font=("Segoe UI", 15, "bold"),
            ).pack(anchor="w")
            self.status_lbl = tk.Label(
                left,
                text=f"OS: {os_label}   |   Privileged (Admin/Root): {'YES' if admin_ok else 'NO'}   |   ADB: {adb_bin}   |   Data Dir: {APP_DIR}",
                bg=BG,
                fg=FG if admin_ok else WARN,
                font=("Segoe UI", 9),
            )
            self.status_lbl.pack(anchor="w")

            right = tk.Frame(hdr, bg=BG)
            right.pack(side="right")
            if nm.IS_WIN and not admin_ok:
                self._make_btn(right, "Restart as Admin", self._elevate_win, bg=WARN).pack(side="left", padx=4)
            self._make_btn(right, "Open Output / Logs", self._open_output_dir, bg=INPUT_BG, fg=FG).pack(side="left", padx=4)
            self._make_btn(right, "Reset Adapters Back", self._reset_adapters_async, bg=DANGER, fg="#ffffff").pack(side="left", padx=4)

        def _build_tabs(self):
            nb = ttk.Notebook(self)
            nb.pack(fill="both", expand=True, padx=12, pady=(0, 12))
            self.tab_lab = ttk.Frame(nb)
            self.tab_adb = ttk.Frame(nb)
            self.tab_acs = ttk.Frame(nb)
            self.tab_net = ttk.Frame(nb)
            nb.add(self.tab_lab, text="1. Unlock & Mock ACS")
            nb.add(self.tab_adb, text="2. ADB, Credentials & Debloat")
            nb.add(self.tab_acs, text="3. ACS Query & Proxy Monitor")
            nb.add(self.tab_net, text="4. Adapters & Doctor")

            self._init_tab_lab()
            self._init_tab_adb()
            self._init_tab_acs()
            self._init_tab_net()

        # ---- Tab 1: Unlock & Mock ACS ----
        def _init_tab_lab(self):
            top = tk.Frame(self.tab_lab, bg=PANEL, padx=12, pady=10)
            top.pack(fill="x", pady=(6, 8))

            row1 = tk.Frame(top, bg=PANEL)
            row1.pack(fill="x", pady=4)
            tk.Label(row1, text="Connection Mode:", bg=PANEL, fg=FG, font=("Segoe UI", 9, "bold")).pack(side="left")
            self.var_mode = tk.StringVar(value="ethernet")
            for label, val in [("Ethernet Direct (192.168.50.1)", "ethernet"), ("Wi-Fi Hotspot (192.168.137.1)", "wifi"), ("Servers Only (Manual Adapter)", "servers")]:
                ttk.Radiobutton(row1, text=label, value=val, variable=self.var_mode).pack(side="left", padx=10)

            row2 = tk.Frame(top, bg=PANEL)
            row2.pack(fill="x", pady=4)
            tk.Label(row2, text="Ethernet / Target Adapter:", bg=PANEL, fg=FG, font=("Segoe UI", 9, "bold")).pack(side="left")
            self.cmb_adapter = ttk.Combobox(row2, width=42, state="readonly")
            self.cmb_adapter.pack(side="left", padx=8)
            self._make_btn(row2, "Refresh", self._refresh_adapters, bg=INPUT_BG, fg=FG).pack(side="left", padx=4)

            tk.Label(row2, text="STB Family:", bg=PANEL, fg=FG, font=("Segoe UI", 9, "bold")).pack(side="left", padx=(16, 4))
            self.var_model = tk.StringVar(value="auto")
            ttk.Combobox(
                row2,
                textvariable=self.var_model,
                values=["auto", "jms", "jhs", "legacy", "rilrootca", "emudhra"],
                width=12,
                state="readonly",
            ).pack(side="left")

            row3 = tk.Frame(top, bg=PANEL)
            row3.pack(fill="x", pady=4)
            self.var_lock_cert = tk.BooleanVar(value=False)
            self.var_local_401 = tk.BooleanVar(value=False)
            self.var_ferro = tk.BooleanVar(value=False)
            self.var_relay = tk.BooleanVar(value=False)
            self.var_auto_creds = tk.BooleanVar(value=True)
            self.var_auto_reset = tk.BooleanVar(value=True)
            for txt, var in [
                ("Lock Single Cert", self.var_lock_cert),
                ("Local 401 Digest", self.var_local_401),
                ("FerroSTB Parity", self.var_ferro),
                ("Online Relay", self.var_relay),
                ("Auto-extract device_credentials.json on unlock", self.var_auto_creds),
                ("Auto-reset adapters on stop/exit", self.var_auto_reset),
            ]:
                ttk.Checkbutton(row3, text=txt, variable=var).pack(side="left", padx=8)

            row4 = tk.Frame(top, bg=PANEL)
            row4.pack(fill="x", pady=(8, 2))
            self.btn_start_lab = self._make_btn(row4, "START UNLOCK LAB", self._start_lab)
            self.btn_start_lab.pack(side="left", padx=(0, 8))
            self._make_btn(row4, "STOP LAB & RESET ADAPTERS", self._stop_lab, bg=DANGER, fg="#ffffff").pack(side="left", padx=4)
            self.lbl_lab_state = tk.Label(row4, text="IDLE (Ports free)", bg=PANEL, fg=MUTED, font=("Segoe UI", 9, "bold"))
            self.lbl_lab_state.pack(side="right")

            self.txt_lab = scrolledtext.ScrolledText(
                self.tab_lab, bg="#0b0f13", fg="#cde4d8", insertbackground=FG, font=("Consolas", 9), relief="flat"
            )
            self.txt_lab.pack(fill="both", expand=True)

        # ---- Tab 2: ADB, Credentials & Debloat ----
        def _init_tab_adb(self):
            top = tk.Frame(self.tab_adb, bg=PANEL, padx=12, pady=10)
            top.pack(fill="x", pady=(6, 8))

            r1 = tk.Frame(top, bg=PANEL)
            r1.pack(fill="x", pady=4)
            tk.Label(r1, text="STB IP:", bg=PANEL, fg=FG, font=("Segoe UI", 9, "bold")).pack(side="left")
            self.var_stb_ip = tk.StringVar(value="192.168.50.2")
            tk.Entry(r1, textvariable=self.var_stb_ip, bg=INPUT_BG, fg=FG, insertbackground=FG, relief="flat", width=16).pack(side="left", padx=6)
            self._make_btn(r1, "Connect ADB (5555)", self._adb_connect).pack(side="left", padx=3)
            self._make_btn(r1, "Scan LAN (5555)", self._adb_lan_scan, bg=INPUT_BG, fg=FG).pack(side="left", padx=3)
            self._make_btn(r1, "ADB Devices", self._adb_devices, bg=INPUT_BG, fg=FG).pack(side="left", padx=3)
            tk.Label(r1, text="Target:", bg=PANEL, fg=FG, font=("Segoe UI", 9, "bold")).pack(side="left", padx=(8, 3))
            self.var_adb_target = tk.StringVar(value="(auto)")
            self.cmb_adb_target = ttk.Combobox(r1, textvariable=self.var_adb_target, values=["(auto)"], width=20)
            self.cmb_adb_target.pack(side="left", padx=3)
            self._make_btn(r1, "Extract device_credentials.json", self._adb_extract_creds, bg=WARN).pack(side="left", padx=6)

            r2 = tk.Frame(top, bg=PANEL)
            r2.pack(fill="x", pady=6)
            self._make_btn(r2, "Safe Debloat + Freeze OTAs", self._adb_debloat).pack(side="left", padx=(0, 6))
            self._make_btn(r2, "1-Click Full Setup", self._adb_full_setup).pack(side="left", padx=(0, 6))
            self.var_with_fakegms = tk.BooleanVar(value=True)
            tk.Checkbutton(
                r2,
                text="+ FakeGMS",
                variable=self.var_with_fakegms,
                bg=PANEL,
                fg=FG,
                selectcolor=INPUT_BG,
                activebackground=PANEL,
                activeforeground=FG,
            ).pack(side="left", padx=(0, 6))
            self._make_btn(r2, "Install APK...", self._adb_install_apk, bg=INPUT_BG, fg=FG).pack(side="left", padx=4)
            self._make_btn(r2, "Install All apks/", self._adb_install_bundle, bg=INPUT_BG, fg=FG).pack(side="left", padx=4)
            self._make_btn(r2, "Revert Stock Jio", self._adb_revert_stock, bg=DANGER, fg="#ffffff").pack(side="left", padx=8)

            r3 = tk.Frame(top, bg=PANEL)
            r3.pack(fill="x", pady=4)
            tk.Label(r3, text="Private DNS (DoT) [preset OR type custom]:", bg=PANEL, fg=FG, font=("Segoe UI", 9, "bold")).pack(side="left")
            self.var_dot_host = tk.StringVar(value="dns.adguard-dns.com")
            # Editable combobox: pick a preset OR type any custom DoT hostname (or OFF)
            ttk.Combobox(
                r3,
                textvariable=self.var_dot_host,
                values=[
                    "dns.adguard-dns.com", "p2.freedns.controld.com", "adblock.dns.mullvad.net",
                    "dns.quad9.net", "one.one.one.one", "dns.google", "OFF",
                ],
                width=30,
            ).pack(side="left", padx=6)
            self._make_btn(r3, "Apply DoT", self._adb_apply_dot, bg=INPUT_BG, fg=FG).pack(side="left", padx=4)
            self._make_btn(r3, "Show Current", self._adb_show_dot, bg=INPUT_BG, fg=FG).pack(side="left", padx=2)

            tk.Label(r3, text="Pkg Enable/Disable:", bg=PANEL, fg=FG, font=("Segoe UI", 9, "bold")).pack(side="left", padx=(16, 4))
            self.var_pkg_name = tk.StringVar(value="com.jio.tr069client")
            tk.Entry(r3, textvariable=self.var_pkg_name, bg=INPUT_BG, fg=FG, insertbackground=FG, relief="flat", width=26).pack(side="left", padx=4)
            self._make_btn(r3, "Enable", lambda: self._adb_pkg_toggle(True), bg=INPUT_BG, fg=FG).pack(side="left", padx=2)
            self._make_btn(r3, "Disable", lambda: self._adb_pkg_toggle(False), bg=INPUT_BG, fg=FG).pack(side="left", padx=2)

            r4 = tk.Frame(top, bg=PANEL)
            r4.pack(fill="x", pady=4)
            self._make_btn(r4, "Grant All Pkgs", self._adb_grant_all).pack(side="left", padx=(0, 6))
            self._make_btn(r4, "Grant Sel. Pkg", self._adb_grant_sel, bg=INPUT_BG, fg=FG).pack(side="left", padx=4)
            tk.Label(r4, text="Launcher:", bg=PANEL, fg=FG, font=("Segoe UI", 9, "bold")).pack(side="left", padx=(16, 4))
            self.var_launcher = tk.StringVar(value="Projectivy (recommended)")
            ttk.Combobox(
                r4,
                textvariable=self.var_launcher,
                values=["Projectivy (recommended)", "Monet", "TV Home", "Keep current"],
                width=22,
            ).pack(side="left", padx=4)
            self._make_btn(r4, "Apply Launcher", self._adb_apply_launcher, bg=INPUT_BG, fg=FG).pack(side="left", padx=4)

            r5 = tk.Frame(top, bg=PANEL)
            r5.pack(fill="x", pady=4)
            self._make_btn(r5, "App Control: Scan", self._adb_app_scan, bg=INPUT_BG, fg=FG).pack(side="left", padx=(0, 6))
            self._make_btn(r5, "Restore Sel. Pkg", self._adb_restore_sel, bg=INPUT_BG, fg=FG).pack(side="left", padx=4)
            self._make_btn(r5, "Restore ALL Frozen", self._adb_restore_all, bg=DANGER, fg="#ffffff").pack(side="left", padx=4)
            self._make_btn(r5, "JioStore On", self._adb_jiostore_on, bg=INPUT_BG, fg=FG).pack(side="left", padx=(12, 4))
            self._make_btn(r5, "JioStore Freeze", self._adb_jiostore_off, bg=INPUT_BG, fg=FG).pack(side="left", padx=4)
            self._make_btn(r5, "JioStore Guided (Open->Freeze)", self._adb_jiostore_guided, bg=INPUT_BG, fg=FG).pack(side="left", padx=4)

            r6 = tk.Frame(top, bg=PANEL)
            r6.pack(fill="x", pady=4)
            self._make_btn(r6, "Install FakeGMS (microG)", self._adb_install_fakegms).pack(side="left", padx=(0, 6))
            self.var_with_fakestore = tk.BooleanVar(value=False)
            tk.Checkbutton(
                r6,
                text="+ FakeStore",
                variable=self.var_with_fakestore,
                bg=PANEL,
                fg=FG,
                selectcolor=INPUT_BG,
                activebackground=PANEL,
                activeforeground=FG,
            ).pack(side="left", padx=(0, 10))
            self._make_btn(r6, "Voice Diag", self._adb_voice_diag, bg=INPUT_BG, fg=FG).pack(side="left", padx=4)
            self._make_btn(r6, "Voice Repair", self._adb_voice_repair, bg=INPUT_BG, fg=FG).pack(side="left", padx=4)
            self._make_btn(r6, "Install MicBridge", self._adb_install_micbridge, bg=INPUT_BG, fg=FG).pack(side="left", padx=4)

            self.txt_adb = scrolledtext.ScrolledText(
                self.tab_adb, bg="#0b0f13", fg="#d7e6f5", insertbackground=FG, font=("Consolas", 9), relief="flat"
            )
            self.txt_adb.pack(fill="both", expand=True)

        # ---- Tab 3: ACS Query & Proxy Monitor ----
        def _init_tab_acs(self):
            top = tk.Frame(self.tab_acs, bg=PANEL, padx=12, pady=10)
            top.pack(fill="x", pady=(6, 8))

            r1 = tk.Frame(top, bg=PANEL)
            r1.pack(fill="x", pady=4)
            self._make_btn(r1, "Load device_credentials.json", lambda: self._load_creds_to_form(False), bg=INPUT_BG, fg=FG).pack(side="left", padx=(0, 8))
            tk.Label(r1, text="Serial:", bg=PANEL, fg=FG).pack(side="left")
            self.var_q_serial = tk.StringVar()
            tk.Entry(r1, textvariable=self.var_q_serial, bg=INPUT_BG, fg=FG, relief="flat", width=18).pack(side="left", padx=4)
            tk.Label(r1, text="ro.acsdata:", bg=PANEL, fg=FG).pack(side="left", padx=(8, 2))
            self.var_q_acs = tk.StringVar(value=default_acsdata())
            tk.Entry(r1, textvariable=self.var_q_acs, bg=INPUT_BG, fg=FG, relief="flat", width=18).pack(side="left", padx=4)
            tk.Label(r1, text="Model:", bg=PANEL, fg=FG).pack(side="left", padx=(8, 2))
            self.var_q_model = tk.StringVar(value="JMSC200A")
            ttk.Combobox(
                r1,
                textvariable=self.var_q_model,
                values=["JMSC200A", "JMSD200A", "JMSB200A", "JHSD200", "JHSC200", "JHSB200"],
                width=12,
            ).pack(side="left", padx=4)

            r2 = tk.Frame(top, bg=PANEL)
            r2.pack(fill="x", pady=6)
            tk.Label(r2, text="Vendor/Mfg:", bg=PANEL, fg=FG).pack(side="left")
            self.var_q_mfg = tk.StringVar(value="SDMC")
            ttk.Combobox(r2, textvariable=self.var_q_mfg, values=["SDMC", "Bluebank", "Skyworth", "Droidlogic"], width=11).pack(side="left", padx=4)
            tk.Label(r2, text="SoftwareVersion:", bg=PANEL, fg=FG).pack(side="left", padx=(8, 2))
            self.var_q_sw = tk.StringVar(value="JioSTB-JMSC200A-19.1.10")
            tk.Entry(r2, textvariable=self.var_q_sw, bg=INPUT_BG, fg=FG, relief="flat", width=28).pack(side="left", padx=4)
            self._make_btn(r2, "Query Real Jio ACS (Passive)", self._query_acs_async).pack(side="left", padx=8)

            r3 = tk.Frame(top, bg=PANEL)
            r3.pack(fill="x", pady=4)
            self._make_btn(r3, "Start HTTP/HTTPS Proxy (:8888)", self._toggle_proxy, bg=INPUT_BG, fg=FG).pack(side="left", padx=(0, 8))
            self._make_btn(r3, "Parse .pcapng File...", self._parse_pcap_dialog, bg=INPUT_BG, fg=FG).pack(side="left", padx=4)

            self.txt_acs = scrolledtext.ScrolledText(
                self.tab_acs, bg="#0b0f13", fg="#e5e1c8", insertbackground=FG, font=("Consolas", 9), relief="flat"
            )
            self.txt_acs.pack(fill="both", expand=True)

        # ---- Tab 4: Adapters & Doctor ----
        def _init_tab_net(self):
            top = tk.Frame(self.tab_net, bg=PANEL, padx=12, pady=10)
            top.pack(fill="x", pady=(6, 8))
            self._make_btn(top, "Refresh Adapter List", self._refresh_adapters, bg=INPUT_BG, fg=FG).pack(side="left", padx=(0, 6))
            self._make_btn(top, "RESET ALL ADAPTERS BACK (Restore DHCP/DNS/Hotspot)", self._reset_adapters_async, bg=DANGER, fg="#ffffff").pack(side="left", padx=6)
            self._make_btn(top, "Run Pre-Flight Doctor + CWMP Self-Test", self._run_doctor_async).pack(side="left", padx=6)

            self.txt_net = scrolledtext.ScrolledText(
                self.tab_net, bg="#0b0f13", fg="#d7e6f5", insertbackground=FG, font=("Consolas", 9), relief="flat"
            )
            self.txt_net.pack(fill="both", expand=True)

        # ---- Helpers ----
        def _append(self, widget, text: str):
            widget.insert("end", text + "\n")
            widget.see("end")

        def _poll_logs(self):
            while True:
                try:
                    line = self.log_q.get_nowait()
                    self._append(self.txt_lab, line)
                except queue.Empty:
                    break
            for path, attr in ((LOGS_DIR / "mock_acs.log", "_mock_pos"), (LOGS_DIR / "captive_lab.log", "_captive_pos")):
                if path.is_file():
                    try:
                        with open(path, "r", encoding="utf-8", errors="replace") as f:
                            f.seek(getattr(self, attr))
                            chunk = f.read()
                            setattr(self, attr, f.tell())
                        if chunk:
                            for l in chunk.splitlines():
                                self._append(self.txt_lab, f"[{path.stem}] {l}")
                    except Exception:
                        pass
            self.after(400, self._poll_logs)

        def _elevate_win(self):
            if nm.relaunch_as_admin():
                self.destroy()

        def _open_output_dir(self):
            ensure_runtime_dirs()
            try:
                if nm.IS_WIN:
                    os.startfile(str(APP_DIR))
                elif nm.IS_MAC:
                    subprocess.Popen(["open", str(APP_DIR)], stdin=subprocess.DEVNULL)
                else:
                    subprocess.Popen(["xdg-open", str(APP_DIR)], stdin=subprocess.DEVNULL)
            except Exception as e:
                messagebox.showerror("Open Folder", str(e))

        def _refresh_adapters(self):
            adapters = nm.list_adapters()
            names = [a["name"] for a in adapters]
            self.cmb_adapter["values"] = names
            if names and not self.cmb_adapter.get():
                up = [a["name"] for a in adapters if a["status"].lower() in ("up", "enabled")]
                self.cmb_adapter.set(up[0] if up else names[0])
            self.txt_net.delete("1.0", "end")
            self._append(self.txt_net, f"Detected Physical/LAN/Wi-Fi Adapters ({len(adapters)}):")
            for a in adapters:
                self._append(
                    self.txt_net,
                    f"  - {a['name']} | {a['desc']} | status={a['status']} | dhcp={a['dhcp']} | IPs=[{a['ips']}]",
                )
            self._append(self.txt_net, f"\nADB Binary: {find_adb_binary()}")
            try:
                import post_adb_setup
                devs = post_adb_setup.get_connected_devices()
                self._append(self.txt_net, f"ADB Devices ({len(devs)}): {devs if devs else 'none connected'}")
            except Exception as ex:
                self._append(self.txt_net, f"ADB Devices check error: {ex}")

        def _reset_adapters_async(self):
            def _work():
                if self.lab_stop_event:
                    self.lab_stop_event.set()
                self.lab_running = False
                self.after(0, lambda: self.lbl_lab_state.config(text="RESETTING...", fg=WARN))
                ok, out = nm.reset_all_adapters(self.configured_adapters or None)
                app_log(f"Adapter Reset (ok={ok}):\n{out}", self.log_q)
                self.after(0, lambda: self._append(self.txt_net, out))
                self.after(0, self._refresh_adapters)
                self.after(0, lambda: self.lbl_lab_state.config(text="IDLE (Adapters Restored)", fg=ACCENT))
            threading.Thread(target=_work, daemon=True).start()

        def _start_lab(self):
            if self.lab_running:
                return
            mode = self.var_mode.get()
            adapter = self.cmb_adapter.get()
            if mode in ("ethernet", "wifi") and not nm.is_admin():
                messagebox.showwarning("Administrator / Root Required", "Configuring network adapters and binding ports 53/67/123/8443 requires Administrator/root privileges.")
                if mode == "ethernet":
                    return

            self.lab_stop_event = threading.Event()
            self.lab_running = True
            self.lbl_lab_state.config(text="STARTING...", fg=WARN)

            def _launch():
                if mode == "ethernet" and adapter:
                    self.configured_adapters = [adapter]
                    ok, msg = nm.setup_ethernet_lab(adapter, "192.168.50.1")
                    app_log(msg, self.log_q)
                    if not ok:
                        self.lab_running = False
                        self.after(0, lambda: self.lbl_lab_state.config(text="ADAPTER SETUP FAILED", fg=DANGER))
                        return
                elif mode == "wifi":
                    ok, msg = nm.start_windows_hotspot()
                    app_log(msg, self.log_q)

                import mock_acs
                mock_acs.TARGET_MODEL = self.var_model.get()
                mock_acs.LOCK_CERT = self.var_lock_cert.get()
                mock_acs.LOCAL_401 = self.var_local_401.get()
                mock_acs.FERROSTB_MODE = self.var_ferro.get()
                mock_acs._cli_args.relay = self.var_relay.get()
                mock_acs.UPSTREAM_ONLINE = self.var_relay.get()
                mock_acs.ctx_forged = mock_acs.create_ssl_context(mock_acs.FORGED_CERT_PATH)
                mock_acs.ctx_acs = mock_acs.create_ssl_context(mock_acs.ACS_CERT_PATH)

                stop_ev = self.lab_stop_event
                threading.Thread(target=mock_acs.main, args=(stop_ev,), daemon=True).start()

                if mode == "wifi":
                    import captive_wifi_lab
                    threading.Thread(target=captive_wifi_lab.main, args=(stop_ev,), daemon=True).start()
                elif mode == "ethernet":
                    import captive_lab
                    threading.Thread(target=captive_lab.main, args=(stop_ev,), daemon=True).start()

                self.after(0, lambda: self.lbl_lab_state.config(text=f"RUNNING ({mode})", fg=ACCENT))
                app_log("Mock ACS + Captive Lab started. Power-cycle your Jio STB now! Logs -> logs/", self.log_q)

            threading.Thread(target=_launch, daemon=True).start()

        def _stop_lab(self):
            if self.lab_stop_event:
                self.lab_stop_event.set()
            self.lab_running = False
            app_log("Stopping lab servers...", self.log_q)
            if self.var_auto_reset.get():
                self._reset_adapters_async()
            else:
                self.lbl_lab_state.config(text="STOPPED", fg=MUTED)

        # ---- Tab 2 ADB helpers ----
        def _active_adb_target(self):
            t = self.var_adb_target.get().strip() if hasattr(self, "var_adb_target") else ""
            return t if t and t != "(auto)" else None

        def _sync_adb_target_list(self, devs):
            vals = ["(auto)"] + [ser for ser, _ in devs]
            self.cmb_adb_target["values"] = vals
            cur = self.var_adb_target.get().strip()
            if cur not in vals:
                self.var_adb_target.set(devs[0][0] if len(devs) == 1 else "(auto)")

        def _adb_exec(self, args_list):
            adb = find_adb_binary()
            global_cmds = {"devices", "connect", "disconnect", "version", "start-server", "kill-server", "help"}
            t = self._active_adb_target()
            cmd = [adb, "-s", t] + args_list if (t and args_list and args_list[0] not in global_cmds and args_list[0] != "-s") else [adb] + args_list
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL)
            return res.returncode, (res.stdout + "\n" + res.stderr).strip()

        def _adb_connect(self):
            ip = self.var_stb_ip.get().strip()
            target = ip if ":" in ip else f"{ip}:5555"
            def _work():
                import post_adb_setup
                rc, out = self._adb_exec(["connect", target])
                devs = post_adb_setup.get_connected_devices()
                def _ui():
                    self._append(self.txt_adb, f"[adb connect {target}]\n{out}")
                    self._sync_adb_target_list(devs)
                    if any(s == target for s, _ in devs):
                        self.var_adb_target.set(target)
                self.after(0, _ui)
            threading.Thread(target=_work, daemon=True).start()

        def _adb_lan_scan(self):
            def _work():
                import post_adb_setup
                hits = nm.scan_adb_lan(port=5555, timeout=0.35)
                if hits:
                    first_ip = hits[0].split(":", 1)[0]
                    rc, out = self._adb_exec(["connect", hits[0]])
                    devs = post_adb_setup.get_connected_devices()
                    def _ui():
                        self.var_stb_ip.set(first_ip)
                        self._sync_adb_target_list(devs)
                        self.var_adb_target.set(hits[0])
                        self._append(self.txt_adb, f"[LAN Scan :5555] Found {hits}\n[adb connect {hits[0]}] {out}")
                    self.after(0, _ui)
                else:
                    self.after(0, lambda: self._append(self.txt_adb, "[LAN Scan :5555] No open ADB :5555 hosts found on local LAN/USB-LAN."))
            threading.Thread(target=_work, daemon=True).start()

        def _adb_devices(self):
            def _work():
                import post_adb_setup
                _, out = self._adb_exec(["devices", "-l"])
                devs = post_adb_setup.get_connected_devices()
                def _ui():
                    self._sync_adb_target_list(devs)
                    self._append(self.txt_adb, "[adb devices (USB + LAN)]\n" + out)
                self.after(0, _ui)
            threading.Thread(target=_work, daemon=True).start()

        def _adb_extract_creds(self):
            def _work():
                import dump_credentials
                creds = dump_credentials.extract_credentials_to_file(silent=True, target_serial=self._active_adb_target())
                if creds:
                    msg = f"[+] Saved device_credentials.json -> {CREDS_PATH}\n" + json.dumps(creds, indent=2)
                    self.after(0, lambda: self._append(self.txt_adb, msg))
                    self.after(0, lambda: self._load_creds_to_form(True))
                else:
                    self.after(0, lambda: self._append(self.txt_adb, "[-] No ADB device detected. Connect USB or LAN ADB first."))
            threading.Thread(target=_work, daemon=True).start()

        def _adb_debloat(self):
            def _work(m):
                import dump_credentials
                info = m.detect_device_info()
                m.step_debloat()
                m.step_configure_ntp()
                creds = dump_credentials.extract_credentials_to_file(silent=True, target_serial=m.TARGET_ADB_SERIAL)
                print(f"\n[+] Safe Debloat & OTA Freeze complete on {info.get('model')} ({info.get('serial')}).")
                if creds:
                    print(f"[+] device_credentials.json saved -> {CREDS_PATH}")
                else:
                    print("[-] device_credentials.json NOT extracted (no ADB device visible). Reconnect ADB and retry.")

            self._run_post_adb(_work, "Safe Debloat + Freeze OTAs", on_done=lambda: self._load_creds_to_form(True))

        def _adb_install_apk(self):
            path = filedialog.askopenfilename(title="Select APK", filetypes=[("Android APK", "*.apk")])
            if not path:
                return
            threading.Thread(
                target=lambda: self.after(0, lambda: self._append(self.txt_adb, f"[install {Path(path).name}]\n" + self._adb_exec(["install", "-r", path])[1])),
                daemon=True,
            ).start()

        def _adb_install_bundle(self):
            def _work():
                import io, contextlib, post_adb_setup
                buf = io.StringIO()
                old_stdin = sys.stdin
                try:
                    sys.stdin = io.StringIO("1\n")
                    with contextlib.redirect_stdout(buf):
                        post_adb_setup.step_install_apks()
                finally:
                    sys.stdin = old_stdin
                out = buf.getvalue() or f"[+] Finished installing APKs from {find_apks_dir()}"
                self.after(0, lambda: self._append(self.txt_adb, out))
            threading.Thread(target=_work, daemon=True).start()

        def _adb_apply_dot(self):
            host = self.var_dot_host.get().strip()
            if host.upper() == "OFF":
                self._run_post_adb(lambda m: print("  [+] Private DNS turned OFF:", m.clear_private_dns()), "Private DNS OFF")
                return
            if not host or "." not in host or " " in host or host.replace(".", "").replace("-", "").isdigit():
                self._append(self.txt_adb, "[!] Private DNS requires a valid DoT hostname (letters, dots, dashes - no IPs/spaces), or type OFF.")
                return
            self._run_post_adb(
                lambda m: print(f"  [+] Private DNS set to '{host}' (reboot STB to flush its DNS cache):", m.apply_private_dns(host)),
                f"Private DNS: {host}",
            )

        def _adb_show_dot(self):
            self._run_post_adb(
                lambda m: print(f"[i] Current Private DNS -> mode={m.get_private_dns_status()[0]} specifier={m.get_private_dns_status()[1]}"),
                "Private DNS Status",
            )

        def _adb_pkg_toggle(self, enable: bool):
            pkg = self.var_pkg_name.get().strip()
            sub = ["shell", "pm", "enable", pkg] if enable else ["shell", "pm", "disable-user", "--user", "0", pkg]
            threading.Thread(
                target=lambda: self.after(0, lambda: self._append(self.txt_adb, f"[{pkg}] " + self._adb_exec(sub)[1])),
                daemon=True,
            ).start()

        def _run_post_adb(self, work, label, on_done=None):
            """Run a post_adb_setup callable in a worker thread, mirroring its prints into the log."""
            def _thread():
                import io, contextlib, post_adb_setup
                post_adb_setup.set_adb_target(self._active_adb_target())
                if not post_adb_setup.check_connection():
                    ip = self.var_stb_ip.get().strip()
                    if ip:
                        self._adb_exec(["connect", ip if ":" in ip else f"{ip}:5555"])
                if not post_adb_setup.check_connection():
                    self.after(0, lambda: self._append(self.txt_adb, f"[-] {label}: ADB device not connected (plug USB or connect LAN/Ethernet IP:5555)."))
                    return
                buf = io.StringIO()
                try:
                    with contextlib.redirect_stdout(buf):
                        work(post_adb_setup)
                except Exception as e:
                    buf.write(f"\n[!] Error: {e}\n")
                out = buf.getvalue().strip() or f"[+] {label} complete."
                self.after(0, lambda: self._append(self.txt_adb, f"=== {label} ===\n{out}"))
                if on_done:
                    self.after(150, on_done)
            threading.Thread(target=_thread, daemon=True).start()

        def _adb_grant_all(self):
            self._run_post_adb(lambda m: m.grant_required_permissions(), "Grant All Permissions")

        def _adb_grant_sel(self):
            pkg = self.var_pkg_name.get().strip()
            if not pkg:
                messagebox.showwarning("No Package", "Enter a package name in the Pkg field first.")
                return
            self._run_post_adb(lambda m: m.grant_required_permissions(extra_pkgs=[pkg]), f"Grant Permissions: {pkg}")

        def _selected_launcher_choice(self):
            label = self.var_launcher.get()
            choice = {"Projectivy (recommended)": "1", "Monet": "2", "TV Home": "3", "Keep current": "4"}.get(label, "1")
            return label, choice

        def _adb_apply_launcher(self):
            label, choice = self._selected_launcher_choice()

            def _work(m):
                if choice != "4":
                    ok, msg = m.ensure_launcher_installed(choice)
                    print(msg)
                    if not ok:
                        return
                chosen = m.configure_launcher(choice)
                if choice != "4":
                    m.step_configure_hotkeys(chosen)
                m.step_system_tweaks()

            self._run_post_adb(_work, f"Launcher: {label}")

        def _adb_app_scan(self):
            self._run_post_adb(lambda m: print(m.scan_key_packages_status()), "App Control Scan")

        def _adb_restore_sel(self):
            pkg = self.var_pkg_name.get().strip()
            if not pkg:
                messagebox.showwarning("No Package", "Enter a package name in the Pkg field first.")
                return
            self._run_post_adb(lambda m: print(f"  [*] Restoring {pkg}...", m.restore_package(pkg)), f"Restore: {pkg}")

        def _adb_restore_all(self):
            if not messagebox.askyesno("Restore ALL Frozen", "Restore ALL disabled/uninstalled packages (full unfreeze)?"):
                return
            self._run_post_adb(lambda m: print(f"  [+] Restored {len(m.restore_disabled_packages())} package(s)."), "Restore ALL Frozen")

        def _adb_jiostore_on(self):
            self._run_post_adb(lambda m: print("  [+] JioStore enabled:", m.jiostore_set(True)), "JioStore Enable")

        def _adb_jiostore_off(self):
            self._run_post_adb(lambda m: print("  [+] JioStore frozen:", m.jiostore_set(False)), "JioStore Freeze")

        def _adb_jiostore_guided(self):
            def _prompt_freeze():
                if messagebox.askokcancel(
                    "JioStore Open on TV",
                    "JioStore (com.jio.store) has been launched on your TV.\n\n"
                    "Use your TV remote to install Zee5 / SonyLIV / Hotstar, "
                    "then click OK to immediately freeze JioStore again.",
                ):
                    self._adb_jiostore_off()

            self._run_post_adb(lambda m: m.launch_jiostore_for_install(), "JioStore Guided Launch", on_done=_prompt_freeze)

        def _adb_install_fakegms(self):
            inc_fs = self.var_with_fakestore.get()
            self._run_post_adb(
                lambda m: m.install_fakegms(include_fakestore=inc_fs),
                "FakeGMS (microG GmsCore)" + (" + FakeStore" if inc_fs else ""),
            )

        def _adb_voice_diag(self):
            self._run_post_adb(lambda m: m.diagnose_voice_status(), "Voice & Remote Diagnostics")

        def _adb_voice_repair(self):
            self._run_post_adb(lambda m: m.repair_voice_assistant(), "Voice Assistant Repair")

        def _adb_install_micbridge(self):
            self._run_post_adb(lambda m: m.install_and_enable_micbridge(), "Install & Enable MicBridge")

        def _adb_full_setup(self):
            label, choice = self._selected_launcher_choice()
            inc_gms = self.var_with_fakegms.get()
            inc_fs = self.var_with_fakestore.get()
            self._run_post_adb(
                lambda m: m.full_one_click_setup(
                    launcher_choice=choice,
                    include_fakegms=inc_gms,
                    include_fakestore=inc_fs,
                ),
                f"1-Click Full Setup ({label})" + (" + FakeGMS" if inc_gms else ""),
                on_done=lambda: self._load_creds_to_form(True),
            )

        def _adb_revert_stock(self):
            if not messagebox.askyesno(
                "Revert Stock Jio",
                "Restore stock Jio launcher, TR-069, OTA updaters, and bloatware services?",
            ):
                return
            self._run_post_adb(lambda m: m.step_revert_stock(), "Revert Stock Jio")

        # ---- Tab 3 ACS Query & Proxy ----
        def _load_creds_to_form(self, silent: bool = False):
            if not CREDS_PATH.is_file():
                if not silent:
                    messagebox.showinfo("No Credentials File", f"{CREDS_PATH} not found yet. Unlock or Connect ADB and click Extract.")
                return
            try:
                c = json.loads(CREDS_PATH.read_text(encoding="utf-8"))
                self.var_q_serial.set(c.get("serial_number", ""))
                self.var_q_acs.set(c.get("ro_acsdata", default_acsdata()))
                self.var_q_model.set(c.get("model", "JMSC200A"))
                self.var_q_mfg.set(c.get("vendor", "SDMC"))
                self.var_q_sw.set(c.get("software_version", ""))
                if not silent:
                    self._append(self.txt_acs, f"[+] Loaded {CREDS_PATH}")
            except Exception as e:
                if not silent:
                    self._append(self.txt_acs, f"[-] Error reading {CREDS_PATH}: {e}")

        def _query_acs_async(self):
            serial = self.var_q_serial.get().strip()
            acsdata = self.var_q_acs.get().strip() or default_acsdata()
            pc = self.var_q_model.get().strip()
            mfg = self.var_q_mfg.get().strip()
            sw = self.var_q_sw.get().strip()
            if not serial or not sw:
                messagebox.showwarning("Missing Fields", "Enter Serial Number and SoftwareVersion (or Extract device_credentials.json).")
                return

            def _work():
                import requests, urllib3
                from requests.auth import HTTPDigestAuth
                import dump_credentials
                urllib3.disable_warnings()
                sk = dump_credentials.resolve_secret_key(pc, mfg)
                pw = dump_credentials.derive_cpe_password(acsdata, sk)
                self.after(0, lambda: self._append(self.txt_acs, f"[*] Passive Inform -> {acs_ip()}:8443 | {pc} ({mfg}) | {sw}"))

                def wrap(cid, inner):
                    return (
                        '<?xml version="1.0" ?>'
                        '<soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/" '
                        'xmlns:soap-enc="http://schemas.xmlsoap.org/soap/encoding/" '
                        'xmlns:xsd="http://www.w3.org/2001/XMLSchema" '
                        'xmlns:cwmp="urn:dslforum-org:cwmp-1-0" '
                        'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
                        f'<soap-env:Header><cwmp:ID soap-env:mustUnderstand="1">{cid}</cwmp:ID></soap-env:Header>'
                        f'<soap-env:Body>{inner}</soap-env:Body></soap-env:Envelope>'
                    )

                headers = {
                    "Host": acs_host_port(),
                    "User-Agent": f"Dalvik/2.1.0 (Linux; U; Android 11; {pc} Build/{sw.split('-')[-1]})",
                    "Content-Type": "text/xml; charset=UTF-8",
                    "Connection": "Keep-Alive",
                    "Accept-Encoding": "gzip",
                }
                inform = wrap(
                    "0",
                    f'<cwmp:Inform><DeviceId><Manufacturer>{mfg}</Manufacturer><OUI>000000</OUI><ProductClass>{pc}</ProductClass><SerialNumber>{serial}</SerialNumber></DeviceId>'
                    '<Event soap-enc:arrayType="cwmp:EventStruct[1]"><EventStruct><EventCode>1 BOOT</EventCode><CommandKey /></EventStruct></Event>'
                    '<MaxEnvelopes>1</MaxEnvelopes><CurrentTime>2026-12-15T18:30:00+05:30</CurrentTime><RetryCount>0</RetryCount>'
                    '<ParameterList soap-enc:arrayType="cwmp:ParameterValueStruct[4]">'
                    '<ParameterValueStruct><Name>Device.DeviceInfo.HardwareVersion</Name><Value xsi:type="xsd:string">amlogic</Value></ParameterValueStruct>'
                    f'<ParameterValueStruct><Name>Device.DeviceInfo.SoftwareVersion</Name><Value xsi:type="xsd:string">{sw}</Value></ParameterValueStruct>'
                    '<ParameterValueStruct><Name>Device.DeviceInfo.ProvisioningCode</Name><Value xsi:type="xsd:string">30</Value></ParameterValueStruct>'
                    '<ParameterValueStruct><Name>Device.JioSTB.FOTA.FOTAStatus</Name><Value xsi:type="xsd:string">0 No download</Value></ParameterValueStruct>'
                    '</ParameterList></cwmp:Inform>',
                )
                s = requests.Session()
                s.verify = False
                s.auth = HTTPDigestAuth(serial, pw)
                try:
                    r = s.post(acs_url_ip(), data=inform.encode(), headers=headers, timeout=12)
                    if r.status_code != 200:
                        self.after(0, lambda: self._append(self.txt_acs, f"[-] HTTP {r.status_code}"))
                        return
                    nxt = ""
                    for _ in range(8):
                        r2 = s.post(acs_url_ip(), data=nxt.encode(), headers=headers, timeout=12)
                        if r2.status_code == 204:
                            self.after(0, lambda: self._append(self.txt_acs, "[+] Session closed (204 No Content)."))
                            break
                        if r2.status_code != 200:
                            self.after(0, lambda st=r2.status_code: self._append(self.txt_acs, f"[!] HTTP {st}"))
                            break
                        t = r2.text
                        cid = (re.search(r"<cwmp:ID[^>]*>([^<]+)</cwmp:ID>", t) or [None, "1"])[1]
                        if "<cwmp:Download" in t:
                            urls = re.findall(r"<URL>([^<]+)</URL>", t)
                            self.after(0, lambda u=urls: self._append(self.txt_acs, f"[HIT DOWNLOAD URL]: {u}"))
                            break
                        elif "<cwmp:SetParameterValues" in t:
                            self.after(0, lambda: self._append(self.txt_acs, "  <- SetParameterValues"))
                            nxt = wrap(cid, "<cwmp:SetParameterValuesResponse><Status>0</Status></cwmp:SetParameterValuesResponse>")
                        elif "<cwmp:SetParameterAttributes" in t:
                            nxt = wrap(cid, "<cwmp:SetParameterAttributesResponse/>")
                        elif "<cwmp:GetParameterAttributes" in t:
                            names = re.findall(r"<string>([^<]+)</string>", t)
                            structs = "".join(f'<ParameterAttributeStruct><Name>{n}</Name><Notification>0</Notification><AccessList soap-enc:arrayType="xsd:string[0]"/></ParameterAttributeStruct>' for n in names)
                            nxt = wrap(cid, f'<cwmp:GetParameterAttributesResponse><ParameterList soap-enc:arrayType="cwmp:ParameterAttributeStruct[{len(names)}]">{structs}</ParameterList></cwmp:GetParameterAttributesResponse>')
                        elif "<cwmp:GetParameterValues" in t:
                            self.after(0, lambda: self._append(self.txt_acs, "  <- GetParameterValues"))
                            nxt = wrap(cid, '<cwmp:GetParameterValuesResponse><ParameterList soap-enc:arrayType="cwmp:ParameterValueStruct[0]"/></cwmp:GetParameterValuesResponse>')
                        else:
                            self.after(0, lambda tx=t[:200]: self._append(self.txt_acs, f"  <- {tx}"))
                            break
                except Exception as e:
                    self.after(0, lambda ex=e: self._append(self.txt_acs, f"[-] Error: {ex}"))
            threading.Thread(target=_work, daemon=True).start()

        def _toggle_proxy(self):
            if self.proxy_srv is not None:
                try:
                    self.proxy_srv.shutdown()
                    self.proxy_srv.server_close()
                except Exception:
                    pass
                self.proxy_srv = None
                self._append(self.txt_acs, "[*] Proxy stopped.")
                return
            import proxy_server
            logger = proxy_server.ProxyLogger(str(LOGS_DIR / "proxy_traffic.log"), str(LOGS_DIR / "download_urls.txt"))
            proxy_server.ProxyHandler.proxy_logger = logger
            srv = proxy_server.ThreadingProxyServer(("0.0.0.0", 8888), proxy_server.ProxyHandler)
            self.proxy_srv = srv
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            self._append(self.txt_acs, f"[+] HTTP/HTTPS Proxy listening on 0.0.0.0:8888 -> logs/proxy_traffic.log & download_urls.txt")

        def _parse_pcap_dialog(self):
            path = filedialog.askopenfilename(title="Select .pcapng", filetypes=[("PCAPNG", "*.pcapng *.pcap")])
            if not path:
                return
            def _work():
                import parse_pcap, io, contextlib
                out_txt = str(LOGS_DIR / "packet_report.txt")
                buf = io.StringIO()
                old_argv = sys.argv
                try:
                    sys.argv = ["parse_pcap.py", path, out_txt]
                    with contextlib.redirect_stdout(buf):
                        parse_pcap.main()
                finally:
                    sys.argv = old_argv
                self.after(0, lambda: self._append(self.txt_acs, buf.getvalue() or f"[+] Parsed -> {out_txt}"))
            threading.Thread(target=_work, daemon=True).start()

        def _run_doctor_async(self):
            def _work():
                import doctor_lab, io, contextlib
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    certs_ok = doctor_lab.check_certs()
                    doctor_lab.check_ports_and_services()
                    sim_ok = doctor_lab.run_simulate(8443)
                txt = buf.getvalue() + f"\nResult: certs={certs_ok}, sim={sim_ok}"
                self.after(0, lambda: self._append(self.txt_net, txt))
            threading.Thread(target=_work, daemon=True).start()

        def _on_close(self):
            try:
                with open(APP_LOG_PATH, "a", encoding="utf-8") as _f:
                    _f.write(f"[{datetime.datetime.now().strftime('%H:%M:%S')}] window close requested (WM_DELETE_WINDOW)\n")
            except Exception:
                pass
            if self.lab_running and self.var_auto_reset.get():
                if self.lab_stop_event:
                    self.lab_stop_event.set()
                try:
                    nm.reset_all_adapters(self.configured_adapters or None)
                except Exception:
                    pass
            if self.proxy_srv is not None:
                try:
                    self.proxy_srv.shutdown()
                    self.proxy_srv.server_close()
                except Exception:
                    pass
            self.destroy()

    class _GuiStream:
        def __init__(self, log_q: queue.Queue):
            self.log_q = log_q
            self._buf = ""

        def write(self, data: str):
            if not data:
                return
            self._buf += data
            while "\n" in self._buf:
                line, self._buf = self._buf.split("\n", 1)
                if line.strip():
                    app_log(line, self.log_q)

        def flush(self):
            if self._buf.strip():
                app_log(self._buf.strip(), self.log_q)
                self._buf = ""

    app = JioStbSuiteApp()
    try:
        with open(APP_LOG_PATH, "a", encoding="utf-8") as _f:
            _f.write(f"[{datetime.datetime.now().strftime('%H:%M:%S')}] GUI constructed, entering mainloop\n")
    except Exception:
        pass
    old_out, old_err = sys.stdout, sys.stderr
    gui_stream = _GuiStream(app.log_q)
    sys.stdout = gui_stream
    sys.stderr = gui_stream
    try:
        app.mainloop()
    finally:
        sys.stdout = old_out
        sys.stderr = old_err


def main():
    # Early launch trace: proves the binary started even if the GUI never appears.
    try:
        with open(APP_LOG_PATH, "a", encoding="utf-8") as _f:
            _f.write(
                f"[{datetime.datetime.now().strftime('%H:%M:%S')}] exe launched "
                f"pid={os.getpid()} admin={nm.is_admin()} argv={sys.argv[1:]}\n"
            )
    except Exception:
        pass
    ap = argparse.ArgumentParser(description="Jio STB Toolkit Pro")
    ap.add_argument(
        "--cli",
        dest="cmd",
        choices=["doctor", "reset-adapters", "extract-creds", "mock-acs", "parse-pcap", "post-adb"],
        help="Run headless CLI subcommand",
    )
    ap.add_argument("extra", nargs="*", help="Extra arguments for CLI subcommand")
    args, unknown = ap.parse_known_args()
    if args.cmd:
        args.extra = (args.extra or []) + (unknown or [])
        sys.exit(run_cli(args))
    if unknown:
        ap.error(f"unrecognized arguments: {' '.join(unknown)}")
    try:
        launch_gui()
    except SystemExit:
        raise
    except BaseException:
        import traceback

        tb = traceback.format_exc()
        _write_crash_log("launch_gui crashed", tb)
        try:
            from tkinter import messagebox as _mb

            _mb.showerror("Jio STB Toolkit Pro - startup error", tb[-1500:])
        except Exception:
            pass
        sys.exit(1)


if __name__ == "__main__":
    main()
