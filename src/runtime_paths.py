import os
import sys
import shutil
import platform
from pathlib import Path


def get_app_dir() -> Path:
    """Return the writable directory next to the running binary or script."""
    if getattr(sys, "frozen", False) or "__compiled__" in globals():
        # In Nuitka --onefile, sys.argv[0] or sys.executable points to the outer binary;
        # avoid returning a temporary MEI/onefile extraction directory.
        cand_exe = Path(sys.executable).resolve()
        cand_arg = Path(os.path.abspath(sys.argv[0])).resolve() if sys.argv else cand_exe
        temp_markers = ("_mei", "onefile_", "\\temp\\", "/tmp/")
        for cand in (cand_arg, cand_exe):
            s = str(cand).lower()
            if cand.exists() and not any(m in s for m in temp_markers):
                return cand.parent
        return cand_arg.parent
    return Path(__file__).resolve().parent


def get_resource_dir() -> Path:
    """Return directory containing bundled read-only resources."""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS)
    return Path(__file__).resolve().parent


APP_DIR: Path = get_app_dir()
RES_DIR: Path = get_resource_dir()
LOGS_DIR: Path = APP_DIR / "logs"
CAPTURES_DIR: Path = APP_DIR / "captures"
CREDS_PATH: Path = APP_DIR / "device_credentials.json"
APKS_DIR: Path = APP_DIR / "apks"


def ensure_runtime_dirs() -> None:
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    CAPTURES_DIR.mkdir(parents=True, exist_ok=True)


def ensure_embedded_apks() -> None:
    """One-time copy of embedded apks/ next to the executable when built with -EmbedApks."""
    try:
        src = RES_DIR / "apks"
        dst = APP_DIR / "apks"
        if dst.exists() or not src.is_dir():
            return
        if not any(src.glob("*.apk")):
            return
        shutil.copytree(src, dst)
    except Exception:
        pass


def find_apks_dir() -> Path:
    """Locate bundled utility APKs directory (next to exe, embedded, or staged_tools)."""
    ensure_embedded_apks()
    candidates = [
        APP_DIR / "apks",
        RES_DIR / "apks",
        APP_DIR.parent / "apks",
        APP_DIR.parent / "staged_tools" / "apks",
        APP_DIR.parent.parent / "staged_tools" / "apks",
    ]
    for cand in candidates:
        if cand.is_dir() and any(cand.glob("*.apk")):
            return cand
    return APKS_DIR


def get_writable_apks_dir() -> Path:
    """Return a writable directory for caching/downloading APKs (prefers APP_DIR/apks)."""
    for cand in (APP_DIR / "apks", APP_DIR.parent.parent / "staged_tools" / "apks"):
        try:
            cand.mkdir(parents=True, exist_ok=True)
            probe = cand / ".write_test"
            probe.write_text("ok", encoding="utf-8")
            probe.unlink()
            return cand
        except OSError:
            continue
    return APKS_DIR


def ensure_embedded_platform_tools() -> None:
    """One-time copy of the embedded platform-tools next to the executable.

    The onefile payload extracts to a fresh temp dir on every launch, which
    would give adb.exe a different path each time (bad for Windows Firewall
    rules and path-based allow-listing). Copying the embedded copy into
    APP_DIR/platform-tools once gives it a stable path. No-op when running
    from source, when the folder already exists, or when the target dir is
    read-only (the in-payload copy is then used directly).
    """
    try:
        src = RES_DIR / "platform-tools"
        dst = APP_DIR / "platform-tools"
        if dst.exists() or not src.is_dir():
            return
        adb_name = "adb.exe" if platform.system().lower().startswith("win") else "adb"
        if not (src / adb_name).is_file():
            return
        shutil.copytree(src, dst)
    except Exception:
        pass  # read-only exe dir etc. - fall back to the in-payload copy


def find_adb_binary() -> str:
    """Locate official Google platform-tools adb binary across Windows/Linux/macOS."""
    ensure_embedded_platform_tools()
    sys_low = platform.system().lower()
    is_win = sys_low.startswith("win")
    plat_dir = "windows" if is_win else ("darwin" if "darwin" in sys_low else "linux")
    exe_name = "adb.exe" if is_win else "adb"
    candidates = [
        APP_DIR / "platform-tools" / exe_name,
        APP_DIR / "bin" / exe_name,
        RES_DIR / "platform-tools" / exe_name,
        RES_DIR / "bin" / exe_name,
        APP_DIR.parent / "platform-tools" / exe_name,
        APP_DIR.parent / "staged_tools" / plat_dir / "platform-tools" / exe_name,
    ]
    for cand in candidates:
        if cand.is_file():
            if not is_win:
                try:
                    os.chmod(cand, 0o755)
                except OSError:
                    pass
            return str(cand)
    found = shutil.which("adb")
    return found if found else exe_name


def _checksum_scrambled() -> bytes:
    return (
        b"/\xc7\xc6\x80g\xb9\xc7X\x8co\x83I\x90\xf7\xffZ"
        b"\x10\x17\xf6\x1e(\x85Z\x1d\r\x06\xc1M\tY&\xfdS}"
    )


def _checksum_mask() -> bytes:
    return (
        b"Z]TOFypkbe\x1c\x17\x0e\x0183*-"
        b"$\xdf\xd6\xc9\xc0\xfb\xf2\xf5\xec\xe7\x9e\x91\x88\x83\xba\xbd"
    )


def derive_vault_material() -> bytes:
    """Internal: material for the resource-vault checksum, not a secret store."""
    import hashlib

    scrambled = _checksum_scrambled()
    mask = _checksum_mask()
    combined = bytes(c ^ m for c, m in zip(scrambled, mask))
    return hashlib.sha256(combined).digest()
