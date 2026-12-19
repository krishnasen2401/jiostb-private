#!/usr/bin/env bash
set -euo pipefail

# Native macOS build script (must run on Apple macOS 13+ with Xcode Command Line Tools + Python 3.12 + python-tk)
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(dirname "$SCRIPT_DIR")"
OUT_DIR="$ROOT_DIR/dist/macos"
mkdir -p "$OUT_DIR"

python3.12 -m venv "$ROOT_DIR/.venv_macos"
source "$ROOT_DIR/.venv_macos/bin/activate"
pip install --upgrade pip nuitka ordered-set zstandard pycryptodome requests urllib3

cd "$ROOT_DIR/src"
python -m nuitka \
  --onefile \
  --lto=yes \
  --assume-yes-for-downloads \
  --enable-plugin=tk-inter \
  --python-flag=no_docstrings \
  --python-flag=no_asserts \
  --include-module=mock_acs \
  --include-module=captive_lab \
  --include-module=captive_wifi_lab \
  --include-module=fota_captive_lab \
  --include-module=fota_monitor_acs \
  --include-module=dump_credentials \
  --include-module=post_adb_setup \
  --include-module=query_acs_direct \
  --include-module=doctor_lab \
  --include-module=proxy_server \
  --include-module=parse_pcap \
  --include-module=cert_vault \
  --include-module=network_manager \
  --include-module=runtime_paths \
  --output-dir="$OUT_DIR" \
  --output-filename=JioSTB-Toolkit \
  jiostb_suite.py

cp -R "$ROOT_DIR/staged_tools/darwin/platform-tools" "$OUT_DIR/platform-tools"
chmod +x "$OUT_DIR/JioSTB-Toolkit" "$OUT_DIR/platform-tools/adb"
echo "[+] macOS binary + Google platform-tools ready in $OUT_DIR"
