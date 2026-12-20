"""
Dump Jio STB TR-069 Credentials via ADB
Extracts device Serial Number and ro.acsdata, derives the CPE Digest password,
and writes device_credentials.json for standalone PC-to-ACS querying.

Supports all 3 hardware vendors (SDMC, Bluebank, Skyworth) using their
proprietary manufacturer secret keys (sk).
"""

import subprocess
import hashlib
import base64
import json
import os
import sys

# Vendor / per-model secret keys are resolved at runtime from the XOR-obfuscated
# secret_store (never present as readable strings in the compiled binary).
from secret_store import manufacturer_keys, model_secret_keys, default_mstb_key, default_acsdata

MANUFACTURER_KEYS = manufacturer_keys()
MODEL_SECRET_KEYS = model_secret_keys()
DEFAULT_MSTB_KEY = default_mstb_key()

from runtime_paths import APP_DIR, CREDS_PATH, find_adb_binary
def get_adb_binary():
    return find_adb_binary()

ADB_BIN = get_adb_binary()

def run_adb(cmd, target_serial=None):
    try:
        base = [ADB_BIN, "-s", target_serial] if target_serial else [ADB_BIN]
        res = subprocess.run(base + ["shell", cmd], capture_output=True, text=True, timeout=8, stdin=subprocess.DEVNULL)
        return res.stdout.strip()
    except Exception as e:
        return ""

def detect_vendor(model, device, manufacturer):
    combined = f"{model} {device} {manufacturer}".upper()
    if "BLUEBANK" in combined:
        return "Bluebank"
    if "SKYWORTH" in combined:
        return "Skyworth"
    if "SDMC" in combined:
        return "SDMC"
    if any(k in combined for k in ["JHSD", "JMSD"]):
        return "SDMC"
    elif any(k in combined for k in ["JHSC", "JMSC"]):
        return "Skyworth"
    elif any(k in combined for k in ["JHSB", "JMSB"]):
        return "Bluebank"
    return "SDMC"

def resolve_secret_key(model, vendor):
    m_up = (model or "").strip().upper()
    if m_up in MODEL_SECRET_KEYS:
        return MODEL_SECRET_KEYS[m_up]
    for key_model, sk in MODEL_SECRET_KEYS.items():
        if key_model in m_up:
            return sk
    return MANUFACTURER_KEYS.get(vendor, MANUFACTURER_KEYS["SDMC"])

def derive_cpe_password(acsdata, secret_key):
    combined = (acsdata + secret_key).encode("utf-8")
    sha_hash = hashlib.sha256(combined).digest()
    return base64.b64encode(sha_hash[:16]).decode("utf-8").strip()

def extract_credentials_to_file(silent=False, target_serial=None):
    global ADB_BIN
    ADB_BIN = get_adb_binary()
    devs = subprocess.run([ADB_BIN, "devices"], capture_output=True, text=True, stdin=subprocess.DEVNULL).stdout
    if "device\n" not in devs and "\tdevice" not in devs:
        return None
    serial = run_adb("getprop ro.serialno", target_serial=target_serial)
    if not serial:
        base = [ADB_BIN, "-s", target_serial] if target_serial else [ADB_BIN]
        serial = subprocess.run(base + ["get-serialno"], capture_output=True, text=True, stdin=subprocess.DEVNULL).stdout.strip()
    model = run_adb("getprop ro.product.model", target_serial=target_serial)
    device = run_adb("getprop ro.product.device", target_serial=target_serial)
    manufacturer = run_adb("getprop ro.product.manufacturer", target_serial=target_serial)
    sw_version = run_adb("getprop ro.build.display.id", target_serial=target_serial)
    acsdata = run_adb("getprop ro.acsdata", target_serial=target_serial) or default_acsdata()
    vendor = detect_vendor(model, device, manufacturer)
    secret_key = resolve_secret_key(model, vendor)
    cpe_password = derive_cpe_password(acsdata, secret_key)
    all_passwords = {v: derive_cpe_password(acsdata, k) for v, k in MANUFACTURER_KEYS.items()}
    for m_name, m_sk in MODEL_SECRET_KEYS.items():
        all_passwords[m_name] = derive_cpe_password(acsdata, m_sk)
    all_passwords["MSTB_Default"] = derive_cpe_password(acsdata, DEFAULT_MSTB_KEY)
    creds = {
        "serial_number": serial,
        "ro_acsdata": acsdata,
        "vendor": vendor,
        "secret_key": secret_key,
        "cpe_password": cpe_password,
        "all_vendor_passwords": all_passwords,
        "model": model,
        "device": device,
        "manufacturer": manufacturer,
        "software_version": sw_version,
    }
    out_file = str(CREDS_PATH)
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(creds, f, indent=2)
    return creds


def main():
    global ADB_BIN
    ADB_BIN = get_adb_binary()
    print("=" * 60)
    print("  Jio STB Device Credentials Extractor")
    print(f"  Using ADB: {ADB_BIN}")
    print("=" * 60)

    # Check adb devices
    try:
        devs = subprocess.run([ADB_BIN, "devices"], capture_output=True, text=True, stdin=subprocess.DEVNULL).stdout
        print(devs)
        if "device\n" not in devs and "\tdevice" not in devs:
            print("[-] No active ADB device found. Ensure STB is connected via ADB:")
            print("    adb connect <STB_IP>:5555")
            input("\nPress Enter to exit...")
            sys.exit(1)
    except Exception as e:
        print(f"[-] ADB error: {e}")
        input("\nPress Enter to exit...")
        sys.exit(1)

    serial = run_adb("getprop ro.serialno")
    if not serial:
        serial = subprocess.run([ADB_BIN, "get-serialno"], capture_output=True, text=True, stdin=subprocess.DEVNULL).stdout.strip()

    model = run_adb("getprop ro.product.model")
    device = run_adb("getprop ro.product.device")
    manufacturer = run_adb("getprop ro.product.manufacturer")
    sw_version = run_adb("getprop ro.build.display.id")
    acsdata = run_adb("getprop ro.acsdata")

    vendor = detect_vendor(model, device, manufacturer)
    secret_key = resolve_secret_key(model, vendor)

    print(f"[+] Device Serial:   {serial}")
    print(f"[+] Product Model:   {model} ({device})")
    print(f"[+] Manufacturer:    {manufacturer} -> Detected: {vendor}")
    print(f"[+] Current Version: {sw_version}")
    print(f"[+] ro.acsdata:      {acsdata}")
    print(f"[+] Secret Key (sk): {secret_key}")

    if not acsdata:
        print("[!] ro.acsdata is empty via getprop. Using default prepassword.")
        acsdata = default_acsdata()

    cpe_password = derive_cpe_password(acsdata, secret_key)
    print(f"[+] Derived CPE PW:  {cpe_password}")

    # Compute passwords for all vendor & per-model keys for reference
    all_passwords = {v: derive_cpe_password(acsdata, k) for v, k in MANUFACTURER_KEYS.items()}
    for m_name, m_sk in MODEL_SECRET_KEYS.items():
        all_passwords[m_name] = derive_cpe_password(acsdata, m_sk)
    all_passwords["MSTB_Default"] = derive_cpe_password(acsdata, DEFAULT_MSTB_KEY)

    creds = {
        "serial_number": serial,
        "ro_acsdata": acsdata,
        "vendor": vendor,
        "secret_key": secret_key,
        "cpe_password": cpe_password,
        "all_vendor_passwords": all_passwords,
        "model": model,
        "device": device,
        "manufacturer": manufacturer,
        "software_version": sw_version
    }

    out_file = str(CREDS_PATH)
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(creds, f, indent=2)

    print(f"\n[+] Credentials saved to: {out_file}")
    print("[+] Standalone PC tool (query_acs_direct.py) will now use this device's profile!")
    print("=" * 60)

if __name__ == "__main__":
    main()
