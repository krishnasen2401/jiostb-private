"""
Standalone Jio ACS Query Tool
Allows checking Jio TR-069 ACS for firmware updates and RPC commands
completely from the PC without requiring the physical STB.

CPE Credentials derived via reverse engineering of libtr069client & TR069ClientService:
- Username: Device Serial Number (from `getprop ro.serialno`)
- Prepassword: Device ro.acsdata (from `getprop ro.acsdata`)
- Native Secret Key (libcpe sk): resolved at runtime from secret_store
- Derived Password: Base64(SHA256(prepassword + secret_key)[:16])

Run EXTRACT_CREDENTIALS.bat once while connected via ADB to generate device_credentials.json!
"""

import os
import json
import re
import sys
import hashlib
import base64
import requests
from requests.auth import HTTPDigestAuth
import urllib3
urllib3.disable_warnings()

from secret_store import (
    manufacturer_keys,
    model_secret_keys,
    default_mstb_key,
    acs_url_ip,
    acs_host_port,
    default_acsdata,
    acs_ip,
)

_MFG_KEYS = manufacturer_keys()
MANUFACTURER_KEYS = {
    "1": ("SDMC", _MFG_KEYS["SDMC"]),
    "2": ("Bluebank", _MFG_KEYS["Bluebank"]),
    "3": ("Skyworth", _MFG_KEYS["Skyworth"]),
}

MODEL_SECRET_KEYS = model_secret_keys()
DEFAULT_MSTB_KEY = default_mstb_key()

REAL_ACS_URL = acs_url_ip()
REAL_ACS_HOST = acs_host_port()
SERIAL_NUMBER = None
CPE_PASSWORD = None
RO_ACSDATA = None
ALL_PASSWORDS = {}
PRODUCT_CLASS = "JHSD200"
DEFAULT_SW_VERSION = "STB-JHSD200-11.3.46"

def derive_cpe_password(acsdata, secret_key):
    combined = (acsdata + secret_key).encode("utf-8")
    return base64.b64encode(hashlib.sha256(combined).digest()[:16]).decode("utf-8").strip()

# Check for local device credentials file
from runtime_paths import CREDS_PATH
creds_path = str(CREDS_PATH)
if os.path.exists(creds_path):
    try:
        with open(creds_path, "r", encoding="utf-8") as f:
            creds = json.load(f)
            SERIAL_NUMBER = creds.get("serial_number")
            CPE_PASSWORD = creds.get("cpe_password")
            RO_ACSDATA = creds.get("ro_acsdata")
            ALL_PASSWORDS = creds.get("all_vendor_passwords") or {}
            PRODUCT_CLASS = creds.get("model", PRODUCT_CLASS)
            DEFAULT_SW_VERSION = creds.get("software_version", DEFAULT_SW_VERSION)
            vendor = creds.get("vendor", "Bluebank")
            print(f"[i] Loaded credentials from device_credentials.json for {SERIAL_NUMBER} ({PRODUCT_CLASS} / {vendor})")
    except Exception as e:
        print(f"[!] Warning reading device_credentials.json: {e}")

if not SERIAL_NUMBER or not CPE_PASSWORD:
    print("=" * 60)
    print("  NO SAVED DEVICE CREDENTIALS FOUND (device_credentials.json)")
    print("  You can generate it automatically by connecting your STB via ADB")
    print("  and running: EXTRACT_CREDENTIALS.bat")
    print("=" * 60)
    s_input = input("Enter your STB Serial Number (or press Enter to exit): ").strip()
    if not s_input:
        sys.exit(0)
    acs_input = input(f"Enter ro.acsdata (press Enter for default '{default_acsdata()}'): ").strip()
    if not acs_input:
        acs_input = default_acsdata()
    
    print("\nSelect Hardware / Model Key:")
    print(f"  1) SDMC     (JHSD200 / JHSC200 Franklin) [sk: {_MFG_KEYS['SDMC']}]")
    print(f"  2) Bluebank (JHSD200 / JHSB200)          [sk: {_MFG_KEYS['Bluebank']}]")
    print(f"  3) Skyworth (JHSC200 Legacy)             [sk: {_MFG_KEYS['Skyworth']}]")
    print(f"  4) JMSD200A (MSTB / AirFiber)            [sk: {MODEL_SECRET_KEYS['JMSD200A']}]")
    print(f"  5) JMSC200A (MSTB)                       [sk: {MODEL_SECRET_KEYS['JMSC200A']}]")
    print(f"  6) JMSB200A (MSTB)                       [sk: {MODEL_SECRET_KEYS['JMSB200A']}]")
    choice = input("Choice [1-6, default: 1]: ").strip()
    extra_choices = {
        "4": ("JMSD200A", MODEL_SECRET_KEYS["JMSD200A"]),
        "5": ("JMSC200A", MODEL_SECRET_KEYS["JMSC200A"]),
        "6": ("JMSB200A", MODEL_SECRET_KEYS["JMSB200A"]),
    }
    if choice in extra_choices:
        vendor_name, sk = extra_choices[choice]
        PRODUCT_CLASS = vendor_name
    else:
        vendor_name, sk = MANUFACTURER_KEYS.get(choice, MANUFACTURER_KEYS["1"])

    SERIAL_NUMBER = s_input
    RO_ACSDATA = acs_input
    CPE_PASSWORD = derive_cpe_password(acs_input, sk)
    ALL_PASSWORDS = {v: derive_cpe_password(acs_input, k) for _, (v, k) in MANUFACTURER_KEYS.items()}
    for m_name, m_sk in MODEL_SECRET_KEYS.items():
        ALL_PASSWORDS[m_name] = derive_cpe_password(acs_input, m_sk)
    print(f"[+] Using {vendor_name} key: {sk}")
    print(f"[+] Computed CPE Digest Password: {CPE_PASSWORD}")

SW_VERSION = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_SW_VERSION
SESSION_ID = "pc_tr069_session_01"

def wrap_soap(cwmp_id, body_inner):
    return f"""<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:soap-enc="http://schemas.xmlsoap.org/soap/encoding/" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:cwmp="urn:dslforum-org:cwmp-1-0">
  <soapenv:Header>
    <cwmp:ID soapenv:mustUnderstand="1">{cwmp_id}</cwmp:ID>
  </soapenv:Header>
  <soapenv:Body>{body_inner}</soapenv:Body>
</soapenv:Envelope>"""

INFORM_XML = wrap_soap(SESSION_ID, f"""
    <cwmp:Inform>
      <DeviceId>
        <Manufacturer>Reliance Jio</Manufacturer>
        <OUI>000000</OUI>
        <ProductClass>{PRODUCT_CLASS}</ProductClass>
        <SerialNumber>{SERIAL_NUMBER}</SerialNumber>
      </DeviceId>
      <Event soap-enc:arrayType="cwmp:EventStruct[1]">
        <EventStruct>
          <EventCode>1 BOOT</EventCode>
          <CommandKey></CommandKey>
        </EventStruct>
      </Event>
      <MaxEnvelopes>1</MaxEnvelopes>
      <CurrentTime>2026-12-04T22:20:00+05:30</CurrentTime>
      <RetryCount>0</RetryCount>
      <ParameterList soap-enc:arrayType="cwmp:ParameterValueStruct[4]">
        <ParameterValueStruct>
          <Name>Device.DeviceInfo.HardwareVersion</Name>
          <Value xsi:type="xsd:string">amlogic</Value>
        </ParameterValueStruct>
        <ParameterValueStruct>
          <Name>Device.DeviceInfo.SoftwareVersion</Name>
          <Value xsi:type="xsd:string">{SW_VERSION}</Value>
        </ParameterValueStruct>
        <ParameterValueStruct>
          <Name>Device.DeviceInfo.ProvisioningCode</Name>
          <Value xsi:type="xsd:string">{SW_VERSION}</Value>
        </ParameterValueStruct>
        <ParameterValueStruct>
          <Name>Device.ManagementServer.ConnectionRequestURL</Name>
          <Value xsi:type="xsd:string">http://192.168.50.2:7547/tr069</Value>
        </ParameterValueStruct>
      </ParameterList>
    </cwmp:Inform>""")

def main():
    print("=" * 60)
    print("  Jio STB Standalone ACS Query (TR-069 CWMP)")
    print(f"  Target:   {REAL_ACS_URL}")
    print(f"  Serial:   {SERIAL_NUMBER}")
    print(f"  Model:    {PRODUCT_CLASS} | Reported SW: {SW_VERSION}")
    print("=" * 60)

    headers = {
        "Host": REAL_ACS_HOST,
        "User-Agent": "TR069-Client",
        "SOAPAction": "",
        "Content-Type": "text/xml; charset=utf-8",
        "Connection": "keep-alive"
    }

    raw_candidates = []
    if RO_ACSDATA:
        m_up = (PRODUCT_CLASS or "").strip().upper()
        if m_up in MODEL_SECRET_KEYS:
            raw_candidates.append(derive_cpe_password(RO_ACSDATA, MODEL_SECRET_KEYS[m_up]))
    raw_candidates.append(CPE_PASSWORD)
    raw_candidates.extend(ALL_PASSWORDS.values())
    if RO_ACSDATA:
        for _, sk in MANUFACTURER_KEYS.values():
            raw_candidates.append(derive_cpe_password(RO_ACSDATA, sk))
        for sk in MODEL_SECRET_KEYS.values():
            raw_candidates.append(derive_cpe_password(RO_ACSDATA, sk))
        raw_candidates.append(derive_cpe_password(RO_ACSDATA, DEFAULT_MSTB_KEY))
    pw_candidates = list(dict.fromkeys(p for p in raw_candidates if p))

    try:
        session = None
        resp = None
        for idx, pw in enumerate(pw_candidates):
            s = requests.Session()
            s.verify = False
            s.auth = HTTPDigestAuth(SERIAL_NUMBER, pw)
            if idx == 0:
                print("[*] Sending CWMP Inform to Jio ACS...")
            else:
                print(f"[*] Retrying CWMP Inform with fallback vendor key #{idx}...")
            resp = s.post(REAL_ACS_URL, data=INFORM_XML.encode("utf-8"), headers=headers, timeout=12)
            if resp.status_code != 401:
                session = s
                break
            print(f"[-] HTTP 401 Unauthorized for password candidate #{idx}.")

        if resp is None:
            return
        print(f"[+] HTTP Status: {resp.status_code}")

        if resp.status_code == 200:
            print("[+] Digest Authentication Successful! cwmp:InformResponse received.")
            next_body = ""
            for step in range(1, 15):
                r = session.post(REAL_ACS_URL, data=next_body.encode("utf-8"), headers=headers, timeout=12)
                print(f"[Step {step}] HTTP Status: {r.status_code}")
                if r.status_code == 204:
                    print("[+] ACS returned 204 No Content - Session complete (no further RPCs).")
                    break
                if r.status_code != 200:
                    print(f"[!] Unexpected status {r.status_code}:\n{r.text[:400]}")
                    break

                txt = r.text
                m = re.search(r'<cwmp:ID[^>]*>([^<]+)</cwmp:ID>', txt)
                cid = m.group(1) if m else "1"
                print(txt)

                if "<cwmp:Download" in txt:
                    urls = re.findall(r'<URL>([^<]+)</URL>', txt)
                    for u in urls:
                        print(f"\n>>> [FOUND] FIRMWARE DOWNLOAD URL: {u}\n")
                    break
                elif "<cwmp:SetParameterValues" in txt:
                    next_body = wrap_soap(cid, "<cwmp:SetParameterValuesResponse><Status>0</Status></cwmp:SetParameterValuesResponse>")
                elif "<cwmp:SetParameterAttributes" in txt:
                    next_body = wrap_soap(cid, "<cwmp:SetParameterAttributesResponse/>")
                elif "<cwmp:GetParameterAttributes" in txt:
                    names = re.findall(r'<string>([^<]+)</string>', txt)
                    structs = "".join(
                        f"<ParameterAttributeStruct><Name>{n}</Name><Notification>0</Notification>"
                        f"<AccessList soap-enc:arrayType=\"xsd:string[0]\"/></ParameterAttributeStruct>"
                        for n in names
                    )
                    next_body = wrap_soap(cid, f"<cwmp:GetParameterAttributesResponse><ParameterList soap-enc:arrayType=\"cwmp:ParameterAttributeStruct[{len(names)}]\">{structs}</ParameterList></cwmp:GetParameterAttributesResponse>")
                elif "<cwmp:GetParameterValues" in txt:
                    next_body = wrap_soap(cid, "<cwmp:GetParameterValuesResponse><ParameterList soap-enc:arrayType=\"cwmp:ParameterValueStruct[0]\"/></cwmp:GetParameterValuesResponse>")
                else:
                    next_body = ""
        elif resp.status_code == 204:
            print("[+] Status 204 No Content - Session accepted, no update pending for this build.")
        elif resp.status_code == 401:
            print("[-] HTTP 401 Unauthorized across all derived vendor passwords.")
        else:
            print(f"[!] Unexpected status {resp.status_code}:\n{resp.text}")

    except Exception as e:
        print(f"[-] Connection Error: {e}")
        print("\n[!] TROUBLESHOOTING:")
        print(f"    1. Jio's ACS ({acs_ip()}:8443) is an internal Jio network endpoint.")
        print("       It is only reachable through an active JioFiber internet connection.")
        print("    2. If your PC is directly connected to the STB via an isolated Ethernet cable (192.168.50.1),")
        print(f"       your PC cannot route to {acs_ip()}.")
        print("    3. Remember: You DO NOT need this tool to unlock ADB! Run UNLOCK_ADB_ETHERNET.bat instead.")

if __name__ == "__main__":
    main()
