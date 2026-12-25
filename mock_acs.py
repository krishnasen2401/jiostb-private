import ssl
import socket
import threading
import datetime
import os
import re
import base64
import uuid
import hashlib
import http.client
import traceback
import sys
import time

# ==============================================================================
# JIO STB UNIVERSAL MOCK ACS SERVER (DUAL-VARIANT: RELAY + OFFLINE STANDALONE)
#
# Architecture:
#   Variant 1 (Online Relay with Session Hijack):
#     Relays the initial CWMP handshake (Inform -> 401 -> Auth Inform -> 200 InformResponse)
#     to/from Real Jio ACS (49.40.134.113:8443) using genuine Undertow nonces.
#     At the first Empty POST -> HIJACKS session and pushes local ADB unlock commands.
#
#   Variant 2 (Offline Standalone Auto-Fallback):
#     If upstream Real Jio ACS is unreachable or offline, automatically falls back
#     to 100% local mock ACS using the verified MD5 realm hash (opaque=145074cc...).
# ==============================================================================

# --- Netcheck Bypass ---
try:
    from Crypto.Cipher import AES
    _HAVE_AES = True
except Exception:
    _HAVE_AES = False

NETCHECK_KEY = b"6bm2I7pTdBaeABX0"
NETTYPE = "FTTH"
_PRECOMPUTED_NETCHECK = "UzLgdFHvJkBfRQiHnNQit+55dub3o1PbxIhuNZ7oJc8="

def _forge_netcheck():
    if not _HAVE_AES: return _PRECOMPUTED_NETCHECK
    iv = os.urandom(16)
    data = NETTYPE.encode()
    pl = 16 - (len(data) % 16)
    data += bytes([pl]) * pl
    ct = AES.new(NETCHECK_KEY, AES.MODE_CBC, iv).encrypt(data)
    return base64.b64encode(iv + ct).decode()

# --- CWMP Dynamic Dialect & Payloads (FerroSTB Aligned) ---
class SoapDialect:
    def __init__(self, env="soap-env", enc="soap-enc", cwmp_ns="urn:dslforum-org:cwmp-1-0", root="Device"):
        self.env = env
        self.enc = enc
        self.cwmp_ns = cwmp_ns
        self.root = root

def detect_dialect(body_str):
    if "<soap-env:Envelope" in body_str:
        env = "soap-env"
    elif "<soapenv:Envelope" in body_str:
        env = "soapenv"
    elif "<soap:Envelope" in body_str:
        env = "soap"
    elif "<s:Envelope" in body_str:
        env = "s"
    else:
        env = "SOAP-ENV"
    enc = "soap-enc" if "xmlns:soap-enc=" in body_str else ("soapenc" if "xmlns:soapenc=" in body_str else "SOAP-ENC")
    if "urn:dslforum-org:cwmp-1-2" in body_str:
        cwmp_ns = "urn:dslforum-org:cwmp-1-2"
    elif "urn:dslforum-org:cwmp-1-1" in body_str:
        cwmp_ns = "urn:dslforum-org:cwmp-1-1"
    else:
        cwmp_ns = "urn:dslforum-org:cwmp-1-0"
    root = "InternetGatewayDevice" if "InternetGatewayDevice." in body_str else "Device"
    return SoapDialect(env, enc, cwmp_ns, root)

def extract_cwmp_id(body_str):
    m = re.search(r'<(?:[A-Za-z0-9_-]+:)?ID[^>]*>([^<]+)</(?:[A-Za-z0-9_-]+:)?ID>', body_str)
    if m:
        val = m.group(1).strip()
        if val:
            return val
    return "0"

def inform_response_xml(d, req_id):
    return (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<{d.env}:Envelope xmlns:{d.env}="http://schemas.xmlsoap.org/soap/envelope/" '
        f'xmlns:{d.enc}="http://schemas.xmlsoap.org/soap/encoding/" '
        f'xmlns:xsd="http://www.w3.org/2001/XMLSchema" '
        f'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
        f'xmlns:cwmp="{d.cwmp_ns}">'
        f'<{d.env}:Header><cwmp:ID {d.env}:mustUnderstand="1">{req_id}</cwmp:ID></{d.env}:Header>'
        f'<{d.env}:Body><cwmp:InformResponse><MaxEnvelopes>1</MaxEnvelopes></cwmp:InformResponse></{d.env}:Body>'
        f'</{d.env}:Envelope>'
    )

def get_param_names_xml(d, req_id, path, next_level=True):
    nl = "1" if next_level else "0"
    return (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<{d.env}:Envelope xmlns:{d.env}="http://schemas.xmlsoap.org/soap/envelope/" '
        f'xmlns:{d.enc}="http://schemas.xmlsoap.org/soap/encoding/" '
        f'xmlns:xsd="http://www.w3.org/2001/XMLSchema" '
        f'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
        f'xmlns:cwmp="{d.cwmp_ns}">'
        f'<{d.env}:Header><cwmp:ID {d.env}:mustUnderstand="1">{req_id}</cwmp:ID></{d.env}:Header>'
        f'<{d.env}:Body><cwmp:GetParameterNames><ParameterPath>{path}</ParameterPath><NextLevel>{nl}</NextLevel></cwmp:GetParameterNames></{d.env}:Body>'
        f'</{d.env}:Envelope>'
    )

def set_single_param_xml(d, req_id, name, ptype, val):
    return (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<{d.env}:Envelope xmlns:{d.env}="http://schemas.xmlsoap.org/soap/envelope/" '
        f'xmlns:{d.enc}="http://schemas.xmlsoap.org/soap/encoding/" '
        f'xmlns:xsd="http://www.w3.org/2001/XMLSchema" '
        f'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
        f'xmlns:cwmp="{d.cwmp_ns}">'
        f'<{d.env}:Header><cwmp:ID {d.env}:mustUnderstand="1">{req_id}</cwmp:ID></{d.env}:Header>'
        f'<{d.env}:Body><cwmp:SetParameterValues>'
        f'<ParameterList {d.enc}:arrayType="cwmp:ParameterValueStruct[1]">'
        f'<ParameterValueStruct><Name>{name}</Name><Value xsi:type="{ptype}">{val}</Value></ParameterValueStruct>'
        f'</ParameterList>'
        f'<ParameterKey></ParameterKey>'
        f'</cwmp:SetParameterValues></{d.env}:Body>'
        f'</{d.env}:Envelope>'
    )

def make_set_params_xml(params, req_id, dialect=None):
    d = dialect if dialect else SoapDialect()
    items = []
    for name, ptype, val in params:
        items.append(f"<ParameterValueStruct><Name>{name}</Name><Value xsi:type=\"{ptype}\">{val}</Value></ParameterValueStruct>")
    body = "\n".join(items)
    return (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<{d.env}:Envelope xmlns:{d.enc}="http://schemas.xmlsoap.org/soap/encoding/" '
        f'xmlns:{d.env}="http://schemas.xmlsoap.org/soap/envelope/" '
        f'xmlns:xsd="http://www.w3.org/2001/XMLSchema" '
        f'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
        f'xmlns:cwmp="{d.cwmp_ns}">'
        f'<{d.env}:Header><cwmp:ID {d.env}:mustUnderstand="1">{req_id}</cwmp:ID></{d.env}:Header>'
        f'<{d.env}:Body><cwmp:SetParameterValues>'
        f'<ParameterList {d.enc}:arrayType="cwmp:ParameterValueStruct[{len(params)}]">'
        f'{body}'
        f'</ParameterList>'
        f'<ParameterKey></ParameterKey>'
        f'</cwmp:SetParameterValues></{d.env}:Body>'
        f'</{d.env}:Envelope>'
    )

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

EMBEDDED_ACS_CHAIN = """-----BEGIN CERTIFICATE-----
MIIDdzCCAl+gAwIBAgIUMvrJxgaHZjs+5Q3OW8IbPrXy91gwDQYJKoZIhvcNAQEL
BQAwPTEYMBYGA1UEAwwPYWNzLm9zcy5qaW8uY29tMSEwHwYDVQQKDBhKaW8gQUNT
IChsb2NhbCByZWRpcmVjdCkwHhcNMjYwODAyMDg1MzI0WhcNMzYwNzMwMDg1MzI0
WjA9MRgwFgYDVQQDDA9hY3Mub3NzLmppby5jb20xITAfBgNVBAoMGEppbyBBQ1Mg
KGxvY2FsIHJlZGlyZWN0KTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEB
AMCyPT76CO0uYi8UUAPFn9xXXAVBpLy+V1Q8NNPtxr6Mc8piWthmQtHb+lvpY9S0
muSUsCNzKWtZHAN0LzoGxTGpG78xilg2X5iT2vx5S07lB4qosUsKixvMIe6ztNmL
ppxMlAb2qgpJFcsEfzaOsX4sH33a3BbCVyyX0VHAIq7Cv0qrokeDnOPUzyKD5I+J
+k5TrMAJ5V0bHadCDNlujDGfSBJwpeBuyg0RE5wXj9TsjOJlcoEwtPXT/14T/iUE
c2FIKi/b9E9mQMq75u/zBnvJP0CCY/XAE9tQnSK5CzB0jcPNxhonn/rhxWNmn6Za
970vCb5enAp26fC6xs10JT0CAwEAAaNvMG0wHQYDVR0OBBYEFKLBPmXISOkzyM3I
iJ8g8Jmc/mJjMB8GA1UdIwQYMBaAFKLBPmXISOkzyM3IiJ8g8Jmc/mJjMA8GA1Ud
EwEB/wQFMAMBAf8wGgYDVR0RBBMwEYIPYWNzLm9zcy5qaW8uY29tMA0GCSqGSIb3
DQEBCwUAA4IBAQAEhNZ8hRvTtE4vdsdvP4g6vqaL1jf4TS+5jGe3bbhfKHhtrX/h
dxrx4/PxjqdAQApdyrl6T3iojGMGof7OEMiBzn+bXAZutuzmXLi1kVpg6wVaPOcK
9sI6lz2NlSKNIFQ3dh0xSX7jhlFXpZKaKY3b6Uo6kyk06YzRnRzR5jFaq9lDcB71
i5TbeRQ6/roPxTibX6rfiVd8Ivwu++Sovb1xrCeWKDdDnvAD/g2I3JHXM3Kyb0Dg
Ib3xBVhdkmUqFFD78g1pOqI18kjXE6QwD1rf52QTNhXwjN5rM5spq+ckbmHg2XB6
y49nXSVONivZF15ZNoLVTnIglUc6SN1513Sd
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIFKDCCAxCgAwIBAgIQSHtGpaAd75dFQUroilKc6DANBgkqhkiG9w0BAQsFADAU
MRIwEAYDVQQDEwlSSUxST09UQ0EwHhcNMDkxMDE0MjA1NzU3WhcNMzYxMDE4MTIw
OTEwWjAUMRIwEAYDVQQDEwlSSUxST09UQ0EwggIiMA0GCSqGSIb3DQEBAQUAA4IC
DwAwggIKAoICAQDBgLp5wP9pEshr90yJNaVPM+5jhCDkW8zHcZl9jFBB97IEEwpc
Ejb3gKEU++p1iBR8N/RbYlJ6hXVpqIBoppuWbOVBDgnjl65abQRPs6eGcvVS5s56
V3l9uHVAZo3Ug23SaTwxqliJ4zkqdLZ0UjX51wyjAc6SLODWG8INKmaZCB36nSq7
g2pXPgYGBuKvDlMpNSd1/Kto8t4CT2ovGA6P+6HmVyeKpexNFz1f0nFhNbBmz4Z5
2YLBQ10X7VCRF8XYenVIx8SSmGYE0uPT3RBQmQ11hAVpi1XnkXsXiBlS/zxQIICu
5O7uBKH6f9233vCzTKHRRwr3vJoN2npw134eAJDIc1Vc1Z1KYY1LLDKw/8Q1I07s
a71APjzCZQs+qsiwLeilknZ56GajyfTMcouyNSfl7/weU9DIoA2XPg5k1eDU3N/R
ZCoTgnHlOVj8yGSZ2MJT1nyCEkgJDU1rYefUNIetGRlsZIToO6L0btmpS807q1Kw
7ObIJE6XwwIM9gL8wb4Hm2vM+t2oTYDTI68I9GpHjxunO3xywVIjPRvFt+q5n3+d
UjV6gzsc6rYQgm5RvAmpTftB8thyzKXmMncYkMWYQWGNmaK4mPiTx+GIwmpUvGNq
7iCpwRCd04RbQKXMJtz0ZFvuZ74+7732v4kXnB1MbkYw5VxZv88T9SFCCQIDAQAB
o3YwdDALBgNVHQ8EBAMCAYYwDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQUNo1s
aOPHEzOB/A+XIti3zDtm+Z8wEAYJKwYBBAGCNxUBBAMCAQEwIwYJKwYBBAGCNxUC
BBYEFKf9WI5kbKmQhtdLG6c2XrEOR2+WMA0GCSqGSIb3DQEBCwUAA4ICAQC+wWY9
Lpu6kXuw+pyNLMK7w6BRbXI/RJvMyt+W2fuYnFwT5UbTlXCMH8xY3Buv1TthvQNF
Y0aXGT1n6JtbeDGgZlcJ4utcb0aZlLtr2k0uN0klgMvIZupB43PMhmbsnLn2WQI+
+sF07HeQlGrMWaUirm7pCOXueiyl/oWzJE+nf0wepY+nAXeav+pqQzmcYP9HAcEG
7vBrzRzgHKhqnEA9KskrTYnGkKHnF5GIm6KBT4ee5u18sZrkYQHt6/C+xg1TaWY4
R24XgwVMwADOP8pNTZxxs8iSGvzijQXlHyePkbv/5eblAnmxiBVf+AtksIwbq1qE
f0VL7zqzuaGVe1joKen/4Ol16ijt2EKLxnz5Q+j63eV6zJNfgGThoRR7SXsG3Kg+
tBJsTLU4SUhP/1B8RNFgGifvb4c31J+/AhLuIBE25AQQtM16Rupd86Mqn//BRpjx
0WsHmCOJ1cJ0m+eSxtMFl9GOUb+34jkKeJyTNeC7n51RuJp8VoRzJoyxNBlHMeZh
5/jAJB/KdFdzI1zi7E19/3Fd2mtuSmnMM8my9/4IF/V9sIfKnlx7kzJnabOe45sE
vi5fdmBaetXIHKxdoZrWv7Xw4wEdPTGW5w9xr4Y2VQdKKEOZ2FEzwbdYQUUSmroE
5zjshNPn9H8tg1CNim+/4MvwgQLTJz2u+P2G1w==
-----END CERTIFICATE-----
-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDAsj0++gjtLmIv
FFADxZ/cV1wFQaS8vldUPDTT7ca+jHPKYlrYZkLR2/pb6WPUtJrklLAjcylrWRwD
dC86BsUxqRu/MYpYNl+Yk9r8eUtO5QeKqLFLCosbzCHus7TZi6acTJQG9qoKSRXL
BH82jrF+LB992twWwlcsl9FRwCKuwr9Kq6JHg5zj1M8ig+SPifpOU6zACeVdGx2n
QgzZbowxn0gScKXgbsoNEROcF4/U7IziZXKBMLT10/9eE/4lBHNhSCov2/RPZkDK
u+bv8wZ7yT9AgmP1wBPbUJ0iuQswdI3DzcYaJ5/64cVjZp+mWve9Lwm+XpwKdunw
usbNdCU9AgMBAAECggEAKxNdHhgiSTUCdVBG38T8irLLqxAkzZ2GI5ou3AZOFJgM
pVwNv0zC2KtiYMwASVMTQhBb/Jy4kFrz6HC/QuszBzosrfWa3cPP5Gl+/Uv3Efyg
TjaOJX6GoNDl7/ijr7LobI2w1Iqs8c4rLT5E2tMUqeYepxF2/C528szAWdRH3IVg
hRHzyc6yH/IemNJw7Zvg9LO0ew1RtBBHSCu68O+sLGB/s4UQTa3fSPXPHTuEPIKD
VUjzdZeFpwb9mSXLe38r41XSeILxRMord1vEi8jmV5AQEo1oYomC72kSfm8vuzAG
BZTjoBpNnJfnI9jfVsGvl2bioKsfQ3xRV8xnmjCZiQKBgQDmMQ0ONpDgDht5dUTI
WdUOTQ+M4qCJL0KCq3Z+1Yf8ayaGPq6EWMvGxGGsyTMHE6hzd/85pOwY6bcsEHst
LPlFx/SdVL5uzG84/EqrUfsY19L5vvUHwj2yDoV1pVau+lw6XwY/Tw2PcCrHvkeG
aa8rKfkXtqHx/0usZcaqgpkIaQKBgQDWTP+IFCwlR4vHaHEK3amWu/lfFgkYWvtn
RjMc8jXiJtagbNOsd3CH4ED/vA5fQyETPxWzl+n8DbV/s0EhA0AoQZA5RF9CMoCN
NSWKhT07lHtKb6VcqBA6gsTN2PZ9Wmf4FLXSV8Gp6xI11T60u4CIEhYTlprx3D2j
ppNm3ak7tQKBgCNJFZU+LAsMXo3Juhd0HcKpcV7JRo6A3hMlsW5T0RqSWj9t0Fad
Pe9kHwzbcqT9EG9Sz57IdyCCgv+QLzGHmVZnBkovuVlGoS39Dn0gffsa6k46RVlB
Hy/yJecYxybfXc/czRpbRdrc+NHRiylBfgaB0psd9ckgtzrgBwoQJuExAoGBAKg5
bWZvH3BsR4fTrtluxA/1o35HGACseynI65rPcAkFn/nzM/7xC78+BQg7obSaR76K
CQkgOaeJQ27pUjkOCjEPtp2d1IFsj4lJrRyeF0FL/7ShC9g+fe7QdJl6tZQVggQ2
jbx+8yHlzDfCHCVYAz/NotLhqOQvlZt/ybo4Sv75AoGBAJ7bUxN/XwoaBIYvl2Ed
+mdCcX6JRXzV5cCJuLVPeEVSWvEj0iACSM7GRkQEFevC+WYt/iZXSQ6Qwg3umYUi
dKeELuqgFna+aS/D5vyg6b2BX31LX35n0WOqeklecMMv9FaGvSSjsBf7OEf51rCP
tuABhXzyODVQ6JdLhzO3+6Jb
-----END PRIVATE KEY-----"""

# Certificate selection (Dual Family Support: JMS vs JHS):
# - JMS Series (JMSD200A, JMSC200A): Pins CN=RILROOTCA (acs_chain.pem)
# - JHS Series (JHSD200, JHSC200): Validates via Android system store (forged_chain.pem eMudhra)
import argparse
_parser = argparse.ArgumentParser(add_help=False)
_parser.add_argument("--cert", type=str, default=None)
_parser.add_argument("--model", type=str, default="auto", choices=["auto", "universal", "jms", "jhs", "legacy", "rilrootca", "rilrootca_2024", "emudhra"])
_parser.add_argument("--no-ssl", action="store_true", default=False, help="Disable TLS/keys (reject TLS ClientHello, accept plain HTTP /ftacs-digest/ACS)")
_parser.add_argument("--lock-cert", action="store_true", default=False, help="Pin selected certificate without auto-switching on TLS alert")
_parser.add_argument("--relay", action="store_true", default=False, help="Enable online upstream relay to Real Jio ACS (49.40.134.113:8443)")
_parser.add_argument("--challenge-401", action="store_true", default=False, help="Relay real 401 Digest challenge when online relay is active")
_parser.add_argument("--no-401", action="store_true", default=False, help="Force Zero-401 direct 200 OK even when --relay is active")
_parser.add_argument("--clu-probe", action="store_true", default=False, help="Queue CommandLine on-boot root probe (Debugging.CommandLine)")
_parser.add_argument("--listen-443", action="store_true", default=False, help="Listen on port 443 (disabled by default to eliminate Android SSL noise)")
_parser.add_argument("--ferrostb", action="store_true", default=False, help="Enable FerroSTB parity mode (strict GenieACS headers, single session cookie, sequential RPC IDs)")
_parser.add_argument("--local-401", action="store_true", default=False, help="Issue offline HTTP Digest 401 challenge (CPEDigestLogin) before InformResponse")
_parser.add_argument("--header-style", type=str, default="genieacs", choices=["genieacs", "undertow"], help="Standalone CWMP HTTP response header style")
_parser.add_argument("--upstream-host", type=str, default=None, help="Override Real Jio ACS IP/host for --relay (e.g. TCP tunnel host)")
_parser.add_argument("--upstream-port", type=int, default=None, help="Override Real Jio ACS port for --relay")
_parser.add_argument("--proxy", type=str, default=None, help="HTTP CONNECT proxy for --relay (e.g. http://127.0.0.1:8888 or host:port)")
_cli_args, _ = _parser.parse_known_args()

FERROSTB_MODE = bool(_cli_args.ferrostb or os.environ.get("FERROSTB_MODE", "").lower() in ("1", "true", "yes"))
LOCAL_401 = bool(_cli_args.local_401 or os.environ.get("LOCAL_401", "").lower() in ("1", "true", "yes"))
NO_SSL = bool(_cli_args.no_ssl or os.environ.get("NO_SSL", "").lower() in ("1", "true", "yes"))
HEADER_STYLE = "genieacs" if FERROSTB_MODE else _cli_args.header_style

_model_env = os.environ.get("STB_MODEL", "auto").lower()
TARGET_MODEL = _cli_args.model if _cli_args.model != "auto" else _model_env

FORGED_CERT_PATH = os.path.join(BASE_DIR, "forged_chain.pem")
ACS_CERT_PATH = os.path.join(BASE_DIR, "acs_chain.pem")
_acs_2024_root = os.path.join(BASE_DIR, "acs_chain_2024_and_2009.pem")
_acs_2024_exp = os.path.join(BASE_DIR, "experiments", "unlock-25-1-9-test", "acs_chain_2024_and_2009.pem")
ACS_2024_CERT_PATH = _acs_2024_root if os.path.exists(_acs_2024_root) else _acs_2024_exp
CUSTOM_CERT_PATH = os.path.abspath(_cli_args.cert) if (_cli_args.cert and os.path.exists(_cli_args.cert)) else None
LOCK_CERT = bool(
    CUSTOM_CERT_PATH
    or _cli_args.lock_cert
    or os.environ.get("LOCK_CERT", "").lower() in ("1", "true", "yes")
    or TARGET_MODEL in ("rilrootca", "rilrootca_2024", "emudhra")
)

if CUSTOM_CERT_PATH:
    CERT_FILE = CUSTOM_CERT_PATH
elif TARGET_MODEL == "rilrootca_2024" and os.path.exists(ACS_2024_CERT_PATH):
    CERT_FILE = ACS_2024_CERT_PATH
elif TARGET_MODEL in ("jms", "legacy", "rilrootca") and os.path.exists(ACS_CERT_PATH):
    CERT_FILE = ACS_CERT_PATH
else:
    # Default: forged_chain.pem (eMudhra + Comodo AAA CA for JHS / universal auto-switch)
    CERT_FILE = FORGED_CERT_PATH if os.path.exists(FORGED_CERT_PATH) else ACS_CERT_PATH

# TR-069 standard CWMP ports.
# Note: Port 443 is disabled by default to completely block 3rd-party Android app SSL noise.
PORTS = [7443, 7547, 8080, 8443, 9443]
if _cli_args.listen_443 or os.environ.get("LISTEN_443", "").lower() in ("1", "true", "yes"):
    PORTS.append(443)
BIND_ADDR = "0.0.0.0"

LOG_FILE = os.path.join(BASE_DIR, "mock_acs.log")
PACKET_LOG_FILE = os.path.join(BASE_DIR, "mock_acs_packets.log")

# Exact Real Jio ACS Digest Parameters:
# Real Jio ACS (nginx/1.30.1 + Undertow) sets opaque = MD5("CPEDigestLogin")
REALM = "CPEDigestLogin"
OPAQUE = "145074cc9f9b8670f412d297d1d11274"  # MD5("CPEDigestLogin")

# Real Jio ACS Upstream Details (for Relay Mode; overridable for TCP tunnels/proxies)
REAL_ACS_HOST = "acs.oss.jio.com"
REAL_ACS_PORT = int(_cli_args.upstream_port or os.environ.get("REAL_ACS_PORT", "8443") or 8443)
REAL_ACS_IP = (_cli_args.upstream_host or os.environ.get("REAL_ACS_IP", "49.40.134.113")).strip()
UPSTREAM_PROXY = (_cli_args.proxy or os.environ.get("UPSTREAM_PROXY", "")).strip()

UPSTREAM_ONLINE = False
upstream_ctx = ssl._create_unverified_context()
try: upstream_ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
except Exception: pass

SESSIONS = {}
SESSIONS_LOCK = threading.Lock()
CHALLENGED_IPS = {}  # ip -> float(timestamp) tracking single 401 challenges
CHALLENGED_LOCK = threading.Lock()
loglock = threading.Lock()

# ---- Anti-loop: remember devices already ADB-unlocked this run ----
# Root cause of the "continuous loop": every successful SetParameterValues
# causes a TR-069 "VALUE CHANGE" event, so the STB immediately reconnects
# with a fresh Inform. Without this tracking, each new Inform re-ran the
# FULL discovery + ~20-item set-param queue from scratch forever (observed:
# ~28 full unlock cycles in 3 minutes, one every ~3.5s). Once a device is
# marked unlocked, later Informs from it get an empty task queue instead.
ADB_UNLOCKED_DEVICES = set()  # keys: SerialNumber if known, else client IP
ADB_UNLOCKED_LOCK = threading.Lock()
ADB_UNLOCKED_FILE = os.path.join(BASE_DIR, "unlocked_devices.json")

def _load_unlocked_devices():
    try:
        import json
        with open(ADB_UNLOCKED_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, list):
            ADB_UNLOCKED_DEVICES.update(data)
    except Exception:
        pass

def _save_unlocked_devices():
    try:
        import json
        with ADB_UNLOCKED_LOCK:
            data = sorted(ADB_UNLOCKED_DEVICES)
        with open(ADB_UNLOCKED_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f)
    except Exception:
        pass

_load_unlocked_devices()

def mark_device_unlocked(key):
    if not key:
        return
    with ADB_UNLOCKED_LOCK:
        if key in ADB_UNLOCKED_DEVICES:
            return
        ADB_UNLOCKED_DEVICES.add(key)
    _save_unlocked_devices()

def is_device_unlocked(key):
    if not key:
        return False
    with ADB_UNLOCKED_LOCK:
        return key in ADB_UNLOCKED_DEVICES

def log(m, to_stdout=True):
    """High-level operational logging for terminal and mock_acs.log."""
    with loglock:
        try:
            line = f"[{datetime.datetime.now().strftime('%H:%M:%S.%f')[:-3]}] {m}"
            if to_stdout:
                print(line, flush=True)
            with open(LOG_FILE, "a", encoding="utf-8") as lf:
                lf.write(line + "\n")
        except Exception:
            pass

def log_packet(direction, cid, line, headers, body=None, note=""):
    """
    Comprehensive network packet analyzer logging.
    Dumps full HTTP request/response headers and XML/JSON payload in plaintext.
    Essential for remote session analysis and protocol debugging.
    """
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    entry = [
        "=" * 80,
        f"[{ts}] [{direction}] Client: {cid}{f'  ({note})' if note else ''}",
        line,
        "-" * 40,
        "Headers:"
    ]
    if isinstance(headers, dict):
        for k, v in headers.items():
            entry.append(f"  {k}: {v}")
    elif isinstance(headers, list):
        for k, v in headers:
            entry.append(f"  {k}: {v}")
    
    if body:
        entry.append("-" * 40)
        entry.append(f"Payload ({len(body)} bytes):")
        try:
            if isinstance(body, bytes):
                body_txt = body.decode("utf-8", errors="replace")
            else:
                body_txt = str(body)
            entry.append(body_txt)
        except Exception:
            entry.append(f"<binary data {len(body)} bytes>")
    else:
        entry.append("-" * 40)
        entry.append("Payload: <empty body>")
    entry.append("=" * 80 + "\n")
    
    log_text = "\n".join(entry)
    with loglock:
        try:
            with open(PACKET_LOG_FILE, "a", encoding="utf-8") as pf:
                pf.write(log_text)
        except Exception:
            pass

def _parse_proxy_host_port(proxy_url):
    if not proxy_url:
        return None
    val = proxy_url.strip()
    if "://" in val:
        val = val.split("://", 1)[1]
    val = val.split("/", 1)[0]
    if "@" in val:
        val = val.rsplit("@", 1)[1]
    if ":" in val:
        host, port_str = val.rsplit(":", 1)
        return host.strip(), int(port_str.strip())
    return val.strip(), 8080

def test_upstream_connectivity(timeout=2.0):
    """Test if Real Jio ACS (or configured tunnel/proxy) is reachable."""
    try:
        proxy_hp = _parse_proxy_host_port(UPSTREAM_PROXY)
        target_hp = proxy_hp if proxy_hp else (REAL_ACS_IP, REAL_ACS_PORT)
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect(target_hp)
        s.close()
        return True
    except Exception:
        return False

def forward_to_real_acs(method, path, headers, body, timeout=4.0):
    """Forward an HTTP request to the Real Jio ACS server (direct, TCP tunnel, or HTTP CONNECT proxy)."""
    forward_headers = {k: v for k, v in headers.items() if k not in ("host", "connection", "content-length")}
    forward_headers["host"] = REAL_ACS_HOST
    forward_headers["content-length"] = str(len(body))
    forward_headers["connection"] = "keep-alive"
    
    proxy_hp = _parse_proxy_host_port(UPSTREAM_PROXY)
    if proxy_hp:
        conn = http.client.HTTPSConnection(proxy_hp[0], proxy_hp[1], context=upstream_ctx, timeout=timeout)
        conn.set_tunnel(REAL_ACS_IP, REAL_ACS_PORT)
    else:
        conn = http.client.HTTPSConnection(REAL_ACS_IP, REAL_ACS_PORT, context=upstream_ctx, timeout=timeout)
    conn.request(method, path, body=body, headers=forward_headers)
    resp = conn.getresponse()
    resp_body = resp.read()
    return resp.status, resp.reason, resp.getheaders(), resp_body

def create_ssl_context(cert_path):
    if not cert_path or not os.path.exists(cert_path):
        return None
    try:
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        if hasattr(ssl, "TLSVersion") and hasattr(ssl.TLSVersion, "MINIMUM_SUPPORTED"):
            try: c.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
            except Exception: pass
        elif hasattr(ssl, "TLSVersion") and hasattr(ssl.TLSVersion, "TLSv1"):
            try: c.minimum_version = ssl.TLSVersion.TLSv1
            except Exception: pass
        c.load_cert_chain(cert_path)
        try: c.set_ciphers("DEFAULT:@SECLEVEL=0")
        except Exception:
            try: c.set_ciphers("ALL:@SECLEVEL=0")
            except Exception: pass
        return c
    except Exception as e:
        log(f"[WARN] Failed to load certificate {cert_path}: {e}")
        return None

ctx_forged = None if NO_SSL else create_ssl_context(FORGED_CERT_PATH)
ctx_acs = None if NO_SSL else create_ssl_context(ACS_CERT_PATH)
ctx_acs_2024 = None if NO_SSL else create_ssl_context(ACS_2024_CERT_PATH)
ctx_custom = None if NO_SSL else create_ssl_context(CUSTOM_CERT_PATH)

CLIENT_CERT_MAP = {}
FAILED_CERTS_BY_IP = {}
PATCHED_WARNED_IPS = set()
CLIENT_CERT_LOCK = threading.Lock()

def get_client_context(client_ip):
    if NO_SSL:
        return None
    with CLIENT_CERT_LOCK:
        if client_ip in CLIENT_CERT_MAP:
            return CLIENT_CERT_MAP[client_ip]
        if ctx_custom:
            return ctx_custom
        if TARGET_MODEL == "rilrootca_2024" and ctx_acs_2024:
            return ctx_acs_2024
        if TARGET_MODEL in ("jms", "legacy", "rilrootca") and ctx_acs:
            return ctx_acs
        return ctx_forged or ctx_acs or ctx_acs_2024

def switch_client_context(client_ip, failed_ctx):
    if NO_SSL:
        return None
    with CLIENT_CERT_LOCK:
        failed_name = get_cert_name(failed_ctx)
        failed_set = FAILED_CERTS_BY_IP.setdefault(client_ip, set())
        failed_set.add(failed_name)
        if LOCK_CERT:
            return None
        candidates = [
            (ctx_acs, "RILROOTCA", "RILROOTCA (acs_chain.pem)"),
            (ctx_acs_2024, "RILROOTCA-2024", "RILROOTCA-2024 (acs_chain_2024_and_2009.pem)"),
            (ctx_forged, "eMudhra", "eMudhra (forged_chain.pem)"),
        ]
        start_idx = 0
        for idx, (cand_ctx, _, _) in enumerate(candidates):
            if cand_ctx == failed_ctx:
                start_idx = (idx + 1) % len(candidates)
                break
        for offset in range(len(candidates)):
            cand_ctx, cand_name, cand_label = candidates[(start_idx + offset) % len(candidates)]
            if cand_ctx and cand_ctx != failed_ctx and cand_name not in failed_set:
                CLIENT_CERT_MAP[client_ip] = cand_ctx
                return cand_label
        return None

def is_both_certs_rejected(client_ip):
    with CLIENT_CERT_LOCK:
        failed_set = FAILED_CERTS_BY_IP.get(client_ip, set())
        available = set()
        if ctx_forged: available.add("eMudhra")
        if ctx_acs: available.add("RILROOTCA")
        if ctx_acs_2024: available.add("RILROOTCA-2024")
        both = bool(available) and available.issubset(failed_set)
        if both and client_ip not in PATCHED_WARNED_IPS:
            PATCHED_WARNED_IPS.add(client_ip)
            return True
        return False

def get_cert_name(ctx_obj):
    if ctx_obj is None: return "NoSSL"
    if ctx_obj == ctx_forged: return "eMudhra"
    if ctx_obj == ctx_acs: return "RILROOTCA"
    if ctx_obj == ctx_acs_2024: return "RILROOTCA-2024"
    return "Custom"

# Default ctx reference for backwards compatibility
ctx = None if NO_SSL else (ctx_custom if ctx_custom else (ctx_acs_2024 if TARGET_MODEL == "rilrootca_2024" and ctx_acs_2024 else (ctx_acs if TARGET_MODEL in ("jms", "legacy", "rilrootca") and ctx_acs else (ctx_forged or ctx_acs or ctx_acs_2024))))

def parse_cookie(headers):
    cookie_header = headers.get("cookie", "")
    if not cookie_header: return None
    m = re.search(r'(?:JSESSIONID|session)=([0-9a-zA-Z._-]+)', cookie_header)
    return m.group(1) if m else None

def extract_auth_params(auth_str):
    params = {}
    if not auth_str: return params
    for m in re.finditer(r'(\w+)=(?:"([^"]+)"|([^\s,]+))', auth_str):
        k = m.group(1).lower()
        v = m.group(2) if m.group(2) is not None else m.group(3)
        params[k] = v
    return params

def extract_device_info(body_str):
    info = {}
    patterns = {
        "Manufacturer": r'<Manufacturer[^>]*>([^<]+)</Manufacturer>',
        "ProductClass": r'<(?:ProductClass|ModelName)[^>]*>([^<]+)</(?:ProductClass|ModelName)>',
        "SerialNumber": r'<SerialNumber[^>]*>([^<]+)</SerialNumber>',
        "HardwareVersion": r'<HardwareVersion[^>]*>([^<]+)</HardwareVersion>',
        "SoftwareVersion": r'<SoftwareVersion[^>]*>([^<]+)</SoftwareVersion>',
    }
    for k, p in patterns.items():
        m = re.search(p, body_str)
        if m: info[k] = m.group(1).strip()
    return info

def get_http_date():
    target_epoch = max(int(time.time()), 1788220800)
    return time.strftime("%a, %d %b %Y %H:%M:%S GMT", time.gmtime(target_epoch))

def read_http(rf):
    try:
        line = rf.readline()
        if not line: return None
        reqline = line.decode("latin1").rstrip("\r\n")
        headers = {}
        while True:
            h = rf.readline()
            if not h or h in (b"\r\n", b"\n"): break
            k, _, v = h.decode("latin1").partition(":")
            headers[k.strip().lower()] = v.strip()
        body = b""
        if "transfer-encoding" in headers and "chunked" in headers["transfer-encoding"]:
            chunks = []
            while True:
                chunk_header = rf.readline()
                if not chunk_header: break
                chunk_len_str = chunk_header.split(b";")[0].strip()
                try:
                    chunk_len = int(chunk_len_str, 16)
                except ValueError:
                    break
                if chunk_len == 0:
                    rf.readline()
                    break
                chunk_data = rf.read(chunk_len)
                chunks.append(chunk_data)
                rf.read(2)
            body = b"".join(chunks)
        elif "content-length" in headers:
            n = int(headers["content-length"])
            body = rf.read(n) if n else b""
        if body and headers.get("content-encoding") == "gzip":
            try:
                import gzip
                body = gzip.decompress(body)
            except Exception:
                pass
        return reqline, headers, body
    except Exception:
        return None

def extract_fault(body_str):
    fc = re.search(r'<FaultCode[^>]*>([^<]+)</FaultCode>', body_str)
    fs = re.search(r'<FaultString[^>]*>([^<]+)</FaultString>', body_str)
    pn = re.search(r'<ParameterName[^>]*>([^<]+)</ParameterName>', body_str)
    code = fc.group(1).strip() if fc else None
    msg = fs.group(1).strip() if fs else None
    param = pn.group(1).strip() if pn else None
    return code, msg, param

def parse_parameter_names(xml_str):
    params = []
    for m in re.finditer(r'<ParameterInfoStruct>([\s\S]*?)</ParameterInfoStruct>', xml_str):
        block = m.group(1)
        name_m = re.search(r'<Name[^>]*>([^<]+)</Name>', block)
        w_m = re.search(r'<Writable[^>]*>([^<]+)</Writable>', block)
        if name_m:
            name = name_m.group(1).strip()
            w_str = w_m.group(1).strip() if w_m else "0"
            writable = w_str in ("1", "true", "True")
            params.append((name, writable))
    return params

def build_cwmp_http_response(status_line, body_bytes=b"", session_cookie=None, keep_alive=True):
    """Build CWMP HTTP response matching FerroSTB/GenieACS (default) or Undertow header style."""
    date_hdr = get_http_date()
    lines = [status_line]
    hdr_dict = {}

    if HEADER_STYLE == "genieacs":
        srv = "GenieACS/1.2.9" if FERROSTB_MODE else "GenieACS/1.2.13"
        lines.append(f"Server: {srv}")
        lines.append(f"SOAPServer: {srv}")
        hdr_dict["Server"] = srv
        hdr_dict["SOAPServer"] = srv
        lines.append(f"Date: {date_hdr}")
        hdr_dict["Date"] = date_hdr
        if body_bytes:
            lines.append('Content-Type: text/xml; charset="utf-8"')
            hdr_dict["Content-Type"] = 'text/xml; charset="utf-8"'
        if session_cookie:
            lines.append(f"Set-Cookie: session={session_cookie}; Path=/")
            hdr_dict["Set-Cookie"] = f"session={session_cookie}; Path=/"
    else:
        lines.append("Server: nginx/1.30.1")
        hdr_dict["Server"] = "nginx/1.30.1"
        lines.append(f"Date: {date_hdr}")
        hdr_dict["Date"] = date_hdr
        if body_bytes:
            lines.append("Content-Type: text/xml; charset=utf-8")
            hdr_dict["Content-Type"] = "text/xml; charset=utf-8"
        lines.append("X-Powered-By: Undertow/3")
        hdr_dict["X-Powered-By"] = "Undertow/3"
        if session_cookie:
            jsession = f"{session_cookie}.nvmbdprv126605"
            lines.append(f"Set-Cookie: JSESSIONID={jsession}; path=/")
            lines.append(f"Set-Cookie: session={session_cookie}; path=/")
            hdr_dict["Set-Cookie"] = f"JSESSIONID={jsession}; path=/, session={session_cookie}; path=/"

    lines.append(f"Content-Length: {len(body_bytes)}")
    hdr_dict["Content-Length"] = str(len(body_bytes))
    conn_val = "keep-alive" if keep_alive else "close"
    lines.append(f"Connection: {conn_val}")
    hdr_dict["Connection"] = conn_val

    raw = ("\r\n".join(lines) + "\r\n\r\n").encode("latin1") + body_bytes
    return raw, hdr_dict

def is_cwmp_inform(body_str):
    return ("cwmp:Inform" in body_str) or (":Inform>" in body_str) or ("<Inform>" in body_str) or ("<Inform " in body_str)

def init_task_queue(dialect=None):
    d = dialect if dialect else SoapDialect()
    root = d.root
    q = []
    # 1. Proactive parameter discovery probe (FerroSTB architecture)
    q.append({
        "type": "get_names",
        "path": f"{root}.",
        "next_level": True,
        "desc": f"Discover vendor roots ({root}.)"
    })
    if TARGET_MODEL in ("jhs", "emudhra"):
        branches = ("JioSTB", "JSTB")
    else:
        branches = ("JSTB", "JioSTB")
    for br in branches:
        q.append({
            "type": "get_names",
            "path": f"{root}.{br}.",
            "next_level": False,
            "desc": f"Discover {br} branch ({root}.{br}.)"
        })
    
    # 2. Immediate candidates for both JSTB and JioSTB trees
    candidates = [
        # Validity dates (2037 formats)
        (f"{root}.JSTB.USB.DebugValidityDate", "xsd:string", "2037-01-01_00:00:00", False),
        (f"{root}.JSTB.USB.DebugValidityDate", "xsd:string", "31-12-2037 23:59:59", False),
        (f"{root}.JSTB.USB.DebugValidityDate", "xsd:dateTime", "2037-12-31T23:59:59+0000", False),
        (f"{root}.JioSTB.USB.DebugValidityDate", "xsd:string", "2037-01-01_00:00:00", False),
        (f"{root}.JioSTB.USB.DebugValidityDate", "xsd:string", "31-12-2037 23:59:59", False),
        (f"{root}.JioSTB.USB.DebugValidityDate", "xsd:dateTime", "2037-12-31T23:59:59+0000", False),
        
        # USBDebugging flags (boolean & string & int)
        (f"{root}.JSTB.USB.USBDebugging", "xsd:boolean", "true", True),
        (f"{root}.JSTB.USB.USBDebugging", "xsd:boolean", "1", True),
        (f"{root}.JioSTB.USB.USBDebugging", "xsd:boolean", "true", True),
        (f"{root}.JioSTB.USB.USBDebugging", "xsd:boolean", "1", True),

        # Security.AccessControl.InstallUnknownSources (true) - per TR069.apk's
        # MDMFeatures: "1"/"true" -> disableunknownsource() -> clearUserRestriction
        # ("no_install_unknown_sources"), un-greying "Install unknown apps".
        # ("0"/"false" -> enableunknownsource() -> addUserRestriction, i.e. locks it.)
        (f"{root}.JSTB.Security.AccessControl.InstallUnknownSources", "xsd:boolean", "true", False),
        (f"{root}.JSTB.Security.AccessControl.InstallUnknownSources", "xsd:boolean", "1", False),
        (f"{root}.JSTB.Security.AccessControl.InstallUnknownSources", "xsd:string", "true", False),
        (f"{root}.JioSTB.Security.AccessControl.InstallUnknownSources", "xsd:boolean", "true", False),
        (f"{root}.JioSTB.Security.AccessControl.InstallUnknownSources", "xsd:boolean", "1", False),
        (f"{root}.JioSTB.Security.AccessControl.InstallUnknownSources", "xsd:string", "true", False),

        # FOTA Disable
        (f"{root}.JSTB.FOTA.Disable", "xsd:boolean", "true", False),
        (f"{root}.JioSTB.FOTA.Disable", "xsd:boolean", "true", False),
        (f"{root}.JioSTB.FOTA.Disable", "xsd:string", "true", False),

        # FOTA Downgrade Enable (Always enabled by default for FOTA/recovery downgrade flexibility)
        (f"{root}.JioSTB.FOTA.DowngradeEnable", "xsd:boolean", "true", False),
        (f"{root}.JioSTB.FOTA.DowngradeEnable", "xsd:string", "true", False),
        (f"{root}.JioSTB.FOTA.DowngradeValidityDate", "xsd:dateTime", "2037-12-31T23:59:59+0000", False),
        (f"{root}.JSTB.FOTA.DowngradeEnable", "xsd:boolean", "true", False),
        (f"{root}.JSTB.FOTA.DowngradeEnable", "xsd:string", "true", False),
        (f"{root}.JSTB.FOTA.DowngradeValidityDate", "xsd:dateTime", "2037-12-31T23:59:59+0000", False),

        # NTP Time Sync Repair (queued after ADB unlock so unsupported trees cannot block ADB)
        (f"{root}.Time.Enable", "xsd:boolean", "true", False),
        (f"{root}.Time.NTPServer1", "xsd:string", "time.google.com", False),
        (f"{root}.Time.NTPServer2", "xsd:string", "in.pool.ntp.org", False),
    ]
    if _cli_args.clu_probe:
        candidates.extend([
            (f"{root}.JioSTB.Debugging.CommandLine.Enable", "xsd:unsignedInt", "1", False),
            (f"{root}.JioSTB.Debugging.CommandLine.OnBootExecuteCmd", "xsd:string", "id", False),
            (f"{root}.JioSTB.Debugging.CommandLine.ValidityDate", "xsd:dateTime", "2037-12-31T23:59:59+0000", False),
            (f"{root}.JioSTB.Debugging.CommandLine.SaveToFile", "xsd:unsignedInt", "1", False),
        ])
    for name, ptype, val, is_adb in candidates:
        q.append({
            "type": "set_param",
            "name": name,
            "ptype": ptype,
            "val": val,
            "is_adb": is_adb,
            "desc": f"{name} = {val}"
        })
    return q

def _trigger_adb_probe(stb_ip):
    def _run():
        try:
            import time
            time.sleep(1.0)
            adb_bin = os.path.join(BASE_DIR, "bin", "adb.exe")
            if not os.path.exists(adb_bin):
                adb_bin = "adb"
            subprocess.run([adb_bin, "connect", f"{stb_ip}:5555"], capture_output=True, timeout=8)
            if stb_ip != "192.168.50.2":
                subprocess.run([adb_bin, "connect", "192.168.50.2:5555"], capture_output=True, timeout=5)
        except Exception:
            pass
    threading.Thread(target=_run, daemon=True).start()

def start_parallel_adb_poller(target_ip):
    def _poll():
        for _ in range(60):
            try:
                with socket.create_connection((target_ip, 5555), timeout=1.0):
                    log(f"*** [ADB] Port 5555 is OPEN on {target_ip}! Triggering ADB connect... ***", to_stdout=True)
                    _trigger_adb_probe(target_ip)
                    return
            except Exception:
                time.sleep(1.5)
    threading.Thread(target=_poll, daemon=True).start()

def send_next_task(s, cid, sess, dialect=None):
    d = dialect if dialect else sess.get("dialect", SoapDialect())
    rpc_sent = sess.get("rpc_total_sent", 0)
    if rpc_sent >= 80 and sess["tasks"]:
        log(f"{cid} [WARN] Session RPC cap (80) reached; closing session cleanly to prevent loop.")
        sess["tasks"].clear()
    if not sess["tasks"]:
        http_resp, resp_headers = build_cwmp_http_response(
            "HTTP/1.1 204 No Content",
            b"",
            keep_alive=(not FERROSTB_MODE),
        )
        s.sendall(http_resp)
        status_msg = "SUCCESS - ADB UNLOCKED!" if sess.get("adb_unlocked") else "FINISHED (ADB status uncertain)"
        log(f"{cid} <<< 204 session closed. Final Status: {status_msg}")
        if sess.get("adb_unlocked") and not sess.get("pre_unlocked"):
            dev_model = sess.get("model", "Jio STB")
            target_ip = cid.split(":")[0]
            banner = f"""
======================================================================
  🎉🎉🎉 SUCCESS: JIO STB ADB IS FULLY UNLOCKED! 🎉🎉🎉
======================================================================
  Device: {dev_model} (STB IP: {target_ip}:5555)

  ACTION REQUIRED ON YOUR TV SCREEN RIGHT NOW:
  1. Turn on your TV screen.
  2. A popup dialog will appear: "Allow USB debugging?".
  3. Check "Always allow from this computer" with your remote.
  4. Select "Allow" / "OK".

  NEXT STEP:
  Open a second Command Prompt / PowerShell window and run:
      adb connect {target_ip}:5555
      .\\1CLICK_POST_ADB_SETUP.bat
======================================================================
"""
            log(banner, to_stdout=True)
            _trigger_adb_probe(target_ip)
        log_packet("OUTGOING", cid, "HTTP/1.1 204 No Content", resp_headers, None, note=f"CWMP End of Session ({status_msg})")
        return
    
    task = sess["tasks"].pop(0)
    sess["rpc_total_sent"] = sess.get("rpc_total_sent", 0) + 1
    sess["current"] = task
    if FERROSTB_MODE:
        sess["rpc_counter"] = sess.get("rpc_counter", 0) + 1
        cmd_id = str(sess["rpc_counter"])
    else:
        cmd_id = str(uuid.uuid4().int % 100000)
    
    if task.get("type") == "get_names":
        soap_str = get_param_names_xml(d, cmd_id, task["path"], task["next_level"])
    elif task.get("type") == "set_param":
        soap_str = set_single_param_xml(d, cmd_id, task["name"], task["ptype"], task["val"])
    else:
        soap_str = make_set_params_xml(task.get("params", []), cmd_id, d)
        
    resp_xml = soap_str.encode("utf-8")
    http_resp, resp_headers = build_cwmp_http_response("HTTP/1.1 200 OK", resp_xml, keep_alive=True)
    s.sendall(http_resp)
    log(f"{cid} <<< RPC [{task['desc']}] id={cmd_id}")
    log_packet("OUTGOING", cid, "HTTP/1.1 200 OK", resp_headers, resp_xml, note=f"CWMP RPC [{task['desc']}]")

def extract_tls_sni(buf):
    """Extract SNI hostname from a raw TLS ClientHello packet without consuming the stream."""
    try:
        if len(buf) < 43 or buf[0] != 0x16 or buf[5] != 0x01:
            return None
        pos = 9 + 2 + 32
        sid_len = buf[pos]
        pos += 1 + sid_len
        if pos + 2 > len(buf):
            return None
        cs_len = int.from_bytes(buf[pos:pos + 2], "big")
        pos += 2 + cs_len
        if pos + 1 > len(buf):
            return None
        cm_len = buf[pos]
        pos += 1 + cm_len
        if pos + 2 > len(buf):
            return None
        ext_total = int.from_bytes(buf[pos:pos + 2], "big")
        pos += 2
        ext_end = min(pos + ext_total, len(buf))
        while pos + 4 <= ext_end:
            ext_type = int.from_bytes(buf[pos:pos + 2], "big")
            ext_len = int.from_bytes(buf[pos + 2:pos + 4], "big")
            pos += 4
            next_pos = pos + ext_len
            if next_pos > ext_end:
                break
            if ext_type == 0x0000 and ext_len >= 5:
                sni_pos = pos + 2
                while sni_pos + 3 <= next_pos:
                    name_type = buf[sni_pos]
                    name_len = int.from_bytes(buf[sni_pos + 1:sni_pos + 3], "big")
                    sni_pos += 3
                    if sni_pos + name_len > next_pos:
                        break
                    if name_type == 0x00:
                        return buf[sni_pos:sni_pos + name_len].decode("utf-8", errors="replace")
                    sni_pos += name_len
            pos = next_pos
    except Exception:
        pass
    return None

def peek_tls_sni(conn):
    """Non-destructive MSG_PEEK on first bytes of incoming TCP socket to identify TLS SNI."""
    old_to = None
    try:
        old_to = conn.gettimeout()
        conn.settimeout(0.4)
        hello = conn.recv(2048, socket.MSG_PEEK)
        if len(hello) >= 5 and hello[0] == 0x16:
            return extract_tls_sni(hello) or "no-sni"
        if len(hello) >= 4:
            return "non-tls"
    except Exception:
        pass
    finally:
        try:
            conn.settimeout(old_to)
        except Exception:
            pass
    return "unknown"

_PORT443_SNIS_LOGGED = set()

def handle(conn, addr):
    try:
        srv_port = conn.getsockname()[1]
    except Exception:
        srv_port = "?"
    is_tr069_port = srv_port in (80, 7443, 7547, 8080, 8443, 9443)
    cid = f"{addr[0]}:{addr[1]} [:{srv_port}]"
    log(f"TCP connect from {cid}", to_stdout=is_tr069_port)
    sni_label = peek_tls_sni(conn)
    if sni_label == "non-tls":
        s = conn
        log(f"HTTP (plain/no-ssl) ok {cid}", to_stdout=is_tr069_port)
        if is_tr069_port and addr[0] not in ("127.0.0.1", "::1"):
            start_parallel_adb_poller(addr[0])
    elif NO_SSL:
        log(
            f"[NO-SSL] Rejected TLS ClientHello from {cid} [sni={sni_label}] (SSL/keys disabled -- waiting for plain HTTP fallback)",
            to_stdout=is_tr069_port,
        )
        try: conn.close()
        except: pass
        return
    else:
        client_ctx = get_client_context(addr[0])
        if client_ctx is None:
            log(f"TLS fail {cid} [sni={sni_label}]: no SSL certificate context loaded", to_stdout=is_tr069_port)
            try: conn.close()
            except: pass
            return
        try:
            s = client_ctx.wrap_socket(conn, server_side=True)
            active_name = get_cert_name(client_ctx)
            log(f"TLS ok {cid} [{active_name}] [sni={sni_label}]", to_stdout=is_tr069_port)
            if is_tr069_port and addr[0] not in ("127.0.0.1", "::1"):
                start_parallel_adb_poller(addr[0])
        except Exception as e:
            if is_tr069_port:
                err_str = str(e)
                log(f"TLS fail {cid} [sni={sni_label}]: {type(e).__name__}: {err_str}", to_stdout=True)
                if "CERTIFICATE_EXPIRED" in err_str.upper():
                    log(f"{cid} [!] CLOCK/NTP MISMATCH: STB clock is outside cert validity window (e.g. 1970 or pre-May 2025). Ensure UDP 123 NTP is reaching captive_lab/captive_wifi_lab and w32time is stopped.", to_stdout=True)
                if "CERTIFICATE_UNKNOWN" in err_str or "CERTIFICATE_EXPIRED" in err_str.upper() or "SSL" in type(e).__name__:
                    switched_to = switch_client_context(addr[0], client_ctx)
                    if switched_to:
                        log(f"{cid} [!] STB TR-069 rejected active certificate ({get_cert_name(client_ctx)}). Automatically switched to {switched_to} for next connection (retry in ~10s)!", to_stdout=True)
                    elif is_both_certs_rejected(addr[0]):
                        log(f"{cid} [!] PATCHED OR UNRECOGNIZED CERT PINNING: STB rejected all available chains (eMudhra, RILROOTCA-2009, RILROOTCA-2024). Try Mode [9] Disable SSL (No Keys / Plain HTTP) to test HTTP fallback.", to_stdout=True)
                    else:
                        active_name = get_cert_name(client_ctx)
                        lock_note = " (manual lock active -- auto-switch disabled)" if LOCK_CERT else ""
                        log(f"{cid} [!] STB TR-069 rejected {active_name} cert{lock_note}.", to_stdout=True)
            else:
                # 3rd-party Android app (Google services, Jio ads, analytics) probed port 443 with public CAs.
                # Log quietly once per unique SNI to mock_acs.log so user terminal stdout stays clean.
                if len(_PORT443_SNIS_LOGGED) < 60 and sni_label not in _PORT443_SNIS_LOGGED:
                    _PORT443_SNIS_LOGGED.add(sni_label)
                    log(f"TLS fail {cid} [sni={sni_label}]: {type(e).__name__}: {e} (port {srv_port} background app traffic)", to_stdout=False)
            try: conn.close()
            except: pass
            return

    rf = s.makefile("rb")
    conn_sess = None
    has_challenged = False
    try:
        while True:
            req = read_http(rf)
            if req is None:
                log(f"{cid} closed by peer", to_stdout=is_tr069_port)
                break
            
            reqline, headers, body = req
            path = reqline.split(" ")[1] if len(reqline.split(" ")) > 1 else ""
            body_str = body.decode('utf-8', errors='ignore')
            cookie = parse_cookie(headers)
            has_auth = "authorization" in headers
            
            # Detailed Packet & Network Request Logging for Remote Session Analysis
            log_packet("INCOMING", cid, reqline, headers, body, note="CWMP Request from STB")
            show_in_console = is_tr069_port or ("network/check" in path) or ("request_account" in path)
            log(f"{cid} >>> {reqline} clen={len(body)} cookie={cookie or 'NONE'}{' [AUTH]' if has_auth else ''}", to_stdout=show_in_console)
            
            # ---- NETWORK CHECK BYPASS ----
            if "network/check" in path:
                nb = ('{"Network":"%s"}' % _forge_netcheck()).encode()
                date_hdr = get_http_date().encode()
                resp_headers = {
                    "Server": "nginx/1.30.1",
                    "Date": date_hdr.decode(),
                    "Content-Type": "application/json",
                    "Content-Length": str(len(nb)),
                    "Connection": "keep-alive"
                }
                resp = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Server: nginx/1.30.1\r\n"
                    b"Date: " + date_hdr + b"\r\n"
                    b"Content-Type: application/json\r\n"
                    b"Content-Length: " + str(len(nb)).encode() + b"\r\n"
                    b"Connection: keep-alive\r\n\r\n" + nb
                )
                s.sendall(resp)
                log(f"{cid} <<< netcheck bypass")
                log_packet("OUTGOING", cid, "HTTP/1.1 200 OK", resp_headers, nb, note="Network Check Bypass Response")
                continue

            # ---- JMSC200A / AIRFIBER BOOTSTRAP ACCOUNT REQUEST ----
            if "request_account" in path:
                scheme = "http" if NO_SSL else "https"
                body_resp = f'{{"status":"SUCCESS","acsUrl":"{scheme}://acs.oss.jio.com:8443/ftacs-digest/ACS"}}'.encode("utf-8")
                date_hdr = get_http_date().encode()
                resp_headers = {
                    "Server": "nginx/1.30.1",
                    "Date": date_hdr.decode(),
                    "Content-Type": "application/json",
                    "Content-Length": str(len(body_resp)),
                    "Connection": "keep-alive"
                }
                resp = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Server: nginx/1.30.1\r\n"
                    b"Date: " + date_hdr + b"\r\n"
                    b"Content-Type: application/json\r\n"
                    b"Content-Length: " + str(len(body_resp)).encode() + b"\r\n"
                    b"Connection: keep-alive\r\n\r\n" + body_resp
                )
                s.sendall(resp)
                log(f"{cid} <<< bootstrap account response (acsUrl -> :8443)")
                log_packet("OUTGOING", cid, "HTTP/1.1 200 OK", resp_headers, body_resp, note="Bootstrap Account Response")
                continue
            
            # ---- HTTP DIGEST AUTH CHALLENGE (RELAY ONLY) ----
            # Real Jio ACS only challenges when online relaying.
            # IN OFFLINE STANDALONE MODE: ZERO 401 CHALLENGE!
            # FerroSTB architecture proves 100% reliability with direct 200 OK InformResponse across all models.
            enable_401 = (
                (_cli_args.challenge_401 or os.environ.get("ENABLE_401_CHALLENGE", "").lower() in ("1", "true", "yes") or _cli_args.relay)
                and not _cli_args.no_401
            )
            if UPSTREAM_ONLINE and enable_401 and not has_auth and (is_cwmp_inform(body_str) or len(body) > 0):
                try:
                    log(f"{cid} [RELAY] Forwarding Inform to Real Jio ACS for genuine 401 challenge...")
                    status, reason, resp_headers_list, resp_body = forward_to_real_acs("POST", path, headers, body)
                    if status == 401:
                        out = [f"HTTP/1.1 {status} {reason}"]
                        for k, v in resp_headers_list:
                            if k.lower() in ("transfer-encoding", "connection"): continue
                            out.append(f"{k}: {v}")
                        out.append(f"Content-Length: {len(resp_body)}")
                        out.append("Connection: keep-alive")
                        challenge_resp = ("\r\n".join(out) + "\r\n\r\n").encode("latin1") + resp_body
                        s.sendall(challenge_resp)
                        log(f"{cid} <<< [RELAY] Relayed authentic 401 Digest Challenge from Real Jio ACS")
                        log_packet("OUTGOING", cid, f"HTTP/1.1 {status} {reason}", dict(resp_headers_list), resp_body, note="Relayed 401 Challenge from Real ACS")
                        continue
                except Exception as e:
                    log(f"{cid} [WARN] Upstream relay failed ({e}), falling back to direct Zero-401 InformResponse")

            # ---- OFFLINE LOCAL DIGEST AUTH CHALLENGE (--local-401) ----
            if LOCAL_401 and not has_auth and not has_challenged and is_cwmp_inform(body_str):
                should_challenge = True
                now_ts = time.time()
                with CHALLENGED_LOCK:
                    last_ts = CHALLENGED_IPS.get(addr[0], 0.0)
                    if (now_ts - last_ts) < 2.0:
                        should_challenge = False
                    else:
                        CHALLENGED_IPS[addr[0]] = now_ts
                if should_challenge:
                    nonce = uuid.uuid4().hex
                    has_challenged = True
                    date_hdr = get_http_date()
                    www_auth = f'Digest realm="{REALM}", qop="auth", nonce="{nonce}", opaque="{OPAQUE}"'
                    challenge_headers = {
                        "Server": "nginx/1.30.1",
                        "Date": date_hdr,
                        "WWW-Authenticate": www_auth,
                        "Content-Length": "0",
                        "Connection": "keep-alive",
                    }
                    challenge_resp = (
                        b"HTTP/1.1 401 Unauthorized\r\n"
                        b"Server: nginx/1.30.1\r\n"
                        b"Date: " + date_hdr.encode() + b"\r\n"
                        b"WWW-Authenticate: " + www_auth.encode() + b"\r\n"
                        b"Content-Length: 0\r\n"
                        b"Connection: keep-alive\r\n\r\n"
                    )
                    s.sendall(challenge_resp)
                    log(f"{cid} <<< [LOCAL-401] Issued Digest Challenge (realm={REALM})")
                    log_packet("OUTGOING", cid, "HTTP/1.1 401 Unauthorized", challenge_headers, b"", note="Offline Local 401 Digest Challenge")
                    continue

            # ---- CWMP: INFORM ----
            if is_cwmp_inform(body_str):
                req_id = extract_cwmp_id(body_str)
                
                dev_meta = extract_device_info(body_str)
                dev_desc = " ".join([f"{k}={v}" for k, v in dev_meta.items() if v]) or "Unknown"
                log(f"{cid} [INFORM] Device Info: {dev_desc}")
                
                if has_auth:
                    auth_params = extract_auth_params(headers.get("authorization", ""))
                    user_str = auth_params.get("username", "unknown")
                    uri_str = auth_params.get("uri", "")
                    nc_str = auth_params.get("nc", "")
                    log(f"{cid} [AUTH] Client authenticated via HTTP Digest: username='{user_str}', uri='{uri_str}', nc={nc_str}")
                
                dialect = detect_dialect(body_str)
                session_id = uuid.uuid4().hex[:16]
                jsession = f"{session_id}.nvmbdprv126605"
                device_key = dev_meta.get("SerialNumber") or addr[0]
                already_unlocked = is_device_unlocked(device_key)
                conn_sess = {
                    "tasks": [] if already_unlocked else init_task_queue(dialect),
                    "current": None,
                    "dialect": dialect,
                    "adb_unlocked": already_unlocked,
                    "pre_unlocked": already_unlocked,
                    "device_key": device_key,
                    "discovered_branches": set(),
                    "queued_tasks": set(),
                    "model": dev_meta.get("ProductClass", "Jio STB"),
                    "rpc_counter": 0,
                }
                if already_unlocked:
                    log(f"{cid} [SKIP] Device '{device_key}' already ADB-unlocked this run; closing with empty queue to break Inform loop.")
                for _t in conn_sess["tasks"]:
                    _key = (_t.get("type"), _t.get("path") or _t.get("name"), _t.get("val"))
                    conn_sess["queued_tasks"].add(_key)
                    if _t.get("type") == "get_names" and _t.get("path"):
                        conn_sess["discovered_branches"].add(_t["path"])
                with SESSIONS_LOCK:
                    SESSIONS[session_id] = conn_sess
                    SESSIONS[jsession] = conn_sess
                    SESSIONS[addr[0]] = conn_sess  # IP fallback for JMSD200 and boxes that drop cookies
                    if cookie:
                        SESSIONS[cookie] = conn_sess
                
                relayed_inform = False
                # Upstream Inform Relay if online and authenticated (ONLY if explicitly enabled)
                relay_enabled = _cli_args.relay or os.environ.get("ENABLE_UPSTREAM_RELAY", "").lower() in ("1", "true", "yes")
                if relay_enabled and UPSTREAM_ONLINE and has_auth:
                    try:
                        log(f"{cid} [RELAY] Forwarding authenticated Inform to Real Jio ACS...")
                        status, reason, resp_headers_list, resp_body = forward_to_real_acs("POST", path, headers, body)
                        if status == 200:
                            out = [f"HTTP/1.1 {status} {reason}"]
                            for k, v in resp_headers_list:
                                if k.lower() in ("transfer-encoding", "connection"): continue
                                out.append(f"{k}: {v}")
                            out.append(f"Content-Length: {len(resp_body)}")
                            out.append("Connection: keep-alive")
                            s.sendall(("\r\n".join(out) + "\r\n\r\n").encode("latin1") + resp_body)
                            log(f"{cid} <<< [RELAY] Relayed authentic 200 OK InformResponse from Real Jio ACS")
                            log_packet("OUTGOING", cid, f"HTTP/1.1 {status} {reason}", dict(resp_headers_list), resp_body, note="Relayed InformResponse from Real ACS")
                            relayed_inform = True
                            continue
                    except Exception as e:
                        log(f"{cid} [WARN] Upstream Inform relay failed ({e}), using local InformResponse fallback")
                
                # Standalone InformResponse (FerroSTB/GenieACS headers by default; Undertow opt-in)
                if not relayed_inform:
                    resp_xml = inform_response_xml(dialect, req_id).encode("utf-8")
                    http_resp, resp_headers = build_cwmp_http_response(
                        "HTTP/1.1 200 OK",
                        resp_xml,
                        session_cookie=session_id,
                        keep_alive=True,
                    )
                    s.sendall(http_resp)
                    mode_tag = "FERROSTB" if FERROSTB_MODE else "STANDALONE"
                    log(f"{cid} <<< [{mode_tag}] InformResponse (ID={req_id}, root={dialect.root}, cookie={session_id}, style={HEADER_STYLE})")
                    log_packet("OUTGOING", cid, "HTTP/1.1 200 OK", resp_headers, resp_xml, note=f"Local {mode_tag} InformResponse ({HEADER_STYLE})")
                    continue
            
            # ---- CWMP: GETRPCMETHODS (OPTIONAL CPE QUERY) ----
            if "GetRPCMethods" in body_str:
                rpc_id = extract_cwmp_id(body_str)
                dialect = conn_sess.get("dialect") if conn_sess else detect_dialect(body_str)
                rpc_xml = (
                    f"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n"
                    f"<{dialect.env}:Envelope xmlns:{dialect.enc}=\"http://schemas.xmlsoap.org/soap/encoding/\" "
                    f"xmlns:{dialect.env}=\"http://schemas.xmlsoap.org/soap/envelope/\" "
                    f"xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\" "
                    f"xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" "
                    f"xmlns:cwmp=\"{dialect.cwmp_ns}\">\r\n"
                    f"<{dialect.env}:Header><cwmp:ID {dialect.env}:mustUnderstand=\"1\">{rpc_id}</cwmp:ID></{dialect.env}:Header>\r\n"
                    f"<{dialect.env}:Body><cwmp:GetRPCMethodsResponse>\r\n"
                    f"<MethodList {dialect.enc}:arrayType=\"xsd:string[4]\">\r\n"
                    f"<string>GetRPCMethods</string>\r\n"
                    f"<string>SetParameterValues</string>\r\n"
                    f"<string>GetParameterValues</string>\r\n"
                    f"<string>Inform</string>\r\n"
                    f"</MethodList>\r\n"
                    f"</cwmp:GetRPCMethodsResponse></{dialect.env}:Body>\r\n"
                    f"</{dialect.env}:Envelope>"
                ).encode("utf-8")
                http_resp, resp_headers = build_cwmp_http_response("HTTP/1.1 200 OK", rpc_xml, keep_alive=True)
                s.sendall(http_resp)
                log(f"{cid} <<< GetRPCMethodsResponse")
                log_packet("OUTGOING", cid, "HTTP/1.1 200 OK", resp_headers, rpc_xml, note="GetRPCMethodsResponse")
                continue
            
            # ---- CWMP: STATE MACHINE & SESSION HIJACK ----
            # Match session: by Cookie (GenieACS session style), connection session, or IP (JMSD200 style)
            sess = SESSIONS.get(cookie) if cookie else conn_sess
            if not sess and addr[0] in SESSIONS:
                sess = SESSIONS[addr[0]]
            if sess:
                dialect = sess.get("dialect", SoapDialect())
                # Empty POST from CPE indicates ACS turn -> HIJACK POINT!
                if len(body) == 0:
                    log(f"{cid} [HIJACK POINT] STB ready for commands -> Injecting local CWMP RPC queue")
                    send_next_task(s, cid, sess, dialect)
                    continue
                
                # Handle Response to previous RPC
                current = sess.get("current")
                if "SetParameterValuesResponse" in body_str:
                    if current and current.get("is_adb"):
                        sess["adb_unlocked"] = True
                        mark_device_unlocked(sess.get("device_key"))
                        log(f"{cid} *** SUCCESS! STB ACCEPTED {current['desc']}! ADB IS FULLY UNLOCKED! ***")
                    else:
                        log(f"{cid} [OK] STB accepted: {current['desc'] if current else 'task'}")
                elif "GetParameterNamesResponse" in body_str:
                    params = parse_parameter_names(body_str)
                    log(f"{cid} [DISCOVERY] STB returned {len(params)} parameter paths:")
                    discovered = sess.setdefault("discovered_branches", set())
                    queued = sess.setdefault("queued_tasks", set())
                    was_shallow = bool(current and current.get("next_level"))
                    new_actions = []

                    def _queue_unique(act):
                        key = (act.get("type"), act.get("path") or act.get("name"), act.get("val"))
                        if key in queued:
                            return
                        queued.add(key)
                        new_actions.append(act)

                    for name, writable in params:
                        log(f"{cid}   -> {name} (writable={writable})")
                        low = name.lower()
                        if name.endswith('.'):
                            # Only expand sub-branches discovered from a shallow (NextLevel=true) query.
                            # NextLevel=false queries already returned the full subtree recursively.
                            if was_shallow and any(k in low for k in ["jstb", "jio", "usb", "fota", "debug", "stb", "x_"]) and name not in discovered:
                                discovered.add(name)
                                _queue_unique({"type": "get_names", "path": name, "next_level": False, "desc": f"Sub-tree ({name})"})
                        else:
                            # Skip non-ADB Debugging.log.*.LogValidityDate / SSUConfigDate noise (triggers 9007 loops)
                            if "debugging.log." in low or "ssuconfigdate" in low or ("command." in low and not _cli_args.clu_probe):
                                continue
                            if ("usb" in low and "date" in low) or "debugvaliditydate" in low:
                                _queue_unique({"type": "set_param", "name": name, "ptype": "xsd:dateTime", "val": "2037-12-31T23:59:59+0000", "is_adb": False, "desc": f"Discovered {name}"})
                                _queue_unique({"type": "set_param", "name": name, "ptype": "xsd:string", "val": "2037-01-01_00:00:00", "is_adb": False, "desc": f"Discovered {name}"})
                                _queue_unique({"type": "set_param", "name": name, "ptype": "xsd:string", "val": "31-12-2037 23:59:59", "is_adb": False, "desc": f"Discovered {name}"})
                            elif "usbdebugging" in low or ("adb" in low and writable):
                                _queue_unique({"type": "set_param", "name": name, "ptype": "xsd:boolean", "val": "true", "is_adb": True, "desc": f"Discovered {name}"})
                                _queue_unique({"type": "set_param", "name": name, "ptype": "xsd:boolean", "val": "1", "is_adb": True, "desc": f"Discovered {name}"})
                            elif "fota" in low and "disable" in low:
                                _queue_unique({"type": "set_param", "name": name, "ptype": "xsd:boolean", "val": "true", "is_adb": False, "desc": f"Discovered {name}"})
                            elif "fota" in low and "downgradeenable" in low:
                                _queue_unique({"type": "set_param", "name": name, "ptype": "xsd:boolean", "val": "true", "is_adb": False, "desc": f"Discovered {name}"})
                                _queue_unique({"type": "set_param", "name": name, "ptype": "xsd:string", "val": "true", "is_adb": False, "desc": f"Discovered {name}"})
                            elif "fota" in low and "downgradevaliditydate" in low:
                                _queue_unique({"type": "set_param", "name": name, "ptype": "xsd:dateTime", "val": "2037-12-31T23:59:59+0000", "is_adb": False, "desc": f"Discovered {name}"})
                    for a in reversed(new_actions):
                        sess["tasks"].insert(0, a)
                else:
                    # SOAP Fault or error
                    code, msg, param = extract_fault(body_str)
                    task_desc = current['desc'] if current else 'task'
                    log(f"{cid} *** SOAP FAULT on [{task_desc}]: Code={code}, Error='{msg}', Param='{param}' ***")
                    
                    if code == "9005" and "FOTA.Disable" in (param or ""):
                        log(f"{cid} [NOTE] Device.JioSTB.FOTA.Disable is not in this model's schema (e.g. SDMC JHS C200).")
                        log(f"{cid} [NOTE] Normal and safe! ADB is already unlocked; disable FOTA packages via ADB commands.")
                
                # Proceed to next task in session
                send_next_task(s, cid, sess, dialect)
                continue
            
            # ---- Unknown / Empty POST without active session ----
            http_resp, resp_headers = build_cwmp_http_response(
                "HTTP/1.1 204 No Content",
                b"",
                keep_alive=(not FERROSTB_MODE),
            )
            s.sendall(http_resp)
            log(f"{cid} <<< 204 No Content (untracked session)", to_stdout=is_tr069_port)
            log_packet("OUTGOING", cid, "HTTP/1.1 204 No Content", resp_headers, None, note="204 Untracked Session")
            continue

    except Exception as e:
        log(f"{cid} handle error: {type(e).__name__}: {e}")
    finally:
        try: s.close()
        except: pass

def serve_port(port):
    try:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((BIND_ADDR, port))
        srv.listen(64)
        log(f"### listening on {BIND_ADDR}:{port} ###")
        while True:
            try:
                conn, addr = srv.accept()
                threading.Thread(target=handle, args=(conn, addr), daemon=True).start()
            except Exception as e:
                log(f"accept error on port {port}: {e}")
    except Exception as e:
        log(f"[ERROR] Could not bind port {port}: {e}")

def main():
    global UPSTREAM_ONLINE
    try:
        log("==========================================================")
        log("  Jio STB Universal Mock ACS (Relay + Standalone Dual)    ")
        log(f"  Packet Log: {PACKET_LOG_FILE}")
        
        with CLIENT_CERT_LOCK:
            CLIENT_CERT_MAP.clear()
            FAILED_CERTS_BY_IP.clear()
            PATCHED_WARNED_IPS.clear()

        if NO_SSL:
            log(f"  Target STB Family: {TARGET_MODEL.upper()} Series (SSL DISABLED)")
            log("  SSL Mode: DISABLED (No Keys / Plain HTTP Fallback Only)")
        else:
            initial_cert = get_cert_name(get_client_context("0.0.0.0"))
            lock_label = "LOCKED (Manual Single-Cert)" if LOCK_CERT else "Triple Auto-Switch Enabled"
            log(f"  Target STB Family: {TARGET_MODEL.upper()} Series ({lock_label})")
            log(f"  Initial Certificate: {initial_cert} ({os.path.basename(CERT_FILE)})")
            log("  Available Chains: eMudhra + RILROOTCA (2009) + RILROOTCA-2024")
            if LOCK_CERT:
                log("  Runtime Failover: Disabled (--lock-cert / manual cert attack mode)")
            else:
                log("  Runtime Failover: Auto-switch across eMudhra -> RILROOTCA (2009) -> RILROOTCA-2024 on TLS alert")
        
        # Upstream relay is opt-in; default is rock-solid offline standalone (GenieACS/FerroSTB header parity)
        relay_requested = _cli_args.relay or os.environ.get("ENABLE_UPSTREAM_RELAY", "").lower() in ("1", "true", "yes")
        if relay_requested:
            via_str = f" via proxy {UPSTREAM_PROXY}" if UPSTREAM_PROXY else ""
            log(f"  Checking upstream connectivity to Real Jio ACS ({REAL_ACS_IP}:{REAL_ACS_PORT}{via_str})...")
            UPSTREAM_ONLINE = test_upstream_connectivity(timeout=1.5)
            if UPSTREAM_ONLINE:
                challenge_str = "w/ 401 Digest Relay" if not _cli_args.no_401 else "Zero-401 Mode"
                log(f"  [+] Mode: ONLINE RELAY ({challenge_str} - Upstream ACS Reachable)")
            else:
                log("  [!] Mode: OFFLINE STANDALONE (Upstream ACS Unreachable - Falling back to local unlock)")
        else:
            UPSTREAM_ONLINE = False
            if LOCAL_401:
                log(f"  [+] Mode: OFFLINE LOCAL 401 DIGEST (Simulated CPEDigestLogin | headers={HEADER_STYLE})")
            elif FERROSTB_MODE:
                log("  [+] Mode: FERROSTB PARITY (Win7 Safe | Strict GenieACS Headers + Single Session Cookie)")
            else:
                log(f"  [+] Mode: STANDALONE OFFLINE (Zero-401 Direct Unlock | headers={HEADER_STYLE})")

        # Initialize packet log file immediately so all diagnostic files exist on startup
        try:
            with open(PACKET_LOG_FILE, "a", encoding="utf-8") as pf:
                mode_str = "ONLINE RELAY" if UPSTREAM_ONLINE else "OFFLINE STANDALONE"
                pf.write(f"# --- Jio STB Universal Mock ACS Packet Log Session Started: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')} ---\n# Target: {TARGET_MODEL.upper()} | Mode: {mode_str}\n\n")
        except Exception:
            pass
        log("==========================================================")
        log("  >>> ACTION REQUIRED: POWER-CYCLE (REBOOT) THE JIO STB NOW <<<")
        log("  1. Unplug the STB power cable from the back.")
        log("  2. Wait 5 seconds, then plug it back in.")
        log("  * The STB TR-069 CWMP client ONLY connects during bootup!")
        log("  * Troubleshooting: If no connections appear after 90 seconds,")
        log("    temporarily turn OFF Windows Defender Firewall or pause antivirus.")
        log("  * No Factory Reset Required: Un-reset and reset STBs are both supported seamlessly.")
        log("  * Dual-Cert Auto Fallback: If your STB model pins RILROOTCA (JMSC) or eMudhra (JHS/JMSD),")
        log("    the server auto-detects and switches certificates within 10-15 seconds automatically!")
        log("==========================================================")
        
        threads = []
        for p in PORTS:
            t = threading.Thread(target=serve_port, args=(p,), daemon=True)
            t.start()
            threads.append(t)
        
        while True:
            threading.Event().wait(1.0)
            
    except KeyboardInterrupt:
        log("Mock ACS stopped by user.")
    except Exception as e:
        err_msg = f"[FATAL CRASH] {type(e).__name__}: {e}\n{traceback.format_exc()}"
        log(err_msg)
        print("\n" + err_msg)
        try:
            input("\nPress Enter to exit...")
        except Exception:
            pass

if __name__ == "__main__":
    main()
