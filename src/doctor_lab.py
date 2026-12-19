#!/usr/bin/env python3
"""
Pre-flight diagnostic and CWMP chain simulator for Jio STB Toolkit Pro.

Modes:
  python doctor_lab.py             # Check certs, host services, ports, and run synthetic self-test
  python doctor_lab.py --quick     # Only check local certs, host services, and port state
  python doctor_lab.py --simulate  # Send synthetic TLS+SOAP Inform against live/in-process mock_acs
"""

import argparse
import os
import re
import socket
import ssl
import subprocess
import sys
import threading
import time

from runtime_paths import APP_DIR, LOGS_DIR, ensure_runtime_dirs
from secret_store import acs_host, acs_path

ensure_runtime_dirs()
BASE_DIR = str(APP_DIR)


def tcp_open(host, port, timeout=0.6):
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except Exception:
        return False


def udp_bindable(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind(("0.0.0.0", int(port)))
        return True
    except OSError:
        return False
    finally:
        try:
            s.close()
        except Exception:
            pass


def check_windows_service_state(name):
    if sys.platform != "win32":
        return "n/a"
    try:
        res = subprocess.run(["sc", "query", name], capture_output=True, text=True, timeout=4, stdin=subprocess.DEVNULL)
        for line in res.stdout.splitlines():
            if "STATE" in line:
                return line.split(":", 1)[-1].strip()
    except Exception:
        pass
    return "unknown"


def check_certs():
    print("\n[1/4] Certificate Chains:")
    ok = True
    for fname, label in [
        ("forged_chain.pem", "eMudhra JHS Chain"),
        ("acs_chain.pem", "RILROOTCA JMS Chain"),
    ]:
        p = os.path.join(BASE_DIR, fname)
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            if os.path.exists(p):
                ctx.load_cert_chain(p)
                print(f"  [PASS] {fname} ({label}) loaded from disk")
            else:
                from cert_vault import load_cert_chain_from_vault
                load_cert_chain_from_vault(ctx, fname)
                print(f"  [PASS] {fname} ({label}) loaded cleanly from encrypted vault")
        except Exception as e:
            print(f"  [FAIL] {fname} invalid: {e}")
            ok = False
    return ok


def check_ports_and_services():
    print("\n[2/4] Windows Services & Host Ports:")
    w32 = check_windows_service_state("w32time")
    ics = check_windows_service_state("SharedAccess")
    if sys.platform == "win32":
        print(f"  [*] w32time (Windows Time):      {w32}")
        print(f"  [*] SharedAccess (ICS/Hotspot):  {ics}")

    for port, desc in [(53, "DNS UDP"), (67, "DHCP UDP"), (123, "NTP UDP")]:
        free = udp_bindable(port)
        state = "FREE (ready for lab)" if free else "IN USE (likely active lab, w32time, or ICS)"
        print(f"  [*] UDP :{port:<5} ({desc:<8}) -> {state}")

    for port, desc in [(80, "Captive HTTP"), (7443, "CWMP Alt"), (8443, "CWMP Primary"), (9443, "CWMP Secondary")]:
        listening = tcp_open("127.0.0.1", port)
        state = "LISTENING" if listening else "IDLE (ready to bind)"
        print(f"  [*] TCP :{port:<5} ({desc:<14}) -> {state}")


def _send_synthetic_cwmp_session(port):
    """Run a TLS + SOAP Inform -> Empty POST -> SetParameterValues check against mock_acs."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    # Unique serial per run: mock_acs remembers unlocked devices (to break its own
    # Inform-loop against real STBs) across process restarts via unlocked_devices.json,
    # so a fixed "SIM999" here gets short-circuited with an empty RPC queue on every
    # run after the first, failing this self-test for a reason unrelated to real health.
    sim_serial = f"SIM{int(time.time() * 1000) % 1000000}"
    inform_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/" '
        'xmlns:soap-enc="http://schemas.xmlsoap.org/soap/encoding/" '
        'xmlns:cwmp="urn:dslforum-org:cwmp-1-0">'
        '<soap-env:Header><cwmp:ID soap-env:mustUnderstand="1">1001</cwmp:ID></soap-env:Header>'
        '<soap-env:Body><cwmp:Inform>'
        '<DeviceId><Manufacturer>TEST</Manufacturer><OUI>000000</OUI>'
        f'<ProductClass>JMSC200A</ProductClass><SerialNumber>{sim_serial}</SerialNumber></DeviceId>'
        '<Event soap-enc:arrayType="cwmp:EventStruct[1]"><EventStruct><EventCode>1 BOOT</EventCode><CommandKey></CommandKey></EventStruct></Event>'
        '<MaxEnvelopes>1</MaxEnvelopes><CurrentTime>2026-12-07T00:00:00Z</CurrentTime><RetryCount>0</RetryCount>'
        '<ParameterList soap-enc:arrayType="cwmp:ParameterValueStruct[1]">'
        '<ParameterValueStruct><Name>Device.DeviceInfo.SoftwareVersion</Name><Value>19.3.1</Value></ParameterValueStruct>'
        '</ParameterList></cwmp:Inform></soap-env:Body></soap-env:Envelope>'
    ).encode("utf-8")

    def read_http_resp(sock_file):
        status_line = sock_file.readline().decode("latin1").strip()
        hdrs = {}
        while True:
            h = sock_file.readline()
            if not h or h in (b"\r\n", b"\n"):
                break
            k, _, v = h.decode("latin1").partition(":")
            hdrs[k.strip().lower()] = v.strip()
        clen = int(hdrs.get("content-length", "0"))
        body = sock_file.read(clen) if clen else b""
        return status_line, hdrs, body.decode("utf-8", errors="replace")

    with ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=5), server_hostname=acs_host()) as tls:
        rf = tls.makefile("rb")
        req1 = (
            f"POST {acs_path()} HTTP/1.1\r\nHost: {acs_host()}:{port}\r\n"
            f"Content-Type: text/xml; charset=utf-8\r\nContent-Length: {len(inform_xml)}\r\n"
            f"Connection: keep-alive\r\n\r\n"
        ).encode("ascii") + inform_xml
        tls.sendall(req1)
        st1, hdr1, body1 = read_http_resp(rf)
        assert "200 OK" in st1 and "InformResponse" in body1, f"Inform failed: {st1} {body1[:200]}"
        cookie = hdr1.get("set-cookie", "").split(";")[0]

        seen_params = []
        next_req = (
            f"POST {acs_path()} HTTP/1.1\r\nHost: {acs_host()}:{port}\r\n"
            f"{'Cookie: ' + cookie + chr(13) + chr(10) if cookie else ''}"
            f"Content-Length: 0\r\nConnection: keep-alive\r\n\r\n"
        ).encode("ascii")

        for _ in range(40):
            tls.sendall(next_req)
            st, _, body = read_http_resp(rf)
            if "204 No Content" in st or not body.strip():
                break
            m = re.search(r"<cwmp:ID[^>]*>([^<]+)</cwmp:ID>", body)
            cmd_id = m.group(1) if m else "1"
            for pname in re.findall(r"<ParameterValueStruct><Name>([^<]+)</Name>", body):
                seen_params.append(pname)
            if "GetParameterNames" in body:
                ack_xml = (
                    f'<?xml version="1.0" encoding="UTF-8"?><soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/" xmlns:cwmp="urn:dslforum-org:cwmp-1-0">'
                    f'<soap-env:Header><cwmp:ID soap-env:mustUnderstand="1">{cmd_id}</cwmp:ID></soap-env:Header>'
                    f'<soap-env:Body><cwmp:GetParameterNamesResponse><ParameterList/></cwmp:GetParameterNamesResponse></soap-env:Body></soap-env:Envelope>'
                ).encode("utf-8")
            else:
                ack_xml = (
                    f'<?xml version="1.0" encoding="UTF-8"?><soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/" xmlns:cwmp="urn:dslforum-org:cwmp-1-0">'
                    f'<soap-env:Header><cwmp:ID soap-env:mustUnderstand="1">{cmd_id}</cwmp:ID></soap-env:Header>'
                    f'<soap-env:Body><cwmp:SetParameterValuesResponse><Status>0</Status></cwmp:SetParameterValuesResponse></soap-env:Body></soap-env:Envelope>'
                ).encode("utf-8")
            next_req = (
                f"POST {acs_path()} HTTP/1.1\r\nHost: {acs_host()}:{port}\r\n"
                f"{'Cookie: ' + cookie + chr(13) + chr(10) if cookie else ''}"
                f"Content-Type: text/xml; charset=utf-8\r\nContent-Length: {len(ack_xml)}\r\n"
                f"Connection: keep-alive\r\n\r\n"
            ).encode("ascii") + ack_xml
    return seen_params


def run_simulate(port=8443):
    print("\n[3/4] Synthetic TLS + CWMP Handshake Simulation:")
    live = tcp_open("127.0.0.1", port, timeout=0.5)
    ephemeral_srv = None
    target_port = port
    if not live:
        # Spin up an in-process mock_acs TLS listener on an ephemeral port
        sys.path.insert(0, BASE_DIR)
        import mock_acs
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        target_port = srv.getsockname()[1]
        ephemeral_srv = srv

        def _accept_loop():
            srv.settimeout(0.2)
            while not stop_evt.is_set():
                try:
                    c, a = srv.accept()
                    threading.Thread(target=mock_acs.handle, args=(c, a), daemon=True).start()
                except socket.timeout:
                    continue
                except Exception:
                    break

        stop_evt = threading.Event()
        threading.Thread(target=_accept_loop, daemon=True).start()
        print(f"  [*] No live ACS on :{port}; launched isolated in-process mock_acs test on :{target_port}")
    else:
        stop_evt = None
        print(f"  [*] Testing against live ACS listening on 127.0.0.1:{target_port}")

    try:
        params = _send_synthetic_cwmp_session(target_port)
        has_usb = any("USBDebugging" in p for p in params)
        has_dg = any("DowngradeEnable" in p for p in params)
        print(f"  [PASS] TLS handshake + CWMP Inform + RPC flow succeeded!")
        print(f"  [PASS] Queued USBDebugging={has_usb} | DowngradeEnable={has_dg} ({len(params)} RPC params observed)")
        return has_usb and has_dg
    finally:
        if stop_evt:
            stop_evt.set()
        if ephemeral_srv:
            try:
                ephemeral_srv.close()
            except Exception:
                pass


def main():
    ap = argparse.ArgumentParser(description="Jio STB Lab Pre-Flight Doctor & CWMP Simulator")
    ap.add_argument("--quick", action="store_true", help="Only check certificates, services, and ports")
    ap.add_argument("--simulate", action="store_true", help="Run synthetic TLS+SOAP CWMP handshake test")
    ap.add_argument("--port", type=int, default=8443, help="CWMP port for live --simulate test (default 8443)")
    args = ap.parse_args()

    print("=" * 60)
    print("  JIO STB TOOLKIT PRE-FLIGHT HEALTH CHECK & SIMULATOR")
    print("=" * 60)

    certs_ok = check_certs()
    check_ports_and_services()
    sim_ok = True
    if not args.quick or args.simulate:
        sim_ok = run_simulate(args.port)

    print("\n[4/4] Summary:")
    if certs_ok and sim_ok:
        print("  [+] ALL CHECKS PASSED — Ready to unlock/capture!")
        sys.exit(0)
    else:
        print("  [!] Some checks failed — review warnings above.")
        sys.exit(1)


if __name__ == "__main__":
    main()
