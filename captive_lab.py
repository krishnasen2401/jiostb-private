from pathlib import Path
import os
import sys
import socket
import socketserver
import struct
import threading
import time
import base64

try:
    from Crypto.Cipher import AES
    _HAVE_AES = True
except Exception:
    _HAVE_AES = False

NETCHECK_KEY = b"6bm2I7pTdBaeABX0"
_PRECOMPUTED_NETCHECK = "UzLgdFHvJkBfRQiHnNQit+55dub3o1PbxIhuNZ7oJc8="

def _forge_netcheck():
    if not _HAVE_AES:
        return _PRECOMPUTED_NETCHECK
    try:
        iv = os.urandom(16)
        data = b"FTTH"
        pl = 16 - (len(data) % 16)
        data += bytes([pl]) * pl
        ct = AES.new(NETCHECK_KEY, AES.MODE_CBC, iv).encrypt(data)
        return base64.b64encode(iv + ct).decode()
    except Exception:
        return _PRECOMPUTED_NETCHECK

BASE = Path(__file__).resolve().parent
PID_FILE = BASE / "captive-lab.pid"
SERVICE_ADDRESS = "192.168.50.1"
SERVICE_BROADCAST_ADDRESS = "192.168.50.255"
FAKE_ACS_IP = "49.44.112.10" 
FAKE_GOOGLE_IP = "142.250.190.46" 
DNS_PORT = 53
DHCP_PORT = 67
CLIENT_ADDRESS = "192.168.50.2"
SUBNET_MASK = "255.255.255.0"
_running = threading.Event()
_running.set()
NTP_BOUND = False

def get_http_date():
    target_epoch = max(int(time.time()), 1788220800)
    return time.strftime("%a, %d %b %Y %H:%M:%S GMT", time.gmtime(target_epoch))

def build_ntp_reply(request_data):
    """Build an RFC 5905 SNTP server response mirroring client VN within active cert window."""
    packet = bytearray(48)
    client_vn = request_data[0] & 0x38
    packet[0] = (client_vn if client_vn else 0x20) | 0x04  # LI=0, mirror VN (default 4), Mode=4 (server)
    packet[1] = 2                                          # Stratum 2 (secondary reference)
    packet[2] = 6                                          # Poll interval
    packet[3] = 0xEC                                       # Precision (~-20, ~1 us)
    packet[4:8] = b'\x00\x00\x00\x00'                      # Root Delay = 0
    packet[8:12] = b'\x00\x00\x00\x01'                     # Root Dispersion
    packet[12:16] = b'LOCL'                                # Reference ID

    # Enforce active certificate window (September 1, 2026 = 1788220800)
    # Guarantees both eMudhra (May 2025 - Dec 2028) and RILROOTCA chains are active!
    now_f = max(time.time(), 1788220800.0)
    sec = int(now_f) + 2208988800
    frac = int((now_f % 1.0) * 4294967296)
    ntp_ts = ((sec << 32) | frac).to_bytes(8, 'big')
    ref_ts = (((sec - 60) << 32) | frac).to_bytes(8, 'big')

    packet[16:24] = ref_ts                                 # Reference Timestamp
    packet[24:32] = request_data[40:48]                    # Originate Timestamp (copy client Tx)
    packet[32:40] = ntp_ts                                 # Receive Timestamp
    packet[40:48] = ntp_ts                                 # Transmit Timestamp
    return bytes(packet)

def decode_name(packet, offset):
    labels = []
    cursor = offset
    next_offset = None
    visited = set()
    while True:
        if cursor >= len(packet) or cursor in visited: raise ValueError("invalid")
        visited.add(cursor)
        size = packet[cursor]
        if size & 0xC0 == 0xC0:
            if cursor + 1 >= len(packet): raise ValueError("truncated")
            pointer = ((size & 0x3F) << 8) | packet[cursor + 1]
            if next_offset is None: next_offset = cursor + 2
            cursor = pointer
            continue
        if size & 0xC0: raise ValueError("invalid")
        cursor += 1
        if size == 0:
            return ".".join(labels).lower(), (next_offset if next_offset is not None else cursor)
        labels.append(packet[cursor:cursor + size].decode("ascii", errors="strict"))
        cursor += size

def parse_question(packet):
    if len(packet) < 12: raise ValueError("short")
    name, after_name = decode_name(packet, 12)
    qtype, qclass = struct.unpack_from("!HH", packet, after_name)
    return name, qtype, qclass, after_name + 4

_ipv6_warned = set()

def check_ipv6_leak_signal(name, qtype, client_ip, log_path):
    """Flag explicit IPv6 transport or -v6 hostnames so router/hotspot leaks stand out."""
    is_v6_transport = ":" in str(client_ip)
    is_v6_host = "-v6." in name.lower()
    if not (is_v6_transport or is_v6_host):
        return
    key = (client_ip, name.lower(), qtype)
    if key in _ipv6_warned:
        return
    _ipv6_warned.add(key)
    hint = "Disable IPv6 / RDNSS on router or Windows Hotspot if CWMP Inform stalls!"
    msg = f"[IPv6-LEAK!] {client_ip} queried '{name}' (qtype={qtype}) -> blocked/steered. {hint}"
    print(msg, flush=True)
    try:
        with open(log_path, "a", encoding="utf-8") as lf:
            lf.write(f"[{time.strftime('%H:%M:%S')}] {msg}\n")
    except Exception:
        pass

def start_ipv6_dns_sinkholes(dns_port, udp_loop_fn, tcp_handler_cls=None, threads=None):
    """Bind optional IPv6 [::]:53 UDP (+ TCP) sinkholes so IPv6 DNS queries cannot escape."""
    cleanup_items = []
    if not getattr(socket, "has_ipv6", False):
        return cleanup_items
    try:
        udp6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        udp6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            udp6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        except Exception:
            pass
        udp6.bind(("::", dns_port))
        t = threading.Thread(target=udp_loop_fn, args=(udp6,), daemon=True)
        if threads is not None:
            threads.append(t)
        else:
            t.start()
        cleanup_items.append(("sock", udp6))
        print(f"[DNS-IPv6] IPv6 UDP sinkhole listening on [::]:{dns_port}", flush=True)
    except Exception:
        pass

    if tcp_handler_cls is not None:
        try:
            class _Tcp6Server(socketserver.ThreadingTCPServer):
                address_family = socket.AF_INET6
                allow_reuse_address = True
                daemon_threads = True
                def server_bind(self):
                    try:
                        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                    except Exception:
                        pass
                    super().server_bind()
            tcp6 = _Tcp6Server(("::", dns_port), tcp_handler_cls)
            t = threading.Thread(target=tcp6.serve_forever, daemon=True)
            if threads is not None:
                threads.append(t)
            else:
                t.start()
            cleanup_items.append(("server", tcp6))
            print(f"[DNS-IPv6] IPv6 TCP sinkhole listening on [::]:{dns_port}", flush=True)
        except Exception:
            pass
    return cleanup_items

def local_dns_answer(query, client_ip):
    name, qtype, qclass, question_end = parse_question(query)
    query_id, request_flags = struct.unpack_from("!HH", query, 0)
    check_ipv6_leak_signal(name, qtype, client_ip, BASE / "captive_lab.log")
    
    flags = 0x8400 | (request_flags & 0x0100)
    answer = b""
    answer_count = 0
    
    if qtype == 1 and qclass == 1:
        low_name = name.lower()
        if ("ntp" in low_name or "time." in low_name or "pool" in low_name) and not NTP_BOUND:
            # NTP port 123 is not bound locally. Do not blackhole NTP queries to 192.168.50.1!
            # Return empty response (NODATA) so client doesn't waste time on unreachable local port 123
            msg = f"[DNS] {client_ip} queried NTP: {name} -> NODATA (NTP server unbound locally, avoiding blackhole)"
            print(msg, flush=True)
            try:
                with open(BASE / "captive_lab.log", "a", encoding="utf-8") as lf:
                    lf.write(f"[{time.strftime('%H:%M:%S')}] {msg}\n")
            except: pass
            header = struct.pack("!HHHHHH", query_id, flags, 1, 0, 0, 0)
            return header + query[12:question_end]

        if "acs.oss.jio.com" in name:
            # Single Direct DNS Answer: route directly to PC service IP (192.168.50.1)
            # Avoids duplicate simultaneous TCP sockets and CWMP session race conditions
            resolved = SERVICE_ADDRESS
            ip_bytes = socket.inet_aton(resolved)
            answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, len(ip_bytes)) + ip_bytes
            answer_count = 1
            msg = f"[DNS] {client_ip} queried: {name} -> resolved: {resolved}"
            print(msg, flush=True)
            try:
                with open(BASE / "captive_lab.log", "a", encoding="utf-8") as lf:
                    lf.write(f"[{time.strftime('%H:%M:%S')}] {msg}\n")
            except: pass
            header = struct.pack("!HHHHHH", query_id, flags, 1, answer_count, 0, 0)
            return header + query[12:question_end] + answer
        resolved = SERVICE_ADDRESS
        ip_bytes = socket.inet_aton(resolved)
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, len(ip_bytes)) + ip_bytes
        answer_count = 1
        msg = f"[DNS] {client_ip} queried: {name} -> resolved: {resolved}"
        print(msg, flush=True)
        try:
            with open(BASE / "captive_lab.log", "a", encoding="utf-8") as lf:
                lf.write(f"[{time.strftime('%H:%M:%S')}] {msg}\n")
        except: pass
    elif qtype == 28:
        msg = f"[DNS-AAAA] {client_ip} queried IPv6: {name} -> NODATA"
        print(msg, flush=True)
        try:
            with open(BASE / "captive_lab.log", "a", encoding="utf-8") as lf:
                lf.write(f"[{time.strftime('%H:%M:%S')}] {msg}\n")
        except: pass
        
    header = struct.pack("!HHHHHH", query_id, flags, 1, answer_count, 0, 0)
    return header + query[12:question_end] + answer

def recv_exact(sock, length):
    data = bytearray()
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk: raise ConnectionError("closed")
        data.extend(chunk)
    return bytes(data)

class DnsTcpHandler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            size = struct.unpack("!H", recv_exact(self.request, 2))[0]
            query = recv_exact(self.request, size)
            answer = local_dns_answer(query, self.client_address[0])
            self.request.sendall(struct.pack("!H", len(answer)) + answer)
        except: return

class ThreadedDnsTcpServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

def udp_dns_loop(sock):
    while _running.is_set():
        try:
            query, peer = sock.recvfrom(4096)
            answer = local_dns_answer(query, peer[0])
            sock.sendto(answer, peer)
        except Exception as e:
            try:
                print(f"[DNS-ERR] Error handling query from {peer[0]}: {e}", flush=True)
            except: pass
            continue

def parse_dhcp_options(packet):
    options = {}
    offset = 240
    while offset < len(packet):
        code = packet[offset]
        offset += 1
        if code == 255: break
        if code == 0: continue
        size = packet[offset]
        offset += 1
        options[code] = packet[offset:offset + size]
        offset += size
    return options

def dhcp_option(code, value):
    return bytes((code, len(value))) + value

def make_dhcp_reply(request, message_type):
    if len(request) < 240 or request[236:240] != b"\x63\x82\x53\x63": return None
    bootp = bytearray(236)
    bootp[0] = 2
    bootp[1:4] = request[1:4]
    bootp[4:12] = request[4:12]
    bootp[16:20] = socket.inet_aton(CLIENT_ADDRESS)
    bootp[20:24] = socket.inet_aton(SERVICE_ADDRESS)
    bootp[24:28] = request[24:28]
    bootp[28:44] = request[28:44]
    server = socket.inet_aton(SERVICE_ADDRESS)
    options = bytearray(b"\x63\x82\x53\x63")
    options += dhcp_option(53, bytes((message_type,)))
    options += dhcp_option(54, server)
    options += dhcp_option(51, struct.pack("!I", 3600))
    options += dhcp_option(1, socket.inet_aton(SUBNET_MASK))
    options += dhcp_option(3, server)
    options += dhcp_option(6, server)
    options += dhcp_option(15, b"jio.com")
    options += dhcp_option(42, server)
    options += b"\xff"
    return bytes(bootp) + bytes(options)

def dhcp_loop(sock):
    while _running.is_set():
        try:
            request, peer = sock.recvfrom(2048)
            options = parse_dhcp_options(request)
            requested_type = options.get(53, b"\x01")
            if len(requested_type) != 1 or requested_type[0] not in (1, 3): continue
            reply_type = 2 if requested_type[0] == 1 else 5
            reply = make_dhcp_reply(request, reply_type)
            if reply:
                try: sock.sendto(reply, ("255.255.255.255", 68))
                except: pass
                try: sock.sendto(reply, (SERVICE_BROADCAST_ADDRESS, 68))
                except: pass
                print(f"DHCP reply type {reply_type} sent for client {peer[0]}", flush=True)
        except: continue

def ntp_loop(sock):
    while _running.is_set():
        try:
            data, addr = sock.recvfrom(1024)
            if len(data) >= 48:
                sock.sendto(build_ntp_reply(data), addr)
                target_epoch = max(int(time.time()), 1788220800)
                msg = f"[NTP] Request answered for {addr[0]} (synced clock to active cert epoch {time.strftime('%Y-%m-%d', time.gmtime(target_epoch))})"
                print(msg, flush=True)
                try:
                    with open(BASE / "captive_lab.log", "a", encoding="utf-8") as lf:
                        lf.write(f"[{time.strftime('%H:%M:%S')}] {msg}\n")
                except: pass
        except socket.timeout: continue
        except: pass

_seen_http_paths = set()

def log_captive_http_request(raw_bytes, client_ip, log_path):
    """Log non-generate_204 HTTP endpoints once per (host, req_line) to surface hidden boot probes."""
    try:
        raw_text = raw_bytes.decode("latin1", errors="replace")
        lines = raw_text.split("\r\n")
        req_line = lines[0].strip() if lines else ""
        if not req_line:
            return
        if "generate_204" in req_line or "gen_204" in req_line:
            return
        host = "-"
        for l in lines[1:]:
            if ":" in l:
                k, v = l.split(":", 1)
                if k.strip().lower() == "host":
                    host = v.strip()
                    break
        key = (host.lower(), req_line)
        if len(_seen_http_paths) < 100 and key not in _seen_http_paths:
            _seen_http_paths.add(key)
            msg = f"[PORTAL-NON204] {client_ip} -> {req_line} (Host: {host})"
            print(msg, flush=True)
            with open(log_path, "a", encoding="utf-8") as lf:
                lf.write(f"[{time.strftime('%H:%M:%S')}] {msg}\n")
    except Exception:
        pass

def handle_http_portal(conn, addr):
    try:
        peek = b""
        try:
            peek = conn.recv(2048, socket.MSG_PEEK)
        except Exception:
            peek = b""
        if peek:
            peek_low = peek.decode('latin1', errors='ignore').lower()
            if any(k in peek_low for k in ("/ftacs-digest", "request_account", "soapaction", "<cwmp:", "cwmp:inform")):
                import mock_acs
                mock_acs.handle(conn, addr)
                return
        data = conn.recv(2048)
        date_hdr = get_http_date()
        if data:
            req_line = data.decode('latin1', errors='ignore').split('\r\n')[0]
            if "network/check" in req_line:
                token = _forge_netcheck()
                body = f'{{"Network":"{token}"}}'.encode("utf-8")
                resp = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Date: " + date_hdr.encode("ascii") + b"\r\n"
                    b"Content-Type: application/json\r\n"
                    b"Content-Length: " + str(len(body)).encode("ascii") + b"\r\n"
                    b"Connection: close\r\n\r\n" + body
                )
                conn.sendall(resp)
                msg = f"[PORTAL] {addr[0]} >>> {req_line} -> returned forged FTTH netcheck token"
                print(msg, flush=True)
                try:
                    with open(BASE / "captive_lab.log", "a", encoding="utf-8") as lf:
                        lf.write(f"[{time.strftime('%H:%M:%S')}] {msg}\n")
                except: pass
                return

            log_captive_http_request(data, addr[0], BASE / "captive_lab.log")
            
            msg = f"[PORTAL] {addr[0]} >>> {req_line} -> returning HTTP 204 (Date: {date_hdr})"
            print(msg, flush=True)
            try:
                with open(BASE / "captive_lab.log", "a", encoding="utf-8") as lf:
                    lf.write(f"[{time.strftime('%H:%M:%S')}] {msg}\n")
            except: pass
        # Provide RFC 1123 Date header so Android's NetworkTimeUpdateService immediately syncs time via HTTP Time Suggestion
        resp = (
            b"HTTP/1.1 204 No Content\r\n"
            b"Date: " + date_hdr.encode("ascii") + b"\r\n"
            b"Content-Length: 0\r\n"
            b"Connection: close\r\n\r\n"
        )
        conn.sendall(resp)
    except: pass
    finally:
        try: conn.close()
        except: pass

def http_portal_loop():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(('0.0.0.0', 80))
        s.listen(10)
        s.settimeout(1.0)
        print("HTTP 204 Captive Portal responder listening on port 80", flush=True)
        while _running.is_set():
            try:
                conn, addr = s.accept()
                threading.Thread(target=handle_http_portal, args=(conn, addr), daemon=True).start()
            except socket.timeout: continue
            except: break
    except Exception as e:
        print(f"Port 80 error: {e}", flush=True)
    finally:
        try: s.close()
        except: pass

def dot_blocker():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(('0.0.0.0', 853))
        s.listen(5)
        s.settimeout(1.0)
        while _running.is_set():
            try:
                conn, addr = s.accept()
                conn.close()
                print(f"DoT Request blocked from {addr[0]}", flush=True)
            except socket.timeout: continue
            except: break
    except Exception as e:
        print(f"[!] Warning: DoT blocker port 853 unavailable: {e}", flush=True)
    finally:
        try: s.close()
        except: pass

def main():
    print(f"Network setup started on {SERVICE_ADDRESS}", flush=True)
    try:
        with open(BASE / "captive_lab.log", "a", encoding="utf-8") as lf:
            lf.write(f"[{time.strftime('%H:%M:%S')}] [INIT] Ethernet Captive Lab started on {SERVICE_ADDRESS}\n")
    except Exception:
        pass
    threads = []

    # 1. DNS UDP
    udp_dns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_dns.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        udp_dns.bind(('0.0.0.0', DNS_PORT))
    except (PermissionError, OSError) as e:
        print(f"[!] Warning: Cannot bind 0.0.0.0:{DNS_PORT} ({e}). Retrying on {SERVICE_ADDRESS}:{DNS_PORT}...", flush=True)
        try:
            udp_dns.bind((SERVICE_ADDRESS, DNS_PORT))
            print(f"[+] Fallback successful: Bound UDP DNS directly to {SERVICE_ADDRESS}:{DNS_PORT}", flush=True)
        except (PermissionError, OSError) as e2:
            print(f"\n==========================================================", flush=True)
            print(f"[ERROR] Port {DNS_PORT} (DNS) is blocked or in use by another process!", flush=True)
            print(f"==========================================================", flush=True)
            print(f"Common causes and fixes on Windows:", flush=True)
            print(f" 1. Quick Heal / 3rd-Party Antivirus Firewall is blocking Port 53:", flush=True)
            print(f"    -> Right-click green Quick Heal icon in taskbar tray -> 'Pause Protection' (15 mins)", flush=True)
            print(f" 2. Windows Mobile Hotspot / ICS DNS proxy is holding Port 53:", flush=True)
            print(f"    -> In Administrator PowerShell run: Stop-Service SharedAccess -Force", flush=True)
            print(f" 3. An orphaned python.exe process is still running:", flush=True)
            print(f"    -> Run: taskkill /F /IM python.exe", flush=True)
            print(f" 4. Another DNS service is running (WSL2, Docker Desktop, AdGuard, etc.).", flush=True)
            print(f"==========================================================\n", flush=True)
            sys.exit(1)
    threads.append(threading.Thread(target=udp_dns_loop, args=(udp_dns,), daemon=True))

    # 2. DNS TCP
    dns_tcp = None
    try:
        dns_tcp = ThreadedDnsTcpServer(('0.0.0.0', DNS_PORT), DnsTcpHandler)
    except (PermissionError, OSError) as e:
        print(f"[!] Warning: Cannot bind TCP 0.0.0.0:{DNS_PORT}. Retrying on {SERVICE_ADDRESS}:{DNS_PORT}...", flush=True)
        try:
            dns_tcp = ThreadedDnsTcpServer((SERVICE_ADDRESS, DNS_PORT), DnsTcpHandler)
        except (PermissionError, OSError):
            print(f"[!] Warning: TCP DNS on port {DNS_PORT} unavailable. Using UDP DNS only.", flush=True)
    if dns_tcp:
        threads.append(threading.Thread(target=dns_tcp.serve_forever, daemon=True))

    v6_sinkholes = start_ipv6_dns_sinkholes(DNS_PORT, udp_dns_loop, DnsTcpHandler, threads)

    # 3. DHCP Server
    dhcp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    dhcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    dhcp.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    try:
        dhcp.bind(('0.0.0.0', DHCP_PORT))
    except (PermissionError, OSError) as e:
        print(f"[!] Warning: Cannot bind 0.0.0.0:{DHCP_PORT} ({e}). Retrying on {SERVICE_ADDRESS}:{DHCP_PORT}...", flush=True)
        try:
            dhcp.bind((SERVICE_ADDRESS, DHCP_PORT))
        except (PermissionError, OSError):
            print(f"[!] Warning: DHCP binding on {SERVICE_ADDRESS}:{DHCP_PORT} failed.", flush=True)
    threads.append(threading.Thread(target=dhcp_loop, args=(dhcp,), daemon=True))

    # 4. NTP Server
    # Ensure Windows Time service does not hold port 123
    try:
        import subprocess
        subprocess.run(["sc", "stop", "w32time"], capture_output=True, timeout=5)
        subprocess.run(["net", "stop", "w32time", "/y"], capture_output=True, timeout=5)
    except Exception:
        pass

    global NTP_BOUND
    ntp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ntp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    NTP_BOUND = False
    try:
        ntp.bind(('0.0.0.0', 123))
        NTP_BOUND = True
    except (PermissionError, OSError) as e:
        print(f"[!] Warning: Cannot bind 0.0.0.0:123 ({e}). Retrying on {SERVICE_ADDRESS}:123...", flush=True)
        try:
            ntp.bind((SERVICE_ADDRESS, 123))
            NTP_BOUND = True
        except (PermissionError, OSError):
            print(f"[!] Warning: NTP port 123 unavailable (W32Time in use). HTTP 204 Date header will provide time sync...", flush=True)
            ntp = None
    if ntp and NTP_BOUND:
        ntp.settimeout(1.0)
        threads.append(threading.Thread(target=ntp_loop, args=(ntp,), daemon=True))

    # 5. DoT Blocker & HTTP Portal
    threads.append(threading.Thread(target=dot_blocker, daemon=True))
    threads.append(threading.Thread(target=http_portal_loop, daemon=True))

    PID_FILE.write_text(str(os.getpid()), encoding="ascii")
    for t in threads: t.start()
    print("Server is ready. Waiting for STB...", flush=True)
    print(">>> NOW POWER-CYCLE (REBOOT) THE JIO STB: Unplug power from back, wait 5s, plug back in! <<<", flush=True)
    print(">>> (No Factory Reset needed! Both fresh and existing setups supported seamlessly) <<<", flush=True)
    try:
        while any(t.is_alive() for t in threads): 
            for t in threads: t.join(timeout=0.5)
    except KeyboardInterrupt: pass
    finally:
        _running.clear()
        try: udp_dns.close()
        except: pass
        try: dhcp.close()
        except: pass
        try: ntp.close()
        except: pass
        for kind, obj in v6_sinkholes:
            try:
                if kind == "server":
                    obj.shutdown()
                    obj.server_close()
                else:
                    obj.close()
            except: pass
        if dns_tcp:
            try:
                dns_tcp.shutdown()
                dns_tcp.server_close()
            except: pass
        try: PID_FILE.unlink()
        except: pass

if __name__ == "__main__":
    main()