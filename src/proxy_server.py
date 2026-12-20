#!/usr/bin/env python3
"""
Lightweight HTTP + HTTPS (CONNECT) monitoring proxy.
Logs every HTTP request, incoming response headers/status, download URLs,
and HTTPS CONNECT tunnels in real time without modifying TLS certificates.
"""

import argparse
import datetime
import http.client
import os
import select
import signal
import socket
import socketserver
import sys
import threading
import urllib.parse

HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
}

DOWNLOAD_EXTS = (".zip", ".img", ".bin", ".apk", ".pkg", ".exe", ".msi", ".tar", ".gz", ".xz", ".7z")
DOWNLOAD_TYPES = ("application/octet-stream", "application/zip", "application/vnd.android.package-archive", "application/x-gzip")


class ProxyLogger:
    def __init__(self, traffic_log_path, downloads_log_path):
        self.traffic_log_path = traffic_log_path
        self.downloads_log_path = downloads_log_path
        self.lock = threading.Lock()
        for p in (traffic_log_path, downloads_log_path):
            d = os.path.dirname(p)
            if d:
                os.makedirs(d, exist_ok=True)

    def log(self, msg):
        ts = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]
        line = f"[{ts}] {msg}"
        with self.lock:
            print(line, flush=True)
            try:
                with open(self.traffic_log_path, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
            except Exception:
                pass

    def log_download(self, client_ip, method, url, status="", length="", ctype=""):
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        line = f"[{ts}] {client_ip} | {method} {url} | status={status} | len={length or '?'} | type={ctype or '?'}"
        with self.lock:
            try:
                with open(self.downloads_log_path, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
            except Exception:
                pass


def is_interesting_download(url, status_code, headers_dict):
    low_url = url.lower().split("?", 1)[0]
    if any(low_url.endswith(ext) for ext in DOWNLOAD_EXTS):
        return True
    ctype = headers_dict.get("content-type", "").lower()
    if any(t in ctype for t in DOWNLOAD_TYPES):
        return True
    disp = headers_dict.get("content-disposition", "").lower()
    if "attachment" in disp or "filename=" in disp:
        return True
    try:
        clen = int(headers_dict.get("content-length", "0"))
        if clen >= 1048576 and 200 <= status_code < 400:
            return True
    except ValueError:
        pass
    return False


class ThreadingProxyServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


class ProxyHandler(socketserver.BaseRequestHandler):
    logger: ProxyLogger = None
    block_exts: tuple = ()

    def handle(self):
        client_ip = self.client_address[0]
        self.request.settimeout(30)
        try:
            head_buf = b""
            while b"\r\n\r\n" not in head_buf and len(head_buf) < 65536:
                chunk = self.request.recv(4096)
                if not chunk:
                    return
                head_buf += chunk

            header_end = head_buf.find(b"\r\n\r\n")
            if header_end == -1:
                return
            header_bytes = head_buf[:header_end]
            initial_body = head_buf[header_end + 4:]

            lines = header_bytes.decode("latin1", errors="replace").split("\r\n")
            if not lines or not lines[0].strip():
                return
            req_line = lines[0].strip()
            parts = req_line.split()
            if len(parts) < 3:
                return
            method, target, _proto = parts[0].upper(), parts[1], parts[2]

            headers = []
            headers_map = {}
            for ln in lines[1:]:
                if ":" in ln:
                    k, _, v = ln.partition(":")
                    ks = k.strip()
                    vs = v.strip()
                    headers.append((ks, vs))
                    headers_map[ks.lower()] = vs

            if method == "CONNECT":
                self._handle_connect(client_ip, target)
            else:
                self._handle_http(client_ip, method, target, headers, headers_map, initial_body)
        except Exception:
            pass

    def _handle_connect(self, client_ip, target):
        host, _, port_str = target.partition(":")
        port = int(port_str) if port_str.isdigit() else 443
        self.logger.log(f"[HTTPS CONNECT] {client_ip} -> {host}:{port}")
        upstream = None
        try:
            upstream = socket.create_connection((host, port), timeout=15)
            self.request.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            self.request.settimeout(None)
            upstream.settimeout(None)
            up_bytes = 0
            down_bytes = 0
            sockets = [self.request, upstream]
            while True:
                r, _, _ = select.select(sockets, [], [], 60)
                if not r:
                    break
                for s in r:
                    data = s.recv(65536)
                    if not data:
                        self.logger.log(f"[HTTPS CLOSED ] {client_ip} <-> {host}:{port} (up={up_bytes}B, down={down_bytes}B)")
                        return
                    if s is self.request:
                        upstream.sendall(data)
                        up_bytes += len(data)
                    else:
                        self.request.sendall(data)
                        down_bytes += len(data)
        except Exception as e:
            self.logger.log(f"[HTTPS ERR   ] {client_ip} -> {host}:{port} ({e})")
            try:
                self.request.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            except Exception:
                pass
        finally:
            if upstream:
                try:
                    upstream.close()
                except Exception:
                    pass

    def _handle_http(self, client_ip, method, target, headers, headers_map, initial_body):
        if target.startswith("http://") or target.startswith("https://"):
            parsed = urllib.parse.urlsplit(target)
            host_header = parsed.netloc or headers_map.get("host", "")
            path = urllib.parse.urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
            full_url = target
        else:
            host_header = headers_map.get("host", "")
            path = target
            full_url = f"http://{host_header}{path}" if host_header else path

        ua = headers_map.get("user-agent", "")
        rng = headers_map.get("range", "")
        extra = []
        if rng:
            extra.append(f"Range={rng}")
        if ua:
            extra.append(f"UA={ua[:60]}")
        extra_str = (" | " + " | ".join(extra)) if extra else ""
        self.logger.log(f"[HTTP REQ ] {client_ip} -> {method} {full_url}{extra_str}")

        low_path = full_url.lower().split("?", 1)[0]
        if self.block_exts and any(low_path.endswith(ext) for ext in self.block_exts):
            self.logger.log(f"[BLOCKED  ] {client_ip} -> {full_url} (extension rule)")
            self.logger.log_download(client_ip, method, full_url, status="403-BLOCKED", length="0", ctype="blocked")
            self.request.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return

        if not host_header:
            self.request.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            return

        host, _, port_str = host_header.partition(":")
        port = int(port_str) if port_str.isdigit() else 80

        # Read full request body if Content-Length is specified
        req_body = initial_body
        clen = int(headers_map.get("content-length", "0")) if headers_map.get("content-length", "").isdigit() else 0
        while len(req_body) < clen:
            chunk = self.request.recv(min(65536, clen - len(req_body)))
            if not chunk:
                break
            req_body += chunk
        if clen > 0:
            req_body = req_body[:clen]

        fwd_headers = {k: v for k, v in headers if k.lower() not in HOP_BY_HOP}
        fwd_headers["Connection"] = "close"

        conn = None
        try:
            conn = http.client.HTTPConnection(host, port, timeout=20)
            conn.request(method, path, body=req_body if req_body else None, headers=fwd_headers)
            resp = conn.getresponse()

            resp_headers_list = resp.getheaders()
            resp_map = {k.lower(): v for k, v in resp_headers_list}
            ctype = resp_map.get("content-type", "")
            rlen = resp_map.get("content-length", "")
            loc = resp_map.get("location", "")
            msg = f"[HTTP RESP] {client_ip} <- {resp.status} {resp.reason} | len={rlen or '?'} | type={ctype or '?'} | {full_url}"
            if loc:
                msg += f" | Location={loc}"
            self.logger.log(msg)

            if is_interesting_download(full_url, resp.status, resp_map) or loc:
                self.logger.log_download(client_ip, method, full_url, status=resp.status, length=rlen, ctype=ctype)
                if loc:
                    self.logger.log_download(client_ip, "REDIRECT", loc, status=resp.status)

            status_line = f"HTTP/1.1 {resp.status} {resp.reason}\r\n".encode("latin1")
            hdr_lines = []
            for k, v in resp_headers_list:
                if k.lower() in ("transfer-encoding", "connection"):
                    continue
                hdr_lines.append(f"{k}: {v}\r\n".encode("latin1"))
            hdr_lines.append(b"Connection: close\r\n\r\n")
            self.request.sendall(status_line + b"".join(hdr_lines))

            while True:
                data = resp.read(65536)
                if not data:
                    break
                self.request.sendall(data)
        except Exception as e:
            self.logger.log(f"[HTTP ERR ] {client_ip} -> {full_url} ({e})")
            try:
                self.request.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            except Exception:
                pass
        finally:
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass


def main():
    from runtime_paths import APP_DIR, LOGS_DIR, ensure_runtime_dirs

    ensure_runtime_dirs()
    base_dir = str(APP_DIR)
    parser = argparse.ArgumentParser(description="HTTP/HTTPS monitoring proxy")
    parser.add_argument("--bind", default="0.0.0.0", help="Listen address (default 0.0.0.0)")
    parser.add_argument("--port", type=int, default=8888, help="Listen port (default 8888)")
    parser.add_argument("--traffic-log", default=str(LOGS_DIR / "proxy_traffic.log"))
    parser.add_argument("--downloads-log", default=str(LOGS_DIR / "download_urls.txt"))
    parser.add_argument("--pid-file", default=str(LOGS_DIR / "proxy.pid"))
    parser.add_argument("--block-ext", default="", help="Comma-separated extensions to block (e.g. .zip,.img)")
    args = parser.parse_args()

    logger = ProxyLogger(args.traffic_log, args.downloads_log)
    ProxyHandler.logger = logger
    ProxyHandler.block_exts = tuple(
        ("." + e.strip().lstrip(".").lower()) for e in args.block_ext.split(",") if e.strip()
    )

    if args.pid_file:
        os.makedirs(os.path.dirname(args.pid_file), exist_ok=True)
        with open(args.pid_file, "w", encoding="utf-8") as f:
            f.write(str(os.getpid()))

    server = ThreadingProxyServer((args.bind, args.port), ProxyHandler)
    logger.log("==========================================================")
    logger.log(f"  HTTP/HTTPS Monitor Proxy listening on {args.bind}:{args.port}")
    logger.log(f"  Traffic log   : {args.traffic_log}")
    logger.log(f"  Downloads log : {args.downloads_log}")
    if ProxyHandler.block_exts:
        logger.log(f"  Blocked ext   : {', '.join(ProxyHandler.block_exts)}")
    logger.log("==========================================================")

    def _stop(_sig, _frame):
        raise KeyboardInterrupt()

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logger.log("Proxy server stopped.")
    finally:
        server.server_close()
        if args.pid_file and os.path.exists(args.pid_file):
            try:
                os.remove(args.pid_file)
            except Exception:
                pass


if __name__ == "__main__":
    main()
