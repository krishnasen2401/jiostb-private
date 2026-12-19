#!/usr/bin/env python3
"""
Parse a pcapng capture (from `pktmon etl2pcap`) with pure Python stdlib and extract:
  1. HTTP requests (method, full URL, User-Agent, Range)
  2. HTTP responses (status code, Content-Length, Content-Type, Location, ETag)
  3. DNS queries & A/AAAA/CNAME answers
  4. TLS ClientHello SNIs (443, 8443, 7443, 9443)

Supports Ethernet (0x0800 / 0x86DD / 0x8100), pktmon 802.11+LLC/SNAP frames,
and Raw IP (link_type=101). Separates Hotspot/ICS client traffic (192.168.137.x)
from host background traffic so client downloads and requests appear first.
"""

import os
import socket
import struct
import sys


def _decode_dns_name(payload, offset, depth=0):
    labels = []
    pos = offset
    jumped = False
    end_pos = offset
    while pos < len(payload) and depth < 10:
        length = payload[pos]
        if length == 0:
            if not jumped:
                end_pos = pos + 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= len(payload):
                break
            ptr = ((length & 0x3F) << 8) | payload[pos + 1]
            if not jumped:
                end_pos = pos + 2
            jumped = True
            pos = ptr
            depth += 1
            continue
        pos += 1
        if pos + length > len(payload):
            break
        labels.append(payload[pos:pos + length].decode("ascii", errors="replace"))
        pos += length
    else:
        if not jumped:
            end_pos = pos
    return ".".join(labels), end_pos


def _parse_dns(udp_payload):
    if len(udp_payload) < 12:
        return None
    _txid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack_from("!HHHHHH", udp_payload, 0)
    is_response = (flags & 0x8000) != 0
    pos = 12
    queries = []
    for _ in range(min(qdcount, 8)):
        qname, pos = _decode_dns_name(udp_payload, pos)
        if pos + 4 > len(udp_payload):
            break
        qtype, _qclass = struct.unpack_from("!HH", udp_payload, pos)
        pos += 4
        if qname:
            queries.append((qname, qtype))
    answers = []
    if is_response and ancount > 0:
        for _ in range(min(ancount, 16)):
            aname, pos = _decode_dns_name(udp_payload, pos)
            if pos + 10 > len(udp_payload):
                break
            rtype, _rclass, _ttl, rdlen = struct.unpack_from("!HHIH", udp_payload, pos)
            pos += 10
            if pos + rdlen > len(udp_payload):
                break
            rdata = udp_payload[pos:pos + rdlen]
            pos += rdlen
            if rtype == 1 and rdlen == 4:
                answers.append((aname, socket.inet_ntoa(rdata)))
            elif rtype == 28 and rdlen == 16:
                answers.append((aname, socket.inet_ntop(socket.AF_INET6, rdata)))
            elif rtype == 5:
                cname, _ = _decode_dns_name(udp_payload, pos - rdlen)
                if cname:
                    answers.append((aname, f"CNAME:{cname}"))
    return is_response, queries, answers


def _parse_tls_sni(tcp_payload):
    if len(tcp_payload) < 43 or tcp_payload[0] != 0x16 or tcp_payload[5] != 0x01:
        return None
    try:
        pos = 5 + 4 + 2 + 32
        if pos >= len(tcp_payload):
            return None
        sid_len = tcp_payload[pos]
        pos += 1 + sid_len
        if pos + 2 > len(tcp_payload):
            return None
        cs_len = struct.unpack_from("!H", tcp_payload, pos)[0]
        pos += 2 + cs_len
        if pos >= len(tcp_payload):
            return None
        comp_len = tcp_payload[pos]
        pos += 1 + comp_len
        if pos + 2 > len(tcp_payload):
            return None
        ext_total = struct.unpack_from("!H", tcp_payload, pos)[0]
        pos += 2
        ext_end = min(len(tcp_payload), pos + ext_total)
        while pos + 4 <= ext_end:
            ext_type, ext_len = struct.unpack_from("!HH", tcp_payload, pos)
            pos += 4
            if ext_type == 0x0000 and pos + 5 <= ext_end:
                list_len = struct.unpack_from("!H", tcp_payload, pos)[0]
                s_pos = pos + 2
                s_end = min(ext_end, pos + 2 + list_len)
                while s_pos + 3 <= s_end:
                    name_type = tcp_payload[s_pos]
                    name_len = struct.unpack_from("!H", tcp_payload, s_pos + 1)[0]
                    s_pos += 3
                    if name_type == 0 and s_pos + name_len <= s_end:
                        return tcp_payload[s_pos:s_pos + name_len].decode("ascii", errors="replace")
                    s_pos += name_len
            pos += ext_len
    except Exception:
        return None
    return None


def _parse_http_request(tcp_payload):
    for method in (b"GET ", b"HEAD ", b"POST ", b"PUT "):
        if tcp_payload.startswith(method):
            text = tcp_payload[:4096].decode("latin1", errors="replace")
            lines = text.splitlines()
            req_line = lines[0].strip() if lines else ""
            parts = req_line.split()
            path = parts[1] if len(parts) >= 2 else "/"
            host, ua, rng = "", "", ""
            for ln in lines[1:]:
                if not ln.strip():
                    break
                k, _, v = ln.partition(":")
                kl = k.strip().lower()
                if kl == "host":
                    host = v.strip()
                elif kl == "user-agent":
                    ua = v.strip()
                elif kl == "range":
                    rng = v.strip()
            full_url = path if path.startswith(("http://", "https://")) else (f"http://{host}{path}" if host else path)
            return parts[0], full_url, host, ua, rng
    return None


def _parse_http_response(tcp_payload):
    if not tcp_payload.startswith((b"HTTP/1.1 ", b"HTTP/1.0 ")):
        return None
    text = tcp_payload[:2048].decode("latin1", errors="replace")
    lines = text.splitlines()
    status_line = lines[0].strip() if lines else ""
    hdrs = {}
    for ln in lines[1:]:
        if not ln.strip():
            break
        k, _, v = ln.partition(":")
        hdrs[k.strip().lower()] = v.strip()
    return (
        status_line,
        hdrs.get("content-length", ""),
        hdrs.get("content-type", ""),
        hdrs.get("location", ""),
        hdrs.get("etag", ""),
        hdrs.get("server", ""),
    )


def _extract_ip_and_l4(frame, link_type=1):
    if link_type == 101:
        if len(frame) < 20:
            return None
        ver = frame[0] >> 4
        ethertype = 0x0800 if ver == 4 else (0x86DD if ver == 6 else 0)
        offset = 0
    elif link_type == 1:
        if len(frame) < 14:
            return None
        ethertype = struct.unpack_from("!H", frame, 12)[0]
        offset = 14
        if ethertype == 0x8100 and len(frame) >= 18:
            ethertype = struct.unpack_from("!H", frame, 16)[0]
            offset = 18
        if ethertype not in (0x0800, 0x86DD):
            llc4 = frame.find(b"\xaa\xaa\x03\x00\x00\x00\x08\x00", 16, 44)
            if llc4 != -1:
                ethertype = 0x0800
                offset = llc4 + 8
            else:
                llc6 = frame.find(b"\xaa\xaa\x03\x00\x00\x00\x86\xdd", 16, 44)
                if llc6 != -1:
                    ethertype = 0x86DD
                    offset = llc6 + 8
    else:
        return None

    if ethertype == 0x86DD and len(frame) >= offset + 40:
        proto = frame[offset + 6]
        src_ip = socket.inet_ntop(socket.AF_INET6, frame[offset + 8:offset + 24])
        dst_ip = socket.inet_ntop(socket.AF_INET6, frame[offset + 24:offset + 40])
        l4 = frame[offset + 40:]
    elif ethertype == 0x0800 and len(frame) >= offset + 20:
        ver_ihl = frame[offset]
        if (ver_ihl >> 4) != 4:
            return None
        ihl = (ver_ihl & 0x0F) * 4
        total_len = struct.unpack_from("!H", frame, offset + 2)[0]
        proto = frame[offset + 9]
        src_ip = socket.inet_ntoa(frame[offset + 12:offset + 16])
        dst_ip = socket.inet_ntoa(frame[offset + 16:offset + 20])
        l4_start = offset + ihl
        l4_end = min(len(frame), offset + total_len) if total_len >= ihl else len(frame)
        if l4_start >= l4_end:
            return None
        l4 = frame[l4_start:l4_end]
    else:
        return None

    if proto == 17 and len(l4) >= 8:
        sport, dport, ulen, _ = struct.unpack_from("!HHHH", l4, 0)
        payload = l4[8:min(len(l4), ulen)] if ulen >= 8 else l4[8:]
        return ("UDP", src_ip, dst_ip, sport, dport, payload)
    if proto == 6 and len(l4) >= 20:
        sport, dport = struct.unpack_from("!HH", l4, 0)
        doff = (l4[12] >> 4) * 4
        if 20 <= doff <= len(l4):
            return ("TCP", src_ip, dst_ip, sport, dport, l4[doff:])
    return None


def iter_pcapng_packets(pcap_path):
    with open(pcap_path, "rb") as f:
        data = f.read()
    pos = 0
    total = len(data)
    ifaces = []
    while pos + 12 <= total:
        btype, blen = struct.unpack_from("<II", data, pos)
        if blen < 12 or pos + blen > total:
            break
        body = data[pos + 8:pos + blen - 4]
        if btype == 0x0000000A:
            ifaces = []
        elif btype == 0x00000001 and len(body) >= 8:
            ifaces.append(struct.unpack_from("<H", body, 0)[0])
        elif btype == 0x00000006 and len(body) >= 20:
            iface_id, _ts_h, _ts_l, cap_len, _orig_len = struct.unpack_from("<IIIII", body, 0)
            lt = ifaces[iface_id] if iface_id < len(ifaces) else 1
            yield (lt, body[20:20 + cap_len])
        elif btype == 0x00000003 and len(body) >= 4:
            lt = ifaces[0] if ifaces else 1
            yield (lt, body[4:])
        pos += blen


def is_client_ip(ip):
    return ip.startswith("192.168.137.") and ip != "192.168.137.1"


def analyze_pcapng(pcap_path):
    dns_queries, dns_seen = [], set()
    ip_to_host = {}
    http_reqs, http_req_seen = [], set()
    http_resps, http_resp_seen = [], set()
    tls_snis, sni_seen = [], set()
    pkt_count = 0

    for lt, raw in iter_pcapng_packets(pcap_path):
        pkt_count += 1
        parsed = _extract_ip_and_l4(raw, lt)
        if not parsed:
            continue
        proto, src_ip, dst_ip, sport, dport, payload = parsed
        if proto == "UDP" and (sport == 53 or dport == 53):
            res = _parse_dns(payload)
            if res:
                is_resp, queries, answers = res
                if is_resp and answers:
                    qname = queries[0][0] if queries else answers[0][0]
                    for _an, val in answers:
                        if not val.startswith("CNAME:"):
                            ip_to_host.setdefault(val, qname)
                for qname, _qtype in queries:
                    key = (src_ip, dst_ip, is_resp, qname, tuple(answers))
                    if key not in dns_seen:
                        dns_seen.add(key)
                        dns_queries.append(key)
        elif proto == "TCP" and payload:
            if dport == 80 or sport == 80:
                req = _parse_http_request(payload)
                if req:
                    method, url, host, ua, rng = req
                    key = (src_ip, dst_ip, method, url)
                    if key not in http_req_seen:
                        http_req_seen.add(key)
                        http_reqs.append((src_ip, dst_ip, method, url, host, ua, rng))
                resp = _parse_http_response(payload)
                if resp:
                    status_line, clen, ctype, loc, etag, server = resp
                    key = (src_ip, dst_ip, dport, status_line, clen, etag)
                    if key not in http_resp_seen:
                        http_resp_seen.add(key)
                        http_resps.append((src_ip, dst_ip, dport, status_line, clen, ctype, loc, etag, server))
            if dport in (443, 8443, 7443, 9443):
                sni = _parse_tls_sni(payload)
                if sni:
                    key = (src_ip, dst_ip, dport, sni)
                    if key not in sni_seen:
                        sni_seen.add(key)
                        tls_snis.append(key)

    return pkt_count, dns_queries, ip_to_host, http_reqs, http_resps, tls_snis


def format_report(pcap_path, pkt_count, dns_queries, ip_to_host, http_reqs, http_resps, tls_snis):
    lines = [
        "=" * 72,
        f"  Packet Capture Report: {os.path.basename(pcap_path)}",
        f"  Total frames parsed  : {pkt_count}",
        "=" * 72,
    ]

    client_reqs = [x for x in http_reqs if is_client_ip(x[0])]
    other_reqs = [x for x in http_reqs if not is_client_ip(x[0])]
    client_resps = [x for x in http_resps if is_client_ip(x[1])]
    client_dns = [x for x in dns_queries if is_client_ip(x[0]) or is_client_ip(x[1])]
    client_tls = [x for x in tls_snis if is_client_ip(x[0])]

    lines.extend(["", "[1] CLIENT HTTP REQUESTS (192.168.137.x):"])
    if client_reqs:
        for src, dst, method, url, _host, ua, rng in client_reqs:
            lines.append(f"  {src} -> {dst} | {method} {url}")
            if rng or ua:
                lines.append(f"     {('Range=' + rng + ' | ') if rng else ''}{('UA=' + ua) if ua else ''}")
    else:
        lines.append("  (none)")

    lines.extend(["", "[2] CLIENT HTTP INCOMING RESPONSES (to 192.168.137.x):"])
    if client_resps:
        for src, dst, _dport, status_line, clen, ctype, loc, etag, server in client_resps:
            host_hint = f" ({ip_to_host[src]})" if src in ip_to_host else ""
            lines.append(f"  {src}{host_hint} -> {dst} | {status_line} | len={clen or '?'} | type={ctype or '?'}")
            if loc:
                lines.append(f"     Location: {loc}")
            if server or etag:
                lines.append(f"     Server={server or '?'} | ETag={etag or '?'}")
    else:
        lines.append("  (none)")

    lines.extend(["", "[3] CLIENT DNS QUERIES & ANSWERS (192.168.137.x):"])
    if client_dns:
        for src, _dst, is_resp, qname, answers in client_dns:
            if is_resp and answers:
                ans_str = ", ".join(f"{n}={v}" for n, v in answers)
                lines.append(f"  [RESP] {qname} -> {ans_str}")
            elif not is_resp:
                lines.append(f"  [QRY ] {src} -> {qname}")
    else:
        lines.append("  (none)")

    lines.extend(["", "[4] CLIENT TLS SNI (192.168.137.x):"])
    if client_tls:
        for src, dst, dport, sni in client_tls:
            lines.append(f"  {src} -> {dst}:{dport} | SNI={sni}")
    else:
        lines.append("  (none)")

    lines.extend(["", "[5] HOST HTTP REQUESTS (non-192.168.137.x, first 20):"])
    if other_reqs:
        for src, dst, method, url, _host, _ua, _rng in other_reqs[:20]:
            lines.append(f"  {src} -> {dst} | {method} {url}")
    else:
        lines.append("  (none)")

    lines.append("")
    return "\n".join(lines)


def main():
    if len(sys.argv) < 2:
        print("Usage: python parse_pcap.py <input.pcapng> [output_report.txt]")
        sys.exit(1)
    pcap_path = sys.argv[1]
    out_path = sys.argv[2] if len(sys.argv) >= 3 else None
    if not os.path.exists(pcap_path):
        print(f"[!] File not found: {pcap_path}")
        sys.exit(1)
    res = analyze_pcapng(pcap_path)
    report = format_report(pcap_path, *res)
    print(report)
    if out_path:
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(report)
        print(f"[+] Report written to: {out_path}")


if __name__ == "__main__":
    main()
