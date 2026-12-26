#!/usr/bin/env python3
"""生成最小合成 PCAP 示例（仅 RFC 5737 文档地址与合成占位符，不含真实流量）。

用法：
    python scripts/generate_sample_pcap.py --output reports/sample/synthetic_sample.pcap

输出 PCAP 已被 .gitignore 忽略，不要提交任何抓包文件。
"""

from __future__ import annotations

import argparse
from pathlib import Path

from scapy.all import DNS, DNSQR, DNSRR, ICMP, IP, TCP, UDP, Ether, Raw, wrpcap

CLIENT_IP = "192.0.2.10"
SERVER_IP = "198.51.100.20"
CLIENT_MAC = "02:00:00:00:00:01"
SERVER_MAC = "02:00:00:00:00:02"
BASE_TS = 1_700_000_000.0


def _mac(ip: str) -> str:
    return SERVER_MAC if ip == SERVER_IP else CLIENT_MAC


def _tcp(src_ip: str, dst_ip: str, sport: int, dport: int, seq: int, ack: int, flags: str,
         ts: float, payload: bytes = b"", ip_id: int = 1):
    packet = (
        Ether(src=_mac(src_ip), dst=_mac(dst_ip), type=0x0800)
        / IP(src=src_ip, dst=dst_ip, id=ip_id, ttl=64)
        / TCP(sport=sport, dport=dport, seq=seq, ack=ack, flags=flags, window=64240)
    )
    if payload:
        packet = packet / Raw(payload)
    packet.time = BASE_TS + ts
    return packet


def _dns(qr: int, qname: str, dns_id: int, ts: float, *, rcode: int = 0, answer_ip: str | None = None,
         sport: int = 53000, ip_id: int = 1):
    if qr:
        args = {"id": dns_id, "qr": 1, "aa": 1, "rd": 1, "ra": 1, "rcode": rcode,
                "qd": DNSQR(qname=qname, qtype="A")}
        if answer_ip:
            args["an"] = DNSRR(rrname=qname, type="A", ttl=60, rdata=answer_ip)
        src_ip, dst_ip, sport_, dport_ = SERVER_IP, CLIENT_IP, 53, sport
        dns = DNS(**args)
    else:
        src_ip, dst_ip, sport_, dport_ = CLIENT_IP, SERVER_IP, sport, 53
        dns = DNS(id=dns_id, qr=0, rd=1, qd=DNSQR(qname=qname, qtype="A"))
    packet = (
        Ether(src=_mac(src_ip), dst=_mac(dst_ip), type=0x0800)
        / IP(src=src_ip, dst=dst_ip, id=ip_id, ttl=64)
        / UDP(sport=sport_, dport=dport_)
        / dns
    )
    packet.time = BASE_TS + ts
    return packet


def _http_exchange(sport: int, path: str, status: int, ts0: float, ip_id: int) -> list:
    request = (
        f"GET {path} HTTP/1.1\r\nHost: web.netlens.lab\r\nUser-Agent: NetLens-Sample/1.0\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii")
    body = b"synthetic sample response\n"
    reason = {200: "OK", 404: "Not Found"}.get(status, "Status")
    response = (
        f"HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\n"
        f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
    ).encode("ascii") + body
    syn_seq, server_seq = 1000, 5000
    return [
        _tcp(CLIENT_IP, SERVER_IP, sport, 80, syn_seq, 0, "S", ts0, ip_id=ip_id),
        _tcp(SERVER_IP, CLIENT_IP, 80, sport, server_seq, syn_seq + 1, "SA", ts0 + 0.012, ip_id=ip_id + 1),
        _tcp(CLIENT_IP, SERVER_IP, sport, 80, syn_seq + 1, server_seq + 1, "A", ts0 + 0.014, ip_id=ip_id + 2),
        _tcp(CLIENT_IP, SERVER_IP, sport, 80, syn_seq + 1, server_seq + 1, "PA", ts0 + 0.015, request, ip_id + 3),
        _tcp(SERVER_IP, CLIENT_IP, 80, sport, server_seq + 1, syn_seq + 1 + len(request), "PA",
             ts0 + 0.025, response, ip_id + 4),
    ]


def build_sample() -> list:
    packets = [
        _dns(0, "web.netlens.lab", 0x1001, 0.000, ip_id=1),
        _dns(1, "web.netlens.lab", 0x1001, 0.012, answer_ip=SERVER_IP, ip_id=2),
        _dns(0, "missing.netlens.lab", 0x1002, 0.020, ip_id=3),
        _dns(1, "missing.netlens.lab", 0x1002, 0.030, rcode=3, ip_id=4),
    ]
    packets += _http_exchange(40000, "/", 200, 0.100, 10)
    packets += _http_exchange(40001, "/missing", 404, 0.300, 20)
    # 疑似重传：与首个请求相同的五元组和 sequence number
    packets.append(
        _tcp(CLIENT_IP, SERVER_IP, 40000, 80, 1001, 5001, "PA", 0.500, b"retransmitted-segment", 30)
    )
    # 端口拒绝：SYN 后收到 RST,ACK
    packets.append(_tcp(CLIENT_IP, SERVER_IP, 40002, 8081, 9000, 0, "S", 0.600, ip_id=40))
    packets.append(_tcp(SERVER_IP, CLIENT_IP, 8081, 40002, 0, 9001, "RA", 0.602, ip_id=41))
    # ICMP 与未知 EtherType（unknown_count += 1）
    icmp_packet = (
        Ether(src=CLIENT_MAC, dst=SERVER_MAC, type=0x0800)
        / IP(src=CLIENT_IP, dst=SERVER_IP, id=50, ttl=64)
        / ICMP(type=8, code=0, id=1, seq=1)
        / Raw(b"synthetic-ping")
    )
    icmp_packet.time = BASE_TS + 0.700
    packets.append(icmp_packet)
    unknown_packet = (
        Ether(src=CLIENT_MAC, dst=SERVER_MAC, type=0x88B5) / Raw(b"synthetic-unknown-ethertype")
    )
    unknown_packet.time = BASE_TS + 0.800
    packets.append(unknown_packet)
    return packets


def main() -> int:
    parser = argparse.ArgumentParser(description="生成 NetLens 合成示例 PCAP（无真实流量）")
    parser.add_argument(
        "--output",
        default="reports/sample/synthetic_sample.pcap",
        help="输出 PCAP 路径（默认 reports/sample/synthetic_sample.pcap，已被 .gitignore 忽略）",
    )
    args = parser.parse_args()
    target = Path(args.output)
    target.parent.mkdir(parents=True, exist_ok=True)
    packets = build_sample()
    if target.exists():
        target.unlink()
    wrpcap(str(target), packets, linktype=1)
    print(f"wrote {len(packets)} synthetic packets to {target}")
    print("addresses are RFC 5737 documentation ranges; no real capture data is included")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
