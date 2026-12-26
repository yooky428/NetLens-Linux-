"""使用 Scapy 构造最小合成 PCAP 夹具。

所有地址均来自 RFC 5737 文档保留网段（192.0.2.0/24、198.51.100.0/24），
MAC 地址为本地管理地址；HTTP 中的 Cookie/Authorization/正文均为明显的
合成占位符，仅用于验证解析器不会把它们写入输出。
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from scapy.all import DNS, DNSQR, DNSRR, ICMP, IP, TCP, UDP, Ether, PcapWriter, Raw, wrpcap

CLIENT_IP = "192.0.2.10"
SERVER_IP = "198.51.100.20"
CLIENT_IP_2 = "192.0.2.11"
CLIENT_MAC = "02:00:00:00:00:01"
SERVER_MAC = "02:00:00:00:00:02"
BASE_TS = 1_700_000_000.0

SYNTHETIC_COOKIE_SECRET = "SYNTHETIC_COOKIE_SECRET_DO_NOT_OUTPUT"
SYNTHETIC_AUTH_SECRET = "SYNTHETIC_AUTH_SECRET_DO_NOT_OUTPUT"
SYNTHETIC_QUERY_SECRET = "SYNTHETIC_QUERY_SECRET_DO_NOT_OUTPUT"
SYNTHETIC_BODY_SECRET = "SYNTHETIC_BODY_SECRET_DO_NOT_OUTPUT"


def _mac_for(ip: str) -> str:
    return SERVER_MAC if ip == SERVER_IP else CLIENT_MAC


def _stamp(pkt: Any, ts: float) -> Any:
    pkt.time = BASE_TS + float(ts)
    return pkt


def tcp_packet(
    *,
    src_ip: str = CLIENT_IP,
    dst_ip: str = SERVER_IP,
    sport: int = 40000,
    dport: int = 80,
    seq: int = 1,
    ack: int = 0,
    flags: str = "S",
    payload: bytes = b"",
    ts: float = 0.0,
    ip_id: int = 1,
    ttl: int = 64,
) -> Any:
    """构造 Ethernet/IPv4/TCP 数据包；flags 使用 Scapy 字符串（如 S、SA、PA、R）。"""

    packet = (
        Ether(src=_mac_for(src_ip), dst=_mac_for(dst_ip), type=0x0800)
        / IP(src=src_ip, dst=dst_ip, ttl=ttl, id=ip_id)
        / TCP(sport=sport, dport=dport, seq=seq, ack=ack, flags=flags, window=64240)
    )
    if payload:
        packet = packet / Raw(payload)
    return _stamp(packet, ts)


def udp_packet(
    *,
    src_ip: str = CLIENT_IP,
    dst_ip: str = SERVER_IP,
    sport: int = 53000,
    dport: int = 53,
    payload: bytes = b"",
    ts: float = 0.0,
    ip_id: int = 1,
) -> Any:
    packet = (
        Ether(src=_mac_for(src_ip), dst=_mac_for(dst_ip), type=0x0800)
        / IP(src=src_ip, dst=dst_ip, ttl=64, id=ip_id)
        / UDP(sport=sport, dport=dport)
    )
    if payload:
        packet = packet / Raw(payload)
    return _stamp(packet, ts)


def dns_packet(
    *,
    qr: int = 0,
    qname: str = "web.netlens.lab",
    dns_id: int = 0x1234,
    rcode: int = 0,
    qtype: str = "A",
    answer_ip: str | None = None,
    ts: float = 0.0,
    sport: int = 53000,
    ip_id: int = 1,
) -> Any:
    """构造 DNS 查询（qr=0）或响应（qr=1）；UDP 端口固定为 53。"""

    if qr:
        args: dict[str, Any] = {
            "id": dns_id,
            "qr": 1,
            "aa": 1,
            "rd": 1,
            "ra": 1,
            "rcode": rcode,
            "qd": DNSQR(qname=qname, qtype=qtype),
        }
        if answer_ip:
            args["an"] = DNSRR(rrname=qname, type="A", ttl=60, rdata=answer_ip)
        dns = DNS(**args)
        src_ip, dst_ip = SERVER_IP, CLIENT_IP
        sport_, dport_ = 53, sport
    else:
        dns = DNS(id=dns_id, qr=0, rd=1, qd=DNSQR(qname=qname, qtype=qtype))
        src_ip, dst_ip = CLIENT_IP, SERVER_IP
        sport_, dport_ = sport, 53
    packet = (
        Ether(src=_mac_for(src_ip), dst=_mac_for(dst_ip), type=0x0800)
        / IP(src=src_ip, dst=dst_ip, ttl=64, id=ip_id)
        / UDP(sport=sport_, dport=dport_)
        / dns
    )
    return _stamp(packet, ts)


def icmp_packet(*, icmp_type: int = 8, ts: float = 0.0, ip_id: int = 1) -> Any:
    if icmp_type == 8:
        src_ip, dst_ip = CLIENT_IP, SERVER_IP
    else:
        src_ip, dst_ip = SERVER_IP, CLIENT_IP
    packet = (
        Ether(src=_mac_for(src_ip), dst=_mac_for(dst_ip), type=0x0800)
        / IP(src=src_ip, dst=dst_ip, ttl=64, id=ip_id)
        / ICMP(type=icmp_type, code=0, id=1, seq=1)
        / Raw(b"synthetic-ping-payload")
    )
    return _stamp(packet, ts)


def unknown_ether_packet(*, ts: float = 0.0) -> Any:
    """未知 EtherType 帧：不应导致解析失败，应计入 unknown_count。"""

    packet = Ether(src=CLIENT_MAC, dst=SERVER_MAC, type=0x88B5) / Raw(b"synthetic-unknown-ethertype")
    return _stamp(packet, ts)


def http_request_payload(
    *,
    method: str = "GET",
    path: str = "/",
    host: str = "web.netlens.lab",
    extra_headers: str = "",
    body: bytes = b"",
) -> bytes:
    head = (
        f"{method} {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "User-Agent: NetLens-Synthetic-Test/1.0\r\n"
        "Accept: */*\r\n"
        "Connection: close\r\n"
        f"{extra_headers}"
        "\r\n"
    ).encode("ascii")
    return head + body


def http_get_payload(
    path: str = "/search?token=" + SYNTHETIC_QUERY_SECRET + "&page=2",
    host: str = "web.netlens.lab",
) -> bytes:
    """带隐私敏感占位符的合成 HTTP 请求，用于验证脱敏。"""

    extra = (
        f"Cookie: session={SYNTHETIC_COOKIE_SECRET}\r\n"
        f"Authorization: Bearer {SYNTHETIC_AUTH_SECRET}\r\n"
    )
    return http_request_payload(path=path, host=host, extra_headers=extra)


def http_response_payload(
    status: int = 200,
    *,
    reason: str = "OK",
    body: bytes = b"hello from synthetic server\n",
    extra_headers: str = "",
) -> bytes:
    head = (
        f"HTTP/1.1 {status} {reason}\r\n"
        "Server: synthetic-test\r\n"
        "Content-Type: text/plain\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"{extra_headers}"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii")
    return head + body


def http_exchange_packets(
    *,
    sport: int = 40000,
    path: str = "/",
    status: int = 200,
    req_ts: float = 0.011,
    resp_ts: float = 0.031,
    syn_seq: int = 1000,
    server_seq: int = 5000,
    extra_headers: str = "",
    req_payload: bytes | None = None,
    resp_body: bytes = b"hello from synthetic server\n",
    server_ip: str = SERVER_IP,
    dport: int = 80,
    ip_id_base: int = 10,
) -> list[Any]:
    """生成一次完整的 SYN / SYN-ACK / ACK / HTTP 请求 / HTTP 响应。"""

    request = req_payload if req_payload is not None else http_request_payload(path=path, extra_headers=extra_headers)
    response = http_response_payload(
        status=status,
        reason={200: "OK", 404: "Not Found", 500: "Internal Server Error"}.get(status, "Status"),
        body=resp_body,
        extra_headers=extra_headers,
    )
    packets = [
        tcp_packet(
            sport=sport, seq=syn_seq, ack=0, flags="S", dport=dport, ts=0.0, ip_id=ip_id_base
        ),
        tcp_packet(
            src_ip=server_ip,
            dst_ip=CLIENT_IP,
            sport=dport,
            dport=sport,
            seq=server_seq,
            ack=syn_seq + 1,
            flags="SA",
            ts=0.05,
            ip_id=ip_id_base + 1,
        ),
        tcp_packet(
            sport=sport, seq=syn_seq + 1, ack=server_seq + 1, flags="A", dport=dport,
            ts=0.051, ip_id=ip_id_base + 2,
        ),
        tcp_packet(
            sport=sport,
            seq=syn_seq + 1,
            ack=server_seq + 1,
            flags="PA",
            dport=dport,
            payload=request,
            ts=req_ts,
            ip_id=ip_id_base + 3,
        ),
        tcp_packet(
            src_ip=server_ip,
            dst_ip=CLIENT_IP,
            sport=dport,
            dport=sport,
            seq=server_seq + 1,
            ack=syn_seq + 1 + len(request),
            flags="PA",
            payload=response,
            ts=resp_ts,
            ip_id=ip_id_base + 4,
        ),
    ]
    return packets


def shift_packets(packets: list[Any], seconds: float) -> list[Any]:
    """整体平移时间戳（秒），返回同一个列表以便链式使用。"""

    for packet in packets:
        packet.time = float(packet.time) + float(seconds)
    return packets


def write_pcap(path: str | Path, packets: list[Any]) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    if not packets:
        with PcapWriter(str(target), linktype=1, sync=True):
            pass
        return target
    wrpcap(str(target), packets, linktype=1)
    return target


def write_empty_pcap(path: str | Path) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with PcapWriter(str(target), linktype=1, sync=True):
        pass
    return target


def stitch(*packet_lists: list[Any]) -> list[Any]:
    """按顺序拼接多个数据包列表，并把时间戳整体后移以保持单调。"""

    result: list[Any] = []
    offset = 0.0
    for packets in packet_lists:
        if not packets:
            continue
        local = [float(pkt.time) - BASE_TS for pkt in packets]
        shift = max(0.0, offset - min(local)) if local else 0.0
        for pkt in packets:
            new_time = float(pkt.time) + shift
            pkt.time = new_time
            result.append(pkt)
        offset = max(float(pkt.time) for pkt in result) - BASE_TS + 0.001
    return result
