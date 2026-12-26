"""PCAP 解析：使用 Scapy 流式读取，输出最小化、脱敏的结构化数据包记录。

支持 Ethernet + IPv4 + TCP/UDP/ICMP/DNS/明文 HTTP。HTTPS 等加密流量只做 TCP 层
分析，不尝试解密或解析 TLS 内容。无法解析的数据包计入 ``unknown_count``。
"""

from __future__ import annotations

import contextlib
import logging
import re
import struct
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from scapy.all import DNS, ICMP, IP, TCP, UDP, Ether, PcapReader, conf
from scapy.error import Scapy_Exception

from netlens.models import PacketRecord, ParseResult, epoch_to_iso

conf.verb = 0

DNS_QTYPE_NAMES: dict[int, str] = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    65: "HTTPS",
    255: "ANY",
}

DNS_RCODE_NAMES: dict[int, str] = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}

_TCP_FLAG_ORDER: tuple[tuple[str, int], ...] = (
    ("SYN", 0x02),
    ("ACK", 0x10),
    ("FIN", 0x01),
    ("RST", 0x04),
    ("PSH", 0x08),
    ("URG", 0x20),
    ("ECE", 0x40),
    ("CWR", 0x80),
    ("NS", 0x100),
)

_HTTP_METHODS = {
    b"GET",
    b"POST",
    b"PUT",
    b"DELETE",
    b"HEAD",
    b"OPTIONS",
    b"PATCH",
    b"CONNECT",
    b"TRACE",
}
_HTTP_REQUEST_RE = re.compile(rb"^([A-Z][A-Z0-9_-]{1,15})[ \t]+(\S+)[ \t]+HTTP/(\d\.\d)[ \t]*$")
_HTTP_RESPONSE_RE = re.compile(rb"^HTTP/(\d\.\d)[ \t]+(\d{3})(?:[ \t].*)?$")

_WELL_KNOWN_PORTS = {20, 21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 587, 993, 995}


class PcapParseError(RuntimeError):
    """无法打开或解析 PCAP 输入。"""


class _ScapyWarningCapture(logging.Handler):
    """临时捕获 Scapy 读取 PCAP 时的告警，用于识别文件末尾记录截断。"""

    def __init__(self) -> None:
        super().__init__()
        self.messages: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        with contextlib.suppress(Exception):
            self.messages.append(record.getMessage())


def flags_to_string(flags: int) -> str:
    """把 TCP flags 位图转换为稳定的名称列表，如 ``SYN,ACK``。"""

    return ",".join(name for name, bit in _TCP_FLAG_ORDER if flags & bit)


def _safe_float(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError, OverflowError):
        return 0.0


def _packet_lengths(pkt: Any) -> tuple[int, int]:
    try:
        captured = len(bytes(pkt))
    except Exception:  # noqa: BLE001 - 畸形包长度计算失败时回退 0
        captured = 0
    wire = getattr(pkt, "wirelen", None)
    try:
        wire_length = int(wire) if wire is not None and int(wire) > 0 else captured
    except (TypeError, ValueError):
        wire_length = captured
    return max(wire_length, 0), max(captured, 0)


def sanitize_http_path(raw_path: bytes | str, max_length: int = 120) -> str:
    """只保留 HTTP 路径本身：去掉 scheme/host、查询串和片段，并截断。"""

    text = raw_path.decode("latin-1", errors="replace") if isinstance(raw_path, bytes) else raw_path
    if "://" in text:
        try:
            text = urlsplit(text).path or "/"
        except ValueError:
            text = "/"
    text = text.split("#", 1)[0].split("?", 1)[0] or "/"
    text = "".join(ch if 32 <= ord(ch) < 127 else "?" for ch in text)
    if max_length > 0 and len(text) > max_length:
        text = text[:max_length] + "..."
    return text


def _parse_http_payload(payload: bytes, record: PacketRecord, max_path_length: int) -> None:
    """从 TCP 载荷首行提取明文 HTTP 请求方法/路径或响应状态码。

    不限制端口：发往非标准端口的明文 HTTP 扫描/探针请求同样可被识别。
    加密载荷（例如 TLS）不会匹配，因此不会被误报为 HTTP。
    """

    head = payload[:4096]
    first_line = head.split(b"\r\n", 1)[0].split(b"\n", 1)[0].rstrip(b"\r")
    if not first_line:
        return

    response_match = _HTTP_RESPONSE_RE.match(first_line)
    if response_match:
        record.http_version = response_match.group(1).decode("ascii")
        record.http_status = int(response_match.group(2))
        return

    request_match = _HTTP_REQUEST_RE.match(first_line)
    if request_match and request_match.group(1) in _HTTP_METHODS:
        record.http_method = request_match.group(1).decode("ascii")
        record.http_path = sanitize_http_path(request_match.group(2), max_path_length)
        record.http_version = request_match.group(3).decode("ascii")
        return

    # 首行看起来像 HTTP 但无法解析：仅标记，不保存载荷。
    if first_line.startswith(b"HTTP/"):
        record.http_malformed = True
        return
    first_token = first_line.split(b" ", 1)[0]
    if first_token in _HTTP_METHODS and b" HTTP/" in first_line:
        record.http_malformed = True


def _extract_dns(pkt: Any, raw_payload: bytes, record: PacketRecord) -> bool:
    """解析 DNS 元数据；成功返回 True。任何解析异常都只表示“不是有效 DNS”。"""

    layer: Any = None
    try:
        if pkt.haslayer(DNS):
            layer = pkt[DNS]
        elif raw_payload:
            layer = DNS(raw_payload)
    except Exception:  # noqa: BLE001 - 畸形 DNS 载荷不中断解析
        layer = None
    if layer is None:
        return False
    try:
        is_response = bool(int(layer.qr))
        dns_id = int(layer.id) if layer.id is not None else None
        qname: str | None = None
        qtype: str | None = None
        if int(layer.qdcount or 0) > 0 and layer.qd is not None:
            raw_qname = layer.qd.qname
            if isinstance(raw_qname, bytes):
                qname = raw_qname.decode("ascii", errors="replace")
            else:
                qname = str(raw_qname)
            qname = qname.rstrip(".").lower()[:253] or None
            raw_qtype = int(layer.qd.qtype)
            qtype = DNS_QTYPE_NAMES.get(raw_qtype, str(raw_qtype))
        rcode: int | None = None
        rcode_name: str | None = None
        if is_response:
            rcode = int(layer.rcode)
            rcode_name = DNS_RCODE_NAMES.get(rcode, f"RCODE{rcode}")
    except Exception:  # noqa: BLE001
        return False

    record.dns_id = dns_id
    record.dns_query = qname
    record.dns_qtype = qtype
    record.dns_is_response = is_response
    record.dns_rcode = rcode
    record.dns_rcode_name = rcode_name
    return True


def parse_packet(pkt: Any, index: int, max_http_path_length: int = 120) -> PacketRecord:
    """解析单个 Scapy 数据包；不抛出解析异常。"""

    wire_length, captured_length = _packet_lengths(pkt)
    timestamp = _safe_float(getattr(pkt, "time", 0.0))
    record = PacketRecord(
        packet_index=index,
        timestamp=round(timestamp, 6),
        timestamp_iso=epoch_to_iso(timestamp),
        packet_length=wire_length,
        captured_length=captured_length,
    )

    try:
        if pkt.haslayer(Ether):
            ether = pkt[Ether]
            record.src_mac = str(ether.src)
            record.dst_mac = str(ether.dst)

        ip_layer = pkt.getlayer(IP)
        if ip_layer is None:
            record.protocol = "UNKNOWN"
            record.parse_error = "非 IPv4 或无法解析网络层"
            return record

        record.src_ip = str(ip_layer.src)
        record.dst_ip = str(ip_layer.dst)
        record.ttl = int(ip_layer.ttl) if ip_layer.ttl is not None else None

        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            record.protocol = "TCP"
            record.transport = "TCP"
            record.src_port = int(tcp.sport)
            record.dst_port = int(tcp.dport)
            record.tcp_seq = int(tcp.seq) if tcp.seq is not None else None
            record.tcp_ack = int(tcp.ack) if tcp.ack is not None else None
            record.tcp_flags = flags_to_string(int(tcp.flags))
            payload = bytes(tcp.payload)
            record.tcp_payload_length = len(payload)
            if payload:
                _parse_http_payload(payload, record, max_http_path_length)
        elif pkt.haslayer(UDP):
            udp = pkt[UDP]
            record.protocol = "UDP"
            record.transport = "UDP"
            record.src_port = int(udp.sport)
            record.dst_port = int(udp.dport)
            payload = bytes(udp.payload)
            if 53 in (record.src_port, record.dst_port) and _extract_dns(pkt, payload, record):
                record.protocol = "DNS"
        elif pkt.haslayer(ICMP):
            icmp = pkt[ICMP]
            record.protocol = "ICMP"
            record.transport = "ICMP"
            record.icmp_type = int(icmp.type)
            record.icmp_code = int(icmp.code)
        else:
            # 已解析 IPv4，但传输层不是 TCP/UDP/ICMP：归为 OTHER，不算解析失败。
            record.protocol = "OTHER"
    except Exception as exc:  # noqa: BLE001 - 单个数据包异常不能中断整份文件
        record.protocol = "UNKNOWN"
        record.parse_error = f"{type(exc).__name__}: {exc}"[:200]
    return record


def _flags_set(record: PacketRecord) -> set[str]:
    if not record.tcp_flags:
        return set()
    return {part for part in record.tcp_flags.split(",") if part}


def _endpoint_key(ip: str | None, port: int | None) -> tuple[str, int]:
    return (ip or "", int(port) if port is not None else -1)


def _port_heuristic_direction(record: PacketRecord) -> str:
    """未观察到握手时按端口推断方向；已知端口服务端视为 server。"""

    if record.src_port is None or record.dst_port is None:
        return "unknown"
    src_server = record.src_port in _WELL_KNOWN_PORTS or (
        record.src_port < 1024 and record.dst_port >= 1024
    )
    dst_server = record.dst_port in _WELL_KNOWN_PORTS or (
        record.dst_port < 1024 and record.src_port >= 1024
    )
    if src_server and not dst_server:
        return "server_to_client"
    return "client_to_server"


def assign_directions(records: list[PacketRecord]) -> None:
    """根据握手、DNS 标志位与端口推断每条记录的连接方向。

    - 观察到 TCP SYN 的发送方为客户端；SYN-ACK 的发送方为服务端；
    - 同一连接后续数据包沿用已识别的角色；
    - 无握手时：DNS 按查询/响应判断，其余按知名端口启发式，未知则为 unknown；
    - 方向是抓包点推断值，不等同于真实网络拓扑中的客户端/服务端。
    """

    roles: dict[tuple[Any, ...], tuple[tuple[str, int], tuple[str, int]]] = {}

    def conn_key(record: PacketRecord) -> tuple[Any, ...]:
        a = _endpoint_key(record.src_ip, record.src_port)
        b = _endpoint_key(record.dst_ip, record.dst_port)
        return tuple(sorted((a, b)))

    for record in records:
        if record.protocol == "TCP" and record.src_ip and record.dst_ip:
            key = conn_key(record)
            flags = _flags_set(record)
            src = _endpoint_key(record.src_ip, record.src_port)
            dst = _endpoint_key(record.dst_ip, record.dst_port)
            if "SYN" in flags and "ACK" not in flags and "RST" not in flags:
                roles[key] = (src, dst)
                record.direction = "client_to_server"
                continue
            if "SYN" in flags and "ACK" in flags and "RST" not in flags:
                roles.setdefault(key, (dst, src))
            if key not in roles:
                if src[0] and src[1] in _WELL_KNOWN_PORTS and dst[1] not in _WELL_KNOWN_PORTS:
                    roles[key] = (dst, src)
                elif dst[1] in _WELL_KNOWN_PORTS and src[1] not in _WELL_KNOWN_PORTS:
                    roles[key] = (src, dst)
                else:
                    roles[key] = (src, dst)
            client, _server = roles[key]
            record.direction = "client_to_server" if src == client else "server_to_client"
        elif record.protocol == "DNS" and record.src_ip and record.dst_ip:
            key = conn_key(record)
            src = _endpoint_key(record.src_ip, record.src_port)
            dst = _endpoint_key(record.dst_ip, record.dst_port)
            if record.dns_is_response is False:
                roles.setdefault(key, (src, dst))
                record.direction = "client_to_server"
            elif record.dns_is_response is True:
                roles.setdefault(key, (dst, src))
                record.direction = "server_to_client"
            else:
                record.direction = "unknown"
        elif record.protocol == "ICMP":
            if record.icmp_type == 8:
                record.direction = "client_to_server"
            elif record.icmp_type == 0:
                record.direction = "server_to_client"
            else:
                record.direction = "unknown"
        elif record.src_ip and record.dst_ip and record.src_port is not None:
            record.direction = _port_heuristic_direction(record)
        else:
            record.direction = "unknown"


def _safe_timestamp(pkt: Any) -> float:
    return round(_safe_float(getattr(pkt, "time", 0.0)), 6)


def parse_pcap(
    path: str | Path,
    *,
    limit: int | None = None,
    max_http_path_length: int = 120,
) -> ParseResult:
    """解析 PCAP/PCAPNG 文件。

    - 不存在或不是文件：抛出 :class:`PcapParseError`；
    - 空文件、空 PCAP、损坏文件头：返回空结果并写入 ``warnings``/``file_error``；
    - 单个无法解析的数据包：记录为 UNKNOWN 并计入 ``unknown_count``，继续解析；
    - 文件末尾记录损坏导致无法继续时：记录一条 UNKNOWN 并停止，不抛出异常。
    """

    file_path = Path(path)
    if not file_path.exists():
        raise PcapParseError(f"输入文件不存在: {file_path}")
    if not file_path.is_file():
        raise PcapParseError(f"输入路径不是普通文件: {file_path}")
    if limit is not None and (isinstance(limit, bool) or limit < 1):
        raise PcapParseError("limit 必须为正整数")

    result = ParseResult(input=file_path.name)
    started = time.perf_counter()

    if file_path.stat().st_size == 0:
        result.warnings.append("文件大小为 0，按空 PCAP 处理")
        result.parse_duration_ms = round((time.perf_counter() - started) * 1000, 3)
        return result

    try:
        reader = PcapReader(str(file_path))
    except (Scapy_Exception, OSError, EOFError, ValueError, struct.error) as exc:
        result.file_error = f"无法读取 PCAP 文件头: {type(exc).__name__}: {exc}"[:300]
        result.warnings.append(result.file_error)
        result.parse_duration_ms = round((time.perf_counter() - started) * 1000, 3)
        return result

    index = 0
    file_size = file_path.stat().st_size
    stream = getattr(reader, "f", None)
    warning_capture = _ScapyWarningCapture()
    scapy_logger = logging.getLogger("scapy.runtime")
    scapy_logger.addHandler(warning_capture)
    try:
        while True:
            if limit is not None and index >= limit:
                result.truncated_by_limit = True
                result.warnings.append(f"已按 limit={limit} 提前停止读取，报告仅覆盖前 {index} 个包")
                break
            try:
                position_before = int(stream.tell()) if stream is not None else None
            except (OSError, ValueError):
                position_before = None
            warning_capture.messages.clear()
            try:
                pkt = reader.read_packet()
            except EOFError:
                # 正常的文件末尾在读取前已位于 file_size；若仍有剩余字节却读不出完整记录，
                # 说明末尾记录被截断，计入 unknown_count 而不是静默丢弃。
                if position_before is not None and position_before < file_size:
                    index += 1
                    result.packet_count += 1
                    result.unknown_count += 1
                    result.records.append(
                        PacketRecord(
                            packet_index=index,
                            timestamp=0.0,
                            protocol="UNKNOWN",
                            parse_error="PCAP 末尾记录不完整（文件可能被截断）",
                        )
                    )
                    result.warnings.append(
                        f"第 {index} 条 PCAP 记录不完整或文件被截断，已计入 unknown_count"
                    )
                break
            except Exception as exc:  # noqa: BLE001 - 损坏记录不应中断整份文件
                index += 1
                result.packet_count += 1
                result.unknown_count += 1
                result.records.append(
                    PacketRecord(
                        packet_index=index,
                        timestamp=0.0,
                        protocol="UNKNOWN",
                        parse_error=f"读取记录失败: {type(exc).__name__}: {exc}"[:200],
                    )
                )
                result.warnings.append(
                    f"第 {index} 条 PCAP 记录读取失败，后续记录无法定位，已停止读取: "
                    f"{type(exc).__name__}"
                )
                break

            index += 1
            if any("truncated" in message.lower() for message in warning_capture.messages):
                # 文件记录长度小于 PCAP 头声明的 caplen：属于文件被截断，不计入已解析。
                wire_length, captured_length = _packet_lengths(pkt)
                timestamp = _safe_timestamp(pkt)
                result.records.append(
                    PacketRecord(
                        packet_index=index,
                        timestamp=timestamp,
                        timestamp_iso=epoch_to_iso(timestamp),
                        protocol="UNKNOWN",
                        packet_length=wire_length,
                        captured_length=captured_length,
                        parse_error="PCAP 记录被截断（文件末尾数据不完整）",
                    )
                )
                result.packet_count += 1
                result.unknown_count += 1
                result.warnings.append(
                    f"第 {index} 条 PCAP 记录被截断，已计入 unknown_count"
                )
                continue
            try:
                record = parse_packet(pkt, index, max_http_path_length)
            except Exception as exc:  # noqa: BLE001 - 双保险：解析函数本身也做了捕获
                wire_length, captured_length = _packet_lengths(pkt)
                record = PacketRecord(
                    packet_index=index,
                    timestamp=_safe_timestamp(pkt),
                    protocol="UNKNOWN",
                    packet_length=wire_length,
                    captured_length=captured_length,
                    parse_error=f"{type(exc).__name__}: {exc}"[:200],
                )
            result.records.append(record)
            result.packet_count += 1
            if record.protocol == "UNKNOWN":
                result.unknown_count += 1
    finally:
        scapy_logger.removeHandler(warning_capture)
        with contextlib.suppress(Exception):
            reader.close()

    assign_directions(result.records)
    result.parsed_count = result.packet_count - result.unknown_count
    if result.unknown_count:
        result.warnings.append(
            f"有 {result.unknown_count} 个数据包无法解析为受支持的 IPv4 协议"
            "（非 IPv4、未知链路类型或畸形报文），已计入 unknown_count。"
        )
    result.parse_duration_ms = round((time.perf_counter() - started) * 1000, 3)
    return result
