#!/usr/bin/env python3
"""NetLens 隔离实验用的最小权威 DNS 服务（仅标准库）。

只应答命令行显式配置的 A 记录；其余名称一律返回 NXDOMAIN，不向上游转发。
仅运行在 internal Docker 网络中，供实验 A/D 生成受控 DNS 流量。
"""

from __future__ import annotations

import argparse
import contextlib
import signal
import socket
import struct
import sys
import time

QTYPE_NAMES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 255: "ANY"}
RCODE_NAMES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


def read_name(data: bytes, offset: int) -> tuple[str, int]:
    """解析（可能是压缩指针的）DNS 名称，返回名称与紧随其后的偏移。"""

    labels: list[str] = []
    end_offset: int | None = None
    jumps = 0
    while True:
        if offset >= len(data):
            raise ValueError("DNS 名称越界")
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise ValueError("DNS 压缩指针不完整")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if end_offset is None:
                end_offset = offset + 2
            offset = pointer
            jumps += 1
            if jumps > 32:
                raise ValueError("DNS 压缩指针循环")
            continue
        offset += 1
        if offset + length > len(data):
            raise ValueError("DNS 标签越界")
        labels.append(data[offset : offset + length].decode("ascii", errors="replace"))
        offset += length
    return ".".join(labels), (end_offset if end_offset is not None else offset)


def parse_question(data: bytes) -> tuple[int, int, str, int, int, bytes]:
    if len(data) < 12:
        raise ValueError("DNS 报文过短")
    txid, flags, qdcount, _ancount, _nscount, _arcount = struct.unpack("!HHHHHH", data[:12])
    if qdcount != 1:
        raise ValueError("仅支持单个问题")
    name, offset = read_name(data, 12)
    if offset + 4 > len(data):
        raise ValueError("DNS 问题段不完整")
    qtype, qclass = struct.unpack("!HH", data[offset : offset + 4])
    return txid, flags, name, qtype, qclass, data[12 : offset + 4]


def build_response(
    query: bytes, records: dict[str, str], ttl: int = 30
) -> tuple[bytes, int, str, int]:
    txid, flags, name, qtype, qclass, question = parse_question(query)
    key = name.lower().rstrip(".")
    known = key in records
    answer_section = b""
    answers = 0
    if known and qtype == 1 and qclass == 1:
        rcode = 0
        answers = 1
        answer_section = (
            b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, ttl, 4) + socket.inet_aton(records[key])
        )
    elif known:
        # 名称存在但没有该类型记录：NOERROR + 0 答案（NODATA），避免 AAAA 查询触发 NXDOMAIN。
        rcode = 0
    else:
        rcode = 3  # NXDOMAIN
    # QR=1, AA=1, 保留 RD 位, RA=1, RCODE
    response_flags = 0x8000 | 0x0400 | (flags & 0x0100) | 0x0080 | (rcode & 0x000F)
    header = struct.pack("!HHHHHH", txid, response_flags, 1, answers, 0, 0)
    return header + question + answer_section, rcode, name, qtype


def load_records(values: list[str]) -> dict[str, str]:
    records: dict[str, str] = {}
    for item in values:
        if "=" not in item:
            raise ValueError(f"--record 需要 NAME=IPV4 格式，收到: {item!r}")
        name, address = item.split("=", 1)
        key = name.strip().lower().rstrip(".")
        if not key:
            raise ValueError("记录名不能为空")
        socket.inet_aton(address.strip())
        records[key] = address.strip()
    return records


def serve(listen: str, port: int, records: dict[str, str], ttl: int) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((listen, port))
    sock.settimeout(0.5)
    running = True

    def handle_signal(_signum: int, _frame: object) -> None:
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)
    print(
        f"lab_dns listening on {listen}:{port} records={records} ttl={ttl}",
        flush=True,
    )
    try:
        while running:
            try:
                data, peer = sock.recvfrom(4096)
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                response, rcode, name, qtype = build_response(data, records, ttl)
            except ValueError as exc:
                print(f"lab_dns ignored malformed query from {peer[0]}:{peer[1]}: {exc}", flush=True)
                continue
            with contextlib.suppress(OSError):
                sock.sendto(response, peer)
            stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            qtype_name = QTYPE_NAMES.get(qtype, str(qtype))
            print(
                f"{stamp} query from {peer[0]}:{peer[1]} qname={name or '.'} "
                f"qtype={qtype_name} rcode={RCODE_NAMES.get(rcode, rcode)}",
                flush=True,
            )
    finally:
        sock.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="NetLens 隔离实验用最小 DNS 服务")
    parser.add_argument("--listen", default="0.0.0.0", help="监听地址（实验网络内）")
    parser.add_argument("--port", type=int, default=53, help="监听 UDP 端口（默认 53）")
    parser.add_argument("--record", action="append", default=[], metavar="NAME=IPV4", help="静态 A 记录，可重复")
    parser.add_argument("--ttl", type=int, default=30, help="A 记录 TTL（秒）")
    args = parser.parse_args(argv)
    try:
        records = load_records(args.record)
        serve(args.listen, args.port, records, args.ttl)
    except (OSError, ValueError) as exc:
        print(f"lab_dns error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
