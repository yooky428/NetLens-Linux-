"""Linux 网络状态采集：/proc/net 为主，ip/ss 为辅，可选导出 CSV。

只读取本机状态，不修改网卡、路由、防火墙或 DNS 配置。
"""

from __future__ import annotations

import csv
import json
import platform
import shutil
import socket
from collections import Counter
from pathlib import Path
from typing import Any

from netlens.external import ExternalCommandError, run_external
from netlens.models import SCHEMA_VERSION, utc_now_iso

TCP_STATES: dict[str, str] = {
    "01": "ESTABLISHED",
    "02": "SYN_SENT",
    "03": "SYN_RECV",
    "04": "FIN_WAIT1",
    "05": "FIN_WAIT2",
    "06": "TIME_WAIT",
    "07": "CLOSE",
    "08": "CLOSE_WAIT",
    "09": "LAST_ACK",
    "0A": "LISTEN",
    "0B": "CLOSING",
    "0C": "NEW_SYN_RECV",
}

UDP_STATES: dict[str, str] = {
    "01": "ESTABLISHED",
    "02": "ESTABLISHED",
    "03": "ESTABLISHED",
    "04": "ESTABLISHED",
    "05": "ESTABLISHED",
    "06": "ESTABLISHED",
    "07": "UNCONN",
    "08": "ESTABLISHED",
}

RX_TX_FIELDS = (
    "rx_bytes",
    "rx_packets",
    "rx_errors",
    "rx_dropped",
    "rx_fifo_errors",
    "rx_frame_errors",
    "rx_compressed",
    "rx_multicast",
    "tx_bytes",
    "tx_packets",
    "tx_errors",
    "tx_dropped",
    "tx_fifo_errors",
    "tx_collisions",
    "tx_carrier_errors",
    "tx_compressed",
)


def _read_text(path: Path) -> tuple[str | None, str | None]:
    try:
        return path.read_text(encoding="utf-8", errors="replace"), None
    except OSError as exc:
        return None, f"无法读取 {path}: {exc}"


def _decode_ipv4_hex(value: str) -> str:
    raw = bytes.fromhex(value)
    return socket.inet_ntop(socket.AF_INET, raw[::-1])


def _decode_ipv6_hex(value: str) -> str:
    raw = bytes.fromhex(value)
    if len(raw) != 16:
        raise ValueError("IPv6 地址长度必须为 16 字节")
    # /proc/net/tcp6 以 4 个小端 32 位字存储地址。
    reordered = b"".join(raw[offset : offset + 4][::-1] for offset in range(0, 16, 4))
    return socket.inet_ntop(socket.AF_INET6, reordered)


def parse_proc_net_dev(text: str) -> list[dict[str, Any]]:
    interfaces: list[dict[str, Any]] = []
    for line in text.splitlines()[2:]:
        if ":" not in line:
            continue
        name, rest = line.split(":", 1)
        values = rest.split()
        if len(values) < len(RX_TX_FIELDS):
            continue
        try:
            numbers = [int(value) for value in values[: len(RX_TX_FIELDS)]]
        except ValueError:
            continue
        interfaces.append({"name": name.strip(), "stats": dict(zip(RX_TX_FIELDS, numbers, strict=True))})
    return interfaces


def parse_proc_net_route(text: str) -> list[dict[str, Any]]:
    routes: list[dict[str, Any]] = []
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 11:
            continue
        try:
            destination = _decode_ipv4_hex(parts[1])
            gateway = _decode_ipv4_hex(parts[2])
            mask = _decode_ipv4_hex(parts[7])
            flags = int(parts[3], 16)
            metric = int(parts[6])
            mtu = int(parts[8])
        except (ValueError, OSError):
            continue
        routes.append(
            {
                "raw_source": "proc",
                "interface": parts[0],
                "destination": destination,
                "gateway": gateway,
                "mask": mask,
                "flags": flags,
                "metric": metric,
                "mtu": mtu,
                "protocol": None,
                "scope": None,
                "prefsrc": None,
                "default": destination == "0.0.0.0" and mask == "0.0.0.0",
            }
        )
    return routes


def parse_proc_net_sockets(text: str, protocol: str, family: str) -> list[dict[str, Any]]:
    decode = _decode_ipv6_hex if family == "ipv6" else _decode_ipv4_hex
    state_map = TCP_STATES if protocol == "tcp" else UDP_STATES
    sockets: list[dict[str, Any]] = []
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 10 or ":" not in parts[1] or ":" not in parts[2]:
            continue
        try:
            local_hex, local_port_hex = parts[1].rsplit(":", 1)
            remote_hex, remote_port_hex = parts[2].rsplit(":", 1)
            local_address = decode(local_hex)
            remote_address = decode(remote_hex)
            local_port = int(local_port_hex, 16)
            remote_port = int(remote_port_hex, 16)
        except (ValueError, OSError):
            continue
        state_hex = parts[3].upper()
        state = state_map.get(state_hex, f"UNKNOWN({state_hex})")
        uid = int(parts[7]) if parts[7].isdigit() else None
        inode = int(parts[9]) if parts[9].isdigit() else None
        sockets.append(
            {
                "protocol": protocol,
                "family": family,
                "local_address": local_address,
                "local_port": local_port,
                "remote_address": remote_address,
                "remote_port": remote_port,
                "state": state,
                "uid": uid,
                "inode": inode,
            }
        )
    return sockets


def parse_resolv_conf(text: str, source: str = "/etc/resolv.conf") -> dict[str, Any]:
    result: dict[str, Any] = {
        "source": source,
        "nameservers": [],
        "search": [],
        "domain": None,
        "options": [],
    }
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        parts = line.split()
        keyword = parts[0].lower()
        values = parts[1:]
        if keyword == "nameserver" and values:
            result["nameservers"].append(values[0])
        elif keyword in ("search", "sortlist") and values:
            if keyword == "search":
                result["search"].extend(values)
        elif keyword == "domain" and values:
            result["domain"] = values[0]
        elif keyword == "options":
            result["options"].extend(values)
    return result


def parse_ss_listen(text: str) -> list[dict[str, Any]]:
    listening: list[dict[str, Any]] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 6:
            continue
        protocol = parts[0].lower()
        if protocol not in ("tcp", "udp"):
            continue
        state = parts[1]
        if state not in ("LISTEN", "UNCONN"):
            continue
        # 列顺序：Netid State Recv-Q Send-Q Local-Address:Port Peer-Address:Port [Process]
        local = parts[4]
        if ":" not in local:
            continue
        address, port_text = local.rsplit(":", 1)
        try:
            port = int(port_text)
        except ValueError:
            continue
        address = address.strip("[]").split("%", 1)[0] or "*"
        listening.append(
            {
                "protocol": protocol,
                "local_address": address,
                "port": port,
                "state": state,
                "source": "ss",
            }
        )
    return listening


def _fallback_listening_ports(sockets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    ports: list[dict[str, Any]] = []
    for item in sockets:
        is_listening = (item["protocol"] == "tcp" and item["state"] == "LISTEN") or (
            item["protocol"] == "udp" and item["remote_port"] == 0
        )
        if not is_listening:
            continue
        ports.append(
            {
                "protocol": item["protocol"],
                "local_address": item["local_address"],
                "port": item["local_port"],
                "state": "LISTEN" if item["protocol"] == "tcp" else "UNCONN",
                "source": "/proc/net",
            }
        )
    return ports


def _dedupe_listening(ports: list[dict[str, Any]]) -> list[dict[str, Any]]:
    unique: dict[tuple[Any, ...], dict[str, Any]] = {}
    for item in ports:
        key = (item["protocol"], item["local_address"], item["port"], item["state"])
        unique.setdefault(key, item)
    return sorted(
        unique.values(),
        key=lambda item: (item["protocol"], item["port"], item["local_address"]),
    )


def _normalize_ip_route(item: dict[str, Any]) -> dict[str, Any]:
    flags = item.get("flags")
    if isinstance(flags, list):
        flags = ",".join(str(value) for value in flags)
    destination = item.get("dst", "")
    return {
        "raw_source": "ip",
        "interface": item.get("dev"),
        "destination": destination,
        "gateway": item.get("gateway"),
        "mask": None,
        "flags": flags,
        "metric": item.get("metric"),
        "mtu": item.get("mtu"),
        "protocol": item.get("protocol"),
        "scope": item.get("scope"),
        "prefsrc": item.get("prefsrc"),
        "default": destination == "default" or destination == "0.0.0.0/0",
    }


def _tool_failure(data: dict[str, Any], tool: str, operation: str, exc: Exception) -> None:
    message = str(exc)
    data["tool_errors"].append({"tool": tool, "operation": operation, "error": message})
    data["warnings"].append(f"{operation}: {message}")


def collect_network(
    *,
    command_timeout: float = 5.0,
    proc_root: str | Path = "/proc",
    resolv_conf: str | Path = "/etc/resolv.conf",
) -> dict[str, Any]:
    """采集本机网络状态，返回可直接 JSON 序列化的字典。

    缺少 ip/ss 或 /proc 文件不可读时，结果仍会返回，并在 ``tool_errors`` /
    ``warnings`` 中给出清晰错误；不会抛出异常导致进程崩溃。
    """

    proc = Path(proc_root)
    data: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "tool": "netlens",
        "collected_at": utc_now_iso(),
        "hostname": socket.gethostname(),
        "kernel": platform.release(),
        "sources": [],
        "interfaces": [],
        "routes": [],
        "route_source": None,
        "listening_ports": [],
        "sockets": [],
        "dns": {
            "source": str(resolv_conf),
            "nameservers": [],
            "search": [],
            "domain": None,
            "options": [],
        },
        "statistics": {},
        "tools": {"ip": {"available": bool(shutil.which("ip")), "errors": []},
                  "ss": {"available": bool(shutil.which("ss")), "errors": []}},
        "tool_errors": [],
        "warnings": [],
    }

    hostname_text, _ = _read_text(proc / "sys" / "kernel" / "hostname")
    if hostname_text and hostname_text.strip():
        data["hostname"] = hostname_text.strip()

    # ---- /proc/net/dev ----
    dev_text, dev_error = _read_text(proc / "net" / "dev")
    if dev_text is not None:
        data["sources"].append("/proc/net/dev")
        proc_interfaces = parse_proc_net_dev(dev_text)
    else:
        proc_interfaces = []
        data["warnings"].append(dev_error or "无法读取 /proc/net/dev")

    interfaces: dict[str, dict[str, Any]] = {}
    for item in proc_interfaces:
        interfaces[item["name"]] = {
            "name": item["name"],
            "index": None,
            "mac": None,
            "mtu": None,
            "operstate": None,
            "flags": [],
            "addresses": [],
            "stats": item["stats"],
        }

    # ---- ip -j addr / ip -j route ----
    routes: list[dict[str, Any]] = []
    try:
        completed = run_external(["ip", "-j", "addr"], timeout=command_timeout)
        address_data = json.loads(completed.stdout or "[]")
        data["sources"].append("ip -j addr")
        for item in address_data:
            name = str(item.get("ifname", ""))
            if not name:
                continue
            entry = interfaces.setdefault(
                name,
                {
                    "name": name,
                    "index": None,
                    "mac": None,
                    "mtu": None,
                    "operstate": None,
                    "flags": [],
                    "addresses": [],
                    "stats": None,
                },
            )
            entry["index"] = item.get("ifindex")
            entry["mac"] = item.get("address")
            entry["mtu"] = item.get("mtu")
            entry["operstate"] = item.get("operstate")
            entry["flags"] = list(item.get("flags", []))
            entry["addresses"] = [
                {
                    "family": info.get("family"),
                    "address": info.get("local"),
                    "prefixlen": info.get("prefixlen"),
                    "scope": info.get("scope"),
                }
                for info in item.get("addr_info", [])
                if info.get("local")
            ]
    except ExternalCommandError as exc:
        _tool_failure(data, "ip", "ip -j addr", exc)
        data["tools"]["ip"]["errors"].append(str(exc))
    except (ValueError, TypeError) as exc:
        message = f"无法解析 ip -j addr 输出: {exc}"
        data["tool_errors"].append({"tool": "ip", "operation": "ip -j addr", "error": message})
        data["tools"]["ip"]["errors"].append(message)
        data["warnings"].append(message)

    try:
        completed = run_external(["ip", "-j", "route"], timeout=command_timeout)
        route_data = json.loads(completed.stdout or "[]")
        data["sources"].append("ip -j route")
        routes = [_normalize_ip_route(item) for item in route_data if isinstance(item, dict)]
        data["route_source"] = "ip"
    except ExternalCommandError as exc:
        _tool_failure(data, "ip", "ip -j route", exc)
        data["tools"]["ip"]["errors"].append(str(exc))
    except (ValueError, TypeError) as exc:
        message = f"无法解析 ip -j route 输出: {exc}"
        data["tool_errors"].append({"tool": "ip", "operation": "ip -j route", "error": message})
        data["tools"]["ip"]["errors"].append(message)
        data["warnings"].append(message)

    # ---- /proc/net/route（ip 不可用时的回退） ----
    route_text, route_error = _read_text(proc / "net" / "route")
    if route_text is not None:
        data["sources"].append("/proc/net/route")
        proc_routes = parse_proc_net_route(route_text)
        if not routes:
            routes = proc_routes
            data["route_source"] = "/proc/net/route"
    elif route_error and not routes:
        data["warnings"].append(route_error)
    data["routes"] = routes

    # ---- Socket 表 ----
    socket_tables = (
        ("tcp", "ipv4", "tcp"),
        ("tcp", "ipv6", "tcp6"),
        ("udp", "ipv4", "udp"),
        ("udp", "ipv6", "udp6"),
    )
    sockets: list[dict[str, Any]] = []
    for protocol, family, filename in socket_tables:
        text, error = _read_text(proc / "net" / filename)
        if text is None:
            data["warnings"].append(error or f"无法读取 /proc/net/{filename}")
            continue
        data["sources"].append(f"/proc/net/{filename}")
        sockets.extend(parse_proc_net_sockets(text, protocol, family))
    data["sockets"] = sockets

    # ---- DNS ----
    resolv_text, resolv_error = _read_text(Path(resolv_conf))
    if resolv_text is not None:
        data["dns"] = parse_resolv_conf(resolv_text, str(resolv_conf))
        data["sources"].append(str(resolv_conf))
    else:
        data["warnings"].append(resolv_error or f"无法读取 {resolv_conf}")

    # ---- ss -tuln ----
    try:
        completed = run_external(["ss", "-H", "-tuln"], timeout=command_timeout)
        data["sources"].append("ss -H -tuln")
        listening = parse_ss_listen(completed.stdout or "")
        if not listening and sockets:
            listening = _fallback_listening_ports(sockets)
        data["listening_ports"] = _dedupe_listening(listening)
    except ExternalCommandError as exc:
        _tool_failure(data, "ss", "ss -H -tuln", exc)
        data["tools"]["ss"]["errors"].append(str(exc))
        data["listening_ports"] = _dedupe_listening(_fallback_listening_ports(sockets))

    data["interfaces"] = sorted(interfaces.values(), key=lambda item: item["name"])
    data["dns"]["nameservers"] = list(dict.fromkeys(data["dns"]["nameservers"]))

    # ---- 统计 ----
    totals = {
        key: sum(
            int(item["stats"].get(key, 0) or 0)
            for item in data["interfaces"]
            if isinstance(item.get("stats"), dict)
        )
        for key in (
            "rx_bytes",
            "rx_packets",
            "rx_errors",
            "rx_dropped",
            "tx_bytes",
            "tx_packets",
            "tx_errors",
            "tx_dropped",
        )
    }
    tcp_state_counts = Counter(item["state"] for item in sockets if item["protocol"] == "tcp")
    udp_state_counts = Counter(item["state"] for item in sockets if item["protocol"] == "udp")
    data["statistics"] = {
        "interface_totals": totals,
        "interface_count": len(data["interfaces"]),
        "socket_count": len(sockets),
        "tcp_state_counts": dict(sorted(tcp_state_counts.items())),
        "udp_state_counts": dict(sorted(udp_state_counts.items())),
        "listening_port_count": len(data["listening_ports"]),
        "tool_error_count": len(data["tool_errors"]),
        "warning_count": len(data["warnings"]),
    }
    return data


def _write_csv(path: Path, fieldnames: list[str], rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({key: row.get(key) for key in fieldnames})


def export_csv(data: dict[str, Any], csv_dir: str | Path) -> list[str]:
    """把采集结果导出为 interfaces.csv、sockets.csv、listening_ports.csv、routes.csv、dns.csv。"""

    target = Path(csv_dir)
    target.mkdir(parents=True, exist_ok=True)
    written: list[str] = []

    interface_rows = []
    for item in data.get("interfaces", []):
        stats = item.get("stats") or {}
        interface_rows.append(
            {
                "name": item.get("name"),
                "index": item.get("index"),
                "mac": item.get("mac"),
                "mtu": item.get("mtu"),
                "operstate": item.get("operstate"),
                "addresses": "; ".join(
                    f"{addr.get('address')}/{addr.get('prefixlen')}"
                    for addr in item.get("addresses", [])
                ),
                "rx_bytes": stats.get("rx_bytes"),
                "rx_packets": stats.get("rx_packets"),
                "rx_errors": stats.get("rx_errors"),
                "rx_dropped": stats.get("rx_dropped"),
                "tx_bytes": stats.get("tx_bytes"),
                "tx_packets": stats.get("tx_packets"),
                "tx_errors": stats.get("tx_errors"),
                "tx_dropped": stats.get("tx_dropped"),
            }
        )
    files = {
        "interfaces.csv": (
            [
                "name", "index", "mac", "mtu", "operstate", "addresses", "rx_bytes", "rx_packets",
                "rx_errors", "rx_dropped", "tx_bytes", "tx_packets", "tx_errors", "tx_dropped",
            ],
            interface_rows,
        ),
        "sockets.csv": (
            [
                "protocol", "family", "local_address", "local_port", "remote_address",
                "remote_port", "state", "uid", "inode",
            ],
            data.get("sockets", []),
        ),
        "listening_ports.csv": (
            ["protocol", "local_address", "port", "state", "source"],
            data.get("listening_ports", []),
        ),
        "routes.csv": (
            [
                "raw_source", "interface", "destination", "gateway", "mask", "flags",
                "metric", "mtu", "protocol", "scope", "prefsrc", "default",
            ],
            data.get("routes", []),
        ),
    }
    dns = data.get("dns", {})
    dns_rows: list[dict[str, Any]] = []
    for key in ("nameservers", "search", "options"):
        for value in dns.get(key, []):
            dns_rows.append({"type": key, "value": value})
    if dns.get("domain"):
        dns_rows.append({"type": "domain", "value": dns["domain"]})
    files["dns.csv"] = (["type", "value"], dns_rows)

    for name, (fieldnames, rows) in files.items():
        path = target / name
        _write_csv(path, fieldnames, rows)
        written.append(str(path))
    return written
