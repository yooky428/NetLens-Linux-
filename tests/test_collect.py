"""collect 测试：输出字段完整性、CSV 导出、/proc 解析与缺失命令的清晰错误。"""

from __future__ import annotations

import csv
import json
import os
import sys
from pathlib import Path

import pytest

from netlens.collect import (
    collect_network,
    export_csv,
    parse_proc_net_dev,
    parse_proc_net_route,
    parse_proc_net_sockets,
    parse_resolv_conf,
    parse_ss_listen,
)
from netlens.external import ExternalCommandError, find_command, run_external


def test_collect_output_fields_complete():
    data = collect_network(command_timeout=5.0)

    assert data["schema_version"]
    assert data["tool"] == "netlens"
    assert data["hostname"]
    assert data["kernel"]
    assert data["collected_at"]
    assert isinstance(data["interfaces"], list) and data["interfaces"]
    for iface in data["interfaces"]:
        assert {"name", "index", "mac", "mtu", "operstate", "addresses", "stats"} <= set(iface)
        assert isinstance(iface["stats"], dict)
        assert "rx_bytes" in iface["stats"] and "tx_bytes" in iface["stats"]
        for address in iface["addresses"]:
            assert {"family", "address", "prefixlen", "scope"} <= set(address)
    ifnames = {iface["name"] for iface in data["interfaces"]}
    assert "lo" in ifnames
    assert isinstance(data["routes"], list)
    assert data["route_source"] in ("ip", "/proc/net/route", None)
    assert isinstance(data["listening_ports"], list)
    for port in data["listening_ports"]:
        assert {"protocol", "local_address", "port", "state", "source"} <= set(port)
        assert isinstance(port["port"], int)
    assert isinstance(data["sockets"], list)
    for sock in data["sockets"]:
        assert {
            "protocol", "family", "local_address", "local_port",
            "remote_address", "remote_port", "state", "uid", "inode",
        } <= set(sock)
    dns = data["dns"]
    assert {"source", "nameservers", "search", "domain", "options"} <= set(dns)
    assert isinstance(dns["nameservers"], list)
    stats = data["statistics"]
    for key in (
        "interface_totals", "interface_count", "socket_count", "tcp_state_counts",
        "udp_state_counts", "listening_port_count", "tool_error_count", "warning_count",
    ):
        assert key in stats
    assert stats["interface_count"] == len(data["interfaces"])
    assert stats["socket_count"] == len(data["sockets"])
    assert stats["tool_error_count"] == len(data["tool_errors"])
    assert {"ip", "ss"} <= set(data["tools"])
    # 必须可直接 JSON 序列化
    json.dumps(data, ensure_ascii=False)


def test_collect_missing_ip_ss_returns_clear_errors(tmp_path, monkeypatch):
    empty_bin = tmp_path / "empty_bin"
    empty_bin.mkdir()
    monkeypatch.setenv("PATH", str(empty_bin))

    data = collect_network(command_timeout=1.0)

    assert data["tools"]["ip"]["available"] is False
    assert data["tools"]["ss"]["available"] is False
    assert data["tool_errors"]
    messages = "\n".join(item["error"] for item in data["tool_errors"])
    assert "ip" in messages and "ss" in messages
    assert "未找到必需的命令" in messages
    assert any("ip" in warning and "未找到" in warning for warning in data["warnings"])
    assert any("ss" in warning and "未找到" in warning for warning in data["warnings"])
    # 仍然返回了来自 /proc 的数据，没有崩溃
    assert data["interfaces"]
    assert data["sockets"]
    assert data["route_source"] in ("/proc/net/route", None)
    assert all(item["source"] == "/proc/net" for item in data["listening_ports"])
    assert data["statistics"]["tool_error_count"] == len(data["tool_errors"])


def test_export_csv_writes_expected_files_and_rows(tmp_path):
    data = collect_network(command_timeout=5.0)
    files = export_csv(data, tmp_path / "csv")

    names = {Path(path).name for path in files}
    assert names == {
        "interfaces.csv", "sockets.csv", "listening_ports.csv", "routes.csv", "dns.csv"
    }
    for path in files:
        assert Path(path).is_file()
    with (tmp_path / "csv" / "interfaces.csv").open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == len(data["interfaces"])
    assert {"name", "mac", "mtu", "addresses", "rx_bytes", "tx_bytes"} <= set(rows[0])
    with (tmp_path / "csv" / "sockets.csv").open(encoding="utf-8", newline="") as handle:
        socket_rows = list(csv.DictReader(handle))
    assert len(socket_rows) == len(data["sockets"])
    with (tmp_path / "csv" / "dns.csv").open(encoding="utf-8", newline="") as handle:
        dns_rows = list(csv.DictReader(handle))
    assert {row["type"] for row in dns_rows} <= {"nameservers", "search", "domain", "options"}
    assert sum(1 for row in dns_rows if row["type"] == "nameservers") == len(
        data["dns"]["nameservers"]
    )


def test_parse_proc_net_dev():
    text = (
        "Inter-|   Receive                                                |  Transmit\n"
        " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
        "    lo: 1000 10 0 0 0 0 0 0 2000 20 1 2 0 0 0 0\n"
        "  eth0: 500 5 1 0 0 0 0 0 600 6 0 0 0 0 0 0\n"
    )
    interfaces = parse_proc_net_dev(text)
    assert [item["name"] for item in interfaces] == ["lo", "eth0"]
    assert interfaces[0]["stats"]["rx_bytes"] == 1000
    assert interfaces[0]["stats"]["tx_packets"] == 20
    assert interfaces[1]["stats"]["rx_errors"] == 1


def test_parse_proc_net_sockets_ipv4_ipv6_and_udp():
    header = (
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt"
        "   uid  timeout inode ref pointer drops\n"
    )
    tcp4 = header + (
        "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000"
        "  1000        0 12345 1 0000000000000000 100 0 0 10 0\n"
        "   1: 0A0200C0:9C40 146433C6:0050 01 00000000:00000000 00:00000000 00000000"
        "  1000        0 12346 1 0000000000000000 20 4 30 10 -1\n"
    )
    sockets4 = parse_proc_net_sockets(tcp4, "tcp", "ipv4")
    assert len(sockets4) == 2
    assert sockets4[0]["local_address"] == "127.0.0.1"
    assert sockets4[0]["local_port"] == 8080
    assert sockets4[0]["state"] == "LISTEN"
    assert sockets4[0]["uid"] == 1000 and sockets4[0]["inode"] == 12345
    assert sockets4[1]["local_address"] == "192.0.2.10"
    assert sockets4[1]["local_port"] == 40000
    assert sockets4[1]["remote_address"] == "198.51.100.20"
    assert sockets4[1]["remote_port"] == 80
    assert sockets4[1]["state"] == "ESTABLISHED"

    tcp6 = header + (
        "   0: 00000000000000000000000001000000:0050 00000000000000000000000000000000:0000"
        " 0A 00000000:00000000 00:00000000 00000000  0 0 555 1 0 100 0 0 10 0\n"
    )
    sockets6 = parse_proc_net_sockets(tcp6, "tcp", "ipv6")
    assert sockets6[0]["local_address"] == "::1"
    assert sockets6[0]["local_port"] == 80
    assert sockets6[0]["family"] == "ipv6"

    udp = header + (
        "   0: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000"
        "  101        0 777 2 0 0 0 0 10 0\n"
    )
    udp_sockets = parse_proc_net_sockets(udp, "udp", "ipv4")
    assert udp_sockets[0]["local_port"] == 53
    assert udp_sockets[0]["state"] == "UNCONN"


def test_parse_proc_net_route():
    text = (
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
        "wlp0s20f3\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n"
        "wlp0s20f3\t0000A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n"
    )
    routes = parse_proc_net_route(text)
    assert len(routes) == 2
    assert routes[0]["interface"] == "wlp0s20f3"
    assert routes[0]["destination"] == "0.0.0.0"
    assert routes[0]["gateway"] == "192.168.1.1"
    assert routes[0]["mask"] == "0.0.0.0"
    assert routes[0]["default"] is True
    assert routes[1]["destination"] == "192.168.0.0"
    assert routes[1]["mask"] == "255.255.255.0"
    assert routes[1]["default"] is False


def test_parse_resolv_conf():
    text = (
        "# comment\n"
        "nameserver 127.0.0.53\n"
        "nameserver 192.0.2.53\n"
        "nameserver 127.0.0.53\n"
        "search netlens.lab\n"
        "domain example.internal\n"
        "options edns0 trust-ad\n"
    )
    parsed = parse_resolv_conf(text)
    assert parsed["nameservers"] == ["127.0.0.53", "192.0.2.53", "127.0.0.53"]
    assert parsed["search"] == ["netlens.lab"]
    assert parsed["domain"] == "example.internal"
    assert parsed["options"] == ["edns0", "trust-ad"]
    assert parse_resolv_conf("")["nameservers"] == []


def test_parse_ss_listen_handles_queues_and_ipv6():
    text = (
        "tcp LISTEN 0 4096 127.0.0.1:8080 0.0.0.0:*\n"
        "tcp LISTEN 0 4096 [::]:80 [::]:*\n"
        "udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*\n"
        "tcp ESTAB 0 0 127.0.0.1:50000 127.0.0.1:8080\n"
        "malformed line\n"
    )
    parsed = parse_ss_listen(text)
    assert [(item["protocol"], item["local_address"], item["port"], item["state"]) for item in parsed] == [
        ("tcp", "127.0.0.1", 8080, "LISTEN"),
        ("tcp", "::", 80, "LISTEN"),
        ("udp", "127.0.0.53", 53, "UNCONN"),
    ]
    assert all(item["source"] == "ss" for item in parsed)


def test_external_command_missing_gives_clear_error(tmp_path, monkeypatch):
    empty_bin = tmp_path / "empty_bin"
    empty_bin.mkdir()
    monkeypatch.setenv("PATH", str(empty_bin))

    for tool in ("tcpdump", "ip", "ss"):
        with pytest.raises(ExternalCommandError) as excinfo:
            find_command(tool)
        message = str(excinfo.value)
        assert tool in message
        assert "未找到必需的命令" in message
        assert "PATH" in message

    with pytest.raises(ExternalCommandError) as excinfo:
        run_external(["tcpdump", "--version"])
    assert "tcpdump" in str(excinfo.value)


def test_external_command_available_and_nonzero_exit():
    completed = run_external(["sh", "-c", "printf hello"])
    assert completed.stdout == "hello"
    assert find_command("sh") == os.path.realpath(find_command("sh")) or find_command("sh").endswith(
        "sh"
    )
    with pytest.raises(ExternalCommandError) as excinfo:
        run_external(["sh", "-c", "echo boom >&2; exit 3"])
    assert "退出码 3" in str(excinfo.value)
    assert "boom" in str(excinfo.value)
    # 确保 Python 解释器路径仍可用于子进程测试（本测试不依赖网络）
    assert sys.executable
