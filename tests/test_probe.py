"""受控探测测试：TCP 成功/拒绝/超时、DNS 失败/超时、HTTP 成功/异常、TLS 异常。"""

from __future__ import annotations

import contextlib
import http.server
import json
import socket
import threading
import time

import pytest

from netlens import probe as probe_module
from netlens.probe import (
    ProbeValidationError,
    run_probe,
    run_probes,
    summarize_probe_results,
    validate_target,
)


@contextlib.contextmanager
def running_http_server():
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        received_paths: list[str] = []

        def do_GET(self):  # noqa: N802 - BaseHTTPRequestHandler API
            Handler.received_paths.append(self.path)
            if self.path.startswith("/500"):
                status, body = 500, b"server error body"
            elif self.path.startswith("/404"):
                status, body = 404, b"not found body"
            else:
                status, body = 200, b"hello body"
            self.send_response(status)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.send_header("Set-Cookie", "sid=SYNTHETIC_COOKIE_SECRET_DO_NOT_OUTPUT")
            self.end_headers()
            self.wfile.write(body)
            self.close_connection = True

        def log_message(self, format, *args):  # noqa: A002 - 屏蔽测试日志
            return

    Handler.received_paths = []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1], Handler.received_paths
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


@contextlib.contextmanager
def listening_tcp_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(16)
    server.settimeout(0.1)
    stop = threading.Event()

    def accept_loop():
        while not stop.is_set():
            try:
                connection, _address = server.accept()
            except (TimeoutError, OSError):
                continue
            with contextlib.suppress(OSError):
                connection.close()

    thread = threading.Thread(target=accept_loop, daemon=True)
    thread.start()
    try:
        yield server.getsockname()[1]
    finally:
        stop.set()
        server.close()
        thread.join(timeout=2)


@contextlib.contextmanager
def raw_response_server(response: bytes, *, delay: float = 0.0):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]

    def serve():
        try:
            connection, _address = server.accept()
            with connection:
                connection.settimeout(1.0)
                with contextlib.suppress(OSError):
                    connection.recv(4096)
                if delay:
                    time.sleep(delay)
                if response:
                    with contextlib.suppress(OSError):
                        connection.sendall(response)
        except OSError:
            pass
        finally:
            server.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        thread.join(timeout=3)


def _free_closed_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def test_tcp_probe_success():
    with listening_tcp_server() as port:
        result = run_probe("127.0.0.1", port, protocol="tcp", timeout=2.0)

    assert result.ok is True
    assert result.category == "success"
    assert result.remote_ip == "127.0.0.1"
    assert result.resolved_ips == ["127.0.0.1"]
    assert result.dns_ms is not None and result.dns_ms >= 0
    assert result.tcp_ms is not None and result.tcp_ms >= 0
    assert result.total_ms is not None and result.total_ms >= result.tcp_ms
    assert result.first_byte_ms is None
    assert result.http_status is None
    assert result.error_type is None


def test_tcp_probe_closed_port_is_refused():
    port = _free_closed_port()
    result = run_probe("127.0.0.1", port, protocol="tcp", timeout=2.0)

    assert result.ok is False
    assert result.category == "tcp_refused"
    assert result.error_type == "ConnectionRefusedError"
    assert "拒绝" in (result.error_message or "")
    assert result.tcp_ms is None
    assert result.dns_ms is not None
    assert result.total_ms is not None
    assert result.remote_ip is None


def test_tcp_probe_timeout_is_distinct_from_refused(monkeypatch):
    def fake_connect_any(ips, port, timeout_s):
        return None, None, [(ips[0], TimeoutError(f"TCP 建连超过 {timeout_s} 秒"))]

    monkeypatch.setattr(probe_module, "_connect_any", fake_connect_any)
    result = run_probe("127.0.0.1", 65000, protocol="tcp", timeout=0.2)

    assert result.category == "tcp_timeout"
    assert result.ok is False
    assert result.error_type == "TimeoutError"
    assert "超过" in (result.error_message or "")
    assert result.tcp_ms is None
    assert result.total_ms is not None


def test_dns_failure_category(monkeypatch):
    def fake_getaddrinfo(host, port, *args, **kwargs):
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")

    monkeypatch.setattr(probe_module.socket, "getaddrinfo", fake_getaddrinfo)
    result = run_probe("missing.netlens.lab", 80, protocol="tcp", timeout=1.0)

    assert result.category == "dns_failure"
    assert result.ok is False
    assert result.error_type == "gaierror"
    assert result.resolved_ips == []
    assert result.tcp_ms is None
    assert result.dns_ms is None
    assert result.total_ms is not None


def test_dns_timeout_category(monkeypatch):
    def slow_getaddrinfo(host, port, *args, **kwargs):
        time.sleep(0.3)
        return []

    monkeypatch.setattr(probe_module.socket, "getaddrinfo", slow_getaddrinfo)
    started = time.perf_counter()
    result = run_probe("slow.netlens.lab", 80, protocol="dns", timeout=0.05)
    elapsed = time.perf_counter() - started

    assert result.category == "dns_timeout"
    assert result.ok is False
    assert result.error_type == "DnsTimeoutError"
    assert elapsed < 0.3
    assert result.total_ms is not None


def test_dns_probe_success_and_ip_literal_note():
    result = run_probe("localhost", 80, protocol="dns", timeout=2.0)
    assert result.ok is True
    assert result.category == "success"
    assert result.resolved_ips
    assert result.dns_ms is not None
    assert result.tcp_ms is None
    assert result.total_ms is not None

    ip_result = run_probe("127.0.0.1", 80, protocol="dns", timeout=2.0)
    assert ip_result.ok is True
    assert ip_result.resolved_ips == ["127.0.0.1"]
    assert any("IP 字面量" in note for note in ip_result.notes)


def test_http_probe_success_records_timings_and_hides_secrets():
    with running_http_server() as (port, received):
        result = run_probe(
            "127.0.0.1",
            port,
            protocol="http",
            timeout=2.0,
            path="/ok?token=SYNTHETIC_QUERY_SECRET_DO_NOT_OUTPUT",
        )

    assert result.ok is True
    assert result.category == "success"
    assert result.http_status == 200
    assert result.http_version == "1.1"
    assert result.path == "/ok"
    assert received == ["/ok?token=SYNTHETIC_QUERY_SECRET_DO_NOT_OUTPUT"]
    for phase in ("dns_ms", "tcp_ms", "first_byte_ms", "total_ms"):
        assert getattr(result, phase) is not None and getattr(result, phase) >= 0
    assert result.tls_ms is None
    assert result.total_ms >= result.first_byte_ms
    assert result.response_bytes and result.response_bytes > 0
    serialized = json.dumps(result.to_dict(), ensure_ascii=False)
    assert "SYNTHETIC_QUERY_SECRET_DO_NOT_OUTPUT" not in serialized
    assert "SYNTHETIC_COOKIE_SECRET_DO_NOT_OUTPUT" not in serialized
    assert "Set-Cookie" not in serialized
    assert "hello body" not in serialized


@pytest.mark.parametrize("path,status", [("/404", 404), ("/500", 500)])
def test_http_error_status_is_classified(path, status):
    with running_http_server() as (port, _received):
        result = run_probe("127.0.0.1", port, protocol="http", timeout=2.0, path=path)

    assert result.ok is False
    assert result.category == "http_status_error"
    assert result.http_status == status
    assert result.error_type == f"HTTP{status}"
    assert result.first_byte_ms is not None
    assert result.total_ms is not None


def test_http_malformed_response_is_protocol_error():
    with raw_response_server(b"THIS IS NOT HTTP\r\n\r\n") as port:
        result = run_probe("127.0.0.1", port, protocol="http", timeout=2.0)

    assert result.category == "http_protocol_error"
    assert result.ok is False
    assert result.error_type == "BadStatusLine"
    assert result.http_status is None
    assert result.first_byte_ms is not None


def test_http_empty_response_is_protocol_error():
    with raw_response_server(b"") as port:
        result = run_probe("127.0.0.1", port, protocol="http", timeout=2.0)

    assert result.category == "http_protocol_error"
    assert result.error_type == "EmptyResponse"
    assert result.http_status is None


def test_http_response_timeout_after_tcp_connect():
    with raw_response_server(b"", delay=0.4) as port:
        started = time.perf_counter()
        result = run_probe("127.0.0.1", port, protocol="http", timeout=0.1)
        elapsed = time.perf_counter() - started

    assert result.category == "http_timeout"
    assert result.ok is False
    assert result.error_type == "TimeoutError"
    assert result.tcp_ms is not None
    assert result.first_byte_ms is None
    assert result.error_message and "首字节" in result.error_message
    assert elapsed < 0.4


def test_https_to_plain_http_server_is_tls_error():
    with raw_response_server(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n") as port:
        result = run_probe("127.0.0.1", port, protocol="https", timeout=2.0)

    assert result.category == "tls_error"
    assert result.ok is False
    assert result.tcp_ms is not None
    assert result.tls_ms is not None
    assert result.first_byte_ms is None
    assert result.http_status is None
    assert result.error_type is not None


@pytest.mark.parametrize(
    "kwargs",
    [
        {"host": "", "port": 80, "protocol": "tcp", "timeout": 1.0},
        {"host": "127.0.0.1", "port": 0, "protocol": "tcp", "timeout": 1.0},
        {"host": "127.0.0.1", "port": 70000, "protocol": "tcp", "timeout": 1.0},
        {"host": "127.0.0.1", "port": 80, "protocol": "icmp", "timeout": 1.0},
        {"host": "127.0.0.1", "port": 80, "protocol": "tcp", "timeout": 0.0},
        {"host": "127.0.0.1", "port": 80, "protocol": "http", "timeout": 1.0, "path": "no-slash"},
        {"host": "bad host", "port": 80, "protocol": "tcp", "timeout": 1.0},
    ],
)
def test_invalid_probe_arguments(kwargs):
    with pytest.raises(ProbeValidationError):
        validate_target(**kwargs)


def test_run_probes_count_interval_and_summary():
    port = _free_closed_port()
    started = time.perf_counter()
    results = run_probes("127.0.0.1", port, protocol="tcp", timeout=1.0, count=3, interval=0.02)
    elapsed = time.perf_counter() - started

    assert [item.seq for item in results] == [1, 2, 3]
    assert all(item.category == "tcp_refused" for item in results)
    assert elapsed >= 0.04
    summary = summarize_probe_results(results)
    assert summary["total"] == 3
    assert summary["success"] == 0
    assert summary["failed"] == 3
    assert summary["categories"] == {"tcp_refused": 3}
    assert summary["tcp_refused"] == 3
    assert summary["timing_ms"]["total_ms"]["count"] == 3
    assert summary["timing_ms"]["tcp_ms"]["count"] == 0
    with pytest.raises(ProbeValidationError):
        run_probes("127.0.0.1", port, protocol="tcp", timeout=1.0, count=0)
