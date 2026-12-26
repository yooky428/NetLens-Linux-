"""受控连接探测：DNS、TCP、HTTP、HTTPS。

设计约束：
- 只向用户显式指定的 host/port 发起连接，不扫描、不访问其它主机；
- 明确区分 DNS 失败、端口拒绝、连接超时、TLS 异常与 HTTP 响应异常；
- 不保存 HTTP 正文和头部，只保留状态码与耗时等元数据。
"""

from __future__ import annotations

import contextlib
import http.client
import io
import ipaddress
import queue
import re
import socket
import ssl
import statistics
import threading
import time
from collections import Counter
from typing import Any

from netlens.models import (
    CATEGORY_LABELS,
    DNS_FAILURE,
    DNS_TIMEOUT,
    HTTP_ERROR,
    HTTP_PROTOCOL_ERROR,
    HTTP_STATUS_ERROR,
    HTTP_TIMEOUT,
    SUCCESS,
    TCP_ERROR,
    TCP_REFUSED,
    TCP_TIMEOUT,
    TLS_ERROR,
    TLS_TIMEOUT,
    ProbeResult,
    utc_now_iso,
)

SUPPORTED_PROTOCOLS = ("dns", "tcp", "http", "https")
PROTOCOL_DEFAULT_PORTS = {"dns": 53, "tcp": 80, "http": 80, "https": 443}
MAX_RESPONSE_BYTES = 1_048_576
MAX_ERROR_MESSAGE = 240

_STATUS_LINE_RE = re.compile(rb"^HTTP/(\d\.\d)[ \t]+(\d{3})(?:[ \t][^\r\n]*)?$")


class ProbeValidationError(ValueError):
    """探测参数不合法。"""


class _DnsTimeoutError(Exception):
    """在线程中执行的 getaddrinfo 超过 timeout。"""


def _elapsed_ms(start: float) -> float:
    return (time.perf_counter() - start) * 1000.0


def _short_error(exc: BaseException) -> str:
    message = " ".join(str(exc).split())
    text = f"{type(exc).__name__}: {message}" if message else type(exc).__name__
    return text[:MAX_ERROR_MESSAGE]


def _is_ip_literal(host: str) -> bool:
    candidate = host.strip("[]")
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        return False
    return True


def _display_path(path: str) -> str:
    """去除查询参数和片段，避免把可能的隐私参数写入输出。"""

    clean = path.split("#", 1)[0].split("?", 1)[0] or "/"
    return clean[:200]


def validate_target(
    host: str,
    port: int,
    protocol: str,
    timeout: float,
    path: str = "/",
) -> None:
    """校验并规范化探测参数；不合法时抛出 :class:`ProbeValidationError`。"""

    if not isinstance(host, str) or not host.strip():
        raise ProbeValidationError("host 不能为空")
    host = host.strip()
    if len(host) > 253:
        raise ProbeValidationError("host 长度不能超过 253")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in host):
        raise ProbeValidationError("host 不能包含空白或控制字符")
    if any(ch in host for ch in "/\\@?#"):
        raise ProbeValidationError("host 不能包含 / \\ @ ? # 等字符")
    try:
        host.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ProbeValidationError("host 仅支持 ASCII 主机名或 IP 地址") from exc
    if protocol not in SUPPORTED_PROTOCOLS:
        raise ProbeValidationError(f"protocol 必须是 {', '.join(SUPPORTED_PROTOCOLS)} 之一")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ProbeValidationError("port 必须是 1-65535 之间的整数")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ProbeValidationError("timeout 必须是数字")
    if not 0 < float(timeout) <= 300:
        raise ProbeValidationError("timeout 必须大于 0 且不超过 300 秒")
    if protocol in ("http", "https"):
        if not isinstance(path, str) or not path.startswith("/"):
            raise ProbeValidationError("path 必须以 / 开头")
        if len(path) > 2048:
            raise ProbeValidationError("path 长度不能超过 2048")
        if any(ord(ch) < 33 or ord(ch) > 126 for ch in path):
            raise ProbeValidationError("path 仅支持可打印 ASCII 字符且不能包含空白")


def _resolve(host: str, port: int, timeout_s: float) -> list[str]:
    """带超时的 getaddrinfo，返回去重后的 IP 列表（按系统返回顺序）。"""

    results: queue.Queue[tuple[str, Any]] = queue.Queue(maxsize=1)

    def worker() -> None:
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            results.put(("ok", infos))
        except BaseException as exc:  # noqa: BLE001 - 原样传回主线程分类
            results.put(("error", exc))

    thread = threading.Thread(target=worker, name="netlens-dns", daemon=True)
    thread.start()
    try:
        kind, payload = results.get(timeout=timeout_s)
    except queue.Empty as exc:
        raise _DnsTimeoutError(f"DNS 解析超过 {timeout_s:g} 秒未返回") from exc
    if kind == "error":
        raise payload
    addresses: list[str] = []
    for _family, _socktype, _proto, _canonname, sockaddr in payload:
        address = sockaddr[0]
        if address not in addresses:
            addresses.append(address)
    return addresses


def _sockaddr(ip: str, port: int) -> tuple[int, tuple[Any, ...]]:
    try:
        socket.inet_pton(socket.AF_INET, ip)
        return socket.AF_INET, (ip, port)
    except OSError:
        return socket.AF_INET6, (ip, port, 0, 0)


def _connect_any(
    ips: list[str], port: int, timeout_s: float
) -> tuple[socket.socket | None, str | None, list[tuple[str, BaseException]]]:
    """依次尝试解析出的地址，共用同一个 TCP 建连超时预算。"""

    deadline = time.perf_counter() + timeout_s
    errors: list[tuple[str, BaseException]] = []
    for ip in ips:
        remaining = deadline - time.perf_counter()
        if remaining <= 0:
            errors.append((ip, TimeoutError(f"TCP 建连超过 {timeout_s:g} 秒")))
            break
        family, sockaddr = _sockaddr(ip, port)
        try:
            sock = socket.socket(family, socket.SOCK_STREAM)
        except OSError as exc:
            errors.append((ip, exc))
            continue
        try:
            sock.settimeout(remaining)
            sock.connect(sockaddr)
            return sock, ip, errors
        except OSError as exc:
            sock.close()
            errors.append((ip, exc))
    return None, None, errors


def _classify_connect_errors(
    errors: list[tuple[str, BaseException]], port: int, timeout_s: float
) -> tuple[str, str, str]:
    for ip, exc in errors:
        if isinstance(exc, (TimeoutError, socket.timeout)):
            return TCP_TIMEOUT, type(exc).__name__, f"连接 {ip}:{port} 超过 {timeout_s:g} 秒未完成"
    for ip, exc in errors:
        if isinstance(exc, ConnectionRefusedError):
            return (
                TCP_REFUSED,
                type(exc).__name__,
                f"连接 {ip}:{port} 被拒绝（对端返回 RST / Connection refused）",
            )
    if errors:
        ip, exc = errors[-1]
        return TCP_ERROR, type(exc).__name__, f"连接 {ip}:{port} 失败：{_short_error(exc)}"
    return TCP_ERROR, "NoAddress", "没有可尝试的目标地址"


def _build_http_request(host: str, port: int, protocol: str, path: str) -> bytes:
    host_header = host
    if ":" in host and not host.startswith("["):
        host_header = f"[{host}]"
    default_port = 443 if protocol == "https" else 80
    if port != default_port:
        host_header = f"{host_header}:{port}"
    request = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host_header}\r\n"
        "User-Agent: NetLens/0.1\r\n"
        "Accept: */*\r\n"
        "Connection: close\r\n"
        "\r\n"
    )
    return request.encode("ascii")


def _discard_headers(rest: bytes) -> None:
    """使用 http.client 解析响应头后立即丢弃，不保留任何头部值。"""

    header_blob, separator, _body = rest.partition(b"\r\n\r\n")
    if not separator:
        return
    try:
        http.client.parse_headers(io.BytesIO(header_blob + b"\r\n\r\n"))
    except (http.client.HTTPException, ValueError, OSError):
        # 头部解析失败不改变状态行已确定的结论。
        return


def _finish(
    result: ProbeResult,
    category: str,
    start: float,
    *,
    error_type: str | None = None,
    error_message: str | None = None,
) -> ProbeResult:
    result.category = category
    result.ok = category == SUCCESS
    result.error_type = error_type
    result.error_message = error_message[:MAX_ERROR_MESSAGE] if error_message else None
    result.total_ms = _elapsed_ms(start)
    return result


def run_probe(
    host: str,
    port: int,
    protocol: str = "http",
    timeout: float = 3.0,
    path: str = "/",
    seq: int = 1,
) -> ProbeResult:
    """执行一次探测并返回结构化结果；网络错误被分类而不是抛出。"""

    validate_target(host, port, protocol, timeout, path)
    host = host.strip()
    start = time.perf_counter()
    result = ProbeResult(
        seq=seq,
        protocol=protocol,
        host=host,
        port=port,
        path=_display_path(path) if protocol in ("http", "https") else None,
        category=HTTP_ERROR,
        ok=False,
        started_at=utc_now_iso(),
    )

    # 1. DNS 解析阶段
    dns_start = time.perf_counter()
    try:
        ips = _resolve(host, port, float(timeout))
    except _DnsTimeoutError as exc:
        return _finish(result, DNS_TIMEOUT, start, error_type="DnsTimeoutError", error_message=str(exc))
    except socket.gaierror as exc:
        return _finish(result, DNS_FAILURE, start, error_type=type(exc).__name__, error_message=_short_error(exc))
    except OSError as exc:
        return _finish(result, DNS_FAILURE, start, error_type=type(exc).__name__, error_message=_short_error(exc))
    result.dns_ms = _elapsed_ms(dns_start)
    result.resolved_ips = ips
    if _is_ip_literal(host):
        result.notes.append("host 为 IP 字面量，getaddrinfo 未发起 DNS 查询")
    if not ips:
        return _finish(
            result,
            DNS_FAILURE,
            start,
            error_type="NoAddress",
            error_message="DNS 解析未返回任何地址",
        )
    if protocol == "dns":
        return _finish(result, SUCCESS, start)

    # 2. TCP 建连阶段
    tcp_start = time.perf_counter()
    sock, remote_ip, errors = _connect_any(ips, port, float(timeout))
    if sock is None:
        category, error_type, message = _classify_connect_errors(errors, port, float(timeout))
        if len(errors) > 1:
            result.notes.append(f"共尝试 {len(errors)} 个解析地址")
        return _finish(result, category, start, error_type=error_type, error_message=message)
    result.tcp_ms = _elapsed_ms(tcp_start)
    result.remote_ip = remote_ip
    if errors:
        result.notes.append(f"前 {len(errors)} 个地址连接失败后切换到 {remote_ip}")

    try:
        if protocol == "tcp":
            return _finish(result, SUCCESS, start)

        # 3. TLS 握手阶段（仅 https）
        if protocol == "https":
            tls_start = time.perf_counter()
            raw_sock = sock
            try:
                context = ssl.create_default_context()
                sock.settimeout(float(timeout))
                sock = context.wrap_socket(sock, server_hostname=host)
            except TimeoutError as exc:
                result.tls_ms = _elapsed_ms(tls_start)
                return _finish(
                    result,
                    TLS_TIMEOUT,
                    start,
                    error_type=type(exc).__name__,
                    error_message=f"TLS 握手超过 {float(timeout):g} 秒未完成",
                )
            except (ssl.SSLError, ssl.CertificateError, OSError) as exc:
                result.tls_ms = _elapsed_ms(tls_start)
                return _finish(
                    result,
                    TLS_ERROR,
                    start,
                    error_type=type(exc).__name__,
                    error_message=_short_error(exc),
                )
            finally:
                if sock is raw_sock:
                    # wrap_socket 失败时确保底层 socket 被释放；成功时 sock 已替换。
                    raw_sock.close()
            result.tls_ms = _elapsed_ms(tls_start)

        # 4. HTTP 请求与响应阶段：首字节 + 完整响应
        request = _build_http_request(host, port, protocol, path)
        http_start = time.perf_counter()
        deadline = http_start + float(timeout)

        def remaining() -> float:
            value = deadline - time.perf_counter()
            if value <= 0:
                raise TimeoutError("HTTP 阶段超过 timeout")
            return value

        try:
            sock.settimeout(remaining())
            sock.sendall(request)
            sock.settimeout(remaining())
            first = sock.recv(1)
            result.first_byte_ms = _elapsed_ms(http_start)
            if not first:
                return _finish(
                    result,
                    HTTP_PROTOCOL_ERROR,
                    start,
                    error_type="EmptyResponse",
                    error_message="对端关闭连接且未返回任何 HTTP 数据",
                )
            buffer = bytearray(first)
            while len(buffer) < MAX_RESPONSE_BYTES:
                sock.settimeout(remaining())
                chunk = sock.recv(min(65536, MAX_RESPONSE_BYTES - len(buffer)))
                if not chunk:
                    break
                buffer.extend(chunk)
            if len(buffer) >= MAX_RESPONSE_BYTES:
                result.response_truncated = True
                result.notes.append(f"响应超过 {MAX_RESPONSE_BYTES} 字节上限，已截断")
        except TimeoutError as exc:
            if result.first_byte_ms is None:
                message = f"等待 HTTP 响应首字节超过 {float(timeout):g} 秒"
            else:
                message = f"读取完整 HTTP 响应超过 {float(timeout):g} 秒"
            return _finish(
                result,
                HTTP_TIMEOUT,
                start,
                error_type=type(exc).__name__,
                error_message=message,
            )
        except ConnectionResetError as exc:
            return _finish(result, HTTP_ERROR, start, error_type=type(exc).__name__, error_message=_short_error(exc))
        except OSError as exc:
            return _finish(result, HTTP_ERROR, start, error_type=type(exc).__name__, error_message=_short_error(exc))

        result.response_bytes = len(buffer)
        status_line, _separator, rest = bytes(buffer).partition(b"\n")
        status_line = status_line.rstrip(b"\r")
        match = _STATUS_LINE_RE.match(status_line)
        if not match:
            return _finish(
                result,
                HTTP_PROTOCOL_ERROR,
                start,
                error_type="BadStatusLine",
                error_message="响应首行不是合法的 HTTP 状态行（HTTP/x.y NNN）",
            )
        result.http_version = match.group(1).decode("ascii")
        result.http_status = int(match.group(2))
        _discard_headers(rest)
        if result.http_status >= 400:
            return _finish(
                result,
                HTTP_STATUS_ERROR,
                start,
                error_type=f"HTTP{result.http_status}",
                error_message=f"HTTP 响应状态码 {result.http_status}",
            )
        return _finish(result, SUCCESS, start)
    finally:
        with contextlib.suppress(OSError):
            sock.close()


def run_probes(
    host: str,
    port: int,
    protocol: str = "http",
    timeout: float = 3.0,
    path: str = "/",
    count: int = 1,
    interval: float = 0.0,
) -> list[ProbeResult]:
    """连续执行 ``count`` 次探测，每次独立建连。"""

    validate_target(host, port, protocol, timeout, path)
    if isinstance(count, bool) or not isinstance(count, int) or not 1 <= count <= 1000:
        raise ProbeValidationError("count 必须是 1-1000 之间的整数")
    if isinstance(interval, bool) or not isinstance(interval, (int, float)) or not 0 <= interval <= 60:
        raise ProbeValidationError("interval 必须在 0-60 秒之间")
    results: list[ProbeResult] = []
    for index in range(count):
        results.append(
            run_probe(host, port, protocol=protocol, timeout=timeout, path=path, seq=index + 1)
        )
        if index < count - 1 and interval > 0:
            time.sleep(interval)
    return results


def _timing_stats(values: list[float]) -> dict[str, float | int | None]:
    if not values:
        return {"count": 0, "min": None, "mean": None, "median": None, "max": None}
    return {
        "count": len(values),
        "min": round(min(values), 3),
        "mean": round(statistics.fmean(values), 3),
        "median": round(statistics.median(values), 3),
        "max": round(max(values), 3),
    }


def summarize_probe_results(results: list[ProbeResult] | list[dict[str, Any]]) -> dict[str, Any]:
    """汇总探测分类与各阶段耗时（全部为实际测量值，不做推测）。"""

    items = [item.to_dict() if isinstance(item, ProbeResult) else dict(item) for item in results]
    total = len(items)
    categories = Counter(str(item.get("category", "unknown")) for item in items)
    success = int(categories.get(SUCCESS, 0))
    statuses = Counter(
        str(item["http_status"]) for item in items if item.get("http_status") is not None
    )
    timing: dict[str, dict[str, Any]] = {}
    for phase in ("dns_ms", "tcp_ms", "tls_ms", "first_byte_ms", "total_ms"):
        values = [
            float(item[phase])
            for item in items
            if isinstance(item.get(phase), (int, float)) and not isinstance(item.get(phase), bool)
        ]
        timing[phase] = _timing_stats(values)
    return {
        "total": total,
        "success": success,
        "failed": total - success,
        "success_rate": round(success / total, 6) if total else None,
        "categories": dict(sorted(categories.items())),
        "category_labels": {
            key: CATEGORY_LABELS.get(key, key) for key in sorted(categories)
        },
        "http_statuses": dict(sorted(statuses.items())),
        "dns_failures": int(categories.get(DNS_FAILURE, 0)) + int(categories.get(DNS_TIMEOUT, 0)),
        "tcp_refused": int(categories.get(TCP_REFUSED, 0)),
        "tcp_timeouts": int(categories.get(TCP_TIMEOUT, 0)),
        "tls_errors": int(categories.get(TLS_ERROR, 0)) + int(categories.get(TLS_TIMEOUT, 0)),
        "http_errors": sum(
            int(categories.get(key, 0))
            for key in (HTTP_TIMEOUT, HTTP_ERROR, HTTP_PROTOCOL_ERROR, HTTP_STATUS_ERROR)
        ),
        "timing_ms": timing,
    }


def render_results_text(payload: dict[str, Any]) -> str:
    """把 diagnose 结果渲染为适合终端阅读的文本（不使用任何颜色控制符）。"""

    target = payload.get("target", {})
    lines = [
        f"NetLens diagnose: protocol={target.get('protocol')} "
        f"host={target.get('host')} port={target.get('port')} "
        f"timeout={payload.get('parameters', {}).get('timeout_s')}s"
    ]
    for item in payload.get("results", []):
        label = item.get("category_label", item.get("category"))
        status = f"HTTP {item['http_status']}" if item.get("http_status") is not None else "-"
        parts = [
            f"#{item.get('seq')}",
            f"[{'成功' if item.get('ok') else '失败'}:{label}]",
            f"remote={item.get('remote_ip') or '-'}",
            f"status={status}",
            f"dns={_fmt_ms(item.get('dns_ms'))}",
            f"tcp={_fmt_ms(item.get('tcp_ms'))}",
            f"tls={_fmt_ms(item.get('tls_ms'))}",
            f"first_byte={_fmt_ms(item.get('first_byte_ms'))}",
            f"total={_fmt_ms(item.get('total_ms'))}",
        ]
        if item.get("error_type"):
            parts.append(f"error={item['error_type']}: {item.get('error_message') or ''}".rstrip())
        lines.append(" ".join(parts))
    summary = payload.get("summary", {})
    lines.append(
        f"summary: total={summary.get('total')} success={summary.get('success')} "
        f"failed={summary.get('failed')} categories={summary.get('categories')}"
    )
    return "\n".join(lines)


def _fmt_ms(value: float | None) -> str:
    return "-" if value is None else f"{float(value):.3f}ms"
