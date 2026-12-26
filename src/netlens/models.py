"""NetLens 的核心数据结构。

这里只使用标准库，确保在仅安装 Python 的轻量实验容器中也能导入诊断模块。
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

SCHEMA_VERSION = "1.0"

# 诊断分类常量：调用方、报告和测试统一使用这些字符串。
SUCCESS = "success"
DNS_FAILURE = "dns_failure"
DNS_TIMEOUT = "dns_timeout"
TCP_REFUSED = "tcp_refused"
TCP_TIMEOUT = "tcp_timeout"
TCP_ERROR = "tcp_error"
TLS_ERROR = "tls_error"
TLS_TIMEOUT = "tls_timeout"
HTTP_TIMEOUT = "http_timeout"
HTTP_ERROR = "http_error"
HTTP_PROTOCOL_ERROR = "http_protocol_error"
HTTP_STATUS_ERROR = "http_status_error"

CATEGORY_LABELS: dict[str, str] = {
    SUCCESS: "成功响应",
    DNS_FAILURE: "DNS 解析失败",
    DNS_TIMEOUT: "DNS 解析超时",
    TCP_REFUSED: "端口拒绝连接",
    TCP_TIMEOUT: "TCP 连接超时",
    TCP_ERROR: "TCP 连接错误",
    TLS_ERROR: "TLS 握手/证书异常",
    TLS_TIMEOUT: "TLS 握手超时",
    HTTP_TIMEOUT: "HTTP 响应超时",
    HTTP_ERROR: "HTTP 响应读取异常",
    HTTP_PROTOCOL_ERROR: "HTTP 响应格式异常",
    HTTP_STATUS_ERROR: "HTTP 错误状态码",
}


def utc_now_iso() -> str:
    """返回秒级 UTC ISO 8601 时间戳。"""

    return datetime.now(UTC).isoformat(timespec="seconds")


def epoch_to_iso(value: float | None) -> str | None:
    """把 Unix 时间戳转换为 UTC ISO 8601 字符串。"""

    if value is None:
        return None
    try:
        return datetime.fromtimestamp(float(value), tz=UTC).isoformat(
            timespec="microseconds"
        )
    except (OverflowError, OSError, ValueError):
        return None


def _round(value: float | None, digits: int = 3) -> float | None:
    if value is None:
        return None
    return round(float(value), digits)


@dataclass(slots=True)
class PacketRecord:
    """单个数据包的结构化解析结果。

    默认不保存任何载荷；HTTP 仅保留方法、脱敏路径和状态码，DNS 仅保留域名及
    响应码等元数据。
    """

    packet_index: int
    timestamp: float
    timestamp_iso: str | None = None
    src_mac: str | None = None
    dst_mac: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    protocol: str = "UNKNOWN"
    transport: str | None = None
    direction: str = "unknown"
    packet_length: int = 0
    captured_length: int = 0
    ttl: int | None = None
    tcp_flags: str | None = None
    tcp_seq: int | None = None
    tcp_ack: int | None = None
    tcp_payload_length: int = 0
    icmp_type: int | None = None
    icmp_code: int | None = None
    dns_id: int | None = None
    dns_query: str | None = None
    dns_qtype: str | None = None
    dns_is_response: bool | None = None
    dns_rcode: int | None = None
    dns_rcode_name: str | None = None
    http_method: str | None = None
    http_path: str | None = None
    http_status: int | None = None
    http_version: str | None = None
    http_malformed: bool = False
    parse_error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PacketRecord:
        names = {f.name for f in dataclasses.fields(cls)}
        return cls(**{k: v for k, v in data.items() if k in names})


@dataclass(slots=True)
class ParseResult:
    """一个 PCAP 文件的完整解析结果。"""

    input: str
    packet_count: int = 0
    parsed_count: int = 0
    unknown_count: int = 0
    records: list[PacketRecord] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    file_error: str | None = None
    parse_duration_ms: float | None = None
    generated_at: str = field(default_factory=utc_now_iso)
    schema_version: str = SCHEMA_VERSION
    truncated_by_limit: bool = False

    def to_dict(self, include_records: bool = True) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema_version": self.schema_version,
            "tool": "netlens",
            "input": self.input,
            "generated_at": self.generated_at,
            "packet_count": self.packet_count,
            "parsed_count": self.parsed_count,
            "unknown_count": self.unknown_count,
            "parse_duration_ms": self.parse_duration_ms,
            "truncated_by_limit": self.truncated_by_limit,
            "warnings": list(self.warnings),
            "file_error": self.file_error,
        }
        if include_records:
            payload["records"] = [record.to_dict() for record in self.records]
        return payload

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ParseResult:
        records = [PacketRecord.from_dict(item) for item in data.get("records", [])]
        return cls(
            input=str(data.get("input", "unknown")),
            packet_count=int(data.get("packet_count", len(records))),
            parsed_count=int(
                data.get("parsed_count", len(records) - int(data.get("unknown_count", 0)))
            ),
            unknown_count=int(data.get("unknown_count", 0)),
            records=records,
            warnings=[str(w) for w in data.get("warnings", [])],
            file_error=data.get("file_error"),
            parse_duration_ms=data.get("parse_duration_ms"),
            generated_at=str(data.get("generated_at", utc_now_iso())),
            schema_version=str(data.get("schema_version", SCHEMA_VERSION)),
            truncated_by_limit=bool(data.get("truncated_by_limit", False)),
        )


@dataclass(slots=True)
class ProbeResult:
    """一次受控探测的结果。"""

    seq: int
    protocol: str
    host: str
    port: int
    category: str
    ok: bool
    path: str | None = None
    resolved_ips: list[str] = field(default_factory=list)
    remote_ip: str | None = None
    dns_ms: float | None = None
    tcp_ms: float | None = None
    tls_ms: float | None = None
    first_byte_ms: float | None = None
    total_ms: float | None = None
    http_status: int | None = None
    http_version: str | None = None
    response_bytes: int | None = None
    response_truncated: bool = False
    error_type: str | None = None
    error_message: str | None = None
    started_at: str = ""
    notes: list[str] = field(default_factory=list)

    @property
    def category_label(self) -> str:
        return CATEGORY_LABELS.get(self.category, self.category)

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "protocol": self.protocol,
            "host": self.host,
            "port": self.port,
            "path": self.path,
            "category": self.category,
            "category_label": self.category_label,
            "ok": bool(self.ok),
            "resolved_ips": list(self.resolved_ips),
            "remote_ip": self.remote_ip,
            "dns_ms": _round(self.dns_ms),
            "tcp_ms": _round(self.tcp_ms),
            "tls_ms": _round(self.tls_ms),
            "first_byte_ms": _round(self.first_byte_ms),
            "total_ms": _round(self.total_ms),
            "http_status": self.http_status,
            "http_version": self.http_version,
            "response_bytes": self.response_bytes,
            "response_truncated": bool(self.response_truncated),
            "error_type": self.error_type,
            "error_message": self.error_message,
            "started_at": self.started_at,
            "notes": list(self.notes),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProbeResult:
        names = {f.name for f in dataclasses.fields(cls)}
        values = {k: v for k, v in data.items() if k in names}
        values.setdefault("seq", 1)
        values.setdefault("protocol", "tcp")
        values.setdefault("host", "")
        values.setdefault("port", 0)
        values.setdefault("category", "unknown")
        values.setdefault("ok", False)
        return cls(**values)
