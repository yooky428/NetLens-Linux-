"""基于 pandas 的流量指标统计与诊断证据提取。

所有比例指标都同时保留分子、分母和计算口径；TCP 握手、重传、RTT 与 DNS 配对
使用逐包顺序逻辑计算，避免 pandas 数值类型导致的 sequence number 精度问题。
"""

from __future__ import annotations

import statistics
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

import pandas as pd

from netlens.models import PacketRecord

DEFAULT_COLUMNS: list[str] = [
    "packet_index",
    "timestamp",
    "timestamp_iso",
    "src_mac",
    "dst_mac",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "transport",
    "direction",
    "packet_length",
    "captured_length",
    "ttl",
    "tcp_flags",
    "tcp_seq",
    "tcp_ack",
    "tcp_payload_length",
    "icmp_type",
    "icmp_code",
    "dns_id",
    "dns_query",
    "dns_qtype",
    "dns_is_response",
    "dns_rcode",
    "dns_rcode_name",
    "http_method",
    "http_path",
    "http_status",
    "http_version",
    "http_malformed",
    "parse_error",
]

INT_COLUMNS = (
    "packet_index",
    "src_port",
    "dst_port",
    "captured_length",
    "ttl",
    "tcp_seq",
    "tcp_ack",
    "icmp_type",
    "icmp_code",
    "dns_id",
    "dns_rcode",
    "http_status",
)

TEXT_COLUMNS = (
    "timestamp_iso",
    "src_mac",
    "dst_mac",
    "src_ip",
    "dst_ip",
    "transport",
    "tcp_flags",
    "dns_query",
    "dns_qtype",
    "dns_rcode_name",
    "http_method",
    "http_path",
    "http_version",
    "parse_error",
)

TCP_FLAG_NAMES = ("SYN", "ACK", "FIN", "RST", "PSH", "URG", "ECE", "CWR")


@dataclass
class MetricsBundle:
    """统计结果集合：摘要、DataFrame 表、诊断证据和元数据。"""

    summary: dict[str, Any]
    tables: dict[str, pd.DataFrame] = field(default_factory=dict)
    evidence: list[dict[str, Any]] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


def _is_na(value: Any) -> bool:
    if value is None:
        return True
    if isinstance(value, (list, tuple, dict, set)):
        return False
    try:
        result = pd.isna(value)
    except (TypeError, ValueError):
        return False
    if hasattr(result, "__len__"):
        return False
    return bool(result)


def _as_int(value: Any) -> int | None:
    if _is_na(value) or isinstance(value, bool):
        return int(value) if isinstance(value, bool) else None
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return None


def _as_float(value: Any) -> float | None:
    if _is_na(value) or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError, OverflowError):
        return None


def _ratio(numerator: int, denominator: int) -> float | None:
    return round(numerator / denominator, 6) if denominator else None


def _records_to_frame(rows: list[dict[str, Any]]) -> pd.DataFrame:
    if not rows:
        return pd.DataFrame(columns=DEFAULT_COLUMNS)
    frame = pd.DataFrame(rows)
    for column in DEFAULT_COLUMNS:
        if column not in frame.columns:
            frame[column] = None
    frame = frame[DEFAULT_COLUMNS].copy()
    for column in INT_COLUMNS:
        frame[column] = pd.array(
            [_as_int(value) for value in frame[column].tolist()], dtype="Int64"
        )
    frame["timestamp"] = (
        pd.to_numeric(frame["timestamp"], errors="coerce").fillna(0.0).astype(float)
    )
    for column in ("packet_length", "tcp_payload_length"):
        frame[column] = (
            pd.to_numeric(frame[column], errors="coerce").fillna(0).astype("int64").clip(lower=0)
        )
    frame["http_malformed"] = [
        bool(value) if not _is_na(value) else False for value in frame["http_malformed"].tolist()
    ]
    frame["dns_is_response"] = pd.array(
        [None if _is_na(value) else bool(value) for value in frame["dns_is_response"].tolist()],
        dtype="boolean",
    )
    for column in TEXT_COLUMNS:
        frame[column] = [
            None if _is_na(value) else str(value) for value in frame[column].tolist()
        ]
    frame["protocol"] = [
        str(value) if not _is_na(value) and str(value) else "UNKNOWN"
        for value in frame["protocol"].tolist()
    ]
    frame["direction"] = [
        str(value) if not _is_na(value) and str(value) else "unknown"
        for value in frame["direction"].tolist()
    ]
    return frame


def _empty_columns(*columns: str) -> pd.DataFrame:
    return pd.DataFrame({column: pd.Series(dtype="object") for column in columns})


def _fmt_endpoint(ip: str | None, port: int | None) -> str:
    ip_text = ip or "unknown"
    if ":" in ip_text and not ip_text.startswith("["):
        ip_text = f"[{ip_text}]"
    return f"{ip_text}:{port}" if port is not None else ip_text


def _flags_of(row: dict[str, Any]) -> set[str]:
    raw = row.get("tcp_flags")
    if not raw or _is_na(raw):
        return set()
    return {part.strip() for part in str(raw).split(",") if part.strip()}


def _retrans_eligible(row: dict[str, Any]) -> bool:
    """只有可能发生重传的 TCP 段才参与重传统计。

    纯 ACK（无 payload，且未置 SYN/FIN）的 sequence number 天然保持不变，
    若纳入“相同五元组 + 相同 seq”规则会产生大量误报，因此不参与统计。
    """

    flags = _flags_of(row)
    payload_length = _as_int(row.get("tcp_payload_length")) or 0
    return payload_length > 0 or "SYN" in flags or "FIN" in flags


def _row_evidence_time(row: dict[str, Any]) -> str:
    ts = _as_float(row.get("timestamp"))
    if ts is None:
        return "-"
    iso = row.get("timestamp_iso")
    return str(iso) if iso and not _is_na(iso) else f"{ts:.6f}"


def _distribution(samples: list[float]) -> dict[str, Any]:
    if not samples:
        return {"count": 0, "min": None, "mean": None, "median": None, "p95": None, "max": None}
    return {
        "count": len(samples),
        "min": round(min(samples), 3),
        "mean": round(statistics.fmean(samples), 3),
        "median": round(statistics.median(samples), 3),
        "p95": round(float(pd.Series(samples).quantile(0.95)), 3),
        "max": round(max(samples), 3),
    }


def _protocol_table(frame: pd.DataFrame, total_packets: int, total_bytes: int) -> pd.DataFrame:
    if frame.empty:
        return _empty_columns("protocol", "packets", "packet_share", "bytes", "byte_share")
    grouped = (
        frame.assign(_one=1)
        .groupby("protocol", dropna=False)
        .agg(packets=("_one", "sum"), bytes=("packet_length", "sum"))
        .reset_index()
    )
    grouped["packets"] = grouped["packets"].astype("int64")
    grouped["bytes"] = grouped["bytes"].astype("int64")
    grouped["packet_share"] = [
        _ratio(int(value), total_packets) for value in grouped["packets"].tolist()
    ]
    grouped["byte_share"] = [_ratio(int(value), total_bytes) for value in grouped["bytes"].tolist()]
    grouped = grouped.sort_values(
        ["packets", "bytes", "protocol"], ascending=[False, False, True]
    ).reset_index(drop=True)
    return grouped[["protocol", "packets", "packet_share", "bytes", "byte_share"]]


def _flows_table(
    frame: pd.DataFrame, total_bytes: int, total_packets: int, top_n: int
) -> pd.DataFrame:
    columns = [
        "rank",
        "flow",
        "protocol",
        "endpoint_a",
        "endpoint_b",
        "packets",
        "bytes",
        "packet_share",
        "byte_share",
    ]
    if frame.empty:
        return _empty_columns(*columns)
    flows: dict[tuple[str, str, str], dict[str, Any]] = {}
    for row in frame.to_dict("records"):
        protocol = str(row.get("protocol") or "UNKNOWN")
        src_ip, dst_ip = row.get("src_ip"), row.get("dst_ip")
        if not src_ip or not dst_ip or protocol == "UNKNOWN" or _is_na(src_ip) or _is_na(dst_ip):
            key = ("UNKNOWN", "unknown", "unknown")
            endpoint_a, endpoint_b = "unknown", "unknown"
        else:
            endpoint_src = _fmt_endpoint(str(src_ip), _as_int(row.get("src_port")))
            endpoint_dst = _fmt_endpoint(str(dst_ip), _as_int(row.get("dst_port")))
            endpoint_a, endpoint_b = sorted((endpoint_src, endpoint_dst))
            key = (protocol, endpoint_a, endpoint_b)
        entry = flows.setdefault(
            key,
            {
                "protocol": protocol,
                "endpoint_a": endpoint_a,
                "endpoint_b": endpoint_b,
                "packets": 0,
                "bytes": 0,
            },
        )
        entry["packets"] += 1
        entry["bytes"] += _as_int(row.get("packet_length")) or 0
    records = []
    for entry in flows.values():
        records.append(
            {
                **entry,
                "flow": f"{entry['protocol']} {entry['endpoint_a']} <-> {entry['endpoint_b']}",
                "packet_share": _ratio(entry["packets"], total_packets),
                "byte_share": _ratio(entry["bytes"], total_bytes),
            }
        )
    table = pd.DataFrame(records).sort_values(
        ["bytes", "packets", "flow"], ascending=[False, False, True]
    )
    table = table.reset_index(drop=True)
    table.insert(0, "rank", range(1, len(table) + 1))
    table = table[columns]
    return table.head(top_n) if top_n > 0 else table


def _analysis_summary(
    rows: list[dict[str, Any]],
) -> dict[str, Any]:
    """计算握手、重传、RTT、DNS 配对和 HTTP 统计的原始结果。"""

    tcp_rows = [row for row in rows if row.get("protocol") == "TCP"]
    tcp_total = len(tcp_rows)
    flag_counts: Counter[str] = Counter()
    for row in tcp_rows:
        flags = _flags_of(row)
        for name in TCP_FLAG_NAMES:
            if name in flags:
                flag_counts[name] += 1

    # ---- 疑似重传：同向五元组 + 相同 sequence number 的重复出现 ----
    # 仅统计可能重传的段（payload>0 或 SYN/FIN 置位）；纯 ACK 不参与，避免天然相同 seq 的误报。
    first_seen: dict[tuple[Any, ...], dict[str, Any]] = {}
    retrans_groups: list[dict[str, Any]] = []
    retrans_total = 0
    retrans_eligible_total = 0
    retrans_by_flow: Counter[tuple[Any, ...]] = Counter()
    for position, row in enumerate(tcp_rows):
        if not _retrans_eligible(row):
            continue
        retrans_eligible_total += 1
        seq = _as_int(row.get("tcp_seq"))
        if seq is None:
            continue
        flow = (
            row.get("src_ip"),
            row.get("dst_ip"),
            _as_int(row.get("src_port")),
            _as_int(row.get("dst_port")),
        )
        key = (*flow, seq)
        packet_index = _as_int(row.get("packet_index"))
        if key in first_seen:
            retrans_total += 1
            retrans_by_flow[flow] += 1
            first_seen[key]["occurrences"] += 1
            first_seen[key]["packet_indexes"].append(packet_index)
        else:
            first_seen[key] = {
                "src_ip": row.get("src_ip"),
                "dst_ip": row.get("dst_ip"),
                "src_port": flow[2],
                "dst_port": flow[3],
                "tcp_seq": seq,
                "first_position": position,
                "first_packet_index": packet_index,
                "occurrences": 1,
                "packet_indexes": [packet_index],
            }
    for entry in first_seen.values():
        if entry["occurrences"] > 1:
            entry["retransmissions"] = entry["occurrences"] - 1
            retrans_groups.append(entry)
    retrans_groups.sort(
        key=lambda item: (-item["occurrences"], item["first_position"], item["tcp_seq"])
    )

    # ---- 握手识别、RTT、拒绝连接、未响应 SYN ----
    synack_positions = [
        index
        for index, row in enumerate(tcp_rows)
        if {"SYN", "ACK"} <= _flags_of(row) and "RST" not in _flags_of(row)
    ]
    used_synacks: set[int] = set()
    seen_syn_keys: set[tuple[Any, ...]] = set()
    handshakes: list[dict[str, Any]] = []
    rtt_samples: list[float] = []
    refused_examples: list[str] = []
    unanswered_examples: list[str] = []

    def reverse_endpoints_match(first: dict[str, Any], second: dict[str, Any], *, rst: bool) -> bool:
        direction_ok = (
            second.get("src_ip") == first.get("dst_ip")
            and second.get("dst_ip") == first.get("src_ip")
            and _as_int(second.get("src_port")) == _as_int(first.get("dst_port"))
            and _as_int(second.get("dst_port")) == _as_int(first.get("src_port"))
        )
        if not direction_ok:
            return False
        syn_seq = _as_int(first.get("tcp_seq"))
        other_ack = _as_int(second.get("tcp_ack"))
        if syn_seq is None:
            return True
        expected = (syn_seq + 1) & 0xFFFFFFFF
        if rst:
            return other_ack is None or other_ack in (0, expected)
        return other_ack is None or other_ack == expected

    for syn_pos, syn in enumerate(tcp_rows):
        flags = _flags_of(syn)
        if not ({"SYN"} <= flags and "ACK" not in flags and "RST" not in flags):
            continue
        syn_seq = _as_int(syn.get("tcp_seq"))
        syn_key = (
            syn.get("src_ip"),
            syn.get("dst_ip"),
            _as_int(syn.get("src_port")),
            _as_int(syn.get("dst_port")),
            syn_seq if syn_seq is not None else ("packet", syn_pos),
        )
        if syn_key in seen_syn_keys:
            # 同一 SYN 的重传不重复计为一次连接尝试；它已在重传指标中计数。
            continue
        seen_syn_keys.add(syn_key)

        client = _fmt_endpoint(syn.get("src_ip"), _as_int(syn.get("src_port")))
        server = _fmt_endpoint(syn.get("dst_ip"), _as_int(syn.get("dst_port")))
        handshake: dict[str, Any] = {
            "connection": f"TCP {client} -> {server}",
            "client": client,
            "server": server,
            "syn_timestamp": _as_float(syn.get("timestamp")),
            "synack_timestamp": None,
            "rtt_ms": None,
            "status": "unanswered",
            "syn_packet_index": _as_int(syn.get("packet_index")),
            "synack_packet_index": None,
            "rst_packet_index": None,
        }

        matched_position: int | None = None
        for position in synack_positions:
            if position <= syn_pos or position in used_synacks:
                continue
            if reverse_endpoints_match(syn, tcp_rows[position], rst=False):
                matched_position = position
                break

        if matched_position is not None:
            used_synacks.add(matched_position)
            synack = tcp_rows[matched_position]
            handshake["status"] = "completed"
            handshake["synack_packet_index"] = _as_int(synack.get("packet_index"))
            synack_ts = _as_float(synack.get("timestamp"))
            handshake["synack_timestamp"] = synack_ts
            syn_ts = handshake["syn_timestamp"]
            if syn_ts is not None and synack_ts is not None and synack_ts >= syn_ts:
                rtt_ms = (synack_ts - syn_ts) * 1000.0
                handshake["rtt_ms"] = round(rtt_ms, 3)
                rtt_samples.append(rtt_ms)
        else:
            rst_position: int | None = None
            for position in range(syn_pos + 1, len(tcp_rows)):
                candidate = tcp_rows[position]
                if "RST" in _flags_of(candidate) and reverse_endpoints_match(
                    syn, candidate, rst=True
                ):
                    rst_position = position
                    break
            if rst_position is not None:
                handshake["status"] = "refused"
                rst_index = _as_int(tcp_rows[rst_position].get("packet_index"))
                handshake["rst_packet_index"] = rst_index
                if len(refused_examples) < 3:
                    refused_examples.append(
                        f"SYN 包#{handshake['syn_packet_index']} {client} -> {server} 后收到 RST"
                        f"（包#{rst_index}），未建立连接"
                    )
            else:
                if len(unanswered_examples) < 3:
                    unanswered_examples.append(
                        f"SYN 包#{handshake['syn_packet_index']} {client} -> {server} "
                        "未在抓包中观察到 SYN-ACK 或 RST"
                    )
        handshakes.append(handshake)

    completed = [item for item in handshakes if item["status"] == "completed"]
    refused = [item for item in handshakes if item["status"] == "refused"]
    unanswered = [item for item in handshakes if item["status"] == "unanswered"]

    handshake_columns = [
        "connection",
        "client",
        "server",
        "syn_timestamp",
        "synack_timestamp",
        "rtt_ms",
        "status",
        "syn_packet_index",
        "synack_packet_index",
        "rst_packet_index",
    ]
    handshakes_frame = (
        pd.DataFrame(handshakes, columns=handshake_columns)
        if handshakes
        else _empty_columns(*handshake_columns)
    )

    retrans_columns = [
        "src_ip",
        "dst_ip",
        "src_port",
        "dst_port",
        "tcp_seq",
        "occurrences",
        "retransmissions",
        "packet_indexes",
        "first_position",
    ]
    if retrans_groups:
        retrans_frame = pd.DataFrame(retrans_groups)
        retrans_frame["packet_indexes"] = retrans_frame["packet_indexes"].map(
            lambda values: ",".join(str(value) for value in values)
        )
    else:
        retrans_frame = _empty_columns(*retrans_columns)
    retrans_frame = retrans_frame[retrans_columns] if not retrans_frame.empty else retrans_frame

    flags_frame = pd.DataFrame(
        [
            {
                "flag": name,
                "packets": int(flag_counts.get(name, 0)),
                "tcp_packets": tcp_total,
                "share": _ratio(int(flag_counts.get(name, 0)), tcp_total),
            }
            for name in TCP_FLAG_NAMES
        ]
    )

    # ---- DNS：仅统计可解析的 UDP/53 DNS 记录 ----
    dns_rows = [row for row in rows if _is_na(row.get("dns_is_response")) is False]
    dns_queries = [row for row in dns_rows if not bool(row.get("dns_is_response"))]
    dns_responses = [row for row in dns_rows if bool(row.get("dns_is_response"))]
    response_pairs = {
        (_as_int(row.get("dns_id")), row.get("dns_query")) for row in dns_responses
    }
    unanswered_queries = [
        row
        for row in dns_queries
        if (_as_int(row.get("dns_id")), row.get("dns_query")) not in response_pairs
    ]
    dns_nonzero = []
    for row in dns_responses:
        rcode = _as_int(row.get("dns_rcode"))
        if rcode is not None and rcode != 0:
            dns_nonzero.append(row)

    qtype_counter = Counter(str(row.get("dns_qtype") or "UNKNOWN") for row in dns_queries)
    rcode_counter = Counter(
        (
            _as_int(row.get("dns_rcode")),
            str(row.get("dns_rcode_name") or "UNKNOWN"),
        )
        for row in dns_responses
    )
    domain_counter = Counter(str(row.get("dns_query") or "(无问题段)") for row in dns_queries)

    # ---- HTTP：仅统计可识别的明文请求/响应 ----
    http_requests = [row for row in rows if not _is_na(row.get("http_method"))]
    http_responses = [row for row in rows if _as_int(row.get("http_status")) is not None]
    http_malformed = [row for row in rows if bool(row.get("http_malformed")) is True]
    method_counter = Counter(str(row.get("http_method")) for row in http_requests)
    path_counter = Counter(str(row.get("http_path") or "/") for row in http_requests)
    status_counter = Counter(_as_int(row.get("http_status")) for row in http_responses)
    http_error_rows = [
        row for row in http_responses if (_as_int(row.get("http_status")) or 0) >= 400
    ]
    http_4xx_rows = [
        row
        for row in http_responses
        if 400 <= (_as_int(row.get("http_status")) or 0) < 500
    ]
    http_5xx_rows = [
        row
        for row in http_responses
        if 500 <= (_as_int(row.get("http_status")) or 0) < 600
    ]

    return {
        "tcp_rows": tcp_rows,
        "tcp_total": tcp_total,
        "flag_counts": flag_counts,
        "flags_frame": flags_frame,
        "retrans_total": retrans_total,
        "retrans_eligible_total": retrans_eligible_total,
        "retrans_groups": retrans_groups,
        "retrans_frame": retrans_frame,
        "retrans_by_flow": retrans_by_flow,
        "handshakes": handshakes,
        "handshakes_frame": handshakes_frame,
        "completed": completed,
        "refused": refused,
        "unanswered": unanswered,
        "refused_examples": refused_examples,
        "unanswered_examples": unanswered_examples,
        "rtt_stats": _distribution(rtt_samples),
        "dns_rows": dns_rows,
        "dns_queries": dns_queries,
        "dns_responses": dns_responses,
        "unanswered_queries": unanswered_queries,
        "dns_nonzero": dns_nonzero,
        "qtype_counter": qtype_counter,
        "rcode_counter": rcode_counter,
        "domain_counter": domain_counter,
        "http_requests": http_requests,
        "http_responses": http_responses,
        "http_malformed": http_malformed,
        "method_counter": method_counter,
        "path_counter": path_counter,
        "status_counter": status_counter,
        "http_error_rows": http_error_rows,
        "http_4xx_rows": http_4xx_rows,
        "http_5xx_rows": http_5xx_rows,
    }


def build_metrics(
    records: list[PacketRecord] | list[dict[str, Any]],
    *,
    source_meta: dict[str, Any] | None = None,
    top_n: int = 10,
) -> MetricsBundle:
    """对解析记录执行统计并返回 :class:`MetricsBundle`。"""

    rows = [
        record.to_dict() if isinstance(record, PacketRecord) else dict(record)
        for record in records
    ]
    frame = _records_to_frame(rows)
    total_packets = len(rows)
    total_bytes = int(frame["packet_length"].sum()) if total_packets else 0
    analysis = _analysis_summary(rows)

    unknown_from_rows = sum(1 for row in rows if (row.get("protocol") or "UNKNOWN") == "UNKNOWN")
    unknown_count = unknown_from_rows
    if source_meta is not None and source_meta.get("unknown_count") is not None:
        try:
            unknown_count = max(0, min(total_packets, int(source_meta["unknown_count"])))
        except (TypeError, ValueError):
            unknown_count = unknown_from_rows
    parsed_count = total_packets - unknown_count

    timestamps = [value for value in (_as_float(row.get("timestamp")) for row in rows) if value is not None]
    first_timestamp = min(timestamps) if timestamps else None
    last_timestamp = max(timestamps) if timestamps else None
    duration = (
        round(last_timestamp - first_timestamp, 6)
        if first_timestamp is not None and last_timestamp is not None
        else None
    )

    protocols = _protocol_table(frame, total_packets, total_bytes)
    top_flows = _flows_table(frame, total_bytes, total_packets, top_n)

    # DNS 表
    qtypes = analysis["qtype_counter"]
    dns_qtypes = pd.DataFrame(
        [
            {
                "qtype": key,
                "queries": int(count),
                "share": _ratio(int(count), len(analysis["dns_queries"])),
            }
            for key, count in sorted(qtypes.items(), key=lambda item: (-item[1], item[0]))
        ],
        columns=["qtype", "queries", "share"],
    )
    rcodes = analysis["rcode_counter"]
    dns_rcodes = pd.DataFrame(
        [
            {
                "rcode": key[0],
                "rcode_name": key[1],
                "responses": int(count),
                "share": _ratio(int(count), len(analysis["dns_responses"])),
            }
            for key, count in sorted(
                rcodes.items(), key=lambda item: (-item[1], item[0][0] or 0, item[0][1])
            )
        ],
        columns=["rcode", "rcode_name", "responses", "share"],
    )
    dns_domains = pd.DataFrame(
        [
            {
                "dns_query": key,
                "queries": int(count),
                "share": _ratio(int(count), len(analysis["dns_queries"])),
            }
            for key, count in sorted(
                analysis["domain_counter"].items(), key=lambda item: (-item[1], item[0])
            )[: max(top_n, 0)]
        ],
        columns=["dns_query", "queries", "share"],
    )

    # HTTP 表
    total_http_requests = len(analysis["http_requests"])
    total_http_responses = len(analysis["http_responses"])
    http_methods = pd.DataFrame(
        [
            {
                "method": key,
                "requests": int(count),
                "share": _ratio(int(count), total_http_requests),
            }
            for key, count in sorted(
                analysis["method_counter"].items(), key=lambda item: (-item[1], item[0])
            )
        ],
        columns=["method", "requests", "share"],
    )
    http_paths = pd.DataFrame(
        [
            {
                "path": key,
                "requests": int(count),
                "share": _ratio(int(count), total_http_requests),
            }
            for key, count in sorted(
                analysis["path_counter"].items(), key=lambda item: (-item[1], item[0])
            )
        ],
        columns=["path", "requests", "share"],
    )
    http_statuses = pd.DataFrame(
        [
            {
                "status": key,
                "status_class": f"{key // 100}xx" if key is not None else "unknown",
                "responses": int(count),
                "share": _ratio(int(count), total_http_responses),
            }
            for key, count in sorted(
                analysis["status_counter"].items(), key=lambda item: (-item[1], item[0] or 0)
            )
        ],
        columns=["status", "status_class", "responses", "share"],
    )

    # ---- 诊断证据：每项均给出分子、分母、占比和口径 ----
    tcp_total = analysis["tcp_total"]
    syn_attempts_total = len(analysis["handshakes"])
    completed = analysis["completed"]
    refused = analysis["refused"]
    unanswered = analysis["unanswered"]
    retrans_groups = analysis["retrans_groups"]
    dns_responses = analysis["dns_responses"]
    dns_queries = analysis["dns_queries"]
    malformed = analysis["http_malformed"]
    http_candidates = total_http_requests + total_http_responses + len(malformed)

    evidence: list[dict[str, Any]] = []

    def add_evidence(
        key: str,
        title: str,
        numerator: int,
        denominator: int,
        method: str,
        examples: list[str],
    ) -> None:
        evidence.append(
            {
                "key": key,
                "title": title,
                "numerator": int(numerator),
                "denominator": int(denominator),
                "ratio": _ratio(int(numerator), int(denominator)),
                "method": method,
                "examples": examples[:3],
            }
        )

    add_evidence(
        "tcp_refused",
        "端口拒绝连接（SYN 后收到服务端 RST，且无 SYN-ACK）",
        len(refused),
        syn_attempts_total,
        "分子=被判为 refused 的唯一 SYN 尝试数（反向 RST 且 ACK 符合 seq+1 或为 0）；"
        "分母=唯一 SYN 尝试数（同 seq 的 SYN 重传只计一次）",
        analysis["refused_examples"],
    )
    add_evidence(
        "tcp_syn_unanswered",
        "SYN 未得到响应（可能为丢包、超时或抓包窗口截断）",
        len(unanswered),
        syn_attempts_total,
        "分子=在抓包中既无匹配 SYN-ACK 也无服务端 RST 的唯一 SYN 尝试数；分母=唯一 SYN 尝试数",
        analysis["unanswered_examples"],
    )
    retrans_examples = [
        f"TCP {entry['src_ip']}:{entry['src_port']} -> {entry['dst_ip']}:{entry['dst_port']} "
        f"seq={entry['tcp_seq']} 出现 {entry['occurrences']} 次（疑似重传 {entry['retransmissions']} 次；"
        f"包#{','.join('?' if value is None else str(value) for value in entry['packet_indexes'])}）"
        for entry in retrans_groups[:3]
    ]
    add_evidence(
        "tcp_retransmissions",
        "TCP 疑似重传",
        analysis["retrans_total"],
        analysis["retrans_eligible_total"],
        "同一源/目的 IP、源/目的端口和 TCP sequence number 的同向数据包重复出现时，"
        "第二次及以后每次计 1 次疑似重传；分母=可判定重传的 TCP 段数"
        "（TCP payload>0，或 SYN/FIN 置位；纯 ACK 的 seq 天然不变，不参与统计）",
        retrans_examples,
    )
    rst_examples = [
        f"包#{_as_int(row.get('packet_index'))} {row.get('src_ip')}:{_as_int(row.get('src_port'))} -> "
        f"{row.get('dst_ip')}:{_as_int(row.get('dst_port'))} flags={row.get('tcp_flags')}"
        for row in analysis["tcp_rows"]
        if "RST" in _flags_of(row)
    ][:3]
    add_evidence(
        "tcp_rst",
        "TCP RST 数据包",
        int(analysis["flag_counts"].get("RST", 0)),
        tcp_total,
        "分子=RST 标志位被置位的 TCP 包数；分母=TCP 包总数",
        rst_examples,
    )
    add_evidence(
        "dns_unanswered",
        "DNS 查询未观察到响应",
        len(analysis["unanswered_queries"]),
        len(dns_queries),
        "分子=在抓包中找不到相同 DNS ID 与查询域名响应的 DNS 查询包数；分母=有效 DNS 查询包数",
        [
            f"包#{_as_int(row.get('packet_index'))} id={_as_int(row.get('dns_id'))} "
            f"qname={row.get('dns_query')} 未观察到响应"
            for row in analysis["unanswered_queries"][:3]
        ],
    )
    add_evidence(
        "dns_nonzero_rcode",
        "DNS 响应码非 NOERROR",
        len(analysis["dns_nonzero"]),
        len(dns_responses),
        "分子=rcode 不为 0 的 DNS 响应包数；分母=有效 DNS 响应包数（仅 UDP/53 可解析 DNS）",
        [
            f"包#{_as_int(row.get('packet_index'))} id={_as_int(row.get('dns_id'))} "
            f"qname={row.get('dns_query')} rcode={row.get('dns_rcode_name')}({_as_int(row.get('dns_rcode'))})"
            for row in analysis["dns_nonzero"][:3]
        ],
    )
    add_evidence(
        "http_error_responses",
        "HTTP 4xx/5xx 错误响应",
        len(analysis["http_error_rows"]),
        total_http_responses,
        "分子=可识别明文 HTTP 响应中状态码 >=400 的包数；分母=可识别明文 HTTP 响应包数",
        [
            f"包#{_as_int(row.get('packet_index'))} HTTP/{row.get('http_version')} "
            f"{_as_int(row.get('http_status'))}"
            for row in analysis["http_error_rows"][:3]
        ],
    )
    add_evidence(
        "http_4xx",
        "HTTP 4xx 客户端错误响应",
        len(analysis["http_4xx_rows"]),
        total_http_responses,
        "分子=状态码 400-499 的明文 HTTP 响应包数；分母=可识别明文 HTTP 响应包数",
        [
            f"包#{_as_int(row.get('packet_index'))} HTTP/{row.get('http_version')} "
            f"{_as_int(row.get('http_status'))}"
            for row in analysis["http_4xx_rows"][:3]
        ],
    )
    add_evidence(
        "http_5xx",
        "HTTP 5xx 服务端错误响应",
        len(analysis["http_5xx_rows"]),
        total_http_responses,
        "分子=状态码 500-599 的明文 HTTP 响应包数；分母=可识别明文 HTTP 响应包数",
        [
            f"包#{_as_int(row.get('packet_index'))} HTTP/{row.get('http_version')} "
            f"{_as_int(row.get('http_status'))}"
            for row in analysis["http_5xx_rows"][:3]
        ],
    )
    add_evidence(
        "http_malformed",
        "HTTP 首行异常（疑似畸形请求/响应）",
        len(malformed),
        http_candidates,
        "分子=TCP 载荷首行以 HTTP/ 或标准方法开头但无法解析的包数；"
        "分母=可识别 HTTP 请求包数 + 响应包数 + 首行异常包数",
        [
            f"包#{_as_int(row.get('packet_index'))} {row.get('src_ip')}:{_as_int(row.get('src_port'))} -> "
            f"{row.get('dst_ip')}:{_as_int(row.get('dst_port'))} 首行无法解析"
            for row in malformed[:3]
        ],
    )

    summary: dict[str, Any] = {
        "packet_count": total_packets,
        "parsed_count": parsed_count,
        "unknown_count": unknown_count,
        "total_bytes": total_bytes,
        "first_timestamp": first_timestamp,
        "last_timestamp": last_timestamp,
        "capture_duration_s": duration,
        "tcp_packets": tcp_total,
        "tcp_syn_attempts": syn_attempts_total,
        "tcp_synack_packets": len(
            [row for row in analysis["tcp_rows"] if {"SYN", "ACK"} <= _flags_of(row) and "RST" not in _flags_of(row)]
        ),
        "tcp_handshakes_completed": len(completed),
        "tcp_connections_refused": len(refused),
        "tcp_syn_unanswered": len(unanswered),
        "tcp_retransmissions": analysis["retrans_total"],
        "tcp_retransmission_eligible": analysis["retrans_eligible_total"],
        "tcp_rst_packets": int(analysis["flag_counts"].get("RST", 0)),
        "tcp_rtt_ms": analysis["rtt_stats"],
        "dns_valid_packets": len(analysis["dns_rows"]),
        "dns_queries": len(dns_queries),
        "dns_responses": len(dns_responses),
        "dns_unanswered_queries": len(analysis["unanswered_queries"]),
        "dns_nonzero_rcode_responses": len(analysis["dns_nonzero"]),
        "http_requests": total_http_requests,
        "http_responses": total_http_responses,
        "http_malformed_packets": len(malformed),
        "http_error_responses": len(analysis["http_error_rows"]),
    }

    tables: dict[str, pd.DataFrame] = {
        "protocols": protocols,
        "top_flows": top_flows,
        "dns_qtypes": dns_qtypes,
        "dns_rcodes": dns_rcodes,
        "dns_domains": dns_domains,
        "tcp_flags": analysis["flags_frame"],
        "tcp_handshakes": analysis["handshakes_frame"],
        "tcp_retransmissions": analysis["retrans_frame"],
        "http_methods": http_methods,
        "http_paths": http_paths,
        "http_statuses": http_statuses,
    }

    metadata: dict[str, Any] = {
        "input": (source_meta or {}).get("input"),
        "generated_at": (source_meta or {}).get("generated_at"),
        "unknown_count_meta": (source_meta or {}).get("unknown_count"),
        "parse_duration_ms": (source_meta or {}).get("parse_duration_ms"),
        "truncated_by_limit": bool((source_meta or {}).get("truncated_by_limit", False)),
        "warnings": list((source_meta or {}).get("warnings", [])),
        "top_n": top_n,
    }
    return MetricsBundle(summary=summary, tables=tables, evidence=evidence, metadata=metadata)
