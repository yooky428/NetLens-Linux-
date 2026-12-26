"""将解析结果与受控探测结果汇总为 Markdown 报告和 CSV 表格。"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pandas as pd

from netlens.metrics import MetricsBundle, build_metrics
from netlens.models import ParseResult, ProbeResult, epoch_to_iso, utc_now_iso
from netlens.probe import summarize_probe_results

MARKDOWN_SUFFIXES = (".pcap", ".pcapng", ".cap")
CSV_TABLES = (
    "protocols",
    "top_flows",
    "dns_qtypes",
    "dns_rcodes",
    "dns_domains",
    "tcp_flags",
    "tcp_handshakes",
    "tcp_retransmissions",
    "http_methods",
    "http_paths",
    "http_statuses",
)

SUMMARY_DESCRIPTIONS: dict[str, str] = {
    "packet_count": "输入记录中的全部数据包数量",
    "parsed_count": "已解析为 IPv4 TCP/UDP/DNS/ICMP/OTHER 的数据包数量",
    "unknown_count": "无法解析为受支持 IPv4 协议的数据包数量",
    "total_bytes": "所有数据包 packet_length 之和（抓包记录的线缆长度）",
    "first_timestamp": "最早数据包时间戳（Unix 秒）",
    "last_timestamp": "最晚数据包时间戳（Unix 秒）",
    "capture_duration_s": "最晚与最早时间戳之差（秒），不是实验实际耗时",
    "tcp_packets": "protocol=TCP 的数据包数量",
    "tcp_syn_attempts": "唯一 SYN 尝试数（同 seq 的 SYN 重传只计一次）",
    "tcp_synack_packets": "SYN 与 ACK 同时置位且 RST 未置位的 TCP 包数量",
    "tcp_handshakes_completed": "匹配到 SYN-ACK 的 SYN 尝试数",
    "tcp_connections_refused": "SYN 后收到服务端反向 RST 且无 SYN-ACK 的尝试数",
    "tcp_syn_unanswered": "抓包中既无匹配 SYN-ACK 也无服务端 RST 的 SYN 尝试数",
    "tcp_retransmissions": "同向五元组且相同 sequence number 重复出现的可重传段次数（第二次及以后）",
    "tcp_retransmission_eligible": "参与重传判定的 TCP 段数（payload>0 或 SYN/FIN 置位；纯 ACK 不计）",
    "tcp_rst_packets": "RST 标志位置位的 TCP 包数量",
    "tcp_rtt_ms": "SYN 到匹配 SYN-ACK 时间差的毫秒统计（抓包点估算）",
    "dns_valid_packets": "UDP/53 且可解析的 DNS 包数量",
    "dns_queries": "DNS 查询包数量（QR=0）",
    "dns_responses": "DNS 响应包数量（QR=1）",
    "dns_unanswered_queries": "未找到相同 DNS ID 与域名响应的查询数量",
    "dns_nonzero_rcode_responses": "rcode 不为 0 的 DNS 响应数量",
    "http_requests": "可识别明文 HTTP 请求数量",
    "http_responses": "可识别明文 HTTP 响应数量",
    "http_malformed_packets": "首行疑似 HTTP 但无法解析的 TCP 包数量",
    "http_error_responses": "可识别明文 HTTP 响应中状态码 >=400 的数量",
}


class ReportError(RuntimeError):
    """报告输入无效或无法生成报告。"""


@dataclass
class ReportArtifacts:
    report_path: Path
    csv_paths: dict[str, Path] = field(default_factory=dict)
    summary: dict[str, Any] = field(default_factory=dict)
    bundle: MetricsBundle | None = None


def _safe_stem(name: str) -> str:
    stem = Path(name).stem or "capture"
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", stem).strip("._")
    return (cleaned or "capture")[:80]


def _load_parse_result(path: Path) -> tuple[ParseResult, dict[str, Any]]:
    if path.suffix.lower() in MARKDOWN_SUFFIXES:
        from netlens.packet_parser import parse_pcap

        result = parse_pcap(path)
        if result.file_error:
            raise ReportError(f"无法解析输入 PCAP '{path.name}': {result.file_error}")
        meta = result.to_dict(include_records=False)
        return result, meta
    if path.suffix.lower() == ".json":
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ReportError(f"无法读取解析结果 JSON '{path.name}': {exc}") from exc
        if not isinstance(data, dict) or not isinstance(data.get("records"), list):
            raise ReportError("JSON 输入不是 NetLens parse 输出（缺少 records 列表）")
        try:
            result = ParseResult.from_dict(data)
        except (TypeError, ValueError) as exc:
            raise ReportError(f"解析结果 JSON 字段无效: {exc}") from exc
        if result.file_error:
            raise ReportError(f"输入解析结果包含 file_error: {result.file_error}")
        meta = data
        return result, meta
    raise ReportError("不支持的输入类型：请提供 .pcap/.pcapng 文件或 parse 生成的 .json")


def load_probes(path: str | Path) -> list[dict[str, Any]]:
    """读取 diagnose JSON（对象含 results、结果列表或 JSONL）。"""

    probe_path = Path(path)
    if not probe_path.exists():
        raise ReportError(f"探测结果文件不存在: {probe_path}")
    try:
        text = probe_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ReportError(f"无法读取探测结果 '{probe_path.name}': {exc}") from exc

    def normalize(raw: Any) -> list[dict[str, Any]]:
        if isinstance(raw, dict) and isinstance(raw.get("results"), list):
            items = raw["results"]
        elif isinstance(raw, list):
            items = raw
        else:
            raise ReportError("探测结果应为 diagnose JSON（含 results 列表）或结果列表")
        normalized: list[dict[str, Any]] = []
        for index, item in enumerate(items, start=1):
            if not isinstance(item, dict) or "category" not in item:
                raise ReportError(f"探测结果第 {index} 项缺少 category 字段")
            result = ProbeResult.from_dict(item)
            if "seq" not in item:
                result.seq = index
            if "ok" not in item:
                result.ok = result.category == "success"
            normalized.append(result.to_dict())
        return normalized

    try:
        return normalize(json.loads(text))
    except ValueError:
        items = [json.loads(line) for line in text.splitlines() if line.strip()]
        return normalize(items)


def _fraction(numerator: int, denominator: int) -> str:
    if denominator == 0:
        return f"{numerator}/{denominator}（—）"
    return f"{numerator}/{denominator}（{numerator / denominator * 100:.2f}%）"


def _esc(value: Any) -> str:
    if value is None:
        return "—"
    text = str(value).replace("|", "\\|").replace("\r", " ").replace("\n", " ").strip()
    return text if text else "—"


def _md_table(headers: list[str], rows: list[list[Any]]) -> str:
    if not rows:
        return "（无数据）"
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    for row in rows:
        lines.append("| " + " | ".join(_esc(cell) for cell in row) + " |")
    return "\n".join(lines)


def _fmt_ms(value: Any) -> str:
    if value is None:
        return "—"
    try:
        return f"{float(value):.3f}"
    except (TypeError, ValueError):
        return "—"


def _fmt_ts(value: Any) -> str:
    if value is None:
        return "—"
    try:
        return epoch_to_iso(float(value)) or "—"
    except (TypeError, ValueError):
        return "—"


def _summary_rows(summary: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    for key, value in summary.items():
        serialized = json.dumps(value, ensure_ascii=False) if isinstance(value, dict) else value
        rows.append(
            {
                "metric": key,
                "value": serialized,
                "description": SUMMARY_DESCRIPTIONS.get(key, ""),
            }
        )
    return rows


def _probes_frame(probes: list[dict[str, Any]]) -> pd.DataFrame:
    columns = [
        "seq",
        "protocol",
        "host",
        "port",
        "path",
        "category",
        "category_label",
        "ok",
        "resolved_ips",
        "remote_ip",
        "dns_ms",
        "tcp_ms",
        "tls_ms",
        "first_byte_ms",
        "total_ms",
        "http_status",
        "http_version",
        "error_type",
        "error_message",
        "started_at",
    ]
    rows = []
    for probe in probes:
        rows.append(
            {
                **{key: probe.get(key) for key in columns},
                "resolved_ips": ";".join(probe.get("resolved_ips") or []),
            }
        )
    return pd.DataFrame(rows, columns=columns)


def _write_csvs(
    csv_dir: Path,
    bundle: MetricsBundle,
    probes: list[dict[str, Any]] | None,
) -> dict[str, Path]:
    csv_dir.mkdir(parents=True, exist_ok=True)
    paths: dict[str, Path] = {}
    for name in CSV_TABLES:
        frame = bundle.tables.get(name)
        if frame is None:
            continue
        path = csv_dir / f"{name}.csv"
        frame.to_csv(path, index=False, encoding="utf-8")
        paths[name] = path

    evidence_rows = []
    for item in bundle.evidence:
        evidence_rows.append(
            {
                "key": item["key"],
                "title": item["title"],
                "numerator": item["numerator"],
                "denominator": item["denominator"],
                "ratio": item["ratio"],
                "method": item["method"],
                "examples": " | ".join(item["examples"]),
            }
        )
    evidence_path = csv_dir / "evidence.csv"
    pd.DataFrame(
        evidence_rows,
        columns=["key", "title", "numerator", "denominator", "ratio", "method", "examples"],
    ).to_csv(evidence_path, index=False, encoding="utf-8")
    paths["evidence"] = evidence_path

    summary_path = csv_dir / "summary.csv"
    pd.DataFrame(_summary_rows(bundle.summary), columns=["metric", "value", "description"]).to_csv(
        summary_path, index=False, encoding="utf-8"
    )
    paths["summary"] = summary_path

    if probes is not None:
        probes_path = csv_dir / "probes.csv"
        _probes_frame(probes).to_csv(probes_path, index=False, encoding="utf-8")
        paths["probes"] = probes_path
    return paths


def _render_markdown(
    bundle: MetricsBundle,
    *,
    title: str,
    input_name: str,
    generated_at: str,
    probes: list[dict[str, Any]] | None,
) -> str:
    summary = bundle.summary
    meta = bundle.metadata
    tables = bundle.tables
    total_packets = int(summary["packet_count"])
    total_bytes = int(summary["total_bytes"])
    unknown_count = int(summary["unknown_count"])
    parsed_count = int(summary["parsed_count"])
    lines: list[str] = []

    lines.append(f"# NetLens 网络分析报告：{title}")
    lines.append("")
    lines.append(f"- 生成时间（UTC）：{utc_now_iso()}")
    lines.append(f"- 输入文件：`{input_name}`（仅记录文件名）")
    if total_packets:
        lines.append(
            f"- 数据范围：数据包序号 1–{total_packets}；最早 {_fmt_ts(summary['first_timestamp'])}；"
            f"最晚 {_fmt_ts(summary['last_timestamp'])}；时间跨度 {summary['capture_duration_s']} 秒"
        )
    else:
        lines.append("- 数据范围：输入中没有任何数据包")
    lines.append(
        f"- 解析覆盖：总包数 {total_packets} = 已解析 {parsed_count} + 未解析 {unknown_count}；"
        f"未解析率 {_fraction(unknown_count, total_packets)}"
    )
    if meta.get("parse_duration_ms") is not None:
        lines.append(f"- 解析耗时（本机实测）：{meta['parse_duration_ms']} ms")
    if meta.get("truncated_by_limit"):
        lines.append("- 注意：解析时使用了 `--limit`，本报告只覆盖被读取的前若干个数据包。")
    lines.append(f"- 报告生成时间（解析批次）：{generated_at}")
    lines.append("")

    # 1. 总览
    lines.append("## 1. 总览")
    lines.append("")
    overview_rows = [
        ["数据包总数", total_packets, "输入记录条数；协议分布合计必须等于该值"],
        ["已解析数据包", parsed_count, "总包数 - 未解析数"],
        ["未解析数据包（unknown_count）", unknown_count, "非 IPv4、未知链路类型、畸形或无法读取的包"],
        ["总字节数", total_bytes, "所有包 packet_length 之和"],
        ["抓包时间跨度", summary["capture_duration_s"], "最晚时间戳 - 最早时间戳（秒）"],
        ["TCP 数据包 / DNS 有效包", f"{summary['tcp_packets']} / {summary['dns_valid_packets']}", "按协议字段统计"],
        [
            "HTTP 明文请求 / 响应",
            f"{summary['http_requests']} / {summary['http_responses']}",
            "仅可识别首行的明文 HTTP",
        ],
    ]
    lines.append(_md_table(["指标", "数值", "说明"], overview_rows))
    lines.append("")

    # 2. 协议分布
    lines.append("## 2. 协议分布")
    lines.append("")
    protocol_rows = []
    protocols = tables["protocols"]
    for _, row in protocols.iterrows():
        protocol_rows.append(
            [
                row["protocol"],
                int(row["packets"]),
                _fraction(int(row["packets"]), total_packets),
                int(row["bytes"]),
                _fraction(int(row["bytes"]), total_bytes),
                "该协议包数（字节数）/ 全部输入包数（总字节数）",
            ]
        )
    if protocol_rows:
        protocol_rows.append(
            ["合计", total_packets, _fraction(total_packets, total_packets), total_bytes,
             _fraction(total_bytes, total_bytes), "与总览一致"]
        )
    lines.append(
        _md_table(
            ["协议", "数据包数", "包数占比（分子/分母）", "字节数", "字节占比（分子/分母）", "口径"],
            protocol_rows,
        )
    )
    lines.append("")
    lines.append(
        "> 口径：`DNS` 表示 UDP/53 且可被 Scapy 解析的 DNS 报文；`UDP` 为其余 UDP；"
        "`OTHER` 为除 TCP/UDP/ICMP 外的 IPv4 协议（如 GRE）；`UNKNOWN` 为无法解析的包。"
        "只有一个包同时具有多个特征时才按解析优先级归类，每个包只计入一个协议。"
    )
    lines.append("")

    # 3. Top Flows
    top_n = meta.get("top_n", 10)
    lines.append(f"## 3. 流量字节数 Top {top_n}（双向会话）")
    lines.append("")
    flow_rows = []
    for _, row in tables["top_flows"].iterrows():
        flow_rows.append(
            [
                int(row["rank"]),
                row["flow"],
                int(row["packets"]),
                int(row["bytes"]),
                _fraction(int(row["bytes"]), total_bytes),
            ]
        )
    lines.append(_md_table(["排名", "双向会话", "包数", "字节数", "字节占比（分子/分母）"], flow_rows))
    lines.append("")
    lines.append(
        "> 口径：按 `协议 + 无序端点对` 聚合为双向会话，`字节数` 为会话内所有包的 packet_length 之和，"
        "分母为全部输入字节数；未解析包统一归入 `UNKNOWN unknown <-> unknown`。"
        "表中仅展示前 N 个会话，完整排序逻辑见 `top_flows.csv`（该 CSV 同样只保存前 N 个）。"
    )
    lines.append("")

    # 4. DNS
    lines.append("## 4. DNS 统计（仅 UDP/53 且可解析的 DNS）")
    lines.append("")
    lines.append(
        f"- 有效 DNS 数据包：{summary['dns_valid_packets']}；其中查询 {summary['dns_queries']}、"
        f"响应 {summary['dns_responses']}。"
    )
    lines.append(
        f"- 未观察到响应的查询：{_fraction(summary['dns_unanswered_queries'], summary['dns_queries'])}"
        "（分子=无同 ID 同域名响应的查询包数，分母=有效查询包数）。"
    )
    lines.append(
        f"- 非 NOERROR 响应：{_fraction(summary['dns_nonzero_rcode_responses'], summary['dns_responses'])}"
        "（分子=rcode≠0 的响应包数，分母=有效响应包数）。"
    )
    lines.append("")
    lines.append("### 4.1 查询类型")
    lines.append("")
    lines.append(
        _md_table(
            ["查询类型", "查询包数", "查询占比（分子/分母）"],
            [
                [row["qtype"], int(row["queries"]), _fraction(int(row["queries"]), summary["dns_queries"])]
                for _, row in tables["dns_qtypes"].iterrows()
            ],
        )
    )
    lines.append("")
    lines.append("### 4.2 响应码")
    lines.append("")
    lines.append(
        _md_table(
            ["RCODE", "名称", "响应包数", "响应占比（分子/分母）"],
            [
                [
                    int(row["rcode"]) if pd.notna(row["rcode"]) else "—",
                    row["rcode_name"],
                    int(row["responses"]),
                    _fraction(int(row["responses"]), summary["dns_responses"]),
                ]
                for _, row in tables["dns_rcodes"].iterrows()
            ],
        )
    )
    lines.append("")
    lines.append(f"### 4.3 查询域名 Top {top_n}")
    lines.append("")
    lines.append(
        _md_table(
            ["查询域名", "查询包数", "查询占比（分子/分母）"],
            [
                [row["dns_query"], int(row["queries"]), _fraction(int(row["queries"]), summary["dns_queries"])]
                for _, row in tables["dns_domains"].iterrows()
            ],
        )
    )
    lines.append("")
    lines.append(
        "> 口径：仅统计 UDP 源或目的端口为 53 且 DNS payload 可解析的包；"
        "查询为 QR=0，响应为 QR=1；域名只保留 qname，不含 DNS 其它记录内容。"
        "TCP DNS、DoH、DoT 不计入。"
    )
    lines.append("")

    # 5. TCP
    lines.append("## 5. TCP 统计")
    lines.append("")
    tcp_packets = int(summary["tcp_packets"])
    syn_attempts = int(summary["tcp_syn_attempts"])
    lines.append(
        f"- TCP 数据包总数：{tcp_packets}；唯一 SYN 尝试：{syn_attempts}；"
        f"握手完成：{summary['tcp_handshakes_completed']}；拒绝连接：{summary['tcp_connections_refused']}；"
        f"未响应 SYN：{summary['tcp_syn_unanswered']}。"
    )
    lines.append(
        f"- 疑似重传：{_fraction(summary['tcp_retransmissions'], summary['tcp_retransmission_eligible'])}"
        "（分子=同向五元组+相同 sequence number 的可重传段重复出现次数；"
        "分母=参与判定的 TCP 段数，即 payload>0 或 SYN/FIN 置位；纯 ACK 的 seq 天然不变，不计入）。"
    )
    lines.append("")
    lines.append("### 5.1 TCP 标志位置位计数")
    lines.append("")
    lines.append(
        _md_table(
            ["标志位", "置位包数", "分母（TCP 包总数）", "占比（分子/分母）"],
            [
                [
                    row["flag"],
                    int(row["packets"]),
                    int(row["tcp_packets"]),
                    _fraction(int(row["packets"]), int(row["tcp_packets"])),
                ]
                for _, row in tables["tcp_flags"].iterrows()
            ],
        )
    )
    lines.append("")
    lines.append(
        "> 口径：按 TCP flags 位图逐位统计，多个标志可同时置位，因此各行之和不必等于 TCP 包数；"
        "`SYN` 行包含 SYN-ACK 包。"
    )
    lines.append("")
    lines.append("### 5.2 握手与连接结果")
    lines.append("")
    handshake_rows = [
        [
            "握手完成（completed）",
            int(summary["tcp_handshakes_completed"]),
            syn_attempts,
            _fraction(int(summary["tcp_handshakes_completed"]), syn_attempts),
            "唯一 SYN 后出现反向、ACK=seq+1 的 SYN-ACK",
        ],
        [
            "端口拒绝（refused）",
            int(summary["tcp_connections_refused"]),
            syn_attempts,
            _fraction(int(summary["tcp_connections_refused"]), syn_attempts),
            "唯一 SYN 后先出现服务端反向 RST（ACK=seq+1 或 0），且无匹配 SYN-ACK",
        ],
        [
            "SYN 无响应（unanswered）",
            int(summary["tcp_syn_unanswered"]),
            syn_attempts,
            _fraction(int(summary["tcp_syn_unanswered"]), syn_attempts),
            "抓包中未观察到匹配 SYN-ACK 或服务端反向 RST",
        ],
    ]
    lines.append(_md_table(["结果", "数量", "分母（唯一 SYN 尝试）", "占比（分子/分母）", "口径"], handshake_rows))
    lines.append("")
    lines.append(
        f"SYN-ACK 包计数（含重传）：{summary['tcp_synack_packets']}；"
        "同一 SYN 的相同 seq 重传只计为一次连接尝试，但仍计入重传指标。"
    )
    lines.append("")
    lines.append("### 5.3 RTT 估算（SYN → 匹配 SYN-ACK）")
    lines.append("")
    rtt = summary["tcp_rtt_ms"]
    lines.append(
        _md_table(
            ["样本数", "最小 (ms)", "均值 (ms)", "中位数 (ms)", "P95 (ms)", "最大 (ms)"],
            [
                [
                    rtt["count"],
                    _fmt_ms(rtt["min"]),
                    _fmt_ms(rtt["mean"]),
                    _fmt_ms(rtt["median"]),
                    _fmt_ms(rtt["p95"]),
                    _fmt_ms(rtt["max"]),
                ]
            ],
        )
    )
    lines.append("")
    lines.append(
        "> 口径：对每个唯一 SYN 尝试，取其后第一个反向匹配（ACK=seq+1）的 SYN-ACK，"
        "RTT=(SYN-ACK 时间戳 − SYN 时间戳)×1000 ms。若首个 SYN 丢失后重传，"
        "该时间差包含重传等待，因此是抓包点观测的握手完成时延估算，不是纯链路 RTT，也不是应用层 RTT。"
        "P95 使用 pandas 线性插值分位数；负时间差样本被忽略。"
    )
    lines.append("")
    lines.append("### 5.4 疑似重传分组（Top 10）")
    lines.append("")
    retrans_rows = []
    for _, row in tables["tcp_retransmissions"].head(10).iterrows():
        retrans_rows.append(
            [
                f"{row['src_ip']}:{row['src_port']} → {row['dst_ip']}:{row['dst_port']}",
                row["tcp_seq"],
                int(row["occurrences"]),
                int(row["retransmissions"]),
                row["packet_indexes"],
            ]
        )
    lines.append(
        _md_table(["方向（同向五元组）", "TCP seq", "出现次数", "疑似重传次数", "数据包序号"], retrans_rows)
    )
    lines.append("")
    lines.append(
        "> 口径：同一源 IP、目的 IP、源端口、目的端口和 sequence number 的同向 TCP 段重复出现时，"
        "首次之后的每次出现计 1 次疑似重传。只对可重传段应用该规则（TCP payload>0，或 SYN/FIN 置位），"
        "纯 ACK 因 sequence number 天然不变而不参与，以避免正常连接被误报为重传。"
        "该定义不比较 payload，也不区分真实重传、抓包重复或异常构造报文，故统一称为“疑似重传”。"
    )
    lines.append("")
    lines.append("### 5.5 握手明细（最多显示前 20 条）")
    lines.append("")
    hs_rows = []
    for _, row in tables["tcp_handshakes"].head(20).iterrows():
        hs_rows.append(
            [
                row["connection"],
                row["status"],
                _fmt_ts(row["syn_timestamp"]),
                _fmt_ts(row["synack_timestamp"]) if pd.notna(row["synack_timestamp"]) else "—",
                _fmt_ms(row["rtt_ms"]) if pd.notna(row["rtt_ms"]) else "—",
                row["syn_packet_index"],
                row["synack_packet_index"] if pd.notna(row["synack_packet_index"]) else "—",
                row["rst_packet_index"] if pd.notna(row["rst_packet_index"]) else "—",
            ]
        )
    lines.append(
        _md_table(
            ["连接", "状态", "SYN 时间（UTC）", "SYN-ACK 时间（UTC）", "RTT (ms)", "SYN 包#", "SYN-ACK 包#", "RST 包#"],
            hs_rows,
        )
    )
    lines.append("")

    # 6. HTTP
    lines.append("## 6. HTTP 统计（仅可识别首行的明文 HTTP）")
    lines.append("")
    lines.append(
        f"- 明文 HTTP 请求：{summary['http_requests']}；响应：{summary['http_responses']}；"
        f"首行异常候选：{summary['http_malformed_packets']}；错误状态码响应（>=400）："
        f"{_fraction(summary['http_error_responses'], summary['http_responses'])}。"
    )
    lines.append("")
    lines.append("### 6.1 请求方法")
    lines.append("")
    lines.append(
        _md_table(
            ["方法", "请求包数", "请求占比（分子/分母）"],
            [
                [row["method"], int(row["requests"]), _fraction(int(row["requests"]), summary["http_requests"])]
                for _, row in tables["http_methods"].iterrows()
            ],
        )
    )
    lines.append("")
    lines.append("### 6.2 请求路径（已去除查询串与片段）")
    lines.append("")
    lines.append(
        _md_table(
            ["路径", "请求包数", "请求占比（分子/分母）"],
            [
                [row["path"], int(row["requests"]), _fraction(int(row["requests"]), summary["http_requests"])]
                for _, row in tables["http_paths"].head(max(top_n, 0)).iterrows()
            ],
        )
    )
    lines.append("")
    lines.append("### 6.3 响应状态码")
    lines.append("")
    lines.append(
        _md_table(
            ["状态码", "类别", "响应包数", "响应占比（分子/分母）"],
            [
                [
                    int(row["status"]) if pd.notna(row["status"]) else "—",
                    row["status_class"],
                    int(row["responses"]),
                    _fraction(int(row["responses"]), summary["http_responses"]),
                ]
                for _, row in tables["http_statuses"].iterrows()
            ],
        )
    )
    lines.append("")
    lines.append(
        "> 口径：仅当 TCP 载荷首行完整匹配 `METHOD SP target SP HTTP/x.y` 或 "
        "`HTTP/x.y NNN` 时才计入；不限制端口，因此访问非 80 端口的明文 HTTP 探针同样会被识别。"
        "每个 TCP 包最多提取首行一条消息；同一包内多条 HTTP 消息、分片跨包的首行与 HTTPS 加密内容不计入。"
        "只保留方法、去除查询参数后的路径和状态码，不保存正文、Cookie、Authorization 或其它头部。"
    )
    lines.append("")

    # 7. 诊断证据
    lines.append("## 7. 诊断证据")
    lines.append("")
    evidence_rows = []
    for item in bundle.evidence:
        evidence_rows.append(
            [
                item["title"],
                item["numerator"],
                item["denominator"],
                _fraction(item["numerator"], item["denominator"]),
                item["method"],
                "；".join(item["examples"]) if item["examples"] else "无",
            ]
        )
    lines.append(_md_table(["证据项", "分子", "分母", "占比（分子/分母）", "计算口径", "示例证据（最多 3 条，脱敏）"], evidence_rows))
    lines.append("")
    lines.append(
        "> 说明：“拒绝连接”和“SYN 未响应”均以唯一 SYN 尝试为分母；抓包窗口结束时尚未返回的 "
        "SYN-ACK 也会表现为“未响应”，因此需要结合 `diagnose` 的实时探测结果与时延/丢包实验判断。"
        "所有占比均为 分子/分母，分母为 0 时显示 “—”。"
    )
    lines.append("")

    # 8. 受控探测结果
    if probes is not None:
        probe_summary = summarize_probe_results(probes)
        lines.append("## 8. 受控探测结果（diagnose）")
        lines.append("")
        total_probes = int(probe_summary["total"])
        lines.append(
            f"- 探测总次数：{total_probes}；成功：{probe_summary['success']}；失败：{probe_summary['failed']}；"
            f"成功占比：{_fraction(probe_summary['success'], total_probes)}。"
        )
        lines.append("")
        category_rows = []
        for key, count in probe_summary["categories"].items():
            category_rows.append(
                [
                    key,
                    probe_summary["category_labels"].get(key, key),
                    int(count),
                    total_probes,
                    _fraction(int(count), total_probes),
                ]
            )
        lines.append("### 8.1 分类计数")
        lines.append("")
        lines.append(_md_table(["分类", "含义", "次数", "分母（总探测次数）", "占比（分子/分母）"], category_rows))
        lines.append("")
        lines.append("### 8.2 各阶段耗时（ms，仅统计有效测量样本）")
        lines.append("")
        phase_names = {
            "dns_ms": "DNS 解析",
            "tcp_ms": "TCP 建连",
            "tls_ms": "TLS 握手",
            "first_byte_ms": "响应首字节",
            "total_ms": "总耗时",
        }
        timing_rows = []
        for key, label in phase_names.items():
            stats = probe_summary["timing_ms"][key]
            timing_rows.append(
                [
                    label,
                    stats["count"],
                    _fmt_ms(stats["min"]),
                    _fmt_ms(stats["mean"]),
                    _fmt_ms(stats["median"]),
                    _fmt_ms(stats["max"]),
                ]
            )
        lines.append(_md_table(["阶段", "样本数", "最小", "均值", "中位数", "最大"], timing_rows))
        lines.append("")
        lines.append("### 8.3 逐次探测明细（最多显示前 50 条）")
        lines.append("")
        detail_rows = []
        for item in probes[:50]:
            target = f"{item.get('host')}:{item.get('port')}"
            error = ""
            if item.get("error_type"):
                error = f"{item['error_type']}: {item.get('error_message') or ''}".strip()
            detail_rows.append(
                [
                    item.get("seq"),
                    item.get("protocol"),
                    target,
                    item.get("category"),
                    item.get("http_status"),
                    _fmt_ms(item.get("dns_ms")),
                    _fmt_ms(item.get("tcp_ms")),
                    _fmt_ms(item.get("tls_ms")),
                    _fmt_ms(item.get("first_byte_ms")),
                    _fmt_ms(item.get("total_ms")),
                    error or "—",
                ]
            )
        lines.append(
            _md_table(
                ["#", "协议", "目标", "分类", "HTTP", "DNS", "TCP", "TLS", "首字节", "总耗时", "错误摘要"],
                detail_rows,
            )
        )
        lines.append("")
        lines.append(
            "> 口径：`timeout` 为 DNS、TCP、TLS、HTTP 响应各阶段的上限；"
            "HTTP 4xx/5xx 记为 `http_status_error`（响应已收到但状态码异常），不计入“成功响应”。"
            "探测结果反映执行时刻的受控目标状态。"
        )
        lines.append("")

    # 9. 口径与限制
    lines.append("## 9. 指标口径与限制")
    lines.append("")
    lines.append("1. **TCP 重传**：同一源 IP、目的 IP、源端口、目的端口和 sequence number 的同向 TCP 段重复出现时，"
                 "第二次及以后每次出现计 1 次疑似重传；仅统计 payload>0 或 SYN/FIN 置位的可重传段"
                 "（纯 ACK 的 seq 天然不变，不参与），分母为可重传 TCP 段数。")
    lines.append("2. **TCP 握手**：SYN 为 SYN 置位且 ACK、RST 未置位；SYN-ACK 为 SYN 与 ACK 置位且 RST 未置位；"
                 "同向同 seq 的重复 SYN 只算一次连接尝试；匹配要求方向相反且 ACK=SYN.seq+1。")
    lines.append("3. **RTT**：匹配的 SYN 与 SYN-ACK 的时间差，单位 ms；属于抓包点估算值，"
                 "包含抓包点之间的排队、重传等待与服务器处理，不等同于纯链路时延。")
    lines.append("4. **DNS**：仅 UDP 53 端口且 DNS payload 可解析；依据 QR 标志区分查询/响应，依据 rcode 统计失败响应。")
    lines.append("5. **HTTP 状态码**：仅统计首行可识别的明文 HTTP 响应；不对 HTTPS 等加密载荷做任何推断。")
    lines.append("6. **方向**：TCP 以 SYN 发送方为客户端、SYN-ACK 发送方为服务端；DNS 按查询/响应判断；"
                 "其余按知名端口与首包启发式推断，可能不准确。")
    lines.append("7. **比例**：所有异常与分布指标均输出 分子/分母；分母为 0 时比例未定义，以 “—” 表示。")
    lines.append("")
    lines.append("### 数据范围与限制")
    lines.append("")
    lines.append("- 输入范围：仅限本报告指定的 `" + input_name + "`，不代表其它时间或其它主机的流量。")
    lines.append("- 解析范围：仅 Ethernet + IPv4 + TCP/UDP/ICMP/DNS/明文 HTTP；IPv6、ARP、非 IP 帧和畸形包计入 `unknown_count`。")
    lines.append("- 抓包点视角：RTT、未响应 SYN、重传等均是基于抓包文件的观测；抓包点位置、缓冲区、截断和乱序都会影响结果。")
    lines.append("- HTTP 仅解析 TCP 载荷首行；不输出正文、Cookie、Authorization 和查询参数，也不解析 HTTPS。")
    lines.append("- DNS 仅统计 UDP/53；DNS over TCP、DoH、DoT 以及无效 DNS payload 不计入 DNS 统计（后者可能计入 UDP）。")
    lines.append("- 报告不包含真实抓包文件；合成与实验数据仅用于受控本地/容器环境。")
    lines.append("")

    # 10. 复现
    lines.append("## 10. 复现命令")
    lines.append("")
    lines.append("```bash")
    lines.append(f"python -m netlens parse {input_name} --output parsed.json")
    lines.append(f"python -m netlens report {input_name} --output-dir reports --top {top_n}")
    lines.append("```")
    lines.append("")
    return "\n".join(lines)


def generate_report(
    input_path: str | Path,
    output_dir: str | Path = "reports",
    *,
    top_n: int = 10,
    title: str | None = None,
    probes_path: str | Path | None = None,
    probes: list[dict[str, Any]] | None = None,
    write_csv: bool = True,
) -> ReportArtifacts:
    """生成 Markdown 报告及 CSV 表格，返回产物路径与摘要。"""

    if isinstance(top_n, bool) or not isinstance(top_n, int) or top_n < 1:
        raise ReportError("top_n 必须是正整数")
    source = Path(input_path)
    if not source.exists():
        raise ReportError(f"输入文件不存在: {source}")
    if not source.is_file():
        raise ReportError(f"输入路径不是普通文件: {source}")

    parse_result, source_meta = _load_parse_result(source)

    normalized_probes: list[dict[str, Any]] | None = None
    if probes is not None:
        normalized_probes = load_probes_from_list(probes)
    elif probes_path is not None:
        normalized_probes = load_probes(probes_path)

    source_meta = {
        "input": parse_result.input,
        "generated_at": source_meta.get("generated_at", parse_result.generated_at),
        "unknown_count": parse_result.unknown_count,
        "parse_duration_ms": parse_result.parse_duration_ms,
        "truncated_by_limit": parse_result.truncated_by_limit,
        "warnings": list(parse_result.warnings),
    }
    bundle = build_metrics(parse_result.records, source_meta=source_meta, top_n=top_n)

    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    input_name = Path(parse_result.input).name
    stem = _safe_stem(input_name)
    clean_title = re.sub(r"\s+", " ", (title or stem)).strip()[:160] or stem

    csv_paths: dict[str, Path] = {}
    if write_csv:
        csv_paths = _write_csvs(
            output_path / f"{stem}_tables", bundle, normalized_probes
        )

    markdown = _render_markdown(
        bundle,
        title=clean_title,
        input_name=input_name,
        generated_at=str(source_meta.get("generated_at") or ""),
        probes=normalized_probes,
    )
    report_path = output_path / f"{stem}_report.md"
    report_path.write_text(markdown, encoding="utf-8")

    summary = dict(bundle.summary)
    summary["input"] = input_name
    summary["report"] = report_path.name
    summary["csv_dir"] = f"{stem}_tables" if write_csv else None
    if normalized_probes is not None:
        summary["probes"] = summarize_probe_results(normalized_probes)
    return ReportArtifacts(
        report_path=report_path,
        csv_paths=csv_paths,
        summary=summary,
        bundle=bundle,
    )


def load_probes_from_list(raw: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """规范化内存中的探测结果列表（与 :func:`load_probes` 使用相同规则）。"""

    normalized: list[dict[str, Any]] = []
    for index, item in enumerate(raw, start=1):
        if not isinstance(item, dict) or "category" not in item:
            raise ReportError(f"探测结果第 {index} 项缺少 category 字段")
        result = ProbeResult.from_dict(item)
        if "seq" not in item:
            result.seq = index
        if "ok" not in item:
            result.ok = result.category == "success"
        normalized.append(result.to_dict())
    return normalized
