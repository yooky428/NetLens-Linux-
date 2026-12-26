#!/usr/bin/env python3
"""汇总 NetLens 隔离实验的原始 JSON 与解析结果，生成 probes 文件与 summary.md。

所有数字均取自实际运行的 driver 输出和 NetLens 解析结果，不包含估算或伪造数据。
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from netlens.metrics import build_metrics
from netlens.models import ParseResult, utc_now_iso
from netlens.probe import summarize_probe_results

RAW_TO_CAPTURES = {
    "exp_a_normal": ["exp_a_normal"],
    "exp_b_refused_port": ["exp_b_refused_port"],
    "exp_b_service_down": ["exp_b_service_down"],
    "exp_d_dns": ["exp_d_dns"],
}


def _load_json(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _results_of(run: Any) -> list[dict[str, Any]]:
    if not isinstance(run, dict):
        return []
    payload = run.get("payload")
    if not isinstance(payload, dict):
        return []
    results = payload.get("results")
    return [item for item in results if isinstance(item, dict)] if isinstance(results, list) else []


def collect_probe_results(exp_dir: Path) -> dict[str, list[dict[str, Any]] | None]:
    """把 driver 原始 JSON 中的 diagnose 结果按 PCAP 文件名拆分。"""

    raw_dir = exp_dir / "raw"
    collected: dict[str, list[dict[str, Any]] | None] = {}

    for raw_name, captures in RAW_TO_CAPTURES.items():
        raw = _load_json(raw_dir / f"{raw_name}.json")
        results: list[dict[str, Any]] = []
        if raw:
            for run in raw.get("runs") or []:
                results.extend(_results_of(run))
        for capture in captures:
            collected[capture] = results or None

    netem = _load_json(raw_dir / "exp_c_netem.json")
    collected["exp_c_baseline"] = None
    collected["exp_c_netem"] = None
    if netem:
        baseline_results = _results_of(netem.get("baseline"))
        impaired_results = _results_of(netem.get("impaired"))
        collected["exp_c_baseline"] = baseline_results or None
        collected["exp_c_netem"] = impaired_results or None
        # 仅在 netem 成功注入并实际执行受损阶段时写入 exp_c_netem 的 probes
        if not netem.get("netem_applied"):
            collected["exp_c_netem"] = None
    return collected


def prepare_probes(exp_dir: Path) -> dict[str, list[dict[str, Any]] | None]:
    raw_dir = exp_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    collected = collect_probe_results(exp_dir)
    for capture, results in collected.items():
        target = raw_dir / f"{capture}_probes.json"
        if results:
            target.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
        elif target.exists():
            target.unlink()
    return collected


def _metrics_for(exp_dir: Path, capture: str) -> dict[str, Any] | None:
    parsed_path = exp_dir / "raw" / f"{capture}_parsed.json"
    if not parsed_path.is_file():
        return None
    try:
        data = json.loads(parsed_path.read_text(encoding="utf-8"))
        result = ParseResult.from_dict(data)
    except (OSError, ValueError, TypeError):
        return None
    bundle = build_metrics(result.records, source_meta=result.to_dict(include_records=False))
    summary = bundle.summary
    return {
        "packet_count": summary["packet_count"],
        "parsed_count": summary["parsed_count"],
        "unknown_count": summary["unknown_count"],
        "total_bytes": summary["total_bytes"],
        "capture_duration_s": summary["capture_duration_s"],
        "tcp_packets": summary["tcp_packets"],
        "tcp_syn_attempts": summary["tcp_syn_attempts"],
        "tcp_handshakes_completed": summary["tcp_handshakes_completed"],
        "tcp_connections_refused": summary["tcp_connections_refused"],
        "tcp_syn_unanswered": summary["tcp_syn_unanswered"],
        "tcp_retransmissions": summary["tcp_retransmissions"],
        "tcp_retransmission_eligible": summary["tcp_retransmission_eligible"],
        "tcp_rst_packets": summary["tcp_rst_packets"],
        "tcp_rtt_ms": summary["tcp_rtt_ms"],
        "dns_valid_packets": summary["dns_valid_packets"],
        "dns_queries": summary["dns_queries"],
        "dns_responses": summary["dns_responses"],
        "dns_unanswered_queries": summary["dns_unanswered_queries"],
        "dns_nonzero_rcode_responses": summary["dns_nonzero_rcode_responses"],
        "http_requests": summary["http_requests"],
        "http_responses": summary["http_responses"],
        "http_error_responses": summary["http_error_responses"],
        "evidence": {item["key"]: [item["numerator"], item["denominator"]] for item in bundle.evidence},
    }


def _fmt(value: Any) -> str:
    if value is None:
        return "—"
    if isinstance(value, float):
        return f"{value:.3f}"
    return str(value)


def _runs_summary(exp_dir: Path, raw_name: str) -> list[dict[str, Any]]:
    raw = _load_json(exp_dir / "raw" / f"{raw_name}.json")
    if not raw:
        return []
    rows = []
    for run in raw.get("runs") or []:
        payload = run.get("payload") or {}
        target = payload.get("target") or {}
        summary = payload.get("summary") or {}
        rows.append(
            {
                "target": f"{target.get('protocol')}://{target.get('host')}:{target.get('port')}",
                "total": summary.get("total"),
                "success": summary.get("success"),
                "failed": summary.get("failed"),
                "categories": summary.get("categories"),
                "timing_ms": summary.get("timing_ms"),
                "results": payload.get("results"),
            }
        )
    return rows


def build_summary(exp_dir: Path) -> dict[str, Any]:
    probe_results = collect_probe_results(exp_dir)
    captures = [
        "exp_a_normal",
        "exp_b_refused_port",
        "exp_b_service_down",
        "exp_c_baseline",
        "exp_c_netem",
        "exp_d_dns",
    ]
    sections: dict[str, Any] = {}
    for capture in captures:
        results = probe_results.get(capture)
        sections[capture] = {
            "metrics": _metrics_for(exp_dir, capture),
            "probe_summary": summarize_probe_results(results) if results else None,
            "probe_results": results,
        }
    mode_runs = {
        "A_normal": _runs_summary(exp_dir, "exp_a_normal"),
        "B_refused_port": _runs_summary(exp_dir, "exp_b_refused_port"),
        "B_service_down": _runs_summary(exp_dir, "exp_b_service_down"),
        "D_dns": _runs_summary(exp_dir, "exp_d_dns"),
    }
    netem_raw = _load_json(exp_dir / "raw" / "exp_c_netem.json")
    c_meta: dict[str, Any] = {}
    if netem_raw:
        c_meta = {
            "name": netem_raw.get("name"),
            "parameters": netem_raw.get("parameters"),
            "netem_applied": netem_raw.get("netem_applied"),
            "environment_limitation": netem_raw.get("environment_limitation"),
            "duration_s": netem_raw.get("duration_s"),
            "tc": netem_raw.get("tc"),
            "baseline_capture": netem_raw.get("baseline_capture"),
            "impaired_capture": netem_raw.get("impaired_capture"),
            "environment": netem_raw.get("environment"),
        }
    return {
        "generated_at": utc_now_iso(),
        "captures": sections,
        "mode_runs": mode_runs,
        "experiment_c": c_meta,
    }


def _render_markdown(summary: dict[str, Any]) -> str:
    captures = summary["captures"]
    c_meta = summary.get("experiment_c") or {}
    lines: list[str] = []
    lines.append("# NetLens 隔离实验结果摘要")
    lines.append("")
    lines.append(f"- 生成时间（UTC）：{summary['generated_at']}")
    lines.append("- 数据来源：隔离 Docker 实验网络 172.28.0.0/24 内的实际运行结果；")
    lines.append("  抓包由 client 容器 eth0 上的 tcpdump 完成，探测由 `python -m netlens diagnose` 完成。")
    lines.append("")

    lines.append("## 实验 A：正常 HTTP 通信")
    lines.append("")
    metrics = (captures.get("exp_a_normal") or {}).get("metrics")
    probes = (captures.get("exp_a_normal") or {}).get("probe_summary")
    if metrics:
        lines.append(
            f"- 抓包：总包数 {metrics['packet_count']} = 已解析 {metrics['parsed_count']} + 未解析 {metrics['unknown_count']}；"
            f"TCP 包 {metrics['tcp_packets']}；唯一 SYN {metrics['tcp_syn_attempts']}，握手完成 {metrics['tcp_handshakes_completed']}；"
            f"DNS 查询/响应 {metrics['dns_queries']}/{metrics['dns_responses']}；HTTP 请求/响应 {metrics['http_requests']}/{metrics['http_responses']}；"
            f"疑似重传 {metrics['tcp_retransmissions']}/{metrics['tcp_retransmission_eligible']}。"
        )
        rtt = metrics["tcp_rtt_ms"]
        lines.append(
            f"- 抓包点握手 RTT（SYN→SYN-ACK）：样本 {rtt['count']}，最小 {_fmt(rtt['min'])} ms，"
            f"中位数 {_fmt(rtt['median'])} ms，P95 {_fmt(rtt['p95'])} ms，最大 {_fmt(rtt['max'])} ms。"
        )
    if (captures.get("exp_a_normal") or {}).get("probe_summary"):
        ps = captures["exp_a_normal"]["probe_summary"]
        lines.append(
            f"- 探测：{ps['total']} 次，成功 {ps['success']}，失败 {ps['failed']}，分类 {ps['categories']}。"
        )
    lines.append("")

    lines.append("## 实验 B：服务不可用与错误端口")
    lines.append("")
    for title, key in (("B-1 未监听端口 8081", "exp_b_refused_port"), ("B-2 停止 web 容器后的 80 端口（服务不可达）", "exp_b_service_down")):
        metrics = (captures.get(key) or {}).get("metrics")
        probes = (captures.get(key) or {}).get("probe_summary")
        lines.append(f"### {title}")
        lines.append("")
        if probes:
            lines.append(
                f"- 探测：{probes['total']} 次，成功 {probes['success']}，失败 {probes['failed']}，分类 {probes['categories']}。"
            )
        if metrics:
            lines.append(
                f"- 抓包：总包数 {metrics['packet_count']}，TCP 包 {metrics['tcp_packets']}，唯一 SYN {metrics['tcp_syn_attempts']}，"
                f"握手完成 {metrics['tcp_handshakes_completed']}，拒绝 {metrics['tcp_connections_refused']}，"
                f"未响应 SYN {metrics['tcp_syn_unanswered']}，RST 包 {metrics['tcp_rst_packets']}。"
            )
        lines.append("")

    lines.append("## 实验 C：tc netem 时延与丢包对比")
    lines.append("")
    lines.append(f"- netem 参数：`{c_meta.get('parameters')}`")
    lines.append(f"- netem 是否成功注入：`{c_meta.get('netem_applied')}`；实际耗时：{_fmt(c_meta.get('duration_s'))} s")
    if c_meta.get("environment_limitation"):
        lines.append(f"- 环境限制：{c_meta['environment_limitation']}")
    base = captures.get("exp_c_baseline") or {}
    imp = captures.get("exp_c_netem") or {}
    table_rows = [
        ("探测次数", base.get("probe_summary", {}).get("total"), imp.get("probe_summary", {}).get("total")),
        ("成功次数", base.get("probe_summary", {}).get("success"), imp.get("probe_summary", {}).get("success")),
        ("失败次数", base.get("probe_summary", {}).get("failed"), imp.get("probe_summary", {}).get("failed")),
        ("分类", base.get("probe_summary", {}).get("categories"), imp.get("probe_summary", {}).get("categories")),
    ]
    for phase, label in (("tcp_ms", "TCP 建连耗时中位数 (ms)"), ("first_byte_ms", "首字节耗时中位数 (ms)"), ("total_ms", "总耗时中位数 (ms)")):
        base_timing = (base.get("probe_summary") or {}).get("timing_ms", {}).get(phase, {})
        imp_timing = (imp.get("probe_summary") or {}).get("timing_ms", {}).get(phase, {})
        table_rows.append((f"{label}（样本数）", f"{_fmt(base_timing.get('median'))} ({base_timing.get('count', 0)})", f"{_fmt(imp_timing.get('median'))} ({imp_timing.get('count', 0)})"))
    base_m = base.get("metrics") or {}
    imp_m = imp.get("metrics") or {}
    for key, label in (
        ("packet_count", "抓包包数"),
        ("tcp_syn_attempts", "唯一 SYN 尝试"),
        ("tcp_handshakes_completed", "握手完成（抓包）"),
        ("tcp_syn_unanswered", "SYN 无响应（抓包）"),
        ("tcp_retransmissions", "疑似重传（分子）"),
        ("tcp_retransmission_eligible", "可重传段（分母）"),
        ("tcp_rst_packets", "RST 包"),
    ):
        table_rows.append((label, base_m.get(key), imp_m.get(key)))
    for label, key in (("RTT 样本数", "count"), ("RTT 中位数 (ms)", "median"), ("RTT P95 (ms)", "p95"), ("RTT 最大 (ms)", "max")):
        table_rows.append((label, (base_m.get("tcp_rtt_ms") or {}).get(key), (imp_m.get("tcp_rtt_ms") or {}).get(key)))
    lines.append("")
    lines.append("| 指标 | 基线（无 netem） | 受损（netem） |")
    lines.append("| --- | --- | --- |")
    for label, left, right in table_rows:
        lines.append(f"| {label} | {_fmt(left)} | {_fmt(right)} |")
    lines.append("")

    lines.append("## 可选实验 D：受控 DNS")
    lines.append("")
    dns_m = (captures.get("exp_d_dns") or {}).get("metrics")
    dns_p = (captures.get("exp_d_dns") or {}).get("probe_summary")
    if dns_p:
        lines.append(f"- 探测：{dns_p['total']} 次，成功 {dns_p['success']}，失败 {dns_p['failed']}，分类 {dns_p['categories']}。")
    if dns_m:
        lines.append(
            f"- 抓包：DNS 查询/响应 {dns_m['dns_queries']}/{dns_m['dns_responses']}，"
            f"未响应查询 {dns_m['dns_unanswered_queries']}，非 NOERROR 响应 {dns_m['dns_nonzero_rcode_responses']}。"
        )
    lines.append("")
    lines.append("> 所有比例、分子、分母与口径详见 `reports/exp/reports/*_report.md`；本摘要不替代完整报告。")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="汇总 NetLens 实验结果")
    parser.add_argument("--exp-dir", default="reports/exp", help="实验输出目录（默认 reports/exp）")
    parser.add_argument("--probes-only", action="store_true", help="只生成 <capture>_probes.json 后退出")
    args = parser.parse_args()
    exp_dir = Path(args.exp_dir)
    prepare_probes(exp_dir)
    if args.probes_only:
        print(f"probes files prepared under {exp_dir / 'raw'}")
        return 0
    summary = build_summary(exp_dir)
    target_json = exp_dir / "summary.json"
    target_md = exp_dir / "summary.md"
    target_json.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    target_md.write_text(_render_markdown(summary), encoding="utf-8")
    print(f"wrote {target_json.name}, {target_md.name} under {exp_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
