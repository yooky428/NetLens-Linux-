#!/usr/bin/env python3
"""把 reports/exp 下的真实实验摘要压缩为可提交的 dashboard / 日报数据快照。

输入（均位于被 .gitignore 忽略的 reports/exp/）：
  summary.json、timing.json、raw/exp_*.json
输出：
  dashboard/data/snapshot.json（只包含实验网络内的元数据与统计指标，无载荷）
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from netlens.models import utc_now_iso

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_EXP_DIR = ROOT / "reports" / "exp"
DEFAULT_OUTPUT = ROOT / "dashboard" / "data" / "snapshot.json"

METRIC_KEYS = (
    "packet_count",
    "parsed_count",
    "unknown_count",
    "total_bytes",
    "capture_duration_s",
    "tcp_packets",
    "tcp_syn_attempts",
    "tcp_handshakes_completed",
    "tcp_connections_refused",
    "tcp_syn_unanswered",
    "tcp_retransmissions",
    "tcp_retransmission_eligible",
    "tcp_rst_packets",
    "tcp_rtt_ms",
    "dns_valid_packets",
    "dns_queries",
    "dns_responses",
    "dns_unanswered_queries",
    "dns_nonzero_rcode_responses",
    "http_requests",
    "http_responses",
    "http_error_responses",
)

CAPTURE_KEYS = (
    "exp_a_normal",
    "exp_b_refused_port",
    "exp_b_service_down",
    "exp_c_baseline",
    "exp_c_netem",
    "exp_d_dns",
)

RAW_DURATION_FILES = {
    "A": "exp_a_normal.json",
    "B1": "exp_b_refused_port.json",
    "B2": "exp_b_service_down.json",
    "C": "exp_c_netem.json",
    "D": "exp_d_dns.json",
}


def _load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _compact_metrics(metrics: dict[str, Any] | None) -> dict[str, Any] | None:
    if not metrics:
        return None
    result = {key: metrics.get(key) for key in METRIC_KEYS}
    if result.get("dns_valid_packets") is None:
        result["dns_valid_packets"] = int(metrics.get("dns_queries") or 0) + int(
            metrics.get("dns_responses") or 0
        )
    result["evidence"] = {
        key: {"numerator": value[0], "denominator": value[1]}
        for key, value in (metrics.get("evidence") or {}).items()
    }
    return result


def _compact_results(results: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    compact: list[dict[str, Any]] = []
    for item in results or []:
        compact.append(
            {
                "seq": item.get("seq"),
                "category": item.get("category"),
                "category_label": item.get("category_label"),
                "http_status": item.get("http_status"),
                "tcp_ms": item.get("tcp_ms"),
                "first_byte_ms": item.get("first_byte_ms"),
                "total_ms": item.get("total_ms"),
                "error_type": item.get("error_type"),
            }
        )
    return compact


def _compact_probe_summary(summary: dict[str, Any] | None) -> dict[str, Any] | None:
    if not summary:
        return None
    keys = (
        "total",
        "success",
        "failed",
        "success_rate",
        "categories",
        "category_labels",
        "http_statuses",
        "tcp_refused",
        "tcp_timeouts",
        "http_errors",
        "timing_ms",
    )
    return {key: summary.get(key) for key in keys}


def build_snapshot(exp_dir: Path) -> dict[str, Any]:
    summary = _load(exp_dir / "summary.json")
    timing_path = exp_dir / "timing.json"
    timing = _load(timing_path) if timing_path.is_file() else {}
    captures = summary.get("captures") or {}

    capture_snapshot: dict[str, Any] = {}
    for key in CAPTURE_KEYS:
        item = captures.get(key) or {}
        capture_snapshot[key] = {
            "metrics": _compact_metrics(item.get("metrics")),
            "probe_summary": _compact_probe_summary(item.get("probe_summary")),
            "probe_results": _compact_results(item.get("probe_results")),
        }

    mode_runs: dict[str, Any] = {}
    for key, runs in (summary.get("mode_runs") or {}).items():
        mode_runs[key] = [
            {
                "target": run.get("target"),
                "total": run.get("total"),
                "success": run.get("success"),
                "failed": run.get("failed"),
                "categories": run.get("categories"),
                "timing_ms": run.get("timing_ms"),
                "results": _compact_results(run.get("results")),
            }
            for run in (runs or [])
        ]

    durations: dict[str, Any] = {}
    for key, filename in RAW_DURATION_FILES.items():
        raw = _load(exp_dir / "raw" / filename) if (exp_dir / "raw" / filename).is_file() else {}
        durations[key] = raw.get("duration_s")

    netem = summary.get("experiment_c") or {}
    raw_netem_path = exp_dir / "raw" / "exp_c_netem.json"
    raw_netem = _load(raw_netem_path) if raw_netem_path.is_file() else {}
    tc = netem.get("tc") or {}

    generated_at = str(summary.get("generated_at") or "")
    run_date = generated_at[:10] if len(generated_at) >= 10 else "unknown"

    return {
        "schema": "netlens.snapshot.v1",
        "created_at": utc_now_iso(),
        "run_date": run_date,
        "run_label": f"{run_date} UTC 完整运行",
        "source_note": (
            "由 scripts/build_snapshot.py 从 reports/exp/summary.json、timing.json 与 raw/*.json 提取；"
            "仅包含隔离实验网络 172.28.0.0/24 的统计与脱敏探针结果。"
        ),
        "timing": {
            "driver_phase_seconds": timing.get("driver_phase_seconds"),
            "driver_phase_ms": timing.get("driver_phase_ms"),
            "recorded_at": timing.get("recorded_at"),
            "mode_duration_s": durations,
            "netem_baseline_wall_ms": ((raw_netem.get("baseline") or {}).get("wall_time_ms")),
            "netem_impaired_wall_ms": ((raw_netem.get("impaired") or {}).get("wall_time_ms")),
        },
        "environment": {
            "kernel": (netem.get("environment") or {}).get("kernel"),
            "container_python": (netem.get("environment") or {}).get("python"),
            "tcpdump": (netem.get("environment") or {}).get("tcpdump"),
            "tc": (netem.get("environment") or {}).get("tc"),
            "isolation": "Docker internal network 172.28.0.0/24；netem 仅作用于 client 容器 eth0 出方向",
        },
        "experiment_c_meta": {
            "name": netem.get("name"),
            "parameters": netem.get("parameters"),
            "netem_applied": netem.get("netem_applied"),
            "netem_removed": tc.get("netem_removed"),
            "duration_s": netem.get("duration_s"),
            "environment_limitation": netem.get("environment_limitation"),
            "tc_apply_command": (tc.get("apply") or {}).get("command"),
            "tc_show_after_apply": (tc.get("show_after_apply") or {}).get("stdout"),
            "tc_cleanup_command": (tc.get("cleanup") or {}).get("command"),
        },
        "mode_runs": mode_runs,
        "captures": capture_snapshot,
        "notes": [
            "tc netem 丢包具有随机性；本快照只对应上述一次完整运行。",
            "受损阶段 7 次 tcp_timeout 的 SYN 在到达 tcpdump 抓包点之前已被 netem 丢弃，"
            "因此 PCAP 只可见 5 次握手（4 次成功 + 1 次随后 HTTP 超时）。",
            "抓包点 RTT 是估算值：本机出方向排队时延不体现在 SYN→SYN-ACK 的抓包时间差中；"
            "TCP 建连耗时以 diagnose 的 tcp_ms 为准。",
            "实验数据只来自隔离实验网络，不包含真实用户流量、HTTP 正文、Cookie 或 Authorization。",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="从 reports/exp 构建 dashboard / 日报数据快照")
    parser.add_argument("--exp-dir", default=str(DEFAULT_EXP_DIR), help="实验输出目录（默认 reports/exp）")
    parser.add_argument("--output", default=str(DEFAULT_OUTPUT), help="快照输出路径")
    args = parser.parse_args()
    exp_dir = Path(args.exp_dir)
    if not (exp_dir / "summary.json").is_file():
        raise SystemExit(
            f"缺少 {exp_dir / 'summary.json'}；请先运行 ./scripts/run_experiments.sh 生成实验摘要。"
        )
    snapshot = build_snapshot(exp_dir)
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(snapshot, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"wrote snapshot: {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
