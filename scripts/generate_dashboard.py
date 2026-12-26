#!/usr/bin/env python3
"""从 dashboard/data/snapshot.json 生成静态实验仪表盘，并可选生成 PNG 截图。

- HTML 完全自包含（无外部字体、脚本、图片或网络请求），可离线打开；
- 颜色与版式遵循 dataviz 方法：分类色固定顺序（蓝=基线、橙=netem）、
  状态色仅用于成功/失败语义并同时配有符号与文字、线性单轴、细条形、
  可见数值标签与页尾数据表（静态图片的可访问表格视图）；
- 截图优先使用 Firefox headless；若环境没有 Firefox，只更新 HTML 并给出提示，
  已提交的 docs/images/dashboard.png 不会被破坏。
"""

from __future__ import annotations

import argparse
import html
import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DATA = ROOT / "dashboard" / "data" / "snapshot.json"
DEFAULT_HTML = ROOT / "dashboard" / "index.html"
DEFAULT_PNG = ROOT / "docs" / "images" / "dashboard.png"
DEFAULT_WIDTH = 1440
DEFAULT_HEIGHT = 1980

CSS = """
:root {
  color-scheme: light;
  --page: #f9f9f9;
  --surface: #ffffff;
  --ink: #191919;
  --ink-2: #666666;
  --ink-3: #7a7a7a;
  --grid: #e7e7e7;
  --axis: #c2c2c2;
  --border: rgba(11, 11, 11, 0.10);
  --series-1: #257de0;
  --series-2: #f47230;
  --good: #0aac23;
  --good-ink: #006c10;
  --critical: #dc3c3d;
  --serious: #f18a59;
  --warning: #fbb315;
}
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; background: var(--page); }
body {
  color: var(--ink);
  font-family: "Noto Sans CJK SC", "Noto Sans SC", "Noto Sans CJK JP", system-ui, -apple-system, "Segoe UI", sans-serif;
  font-size: 14px;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}
.page { width: 1440px; margin: 0 auto; padding: 32px 32px 28px; }
.topbar { display: flex; justify-content: space-between; align-items: flex-start; gap: 24px; }
.eyebrow { margin: 0 0 6px; font-size: 11.5px; letter-spacing: 0.14em; font-weight: 600; color: var(--ink-2); text-transform: uppercase; }
h1 { margin: 0; font-size: 30px; line-height: 1.25; font-weight: 650; letter-spacing: -0.01em; }
.subtitle { margin: 8px 0 0; font-size: 13.5px; color: var(--ink-2); max-width: 900px; }
.run-badge { flex: none; display: inline-flex; align-items: center; gap: 8px; padding: 8px 12px; border: 1px solid var(--border); border-radius: 999px; background: var(--surface); font-size: 12.5px; color: var(--ink-2); white-space: nowrap; }
.run-badge .dot { width: 8px; height: 8px; border-radius: 50%; background: var(--good); }
.card { background: var(--surface); border: 1px solid var(--border); border-radius: 14px; padding: 20px 22px; }
.card h2 { margin: 0; font-size: 17px; line-height: 1.3; font-weight: 650; }
.card h3 { margin: 0; font-size: 14px; line-height: 1.3; font-weight: 650; }
.sub { margin: 5px 0 0; font-size: 12.5px; color: var(--ink-2); }
.footnote { margin: 14px 0 0; font-size: 12px; line-height: 1.6; color: var(--ink-2); }
.kpi-row { display: grid; grid-template-columns: 1.35fr 1fr 1fr 1fr 1fr; gap: 14px; margin-top: 20px; align-items: stretch; }
.hero .label, .stat .label { margin: 0; font-size: 12.5px; font-weight: 600; color: var(--ink-2); }
.hero-value { margin: 8px 0 0; font-size: 56px; line-height: 1.02; font-weight: 650; letter-spacing: -0.02em; }
.hero-value .den { font-size: 27px; color: var(--ink-2); font-weight: 600; letter-spacing: 0; }
.hero-sub { margin: 8px 0 0; font-size: 12.5px; color: var(--ink-2); }
.hero-meta { display: flex; flex-wrap: wrap; gap: 6px 12px; margin-top: 12px; font-size: 12.5px; color: var(--ink); }
.meta-item { display: inline-flex; align-items: center; gap: 6px; }
.stat { display: flex; flex-direction: column; justify-content: space-between; min-height: 150px; }
.stat-value { margin: 8px 0 0; font-size: 27px; line-height: 1.15; font-weight: 650; letter-spacing: -0.01em; }
.stat-delta { margin: 7px 0 0; font-size: 12.5px; font-weight: 600; }
.stat-delta.bad { color: var(--critical); }
.stat-delta.good { color: var(--good-ink); }
.stat-delta.neutral { color: var(--ink-2); }
.stat-note { margin: 6px 0 0; font-size: 12px; color: var(--ink-2); line-height: 1.5; }
.legend { display: flex; flex-wrap: wrap; gap: 8px 16px; align-items: center; font-size: 12.5px; color: var(--ink); }
.legend-item { display: inline-flex; align-items: center; gap: 7px; white-space: nowrap; }
.swatch { width: 11px; height: 11px; border-radius: 3px; display: inline-block; flex: none; }
.swatch.s1 { background: var(--series-1); }
.swatch.s2 { background: var(--series-2); }
.key { width: 16px; height: 16px; border-radius: 4px; display: inline-flex; align-items: center; justify-content: center; font-size: 11px; font-weight: 700; line-height: 1; flex: none; }
.key.good { background: var(--good); color: #ffffff; }
.key.critical { background: var(--critical); color: #ffffff; }
.key.serious { background: var(--serious); color: #0b0b0b; }
.outcome-card .card-head, .timing-card .card-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 24px; }
.outcome-grid { display: grid; grid-template-columns: 1.55fr 1fr; gap: 14px; margin-top: 14px; }
.outcome-rows { margin-top: 20px; display: flex; flex-direction: column; gap: 18px; }
.outcome-row { display: grid; grid-template-columns: 190px 1fr; gap: 16px; align-items: center; }
.row-title { font-size: 13.5px; font-weight: 650; }
.row-sub { margin-top: 2px; font-size: 12px; color: var(--ink-2); }
.stack { display: flex; gap: 2px; height: 28px; width: 100%; }
.seg { min-width: 0; display: flex; align-items: center; padding: 0 10px; border-radius: 4px; font-size: 12px; font-weight: 650; line-height: 1; white-space: nowrap; overflow: visible; }
.seg.good { background: var(--good); color: #ffffff; }
.seg.critical { background: var(--critical); color: #ffffff; }
.seg.serious { background: var(--serious); color: #0b0b0b; }
.seg.no-label { padding: 0; }
.params-card h2 { margin-bottom: 4px; }
.param-list { margin: 14px 0 0; display: flex; flex-direction: column; gap: 10px; }
.param-row { display: flex; justify-content: space-between; gap: 16px; padding-bottom: 9px; border-bottom: 1px solid var(--grid); font-size: 12.5px; }
.param-row:last-child { border-bottom: 0; padding-bottom: 0; }
.param-row dt { color: var(--ink-2); margin: 0; flex: none; }
.param-row dd { margin: 0; text-align: right; font-weight: 600; }
.code-line { margin: 12px 0 0; padding: 9px 10px; background: #f4f4f4; border: 1px solid var(--border); border-radius: 8px; font-family: "Noto Sans Mono CJK SC", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11.5px; line-height: 1.5; color: var(--ink); overflow-wrap: anywhere; }
.timing-card { margin-top: 14px; }
.small-multiples { display: grid; grid-template-columns: repeat(3, 1fr); gap: 14px; margin-top: 18px; }
.chart { border: 1px solid var(--grid); border-radius: 10px; padding: 14px 14px 10px; background: #ffffff; }
.chart-meta { margin: 3px 0 12px; font-size: 11.5px; color: var(--ink-2); }
.bar-row { display: grid; grid-template-columns: 98px 1fr 84px; align-items: center; gap: 10px; height: 26px; }
.bar-label { display: inline-flex; align-items: center; gap: 6px; font-size: 12px; color: var(--ink); white-space: nowrap; }
.bar-label .n { color: var(--ink-3); font-size: 11px; }
.bar-track { position: relative; height: 14px; border-left: 1px solid var(--axis); background-image: linear-gradient(to right, transparent calc(25% - 1px), var(--grid) calc(25% - 1px), var(--grid) 25%, transparent 25%, transparent calc(50% - 1px), var(--grid) calc(50% - 1px), var(--grid) 50%, transparent 50%, transparent calc(75% - 1px), var(--grid) calc(75% - 1px), var(--grid) 75%, transparent 75%); }
.bar { height: 14px; border-radius: 0 4px 4px 0; min-width: 3px; }
.bar.s1 { background: var(--series-1); }
.bar.s2 { background: var(--series-2); }
.bar-value { text-align: right; font-size: 12px; font-weight: 650; font-variant-numeric: tabular-nums; white-space: nowrap; }
.axis-row { display: grid; grid-template-columns: 98px 1fr 84px; gap: 10px; margin-top: 5px; }
.axis { display: flex; justify-content: space-between; font-size: 10.5px; color: var(--ink-3); font-variant-numeric: tabular-nums; border-top: 1px solid var(--axis); padding-top: 3px; }
.bottom-grid { display: grid; grid-template-columns: 1fr 1.15fr; gap: 14px; margin-top: 14px; }
.protocol-bar { display: flex; gap: 2px; height: 28px; margin-top: 16px; }
.proto-seg { display: flex; align-items: center; padding: 0 10px; border-radius: 4px; font-size: 12px; font-weight: 650; color: #ffffff; white-space: nowrap; min-width: 0; }
.proto-seg.tcp { background: var(--series-1); }
.proto-seg.dns { background: var(--series-2); }
.protocol-legend { display: flex; flex-wrap: wrap; gap: 8px 18px; margin-top: 12px; font-size: 12.5px; }
.protocol-facts { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px 18px; margin-top: 16px; padding-top: 14px; border-top: 1px solid var(--grid); font-size: 12.5px; }
.fact { display: flex; justify-content: space-between; gap: 10px; }
.fact span { color: var(--ink-2); }
.fact strong { font-weight: 650; font-variant-numeric: tabular-nums; }
.scenario-list { display: flex; flex-direction: column; margin-top: 12px; }
.scenario { display: grid; grid-template-columns: 1.15fr 1.25fr auto; gap: 12px; align-items: center; padding: 10px 0; border-bottom: 1px solid var(--grid); }
.scenario:last-child { border-bottom: 0; padding-bottom: 0; }
.scenario-name { font-size: 13px; font-weight: 650; }
.scenario-name small { display: block; margin-top: 2px; font-size: 11.5px; font-weight: 400; color: var(--ink-2); }
.scenario-evidence { font-size: 12.5px; color: var(--ink-2); font-variant-numeric: tabular-nums; }
.pill { display: inline-flex; align-items: center; gap: 6px; padding: 3px 9px; border: 1px solid var(--border); border-radius: 999px; font-size: 11.5px; font-weight: 650; white-space: nowrap; background: var(--surface); color: var(--ink); }
.pill .mark { font-weight: 700; }
.pill.good .mark { color: var(--good-ink); }
.pill.critical .mark { color: var(--critical); }
.pill.serious .mark { color: #a54a1f; }
.table-card { margin-top: 14px; }
.table-wrap { margin-top: 12px; overflow: hidden; border: 1px solid var(--grid); border-radius: 10px; }
table { width: 100%; border-collapse: collapse; font-size: 12px; }
th, td { text-align: left; padding: 9px 11px; border-bottom: 1px solid var(--grid); vertical-align: top; }
tr:last-child td { border-bottom: 0; }
th { background: #fafafa; color: var(--ink-2); font-weight: 650; font-size: 11.5px; white-space: nowrap; }
td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
td.nowrap { white-space: nowrap; }
.footer { margin-top: 16px; display: flex; justify-content: space-between; gap: 24px; font-size: 11.5px; line-height: 1.65; color: var(--ink-2); }
.footer p { margin: 0; }
.footer .right { text-align: right; max-width: 640px; }
"""


def _ms(stats: dict[str, Any] | None, key: str = "median", digits: int = 3) -> float | None:
    if not stats:
        return None
    value = stats.get(key)
    return None if value is None else float(value)


def _fmt(value: float | None, digits: int = 3, suffix: str = "") -> str:
    if value is None:
        return "—"
    return f"{value:.{digits}f}{suffix}"


def _pct(part: float, whole: float, digits: int = 1) -> str:
    return f"{(part / whole * 100):.{digits}f}%" if whole else "—"


def _evidence(metrics: dict[str, Any] | None, key: str) -> tuple[int, int]:
    item = ((metrics or {}).get("evidence") or {}).get(key) or {}
    return int(item.get("numerator") or 0), int(item.get("denominator") or 0)


def _timing_rows(charts: list[dict[str, Any]], base: dict[str, Any], imp: dict[str, Any]) -> str:
    blocks: list[str] = []
    for chart in charts:
        phase = chart["phase"]
        b_stats = (base.get("timing_ms") or {}).get(phase) or {}
        i_stats = (imp.get("timing_ms") or {}).get(phase) or {}
        b_val, i_val = _ms(b_stats), _ms(i_stats)
        b_n, i_n = int(b_stats.get("count") or 0), int(i_stats.get("count") or 0)
        rows = []
        for label, cls, value, count, stats, tip in (
            ("基线", "s1", b_val, b_n, b_stats, "基线"),
            ("netem 受损", "s2", i_val, i_n, i_stats, "netem 受损"),
        ):
            width = 0.0 if value is None else min(100.0, value / chart["max"] * 100.0)
            title = (
                f"{tip} · {chart['title']}中位数 {_fmt(value)} ms（n={count}，最小 {_fmt(_ms(stats, 'min'))}，"
                f"最大 {_fmt(_ms(stats, 'max'))}）"
            )
            rows.append(
                f'<div class="bar-row" title="{html.escape(title)}">'
                f'<div class="bar-label"><i class="swatch {cls}"></i>{label}'
                f'<span class="n">n={count}</span></div>'
                f'<div class="bar-track"><div class="bar {cls}" style="width: max(3px, {width:.3f}%)"></div></div>'
                f'<div class="bar-value">{_fmt(value)} ms</div>'
                f"</div>"
            )
        ticks = "".join(
            f"<span>{tick}{' ms' if index == len(chart['ticks']) - 1 else ''}</span>"
            for index, tick in enumerate(chart["ticks"])
        )
        blocks.append(
            f'<div class="chart" role="img" aria-label="{html.escape(chart["title"])}中位数：'
            f'基线 {_fmt(b_val)} 毫秒（n={b_n}），netem 受损 {_fmt(i_val)} 毫秒（n={i_n}）">'
            f'<h3>{chart["title"]}</h3>'
            f'<p class="chart-meta">中位数 · 毫秒 · 线性刻度</p>'
            f'{"".join(rows)}'
            f'<div class="axis-row"><div></div><div class="axis">{ticks}</div><div></div></div>'
            f"</div>"
        )
    return "".join(blocks)


def render_dashboard_html(snapshot: dict[str, Any]) -> str:
    """渲染自包含的静态 HTML dashboard。"""

    captures = snapshot["captures"]
    a = captures["exp_a_normal"]
    b1 = captures["exp_b_refused_port"]
    b2 = captures["exp_b_service_down"]
    c_base = captures["exp_c_baseline"]
    c_imp = captures["exp_c_netem"]
    d = captures["exp_d_dns"]

    a_m, a_p = a["metrics"], a["probe_summary"]
    b1_m, b1_p = b1["metrics"], b1["probe_summary"]
    b2_m, b2_p = b2["metrics"], b2["probe_summary"]
    cb_m, cb_p = c_base["metrics"], c_base["probe_summary"]
    ci_m, ci_p = c_imp["metrics"], c_imp["probe_summary"]
    d_m, d_p = d["metrics"], d["probe_summary"]
    c_meta = snapshot["experiment_c_meta"]
    timing = snapshot["timing"]
    durations = timing.get("mode_duration_s") or {}

    total_imp = int(ci_p["total"])
    success_imp = int(ci_p["success"])
    failed_imp = int(ci_p["failed"])
    cat_imp = ci_p.get("categories") or {}
    tcp_timeouts = int(cat_imp.get("tcp_timeout") or 0)
    http_timeouts = int(cat_imp.get("http_timeout") or 0)
    total_base = int(cb_p["total"])
    success_base = int(cb_p["success"])

    # ---- hero + KPI tiles ----
    hero = (
        '<article class="card hero">'
        '<p class="label">受损阶段探测失败</p>'
        f'<p class="hero-value">{failed_imp}<span class="den">/{total_imp}</span></p>'
        f'<p class="hero-sub">基线 {int(cb_p["failed"])}/{total_base} → netem 100 ms ± 10 ms、35% 丢包（单次超时 1.0 s）</p>'
        '<div class="hero-meta">'
        f'<span class="meta-item"><i class="key good">✓</i>成功 {success_imp}</span>'
        f'<span class="meta-item"><i class="key critical">✕</i>TCP 超时 {tcp_timeouts}</span>'
        f'<span class="meta-item"><i class="key serious">!</i>HTTP 超时 {http_timeouts}</span>'
        "</div></article>"
    )

    retrans_imp_num = int(ci_m.get("tcp_retransmissions") or 0)
    retrans_imp_den = int(ci_m.get("tcp_retransmission_eligible") or 0)
    retrans_base_num = int(cb_m.get("tcp_retransmissions") or 0)
    retrans_base_den = int(cb_m.get("tcp_retransmission_eligible") or 0)
    base_tcp = _ms((cb_p.get("timing_ms") or {}).get("tcp_ms"))
    imp_tcp = _ms((ci_p.get("timing_ms") or {}).get("tcp_ms"))
    base_tcp_n = int(((cb_p.get("timing_ms") or {}).get("tcp_ms") or {}).get("count") or 0)
    imp_tcp_n = int(((ci_p.get("timing_ms") or {}).get("tcp_ms") or {}).get("count") or 0)
    base_rtt = (cb_m.get("tcp_rtt_ms") or {}).get("median")
    a_handshake = f"{int(a_m.get('tcp_handshakes_completed') or 0)}/{int(a_m.get('tcp_syn_attempts') or 0)}"
    tiles = [
        (
            "基线探测成功",
            f"{success_base}/{total_base}",
            "neutral",
            f"{int(cb_p['failed'])} 次失败",
            f"{int(cb_m['packet_count'])} 包 · 重传 {retrans_base_num}/{retrans_base_den} · 抓包 RTT {_fmt(base_rtt)} ms",
        ),
        (
            "TCP 建连中位数（受损）",
            f"{_fmt(imp_tcp)} ms",
            "bad",
            f"↑ 基线 {_fmt(base_tcp)} ms",
            f"n={imp_tcp_n} 个有效样本（4 次成功 + 1 次随后 HTTP 超时）；基线 n={base_tcp_n}",
        ),
        (
            "抓包疑似重传（受损）",
            f"{retrans_imp_num}/{retrans_imp_den}",
            "bad",
            f"↑ 基线 {retrans_base_num}/{retrans_base_den}",
            "同向五元组 + 相同 seq 的可重传段重复；纯 ACK 不计入分母",
        ),
        (
            "实验 A 正常链路",
            a_handshake,
            "good",
            "✓ 握手完成",
            f"{int(a_m['packet_count'])} 包 · DNS {int(a_m['dns_queries'])}/{int(a_m['dns_responses'])} · "
            f"HTTP {int(a_m['http_requests'])}/{int(a_m['http_responses'])}（200）",
        ),
    ]
    kpi_tiles = "".join(
        f'<article class="card stat"><div><p class="label">{label}</p>'
        f'<p class="stat-value">{value}</p><p class="stat-delta {cls}">{delta}</p></div>'
        f'<p class="stat-note">{note}</p></article>'
        for label, value, cls, delta, note in tiles
    )

    # ---- Experiment C outcome stacked bars ----
    def outcome_row(title: str, subtitle: str, segments: list[tuple[str, int, str, str, str]]) -> str:
        # segments: (key, count, css, label, symbol)
        total = sum(seg[1] for seg in segments)
        seg_html = []
        for _key, count, css, label, symbol in segments:
            if count <= 0:
                continue
            share = count / total if total else 0
            show_label = share >= 0.15
            text = f"{symbol} {count} {label}" if show_label else ""
            tip = f"{label} {count} 次（{count}/{total}，{_pct(count, total)}）"
            cls = f"seg {css}" + ("" if show_label else " no-label")
            seg_html.append(
                f'<div class="{cls}" style="flex: {count} 1 0" title="{html.escape(tip)}">{html.escape(text)}</div>'
            )
        return (
            f'<div class="outcome-row"><div><div class="row-title">{title}</div>'
            f'<div class="row-sub">{subtitle}</div></div>'
            f'<div class="stack" role="img" aria-label="{html.escape(title)}：{html.escape(subtitle)}">'
            f'{"".join(seg_html)}</div></div>'
        )

    outcome_html = outcome_row(
        "基线（无 netem）",
        f"成功 {success_base} · 失败 {int(cb_p['failed'])} · 共 {total_base} 次",
        [("success", success_base, "good", "成功", "✓"), ("tcp_timeout", 0, "critical", "TCP 超时", "✕")],
    ) + outcome_row(
        "netem 受损",
        f"成功 {success_imp} · 失败 {failed_imp} · 共 {total_imp} 次",
        [
            ("success", success_imp, "good", "成功", "✓"),
            ("tcp_timeout", tcp_timeouts, "critical", "TCP 超时", "✕"),
            ("http_timeout", http_timeouts, "serious", "HTTP 超时", "!"),
        ],
    )
    outcome_legend = (
        '<div class="legend">'
        '<span class="legend-item"><i class="key good">✓</i>成功</span>'
        '<span class="legend-item"><i class="key critical">✕</i>TCP 超时</span>'
        '<span class="legend-item"><i class="key serious">!</i>HTTP 超时</span>'
        "</div>"
    )

    params = c_meta.get("parameters") or {}
    params_html = (
        '<article class="card params-card">'
        "<h2>故障注入参数</h2>"
        '<p class="sub">仅在隔离实验的 client 容器内生效，不修改宿主机网络</p>'
        '<dl class="param-list">'
        f'<div class="param-row"><dt>作用位置</dt><dd>client 容器 eth0 · 出方向</dd></div>'
        f'<div class="param-row"><dt>时延 / 抖动</dt><dd>{html.escape(str(params.get("delay", "—")))} / {html.escape(str(params.get("jitter", "—")))}</dd></div>'
        f'<div class="param-row"><dt>丢包率</dt><dd>{html.escape(str(params.get("loss", "—")))}</dd></div>'
        f'<div class="param-row"><dt>探测序列</dt><dd>{params.get("attempts", "—")} 次 · 间隔 {params.get("interval_s", "—")} s · 超时 {params.get("timeout_s", "—")} s</dd></div>'
        f'<div class="param-row"><dt>目标</dt><dd>{html.escape(str(params.get("target_host", "—")))}:{params.get("target_port", "—")}{html.escape(str(params.get("path", "")))}</dd></div>'
        f'<div class="param-row"><dt>注入 / 清理</dt><dd>{"✓ 已注入" if c_meta.get("netem_applied") else "未注入"} · {"✓ 已移除" if c_meta.get("netem_removed") else "未确认移除"}</dd></div>'
        f'<div class="param-row"><dt>模式实际耗时</dt><dd>{_fmt(c_meta.get("duration_s"))} s</dd></div>'
        "</dl>"
        f'<p class="code-line">tc {html.escape(str(c_meta.get("tc_apply_command") or ""))}</p>'
        "</article>"
    )

    # ---- latency small multiples ----
    charts = [
        {"title": "TCP 建连", "phase": "tcp_ms", "max": 100.0, "ticks": [0, 50, 100]},
        {"title": "首字节", "phase": "first_byte_ms", "max": 300.0, "ticks": [0, 100, 200, 300]},
        {"title": "总耗时", "phase": "total_ms", "max": 1200.0, "ticks": [0, 400, 800, 1200]},
    ]
    timing_html = _timing_rows(charts, cb_p, ci_p)
    ci_rtt = ci_m.get("tcp_rtt_ms") or {}
    cb_rtt = cb_m.get("tcp_rtt_ms") or {}

    # ---- protocol composition (Experiment A) ----
    tcp_packets = int(a_m.get("tcp_packets") or 0)
    dns_packets = int(a_m.get("dns_valid_packets") or 0)
    total_a = int(a_m.get("packet_count") or 0)
    a_statuses = a_p.get("http_statuses") or {}
    a_status_text = " / ".join(f"{key} ×{value}" for key, value in sorted(a_statuses.items())) or "—"
    protocol_bar = (
        '<div class="protocol-bar" role="img" aria-label="实验 A 协议构成：TCP '
        f'{tcp_packets} 包（{_pct(tcp_packets, total_a)}），DNS {dns_packets} 包（{_pct(dns_packets, total_a)}）">'
        f'<div class="proto-seg tcp" style="flex: {tcp_packets} 1 0" title="TCP {tcp_packets} 包（{tcp_packets}/{total_a}，{_pct(tcp_packets, total_a)}）">TCP {tcp_packets}</div>'
        f'<div class="proto-seg dns" style="flex: {dns_packets} 1 0" title="DNS {dns_packets} 包（{dns_packets}/{total_a}，{_pct(dns_packets, total_a)}）">DNS {dns_packets}</div>'
        "</div>"
    )
    protocol_card = (
        '<article class="card">'
        "<h2>实验 A · 协议构成</h2>"
        f'<p class="sub">正常 HTTP 通信 · {total_a} 个数据包 · unknown_count={int(a_m.get("unknown_count") or 0)}</p>'
        f"{protocol_bar}"
        '<div class="protocol-legend">'
        f'<span class="legend-item"><i class="swatch s1"></i>TCP {tcp_packets} · {_pct(tcp_packets, total_a)}</span>'
        f'<span class="legend-item"><i class="swatch s2"></i>DNS {dns_packets} · {_pct(dns_packets, total_a)}</span>'
        "</div>"
        '<div class="protocol-facts">'
        f'<div class="fact"><span>握手完成</span><strong>{int(a_m["tcp_handshakes_completed"])}/{int(a_m["tcp_syn_attempts"])}</strong></div>'
        f'<div class="fact"><span>HTTP 请求 / 响应</span><strong>{int(a_m["http_requests"])}/{int(a_m["http_responses"])} · {html.escape(a_status_text)}</strong></div>'
        f'<div class="fact"><span>DNS 查询 / 响应</span><strong>{int(a_m["dns_queries"])}/{int(a_m["dns_responses"])} · NOERROR</strong></div>'
        f'<div class="fact"><span>疑似重传 / 抓包点 RTT</span><strong>{int(a_m["tcp_retransmissions"])}/{int(a_m["tcp_retransmission_eligible"])} · {_fmt((a_m.get("tcp_rtt_ms") or {}).get("median"))} ms</strong></div>'
        "</div>"
        "</article>"
    )

    # ---- A / B / D scenario conclusions ----
    b1_ref_n, b1_ref_d = _evidence(b1_m, "tcp_refused")
    b1_rst_n, b1_rst_d = _evidence(b1_m, "tcp_rst")
    b2_un_n, b2_un_d = _evidence(b2_m, "tcp_syn_unanswered")
    b2_rt_n, b2_rt_d = _evidence(b2_m, "tcp_retransmissions")
    d_nz_n, d_nz_d = _evidence(d_m, "dns_nonzero_rcode")
    scenarios = [
        (
            "正常 HTTP（A）",
            f"{total_a} 包 · DNS {int(a_m['dns_queries'])}/{int(a_m['dns_responses'])} · HTTP {int(a_m['http_responses'])}/{int(a_m['http_requests'])}",
            f"诊断 {int(a_p['success'])}/{int(a_p['total'])} 成功",
            "good",
            "✓",
            "正常",
        ),
        (
            "未监听端口 8081（B-1）",
            f"tcp_refused {b1_ref_n}/{b1_ref_d} · RST {b1_rst_n}/{b1_rst_d}",
            f"诊断 {int(b1_p['categories'].get('tcp_refused', 0))}/{int(b1_p['total'])} 拒绝",
            "critical",
            "✕",
            "端口拒绝",
        ),
        (
            "停止 web 容器（B-2）",
            f"SYN 未响应 {b2_un_n}/{b2_un_d} · SYN 重传 {b2_rt_n}/{b2_rt_d}",
            f"诊断 {int(b2_p['categories'].get('tcp_timeout', 0))}/{int(b2_p['total'])} 超时",
            "critical",
            "!",
            "连接超时",
        ),
        (
            "受控 DNS（D）",
            f"查询/响应 {int(d_m['dns_queries'])}/{int(d_m['dns_responses'])} · NXDOMAIN {d_nz_n}/{d_nz_d}",
            f"诊断成功 {int(d_p['success'])}/{int(d_p['total'])} · dns_failure {int(d_p['failed'])}",
            "serious",
            "!",
            "部分失败",
        ),
    ]
    scenario_html = "".join(
        f'<div class="scenario"><div class="scenario-name">{name}<small>{evidence}</small></div>'
        f'<div class="scenario-evidence">{diag}</div>'
        f'<span class="pill {css}"><span class="mark">{mark}</span>{label}</span></div>'
        for name, evidence, diag, css, mark, label in scenarios
    )

    # ---- table view ----
    base_total_stats = (cb_p.get("timing_ms") or {}).get("total_ms") or {}
    imp_total_stats = (ci_p.get("timing_ms") or {}).get("total_ms") or {}
    d_dns_stats = (d_p.get("timing_ms") or {}).get("dns_ms") or {}
    d_total_stats = (d_p.get("timing_ms") or {}).get("total_ms") or {}
    table_rows = [
        (
            "A 正常 HTTP",
            f"{int(a_p['success'])}/{int(a_p['total'])}",
            int(a_p["failed"]),
            f"{int(a_m['packet_count'])} 包",
            f"握手 {a_handshake} · HTTP {int(a_m['http_responses'])}/{int(a_m['http_requests'])}（200）· 重传 {int(a_m['tcp_retransmissions'])}/{int(a_m['tcp_retransmission_eligible'])}",
            f"TCP {_fmt(_ms((a_p.get('timing_ms') or {}).get('tcp_ms')))} ms · 总 {_fmt(_ms((a_p.get('timing_ms') or {}).get('total_ms')))} ms",
            f"{_fmt(durations.get('A'))} s",
        ),
        (
            "B-1 未监听 8081",
            f"{int(b1_p['success'])}/{int(b1_p['total'])}",
            int(b1_p["failed"]),
            f"{int(b1_m['packet_count'])} 包",
            f"tcp_refused {b1_ref_n}/{b1_ref_d} · RST {b1_rst_n}/{b1_rst_d}",
            f"总 {_fmt(_ms((b1_p.get('timing_ms') or {}).get('total_ms')))} ms",
            f"{_fmt(durations.get('B1'))} s",
        ),
        (
            "B-2 停止 web 容器",
            f"{int(b2_p['success'])}/{int(b2_p['total'])}",
            int(b2_p["failed"]),
            f"{int(b2_m['packet_count'])} 包",
            f"SYN 未响应 {b2_un_n}/{b2_un_d} · 重传 {b2_rt_n}/{b2_rt_d} · RST 0",
            f"总 {_fmt(_ms((b2_p.get('timing_ms') or {}).get('total_ms')))} ms（超时 2 s）",
            f"{_fmt(durations.get('B2'))} s",
        ),
        (
            "C 基线（无 netem）",
            f"{success_base}/{total_base}",
            int(cb_p["failed"]),
            f"{int(cb_m['packet_count'])} 包",
            f"握手 {int(cb_m['tcp_handshakes_completed'])}/{int(cb_m['tcp_syn_attempts'])} · 重传 {retrans_base_num}/{retrans_base_den} · RST {int(cb_m['tcp_rst_packets'])}",
            f"TCP {_fmt(base_tcp)} ms · 总 {_fmt(_ms(base_total_stats))} ms",
            f"{_fmt(timing.get('netem_baseline_wall_ms'), 3)} ms（阶段）",
        ),
        (
            "C netem 受损",
            f"{success_imp}/{total_imp}",
            failed_imp,
            f"{int(ci_m['packet_count'])} 包",
            f"可见握手 {int(ci_m['tcp_handshakes_completed'])}/{int(ci_m['tcp_syn_attempts'])} · 重传 {retrans_imp_num}/{retrans_imp_den} · RST {int(ci_m['tcp_rst_packets'])}",
            f"TCP {_fmt(imp_tcp)} ms · 总 {_fmt(_ms(imp_total_stats))} ms",
            f"{_fmt(timing.get('netem_impaired_wall_ms'), 3)} ms（阶段）",
        ),
        (
            "D 受控 DNS",
            f"{int(d_p['success'])}/{int(d_p['total'])}",
            int(d_p["failed"]),
            f"{int(d_m['packet_count'])} 包",
            f"查询/响应 {int(d_m['dns_queries'])}/{int(d_m['dns_responses'])} · NXDOMAIN {d_nz_n}/{d_nz_d}",
            f"DNS {_fmt(_ms(d_dns_stats))} ms · 总 {_fmt(_ms(d_total_stats))} ms",
            f"{_fmt(durations.get('D'))} s",
        ),
    ]
    table_html = "".join(
        "<tr>"
        f"<td class=\"nowrap\"><strong>{html.escape(row[0])}</strong></td>"
        f"<td class=\"num\">{row[1]}</td><td class=\"num\">{row[2]}</td><td class=\"nowrap\">{row[3]}</td>"
        f"<td>{row[4]}</td><td class=\"nowrap\">{row[5]}</td><td class=\"num\">{row[6]}</td>"
        "</tr>"
        for row in table_rows
    )

    notes = snapshot.get("notes") or []
    notes_html = " ".join(
        f'<span class="note">{html.escape(str(note))}</span>' for note in notes[:3]
    )
    env = snapshot.get("environment") or {}
    run_label = html.escape(str(snapshot.get("run_label") or ""))

    return (
        "<!doctype html>\n"
        '<html lang="zh-CN">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        "<title>NetLens · 隔离网络实验仪表盘</title>\n"
        f"<style>{CSS}</style>\n</head>\n<body>\n<main class=\"page\">\n"
        '<header class="topbar">'
        "<div>"
        '<p class="eyebrow">NETLENS · CONTROLLED LAB OBSERVABILITY</p>'
        "<h1>隔离网络实验仪表盘</h1>"
        f'<p class="subtitle">{run_label} · Docker internal 网络 172.28.0.0/24 · '
        "netem 仅作用于 client 容器 eth0 出方向 · 抓包与探测均由实际运行产生</p>"
        "</div>"
        f'<div class="run-badge"><span class="dot"></span>实际运行快照 · {html.escape(str(snapshot.get("run_date") or ""))}</div>'
        "</header>\n"
        f'<section class="kpi-row" aria-label="关键指标">{hero}{kpi_tiles}</section>\n'
        '<section class="outcome-grid" aria-label="实验 C 探测结果">'
        '<article class="card outcome-card">'
        '<div class="card-head"><div><h2>实验 C · 探测结果</h2>'
        f'<p class="sub">12 次独立 HTTP 探测 · netem {html.escape(str(params.get("delay", "—")))} ± {html.escape(str(params.get("jitter", "—"))) } 时延 + '
        f'{html.escape(str(params.get("loss", "—")))} 丢包 · 单次超时 {html.escape(str(params.get("timeout_s", "—")))} s</p></div>'
        f"{outcome_legend}</div>"
        f'<div class="outcome-rows">{outcome_html}</div>'
        '<p class="footnote">每条 = 12 次探测；分段宽度为次数占比，段间保留 2px 表面留白。'
        "窄分段（HTTP 超时 1 次）不在条内印字，由图例、悬停提示与页尾数据表承载。</p>"
        "</article>"
        f"{params_html}"
        "</section>\n"
        '<section class="card timing-card" aria-label="各阶段耗时中位数">'
        '<div class="card-head"><div><h2>各阶段耗时中位数</h2>'
        '<p class="sub">毫秒 · 线性刻度 · 基线 vs netem 受损；n 为有效耗时样本数</p></div>'
        '<div class="legend"><span class="legend-item"><i class="swatch s1"></i>基线</span>'
        '<span class="legend-item"><i class="swatch s2"></i>netem 受损</span></div></div>'
        f'<div class="small-multiples">{timing_html}</div>'
        '<p class="footnote">失败阶段不产生耗时样本：受损阶段 TCP 建连 n=5（4 次成功 + 1 次随后 HTTP 超时），'
        "首字节 n=4；总耗时 n=12（含 8 次约 1000 ms 的超时）。"
        f"抓包点握手 RTT 中位数仅 {_fmt(cb_rtt.get('median'))} → {_fmt(ci_rtt.get('median'))} ms（{int(cb_rtt.get('count') or 0)} → {int(ci_rtt.get('count') or 0)} 个样本），"
        "因为本机出方向排队时延不体现在 SYN→SYN-ACK 抓包差值中；TCP 建连耗时以 diagnose 的 tcp_ms 为准。</p>"
        "</section>\n"
        '<section class="bottom-grid" aria-label="实验 A 与受控场景">'
        f"{protocol_card}"
        '<article class="card">'
        "<h2>实验 A / B / D · 场景结论</h2>"
        f'<p class="sub">诊断由 python -m netlens diagnose 在 client 容器内执行；证据来自 PCAP 报告</p>'
        f'<div class="scenario-list">{scenario_html}</div>'
        "</article>"
        "</section>\n"
        '<section class="card table-card" aria-label="数据表">'
        "<h2>数据表</h2>"
        '<p class="sub">图表的可访问表格视图；数值均来自同一份实际运行快照</p>'
        '<div class="table-wrap"><table>'
        "<thead><tr>"
        '<th scope="col">场景 / 阶段</th><th scope="col" class="num">探测成功</th><th scope="col" class="num">探测失败</th>'
        '<th scope="col">PCAP</th><th scope="col">关键证据（分子 / 分母）</th><th scope="col">中位耗时</th><th scope="col" class="num">实际耗时</th>'
        "</tr></thead>"
        f"<tbody>{table_html}</tbody></table></div>"
        '<p class="footnote">C 受损阶段 7 次 tcp_timeout 的 SYN 在到达 tcpdump 抓包点之前已被 netem 丢弃，'
        "因此 PCAP 可见握手为 5/5（4 次成功 + 1 次随后 HTTP 超时）。抓包点无法观测被本机 netem 丢弃的出方向包。</p>"
        "</section>\n"
        '<footer class="footer">'
        f'<p>数据：{run_label} · 隔离实验网络 172.28.0.0/24 · 驱动阶段 {_fmt(float(timing.get("driver_phase_seconds") or 0), 0)} s'
        f'（{timing.get("driver_phase_ms", "—")} ms）· {html.escape(str(env.get("tcpdump") or "tcpdump"))} · {html.escape(str(env.get("tc") or "tc"))}'
        "<br>生成：scripts/generate_dashboard.py ← dashboard/data/snapshot.json（由 reports/exp 实际运行摘要提取）</p>"
        f'<p class="right">限制：netem 丢包具有随机性，本页只对应一次完整运行；抓包点 RTT 为估算值；'
        "完整口径与原始报告见 docs/experiments.md 与 reports/exp/reports/。"
        f"<br>{notes_html}</p>"
        "</footer>\n"
        "</main>\n</body>\n</html>\n"
    )


def take_screenshot(
    html_path: Path, png_path: Path, width: int = DEFAULT_WIDTH, height: int = DEFAULT_HEIGHT
) -> tuple[bool, str]:
    """使用 Firefox headless 生成 PNG；任何失败都只返回状态，不抛异常。"""

    firefox = shutil.which("firefox")
    if not firefox:
        return False, "未找到 firefox；仅更新 HTML（保留已有 PNG 或请手动截图）"
    png_path.parent.mkdir(parents=True, exist_ok=True)
    if png_path.exists():
        png_path.unlink()
    reports_dir = ROOT / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".firefox-dashboard-", dir=reports_dir) as tmp:
        profile = Path(tmp) / "profile"
        profile.mkdir()
        command = [
            firefox,
            "--headless",
            "--no-remote",
            "--profile",
            str(profile),
            f"--window-size={width},{height}",
            f"--screenshot={png_path.resolve()}",
            html_path.resolve().as_uri(),
        ]
        try:
            completed = subprocess.run(command, capture_output=True, text=True, timeout=120, check=False)
        except subprocess.TimeoutExpired:
            return False, "Firefox headless 截图超时（>120s）"
        if png_path.is_file() and png_path.stat().st_size > 0:
            with png_path.open("rb") as handle:
                signature = handle.read(8)
            if signature == b"\x89PNG\r\n\x1a\n":
                return True, f"已生成 {width}×{height} PNG 截图（Firefox 退出码 {completed.returncode}）"
        detail = (completed.stderr or completed.stdout or "").strip().splitlines()
        return False, f"Firefox 未生成有效 PNG（退出码 {completed.returncode}）：{detail[-1][:160] if detail else '无输出'}"


def generate_dashboard(
    snapshot_path: Path = DEFAULT_DATA,
    html_path: Path = DEFAULT_HTML,
    png_path: Path | None = DEFAULT_PNG,
    *,
    screenshot: bool = True,
    width: int = DEFAULT_WIDTH,
    height: int = DEFAULT_HEIGHT,
) -> dict[str, Any]:
    snapshot = json.loads(Path(snapshot_path).read_text(encoding="utf-8"))
    if snapshot.get("schema") != "netlens.snapshot.v1":
        raise SystemExit(f"不支持的数据快照 schema: {snapshot.get('schema')!r}")
    rendered = render_dashboard_html(snapshot)
    html_path = Path(html_path)
    html_path.parent.mkdir(parents=True, exist_ok=True)
    html_path.write_text(rendered, encoding="utf-8")
    result: dict[str, Any] = {"html": str(html_path), "png": None, "screenshot": None}
    if screenshot and png_path is not None:
        ok, message = take_screenshot(html_path, Path(png_path), width, height)
        result["png"] = str(png_path)
        result["screenshot"] = {"ok": ok, "message": message}
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="生成 NetLens 静态仪表盘与截图")
    parser.add_argument("--data", default=str(DEFAULT_DATA), help="snapshot JSON 路径")
    parser.add_argument("--html", default=str(DEFAULT_HTML), help="HTML 输出路径")
    parser.add_argument("--png", default=str(DEFAULT_PNG), help="PNG 截图输出路径")
    parser.add_argument("--no-screenshot", action="store_true", help="只生成 HTML，不调用 Firefox 截图")
    parser.add_argument("--width", type=int, default=DEFAULT_WIDTH)
    parser.add_argument("--height", type=int, default=DEFAULT_HEIGHT)
    args = parser.parse_args()
    result = generate_dashboard(
        Path(args.data),
        Path(args.html),
        Path(args.png),
        screenshot=not args.no_screenshot,
        width=args.width,
        height=args.height,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    if result["screenshot"] and not result["screenshot"]["ok"]:
        print(f"提示: {result['screenshot']['message']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
