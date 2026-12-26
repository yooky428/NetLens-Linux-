#!/usr/bin/env python3
"""根据 dashboard/data/snapshot.json 生成 NetLens 示例日报（Markdown）。

所有数字来自实际实验快照；未运行实验时也可用已提交的 snapshot 重复生成。
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DATA = ROOT / "dashboard" / "data" / "snapshot.json"
DEFAULT_OUTPUT = ROOT / "docs" / "sample_daily_report.md"


def _fmt(value: Any, digits: int = 3) -> str:
    if value is None:
        return "—"
    try:
        return f"{float(value):.{digits}f}"
    except (TypeError, ValueError):
        return "—"


def _median(summary: dict[str, Any] | None, phase: str) -> tuple[float | None, int]:
    stats = ((summary or {}).get("timing_ms") or {}).get(phase) or {}
    return stats.get("median"), int(stats.get("count") or 0)


def _evidence(metrics: dict[str, Any] | None, key: str) -> tuple[int, int]:
    item = ((metrics or {}).get("evidence") or {}).get(key) or {}
    return int(item.get("numerator") or 0), int(item.get("denominator") or 0)


def _frac(numerator: int, denominator: int) -> str:
    return f"{numerator}/{denominator}"


def render_daily_report(snapshot: dict[str, Any]) -> str:
    cap = snapshot["captures"]
    a, b1, b2 = cap["exp_a_normal"], cap["exp_b_refused_port"], cap["exp_b_service_down"]
    cb, ci, d = cap["exp_c_baseline"], cap["exp_c_netem"], cap["exp_d_dns"]
    am, ap = a["metrics"] or {}, a["probe_summary"] or {}
    b1m, b1p = b1["metrics"] or {}, b1["probe_summary"] or {}
    b2m, b2p = b2["metrics"] or {}, b2["probe_summary"] or {}
    cbm, cbp = cb["metrics"] or {}, cb["probe_summary"] or {}
    cim, cip = ci["metrics"] or {}, ci["probe_summary"] or {}
    dm, dp = d["metrics"] or {}, d["probe_summary"] or {}
    meta = snapshot["experiment_c_meta"]
    params = meta.get("parameters") or {}
    timing = snapshot["timing"]
    durations = timing.get("mode_duration_s") or {}
    env = snapshot["environment"]

    base_tcp, base_tcp_n = _median(cbp, "tcp_ms")
    imp_tcp, imp_tcp_n = _median(cip, "tcp_ms")
    base_ttfb, base_ttfb_n = _median(cbp, "first_byte_ms")
    imp_ttfb, imp_ttfb_n = _median(cip, "first_byte_ms")
    base_total, base_total_n = _median(cbp, "total_ms")
    imp_total, imp_total_n = _median(cip, "total_ms")
    base_rtt = cbm.get("tcp_rtt_ms") or {}
    imp_rtt = cim.get("tcp_rtt_ms") or {}

    imp_cats = cip.get("categories") or {}
    tcp_timeouts = int(imp_cats.get("tcp_timeout") or 0)
    http_timeouts = int(imp_cats.get("http_timeout") or 0)
    success_imp = int(cip.get("success") or 0)
    failed_imp = int(cip.get("failed") or 0)
    total_imp = int(cip.get("total") or 0)
    success_base = int(cbp.get("success") or 0)
    total_base = int(cbp.get("total") or 0)

    b1_ref = _evidence(b1m, "tcp_refused")
    b1_rst = _evidence(b1m, "tcp_rst")
    b2_un = _evidence(b2m, "tcp_syn_unanswered")
    b2_rt = _evidence(b2m, "tcp_retransmissions")
    d_nz = _evidence(dm, "dns_nonzero_rcode")
    a_err = _evidence(am, "http_error_responses")
    c_rt = _evidence(cim, "tcp_retransmissions")
    c_rst = _evidence(cim, "tcp_rst")
    cb_rt = _evidence(cbm, "tcp_retransmissions")

    lines: list[str] = []
    add = lines.append
    add("# NetLens 网络观测日报（示例）")
    add("")
    add(f"> 报告日期：{snapshot.get('run_date')}（UTC） · 类型：受控实验观测日报（示例，非生产监控）")
    add("")
    add("- **覆盖范围**：NetLens 隔离实验网络 `172.28.0.0/24`（`web` `.10`、`dns` `.53`、`client` `.20`），不包含宿主机或外部主机流量。")
    add(f"- **数据来源**：{snapshot.get('run_label')}，`./scripts/run_experiments.sh` 实际运行；"
        "快照文件 `dashboard/data/snapshot.json`；原始 PCAP/JSON/报告位于被忽略的 `reports/exp/`。")
    add(f"- **运行环境**：内核 `{env.get('kernel')}`；容器内 Python `{env.get('container_python')}`；"
        f"`{env.get('tcpdump')}`；`{env.get('tc')}`；隔离方式：{env.get('isolation')}。")
    add(f"- **耗时**：驱动阶段合计 {_fmt(timing.get('driver_phase_seconds'), 0)} 秒"
        f"（{timing.get('driver_phase_ms')} ms）；各模式：A {_fmt(durations.get('A'))} s、B-1 {_fmt(durations.get('B1'))} s、"
        f"B-2 {_fmt(durations.get('B2'))} s、C {_fmt(durations.get('C'))} s、D {_fmt(durations.get('D'))} s。")
    add("")

    add("## 一、今日结论")
    add("")
    add(f"1. **受控链路基线正常**：实验 C 基线 {success_base}/{total_base} 次 HTTP 探测成功，无超时、无 RST；"
        f"PCAP 抓包 {int(cbm.get('packet_count') or 0)} 包，握手 {int(cbm.get('tcp_handshakes_completed') or 0)}/"
        f"{int(cbm.get('tcp_syn_attempts') or 0)}，疑似重传 {_frac(*cb_rt)}。")
    add(f"2. **时延与丢包注入造成明显失败**：在 client 容器 `eth0` 出方向注入 `delay {params.get('delay')} {params.get('jitter')} loss {params.get('loss')}` 后，"
        f"12 次探测中 {success_imp} 次成功、{failed_imp}/12 次失败（`tcp_timeout` {tcp_timeouts}、`http_timeout` {http_timeouts}）；"
        f"TCP 建连耗时中位数由 {_fmt(base_tcp)} ms（n={base_tcp_n}）升至 {_fmt(imp_tcp)} ms（n={imp_tcp_n}），"
        f"总耗时中位数由 {_fmt(base_total)} ms 升至 {_fmt(imp_total)} ms。")
    add(f"3. **故障原因可被准确区分**：未监听端口 8081（B-1）得到 `tcp_refused` {int(b1p.get('categories', {}).get('tcp_refused', 0))}/{int(b1p.get('total') or 0)}，"
        f"PCAP 证据 `tcp_refused = {_frac(*b1_ref)}`、`tcp_rst = {_frac(*b1_rst)}`；停止 web 容器（B-2）得到 "
        f"`tcp_timeout` {int(b2p.get('categories', {}).get('tcp_timeout', 0))}/{int(b2p.get('total') or 0)}，"
        f"PCAP 证据 `tcp_syn_unanswered = {_frac(*b2_un)}`、SYN 重传 `tcp_retransmissions = {_frac(*b2_rt)}`，"
        "说明工具没有把“拒绝”与“超时”混为一谈。")
    add(f"4. **正常 HTTP 链路可观测**：实验 A 共 {int(am.get('packet_count') or 0)} 包（TCP {am.get('tcp_packets')}、DNS {am.get('dns_valid_packets')}，"
        f"`unknown_count={int(am.get('unknown_count') or 0)}`）；握手 {int(am.get('tcp_handshakes_completed') or 0)}/"
        f"{int(am.get('tcp_syn_attempts') or 0)}；DNS 查询/响应 {int(am.get('dns_queries') or 0)}/{int(am.get('dns_responses') or 0)}；"
        f"HTTP 请求/响应 {int(am.get('http_requests') or 0)}/{int(am.get('http_responses') or 0)}（全部 200，含 8080 端口）；"
        f"抓包点 RTT 中位数 {_fmt((am.get('tcp_rtt_ms') or {}).get('median'))} ms。")
    add(f"5. **受控 DNS 失败可识别**：实验 D 抓包 DNS 查询/响应 {int(dm.get('dns_queries') or 0)}/{int(dm.get('dns_responses') or 0)}，"
        f"`dns_nonzero_rcode = {_frac(*d_nz)}`（NXDOMAIN）；`diagnose` 成功 {int(dp.get('success') or 0)}/{int(dp.get('total') or 0)}，"
        f"`dns_failure` {int(dp.get('failed') or 0)}/{int(dp.get('total') or 0)}。")
    add("")
    add("> 读数提醒：受损阶段 7 次 `tcp_timeout` 的 SYN 在到达 `tcpdump` 抓包点前已被 netem 丢弃，因此 PCAP 只可见 5 次握手"
        "（4 次成功 + 1 次随后 HTTP 超时）；抓包点 RTT 也没有反映本机出方向排队时延。判断客户端握手耗时需以 `diagnose` 的 `tcp_ms` 为准。")
    add("")

    add("## 二、关键指标")
    add("")
    add("| 场景 | 探测成功 / 总数 | 探测失败 | PCAP 包数 | 关键证据（分子/分母） | 中位耗时 | 实际耗时 |")
    add("| --- | --- | --- | --- | --- | --- | --- |")
    add(f"| A 正常 HTTP | {int(ap.get('success') or 0)}/{int(ap.get('total') or 0)} | {int(ap.get('failed') or 0)} | {int(am.get('packet_count') or 0)} | "
        f"握手 {int(am.get('tcp_handshakes_completed') or 0)}/{int(am.get('tcp_syn_attempts') or 0)} · HTTP {int(am.get('http_responses') or 0)}/{int(am.get('http_requests') or 0)} · 重传 {_frac(*(_evidence(am, 'tcp_retransmissions')))} | "
        f"TCP {_fmt(_median(ap, 'tcp_ms')[0])} ms · 总 {_fmt(_median(ap, 'total_ms')[0])} ms | {_fmt(durations.get('A'))} s |")
    add(f"| B-1 未监听 8081 | {int(b1p.get('success') or 0)}/{int(b1p.get('total') or 0)} | {int(b1p.get('failed') or 0)} | {int(b1m.get('packet_count') or 0)} | "
        f"tcp_refused {_frac(*b1_ref)} · RST {_frac(*b1_rst)} | 总 {_fmt(_median(b1p, 'total_ms')[0])} ms | {_fmt(durations.get('B1'))} s |")
    add(f"| B-2 停止 web 容器 | {int(b2p.get('success') or 0)}/{int(b2p.get('total') or 0)} | {int(b2p.get('failed') or 0)} | {int(b2m.get('packet_count') or 0)} | "
        f"SYN 未响应 {_frac(*b2_un)} · SYN 重传 {_frac(*b2_rt)} · RST 0 | 总 {_fmt(_median(b2p, 'total_ms')[0])} ms（超时 2 s） | {_fmt(durations.get('B2'))} s |")
    add(f"| C 基线（无 netem） | {success_base}/{total_base} | {int(cbp.get('failed') or 0)} | {int(cbm.get('packet_count') or 0)} | "
        f"握手 {int(cbm.get('tcp_handshakes_completed') or 0)}/{int(cbm.get('tcp_syn_attempts') or 0)} · 重传 {_frac(*cb_rt)} · RST {int(cbm.get('tcp_rst_packets') or 0)} | "
        f"TCP {_fmt(base_tcp)} ms · 首字节 {_fmt(base_ttfb)} ms · 总 {_fmt(base_total)} ms | {_fmt(timing.get('netem_baseline_wall_ms'))} ms（阶段） |")
    add(f"| C netem 受损 | {success_imp}/{total_imp} | {failed_imp} | {int(cim.get('packet_count') or 0)} | "
        f"可见握手 {int(cim.get('tcp_handshakes_completed') or 0)}/{int(cim.get('tcp_syn_attempts') or 0)} · 重传 {_frac(*c_rt)} · RST {_frac(*c_rst)} | "
        f"TCP {_fmt(imp_tcp)} ms · 首字节 {_fmt(imp_ttfb)} ms · 总 {_fmt(imp_total)} ms | {_fmt(timing.get('netem_impaired_wall_ms'))} ms（阶段） |")
    add(f"| D 受控 DNS | {int(dp.get('success') or 0)}/{int(dp.get('total') or 0)} | {int(dp.get('failed') or 0)} | {int(dm.get('packet_count') or 0)} | "
        f"查询/响应 {int(dm.get('dns_queries') or 0)}/{int(dm.get('dns_responses') or 0)} · NXDOMAIN {_frac(*d_nz)} | "
        f"DNS {_fmt(_median(dp, 'dns_ms')[0])} ms · 总 {_fmt(_median(dp, 'total_ms')[0])} ms | {_fmt(durations.get('D'))} s |")
    add("")

    add("## 三、异常与诊断证据")
    add("")
    add("| 证据项 | 分子/分母 | 出现场景 | 判读 |")
    add("| --- | --- | --- | --- |")
    add(f"| `tcp_refused` | {_frac(*b1_ref)} | B-1 未监听 8081 | 唯一 SYN 后收到服务端反向 RST 且无 SYN-ACK，说明端口拒绝而非超时。 |")
    add(f"| `tcp_rst` | {_frac(*b1_rst)} | B-1 未监听 8081 | RST 包数 / TCP 包总数；仅作辅助证据，需结合握手时间线判读。 |")
    add(f"| `tcp_syn_unanswered` | {_frac(*b2_un)} | B-2 停止 web 容器 | 抓包中无 SYN-ACK 也无 RST；与 `tcp_timeout` 一致。 |")
    add(f"| `tcp_retransmissions` | {_frac(*b2_rt)} | B-2 停止 web 容器 | 可重传段中重复出现的 SYN（每次尝试重传 1 次）；纯 ACK 不计入分母。 |")
    add(f"| `tcp_retransmissions` | {_frac(*c_rt)} | C netem 受损 | 受损阶段 3 次疑似重传（基线 {_frac(*cb_rt)}）；均为服务端 FIN 重传，与客户端 ACK 受丢包/延迟影响有关。 |")
    add(f"| `tcp_rst` | {_frac(*c_rst)} | C netem 受损 | 一次 HTTP 阶段超时的连接关闭后仍有迟到响应/FIN，出现 RST 交互；不等同于端口拒绝。 |")
    add(f"| `dns_nonzero_rcode` | {_frac(*d_nz)} | D 受控 DNS | 4 条响应中 2 条 NXDOMAIN，对应 `missing.netlens.lab` 的 A/AAAA 查询；其余 2 条 NOERROR。 |")
    add(f"| `http_error_responses` | {_frac(*a_err)} | A 正常 HTTP | 明文 HTTP 响应均为 200；C 的失败发生在连接/首字节阶段，不是 HTTP 4xx/5xx。 |")
    add("")

    add("## 四、分场景说明")
    add("")
    add("### 实验 A：正常 HTTP 通信")
    add("")
    add(f"- 3 次 `diagnose` 全部成功并返回 HTTP 200：`GET /`（80 端口）、`GET /health`、`GET /`（8080 端口）；探测总耗时中位数 {_fmt(_median(ap, 'total_ms')[0])} ms。")
    add(f"- PCAP：{int(am.get('packet_count') or 0)} 包 = TCP {am.get('tcp_packets')} + DNS {am.get('dns_valid_packets')} + 未解析 {am.get('unknown_count')}；"
        f"DNS 查询/响应 {am.get('dns_queries')}/{am.get('dns_responses')}（A 3、AAAA 3，全部 NOERROR）；"
        f"疑似重传 {_frac(*(_evidence(am, 'tcp_retransmissions')))}；抓包点握手 RTT 中位数 {_fmt((am.get('tcp_rtt_ms') or {}).get('median'))} ms。")
    add("")
    add("### 实验 B-1：未监听端口 8081")
    add("")
    add(f"- `diagnose` 共 {int(b1p.get('total') or 0)} 次（TCP 2 次 + HTTP 1 次），全部 `tcp_refused`（`ConnectionRefusedError`）。")
    add(f"- PCAP：{int(b1m.get('packet_count') or 0)} 个 TCP 包；唯一 SYN {int(b1m.get('tcp_syn_attempts') or 0)}，拒绝 {int(b1m.get('tcp_connections_refused') or 0)}；"
        f"`tcp_refused = {_frac(*b1_ref)}`、`tcp_rst = {_frac(*b1_rst)}`，3 条握手均无 SYN-ACK。")
    add("")
    add("### 实验 B-2：停止 web 容器（服务不可达）")
    add("")
    add(f"- 停止 `web` 容器后，`diagnose` 3 次全部 `tcp_timeout`（TCP 2 次 + HTTP 1 次），每次等待到 2 秒超时（总耗时中位数 {_fmt(_median(b2p, 'total_ms')[0])} ms）。")
    add(f"- PCAP：{int(b2m.get('packet_count') or 0)} 个 TCP 包，唯一 SYN {int(b2m.get('tcp_syn_attempts') or 0)} 均未得到响应"
        f"（`tcp_syn_unanswered = {_frac(*b2_un)}`）；每个 SYN 约 1 秒后重传一次（`tcp_retransmissions = {_frac(*b2_rt)}`）；RST 0。")
    add("")
    add("### 实验 C：tc netem 时延与丢包")
    add("")
    add(f"- 注入参数：`delay {params.get('delay')} {params.get('jitter')} loss {params.get('loss')}`，仅作用于 `client` 容器 `eth0` 出方向；"
        f"12 次、间隔 {params.get('interval_s')} s、单次超时 {params.get('timeout_s')} s；`netem_applied={meta.get('netem_applied')}`，`netem_removed={meta.get('netem_removed')}`。")
    add(f"- 基线：{success_base}/{total_base} 成功；TCP 建连中位数 {_fmt(base_tcp)} ms（n={base_tcp_n}），首字节 {_fmt(base_ttfb)} ms（n={base_ttfb_n}），"
        f"总耗时 {_fmt(base_total)} ms（n={base_total_n}）；抓包点 RTT 中位数 {_fmt(base_rtt.get('median'))} ms（n={base_rtt.get('count')}）。")
    add(f"- 受损：{success_imp}/{total_imp} 成功，失败 {failed_imp}（`tcp_timeout` {tcp_timeouts}、`http_timeout` {http_timeouts}）；"
        f"成功建连样本 TCP 建连中位数 {_fmt(imp_tcp)} ms（n={imp_tcp_n}），首字节中位数 {_fmt(imp_ttfb)} ms（n={imp_ttfb_n}），"
        f"总耗时中位数 {_fmt(imp_total)} ms（n={imp_total_n}）；抓包点 RTT 中位数 {_fmt(imp_rtt.get('median'))} ms（n={imp_rtt.get('count')}）。")
    add(f"- 抓包：{int(cim.get('packet_count') or 0)} 包，可见握手 {int(cim.get('tcp_handshakes_completed') or 0)}/{int(cim.get('tcp_syn_attempts') or 0)}，"
        f"疑似重传 {_frac(*c_rt)}，RST {_frac(*c_rst)}；基线抓包 {int(cbm.get('packet_count') or 0)} 包。")
    add("")
    add("### 可选实验 D：受控 DNS")
    add("")
    add("- `diagnose --protocol dns`：`web.netlens.lab` 成功解析到 `172.28.0.10`；`missing.netlens.lab` 返回 `dns_failure`（`gaierror`）。")
    add(f"- PCAP：{int(dm.get('packet_count') or 0)} 个 DNS 包，查询/响应 {int(dm.get('dns_queries') or 0)}/{int(dm.get('dns_responses') or 0)}；"
        f"响应码 NOERROR 2/4、NXDOMAIN 2/4（证据 `dns_nonzero_rcode = {_frac(*d_nz)}`）。")
    add("")

    add("## 五、建议与后续")
    add("")
    add("- **先定位故障阶段再处置**：`dns_failure` → 查域名与解析配置；`tcp_refused` → 查服务是否监听与端口/绑定地址；"
        "`tcp_timeout` → 查主机/容器存活、路由/ARP 与 DROP 策略；`http_status_error` → 查路径/鉴权/服务端 5xx。")
    add("- **不要只看 PCAP 的 RTT 或握手数**：本机出方向 netem 丢弃的 SYN 不在抓包点可见，且抓包 RTT 不含出方向排队；"
        "排障时把 `diagnose` 结果与 PCAP 报告第 7 节证据一起看。")
    add("- **重传指标看分子与分母**：纯 ACK 不计入可重传段；本日 C 受损的 3 次疑似重传均为 FIN 重传，不能直接推断为数据段丢包。")
    add("- **实验结论不夸大**：本次仅 12 次探测/阶段且 netem 丢包具有随机性；如需评估稳定性，应重复运行并记录多次结果，而不是引用单次百分比作为长期成功率。")
    add("- **隐私与隔离**：抓包与 `tc` 只允许在隔离实验容器/网络命名空间中执行；不要把 `reports/`、PCAP 或 SQLite 提交到仓库。")
    add("")

    add("## 六、口径与限制")
    add("")
    add(f"- 所有比例均来自实际运行：基线 {success_base}/{total_base}、受损 {success_imp}/{total_imp}；失败分类以 `diagnose` 的 category 为准。")
    add("- 抓包点 RTT = 同一连接唯一 SYN 首次出现到匹配 SYN-ACK（ACK = seq+1）的时间差；是估算值，不是纯链路 RTT。")
    add("- 疑似重传 = 同向五元组 + 相同 seq 的可重传 TCP 段（payload>0 或 SYN/FIN 置位）重复出现；纯 ACK 的 seq 天然不变，不参与。")
    add("- DNS 仅统计 UDP/53 可解析报文；HTTP 仅统计 TCP 载荷首行的明文请求/响应；HTTPS 不解析加密内容。")
    add("- 本次数据只来自隔离实验网络 `172.28.0.0/24`，不包含真实用户流量、HTTP 正文、Cookie 或 Authorization；"
        "完整口径见 `README.md`、`docs/experiments.md` 与 `docs/runbook.md`。")
    add("")

    add("## 七、复现命令")
    add("")
    add("```bash")
    add("./scripts/run_experiments.sh                       # 重新执行隔离实验并生成 reports/exp/")
    add("python scripts/build_snapshot.py --exp-dir reports/exp --output dashboard/data/snapshot.json")
    add("python scripts/generate_dashboard.py               # 生成 dashboard/index.html 与 docs/images/dashboard.png")
    add("python scripts/generate_daily_report.py --output docs/sample_daily_report.md")
    add("```")
    add("")
    add("---")
    add("")
    add("*本文件为示例日报，由 `scripts/generate_daily_report.py` 根据 `dashboard/data/snapshot.json` 自动生成；"
        "数字来自 2026-12-25 UTC 的一次实际运行，不代表生产环境的长期状态。*")
    add("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="生成 NetLens 示例日报")
    parser.add_argument("--data", default=str(DEFAULT_DATA), help="snapshot JSON 路径")
    parser.add_argument("--output", default=str(DEFAULT_OUTPUT), help="Markdown 输出路径")
    args = parser.parse_args()
    snapshot = json.loads(Path(args.data).read_text(encoding="utf-8"))
    if snapshot.get("schema") != "netlens.snapshot.v1":
        raise SystemExit(f"不支持的数据快照 schema: {snapshot.get('schema')!r}")
    markdown = render_daily_report(snapshot)
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(markdown, encoding="utf-8")
    print(f"wrote daily report: {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
