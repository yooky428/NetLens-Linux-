"""展示物测试：snapshot、静态 dashboard、PNG 截图、示例日报与 README 链接。"""

from __future__ import annotations

import importlib.util
import json
import struct
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).resolve().parents[1]


def _load_script(name: str) -> ModuleType:
    path = ROOT / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"netlens_script_{name}", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _snapshot() -> dict:
    return json.loads((ROOT / "dashboard" / "data" / "snapshot.json").read_text(encoding="utf-8"))


def test_snapshot_contains_actual_experiment_metrics():
    snapshot = _snapshot()

    assert snapshot["schema"] == "netlens.snapshot.v1"
    assert snapshot["run_date"] == "2026-12-25"
    assert snapshot["timing"]["driver_phase_ms"] == 27098
    assert snapshot["timing"]["mode_duration_s"] == {
        "A": 1.487,
        "B1": 1.369,
        "B2": 7.392,
        "C": 13.043,
        "D": 1.285,
    }
    assert snapshot["experiment_c_meta"]["netem_applied"] is True
    assert snapshot["experiment_c_meta"]["netem_removed"] is True
    params = snapshot["experiment_c_meta"]["parameters"]
    assert params["delay"] == "100ms" and params["jitter"] == "10ms" and params["loss"] == "35%"
    assert params["attempts"] == 12 and params["timeout_s"] == 1.0

    captures = snapshot["captures"]
    a = captures["exp_a_normal"]
    assert a["metrics"]["packet_count"] == 46
    assert a["metrics"]["tcp_packets"] == 34
    assert a["metrics"]["dns_valid_packets"] == 12
    assert a["metrics"]["unknown_count"] == 0
    assert a["metrics"]["tcp_handshakes_completed"] == 3
    assert a["metrics"]["http_responses"] == 3
    assert a["metrics"]["tcp_retransmissions"] == 0
    assert a["metrics"]["tcp_rtt_ms"]["median"] == 0.033
    assert a["probe_summary"]["success"] == 3

    b1 = captures["exp_b_refused_port"]
    assert b1["metrics"]["tcp_connections_refused"] == 3
    assert b1["metrics"]["evidence"]["tcp_refused"] == {"numerator": 3, "denominator": 3}
    assert b1["metrics"]["evidence"]["tcp_rst"] == {"numerator": 3, "denominator": 6}
    assert b1["probe_summary"]["categories"] == {"tcp_refused": 3}

    b2 = captures["exp_b_service_down"]
    assert b2["metrics"]["evidence"]["tcp_syn_unanswered"] == {"numerator": 3, "denominator": 3}
    assert b2["metrics"]["evidence"]["tcp_retransmissions"] == {"numerator": 3, "denominator": 6}
    assert b2["probe_summary"]["categories"] == {"tcp_timeout": 3}

    cb = captures["exp_c_baseline"]
    ci = captures["exp_c_netem"]
    assert cb["probe_summary"]["success"] == 12 and cb["probe_summary"]["failed"] == 0
    assert cb["metrics"]["tcp_retransmissions"] == 0
    assert cb["metrics"]["tcp_retransmission_eligible"] == 72
    assert cb["metrics"]["tcp_rtt_ms"]["median"] == 0.019
    assert ci["probe_summary"]["success"] == 4 and ci["probe_summary"]["failed"] == 8
    assert ci["probe_summary"]["categories"] == {
        "http_timeout": 1,
        "success": 4,
        "tcp_timeout": 7,
    }
    assert ci["metrics"]["tcp_retransmissions"] == 3
    assert ci["metrics"]["tcp_retransmission_eligible"] == 32
    assert ci["metrics"]["tcp_rst_packets"] == 2
    assert ci["metrics"]["tcp_rtt_ms"]["median"] == 0.055
    assert ci["probe_summary"]["timing_ms"]["tcp_ms"]["median"] == 98.098
    assert ci["probe_summary"]["timing_ms"]["first_byte_ms"]["median"] == 253.212
    assert ci["probe_summary"]["timing_ms"]["total_ms"]["median"] == 1001.416

    d = captures["exp_d_dns"]
    assert d["metrics"]["dns_queries"] == 4 and d["metrics"]["dns_responses"] == 4
    assert d["metrics"]["evidence"]["dns_nonzero_rcode"] == {"numerator": 2, "denominator": 4}
    assert d["probe_summary"]["categories"] == {"dns_failure": 1, "success": 1}


def test_dashboard_html_matches_generator_and_is_self_contained():
    generator = _load_script("generate_dashboard")
    snapshot = _snapshot()

    committed_html = (ROOT / "dashboard" / "index.html").read_text(encoding="utf-8")
    assert committed_html == generator.render_dashboard_html(snapshot)

    html = committed_html
    assert html.startswith("<!doctype html>")
    assert '<html lang="zh-CN">' in html
    for marker in (
        "隔离网络实验仪表盘",
        "受损阶段探测失败",
        "98.098 ms",
        "253.212 ms",
        "1001.416 ms",
        "TCP 34",
        "DNS 12",
        "数据表",
        "实验 A / B / D · 场景结论",
        "aria-label",
        "tcp_timeout",
    ):
        assert marker in html
    # 静态离线页面：不引用外部资源，不包含脚本/网络请求
    for forbidden in ('src="http', "src='http", 'href="http', "href='http", "@import", "<script", "fetch(", "XMLHttpRequest"):
        assert forbidden not in html
    # 语义状态配符号 + 文字，不依赖颜色单独传达
    assert "✓ 成功" in html or "✓</i>成功" in html
    assert "TCP 超时" in html and "HTTP 超时" in html
    # 图表与原始数据表同时存在（对比度 WARN 的 relief 要求）
    assert "<table>" in html and 'scope="col"' in html and "探测成功" in html


def test_dashboard_png_is_real_and_expected_size():
    png = ROOT / "docs" / "images" / "dashboard.png"
    data = png.read_bytes()

    assert data[:8] == b"\x89PNG\r\n\x1a\n"
    width, height = struct.unpack(">II", data[16:24])
    assert (width, height) == (1440, 1980)
    assert len(data) > 20_000


def test_daily_report_matches_generator_and_required_sections():
    generator = _load_script("generate_daily_report")
    snapshot = _snapshot()

    committed = (ROOT / "docs" / "sample_daily_report.md").read_text(encoding="utf-8")
    assert committed == generator.render_daily_report(snapshot)

    for marker in (
        "# NetLens 网络观测日报（示例）",
        "## 一、今日结论",
        "## 二、关键指标",
        "## 三、异常与诊断证据",
        "## 四、分场景说明",
        "## 六、口径与限制",
        "## 七、复现命令",
        "8/12",
        "3/3",
        "3/6",
        "3/32",
        "2/4",
        "98.098 ms",
        "1001.416 ms",
        "示例，非生产监控",
    ):
        assert marker in committed
    local_path_marker = "/" + "home/"
    for secret in ("SYNTHETIC_", "SECRET", local_path_marker, "Coo" + "kie: ", "Authori" + "zation: "):
        assert secret not in committed
    # 不写未经测量的结论性措辞
    assert ("准确率" + " 100%") not in committed
    assert ("性能提升" + " 100%") not in committed


def test_dashboard_generator_can_write_to_tmp_without_screenshot(tmp_path):
    generator = _load_script("generate_dashboard")
    result = generator.generate_dashboard(
        ROOT / "dashboard" / "data" / "snapshot.json",
        tmp_path / "index.html",
        tmp_path / "dashboard.png",
        screenshot=False,
    )

    assert Path(result["html"]).is_file()
    assert result["screenshot"] is None
    assert not (tmp_path / "dashboard.png").exists()


def test_readme_references_repository_deliverables():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")

    for marker in (
        "## 架构图",
        "```mermaid",
        "docs/images/dashboard.png",
        "docs/data_dictionary.md",
        "docs/sample_daily_report.md",
        "dashboard/index.html",
        "scripts/generate_dashboard.py",
        "scripts/generate_daily_report.py",
    ):
        assert marker in readme
    assert (ROOT / "docs" / "images" / "dashboard.png").is_file()
    assert (ROOT / "docs" / "data_dictionary.md").is_file()
    assert (ROOT / "docs" / "sample_daily_report.md").is_file()
