"""报告测试：Markdown/CSV 产物、统计一致性、空输入、隐私与探测结果。"""

from __future__ import annotations

import json

import pandas as pd
import pytest

from netlens.packet_parser import parse_pcap
from netlens.report import ReportError, generate_report, load_probes
from tests.fixtures import synthetic as syn


def _rich_pcap(tmp_path):
    packets = [
        syn.dns_packet(qr=0, qname="web.netlens.lab", dns_id=1, ts=0.0),
        syn.dns_packet(qr=1, qname="web.netlens.lab", dns_id=1, answer_ip=syn.SERVER_IP, ts=0.01, ip_id=2),
        syn.dns_packet(qr=0, qname="missing.netlens.lab", dns_id=2, ts=0.02, ip_id=3),
        syn.dns_packet(qr=1, qname="missing.netlens.lab", dns_id=2, rcode=3, ts=0.03, ip_id=4),
    ]
    first = syn.shift_packets(
        syn.http_exchange_packets(
            sport=40000,
            path="/search",
            status=200,
            req_payload=syn.http_get_payload("/search?token=" + syn.SYNTHETIC_QUERY_SECRET),
            resp_body=b"payload " + syn.SYNTHETIC_BODY_SECRET.encode(),
            extra_headers=f"Set-Cookie: sid={syn.SYNTHETIC_COOKIE_SECRET}\r\n",
            ip_id_base=10,
        ),
        0.1,
    )
    second = syn.shift_packets(
        syn.http_exchange_packets(sport=40001, path="/missing", status=404, ip_id_base=20), 0.3
    )
    packets += first + second
    packets += [
        syn.tcp_packet(sport=40002, seq=9000, flags="S", ts=0.6, ip_id=30),
        syn.tcp_packet(
            src_ip=syn.SERVER_IP, dst_ip=syn.CLIENT_IP, sport=80, dport=40002,
            seq=0, ack=9001, flags="RA", ts=0.601, ip_id=31,
        ),
        # 与第一个 HTTP 请求相同 seq 的同向重复包 -> 疑似重传（不解析为新 HTTP 请求）
        syn.tcp_packet(
            sport=40000,
            seq=1001,
            ack=5001,
            flags="PA",
            payload=b"retransmitted-segment-placeholder",
            ts=0.7,
            ip_id=32,
        ),
        syn.unknown_ether_packet(ts=0.8),
    ]
    return syn.write_pcap(tmp_path / "rich.pcap", packets)


def test_report_generates_consistent_markdown_and_csv(tmp_path):
    pcap = _rich_pcap(tmp_path)
    output_dir = tmp_path / "reports"
    artifacts = generate_report(pcap, output_dir, top_n=5, title="合成测试")
    markdown = artifacts.report_path.read_text(encoding="utf-8")

    parsed = parse_pcap(pcap)
    total = parsed.packet_count
    assert total == 4 + 5 + 5 + 2 + 1 + 1
    assert artifacts.report_path.exists()
    assert artifacts.report_path.suffix == ".md"
    assert "protocols" in artifacts.csv_paths
    assert "evidence" in artifacts.csv_paths
    assert "summary" in artifacts.csv_paths
    assert "tcp_handshakes" in artifacts.csv_paths

    protocols = pd.read_csv(artifacts.csv_paths["protocols"])
    assert int(protocols["packets"].sum()) == total
    assert int(artifacts.summary["packet_count"]) == total
    assert artifacts.summary["parsed_count"] + artifacts.summary["unknown_count"] == total
    assert artifacts.summary["unknown_count"] == 1
    assert artifacts.summary["dns_queries"] == 2
    assert artifacts.summary["dns_responses"] == 2
    assert artifacts.summary["dns_nonzero_rcode_responses"] == 1
    assert artifacts.summary["tcp_handshakes_completed"] == 2
    assert artifacts.summary["tcp_connections_refused"] == 1
    assert artifacts.summary["tcp_retransmissions"] >= 1
    assert artifacts.summary["http_requests"] == 2
    assert artifacts.summary["http_responses"] == 2
    assert artifacts.summary["http_error_responses"] == 1

    assert "合成测试" in markdown
    assert f"总包数 {total} = 已解析 {parsed.parsed_count} + 未解析 1" in markdown
    assert "| 数据包总数 |" in markdown and f"| 数据包总数 | {total} |" in markdown
    assert "## 2. 协议分布" in markdown
    assert "## 5. TCP 统计" in markdown
    assert "## 7. 诊断证据" in markdown
    assert "抓包点" in markdown
    # 排名受 Top N 限制
    flows = pd.read_csv(artifacts.csv_paths["top_flows"])
    assert len(flows) <= 5
    # 协议分布 CSV 含分子/分母一致的占比
    for row in protocols.itertuples():
        assert row.packet_share == pytest.approx(row.packets / total, abs=1e-6)

    evidence = pd.read_csv(artifacts.csv_paths["evidence"])
    assert {"numerator", "denominator", "ratio", "method"} <= set(evidence.columns)
    refused = evidence[evidence["key"] == "tcp_refused"].iloc[0]
    assert int(refused["numerator"]) == 1
    assert int(refused["denominator"]) == 3
    nonzero = evidence[evidence["key"] == "dns_nonzero_rcode"].iloc[0]
    assert int(nonzero["numerator"]) == 1 and int(nonzero["denominator"]) == 2
    assert "1/3" in markdown

    # 不含路径与合成敏感数据
    all_csv_text = "\n".join(path.read_text(encoding="utf-8") for path in artifacts.csv_paths.values())
    for text in (markdown, all_csv_text):
        assert str(tmp_path) not in text
        for secret in (
            syn.SYNTHETIC_QUERY_SECRET,
            syn.SYNTHETIC_COOKIE_SECRET,
            syn.SYNTHETIC_AUTH_SECRET,
            syn.SYNTHETIC_BODY_SECRET,
            "Set-Cookie",
            "Bearer",
        ):
            assert secret not in text


def test_report_accepts_parse_json_and_matches_pcap(tmp_path):
    pcap = _rich_pcap(tmp_path)
    parsed = parse_pcap(pcap)
    json_path = tmp_path / "parsed.json"
    json_path.write_text(json.dumps(parsed.to_dict(), ensure_ascii=False), encoding="utf-8")

    from_pcap = generate_report(pcap, tmp_path / "r1")
    from_json = generate_report(json_path, tmp_path / "r2")

    assert from_pcap.summary["packet_count"] == from_json.summary["packet_count"]
    assert from_pcap.summary["tcp_retransmissions"] == from_json.summary["tcp_retransmissions"]
    assert from_pcap.summary["http_requests"] == from_json.summary["http_requests"]
    assert from_json.report_path.read_text(encoding="utf-8").count("## 7. 诊断证据") == 1


def test_report_on_empty_pcap(tmp_path):
    pcap = syn.write_empty_pcap(tmp_path / "empty.pcap")
    artifacts = generate_report(pcap, tmp_path / "reports")
    markdown = artifacts.report_path.read_text(encoding="utf-8")

    assert artifacts.summary["packet_count"] == 0
    assert artifacts.summary["unknown_count"] == 0
    assert "输入中没有任何数据包" in markdown
    protocols = pd.read_csv(artifacts.csv_paths["protocols"])
    assert protocols.empty
    assert list(protocols.columns) == ["protocol", "packets", "packet_share", "bytes", "byte_share"]
    evidence = pd.read_csv(artifacts.csv_paths["evidence"])
    assert (evidence["numerator"] == 0).all()
    assert (evidence["denominator"] == 0).all()


def test_report_includes_probe_results_and_csv(tmp_path):
    pcap = _rich_pcap(tmp_path)
    probes = [
        {
            "seq": 1, "protocol": "http", "host": "127.0.0.1", "port": 8080, "category": "success",
            "ok": True, "http_status": 200, "dns_ms": 0.1, "tcp_ms": 0.2, "first_byte_ms": 0.5, "total_ms": 0.9,
        },
        {
            "seq": 2, "protocol": "tcp", "host": "127.0.0.1", "port": 1, "category": "tcp_refused",
            "ok": False, "error_type": "ConnectionRefusedError", "error_message": "refused",
            "dns_ms": 0.1, "total_ms": 0.3,
        },
        {
            "seq": 3, "protocol": "dns", "host": "missing.netlens.lab", "port": 80,
            "category": "dns_failure", "ok": False, "error_type": "gaierror", "total_ms": 1.0,
        },
    ]
    probe_file = tmp_path / "probes.json"
    probe_file.write_text(
        json.dumps({"tool": "netlens", "command": "diagnose", "results": probes}, ensure_ascii=False),
        encoding="utf-8",
    )
    assert len(load_probes(probe_file)) == 3

    artifacts = generate_report(pcap, tmp_path / "reports", probes_path=probe_file)
    markdown = artifacts.report_path.read_text(encoding="utf-8")

    assert "## 8. 受控探测结果" in markdown
    assert "tcp_refused" in markdown and "dns_failure" in markdown
    assert artifacts.summary["probes"]["total"] == 3
    assert artifacts.summary["probes"]["success"] == 1
    assert artifacts.summary["probes"]["failed"] == 2
    assert "probes" in artifacts.csv_paths
    probe_csv = pd.read_csv(artifacts.csv_paths["probes"])
    assert len(probe_csv) == 3
    assert set(probe_csv["category"]) == {"success", "tcp_refused", "dns_failure"}


def test_report_rejects_invalid_inputs(tmp_path):
    with pytest.raises(ReportError, match="不存在"):
        generate_report(tmp_path / "missing.pcap", tmp_path / "out")
    txt = tmp_path / "notes.txt"
    txt.write_text("hello", encoding="utf-8")
    with pytest.raises(ReportError, match="不支持"):
        generate_report(txt, tmp_path / "out")
    bad_json = tmp_path / "bad.json"
    bad_json.write_text('{"records": "not-a-list"}', encoding="utf-8")
    with pytest.raises(ReportError):
        generate_report(bad_json, tmp_path / "out")
    bad_pcap = tmp_path / "bad.pcap"
    bad_pcap.write_bytes(b"not a pcap file" * 4)
    with pytest.raises(ReportError, match="无法解析"):
        generate_report(bad_pcap, tmp_path / "out")
    with pytest.raises(ReportError):
        generate_report(tmp_path / "x.pcap", tmp_path / "out", top_n=0)
