"""指标统计测试：协议分布、TCP 重传/握手/RTT、DNS、HTTP 与诊断证据。"""

from __future__ import annotations

import json

import pytest

from netlens.metrics import build_metrics
from netlens.packet_parser import parse_pcap
from tests.fixtures import synthetic as syn


def _metrics_from_packets(tmp_path, name: str, packets, top_n: int = 10):
    pcap = syn.write_pcap(tmp_path / name, packets)
    result = parse_pcap(pcap)
    return build_metrics(result.records, source_meta=result.to_dict(include_records=False), top_n=top_n)


def _evidence_map(bundle):
    return {item["key"]: item for item in bundle.evidence}


def test_protocol_counts_sum_to_input_packets(tmp_path):
    packets = [
        syn.dns_packet(qr=0, qname="web.netlens.lab", dns_id=1, ts=0.0),
        syn.dns_packet(qr=1, qname="web.netlens.lab", dns_id=1, rcode=3, ts=0.01, ip_id=2),
    ]
    packets += syn.shift_packets(syn.http_exchange_packets(sport=40000, ip_id_base=10), 0.1)
    packets.append(syn.icmp_packet(icmp_type=8, ts=0.3, ip_id=30))
    packets.append(syn.unknown_ether_packet(ts=0.4))

    bundle = _metrics_from_packets(tmp_path, "protocols.pcap", packets)
    summary = bundle.summary
    protocols = bundle.tables["protocols"]
    flows = bundle.tables["top_flows"]

    assert summary["packet_count"] == 9
    assert summary["parsed_count"] == 8
    assert summary["unknown_count"] == 1
    assert int(protocols["packets"].sum()) == summary["packet_count"]
    assert int(protocols["bytes"].sum()) == summary["total_bytes"]
    counts = dict(zip(protocols["protocol"], protocols["packets"], strict=True))
    assert counts == {"TCP": 5, "DNS": 2, "ICMP": 1, "UNKNOWN": 1}
    for row in protocols.itertuples():
        assert row.packet_share == pytest.approx(row.packets / summary["packet_count"], abs=1e-6)
        assert row.byte_share == pytest.approx(row.bytes / summary["total_bytes"], abs=1e-6)
    assert int(flows["packets"].sum()) == summary["packet_count"]
    assert int(flows["bytes"].sum()) == summary["total_bytes"]
    assert any("unknown" in flow for flow in flows["flow"])
    assert summary["first_timestamp"] == pytest.approx(syn.BASE_TS, abs=1e-6)
    assert summary["last_timestamp"] == pytest.approx(syn.BASE_TS + 0.4, abs=1e-6)


def test_retransmission_identification_same_direction_and_seq_only(tmp_path):
    packets = [
        syn.tcp_packet(sport=48000, seq=100, ack=0, flags="S", ts=0.0, ip_id=1),
        # 同向同 seq 的 SYN 重传：第二次出现计 1 次疑似重传，但不新增连接尝试
        syn.tcp_packet(sport=48000, seq=100, ack=0, flags="S", ts=1.0, ip_id=2),
        syn.tcp_packet(
            src_ip=syn.SERVER_IP,
            dst_ip=syn.CLIENT_IP,
            sport=80,
            dport=48000,
            seq=500,
            ack=101,
            flags="SA",
            ts=1.05,
            ip_id=3,
        ),
        syn.tcp_packet(sport=48000, seq=101, ack=501, flags="PA", payload=b"a", ts=1.051, ip_id=4),
        # 同向同 seq 数据重传：计 1 次
        syn.tcp_packet(sport=48000, seq=101, ack=501, flags="PA", payload=b"a", ts=1.2, ip_id=5),
        # 反向相同 seq 不应计为同向重传
        syn.tcp_packet(
            src_ip=syn.SERVER_IP,
            dst_ip=syn.CLIENT_IP,
            sport=80,
            dport=48000,
            seq=101,
            ack=102,
            flags="PA",
            payload=b"b",
            ts=1.25,
            ip_id=6,
        ),
        syn.tcp_packet(sport=48000, seq=102, ack=501, flags="PA", payload=b"c", ts=1.3, ip_id=7),
    ]

    bundle = _metrics_from_packets(tmp_path, "retrans.pcap", packets)
    summary = bundle.summary
    evidence = _evidence_map(bundle)

    assert summary["tcp_packets"] == 7
    assert summary["tcp_retransmissions"] == 2
    assert summary["tcp_syn_attempts"] == 1
    assert summary["tcp_handshakes_completed"] == 1
    assert summary["tcp_rtt_ms"]["count"] == 1
    # 唯一 SYN 取首次出现时间 0.0，SYN-ACK 在 1.05，因此 RTT 为 1050ms
    assert summary["tcp_rtt_ms"]["median"] == pytest.approx(1050.0, abs=1e-3)
    assert evidence["tcp_retransmissions"]["numerator"] == 2
    assert evidence["tcp_retransmissions"]["denominator"] == 7
    assert evidence["tcp_retransmissions"]["ratio"] == pytest.approx(2 / 7, abs=1e-6)
    retrans_rows = bundle.tables["tcp_retransmissions"]
    assert len(retrans_rows) == 2
    assert set(retrans_rows["tcp_seq"].tolist()) == {100, 101}
    assert sorted(retrans_rows["retransmissions"].tolist()) == [1, 1]


def test_refused_unanswered_and_completed_handshakes(tmp_path):
    packets = [
        # 连接 A：端口拒绝
        syn.tcp_packet(sport=40001, seq=1, flags="S", ts=0.0, ip_id=1),
        syn.tcp_packet(
            src_ip=syn.SERVER_IP, dst_ip=syn.CLIENT_IP, sport=80, dport=40001,
            seq=0, ack=2, flags="RA", ts=0.01, ip_id=2,
        ),
        # 连接 B：无响应
        syn.tcp_packet(sport=40002, seq=5, flags="S", ts=0.1, ip_id=3),
        # 连接 C：正常握手，RTT 30ms
        syn.tcp_packet(sport=40003, seq=7, flags="S", ts=0.2, ip_id=4),
        syn.tcp_packet(
            src_ip=syn.SERVER_IP, dst_ip=syn.CLIENT_IP, sport=80, dport=40003,
            seq=100, ack=8, flags="SA", ts=0.23, ip_id=5,
        ),
        # SYN 重传（同一 seq），不应新增尝试
        syn.tcp_packet(sport=40003, seq=7, flags="S", ts=0.25, ip_id=6),
    ]
    bundle = _metrics_from_packets(tmp_path, "handshake_outcomes.pcap", packets)
    summary = bundle.summary
    evidence = _evidence_map(bundle)

    assert summary["tcp_syn_attempts"] == 3
    assert summary["tcp_handshakes_completed"] == 1
    assert summary["tcp_connections_refused"] == 1
    assert summary["tcp_syn_unanswered"] == 1
    assert summary["tcp_retransmissions"] == 1
    assert summary["tcp_rtt_ms"]["count"] == 1
    assert summary["tcp_rtt_ms"]["median"] == pytest.approx(30.0, abs=1e-3)
    assert evidence["tcp_refused"]["numerator"] == 1
    assert evidence["tcp_refused"]["denominator"] == 3
    assert evidence["tcp_syn_unanswered"]["numerator"] == 1
    assert evidence["tcp_syn_unanswered"]["denominator"] == 3
    assert evidence["tcp_rst"]["numerator"] == 1
    handshakes = bundle.tables["tcp_handshakes"]
    assert sorted(handshakes["status"].tolist()) == ["completed", "refused", "unanswered"]
    refused_row = handshakes[handshakes["status"] == "refused"].iloc[0]
    assert refused_row["rst_packet_index"] == 2
    assert refused_row["syn_packet_index"] == 1


def test_rtt_multiple_samples(tmp_path):
    packets = []
    for index, delay in enumerate((0.010, 0.020, 0.030)):
        base = 0.2 * index
        sport = 41000 + index
        syn_seq = 1000 + index * 10
        packets.extend(
            [
                syn.tcp_packet(sport=sport, seq=syn_seq, flags="S", ts=base, ip_id=index * 3 + 1, ack=0),
                syn.tcp_packet(
                    src_ip=syn.SERVER_IP, dst_ip=syn.CLIENT_IP, sport=80, dport=sport,
                    seq=5000 + index * 10, ack=syn_seq + 1, flags="SA",
                    ts=base + delay, ip_id=index * 3 + 2,
                ),
            ]
        )
    bundle = _metrics_from_packets(tmp_path, "rtt.pcap", packets)
    rtt = bundle.summary["tcp_rtt_ms"]

    assert rtt["count"] == 3
    assert rtt["min"] == pytest.approx(10.0, abs=1e-3)
    assert rtt["mean"] == pytest.approx(20.0, abs=1e-3)
    assert rtt["median"] == pytest.approx(20.0, abs=1e-3)
    assert rtt["max"] == pytest.approx(30.0, abs=1e-3)
    assert rtt["p95"] == pytest.approx(29.0, abs=1e-2)


def test_dns_statistics_and_unanswered_queries(tmp_path):
    packets = [
        syn.dns_packet(qr=0, qname="web.netlens.lab", dns_id=1, qtype="A", ts=0.0),
        syn.dns_packet(qr=1, qname="web.netlens.lab", dns_id=1, answer_ip=syn.SERVER_IP, ts=0.01, ip_id=2),
        syn.dns_packet(qr=0, qname="missing.netlens.lab", dns_id=2, qtype="A", ts=0.02, ip_id=3),
        syn.dns_packet(qr=1, qname="missing.netlens.lab", dns_id=2, rcode=3, ts=0.03, ip_id=4),
        syn.dns_packet(qr=0, qname="unanswered.netlens.lab", dns_id=3, qtype="AAAA", ts=0.04, ip_id=5),
        # 同一查询的重发 + 响应，用于验证“未响应查询”按 (id, qname) 配对
        syn.dns_packet(qr=0, qname="web.netlens.lab", dns_id=1, qtype="A", ts=0.05, ip_id=6),
    ]
    bundle = _metrics_from_packets(tmp_path, "dns_stats.pcap", packets)
    summary = bundle.summary
    evidence = _evidence_map(bundle)

    assert summary["dns_valid_packets"] == 6
    assert summary["dns_queries"] == 4
    assert summary["dns_responses"] == 2
    assert summary["dns_unanswered_queries"] == 1
    assert summary["dns_nonzero_rcode_responses"] == 1
    qtypes = dict(zip(bundle.tables["dns_qtypes"]["qtype"], bundle.tables["dns_qtypes"]["queries"], strict=True))
    assert qtypes == {"A": 3, "AAAA": 1}
    rcodes = dict(zip(bundle.tables["dns_rcodes"]["rcode_name"], bundle.tables["dns_rcodes"]["responses"], strict=True))
    assert rcodes == {"NOERROR": 1, "NXDOMAIN": 1}
    assert evidence["dns_unanswered"]["numerator"] == 1
    assert evidence["dns_unanswered"]["denominator"] == 4
    assert evidence["dns_nonzero_rcode"]["numerator"] == 1
    assert evidence["dns_nonzero_rcode"]["denominator"] == 2
    assert "unanswered.netlens.lab" in bundle.tables["dns_domains"]["dns_query"].tolist()


def test_http_method_path_status_statistics(tmp_path):
    packets = []
    packets += syn.shift_packets(
        syn.http_exchange_packets(
            sport=42000, path="/a", status=200, req_ts=0.011, resp_ts=0.031, ip_id_base=10
        ),
        0.0,
    )
    post_payload = syn.http_request_payload(
        method="POST", path="/b?token=" + syn.SYNTHETIC_QUERY_SECRET, body=b"a=1"
    )
    packets += syn.shift_packets(
        syn.http_exchange_packets(
            sport=42001, status=404, req_payload=post_payload, req_ts=0.311, resp_ts=0.331,
            ip_id_base=20,
        ),
        0.3,
    )
    packets += syn.shift_packets(
        syn.http_exchange_packets(
            sport=42002, path="/a", status=500, req_ts=0.611, resp_ts=0.631, ip_id_base=30
        ),
        0.6,
    )
    packets.append(
        syn.tcp_packet(
            src_ip=syn.SERVER_IP, dst_ip=syn.CLIENT_IP, sport=80, dport=42003,
            seq=9000, ack=1, flags="PA", payload=b"HTTP/1.1 OOPS\r\n\r\n", ts=0.95, ip_id=40,
        )
    )
    bundle = _metrics_from_packets(tmp_path, "http_stats.pcap", packets)
    summary = bundle.summary
    evidence = _evidence_map(bundle)
    tables = bundle.tables

    assert summary["http_requests"] == 3
    assert summary["http_responses"] == 3
    assert summary["http_malformed_packets"] == 1
    assert summary["http_error_responses"] == 2
    methods = dict(zip(tables["http_methods"]["method"], tables["http_methods"]["requests"], strict=True))
    assert methods == {"GET": 2, "POST": 1}
    paths = dict(zip(tables["http_paths"]["path"], tables["http_paths"]["requests"], strict=True))
    assert paths == {"/a": 2, "/b": 1}
    statuses = dict(zip(tables["http_statuses"]["status"], tables["http_statuses"]["responses"], strict=True))
    assert statuses == {200: 1, 404: 1, 500: 1}
    assert evidence["http_error_responses"]["numerator"] == 2
    assert evidence["http_error_responses"]["denominator"] == 3
    assert evidence["http_4xx"]["numerator"] == 1
    assert evidence["http_4xx"]["denominator"] == 3
    assert evidence["http_5xx"]["numerator"] == 1
    assert evidence["http_5xx"]["denominator"] == 3
    assert evidence["http_malformed"]["numerator"] == 1
    assert evidence["http_malformed"]["denominator"] == 7
    dump = json.dumps(
        {"summary": summary, "evidence": bundle.evidence, "tables": {k: v.to_dict("records") for k, v in tables.items()}},
        ensure_ascii=False,
        default=str,
    )
    assert syn.SYNTHETIC_QUERY_SECRET not in dump


def test_empty_input_metrics_are_defined():
    bundle = build_metrics([], top_n=5)

    assert bundle.summary["packet_count"] == 0
    assert bundle.summary["unknown_count"] == 0
    assert bundle.summary["total_bytes"] == 0
    assert bundle.summary["tcp_rtt_ms"]["count"] == 0
    assert bundle.tables["protocols"].empty
    assert bundle.tables["top_flows"].empty
    assert bundle.tables["tcp_handshakes"].empty
    assert len(bundle.evidence) >= 8
    for item in bundle.evidence:
        assert item["numerator"] == 0
        assert item["denominator"] == 0
        assert item["ratio"] is None
        assert item["method"]


def test_every_evidence_has_numerator_denominator_and_method(tmp_path):
    packets = syn.http_exchange_packets(sport=43000, path="/x", status=503, ip_id_base=1)
    packets.append(syn.unknown_ether_packet(ts=0.5))
    bundle = _metrics_from_packets(tmp_path, "evidence.pcap", packets)

    assert bundle.evidence
    for item in bundle.evidence:
        assert isinstance(item["numerator"], int)
        assert isinstance(item["denominator"], int)
        assert 0 <= item["numerator"] <= item["denominator"]
        assert item["method"]
        if item["denominator"] == 0:
            assert item["ratio"] is None
        else:
            assert item["ratio"] == pytest.approx(item["numerator"] / item["denominator"], abs=1e-6)


def test_top_n_limits_flows_and_domains(tmp_path):
    packets = []
    for index in range(5):
        packets.extend(
            syn.shift_packets(
                [syn.dns_packet(qr=0, qname=f"h{index}.netlens.lab", dns_id=index + 1, ts=index * 0.1, ip_id=index + 1, sport=53000 + index)],
                0.0,
            )
        )
    bundle = _metrics_from_packets(tmp_path, "topn.pcap", packets, top_n=2)

    assert len(bundle.tables["top_flows"]) == 2
    assert len(bundle.tables["dns_domains"]) == 2
