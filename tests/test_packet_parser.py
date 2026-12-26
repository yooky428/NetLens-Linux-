"""PCAP 解析测试：TCP flags/握手字段、DNS、HTTP、空文件与损坏数据容错。"""

from __future__ import annotations

import json

import pytest

from netlens.packet_parser import (
    PcapParseError,
    flags_to_string,
    parse_pcap,
    sanitize_http_path,
)
from tests.fixtures import synthetic as syn


def _shift(packets, offset: float):
    return syn.shift_packets(packets, offset)


def test_tcp_flags_and_handshake_identification(tmp_path):
    packets = syn.http_exchange_packets(
        sport=40000,
        path="/",
        status=200,
        req_ts=0.011,
        resp_ts=0.031,
    )
    pcap = syn.write_pcap(tmp_path / "handshake.pcap", packets)

    result = parse_pcap(pcap)

    assert result.file_error is None
    assert result.packet_count == 5
    assert result.parsed_count == 5
    assert result.unknown_count == 0
    records = result.records
    assert [record.tcp_flags for record in records] == ["SYN", "SYN,ACK", "ACK", "ACK,PSH", "ACK,PSH"]
    assert [record.direction for record in records[:3]] == [
        "client_to_server",
        "server_to_client",
        "client_to_server",
    ]
    assert records[0].protocol == "TCP"
    assert records[0].src_ip == syn.CLIENT_IP and records[0].dst_ip == syn.SERVER_IP
    assert records[0].src_port == 40000 and records[0].dst_port == 80
    assert records[0].tcp_seq == 1000
    assert records[1].tcp_ack == 1001
    assert records[1].src_port == 80 and records[1].dst_port == 40000
    assert records[0].timestamp == pytest.approx(syn.BASE_TS, abs=1e-6)
    assert records[1].timestamp - records[0].timestamp == pytest.approx(0.05, abs=1e-5)
    assert records[3].http_method == "GET"
    assert records[3].http_path == "/"
    assert records[4].http_status == 200
    assert records[0].packet_length == len(bytes(packets[0]))
    assert flags_to_string(0x12) == "SYN,ACK"
    assert flags_to_string(0x11) == "ACK,FIN"
    assert flags_to_string(0x00) == ""


def test_dns_query_and_response_parsing(tmp_path):
    packets = [
        syn.dns_packet(qr=0, qname="web.netlens.lab", dns_id=0x4321, qtype="A", ts=0.0),
        syn.dns_packet(
            qr=1,
            qname="web.netlens.lab",
            dns_id=0x4321,
            qtype="A",
            answer_ip=syn.SERVER_IP,
            ts=0.012,
        ),
        syn.dns_packet(qr=0, qname="missing.netlens.lab", dns_id=0x4322, ts=0.1),
        syn.dns_packet(
            qr=1, qname="missing.netlens.lab", dns_id=0x4322, rcode=3, ts=0.11
        ),
    ]
    pcap = syn.write_pcap(tmp_path / "dns.pcap", packets)

    result = parse_pcap(pcap)

    assert result.packet_count == 4
    assert result.unknown_count == 0
    query, response, missing_query, nxdomain = result.records
    assert [record.protocol for record in result.records] == ["DNS", "DNS", "DNS", "DNS"]
    assert query.src_port == 53000 and query.dst_port == 53
    assert query.dns_query == "web.netlens.lab"
    assert query.dns_qtype == "A"
    assert query.dns_is_response is False
    assert query.dns_rcode is None
    assert query.dns_id == 0x4321
    assert query.direction == "client_to_server"
    assert response.dns_is_response is True
    assert response.dns_rcode == 0
    assert response.dns_rcode_name == "NOERROR"
    assert response.direction == "server_to_client"
    assert nxdomain.dns_rcode == 3
    assert nxdomain.dns_rcode_name == "NXDOMAIN"
    assert nxdomain.dns_query == "missing.netlens.lab"
    assert missing_query.dns_is_response is False


def test_http_method_path_status_and_sensitive_data_not_output(tmp_path):
    request_payload = syn.http_get_payload(
        path="/search?token=" + syn.SYNTHETIC_QUERY_SECRET + "&page=2"
    )
    response_body = b"result body " + syn.SYNTHETIC_BODY_SECRET.encode("ascii")
    extra_headers = f"Set-Cookie: sid={syn.SYNTHETIC_COOKIE_SECRET}\r\n"
    packets = syn.http_exchange_packets(
        sport=41000,
        status=200,
        req_payload=request_payload,
        resp_body=response_body,
        extra_headers=extra_headers,
    )
    pcap = syn.write_pcap(tmp_path / "http.pcap", packets)

    result = parse_pcap(pcap)
    request = result.records[3]
    response = result.records[4]

    assert request.http_method == "GET"
    assert request.http_path == "/search"
    assert request.http_version == "1.1"
    assert request.http_status is None
    assert response.http_status == 200
    assert response.http_version == "1.1"
    assert response.http_method is None
    assert response.http_path is None

    serialized = json.dumps(result.to_dict(), ensure_ascii=False)
    for secret in (
        syn.SYNTHETIC_QUERY_SECRET,
        syn.SYNTHETIC_COOKIE_SECRET,
        syn.SYNTHETIC_AUTH_SECRET,
        syn.SYNTHETIC_BODY_SECRET,
        "Bearer",
        "Set-Cookie",
    ):
        assert secret not in serialized


def test_http_detected_on_nonstandard_port_and_error_status(tmp_path):
    packets = syn.http_exchange_packets(
        sport=42000,
        dport=8080,
        path="/admin",
        status=404,
        ip_id_base=40,
    )
    pcap = syn.write_pcap(tmp_path / "http_8080.pcap", packets)

    result = parse_pcap(pcap)

    request, response = result.records[3], result.records[4]
    assert result.records[0].dst_port == 8080
    assert request.http_method == "GET"
    assert request.http_path == "/admin"
    assert response.http_status == 404


def test_malformed_http_first_line_is_flagged_but_not_leaked(tmp_path):
    bad_request = b"GET /broken HTTP/1.1 extra\r\nCookie: session=SECRET\r\n\r\n"
    packets = syn.http_exchange_packets(
        sport=42100, req_payload=bad_request, resp_body=b"plain body", ip_id_base=50
    )
    pcap = syn.write_pcap(tmp_path / "http_bad.pcap", packets)

    result = parse_pcap(pcap)
    request = result.records[3]

    assert request.http_method is None
    assert request.http_path is None
    assert request.http_malformed is True
    assert "SECRET" not in json.dumps(result.to_dict())


def test_tls_payload_is_not_parsed_as_http(tmp_path):
    tls_like = b"\x16\x03\x01\x00\x30" + b"GET / HTTP/1.1\r\n" + b"\x00" * 16
    packet = syn.tcp_packet(
        sport=43000, dport=443, seq=10, ack=20, flags="PA", payload=tls_like, ts=0.0
    )
    pcap = syn.write_pcap(tmp_path / "tls.pcap", [packet])

    result = parse_pcap(pcap)

    record = result.records[0]
    assert record.protocol == "TCP"
    assert record.dst_port == 443
    assert record.tcp_payload_length == len(tls_like)
    assert record.http_method is None
    assert record.http_path is None
    assert record.http_status is None


def test_sanitize_http_path():
    assert sanitize_http_path("/a/b?token=secret#frag") == "/a/b"
    assert sanitize_http_path("http://web.netlens.lab:8080/x?y=1") == "/x"
    assert sanitize_http_path("") == "/"
    assert sanitize_http_path("/" + "a" * 200, max_length=10) == "/aaaaaaaaa..."


def test_icmp_and_unknown_protocols(tmp_path):
    packets = [
        syn.icmp_packet(icmp_type=8, ts=0.0),
        syn.icmp_packet(icmp_type=0, ts=0.01, ip_id=2),
        syn.unknown_ether_packet(ts=0.02),
        syn.tcp_packet(sport=44000, seq=1, flags="S", ts=0.03, ip_id=3),
    ]
    pcap = syn.write_pcap(tmp_path / "mixed.pcap", packets)

    result = parse_pcap(pcap)

    assert result.packet_count == 4
    assert result.parsed_count == 3
    assert result.unknown_count == 1
    echo_request, echo_reply, unknown, tcp = result.records
    assert echo_request.protocol == "ICMP"
    assert echo_request.icmp_type == 8
    assert echo_request.direction == "client_to_server"
    assert echo_reply.icmp_type == 0
    assert echo_reply.direction == "server_to_client"
    assert unknown.protocol == "UNKNOWN"
    assert unknown.parse_error
    assert tcp.protocol == "TCP"


def test_empty_pcap(tmp_path):
    pcap = syn.write_empty_pcap(tmp_path / "empty.pcap")

    result = parse_pcap(pcap)

    assert result.file_error is None
    assert result.packet_count == 0
    assert result.parsed_count == 0
    assert result.unknown_count == 0
    assert result.records == []


def test_zero_byte_and_corrupt_header_files_do_not_crash(tmp_path):
    zero = tmp_path / "zero.pcap"
    zero.write_bytes(b"")
    zero_result = parse_pcap(zero)
    assert zero_result.packet_count == 0
    assert zero_result.unknown_count == 0
    assert zero_result.warnings

    garbage = tmp_path / "garbage.pcap"
    garbage.write_bytes(b"this is definitely not a pcap file" * 3)
    garbage_result = parse_pcap(garbage)
    assert garbage_result.packet_count == 0
    assert garbage_result.file_error is not None
    assert "PCAP" in garbage_result.file_error


def test_nonexistent_file_raises_clear_error(tmp_path):
    with pytest.raises(PcapParseError, match="不存在"):
        parse_pcap(tmp_path / "nope.pcap")


def test_malformed_packet_is_counted_unknown_and_parsing_continues(tmp_path):
    truncated_ipv4 = syn.Ether(src=syn.CLIENT_MAC, dst=syn.SERVER_MAC, type=0x0800) / syn.Raw(
        b"\x45\x00"
    )
    truncated_ipv4.time = syn.BASE_TS + 0.01
    valid_after = syn.tcp_packet(sport=45000, seq=7, flags="S", ts=0.02, ip_id=9)
    unknown_mid = syn.unknown_ether_packet(ts=0.005)
    pcap = syn.write_pcap(
        tmp_path / "malformed.pcap",
        [syn.tcp_packet(sport=45001, seq=1, flags="S", ts=0.0, ip_id=1), unknown_mid, truncated_ipv4, valid_after],
    )

    result = parse_pcap(pcap)

    assert result.packet_count == 4
    assert result.unknown_count == 2
    assert result.parsed_count == 2
    assert [record.protocol for record in result.records] == ["TCP", "UNKNOWN", "UNKNOWN", "TCP"]
    assert result.records[-1].src_port == 45000
    assert result.records[-1].dst_port == 80


def test_truncated_tail_record_is_counted_unknown(tmp_path):
    packets = [
        syn.tcp_packet(sport=46000, seq=1, flags="S", ts=0.0, ip_id=1),
        syn.tcp_packet(sport=46001, seq=2, flags="S", ts=0.1, ip_id=2),
    ]
    good = syn.write_pcap(tmp_path / "good.pcap", packets)
    data = good.read_bytes()
    truncated = tmp_path / "truncated.pcap"
    truncated.write_bytes(data[:-10])

    result = parse_pcap(truncated)

    assert result.packet_count == 2
    assert result.parsed_count == 1
    assert result.unknown_count == 1
    assert result.records[-1].protocol == "UNKNOWN"
    assert "截断" in result.records[-1].parse_error or "不完整" in result.records[-1].parse_error


def test_limit_stops_reading_and_marks_truncated(tmp_path):
    packets = [
        syn.tcp_packet(sport=47000 + index, seq=index + 1, flags="S", ts=index * 0.1, ip_id=index + 1)
        for index in range(4)
    ]
    pcap = syn.write_pcap(tmp_path / "limit.pcap", packets)

    result = parse_pcap(pcap, limit=2)

    assert result.packet_count == 2
    assert len(result.records) == 2
    assert result.truncated_by_limit is True
