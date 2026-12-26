"""命令行入口测试：帮助、collect/parse/diagnose/report（含 analyze 别名）与 SQLite。"""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from netlens.cli import main
from netlens.storage import connect, list_batches
from tests.fixtures import synthetic as syn
from tests.test_probe import _free_closed_port, running_http_server

ROOT = Path(__file__).resolve().parents[1]


def _run_module_help() -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = str(ROOT / "src") + (os.pathsep + existing if existing else "")
    return subprocess.run(
        [sys.executable, "-m", "netlens", "--help"],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def test_python_m_netlens_help_lists_all_commands():
    completed = _run_module_help()
    assert completed.returncode == 0
    for token in ("collect", "parse", "diagnose", "report", "analyze"):
        assert token in completed.stdout
    assert "usage: netlens" in completed.stdout


def test_main_help_and_no_command(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--help"])
    assert excinfo.value.code == 0
    assert "NetLens" in capsys.readouterr().out

    assert main([]) == 0
    assert "usage: netlens" in capsys.readouterr().out


def test_cli_collect_writes_json_csv_and_database(tmp_path, capsys):
    db = tmp_path / "netlens.db"
    output = tmp_path / "collect.json"
    csv_dir = tmp_path / "collect_csv"

    exit_code = main(
        ["--db", str(db), "collect", "--output", str(output), "--csv-dir", str(csv_dir)]
    )

    assert exit_code == 0
    data = json.loads(output.read_text(encoding="utf-8"))
    assert data["tool"] == "netlens"
    assert data["interfaces"] and data["statistics"]["interface_count"] == len(data["interfaces"])
    assert set(data["csv_files"]) == {
        "interfaces.csv", "sockets.csv", "listening_ports.csv", "routes.csv", "dns.csv"
    }
    assert all((csv_dir / name).is_file() for name in data["csv_files"])
    batches = list_batches(db)
    assert len(batches) == 1
    assert batches[0]["kind"] == "collect"
    assert batches[0]["summary"]["interface_count"] == len(data["interfaces"])
    assert capsys.readouterr().out == ""


def test_cli_parse_outputs_json_and_uses_basename_in_database(tmp_path, capsys):
    db = tmp_path / "netlens.db"
    pcap = syn.write_pcap(tmp_path / "sample.pcap", syn.http_exchange_packets())
    output = tmp_path / "parsed.json"

    exit_code = main(["parse", str(pcap), "-o", str(output), "--db", str(db)])

    assert exit_code == 0
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["packet_count"] == 5
    assert payload["unknown_count"] == 0
    assert len(payload["records"]) == 5
    assert payload["input"] == "sample.pcap"
    batches = list_batches(db)
    assert len(batches) == 1
    assert batches[0]["kind"] == "parse"
    assert batches[0]["input_name"] == "sample.pcap"
    assert "/" not in batches[0]["input_name"]
    assert batches[0]["summary"]["packet_count"] == 5
    assert capsys.readouterr().out == ""


def test_cli_parse_missing_and_corrupt_files(tmp_path, capsys):
    missing = tmp_path / "missing.pcap"
    assert main(["--no-db", "parse", str(missing)]) == 1
    captured = capsys.readouterr()
    assert "错误" in captured.err and "不存在" in captured.err

    corrupt = tmp_path / "corrupt.pcap"
    corrupt.write_bytes(b"not a pcap header" * 5)
    output = tmp_path / "corrupt.json"
    assert main(["--no-db", "parse", str(corrupt), "-o", str(output)]) == 1
    captured = capsys.readouterr()
    assert "错误" in captured.err
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["packet_count"] == 0
    assert payload["file_error"]


def test_cli_diagnose_http_success_json(tmp_path, capsys):
    with running_http_server() as (port, _received):
        exit_code = main(
            [
                "--no-db",
                "diagnose",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--protocol",
                "http",
                "--timeout",
                "2",
                "--path",
                "/ok?token=SYNTHETIC_QUERY_SECRET",
            ]
        )
    assert exit_code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["command"] == "diagnose"
    assert payload["target"] == {"host": "127.0.0.1", "port": port, "protocol": "http"}
    assert payload["parameters"]["path"] == "/ok"
    assert payload["summary"]["total"] == 1
    assert payload["summary"]["success"] == 1
    result = payload["results"][0]
    assert result["category"] == "success"
    assert result["ok"] is True
    assert result["http_status"] == 200
    assert {"dns_ms", "tcp_ms", "first_byte_ms", "total_ms"} <= set(result)
    assert "SYNTHETIC_QUERY_SECRET" not in json.dumps(payload)


def test_cli_diagnose_refused_exit_code_text_and_database(tmp_path, capsys):
    db = tmp_path / "netlens.db"
    port = _free_closed_port()

    exit_code = main(
        [
            "diagnose",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--protocol",
            "tcp",
            "--timeout",
            "1",
            "--count",
            "2",
            "--interval",
            "0",
            "--db",
            str(db),
        ]
    )

    assert exit_code == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["total"] == 2
    assert payload["summary"]["failed"] == 2
    assert payload["summary"]["categories"] == {"tcp_refused": 2}
    assert all(item["category"] == "tcp_refused" for item in payload["results"])
    assert payload["results"][0]["category_label"] == "端口拒绝连接"

    batches = list_batches(db)
    assert len(batches) == 1 and batches[0]["kind"] == "diagnose"
    connection = connect(db)
    try:
        count = connection.execute("SELECT COUNT(*) FROM probe_results").fetchone()[0]
    finally:
        connection.close()
    assert count == 2

    text_exit = main(
        [
            "--no-db",
            "diagnose",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--protocol",
            "tcp",
            "--timeout",
            "1",
            "--format",
            "text",
        ]
    )
    text_output = capsys.readouterr().out
    assert text_exit == 2
    assert "失败:端口拒绝连接" in text_output
    assert "summary: total=1 success=0 failed=1" in text_output


def test_cli_diagnose_invalid_port_is_usage_error(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--no-db", "diagnose", "--host", "127.0.0.1", "--port", "70000"])
    assert excinfo.value.code == 2
    assert "端口" in capsys.readouterr().err


def test_cli_report_and_analyze_alias_with_database(tmp_path, capsys):
    db = tmp_path / "netlens.db"
    pcap = syn.write_pcap(
        tmp_path / "report_source.pcap",
        syn.shift_packets(syn.http_exchange_packets(sport=40000, path="/x", status=200), 0.0)
        + syn.shift_packets(syn.http_exchange_packets(sport=40001, path="/y", status=500, ip_id_base=20), 0.2),
    )
    output_dir = tmp_path / "out_reports"

    exit_code = main(["--db", str(db), "analyze", str(pcap), "--output-dir", str(output_dir), "--top", "3"])

    assert exit_code == 0
    payload = json.loads(capsys.readouterr().out)
    report_path = Path(payload["report"])
    assert report_path.is_file()
    assert report_path.name == "report_source_report.md"
    assert payload["command"] == "report"
    assert payload["summary"]["packet_count"] == 10
    assert payload["summary"]["http_requests"] == 2
    assert payload["summary"]["http_error_responses"] == 1
    assert (output_dir / "report_source_tables" / "protocols.csv").is_file()
    assert payload["csv_files"]["evidence"].endswith("evidence.csv")
    assert payload["summary"]["report"] == "report_source_report.md"
    batches = list_batches(db)
    assert len(batches) == 1 and batches[0]["kind"] == "report"
    assert batches[0]["input_name"] == "report_source.pcap"

    # 规范命令 report 同样可用
    assert main(["--no-db", "report", str(pcap), "-d", str(tmp_path / "out2")]) == 0
    capsys.readouterr()


def test_sqlite_database_records_probes_and_sanitizes_input_name(tmp_path):
    from netlens.storage import save_batch

    db = tmp_path / "nested" / "netlens.db"
    batch_id = save_batch(
        db,
        "parse",
        input_name="/some/local/path/capture.pcap",
        parameters={"limit": None},
        summary={"packet_count": 1},
        probes=[
            {
                "seq": 1, "protocol": "tcp", "host": "127.0.0.1", "port": 80,
                "category": "tcp_refused", "ok": False, "error_type": "ConnectionRefusedError",
                "error_message": "refused", "total_ms": 1.2, "started_at": "2026-01-01T00:00:00+00:00",
            }
        ],
    )
    assert batch_id == 1
    assert db.is_file()
    batches = list_batches(db)
    assert batches[0]["input_name"] == "capture.pcap"
    connection = sqlite3.connect(db)
    try:
        row = connection.execute(
            "SELECT category, ok, total_ms FROM probe_results WHERE batch_id = ?", (batch_id,)
        ).fetchone()
    finally:
        connection.close()
    assert row == ("tcp_refused", 0, 1.2)
