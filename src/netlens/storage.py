"""本地 SQLite 实验记录：保存解析摘要、报告批次和受控探测结果。

数据库默认位于 ``data/netlens.db``（已忽略）。任何失败都不应影响主流程。
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from netlens.models import utc_now_iso

SCHEMA = """
CREATE TABLE IF NOT EXISTS batches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    created_at TEXT NOT NULL,
    input_name TEXT,
    parameters_json TEXT NOT NULL,
    summary_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS probe_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_id INTEGER NOT NULL REFERENCES batches(id) ON DELETE CASCADE,
    seq INTEGER,
    protocol TEXT,
    host TEXT,
    port INTEGER,
    category TEXT,
    ok INTEGER,
    error_type TEXT,
    error_message TEXT,
    dns_ms REAL,
    tcp_ms REAL,
    tls_ms REAL,
    first_byte_ms REAL,
    total_ms REAL,
    http_status INTEGER,
    remote_ip TEXT,
    started_at TEXT,
    raw_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_probe_batches ON probe_results(batch_id);
"""


def _basename(value: str | None) -> str | None:
    if not value:
        return None
    # 只保留文件名，避免把本地用户目录写入数据库。
    return Path(value).name


def connect(db_path: str | Path) -> sqlite3.Connection:
    """打开数据库并确保表结构存在。"""

    path = Path(db_path)
    if str(db_path) != ":memory:":
        path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(db_path), timeout=5.0)
    connection.execute("PRAGMA foreign_keys = ON")
    connection.executescript(SCHEMA)
    return connection


def save_batch(
    db_path: str | Path,
    kind: str,
    *,
    input_name: str | None = None,
    parameters: dict[str, Any] | None = None,
    summary: dict[str, Any] | None = None,
    probes: list[dict[str, Any]] | None = None,
) -> int:
    """保存一个批次及其探测结果，返回批次 ID。"""

    connection = connect(db_path)
    try:
        with connection:
            cursor = connection.execute(
                "INSERT INTO batches(kind, created_at, input_name, parameters_json, summary_json)"
                " VALUES (?, ?, ?, ?, ?)",
                (
                    kind,
                    utc_now_iso(),
                    _basename(input_name),
                    json.dumps(parameters or {}, ensure_ascii=False, default=str),
                    json.dumps(summary or {}, ensure_ascii=False, default=str),
                ),
            )
            batch_id = int(cursor.lastrowid)
            for probe in probes or []:
                connection.execute(
                    "INSERT INTO probe_results("
                    "batch_id, seq, protocol, host, port, category, ok, error_type,"
                    " error_message, dns_ms, tcp_ms, tls_ms, first_byte_ms, total_ms,"
                    " http_status, remote_ip, started_at, raw_json"
                    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        batch_id,
                        probe.get("seq"),
                        probe.get("protocol"),
                        probe.get("host"),
                        probe.get("port"),
                        probe.get("category"),
                        int(bool(probe.get("ok"))),
                        probe.get("error_type"),
                        probe.get("error_message"),
                        probe.get("dns_ms"),
                        probe.get("tcp_ms"),
                        probe.get("tls_ms"),
                        probe.get("first_byte_ms"),
                        probe.get("total_ms"),
                        probe.get("http_status"),
                        probe.get("remote_ip"),
                        probe.get("started_at"),
                        json.dumps(probe, ensure_ascii=False, default=str),
                    ),
                )
        return batch_id
    finally:
        connection.close()


def count_batches(db_path: str | Path) -> int:
    connection = connect(db_path)
    try:
        row = connection.execute("SELECT COUNT(*) FROM batches").fetchone()
        return int(row[0]) if row else 0
    finally:
        connection.close()


def list_batches(db_path: str | Path) -> list[dict[str, Any]]:
    """返回批次列表（供测试与后续扩展使用）。"""

    connection = connect(db_path)
    try:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            "SELECT id, kind, created_at, input_name, parameters_json, summary_json"
            " FROM batches ORDER BY id"
        ).fetchall()
        return [
            {
                "id": row["id"],
                "kind": row["kind"],
                "created_at": row["created_at"],
                "input_name": row["input_name"],
                "parameters": json.loads(row["parameters_json"]),
                "summary": json.loads(row["summary_json"]),
            }
            for row in rows
        ]
    finally:
        connection.close()
