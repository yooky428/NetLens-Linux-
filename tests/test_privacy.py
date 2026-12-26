"""隐私与安全约束测试：无真实抓包/数据库、无外网 IP、输出不含敏感信息。"""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path

from netlens.packet_parser import parse_pcap
from netlens.report import generate_report
from tests.fixtures import synthetic as syn

ROOT = Path(__file__).resolve().parents[1]
IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
PROJECT_DIRS = ("src", "tests", "scripts", "deploy", "docs", "config", ".github")
ROOT_FILES = (
    "README.md",
    "CHANGELOG.md",
    "pyproject.toml",
    "requirements.txt",
    ".gitignore",
)
FORBIDDEN_ARTIFACT_SUFFIXES = (".pcap", ".pcapng", ".db", ".sqlite", ".sqlite3")


def _project_text_files() -> list[Path]:
    files: list[Path] = []
    for name in ROOT_FILES:
        path = ROOT / name
        if path.is_file():
            files.append(path)
    for directory in PROJECT_DIRS:
        base = ROOT / directory
        if not base.exists():
            continue
        for path in sorted(base.rglob("*")):
            if not path.is_file():
                continue
            if path.name == "Dockerfile" or path.suffix.lower() in {
                ".py", ".md", ".sh", ".yml", ".yaml", ".conf", ".toml", ".txt", ".json", ".html", ""
            }:
                files.append(path)
    return files


def test_gitignore_covers_required_patterns():
    text = (ROOT / ".gitignore").read_text(encoding="utf-8")
    lines = {line.strip() for line in text.splitlines()}
    required = {
        "*.pcap",
        "*.pcapng",
        "reports/",
        "logs/",
        "data/",
        "*.db",
        ".venv/",
        ".pytest_cache/",
        ".ruff_cache/",
    }
    assert required <= lines


def test_no_capture_or_database_artifacts_committed_into_project():
    offenders: list[str] = []
    for directory in PROJECT_DIRS:
        base = ROOT / directory
        if not base.exists():
            continue
        for path in base.rglob("*"):
            if path.is_file() and path.suffix.lower() in FORBIDDEN_ARTIFACT_SUFFIXES:
                offenders.append(str(path.relative_to(ROOT)))
    for name in ROOT_FILES:
        path = ROOT / name
        if path.is_file() and path.suffix.lower() in FORBIDDEN_ARTIFACT_SUFFIXES:
            offenders.append(name)
    assert offenders == []


def test_project_files_contain_no_local_home_paths_or_global_ips():
    problems: list[str] = []
    for path in _project_text_files():
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        home_marker = "/" + "home/"
        user_marker = "/" + "Users/"
        if home_marker in text or user_marker in text:
            problems.append(f"{path.relative_to(ROOT)}: 包含本地用户路径")
        for match in IPV4_RE.finditer(text):
            candidate = match.group(0)
            try:
                address = ipaddress.ip_address(candidate)
            except ValueError:
                continue
            octets = [int(part) for part in candidate.split(".")]
            is_netmask_style = all(value in (0, 255) for value in octets)
            if address.is_global and not is_netmask_style:
                problems.append(f"{path.relative_to(ROOT)}: 疑似公网 IP {candidate}")
        if re.search(r"-----BEGIN [A-Z ]*PRIVATE KEY-----", text):
            problems.append(f"{path.relative_to(ROOT)}: 包含私钥标记")
        if re.search(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", text):
            problems.append(f"{path.relative_to(ROOT)}: 包含疑似 JWT")
    assert problems == []


def test_docs_and_configs_do_not_embed_real_cookie_or_authorization_headers():
    pattern = re.compile(r"(?im)^\s*(?:set-)?cookie\s*:|^\s*authorization\s*:")
    offenders: list[str] = []
    for path in _project_text_files():
        relative = path.relative_to(ROOT).as_posix()
        if relative.startswith("tests/") or relative.startswith("src/"):
            continue
        if path.suffix.lower() not in {".md", ".yml", ".yaml", ".conf", ".sh", ".txt", ".json", ".html", ""}:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        if pattern.search(text):
            offenders.append(relative)
    assert offenders == []


def test_parse_and_report_outputs_never_contain_synthetic_secrets(tmp_path):
    request_payload = syn.http_get_payload(
        "/search?token=" + syn.SYNTHETIC_QUERY_SECRET + "&q=private"
    )
    response_body = b"private body " + syn.SYNTHETIC_BODY_SECRET.encode()
    extra_headers = f"Set-Cookie: sid={syn.SYNTHETIC_COOKIE_SECRET}\r\n"
    pcap = syn.write_pcap(
        tmp_path / "privacy.pcap",
        syn.http_exchange_packets(
            sport=40000,
            req_payload=request_payload,
            resp_body=response_body,
            extra_headers=extra_headers,
        ),
    )

    parsed = parse_pcap(pcap)
    parse_json = tmp_path / "parsed.json"
    parse_json.write_text(json.dumps(parsed.to_dict(), ensure_ascii=False), encoding="utf-8")
    artifacts = generate_report(pcap, tmp_path / "reports")

    outputs = [
        parse_json.read_text(encoding="utf-8"),
        artifacts.report_path.read_text(encoding="utf-8"),
    ] + [path.read_text(encoding="utf-8") for path in artifacts.csv_paths.values()]
    combined = "\n".join(outputs)
    for secret in (
        syn.SYNTHETIC_QUERY_SECRET,
        syn.SYNTHETIC_COOKIE_SECRET,
        syn.SYNTHETIC_AUTH_SECRET,
        syn.SYNTHETIC_BODY_SECRET,
        "private body",
        "Bearer ",
        "Set-Cookie",
        "session=",
    ):
        assert secret not in combined
    request_record = parsed.records[3]
    assert request_record.http_path == "/search"
    assert request_record.http_method == "GET"
