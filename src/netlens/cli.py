"""NetLens 命令行入口：collect / parse / diagnose / report（别名 analyze）。

重量级依赖（Scapy、pandas）在对应子命令内部延迟导入，使仅安装 Python
标准库的隔离实验容器也能运行 ``diagnose`` 与 ``collect``。
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from netlens import __version__
from netlens.config import load_settings
from netlens.external import ExternalCommandError
from netlens.logging_utils import setup_logging
from netlens.models import SCHEMA_VERSION, ProbeResult, utc_now_iso
from netlens.storage import save_batch


class CliError(RuntimeError):
    """面向用户的命令行错误。"""


@dataclass
class CliContext:
    settings: dict[str, Any]
    db_path: str | None
    logger: Any


def _positive_int(text: str) -> int:
    try:
        value = int(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"需要正整数，收到 '{text}'") from exc
    if value < 1:
        raise argparse.ArgumentTypeError("必须大于等于 1")
    return value


def _port(text: str) -> int:
    try:
        value = int(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"端口必须是整数，收到 '{text}'") from exc
    if not 1 <= value <= 65535:
        raise argparse.ArgumentTypeError("端口必须在 1-65535 之间")
    return value


def _positive_float(text: str) -> float:
    try:
        value = float(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"需要正数，收到 '{text}'") from exc
    if not 0 < value <= 300:
        raise argparse.ArgumentTypeError("必须在 (0, 300] 秒之间")
    return value


def _nonnegative_float(text: str) -> float:
    try:
        value = float(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"需要非负数，收到 '{text}'") from exc
    if value < 0:
        raise argparse.ArgumentTypeError("不能为负数")
    return value


def _add_db_options(parser: argparse.ArgumentParser, *, suppress: bool) -> None:
    parser.add_argument(
        "--db",
        metavar="PATH",
        default=argparse.SUPPRESS if suppress else None,
        help="本地 SQLite 数据库路径（默认读取配置 data/netlens.db）",
    )
    parser.add_argument(
        "--no-db",
        action="store_true",
        default=argparse.SUPPRESS if suppress else False,
        help="不写入 SQLite",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netlens",
        description="NetLens：Linux 网络状态采集、PCAP 解析、受控探测与诊断报告工具",
        epilog=(
            "示例:\n"
            "  python -m netlens collect --csv-dir reports/collect\n"
            "  python -m netlens parse capture.pcap --output parsed.json\n"
            "  python -m netlens diagnose --host 127.0.0.1 --port 8080 --protocol http\n"
            "  python -m netlens report capture.pcap --output-dir reports"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"netlens {__version__}")
    parser.add_argument("-v", "--verbose", action="count", default=0, help="增加日志详细程度（可重复）")
    parser.add_argument("--log-file", metavar="PATH", help="同时把日志写入文件（logs/ 已被忽略）")
    _add_db_options(parser, suppress=False)

    subparsers = parser.add_subparsers(
        dest="command",
        metavar="{collect,parse,diagnose,report,analyze}",
        help="可用子命令",
    )

    # ---- collect ----
    collect_parser = subparsers.add_parser(
        "collect",
        help="采集本机网络状态（网卡、IP、路由、端口、Socket、DNS）",
        description="采集本机 Linux 网络状态：优先读取 /proc/net，并结合 ip 与 ss 命令。",
    )
    _add_db_options(collect_parser, suppress=True)
    collect_parser.add_argument("-o", "--output", metavar="PATH", help="JSON 输出文件（默认打印到标准输出）")
    collect_parser.add_argument("--csv-dir", metavar="DIR", help="可选：同时导出 interfaces/sockets/routes 等 CSV")
    collect_parser.add_argument(
        "--timeout",
        type=_positive_float,
        default=None,
        metavar="SECONDS",
        help="外部命令 (ip/ss) 单次执行超时，默认读取配置",
    )

    # ---- parse ----
    parse_parser = subparsers.add_parser(
        "parse",
        help="解析 PCAP/PCAPNG 文件（Ethernet/IPv4/TCP/UDP/ICMP/DNS/HTTP）",
        description="使用 Scapy 流式解析 PCAP，输出结构化 JSON；无法解析的数据包计入 unknown_count。",
    )
    _add_db_options(parse_parser, suppress=True)
    parse_parser.add_argument("input", help="PCAP/PCAPNG 文件路径")
    parse_parser.add_argument("-o", "--output", metavar="PATH", help="解析结果 JSON 输出文件（默认标准输出）")
    parse_parser.add_argument("--limit", type=_positive_int, default=None, help="最多读取前 N 个数据包")
    parse_parser.add_argument(
        "--max-http-path-length",
        type=_positive_int,
        default=None,
        help="HTTP 路径保留的最大字符数（默认读取配置）",
    )

    # ---- diagnose ----
    diagnose_parser = subparsers.add_parser(
        "diagnose",
        help="对指定目标执行受控 DNS/TCP/HTTP(S) 探测并分类结果",
        description=(
            "对显式指定的 host/port 执行受控探测，区分 DNS 解析失败、端口拒绝、连接超时、"
            "TLS 异常、HTTP 响应异常与成功响应。不会扫描其它端口或主机。"
        ),
        epilog="退出码：0=全部探测成功；2=存在探测失败（结果仍完整输出）；1=用法或内部错误。",
    )
    _add_db_options(diagnose_parser, suppress=True)
    diagnose_parser.add_argument("--host", required=True, help="目标主机名或 IP（仅限已授权的测试目标）")
    diagnose_parser.add_argument("--port", type=_port, default=None, help="目标端口（默认按协议：dns=53,tcp=80,http=80,https=443）")
    diagnose_parser.add_argument(
        "--protocol",
        choices=("dns", "tcp", "http", "https"),
        default="http",
        help="探测方式（默认 http）",
    )
    diagnose_parser.add_argument(
        "--timeout",
        type=_positive_float,
        default=None,
        metavar="SECONDS",
        help="各阶段超时上限（默认读取配置，3 秒）",
    )
    diagnose_parser.add_argument("--path", default=None, help="HTTP(S) 请求路径（默认 /；仅发送，不输出查询参数）")
    diagnose_parser.add_argument("--count", type=_positive_int, default=1, help="探测次数（默认 1）")
    diagnose_parser.add_argument(
        "--interval",
        type=_nonnegative_float,
        default=None,
        metavar="SECONDS",
        help="相邻探测间隔（默认读取配置）",
    )
    diagnose_parser.add_argument("--format", choices=("json", "text"), default="json", help="输出格式（默认 json）")
    diagnose_parser.add_argument("-o", "--output", metavar="PATH", help="输出文件（默认标准输出）")

    # ---- report / analyze ----
    report_parser = subparsers.add_parser(
        "report",
        aliases=["analyze"],
        help="生成指标统计与诊断报告（Markdown + CSV）；analyze 为等价别名",
        description="使用 pandas 统计解析结果，生成 Markdown 报告与 CSV 表格，并给出分子/分母/口径。",
    )
    _add_db_options(report_parser, suppress=True)
    report_parser.add_argument("input", help="PCAP/PCAPNG 文件或 parse 生成的 JSON")
    report_parser.add_argument("-d", "--output-dir", default=None, metavar="DIR", help="报告输出目录（默认 reports/）")
    report_parser.add_argument("--top", type=_positive_int, default=None, help="Top N 会话/域名数量（默认读取配置）")
    report_parser.add_argument("--title", default=None, help="报告标题（默认使用输入文件名）")
    report_parser.add_argument("--probes", metavar="PATH", help="可选：diagnose 生成的 JSON，用于附加受控探测统计")
    report_parser.add_argument("--no-csv", action="store_true", help="不导出 CSV 表格")

    return parser


def _resolve_db_path(args: argparse.Namespace, settings: dict[str, Any]) -> str | None:
    if getattr(args, "no_db", False):
        return None
    if os.environ.get("NETLENS_NO_DB", "").strip().lower() in {"1", "true", "yes", "on"}:
        return None
    value = getattr(args, "db", None) or os.environ.get("NETLENS_DB")
    if not value:
        value = settings.get("database", {}).get("path", "data/netlens.db")
    return str(value)


def _write_output(text: str, output: str | None) -> None:
    payload = text if text.endswith("\n") else text + "\n"
    if output:
        path = Path(output)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(payload, encoding="utf-8")
    else:
        sys.stdout.write(payload)


def _public_path(path: str) -> str:
    return (path.split("#", 1)[0].split("?", 1)[0] or "/")[:200]


def _save_db(
    ctx: CliContext,
    *,
    kind: str,
    input_name: str | None = None,
    parameters: dict[str, Any] | None = None,
    summary: dict[str, Any] | None = None,
    probes: list[dict[str, Any]] | None = None,
) -> None:
    if not ctx.db_path:
        return
    try:
        batch_id = save_batch(
            ctx.db_path,
            kind,
            input_name=input_name,
            parameters=parameters,
            summary=summary,
            probes=probes,
        )
        ctx.logger.info("已写入 SQLite 批次 #%s (%s)", batch_id, kind)
    except Exception as exc:  # noqa: BLE001 - 存储失败不应影响主结果
        ctx.logger.warning("写入 SQLite 失败（不影响本次结果）: %s", exc)


def _cmd_collect(args: argparse.Namespace, ctx: CliContext) -> int:
    from netlens.collect import collect_network, export_csv

    timeout = (
        float(args.timeout)
        if args.timeout is not None
        else float(ctx.settings.get("collect", {}).get("command_timeout_seconds", 5.0))
    )
    data = collect_network(command_timeout=timeout)
    if args.csv_dir:
        try:
            files = export_csv(data, args.csv_dir)
        except OSError as exc:
            raise CliError(f"导出 CSV 失败: {exc}") from exc
        data["csv_files"] = [Path(item).name for item in files]
    for warning in data.get("warnings", []):
        ctx.logger.warning("%s", warning)
    summary = {
        "interface_count": data["statistics"].get("interface_count"),
        "socket_count": data["statistics"].get("socket_count"),
        "listening_port_count": data["statistics"].get("listening_port_count"),
        "route_count": len(data.get("routes", [])),
        "tool_error_count": len(data.get("tool_errors", [])),
        "warning_count": len(data.get("warnings", [])),
    }
    _save_db(ctx, kind="collect", parameters={"timeout_s": timeout}, summary=summary)
    _write_output(json.dumps(data, ensure_ascii=False, indent=2), args.output)
    return 0


def _cmd_parse(args: argparse.Namespace, ctx: CliContext) -> int:
    from netlens.packet_parser import PcapParseError, parse_pcap

    max_path = (
        int(args.max_http_path_length)
        if args.max_http_path_length is not None
        else int(ctx.settings.get("parser", {}).get("max_http_path_length", 120))
    )
    try:
        result = parse_pcap(args.input, limit=args.limit, max_http_path_length=max_path)
    except PcapParseError as exc:
        raise CliError(str(exc)) from exc
    for warning in result.warnings:
        ctx.logger.warning("%s", warning)
    if result.file_error is None:
        _save_db(
            ctx,
            kind="parse",
            input_name=result.input,
            parameters={"limit": args.limit, "max_http_path_length": max_path},
            summary={
                "packet_count": result.packet_count,
                "parsed_count": result.parsed_count,
                "unknown_count": result.unknown_count,
                "parse_duration_ms": result.parse_duration_ms,
                "truncated_by_limit": result.truncated_by_limit,
            },
        )
    _write_output(json.dumps(result.to_dict(), ensure_ascii=False, indent=2), args.output)
    if result.file_error:
        print(f"错误: {result.file_error}", file=sys.stderr)
        return 1
    return 0


def _cmd_diagnose(args: argparse.Namespace, ctx: CliContext) -> int:
    from netlens.probe import (
        PROTOCOL_DEFAULT_PORTS,
        ProbeValidationError,
        render_results_text,
        run_probes,
        summarize_probe_results,
    )

    protocol = args.protocol
    port = args.port if args.port is not None else PROTOCOL_DEFAULT_PORTS[protocol]
    timeout = (
        float(args.timeout)
        if args.timeout is not None
        else float(ctx.settings.get("probe", {}).get("timeout_seconds", 3.0))
    )
    path = args.path if args.path is not None else str(ctx.settings.get("probe", {}).get("http_path", "/"))
    interval = (
        float(args.interval)
        if args.interval is not None
        else float(ctx.settings.get("probe", {}).get("interval_seconds", 0.1))
    )
    host = args.host.strip()
    try:
        results: list[ProbeResult] = run_probes(
            host,
            port,
            protocol=protocol,
            timeout=timeout,
            path=path,
            count=args.count,
            interval=interval,
        )
    except ProbeValidationError as exc:
        raise CliError(str(exc)) from exc

    summary = summarize_probe_results(results)
    payload = {
        "schema_version": SCHEMA_VERSION,
        "tool": "netlens",
        "command": "diagnose",
        "generated_at": utc_now_iso(),
        "target": {"host": host, "port": port, "protocol": protocol},
        "parameters": {
            "timeout_s": timeout,
            "count": args.count,
            "interval_s": interval,
            "path": _public_path(path) if protocol in ("http", "https") else None,
        },
        "summary": summary,
        "results": [item.to_dict() for item in results],
    }
    text = (
        render_results_text(payload)
        if args.format == "text"
        else json.dumps(payload, ensure_ascii=False, indent=2)
    )
    try:
        _write_output(text, args.output)
    except OSError as exc:
        raise CliError(f"写入输出失败: {exc}") from exc
    _save_db(
        ctx,
        kind="diagnose",
        parameters={"target": payload["target"], "parameters": payload["parameters"]},
        summary=summary,
        probes=payload["results"],
    )
    return 0 if summary["failed"] == 0 else 2


def _cmd_report(args: argparse.Namespace, ctx: CliContext) -> int:
    from netlens.report import ReportError, generate_report

    output_dir = args.output_dir or str(ctx.settings.get("reports", {}).get("dir", "reports"))
    top_n = args.top if args.top is not None else int(ctx.settings.get("reports", {}).get("top_n", 10))
    try:
        artifacts = generate_report(
            args.input,
            output_dir,
            top_n=top_n,
            title=args.title,
            probes_path=args.probes,
            write_csv=not args.no_csv,
        )
    except ReportError as exc:
        raise CliError(str(exc)) from exc
    except OSError as exc:
        raise CliError(f"写入报告失败: {exc}") from exc

    summary = artifacts.summary
    _save_db(
        ctx,
        kind="report",
        input_name=Path(args.input).name,
        parameters={"top_n": top_n, "probes": Path(args.probes).name if args.probes else None},
        summary=summary,
    )
    output = {
        "tool": "netlens",
        "command": "report",
        "report": str(artifacts.report_path),
        "csv_dir": str(artifacts.report_path.parent / f"{artifacts.report_path.name.removesuffix('_report.md')}_tables")
        if artifacts.csv_paths
        else None,
        "csv_files": {name: str(path) for name, path in artifacts.csv_paths.items()},
        "summary": summary,
    }
    _write_output(json.dumps(output, ensure_ascii=False, indent=2), None)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 0

    settings = load_settings()
    logger = setup_logging(verbose=int(getattr(args, "verbose", 0)), log_file=getattr(args, "log_file", None))
    ctx = CliContext(settings=settings, db_path=_resolve_db_path(args, settings), logger=logger)

    command = "report" if args.command == "analyze" else args.command
    handlers = {
        "collect": _cmd_collect,
        "parse": _cmd_parse,
        "diagnose": _cmd_diagnose,
        "report": _cmd_report,
    }
    handler = handlers.get(command)
    if handler is None:
        parser.print_help()
        return 2
    try:
        return handler(args, ctx)
    except (CliError, ExternalCommandError) as exc:
        print(f"错误: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("已中断", file=sys.stderr)
        return 130
    except BrokenPipeError:
        return 0
    except Exception as exc:  # noqa: BLE001 - 命令行统一错误出口
        logger.debug("未预期错误", exc_info=True)
        print(f"错误: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
