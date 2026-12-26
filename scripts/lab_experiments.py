#!/usr/bin/env python3
"""在 NetLens 隔离实验客户端容器内执行受控流量、抓包与 tc netem 实验。

约束：
- 只使用 client 容器自己的 eth0，只访问实验网络内的 172.28.0.10 / 172.28.0.53；
- 仅依赖 Python 标准库；诊断流量由挂载进来的 `python -m netlens diagnose` 产生；
- tc netem 只作用于容器 eth0 出方向，并在 finally 中清理；
- 缺少 tcpdump/tc 或权限不足时写入 environment_limitation，不伪造数据。
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import platform
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

WEB_IP = "172.28.0.10"
LAB_DOMAIN = "web.netlens.lab"
MISSING_DOMAIN = "missing.netlens.lab"

DEFAULT_RAW_NAMES = {
    "normal": "exp_a_normal",
    "refused-port": "exp_b_refused_port",
    "service-down": "exp_b_service_down",
    "netem": "exp_c_netem",
    "dns": "exp_d_dns",
}


class ExperimentError(RuntimeError):
    """实验执行失败。"""


class EnvironmentLimitation(ExperimentError):
    """当前容器环境缺少所需能力（工具、权限等）。"""


def which_required(tool: str, hint: str = "") -> str:
    path = shutil.which(tool)
    if not path:
        message = f"未找到必需命令 '{tool}'。{hint}".strip()
        raise EnvironmentLimitation(message)
    return path


def tool_version(tool: str, args: tuple[str, ...] = ("--version",)) -> str | None:
    path = shutil.which(tool)
    if not path:
        return None
    try:
        completed = subprocess.run(
            [path, *args], capture_output=True, text=True, timeout=5, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"error: {exc}"
    output = (completed.stdout or completed.stderr or "").strip().splitlines()
    return output[0][:160] if output else None


def environment_info() -> dict[str, Any]:
    return {
        "hostname": socket.gethostname(),
        "kernel": platform.release(),
        "python": platform.python_version(),
        "uid": os.getuid(),
        "tcpdump": tool_version("tcpdump"),
        "tc": tool_version("tc", ("-V",)),
    }


def write_raw(out_dir: Path, raw_name: str, payload: dict[str, Any]) -> Path:
    target = out_dir / "raw" / f"{raw_name}.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return target


class Capture:
    """在 client 容器 eth0 上运行 tcpdump，并把 PCAP 写入挂载的 /out/pcap。"""

    def __init__(self, out_dir: Path, name: str, bpf: str) -> None:
        self.pcap_path = out_dir / "pcap" / f"{name}.pcap"
        self.log_path = out_dir / "pcap" / f"{name}.tcpdump.log"
        self.display_path = f"pcap/{name}.pcap"
        self.bpf = bpf
        self.command = ""
        self._proc: subprocess.Popen[bytes] | None = None
        self._log_handle: Any = None

    def start(self) -> Capture:
        tcpdump = which_required(
            "tcpdump", "请在实验镜像中安装 tcpdump 并授予 NET_RAW / cap_net_raw。"
        )
        self.pcap_path.parent.mkdir(parents=True, exist_ok=True)
        for path in (self.pcap_path, self.log_path):
            if path.exists():
                path.unlink()
        self._log_handle = self.log_path.open("wb")
        command = [
            tcpdump, "-i", "eth0", "-n", "-s", "0", "-U", "--immediate-mode",
            "-w", str(self.pcap_path), self.bpf,
        ]
        self.command = " ".join(command)
        self._proc = subprocess.Popen(
            command, stdout=subprocess.DEVNULL, stderr=self._log_handle
        )
        time.sleep(0.6)
        if self._proc.poll() is not None:
            self._close_log()
            detail = self.log_tail() or "无 tcpdump 错误输出"
            raise EnvironmentLimitation(
                "tcpdump 无法在容器 eth0 上启动（需要 NET_RAW 权限与有效 BPF 过滤器）: "
                f"{detail}"
            )
        if not self.pcap_path.exists():
            raise EnvironmentLimitation("tcpdump 未生成 PCAP 文件")
        return self

    def stop(self) -> None:
        if self._proc is not None and self._proc.poll() is None:
            # 给 libpcap 一点时间把最后一个包交给 tcpdump，再发送 SIGINT 结束抓包。
            time.sleep(0.2)
            with contextlib.suppress(ProcessLookupError, OSError):
                self._proc.send_signal(signal.SIGINT)
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.terminate()
                with contextlib.suppress(subprocess.TimeoutExpired):
                    self._proc.wait(timeout=3)
        self._close_log()

    def _close_log(self) -> None:
        if self._log_handle is not None:
            with contextlib.suppress(OSError):
                self._log_handle.close()
            self._log_handle = None

    def log_tail(self, max_chars: int = 600) -> str:
        try:
            text = self.log_path.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            return ""
        return text[-max_chars:]

    def metadata(self) -> dict[str, Any]:
        size = self.pcap_path.stat().st_size if self.pcap_path.exists() else None
        return {
            "pcap": self.display_path,
            "filter": self.bpf,
            "command": self.command,
            "pcap_size_bytes": size,
            "tcpdump_log_tail": self.log_tail(),
        }

    def __enter__(self) -> Capture:
        return self.start()

    def __exit__(self, *_exc: object) -> bool:
        self.stop()
        return False


def run_netlens(
    host: str,
    port: int,
    protocol: str,
    *,
    timeout: float = 3.0,
    count: int = 1,
    interval: float = 0.1,
    path: str | None = None,
) -> dict[str, Any]:
    """调用本项目的 diagnose 子命令并收集 JSON 结果（退出码 2 表示探测失败，属正常结果）。"""

    command = [
        sys.executable,
        "-m",
        "netlens",
        "--no-db",
        "diagnose",
        "--host",
        host,
        "--port",
        str(port),
        "--protocol",
        protocol,
        "--timeout",
        str(timeout),
        "--count",
        str(count),
        "--interval",
        str(interval),
        "--format",
        "json",
    ]
    if path is not None:
        command.extend(["--path", path])
    hard_timeout = max(20.0, count * (2.0 * timeout + 1.0 + interval) + 15.0)
    started = time.perf_counter()
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=hard_timeout,
            check=False,
            env=os.environ.copy(),
        )
    except subprocess.TimeoutExpired as exc:
        raise ExperimentError(f"diagnose 子进程超过 {hard_timeout:.0f}s 未返回") from exc
    wall_ms = round((time.perf_counter() - started) * 1000, 3)
    if completed.returncode not in (0, 2):
        detail = (completed.stderr or completed.stdout or "").strip()[:400]
        raise ExperimentError(f"diagnose 执行失败 (exit={completed.returncode}): {detail}")
    try:
        payload = json.loads(completed.stdout)
    except ValueError as exc:
        raise ExperimentError(f"diagnose 输出不是合法 JSON: {completed.stdout[:200]!r}") from exc
    return {
        "command": " ".join(command),
        "exit_code": completed.returncode,
        "wall_time_ms": wall_ms,
        "payload": payload,
    }


def mode_normal(out_dir: Path) -> dict[str, Any]:
    capture = Capture(out_dir, "exp_a_normal", "host 172.28.0.10 or udp port 53")
    runs: list[dict[str, Any]] = []
    with capture:
        runs.append(run_netlens(LAB_DOMAIN, 80, "http", timeout=3.0, path="/"))
        runs.append(run_netlens(LAB_DOMAIN, 80, "http", timeout=3.0, path="/health"))
        runs.append(run_netlens(LAB_DOMAIN, 8080, "http", timeout=3.0, path="/"))
    return {
        "name": "实验 A：正常 HTTP 通信（含 DNS 与 8080 非标准端口明文 HTTP）",
        "capture": capture.metadata(),
        "runs": runs,
    }


def mode_refused_port(out_dir: Path) -> dict[str, Any]:
    capture = Capture(out_dir, "exp_b_refused_port", "tcp port 8081")
    with capture:
        tcp_run = run_netlens(LAB_DOMAIN, 8081, "tcp", timeout=2.0, count=2, interval=0.1)
        http_run = run_netlens(LAB_DOMAIN, 8081, "http", timeout=2.0, count=1, path="/")
    return {
        "name": "实验 B-1：访问未监听端口 8081（服务仍在 80 端口运行）",
        "capture": capture.metadata(),
        "runs": [tcp_run, http_run],
    }


def mode_service_down(out_dir: Path) -> dict[str, Any]:
    # web 容器被停止后 172.28.0.10 不再响应 ARP；抓取 host 过滤器的全部帧（含 ARP，解析为 UNKNOWN），
    # 以记录“无 TCP SYN/无 RST”的现场，并验证 diagnose 将连接超时与端口拒绝区分开。
    capture = Capture(out_dir, "exp_b_service_down", "host 172.28.0.10")
    with capture:
        tcp_run = run_netlens(LAB_DOMAIN, 80, "tcp", timeout=2.0, count=2, interval=0.1)
        http_run = run_netlens(LAB_DOMAIN, 80, "http", timeout=2.0, count=1, path="/")
    return {
        "name": "实验 B-2：停止 web 容器（目标服务不可达）后访问 80 端口",
        "capture": capture.metadata(),
        "runs": [tcp_run, http_run],
    }


def mode_dns(out_dir: Path) -> dict[str, Any]:
    capture = Capture(out_dir, "exp_d_dns", "udp port 53")
    with capture:
        existing = run_netlens(LAB_DOMAIN, 80, "dns", timeout=2.0)
        missing = run_netlens(MISSING_DOMAIN, 80, "dns", timeout=2.0)
    return {
        "name": "可选实验 D：受控 DNS 正常解析与 NXDOMAIN 失败",
        "capture": capture.metadata(),
        "runs": [existing, missing],
    }


def _tc(args: list[str]) -> subprocess.CompletedProcess[str]:
    tc = which_required("tc", "需要 iproute2 与容器内 NET_ADMIN 权限。")
    try:
        return subprocess.run(
            [tc, *args], capture_output=True, text=True, timeout=10, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return subprocess.CompletedProcess([tc, *args], 127, "", f"{type(exc).__name__}: {exc}")


def _tc_summary(completed: subprocess.CompletedProcess[str], command: list[str]) -> dict[str, Any]:
    return {
        "command": " ".join(command),
        "returncode": completed.returncode,
        "stdout": (completed.stdout or "").strip()[:800],
        "stderr": (completed.stderr or "").strip()[:800],
    }


def mode_netem(out_dir: Path) -> dict[str, Any]:
    """先采集基线，再在 client eth0 出方向注入 netem 时延+丢包并重复相同探测。"""

    params = {
        "attempts": 12,
        "timeout_s": 1.0,
        "interval_s": 0.05,
        "delay": "100ms",
        "jitter": "10ms",
        "loss": "35%",
        "target_host": WEB_IP,
        "target_port": 80,
        "protocol": "http",
        "path": "/health",
    }
    bpf = "tcp port 80 and host 172.28.0.10"

    baseline_capture = Capture(out_dir, "exp_c_baseline", bpf)
    with baseline_capture:
        baseline = run_netlens(
            WEB_IP,
            80,
            "http",
            timeout=params["timeout_s"],
            count=params["attempts"],
            interval=params["interval_s"],
            path="/health",
        )

    qdisc_before = _tc(["qdisc", "show", "dev", "eth0"])
    apply_cmd = [
        "qdisc", "replace", "dev", "eth0", "root", "netem",
        "delay", params["delay"], params["jitter"], "loss", params["loss"],
    ]
    applied = _tc(apply_cmd)
    show_after_apply = _tc(["qdisc", "show", "dev", "eth0"])
    netem_applied = applied.returncode == 0 and "netem" in (show_after_apply.stdout or "")
    tc_info: dict[str, Any] = {
        "qdisc_before": _tc_summary(qdisc_before, ["qdisc", "show", "dev", "eth0"]),
        "apply": _tc_summary(applied, apply_cmd),
        "show_after_apply": _tc_summary(show_after_apply, ["qdisc", "show", "dev", "eth0"]),
        "cleanup": None,
        "show_after_cleanup": None,
    }
    raw: dict[str, Any] = {
        "name": "实验 C：tc netem 时延与丢包对比（仅 client 容器 eth0 出方向）",
        "parameters": params,
        "baseline_capture": baseline_capture.metadata(),
        "baseline": baseline,
        "netem_applied": netem_applied,
        "tc": tc_info,
        "impaired_capture": None,
        "impaired": None,
    }
    if not netem_applied:
        detail = (applied.stderr or applied.stdout or show_after_apply.stderr or "").strip()
        raw["environment_limitation"] = (
            "tc netem 注入失败（需要 NET_ADMIN 且容器内 tc 可用），未执行受损阶段: "
            f"{detail[:300]}"
        )
        return raw

    try:
        impaired_capture = Capture(out_dir, "exp_c_netem", bpf)
        with impaired_capture:
            impaired = run_netlens(
                WEB_IP,
                80,
                "http",
                timeout=params["timeout_s"],
                count=params["attempts"],
                interval=params["interval_s"],
                path="/health",
            )
        raw["impaired_capture"] = impaired_capture.metadata()
        raw["impaired"] = impaired
    finally:
        cleanup_cmd = ["qdisc", "del", "dev", "eth0", "root"]
        cleanup = _tc(cleanup_cmd)
        show_after_cleanup = _tc(["qdisc", "show", "dev", "eth0"])
        tc_info["cleanup"] = _tc_summary(cleanup, cleanup_cmd)
        tc_info["show_after_cleanup"] = _tc_summary(
            show_after_cleanup, ["qdisc", "show", "dev", "eth0"]
        )
        tc_info["netem_removed"] = "netem" not in (show_after_cleanup.stdout or "")
    return raw


def _brief(raw: dict[str, Any]) -> dict[str, Any]:
    runs: list[dict[str, Any]] = []
    for key in ("runs", "baseline", "impaired"):
        value = raw.get(key)
        if isinstance(value, list):
            runs.extend(value)
        elif isinstance(value, dict) and "payload" in value:
            runs.append(value)
    summaries = []
    for run in runs:
        payload = run["payload"]
        target = payload["target"]
        summary = payload["summary"]
        summaries.append(
            {
                "target": f"{target['protocol']}://{target['host']}:{target['port']}",
                "total": summary["total"],
                "success": summary["success"],
                "failed": summary["failed"],
                "categories": summary["categories"],
            }
        )
    return {
        "experiment": raw.get("experiment"),
        "ok": raw.get("ok"),
        "netem_applied": raw.get("netem_applied"),
        "summaries": summaries,
        "environment_limitation": raw.get("environment_limitation"),
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="NetLens 隔离实验客户端驱动")
    parser.add_argument("mode", choices=tuple(DEFAULT_RAW_NAMES))
    parser.add_argument("--out-dir", default="/out", help="挂载到宿主 reports/exp 的输出目录")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    out_dir = Path(args.out_dir)
    (out_dir / "pcap").mkdir(parents=True, exist_ok=True)
    (out_dir / "raw").mkdir(parents=True, exist_ok=True)
    raw_name = DEFAULT_RAW_NAMES[args.mode]
    handlers = {
        "normal": mode_normal,
        "refused-port": mode_refused_port,
        "service-down": mode_service_down,
        "dns": mode_dns,
        "netem": mode_netem,
    }
    started = time.perf_counter()
    try:
        raw = handlers[args.mode](out_dir)
    except EnvironmentLimitation as exc:
        raw = {
            "experiment": args.mode,
            "ok": False,
            "environment_limitation": str(exc),
        }
        raw["environment"] = environment_info()
        raw["duration_s"] = round(time.perf_counter() - started, 3)
        write_raw(out_dir, raw_name, raw)
        print(f"[environment-limitation] {exc}", file=sys.stderr)
        return 3
    except ExperimentError as exc:
        raw = {"experiment": args.mode, "ok": False, "error": str(exc)}
        raw["environment"] = environment_info()
        raw["duration_s"] = round(time.perf_counter() - started, 3)
        write_raw(out_dir, raw_name, raw)
        print(f"[error] {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001 - 驱动脚本失败也要留下可诊断记录
        raw = {
            "experiment": args.mode,
            "ok": False,
            "error": f"{type(exc).__name__}: {exc}",
        }
        raw["environment"] = environment_info()
        raw["duration_s"] = round(time.perf_counter() - started, 3)
        write_raw(out_dir, raw_name, raw)
        print(f"[error] {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    raw["experiment"] = args.mode
    raw["environment"] = environment_info()
    raw["duration_s"] = round(time.perf_counter() - started, 3)
    raw["ok"] = "environment_limitation" not in raw and "error" not in raw
    write_raw(out_dir, raw_name, raw)
    print(json.dumps(_brief(raw), ensure_ascii=False))
    if "environment_limitation" in raw:
        print(f"[environment-limitation] {raw['environment_limitation']}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
