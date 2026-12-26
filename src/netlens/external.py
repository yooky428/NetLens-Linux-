"""外部命令调用封装：命令缺失、超时和非零退出码都转换为清晰错误。"""

from __future__ import annotations

import shutil
import subprocess


class ExternalCommandError(RuntimeError):
    """外部命令不可用或执行失败。"""

    def __init__(self, tool: str, message: str) -> None:
        super().__init__(message)
        self.tool = tool
        self.message = message


def find_command(tool: str, hint: str = "") -> str:
    """返回命令绝对路径；找不到时抛出带安装提示的 :class:`ExternalCommandError`。"""

    path = shutil.which(tool)
    if not path:
        suffix = f" {hint}" if hint else ""
        raise ExternalCommandError(
            tool,
            f"未找到必需的命令 '{tool}'，请先安装并确保其在 PATH 中可执行。{suffix}".strip(),
        )
    return path


def run_external(
    args: list[str],
    *,
    timeout: float = 10.0,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    """安全执行外部命令（不经过 shell），失败时给出明确原因。"""

    if not args:
        raise ValueError("args 不能为空")
    tool = args[0]
    executable = find_command(tool)
    try:
        completed = subprocess.run(  # noqa: S603 - 参数列表执行，未使用 shell
            [executable, *args[1:]],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ExternalCommandError(tool, f"命令 '{tool}' 执行超时（超过 {timeout:g} 秒）。") from exc
    except OSError as exc:
        raise ExternalCommandError(tool, f"无法执行命令 '{tool}'：{exc}") from exc
    if check and completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip().splitlines()
        reason = detail[-1][:200] if detail else "无错误输出"
        raise ExternalCommandError(
            tool,
            f"命令 '{tool}' 退出码 {completed.returncode}：{reason}",
        )
    return completed
