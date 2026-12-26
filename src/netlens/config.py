"""读取 ``config/settings.yaml``，缺失或无效时回退到内置默认值。"""

from __future__ import annotations

import copy
import os
from pathlib import Path
from typing import Any

DEFAULT_SETTINGS: dict[str, Any] = {
    "project": "netlens",
    "database": {"path": "data/netlens.db"},
    "reports": {"dir": "reports", "top_n": 10},
    "probe": {
        "timeout_seconds": 3.0,
        "http_path": "/",
        "user_agent": "NetLens/0.1",
        "interval_seconds": 0.1,
    },
    "collect": {"command_timeout_seconds": 5.0},
    "parser": {"max_http_path_length": 120},
}


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    result = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = value
    return result


def _candidate_paths() -> list[Path]:
    paths: list[Path] = []
    env_path = os.environ.get("NETLENS_CONFIG")
    if env_path:
        paths.append(Path(env_path))
    paths.append(Path.cwd() / "config" / "settings.yaml")
    # src/netlens/config.py -> 项目根目录
    paths.append(Path(__file__).resolve().parents[2] / "config" / "settings.yaml")
    return paths


def load_settings(path: str | Path | None = None) -> dict[str, Any]:
    """加载配置；YAML 解析失败时静默回退默认值，避免阻断诊断功能。"""

    settings = copy.deepcopy(DEFAULT_SETTINGS)
    target: Path | None = Path(path) if path else None
    if target is None:
        for candidate in _candidate_paths():
            if candidate.is_file():
                target = candidate
                break
    if target is None or not target.is_file():
        return settings
    try:
        import yaml
    except ImportError:
        return settings
    try:
        loaded = yaml.safe_load(target.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return settings
    if isinstance(loaded, dict):
        settings = _deep_merge(settings, loaded)
    return settings
