#!/usr/bin/env bash
# 停止并移除 NetLens 隔离实验环境（不删除 reports/exp 下的实验结果）。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
export LAB_UID="${LAB_UID:-$(id -u)}"
export LAB_GID="${LAB_GID:-$(id -g)}"

docker compose -f "$ROOT/deploy/docker-compose.yml" -p netlens-lab down --remove-orphans -t 5
echo "[lab_down] 已移除 netlens-lab 容器与网络。"
