#!/usr/bin/env bash
# 启动 NetLens 隔离实验环境（internal Docker 网络；不触碰宿主机网络配置）。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
export LAB_UID="${LAB_UID:-$(id -u)}"
export LAB_GID="${LAB_GID:-$(id -g)}"

COMPOSE_FILE="$ROOT/deploy/docker-compose.yml"
if ! command -v docker >/dev/null 2>&1; then
    echo "错误: 未找到 docker 命令，请先安装 Docker。" >&2
    exit 1
fi
if ! docker compose version >/dev/null 2>&1; then
    echo "错误: 未找到 docker compose 插件（需要 Docker Compose v2+）。" >&2
    exit 1
fi

mkdir -p "$ROOT/reports/exp/pcap" "$ROOT/reports/exp/raw"

echo "[lab_up] 构建并启动隔离实验环境（project=netlens-lab, network=netlens-lab-net 172.28.0.0/24 internal）"
docker compose -f "$COMPOSE_FILE" -p netlens-lab up -d --build --wait --wait-timeout 180

echo "[lab_up] 从 client 容器验证受控 DNS 与 HTTP 目标"
docker compose -f "$COMPOSE_FILE" -p netlens-lab exec -T client python - <<'PY'
import socket
import urllib.request

address = socket.gethostbyname("web.netlens.lab")
if address != "172.28.0.10":
    raise SystemExit(f"unexpected DNS answer: {address}")
with urllib.request.urlopen("http://web.netlens.lab/health", timeout=3) as response:
    if response.status != 200:
        raise SystemExit(f"unexpected HTTP status: {response.status}")
print(f"[lab_up] web.netlens.lab -> {address}, HTTP /health -> 200")
PY

docker compose -f "$COMPOSE_FILE" -p netlens-lab ps
echo "[lab_up] 隔离实验环境已就绪；仅实验网络 172.28.0.0/24 内的容器互相通信。"
