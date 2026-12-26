#!/usr/bin/env bash
# 执行 NetLens 三个受控实验（以及可选的实验 D），解析实际抓包并生成报告。
# 全部抓包、tc netem 与探测都限制在隔离 Docker 实验网络内，不触碰宿主机网络。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
export LAB_UID="${LAB_UID:-$(id -u)}"
export LAB_GID="${LAB_GID:-$(id -g)}"

PY="$ROOT/.venv/bin/python"
if [ ! -x "$PY" ]; then
    PY="${PYTHON:-python3}"
fi
if ! "$PY" -c 'import netlens, scapy, pandas' >/dev/null 2>&1; then
    echo "错误: 当前 Python 解释器（$PY）缺少 netlens/scapy/pandas。" >&2
    echo "请先执行: python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'" >&2
    exit 1
fi

COMPOSE=(docker compose -f "$ROOT/deploy/docker-compose.yml" -p netlens-lab)
EXP="$ROOT/reports/exp"

# 只清理本项目自己的实验产物目录（reports/ 已在 .gitignore 中忽略）。
rm -rf "$EXP/pcap" "$EXP/raw" "$EXP/reports" "$EXP/netlens.db" \
       "$EXP/summary.md" "$EXP/summary.json" "$EXP/timing.json"
mkdir -p "$EXP/pcap" "$EXP/raw" "$EXP/reports"

"$ROOT/scripts/lab_up.sh"

START_EPOCH=$(date +%s)
START_NS=$(date +%s%N)

run_mode() {
    local mode="$1"
    echo "[run_experiments] 执行 driver mode=$mode"
    set +e
    "${COMPOSE[@]}" exec -T client python /lab/lab_experiments.py "$mode" --out-dir /out
    local rc=$?
    set -e
    if [ "$rc" -ne 0 ]; then
        echo "[run_experiments] 警告: mode=$mode 退出码 $rc；请检查 reports/exp/raw 中的 environment_limitation/error 字段" >&2
    fi
}

# 实验 A：正常 HTTP 通信（DNS + 80 端口 + 8080 非标准端口）
run_mode normal

# 实验 B-1：访问未监听端口 8081
run_mode refused-port

# 实验 B-2：停止 web 容器，使目标服务不可达（预期 diagnose 报 tcp_timeout）
echo "[run_experiments] 停止 web 容器（仅影响隔离实验网络）"
"${COMPOSE[@]}" stop web >/dev/null
sleep 1
run_mode service-down
echo "[run_experiments] 重新启动 web 容器"
"${COMPOSE[@]}" start web >/dev/null
"${COMPOSE[@]}" exec -T client python - <<'PY'
import time
import urllib.request

for _ in range(60):
    try:
        with urllib.request.urlopen("http://172.28.0.10/health", timeout=1) as response:
            if response.status == 200:
                print("[run_experiments] web 容器已恢复健康（HTTP 200）")
                break
    except Exception:
        time.sleep(0.25)
else:
    raise SystemExit("web 容器未能恢复健康，停止后续实验")
PY

# 实验 C：基线 vs 容器 eth0 出方向 tc netem（100ms±10ms 时延、35% 丢包）
run_mode netem

# 可选实验 D：受控 DNS 正常解析与 NXDOMAIN
run_mode dns

END_EPOCH=$(date +%s)
END_NS=$(date +%s%N)
DRIVER_SECONDS=$((END_EPOCH - START_EPOCH))
DRIVER_MS=$(( (END_NS - START_NS) / 1000000 ))
echo "[run_experiments] 驱动阶段实际耗时: ${DRIVER_SECONDS} 秒（${DRIVER_MS} ms，不含解析与报告生成）"

# 解析每个实际抓到的 PCAP
shopt -s nullglob
for pcap in "$EXP"/pcap/*.pcap; do
    stem="$(basename "$pcap" .pcap)"
    echo "[run_experiments] parse $stem"
    if ! "$PY" -m netlens --db "$EXP/netlens.db" parse "$pcap" \
        --output "$EXP/raw/${stem}_parsed.json" >/dev/null; then
        echo "[run_experiments] 警告: 解析 $stem 失败" >&2
    fi
done

# 从 driver 原始 JSON 中提取 diagnose 结果，供 report --probes 使用
"$PY" "$ROOT/scripts/summarize_experiments.py" --exp-dir "$EXP" --probes-only

# 为每个 PCAP 生成 Markdown 报告和 CSV 表格（写入 reports/，已被忽略）
for pcap in "$EXP"/pcap/*.pcap; do
    stem="$(basename "$pcap" .pcap)"
    probes="$EXP/raw/${stem}_probes.json"
    echo "[run_experiments] report $stem"
    if [ -f "$probes" ]; then
        "$PY" -m netlens --db "$EXP/netlens.db" report "$pcap" \
            --output-dir "$EXP/reports" --probes "$probes" --title "$stem" >/dev/null \
            || echo "[run_experiments] 警告: 生成 $stem 报告失败" >&2
    else
        "$PY" -m netlens --db "$EXP/netlens.db" report "$pcap" \
            --output-dir "$EXP/reports" --title "$stem" >/dev/null \
            || echo "[run_experiments] 警告: 生成 $stem 报告失败" >&2
    fi
done

"$PY" "$ROOT/scripts/summarize_experiments.py" --exp-dir "$EXP"
printf '{"driver_phase_seconds": %s, "driver_phase_ms": %s, "recorded_at": "%s"}\n' \
    "$DRIVER_SECONDS" "$DRIVER_MS" "$(date -u +%FT%TZ)" > "$EXP/timing.json"

echo "[run_experiments] 完成。报告: $EXP/reports ；摘要: $EXP/summary.md ；原始数据: $EXP/raw"
echo "[run_experiments] 停止并清理实验容器可执行: scripts/lab_down.sh"
