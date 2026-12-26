# NetLens 受控故障实验记录

本文记录在隔离 Docker 实验网络中实际执行的三组必做实验（A、B、C）与可选 DNS 实验（D）。所有数字均来自 **2026-12-25 UTC** 的一次完整运行（`./scripts/run_experiments.sh`），原始 PCAP、JSON、CSV、SQLite 与 Markdown 报告位于被 `.gitignore` 忽略的 `reports/exp/` 下；本文只保留脱敏摘要，不包含载荷、Cookie、Authorization 或真实用户流量。

> 说明：`tc netem` 丢包具有随机性，复现时成功次数、超时次数与重传数量会波动；不要将本文数字当作固定性能指标。

## 1. 实验目标

| 实验 | 目标 | 验证点 |
| --- | --- | --- |
| A 正常 HTTP 通信 | 在受控 web 上产生 DNS、TCP 与明文 HTTP 流量 | SYN、SYN-ACK、ACK、HTTP 请求/响应均可识别；非 80 端口的明文 HTTP 同样被识别 |
| B 服务不可用与错误端口 | 区分"端口拒绝"与"目标不可达/超时" | B-1 访问未监听端口 8081 观察到 RST 与 `tcp_refused`；B-2 停止 web 容器后观察到 `tcp_timeout` 与无响应 SYN |
| C 时延与丢包 | 在独立容器内用 `tc netem` 注入时延和丢包，比较注入前后握手耗时、重传、超时与失败 | 定量比较真实运行结果；解释抓包点与探测口径的差异 |
| D 受控 DNS（可选） | 验证正常解析与 NXDOMAIN 的区分 | `diagnose --protocol dns` 成功/失败；PCAP 中 DNS 查询/响应与响应码统计 |

## 2. 实验环境

| 项目 | 实际值 |
| --- | --- |
| 运行日期（UTC） | 2026-12-25（摘要生成时间 `2026-12-25T05:22:52+00:00`） |
| 宿主机 | Linux `7.0.0-44-generic` x86_64（Ubuntu 24.04 用户态），普通用户 UID 1000 |
| Python（宿主机 `.venv`） | 3.12.3 |
| Scapy / pandas / PyYAML | 2.8.0 / 3.1.2 / 6.0.1 |
| pytest / Ruff | 9.2.0 / 0.17.8 |
| Docker Engine / Docker Compose | 29.10.0 / v5.7.2 |
| 实验 `client` 容器内 Python | 3.12.16 |
| `tcpdump` / `iproute2`（`tc`） | 4.99.5 / 6.15.0（容器内） |
| `web` 镜像 | `nginx:latest`（本地已有镜像；宿主机 nginx 版本为 1.24.0，未在实验中使用） |
| 隔离网络 | `netlens-lab-net`，`172.28.0.0/24`，`internal: true`，不发布宿主机端口 |

### 2.1 为什么使用 Docker 容器

- 宿主机普通用户没有 `tcpdump` 抓包权限（`Operation not permitted`），`sudo` 需要密码，`unshare -Urn` 也不可用；
- 按项目约束，禁止在宿主机默认网卡上抓取个人流量，禁止修改宿主机网卡、路由、防火墙与全局 DNS；
- 因此所有实验都在 `netlens-lab` Compose 项目的独立网络命名空间中完成，`tcpdump` 与 `tc netem` 只操作 `client` 容器自己的 `eth0`；
- `client` 以 UID 1000（与宿主机用户一致）运行，镜像内通过 `setcap` 赋予 `tcpdump` 的 `cap_net_raw,cap_net_admin` 与 `tc` 的 `cap_net_admin`，Compose 仅对 `client` 容器添加 `NET_ADMIN,NET_RAW`；未使用 `--privileged`，未挂载 Docker socket，未访问宿主机网络命名空间。

### 2.2 容器角色与地址

| 服务 | 地址 | 说明 |
| --- | --- | --- |
| `web` | `172.28.0.10` | nginx，提供 80 与 8080 端口的静态页面和 `/health` |
| `dns` | `172.28.0.53` | `scripts/lab_dns.py`：`web.netlens.lab → 172.28.0.10`，其余名称 NXDOMAIN，不向上游转发 |
| `client` | `172.28.0.20` | 通过只读挂载运行 `python -m netlens diagnose`；`tcpdump` 抓 `eth0`；`tc` 只作用于自身 `eth0` |

`client` 的 `/etc/resolv.conf` 从 `deploy/lab/resolv.conf` 只读挂载，仅包含 `nameserver 172.28.0.53` 和 `options timeout:1 attempts:1`；宿主机 `/etc/resolv.conf` 未被修改。

## 3. 执行命令

```bash
# 1) 创建并安装（首次）
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"

# 2) 一键执行：启动隔离环境 -> A/B/C/D -> 解析 -> 报告 -> 摘要
./scripts/run_experiments.sh

# 3) 实验结束后清理容器与网络（reports/exp 保留）
./scripts/lab_down.sh
```

`run_experiments.sh` 内部的关键命令（均可手动复现）：

```bash
# 启动实验环境
./scripts/lab_up.sh

# 在 client 容器内执行各模式（通过 docker compose exec；脚本挂载在 /lab，输出挂载在 /out）
docker compose -f deploy/docker-compose.yml -p netlens-lab exec -T client \
  python /lab/lab_experiments.py normal --out-dir /out

docker compose -f deploy/docker-compose.yml -p netlens-lab exec -T client \
  python /lab/lab_experiments.py refused-port --out-dir /out

# 停止/启动 web 容器（仅实验网络内）
docker compose -f deploy/docker-compose.yml -p netlens-lab stop web
docker compose -f deploy/docker-compose.yml -p netlens-lab exec -T client \
  python /lab/lab_experiments.py service-down --out-dir /out
docker compose -f deploy/docker-compose.yml -p netlens-lab start web

# netem 基线 + 受损（脚本内自动 apply/清理 tc qdisc）
docker compose -f deploy/docker-compose.yml -p netlens-lab exec -T client \
  python /lab/lab_experiments.py netem --out-dir /out

# 可选 DNS 实验
docker compose -f deploy/docker-compose.yml -p netlens-lab exec -T client \
  python /lab/lab_experiments.py dns --out-dir /out
```

`lab_experiments.py` 实际调用的探测命令形如：

```bash
python -m netlens --no-db diagnose --host web.netlens.lab --port 80 \
  --protocol http --timeout 3.0 --count 1 --interval 0.1 --format json --path /
```

宿主机上的解析与报告命令：

```bash
.venv/bin/python -m netlens --db reports/exp/netlens.db \
  parse reports/exp/pcap/exp_a_normal.pcap \
  --output reports/exp/raw/exp_a_normal_parsed.json

.venv/bin/python -m netlens --db reports/exp/netlens.db \
  report reports/exp/pcap/exp_a_normal.pcap \
  --output-dir reports/exp/reports \
  --probes reports/exp/raw/exp_a_normal_probes.json \
  --title exp_a_normal
```

`tcpdump` 在 `client` 容器内以如下形式启动（BPF 过滤器按实验不同）：

```bash
tcpdump -i eth0 -n -s 0 -U --immediate-mode -w /out/pcap/<name>.pcap '<bpf>'
```

## 4. 输入数据

所有输入 PCAP 都是本次在隔离网络中实际抓取的流量，不含任何外部主机或宿主机网卡流量。`tcpdump` 日志末尾的计数如下（三行依次为 captured / received by filter / dropped by kernel）：

| PCAP（`reports/exp/pcap/`） | 抓包 BPF 过滤器 | tcpdump 计数 | 解析结果 |
| --- | --- | --- | --- |
| `exp_a_normal.pcap` | `host 172.28.0.10 or udp port 53` | 46 / 46 / 0 | 46 包，`unknown_count=0` |
| `exp_b_refused_port.pcap` | `tcp port 8081` | 6 / 6 / 0 | 6 包，`unknown_count=0` |
| `exp_b_service_down.pcap` | `host 172.28.0.10` | 6 / 6 / 0 | 6 包，`unknown_count=0` |
| `exp_c_baseline.pcap` | `tcp port 80 and host 172.28.0.10` | 120 / 120 / 0 | 120 包，`unknown_count=0` |
| `exp_c_netem.pcap` | `tcp port 80 and host 172.28.0.10` | 53 / 53 / 0 | 53 包，`unknown_count=0` |
| `exp_d_dns.pcap` | `udp port 53` | 8 / 8 / 0 | 8 包，`unknown_count=0` |

数据范围与边界：

- 所有源/目的地址均为实验私有地址 `172.28.0.0/24`（客户端 `.20`、web `.10`、DNS `.53`）；
- 测试域名只有 `web.netlens.lab` 与 `missing.netlens.lab`；
- HTTP 只访问 nginx 静态页面 `/`、`/health` 与 8080 端口的 `/`，没有认证信息或业务数据；
- 原始 JSON、PCAP、SQLite 与报告都在 `reports/exp/` 下并被 `.gitignore` 忽略，不进入提交内容。

## 5. 实验 A：正常 HTTP 通信

### 5.1 目标与步骤

启动 nginx（80 与 8080 端口）和受控 DNS 后，在 `client` 的 `tcpdump` 抓包期间依次执行 3 次 `diagnose`：

1. `http://web.netlens.lab:80/`（产生 DNS 查询 + TCP 握手 + HTTP 请求/响应）；
2. `http://web.netlens.lab:80/health`；
3. `http://web.netlens.lab:8080/`（非标准端口的明文 HTTP 探针）。

每次探测的 `timeout` 为 3 秒，`count=1`。`diagnose` 的 DNS 解析使用系统 `getaddrinfo`，实际产生 A 与 AAAA 两种查询（实验 DNS 对 AAAA 返回 NODATA，对 A 返回 `172.28.0.10`）。

### 5.2 统计结果（实际运行）

| 指标 | 数值 |
| --- | --- |
| PCAP 总包数 = 已解析 + 未解析 | 46 = 46 + 0 |
| 协议分布 | TCP 34 包 / 3685 字节；DNS 12 包 / 948 字节；总字节 4633 |
| DNS 查询 / 响应 | 6 / 6；A 查询 3、AAAA 查询 3；响应码全部 NOERROR（6/6） |
| TCP 唯一 SYN 尝试 / 握手完成 / 拒绝 / 未响应 | 3 / 3 / 0 / 0 |
| TCP 标志位计数（分母 TCP 34 包） | SYN 6（含 SYN-ACK）、ACK 31、FIN 6、RST 0、PSH 8 |
| 抓包点 RTT（SYN → 匹配 SYN-ACK） | 3 个样本：最小 0.028 ms、均值 0.033 ms、中位数 0.033 ms、P95 0.038 ms、最大 0.038 ms |
| 疑似重传 | 0 / 20 个可重传 TCP 段 |
| HTTP 请求 / 响应 | 3 / 3（全部 200）；方法 GET 3/3；路径 `/` 2/3、`/health` 1/3 |
| 诊断证据（分子 > 0） | 无 |
| `diagnose` 结果 | 3 次全部 `success`，HTTP 状态码均为 200 |
| `diagnose` 各阶段中位数 | DNS 6.964 ms（3 样本）、TCP 建连 0.117 ms（3 样本）、首字节 0.117 ms（3 样本）、总耗时 7.432 ms（3 样本） |

三条探测的实测阶段耗时（ms）：

| # | 目标 | 路径 | DNS | TCP 建连 | 首字节 | 总耗时 | 状态码 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `web.netlens.lab:80` | `/` | 6.964 | 0.125 | 0.136 | 7.432 | 200 |
| 2 | `web.netlens.lab:80` | `/health` | 9.265 | 0.113 | 0.068 | 9.614 | 200 |
| 3 | `web.netlens.lab:8080` | `/` | 6.363 | 0.117 | 0.117 | 6.784 | 200 |

### 5.3 现象解释

- 每次 `getaddrinfo` 都产生一对 A/AAAA 查询与两条响应；实验 DNS 对 `web.netlens.lab` 的 AAAA 返回 NODATA（NOERROR、0 答案），不产生 NXDOMAIN 噪声。
- 抓包中每个 TCP 连接都能看到 `SYN → SYN-ACK → ACK → HTTP GET(ACK,PSH) → HTTP 200(ACK,PSH)` 与后续 ACK/FIN 关闭过程；解析器从首行识别出 `GET /`、`GET /health` 与 8080 端口的 `GET /`，并提取 3 个 200 响应，说明 HTTP 识别不依赖端口号。
- 修正后的重传口径不再把正常连接中的纯 ACK 计为重传，因此干净基线下疑似重传为 0/20。
- `diagnose` 的 DNS 耗时（约 6.4–9.3 ms）主要来自 Docker 用户态网络与受控 DNS 进程响应；TCP 建连与首字节均为亚毫秒级。由于每次 `diagnose` 都是独立 Python 子进程，单次 DNS 耗时占比明显高于传输阶段。

### 5.4 实际耗时与限制

- `lab_experiments.py normal` 实测耗时 **1.487 秒**（包含 tcpdump 启动等待 0.6 秒、3 次 `diagnose` 子进程启动、停止前等待 0.2 秒）。
- 抓包点位于 `client` 容器 `eth0`，每条 DNS/HTTP 流量的源端口由系统临时分配，因此复现时端口和 TCP 初始序列号会不同，但包数结构一致。
- 抓包中不包含任何外部域名或外部地址；AAAA 查询的 NODATA 响应与 A 查询的 NOERROR 响应均计入 DNS 响应统计，这是解析器只按 RCODE 统计的结果。

## 6. 实验 B：服务不可用与错误端口

### 6.1 B-1 访问未监听端口 8081

**步骤**：web 容器仍在运行（80 与 8080 正常），`tcpdump` 过滤 `tcp port 8081`，对 `web.netlens.lab:8081` 执行 2 次 TCP 探测与 1 次 HTTP 探测（`timeout=2` 秒）。

**统计结果（实际运行）**：

| 指标 | 数值 |
| --- | --- |
| `diagnose` 分类 | 3 次全部 `tcp_refused`（`ConnectionRefusedError`）；TCP 探测 2 次、HTTP 探测 1 次 |
| `diagnose` 总耗时 | TCP：7.054 ms、0.549 ms；HTTP：8.325 ms（首次调用含进程启动与 DNS 解析） |
| PCAP 总包数 | 6（全部 TCP，`unknown_count=0`） |
| 唯一 SYN 尝试 / 握手完成 / 拒绝 / 未响应 | 3 / 0 / 3 / 0 |
| 证据 `tcp_refused` | **3 / 3**（唯一 SYN 后收到服务端反向 RST 且无 SYN-ACK） |
| 证据 `tcp_rst` | **3 / 6**（TCP 包中 RST 置位 3 个） |
| 抓包握手明细 | 3 条连接均为 `refused`：SYN 包 #1→RST 包 #2、#3→#4、#5→#6 |
| RTT / 疑似重传 | RTT 0 样本；可重传段 3，无重传（0/3） |

**现象解释**：8081 端口没有进程监听，Linux 协议栈（nginx 容器内网络命名空间）对到达的 SYN 直接回复 `RST,ACK`。`tcpdump` 抓到 `SYN` 与 `RST,ACK` 的成对数据包；`diagnose` 在 TCP 阶段得到 `ConnectionRefusedError`，分类为 `tcp_refused`，而不是笼统的"连接失败"或"超时"。该实验的 `tcp_refused = 3/3` 与 B-2 的 `tcp_syn_unanswered = 3/3` 形成直接对照。

**实际耗时**：`lab_experiments.py refused-port` 实测 **1.369 秒**。

### 6.2 B-2 停止 web 容器（目标不可达）

**步骤**：执行 `docker compose -p netlens-lab stop web` 停止 web 容器（DNS 服务与客户端仍在运行；DNS 仍返回 `172.28.0.10`）。`tcpdump` 过滤 `host 172.28.0.10`，对 `web.netlens.lab:80` 执行 2 次 TCP 探测与 1 次 HTTP 探测（`timeout=2` 秒）。完成后 `docker compose start web` 并等待 `/health` 恢复 200。

**统计结果（实际运行）**：

| 指标 | 数值 |
| --- | --- |
| `diagnose` 分类 | 3 次全部 `tcp_timeout`（`TimeoutError`）；TCP 2 次、HTTP 1 次 |
| `diagnose` 总耗时 | 2009.379 ms、2002.834 ms、2010.291 ms（均达到 2 秒 TCP 建连超时） |
| PCAP 总包数 | 6（全部 TCP，`unknown_count=0`） |
| 唯一 SYN 尝试 / 握手完成 / 拒绝 / 未响应 | 3 / 0 / 0 / 3 |
| 证据 `tcp_syn_unanswered` | **3 / 3**（抓包中既无匹配 SYN-ACK，也无服务端 RST） |
| 证据 `tcp_retransmissions` | **3 / 6** 个可重传段：每次连接尝试的 SYN 在约 1 秒后以相同 sequence number 重传 1 次 |
| 证据 `tcp_rst` | 0 / 6 |
| RTT / HTTP | 无 RTT 样本、无 HTTP 请求/响应 |

**现象解释**：web 容器停止后不再响应，但客户端仍能通过 ARP/邻居表把 SYN 发往原地址，因此抓包中能看到 SYN 重传而无任何响应；`diagnose` 在 TCP 建连阶段等待到 2 秒超时，返回 `tcp_timeout`。这与 B-1 的差异正是 TCP RST 与静默丢包的区别：**端口拒绝**收到 RST（`refused`），**目标不可达/服务停止**没有响应（`unanswered` / `tcp_timeout`）。PCAP 中每次尝试只出现 1 次 SYN 重传（2 秒超时内 Linux 的初始 SYN 重传间隔约 1 秒）。

**实际耗时**：`lab_experiments.py service-down` 实测 **7.392 秒**（3 次探测各等待 2 秒，加上进程启动与抓包等待）。

## 7. 实验 C：tc netem 时延与丢包

### 7.1 目标与参数

比较同一 `client → web` HTTP 探测序列在**无 netem 基线**与**容器 `eth0` 出方向注入 netem** 两种条件下的握手耗时、重传、超时与失败情况。参数：

| 参数 | 值 |
| --- | --- |
| 探测次数 | 12（基线、受损各 12 次，每次独立建连） |
| 单次超时 | 1.0 秒（DNS、TCP、TLS、HTTP 各阶段上限） |
| 探测间隔 | 0.05 秒 |
| 目标 | `172.28.0.10:80`，`http://.../health`（IP 字面量，避免 DNS 受 netem 干扰） |
| netem 命令 | `tc qdisc replace dev eth0 root netem delay 100ms 10ms loss 35%` |
| 作用范围 | 仅 `client` 容器 `eth0` 出方向（不涉及宿主机，也不修改 `web` 容器） |
| 清理命令 | `tc qdisc del dev eth0 root`（`finally` 中执行） |

实际 `tc qdisc show dev eth0` 输出（注入后）：

```text
qdisc netem 8004: root refcnt 33 limit 1000 delay 100ms  10ms loss 35% seed 9528270796152076269
```

清理后输出 `qdisc noqueue 0: root refcnt 2`，原始 JSON 中 `netem_removed=true`。

### 7.2 统计结果（实际运行）

| 指标 | 基线（无 netem） | 受损（netem） |
| --- | --- | --- |
| 探测次数 / 成功 / 失败 | 12 / 12 / 0 | 12 / 4 / 8 |
| 分类 | `success` 12 | `success` 4、`tcp_timeout` 7、`http_timeout` 1 |
| HTTP 状态码 | 200 × 12 | 200 × 4 |
| `tcp_ms` 样本数 / 最小 / 中位数 / 最大 (ms) | 12 / 0.051 / 0.075 / 0.180 | 5 / 90.826 / 98.098 / 106.478 |
| `first_byte_ms` 样本数 / 最小 / 中位数 / 最大 (ms) | 12 / 0.050 / 0.075 / 0.107 | 4 / 92.258 / 253.212 / 713.700 |
| `total_ms` 样本数 / 最小 / 中位数 / 最大 (ms) | 12 / 0.324 / 0.423 / 6.233 | 12 / 195.772 / 1001.416 / 1093.528 |
| PCAP 包数（TCP） | 120 | 53 |
| 唯一 SYN 尝试 / 握手完成 / 拒绝 / 未响应（抓包） | 12 / 12 / 0 / 0 | 5 / 5 / 0 / 0 |
| 抓包点 RTT：样本 / 中位数 / P95 / 最大 (ms) | 12 / 0.019 / 0.043 / 0.051 | 5 / 0.055 / 0.135 / 0.154 |
| 疑似重传（分子 / 可重传段分母） | 0 / 72 | 3 / 32 |
| RST 包（分母 TCP 包） | 0 / 120 | 2 / 53 |
| HTTP 请求 / 响应（抓包） | 12 / 12 | 5 / 5 |
| 抓包时长（由时间戳首尾计算） | 0.558489 秒 | 7.223600 秒 |
| 探测阶段 wall time（driver 记录） | 776.302 ms | 10590.886 ms |

受损阶段 12 次探测逐次结果：

| # | 分类 | HTTP | `tcp_ms` | `first_byte_ms` | `total_ms` | 说明 |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `tcp_timeout` | — | — | — | 1007.157 | TCP 建连达到 1 秒上限 |
| 2 | `tcp_timeout` | — | — | — | 1001.432 | 同上 |
| 3 | `success` | 200 | 98.098 | 713.700 | 812.427 | 建连约 98 ms；请求/响应阶段因丢包重传耗时较长 |
| 4 | `tcp_timeout` | — | — | — | 1001.419 | — |
| 5 | `tcp_timeout` | — | — | — | 1001.610 | — |
| 6 | `http_timeout` | — | 92.193 | — | 1093.528 | TCP 建连成功，但 1 秒内未收到首字节 |
| 7 | `tcp_timeout` | — | — | — | 1001.394 | — |
| 8 | `tcp_timeout` | — | — | — | 1001.541 | — |
| 9 | `success` | 200 | 90.826 | 412.596 | 503.980 | 请求/响应阶段经历重传 |
| 10 | `success` | 200 | 106.478 | 92.258 | 199.289 | 建连含约 100 ms 排队时延 |
| 11 | `success` | 200 | 101.372 | 93.828 | 195.772 | 同上 |
| 12 | `tcp_timeout` | — | — | — | 1001.413 | — |

抓包中的 3 次疑似重传与 2 个 RST：

- 重传分组 1：`172.28.0.10:80 → 172.28.0.20:41140`，`seq=576955052`（FIN），出现 3 次（包 #7、#9、#10），计 2 次疑似重传；
- 重传分组 2：`172.28.0.10:80 → 172.28.0.20:41192`，`seq=1836842864`（FIN），出现 2 次（包 #30、#43），计 1 次疑似重传；
- RST：包 #21（客户端 `41158 → 80`）与包 #23（服务端 `80 → 41158`），发生在 HTTP 阶段超时（`#6`）的同一连接上；该连接在客户端关闭后仍有迟到的服务端响应/FIN 到达，抓包中可见 RST 交互。

### 7.3 现象解释

1. **时延**：出方向 netem 的 `100ms ± 10ms` 排队时延使成功建连的 `tcp_ms` 中位数从 0.075 ms 增至 98.098 ms（约 100 ms 量级），符合注入参数；首字节中位数增至 253.212 ms，还叠加了丢包后的 TCP 重传等待（RTO）。
2. **失败与超时**：在 35% 出方向丢包和 1 秒超时下，12 次中 7 次在 TCP 建连阶段超时（`tcp_timeout`），1 次建连成功但 HTTP 首字节超时（`http_timeout`），4 次成功并返回 200。失败次数从 0/12 增至 8/12 是本次运行的实际观测，不代表固定故障率。
3. **抓包与探测的差异（重要）**：
   - PCAP 只显示 5 次 SYN 尝试且全部完成握手，而 `diagnose` 记录了 5 次 TCP 建连成功（4 次成功 + 1 次随后 HTTP 超时），两者一致；另外 7 次 `tcp_timeout` 的 SYN 在到达 `client` 的 `tcpdump` 抓包点之前就被 netem 丢弃，因此 PCAP 中完全看不到它们。
   - 抓包点位于 `client` 容器 `eth0`：本机发出的包在 netem 排队后离开协议栈时才被 `tcpdump` 捕获，所以 `SYN → SYN-ACK` 的抓包时间差（中位数 0.055 ms）没有包含 100 ms 的出方向排队时延；而 `diagnose` 的 `tcp_ms` 从调用 `connect()` 前开始计时，包含排队与对端响应。这验证了 README 中"RTT 是抓包点估算值"的说明：**不能用该 PCAP 的 SYN→SYN-ACK 差来判断客户端实际握手耗时**。
   - 纯 ACK 不计入重传分母；本次 3 次疑似重传均为服务端 FIN 重传（客户端 ACK 受出方向丢包/延迟影响）。B-2 中 SYN 重传与 FIN 重传使用同一口径。
4. **TCP 的恢复能力**：4 次成功请求中，有些经历了 SYN 重传或数据重传，但在 1 秒期限内完成；受损阶段 `total_ms` 中位数 1001.416 ms 接近超时上限，是因为 8 次失败都耗时约 1 秒，而 12 次样本被一起统计。

### 7.4 实际耗时与限制

- `lab_experiments.py netem` 实测耗时 **13.043 秒**：基线阶段 776.302 ms，受损阶段 10590.886 ms，其余为 tcpdump 启动/停止等待与 `tc` 命令开销。
- 仅对 `client` 容器 `eth0` 出方向注入 netem；响应方向（`web → client`）没有时延或丢包。因此观测到的失败主要来自 SYN、ACK、请求或 FIN 的出方向丢失，不代表双向对称损伤。
- 抓包点无法看到被本机 netem 丢弃的出方向包；`tcpdump` 的 "received by filter / dropped by kernel" 均为 0 丢包，说明日志中的 53 个包就是抓包点可见的全部包。要同时观测被丢弃包，需要在更靠近业务发包点的位置抓包（例如应用层 hook）或在 `web` 侧镜像，但这超出本工具范围。
- 实验结果依赖注入丢包的随机序列；多次运行时成功/超时次数会变化，本文数字只对应 2026-12-25 UTC 的这一次完整运行。
- netem 的 `delay 100ms 10ms loss 35%` 是人为设置的受控实验参数，不用于推断任何真实网络的质量。

## 8. 可选实验 D：受控 DNS

**步骤**：`tcpdump` 过滤 `udp port 53`，依次执行：

```bash
python -m netlens diagnose --host web.netlens.lab --port 80 --protocol dns --timeout 2
python -m netlens diagnose --host missing.netlens.lab --port 80 --protocol dns --timeout 2
```

**统计结果（实际运行）**：

| 指标 | 数值 |
| --- | --- |
| PCAP 总包数 | 8（全部 DNS，`unknown_count=0`） |
| DNS 查询 / 响应 | 4 / 4（A 2、AAAA 2） |
| 查询域名 | `web.netlens.lab` 2、`missing.netlens.lab` 2 |
| 响应码 | NOERROR 2/4、NXDOMAIN 2/4 |
| 证据 `dns_nonzero_rcode` | **2 / 4** |
| 未响应查询 | 0 / 4 |
| `diagnose` 正常解析 | `success`；`resolved_ips=["172.28.0.10"]`；DNS 耗时 6.879 ms；总耗时 6.923 ms |
| `diagnose` 失败解析 | `dns_failure`；`error_type=gaierror`；`resolved_ips=[]`；总耗时 6.709 ms；`DNS 耗时` 字段为 `null`（解析阶段失败，不记录成功耗时） |

**现象解释**：`getaddrinfo` 对 `missing.netlens.lab` 发出 A 与 AAAA 两次查询，实验 DNS 均返回 NXDOMAIN（RCODE=3），`diagnose` 将 `socket.gaierror` 归类为 `dns_failure`。PCAP 中查询/响应配对完整，`dns_nonzero_rcode=2/4` 直接对应两个 NXDOMAIN 响应。由于 `diagnose --protocol dns` 基于 `getaddrinfo`，它只能区分"解析失败/超时/成功"，不能在该层细分 NXDOMAIN 与 SERVFAIL；需要看 PCAP 的 `dns_rcode` 或解析器日志进一步判断。实验 DNS 对 `web.netlens.lab` 的 AAAA 查询返回 NOERROR + 0 答案（NODATA），因此不会污染 NXDOMAIN 统计。

**实际耗时**：`lab_experiments.py dns` 实测 **1.285 秒**。

## 9. 实际耗时汇总

| 阶段 | 实际耗时（本次运行） |
| --- | --- |
| 实验 A 驱动 | 1.487 s |
| 实验 B-1 驱动 | 1.369 s |
| 实验 B-2 驱动 | 7.392 s |
| 实验 C 驱动（含基线 776.302 ms + 受损 10590.886 ms） | 13.043 s |
| 实验 D 驱动 | 1.285 s |
| 驱动阶段合计（`reports/exp/timing.json`） | 27.098 s（27 秒） |
| 整个 `run_experiments.sh`（含 Compose 健康检查、6 个 PCAP 解析、报告与摘要生成） | 约 35.4 s（shell `time` 观测） |

耗时随机器负载、镜像是否已构建、Docker 启动速度与 netem 丢包结果变化；这些数字只对应本次运行。

## 10. 局限与未覆盖内容

1. **实验平台**：实验依赖 Docker 与 Linux 容器能力。若环境没有 Docker、容器无法加载文件 capabilities、或禁止 `tc netem`，驱动会把原因写入对应原始 JSON 的 `environment_limitation` 字段并以退出码 3 跳过该阶段；此时不能得到受损阶段对比数据，也不应把它解释为"无影响"。
2. **单向 netem**：只在 `client` 出方向注入；没有测试入方向、双向、带宽限制、乱序（reorder）或重复（duplicate）损伤。
3. **抓包可见性**：本机出方向被 netem 丢弃的包在 `tcpdump` 抓包点不可见；实验 C 的 PCAP 因此只包含 5 次可见握手，而 `diagnose` 记录了 12 次结果。结论必须结合两类证据。
4. **样本量**：实验 C 每阶段 12 次探测仅用于演示与对比，不构成统计显著的性能评估；本文没有计算置信区间，也没有给出任何"提升百分比"。
5. **TLS 实验**：未搭建受控 HTTPS 服务；`tls_error` 分类由单元测试（HTTPS 探测明文 HTTP 服务）验证，未纳入容器实验。
6. **IPv6 / 真实网络**：实验全部为 IPv4 私有网络；IPv6、跨主机路由、NAT、中间盒与真实公网丢包未覆盖。
7. **数据脱敏**：本文仅包含实验地址 `172.28.0.0/24`、回环/文档保留地址与工具指标；PCAP、SQLite 与完整报告保留在 `reports/exp/`（被忽略），不随代码提交。
