# NetLens

> 基于 Python 的 Linux 网络状态采集、PCAP 解析与故障诊断工具。  
> 方向：Linux · 计算机网络 · Python · 数据分析

NetLens 是一个面向个人技术实践的最小可行完整项目：它把 **看本机状态（collect）**、**读抓包文件（parse）**、**对已授权目标做受控探测（diagnose）**、**用 pandas 做可解释的统计与报告（report / analyze）** 串成一条可复现的排障链路。项目不包含大模型、RAG、Agent 或后端 Web 应用；展示物是离线静态仪表盘与自动生成的 Markdown 日报。它也不在宿主机默认网卡上抓取个人流量。

![NetLens 隔离实验仪表盘（2026-12-25 UTC 实际运行）](docs/images/dashboard.png)

> 上图由 `scripts/generate_dashboard.py` 从 `dashboard/data/snapshot.json` 渲染并用 Firefox headless 截图生成；快照数字全部来自隔离实验的实际运行。静态页面在 [`dashboard/index.html`](dashboard/index.html)。

## 项目简介

NetLens 关注的不是"再造一个抓包驱动"，而是把成熟的 Linux 工具和 Python 生态组合成可解释的诊断流程：

- **采集**：以 `/proc/net/*` 为主、`ip` 与 `ss` 为辅，读取网卡、地址、路由、监听端口、TCP/UDP Socket、DNS 配置、主机名和基础收发统计；外部命令缺失时返回清晰错误而不是崩溃。
- **解析**：使用 Scapy 流式解析既有 PCAP/PCAPNG，提取 Ethernet、IPv4、TCP、UDP、ICMP、DNS 和明文 HTTP 的必要字段；无法解析的数据包计入 `unknown_count`，不中断整份文件。
- **探测**：仅对显式指定的已授权目标执行 DNS / TCP / HTTP(S) 探测，明确区分 DNS 解析失败、端口拒绝连接、TCP 超时、TLS 异常、HTTP 响应异常与成功响应。
- **分析与报告**：使用 pandas 统计协议分布、Top N 会话、DNS、TCP 握手/RTT/疑似重传、HTTP 方法/路径/状态码，输出"分子、分母、计算口径"齐全的 Markdown 报告与 CSV，同时把批次摘要写入本地 SQLite。
- **受控实验**：在独立的 Docker internal 网络（`172.28.0.0/24`）中复现正常 HTTP、端口拒绝、服务不可达、`tc netem` 时延与丢包、DNS NXDOMAIN；抓包与 `tc` 只作用于实验容器的 `eth0`。

## 使用场景

- 学习 Linux 网络排障：把 `ss`、`/proc/net`、`tcpdump`、PCAP 解析和 `diagnose` 结果对应起来。
- 分析一份已有的 PCAP（合成流量或已获授权的测试环境抓包），快速得到协议分布、握手完成情况、疑似重传、DNS 失败、HTTP 错误响应等证据。
- 在受控环境中复现"端口没监听""服务停了""链路时延/丢包""DNS 记录不存在"等故障，并验证工具能否给出正确分类。
- 作为 Python 网络编程、pandas 数据分析、pytest、Ruff 和 Docker 隔离实验的实践展示项目。

## 架构图

```mermaid
flowchart LR
    subgraph Inputs["输入与受控环境"]
        PCAP["PCAP / PCAPNG<br/>受控实验或合成数据"]
        HOST["Linux 主机<br/>/proc/net · ip · ss · resolv.conf"]
        TARGET["已授权测试目标<br/>DNS / TCP / HTTP(S)"]
        LAB["Docker internal 网络 172.28.0.0/24<br/>web · dns · client<br/>client: tcpdump + tc netem（仅容器 eth0）"]
    end

    CLI["netlens CLI<br/>collect · parse · diagnose · report / analyze"]
    COL["collect.py<br/>网络状态采集 + CSV"]
    PAR["packet_parser.py<br/>Scapy 流式解析 + 脱敏 + 方向推断"]
    PRO["probe.py<br/>分阶段探测 + 失败分类"]
    MET["metrics.py<br/>pandas 统计 + 诊断证据"]
    REP["report.py<br/>Markdown 报告 + CSV"]
    DB[("SQLite<br/>data/netlens.db（已忽略）")]
    OUT["reports/<br/>Markdown + CSV（已忽略）"]

    HOST --> COL
    PCAP --> PAR
    TARGET --> PRO
    LAB -. "受控流量生成 PCAP 与 diagnose 证据" .-> PCAP
    LAB -. "容器内执行 diagnose / tcpdump / tc" .-> PRO
    CLI --> COL
    CLI --> PAR
    CLI --> PRO
    CLI --> REP
    PAR --> MET
    MET --> REP
    PRO --> REP
    COL --> DB
    PAR --> DB
    PRO --> DB
    REP --> DB
    REP --> OUT
```

更详细的模块职责、数据流和扩展点见 [docs/architecture.md](docs/architecture.md)。

## 安装方法

### 环境要求

- Linux（`collect` 依赖 `/proc/net`；解析、探测与报告可跨平台使用，但本项目只在 Linux 验证）
- Python 3.11 及以上（实测：Python 3.12.3）
- 运行解析/报告：`scapy`、`pandas`、`PyYAML`
- 运行实验（可选）：Docker Engine + Docker Compose v2+；实验镜像内会安装 `tcpdump` 与 `iproute2`（`tc`）
- `tcpdump` / `tshark` 只用于生成测试 PCAP；NetLens 本身不实现抓包驱动，也不要求用户用 root 运行 `parse` / `report`

### 安装步骤

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -U pip
pip install -e ".[dev]"
python -m netlens --help
```

也可以先只安装运行依赖：

```bash
pip install -r requirements.txt
pip install -e . --no-deps
```

`pip install -e ".[dev]"` 会安装 `pytest` 与 `ruff`，便于执行测试和代码检查。安装完成后既可以用 `python -m netlens ...`，也可以直接使用控制台脚本 `netlens ...`。

## 快速开始（合成示例，无真实流量）

```bash
# 生成仅含 RFC 5737 文档地址的合成 PCAP（输出目录已被 .gitignore 忽略）
python scripts/generate_sample_pcap.py --output reports/sample/synthetic_sample.pcap

# 解析
python -m netlens parse reports/sample/synthetic_sample.pcap \
  --output reports/sample/parsed.json

# 生成 Markdown 报告与 CSV 表格
python -m netlens report reports/sample/synthetic_sample.pcap \
  --output-dir reports/sample --top 5 --title "合成样例"

# 查看报告
sed -n '1,80p' reports/sample/synthetic_sample_report.md
```

## 四个核心命令及示例

### 1. `collect`：采集 Linux 网络状态

```bash
python -m netlens collect
python -m netlens collect --output reports/collect/state.json --csv-dir reports/collect/csv
python -m netlens --db data/netlens.db collect --output reports/collect/state.json
```

功能与输出字段：

- 网卡：名称、索引、MAC、MTU、operstate、flags、地址（IPv4/IPv6）、`/proc/net/dev` 收发字节/包/错误/丢包统计；
- 路由：优先 `ip -j route`，不可用时回退 `/proc/net/route`；每条路由带 `raw_source`；
- Socket：`/proc/net/{tcp,tcp6,udp,udp6}` 的本地/远端地址与端口、状态、UID、inode；
- 监听端口：优先 `ss -H -tuln`，`ss` 不可用时从 `/proc/net` 的 LISTEN / 未连接 UDP Socket 回退，并标记 `source`；
- DNS：解析 `/etc/resolv.conf` 的 `nameserver`、`search`、`domain`、`options`；
- 主机名、内核版本、接口汇总统计、TCP/UDP 状态计数；
- `tools`、`tool_errors`、`warnings`：外部命令不可用或输出异常时的明确错误。

`--csv-dir` 会写出 `interfaces.csv`、`sockets.csv`、`listening_ports.csv`、`routes.csv`、`dns.csv`。缺少 `ip` 或 `ss` 时的输出示例：

```json
{
  "tools": {"ip": {"available": false, "errors": ["未找到必需的命令 'ip'，请先安装并确保其在 PATH 中可执行。"]}},
  "tool_errors": [{"tool": "ip", "operation": "ip -j addr", "error": "未找到必需的命令 'ip'，请先安装并确保其在 PATH 中可执行。"}],
  "warnings": ["ip -j addr: 未找到必需的命令 'ip'，请先安装并确保其在 PATH 中可执行。"],
  "listening_ports": [{"protocol": "tcp", "local_address": "127.0.0.1", "port": 8080, "state": "LISTEN", "source": "/proc/net"}]
}
```

命令仍会返回 `/proc/net` 中可读到的数据，退出码为 0；错误会同时写入 JSON 与 stderr。

### 2. `parse`：解析 PCAP 文件

```bash
python -m netlens parse reports/sample/synthetic_sample.pcap --output reports/sample/parsed.json
python -m netlens parse lab.pcap --limit 200 --max-http-path-length 80
```

解析能力与边界：

- 链路/网络层：Ethernet + IPv4（ARP、IPv6、未知 EtherType 等计入 `unknown_count`）；每个数据包只归入一个协议：`TCP`、`UDP`、`DNS`（UDP/53 且可解析）、`ICMP`、`OTHER`（其它 IPv4 协议）或 `UNKNOWN`；
- TCP：源/目的端口、`tcp_seq`、`tcp_ack`、`tcp_flags`（如 `SYN`、`SYN,ACK`、`ACK,PSH`、`ACK,RST`）、`tcp_payload_length`；
- DNS：`dns_id`、`dns_query`、`dns_qtype`、`dns_is_response`、`dns_rcode`、`dns_rcode_name`；
- 明文 HTTP：按 TCP 载荷首行提取 `http_method`、`http_path`、`http_status`、`http_version`，**不限制端口**，因此非 80 端口的明文 HTTP 探针同样能识别；首行疑似 HTTP 但无法解析时标记 `http_malformed`；
- HTTPS/TLS：不尝试解密、不解析加密内容，只保留 TCP 层字段；
- 方向：`direction` 取值 `client_to_server` / `server_to_client` / `unknown`，依据 SYN/SYN-ACK、DNS 查询/响应与端口启发式推断；
- 不保存载荷、HTTP 正文、Cookie、Authorization 或查询参数；`http_path` 会去掉 `?query` 与 `#fragment`。

单条记录示例（实际字段见 `records`）：

```json
{
  "packet_index": 8,
  "timestamp": 1700000000.111,
  "timestamp_iso": "2023-11-14T22:13:20.111000+00:00",
  "src_ip": "192.0.2.10",
  "dst_ip": "198.51.100.20",
  "src_port": 40000,
  "dst_port": 80,
  "protocol": "TCP",
  "direction": "client_to_server",
  "packet_length": 152,
  "tcp_flags": "ACK,PSH",
  "http_method": "GET",
  "http_path": "/search",
  "http_status": null
}
```

容错行为：

- 空文件、合法但无包的 PCAP：返回 `packet_count = 0`，不报错；
- 文件头损坏：`file_error` 写明原因，CLI 退出码为 1，但仍输出带 `file_error` 的 JSON；
- 非 IPv4 / 未知协议 / 畸形报文：该包记为 `UNKNOWN` 并计入 `unknown_count`，后续数据包继续解析；
- 文件末尾记录被截断：可继续读取的包保留，不完整记录计入 `unknown_count` 并写入 `warnings`；
- 不存在的文件：清晰的 `PcapParseError`，CLI 退出码为 1。

### 3. `diagnose`：执行受控连接探测

```bash
python -m netlens diagnose --host 127.0.0.1 --port 8080 --protocol http --timeout 3 --path /health
python -m netlens diagnose --host 127.0.0.1 --port 8080 --protocol http --count 5 --interval 0.2 --format text
python -m netlens diagnose --host localhost --port 80 --protocol dns --timeout 2
python -m netlens diagnose --host 127.0.0.1 --port 443 --protocol https --timeout 3
```

参数：`--host`（必填）、`--port`（默认按协议 `dns=53, tcp=80, http=80, https=443`）、`--protocol {dns,tcp,http,https}`、`--timeout`（各阶段上限，默认 3 秒）、`--path`（仅 HTTP(S)，默认 `/`）、`--count`、`--interval`、`--format {json,text}`、`--output`。

分阶段测量与分类：

| 阶段 | 测量内容 | 失败时的分类 |
| --- | --- | --- |
| DNS | `getaddrinfo` 耗时、返回地址（带超时线程） | `dns_failure`（如 NXDOMAIN/服务不可用）、`dns_timeout` |
| TCP | 建连耗时（多个解析地址共用超时预算） | `tcp_refused`（RST / Connection refused）、`tcp_timeout`、`tcp_error` |
| TLS（仅 https） | 握手耗时（默认校验证书与主机名） | `tls_error`、`tls_timeout` |
| HTTP(S) | 从发出请求到收到首字节、读完整响应的耗时与状态码 | `http_timeout`、`http_error`、`http_protocol_error`、`http_status_error` |
| 成功 | 完整有效的响应 | `success` |

- `http_status_error`：收到了合法 HTTP 响应但状态码 >= 400（4xx/5xx），耗时字段照常记录，但不计为"成功响应"；
- `success`：DNS/TCP 探测成功，或 HTTP(S) 收到合法且状态码 < 400 的响应；
- 响应体最多读取 1 MiB，超过会截断并标记 `response_truncated`；
- 不保存 HTTP 正文与任何响应头；`path` 输出时去掉查询串；
- 退出码：`0` 全部成功；`2` 至少一次探测失败（JSON/文本结果仍完整输出）；`1` 用法或内部错误。

文本输出示例（`--format text`）：

```text
NetLens diagnose: protocol=tcp host=127.0.0.1 port=1 timeout=1.0s
#1 [失败:端口拒绝连接] remote=- status=- dns=1.302ms tcp=- tls=- first_byte=- total=1.425ms error=ConnectionRefusedError: 连接 127.0.0.1:1 被拒绝（对端返回 RST / Connection refused）
summary: total=1 success=0 failed=1 categories={'tcp_refused': 1}
```

### 4. `report` / `analyze`：指标统计与诊断报告

```bash
python -m netlens report reports/sample/synthetic_sample.pcap --output-dir reports/sample --top 5
python -m netlens analyze reports/sample/synthetic_sample.pcap --output-dir reports/sample
python -m netlens report reports/sample/parsed.json --output-dir reports/sample
python -m netlens report lab.pcap --output-dir reports/lab --probes reports/lab/probes.json
```

`analyze` 是 `report` 的等价别名。输入可以是 PCAP/PCAPNG，也可以是 `parse` 生成的 JSON；`--probes` 可附加 `diagnose` 的 JSON（对象含 `results`、结果列表或 JSONL）。

产物：

- `<output-dir>/<stem>_report.md`：Markdown 报告；
- `<output-dir>/<stem>_tables/`：CSV 表格，包括 `protocols.csv`、`top_flows.csv`、`dns_qtypes.csv`、`dns_rcodes.csv`、`dns_domains.csv`、`tcp_flags.csv`、`tcp_handshakes.csv`、`tcp_retransmissions.csv`、`http_methods.csv`、`http_paths.csv`、`http_statuses.csv`、`evidence.csv`、`summary.csv`，以及有探测输入时的 `probes.csv`。

报告固定包含：数据范围（输入文件名、包序号、时间范围、时长、解析覆盖）、协议分布、流量字节数 Top N（双向会话）、DNS 查询/响应与 NXDOMAIN 等响应码、TCP 标志位/握手结果/RTT 估算/疑似重传、HTTP 方法/路径/状态码、诊断证据（每项含分子、分母、占比、口径、脱敏示例）、受控探测结果（可选）、指标口径与限制、复现命令。所有比例都显式给出 `分子/分母`，分母为 0 时显示 `—`。

## SQLite 实验记录

`collect`、`parse`、`diagnose`、`report` 默认把批次摘要写入 `data/netlens.db`（已在 `.gitignore` 中忽略），包含：

- `batches(id, kind, created_at, input_name, parameters_json, summary_json)`：`input_name` 只保存文件名，不写入本地用户目录；
- `probe_results(id, batch_id, seq, protocol, host, port, category, ok, error_type, error_message, dns_ms, tcp_ms, tls_ms, first_byte_ms, total_ms, http_status, remote_ip, started_at, raw_json)`。

使用 `--db PATH` 指定其它数据库，使用 `--no-db`（或环境变量 `NETLENS_NO_DB=1`）关闭写入；数据库写入失败只记录警告，不影响命令主结果。

## 测试与代码质量

```bash
python -m pytest
ruff check .
python -m netlens --help
```

本次交付在 Linux + Python 3.12.3 上实际执行结果（含展示物生成测试）：

- `python -m pytest`：**80 passed**（约 3.5 秒）；
- `ruff check .`：**All checks passed!**；
- `python -m netlens --help`：正常显示 `collect / parse / diagnose / report / analyze` 子命令与示例。

测试覆盖：TCP flags 与握手识别、TCP 重传识别（含纯 ACK 不误报）、DNS 查询/响应解析、HTTP 方法/路径/状态码（含非标准端口与畸形首行）、空 PCAP/零字节/损坏文件头/截断记录/未知协议容错、`collect` 字段完整性、缺失 `ip`/`ss`/`tcpdump` 的清晰错误、端口关闭/连接超时/HTTP 成功/HTTP 4xx5xx/畸形响应/TLS 异常探测、报告统计与输入包数一致性、报告空输入、SQLite 写入、数据字典/仪表盘/日报产物与生成器一致性、隐私脱敏与仓库文件扫描。测试夹具全部由 Scapy 合成的 RFC 5737 文档地址与合成占位符构成，不包含真实抓包。

## 实验环境与数据范围

所有受控实验由 [scripts/run_experiments.sh](scripts/run_experiments.sh) 驱动，运行在名为 `netlens-lab` 的 Docker Compose 项目中：

| 组件 | 地址 | 说明 |
| --- | --- | --- |
| `web` | `172.28.0.10` | `nginx:latest`，挂载 `deploy/nginx.conf`；提供 80 与 8080 端口的静态页面和 `/health` |
| `dns` | `172.28.0.53` | `scripts/lab_dns.py`，仅应答 `web.netlens.lab` 的 A 记录，其余 NXDOMAIN，不向上游转发 |
| `client` | `172.28.0.20` | 以宿主机 UID 运行；仅该容器通过镜像文件 capabilities + `cap_add: NET_ADMIN, NET_RAW` 获得 `tcpdump`/`tc` 能力；只读挂载项目源码与脚本 |

- 网络：`netlens-lab-net`，`172.28.0.0/24`，`internal: true`，不发布任何宿主机端口；客户端 `/etc/resolv.conf` 仅挂载自 `deploy/lab/resolv.conf`，指向 `172.28.0.53`；
- 宿主机限制：本机无 `tcpdump` 抓包权限、`sudo` 需要密码、`unshare -Urn` 不可用，因此没有在宿主机抓包或修改宿主机网络；所有抓包与 `tc netem` 均发生在 `client` 容器自己的 `eth0`；
- 数据范围：实验只访问 `172.28.0.10`、`172.28.0.53` 与实验 DNS 中的两个名称（`web.netlens.lab`、`missing.netlens.lab`）；PCAP、原始 JSON、Markdown 报告与 SQLite 均写入 `reports/exp/`，该目录已被忽略，不进入提交内容；`docs/experiments.md` 只保留脱敏摘要；
- 数据来源：汇总数字全部来自一次完整运行（2026-12-25 UTC）的实际输出，未编造或估算性能数据；受控实验脚本在工具缺失或权限不足时会写入 `environment_limitation` 并以非零退出码结束，不会生成伪造结果。

## 实验结果

以下为 `./scripts/run_experiments.sh` 在 2026-12-25 UTC 完整运行的实际结果（网络注入具有随机性，后续运行数值会波动）。驱动阶段合计 **27.098 秒**，整个脚本（含 Compose 启动、解析与报告生成）约 **35 秒**；各模式实际耗时：实验 A 1.487 s、B-1 1.369 s、B-2 7.392 s、实验 C 13.043 s、实验 D 1.285 s。

| 实验 | 实际结果摘要 |
| --- | --- |
| **A 正常 HTTP 通信** | 抓包 46 个包（TCP 34、DNS 12，`unknown_count=0`）；3 次唯一 SYN 全部完成握手；DNS 查询/响应 6/6（A 3、AAAA 3，全部 NOERROR）；HTTP 请求/响应 3/3（`GET /` 2 次、`GET /health` 1 次，含 8080 端口，全部 200）；疑似重传 0/20；抓包点握手 RTT 中位数 0.033 ms（3 个样本）；`diagnose` 3 次全部 `success`。 |
| **B-1 未监听端口 8081** | 抓包 6 个包：3 次唯一 SYN 全部被对端 RST 拒绝（证据 `tcp_refused = 3/3`，`tcp_rst = 3/6`）；`diagnose` 3 次全部 `tcp_refused` / `ConnectionRefusedError`，未与超时混淆。 |
| **B-2 停止 web 容器（服务不可达）** | 抓包 6 个包：3 次唯一 SYN 均未得到 SYN-ACK/RST（`tcp_syn_unanswered = 3/3`），每个 SYN 各重传 1 次（`tcp_retransmissions = 3/6`）；`diagnose` 3 次全部 `tcp_timeout`（总耗时约 2003–2010 ms，超时设为 2 s），与 B-1 的 `tcp_refused` 明确区分。 |
| **C 时延与丢包（client eth0 出方向 netem：100 ms ± 10 ms 时延、35% 丢包；12 次，每次超时 1 s）** | 基线：探测 12/12 成功，抓包 120 包，握手 12/12，疑似重传 0/72，RST 0，`tcp_ms` 中位数 0.075 ms，总耗时中位数 0.423 ms，抓包 RTT 中位数 0.019 ms。受损：探测 4/12 成功、7 次 `tcp_timeout`、1 次 `http_timeout`；成功建连样本 `tcp_ms` 中位数 98.098 ms（5 个样本：4 次成功 + 1 次随后 HTTP 超时）；首字节中位数 253.212 ms（4 个样本）；总耗时中位数 1001.416 ms（12 个样本）；抓包 53 包，可见 5 次 SYN 尝试且全部完成握手，疑似重传 3/32，RST 2，抓包 RTT 中位数 0.055 ms（5 个样本）。`tc netem` 成功注入并成功清理（`netem_removed=true`）。 |
| **D 受控 DNS（可选）** | 抓包 8 个 DNS 包；查询/响应 4/4（A 2、AAAA 2）；响应码 NOERROR 2/4、NXDOMAIN 2/4；`diagnose --protocol dns` 对 `web.netlens.lab` 成功并返回 `172.28.0.10`，对 `missing.netlens.lab` 返回 `dns_failure`（`gaierror`）。 |

实验 C 的两点解释（详见 [docs/experiments.md](docs/experiments.md)）：

1. `diagnose` 的 `tcp_ms` 中位数从约 0.075 ms 增至约 98.1 ms，直接反映了 100 ms 出方向时延；而抓包点 RTT 中位数仅从 0.019 ms 变为 0.055 ms，因为 `tcpdump` 在 client 容器 `eth0` 的抓包点位于本机 netem 排队之后，`SYN` 与随后的 `SYN-ACK` 在抓包时间戳上几乎同时出现。这验证了"RTT 是抓包点估算值"的口径说明，也说明不能只看 PCAP 的 RTT 来判断应用侧握手耗时。
2. 受损阶段 7 次 `tcp_timeout` 的连接在抓包中看不到 SYN（在到达抓包点之前已被 netem 丢弃），所以 PCAP 只显示 5 次握手完成（4 次成功 + 1 次 HTTP 阶段超时）；只有把 `diagnose` 结果与 PCAP 证据结合，才能得到完整结论。

> 报告原文、CSV、PCAP、SQLite 位于被忽略的 `reports/exp/` 下；如需查看，运行 `scripts/run_experiments.sh` 重新生成。不要提交任何 `reports/` 下的文件。

## 仪表盘、数据字典与示例日报

除命令行与报告外，仓库还包含三项可直接浏览的展示物，均可由脚本从实际运行快照重新生成：

| 产物 | 路径 | 说明 |
| --- | --- | --- |
| 实验仪表盘截图 | [`docs/images/dashboard.png`](docs/images/dashboard.png) | 1440×1980 PNG，由 Firefox headless 对静态 HTML 截图得到；展示实验 C 探测结果、各阶段耗时中位数、实验 A 协议构成、A/B/D 场景结论与可访问数据表 |
| 静态仪表盘页面 | [`dashboard/index.html`](dashboard/index.html) | 自包含 HTML（无外部字体、脚本、图片或网络请求）；基线固定蓝色 `#257de0`、netem 固定橙色 `#f47230`，成功/失败使用状态色并同时配符号与文字；线性单轴、细条形、可见数值标签；每个图都有页尾数据表作为表格视图 |
| 数据快照 | [`dashboard/data/snapshot.json`](dashboard/data/snapshot.json) | `netlens.snapshot.v1`，从 `reports/exp/` 实际产物提取的精简指标与脱敏探针结果；不依赖被忽略的 `reports/` 即可离线重生成展示物 |
| 数据字典 | [`docs/data_dictionary.md`](docs/data_dictionary.md) | 覆盖 `collect` JSON、`parse` PacketRecord、`diagnose` ProbeResult/分类、报告 summary/证据/CSV、SQLite、dashboard 快照与实验原始 JSON 的字段、类型、可空性与口径 |
| 示例日报 | [`docs/sample_daily_report.md`](docs/sample_daily_report.md) | 以 2026-12-25 UTC 实际运行为素材的受控实验日报：今日结论、关键指标、异常与证据、分场景说明、建议、口径与限制、复现命令；明确标注为示例而非生产监控 |

重新生成：

```bash
# 前提：已执行 ./scripts/run_experiments.sh 生成 reports/exp/（或直接使用仓库内已提交的 snapshot）
python scripts/build_snapshot.py --exp-dir reports/exp --output dashboard/data/snapshot.json
python scripts/generate_dashboard.py --data dashboard/data/snapshot.json --html dashboard/index.html --png docs/images/dashboard.png
python scripts/generate_daily_report.py --data dashboard/data/snapshot.json --output docs/sample_daily_report.md
```

- 截图脚本使用 `firefox --headless --screenshot`，临时 profile 放在被忽略的 `reports/` 下；若环境没有 Firefox，脚本只更新 HTML 并给出提示，不会破坏已提交的 PNG，也不会伪造截图。
- 仪表盘颜色经 dataviz 调色板校验脚本验证：蓝色/橙色两序列通过亮度带、色度下限、色觉障碍分离度（最差相邻对 ΔE 26.6）与正常视觉分离度（ΔE 35.2）；橙色在白底对比度为 2.88:1（低于 3:1），因此按规则提供可见数值标签与页尾数据表作为补偿。
- 展示物只包含隔离实验网络 `172.28.0.0/24` 的统计与脱敏探针结果；不包含 PCAP 载荷、HTTP 正文、Cookie 或 Authorization。

## 指标计算口径

实现与报告中的口径如下（报告第 9 节会逐项复述）：

1. **TCP 重传**：相同源 IP、目的 IP、源端口、目的端口和 sequence number 的同向 TCP 段重复出现时，第二次及以后每次计 1 次"疑似重传"。为避免正常连接中纯 ACK 的 sequence number 天然不变而被误报，只对**可重传段**（TCP payload > 0，或 SYN/FIN 置位）应用该规则；分母为参与判定的可重传 TCP 段数。该指标不比较 payload，因此称为"疑似重传"。
2. **TCP 握手**：SYN 为 SYN 置位且 ACK、RST 未置位；SYN-ACK 为 SYN 与 ACK 置位且 RST 未置位。同一五元组与相同 seq 的重复 SYN 只计一次连接尝试（重传仍计入重传指标）；匹配要求方向相反且 `ACK == SYN.seq + 1`。
3. **连接结果**：匹配到 SYN-ACK 记为 `completed`；无 SYN-ACK 但收到先于其它响应的服务端反向 RST（`ACK == seq+1` 或 0）记为 `refused`；两者都没有记为 `unanswered`。分母均为唯一 SYN 尝试数。
4. **RTT**：同一连接上唯一 SYN 首次出现到首个匹配 SYN-ACK 的时间差（ms）。若 SYN 重传，该时间差包含重传等待，因此是抓包点握手完成时延估算，不是纯链路 RTT，也不是应用层 RTT；P95 使用 pandas 线性插值分位数。
5. **DNS**：只统计 UDP 源或目的端口为 53 且 DNS payload 可解析的包；`QR=0` 为查询、`QR=1` 为响应；`rcode != 0` 计为失败响应；未响应查询按相同 `DNS ID + qname` 在抓包中找不到响应判定。TCP DNS、DoH、DoT 不计入。
6. **HTTP 状态码**：只统计 TCP 载荷首行完整匹配 `METHOD SP target SP HTTP/x.y` 或 `HTTP/x.y NNN` 的明文 HTTP；不限制端口；每个 TCP 包最多提取首行一条消息；HTTPS 等加密载荷不做任何推断。
7. **流量字节数 Top N**：按 `协议 + 无序端点对` 聚合为双向会话，`bytes` 为包 `packet_length` 之和，分母为全部输入字节数；未解析包归入 `UNKNOWN unknown <-> unknown`。
8. **比例**：所有分布与异常统计都输出分子、分母和口径；分母为 0 时比例未定义，以 `—` 显示。

## 隐私与安全限制

- `.gitignore` 忽略 `*.pcap`、`*.pcapng`、`reports/`、`logs/`、`data/`、`*.db`、`.venv/`、`.pytest_cache/`、`.ruff_cache/` 以及缓存/构建产物；测试夹具不落盘为仓库文件，全部在测试运行时用 Scapy 合成。
- 合成数据只使用 RFC 5737 文档网段（`192.0.2.0/24`、`198.51.100.0/24`）与实验私有网段（`172.28.0.0/24`）、回环地址；不含真实外部 IP、真实 Cookie、Authorization、JWT、私钥或用户流量。
- 解析与报告默认不输出 HTTP 正文、Cookie、Authorization、查询参数；`http_path` 去除 `?query` 与 `#fragment`；`diagnose` 的 `path` 也只输出脱敏后的路径。
- 不在宿主机默认网卡上抓包；`tcpdump` 与 `tc netem` 仅在隔离实验的 `client` 容器 `eth0` 上执行；不修改宿主机网卡、路由、防火墙或全局 DNS；不执行 `iptables -F` 等破坏性命令；实验网络为 `internal` 且不发布端口。
- 解析与报告不需要 root；实验客户端以普通 UID 运行，仅通过镜像内文件 capabilities 与容器 `cap_add` 获得抓包/`tc` 能力，且能力只存在于该实验容器内。
- `diagnose` 只连接用户显式指定的 host/port，不扫描其它端口或主机；请只对本地/隔离实验或已获授权的目标使用。
- 文档与代码中不包含本地用户目录路径；SQLite 只记录输入文件名。

## 已知局限

- 解析只覆盖 Ethernet + IPv4；IPv6、ARP、未知 EtherType、畸形报文计入 `unknown_count`（`collect` 可以采集 IPv6 地址，但 `parse` 不解析 IPv6 数据包）。
- 不做 TCP 流重组：跨 TCP 分段的 HTTP 首行不会被识别，同一 TCP 包内多条 HTTP 消息只识别首行；HTTP/2、TLS 加密内容不解析。
- DNS 只解析 UDP/53 明文报文；DoH/DoT、TCP DNS 不纳入 DNS 统计。
- 重传与 RTT 都是基于抓包点时间戳与 sequence number 的估算/启发式；抓包点位置（如本机 netem 之后）、snaplen、缓冲区丢弃与乱序都会影响结果。
- `collect` 在缺少 `ip` 时无法从 `/proc/net/dev` 获得地址，只能给出接口统计与 `/proc/net/route` 回退；`ss` 缺失时监听端口从 `/proc/net` 推断，UID/进程信息不完整。
- `diagnose` 的 HTTP 探测只发送 `GET`，不跟随重定向、不发送认证信息，HTTPS 默认校验证书（自签名证书会得到 `tls_error`），不协商 HTTP/2；单次响应最多读取 1 MiB。
- `diagnose --protocol dns` 基于系统 `getaddrinfo`，无法细分 NXDOMAIN / SERVFAIL / REFUSED（都归为 `dns_failure`，错误类型与消息保留在结果中），也无法完全绕开系统解析器配置。
- 实验依赖 Docker 与容器内 `NET_ADMIN`/`NET_RAW` 能力；在禁止文件 capabilities 或禁止 `tc netem` 的环境中，脚本会把限制写入 `environment_limitation` 并跳过受损阶段，而不是伪造数据；实验 C 的结果随实时丢包注入而波动。
- 本项目不包含实时抓包子命令；测试 PCAP 由隔离实验容器中的 `tcpdump` 或 `scripts/generate_sample_pcap.py` 生成。

## 常见网络故障的排查方法（速查）

| 现象 | 先用工具确认 | 典型证据 | 下一步 |
| --- | --- | --- | --- |
| 域名解析失败 | `diagnose --protocol dns`；`getent ahosts <host>`；`collect` 查看 DNS 配置 | 分类 `dns_failure` / `dns_timeout`；PCAP `dns_nonzero_rcode`、`dns_unanswered` | 检查 `/etc/resolv.conf`、DNS 服务与记录；确认是否 NXDOMAIN/SERVFAIL；不要在未授权环境改全局 DNS |
| 端口拒绝连接 | `diagnose --protocol tcp --port <port>` | 分类 `tcp_refused`；PCAP `tcp_refused = n/唯一 SYN`、RST 包 | 确认服务是否监听该端口、监听地址是 `127.0.0.1` 还是 `0.0.0.0`、端口是否写错 |
| 连接超时 | `diagnose --protocol tcp`；PCAP 看 `tcp_syn_unanswered` | 分类 `tcp_timeout`；SYN 无响应/多次重传 | 检查目标主机/容器是否存活、路由与 ARP、路径丢包或防火墙 DROP；区分"无响应"与"RST 拒绝" |
| 收到 TCP RST | PCAP `tcp_rst` 与握手明细 | 握手阶段 RST → 多为端口未监听或中间设备 REJECT；连接中 RST → 可能超时/服务端主动关闭/中间设备重置 | 结合 RST 发生时间、五元组、`diagnose --protocol tcp/http` 与服务端日志定位 |
| 重传升高 | 报告 `tcp_retransmissions` 与 `tcp_retransmission_eligible` | 同一方向五元组 + seq 重复出现，常伴随 RTT 抖动、未响应 SYN | 查链路丢包、队列/时延（仅实验容器可查 `tc qdisc show dev eth0`）、抓包点缓冲；注意纯 ACK 不计入分母 |
| HTTP 4xx/5xx | `diagnose --protocol http --path <path>`；报告 HTTP 表 | 分类 `http_status_error` 与状态码；`http_4xx`/`http_5xx` 分子/分母 | 4xx 查路径、方法、鉴权与参数；5xx 查服务端日志、上游依赖、超时与资源；HTTPS 需先确认 TLS 是否正常 |

更完整的判读步骤与只读排查命令见 [docs/runbook.md](docs/runbook.md)。

## 作为 GitHub 仓库

本目录已初始化为 Git 仓库（默认分支 `main`），提交内容只包含源码、测试、脚本、文档、配置与展示物；`.gitignore` 会排除 `.venv/`、`reports/`、`data/`、`logs/`、`*.pcap*`、`*.db` 与缓存。`.github/workflows/ci.yml` 会在 Python 3.11/3.12 上执行 `ruff check .`、`python -m pytest`、`python -m netlens --help` 与合成样例冒烟测试。

推送到 GitHub（需要你自己的远端仓库与凭据；本地不包含任何远端地址或令牌）：

```bash
git remote add origin git@github.com:<your-account>/netlens.git
git push -u origin main
```

补充说明：

- 仪表盘与示例日报由已提交的 `dashboard/data/snapshot.json` 生成，因此全新克隆后无需 Docker 也能重建展示物；实验脚本只在需要重新采集数据时使用 Docker；
- 所有实验原始产物（PCAP、SQLite、完整报告）都留在被忽略的 `reports/` 中，仓库不包含真实抓包或个人流量；
- 若本机没有 Firefox，可仅用 `python scripts/generate_dashboard.py --no-screenshot` 更新 HTML，或把 `dashboard/index.html` 在本地浏览器中打开后自行截图。

## 项目结构

```text
.
├── README.md
├── CHANGELOG.md
├── LICENSE
├── pyproject.toml
├── requirements.txt
├── .gitignore
├── config/
│   └── settings.yaml
├── src/netlens/
│   ├── __init__.py
│   ├── __main__.py
│   ├── cli.py
│   ├── collect.py
│   ├── probe.py
│   ├── packet_parser.py
│   ├── metrics.py
│   ├── report.py
│   ├── storage.py
│   ├── models.py
│   ├── logging_utils.py
│   ├── config.py
│   └── external.py
├── tests/
│   ├── fixtures/synthetic.py
│   ├── test_collect.py
│   ├── test_packet_parser.py
│   ├── test_metrics.py
│   ├── test_report.py
│   ├── test_probe.py
│   ├── test_cli.py
│   ├── test_privacy.py
│   └── test_artifacts.py
├── scripts/
│   ├── lab_up.sh
│   ├── lab_down.sh
│   ├── run_experiments.sh
│   ├── generate_sample_pcap.py
│   ├── lab_dns.py
│   ├── lab_experiments.py
│   ├── summarize_experiments.py
│   ├── build_snapshot.py
│   ├── generate_dashboard.py
│   └── generate_daily_report.py
├── dashboard/
│   ├── index.html
│   └── data/snapshot.json
├── deploy/
│   ├── docker-compose.yml
│   ├── nginx.conf
│   └── lab/
│       ├── Dockerfile
│       ├── resolv.conf
│       └── www/index.html
├── docs/
│   ├── architecture.md
│   ├── data_dictionary.md
│   ├── experiments.md
│   ├── runbook.md
│   ├── sample_daily_report.md
│   ├── images/dashboard.png
│   └── screenshots/README.md
└── .github/workflows/ci.yml
```

运行实验：

```bash
./scripts/lab_up.sh          # 构建并启动隔离实验环境（不发布端口，不改宿主机网络）
./scripts/run_experiments.sh # 执行 A/B/C（+D）、解析、生成报告与摘要
./scripts/lab_down.sh        # 移除实验容器与网络
```

## 文档索引

- [README.md](README.md)：项目总览、架构图、安装、四个核心命令、实验结果与指标口径
- [docs/architecture.md](docs/architecture.md)：架构、模块职责、数据流、存储、展示物生成与扩展点
- [docs/data_dictionary.md](docs/data_dictionary.md)：全部输出字段、CSV、SQLite、snapshot 与实验原始 JSON 的数据字典
- [docs/experiments.md](docs/experiments.md)：实验目标、环境、命令、实际结果、解释与限制
- [docs/runbook.md](docs/runbook.md)：按故障现象的判读方法与排查命令
- [docs/sample_daily_report.md](docs/sample_daily_report.md)：由实际运行快照生成的示例日报
- [docs/images/dashboard.png](docs/images/dashboard.png) / [dashboard/index.html](dashboard/index.html)：实验仪表盘截图与静态页面
- [CHANGELOG.md](CHANGELOG.md)：功能实现、验证结果与已知限制
- [docs/screenshots/README.md](docs/screenshots/README.md)：关于终端记录与截图的说明
