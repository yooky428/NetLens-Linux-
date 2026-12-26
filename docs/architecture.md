# NetLens 架构说明

## 1. 设计目标

NetLens 的边界是"采集、解析、探测、统计与报告"，而不是重造抓包驱动或做实时入侵检测：

1. **可解释**：每个统计指标都有明确口径，异常指标同时输出分子、分母和示例证据。
2. **脱敏优先**：数据模型从设计上不保存载荷、HTTP 正文、Cookie、Authorization 或查询参数。
3. **不中断**：单个坏包、未知协议、空文件、缺失外部命令都不会让工具崩溃；命令行退出码区分成功、用法错误与探测失败。
4. **可控实验**：所有抓包与 `tc netem` 只在独立 Docker 网络中的 `client` 容器 `eth0` 上执行；`parse` / `report` 不需要 root。
5. **轻量依赖**：运行时只需要 Python 标准库、Scapy、pandas、PyYAML；`diagnose` 与 `collect` 仅依赖标准库，便于在只挂载源码的轻量实验容器中运行。

## 2. 总体架构

```mermaid
flowchart TB
    subgraph CLI["src/netlens/cli.py · 命令行层"]
        C1["collect"]
        C2["parse"]
        C3["diagnose"]
        C4["report / analyze"]
    end

    subgraph CORE["核心模块"]
        COL["collect.py<br/>/proc/net 解析 · ip/ss 合并 · CSV 导出"]
        PAR["packet_parser.py<br/>Scapy PcapReader 流式解析<br/>方向推断 · 路径脱敏 · unknown_count"]
        PRO["probe.py<br/>DNS 线程超时 · TCP 多地址尝试<br/>TLS 握手 · HTTP 首字节/完整响应"]
        MET["metrics.py<br/>pandas 表 · 握手/重传/RTT 顺序逻辑<br/>证据列表"]
        REP["report.py<br/>Markdown 渲染 · CSV 导出 · 探测汇总"]
    end

    subgraph INFRA["基础设施"]
        MOD["models.py<br/>PacketRecord · ParseResult · ProbeResult"]
        CFG["config.py<br/>config/settings.yaml + 默认值"]
        EXT["external.py<br/>外部命令查找/超时/错误转换"]
        LOG["logging_utils.py<br/>stderr/可选文件日志（不记载荷）"]
        DB["storage.py<br/>SQLite batches / probe_results"]
    end

    subgraph DATA["数据与产物"]
        PCAP["PCAP / PCAPNG"]
        JSON["parse JSON / diagnose JSON"]
        CSV["reports/*_tables/*.csv"]
        MD["reports/*_report.md"]
        SQLITE[("data/netlens.db<br/>.gitignore")]
    end

    C1 --> COL
    C2 --> PAR
    C3 --> PRO
    C4 --> REP
    COL --> EXT
    COL --> MOD
    PAR --> MOD
    PRO --> MOD
    PRO --> DB
    PAR --> DB
    COL --> DB
    REP --> DB
    REP --> MET
    MET --> MOD
    PCAP --> PAR
    PAR --> JSON
    JSON --> REP
    PRO --> JSON
    JSON --> REP
    MET --> CSV
    REP --> MD
    REP --> CSV
    CFG --> CLI
    LOG --> CLI
```

依赖方向：`cli.py` 只依赖标准库、`config`、`logging_utils`、`models`、`storage` 与 `external`；重量级依赖在子命令处理函数内延迟导入：

- `collect` → `collect.py`（标准库）
- `parse` → `packet_parser.py`（Scapy）
- `diagnose` → `probe.py`（标准库）
- `report` → `report.py`（pandas；需要解析 PCAP 时才导入 Scapy）

因此实验 `client` 容器只需挂载 `src/` 并设置 `PYTHONPATH=/opt/netlens/src`，不需要在容器内安装 Scapy/pandas 即可运行 `python -m netlens diagnose`。

## 3. 数据流

### 3.1 解析与报告流水线

```mermaid
sequenceDiagram
    participant U as 用户
    participant CLI as netlens CLI
    participant P as packet_parser
    participant M as metrics (pandas)
    participant R as report
    participant S as SQLite

    U->>CLI: parse capture.pcap --output parsed.json
    CLI->>P: parse_pcap(path, limit, max_http_path_length)
    P->>P: PcapReader.read_packet() 逐包读取
    alt 无法解析 / 未知协议 / 截断记录
        P->>P: 记录 UNKNOWN，unknown_count += 1
    else 正常 IPv4 包
        P->>P: 提取字段、DNS、HTTP 首行、方向
    end
    P-->>CLI: ParseResult(records, unknown_count, warnings)
    CLI->>S: save_batch(kind=parse, 摘要)
    CLI-->>U: parsed.json

    U->>CLI: report capture.pcap --probes probes.json
    CLI->>R: generate_report(...)
    R->>P: parse_pcap() 或读取 parse JSON
    R->>M: build_metrics(records, source_meta, top_n)
    M-->>R: MetricsBundle(summary, tables, evidence)
    R->>R: 渲染 Markdown、写出 CSV
    R->>S: save_batch(kind=report, 摘要)
    R-->>U: *_report.md + *_tables/*.csv
```

### 3.2 探测状态机

```mermaid
stateDiagram-v2
    [*] --> DNS阶段
    DNS阶段 --> dns_failure: gaierror / 无地址
    DNS阶段 --> dns_timeout: 超过 timeout
    DNS阶段 --> 探测完成: protocol=dns 且解析成功
    DNS阶段 --> TCP阶段: 解析出地址
    TCP阶段 --> tcp_refused: ConnectionRefusedError
    TCP阶段 --> tcp_timeout: 超时
    TCP阶段 --> tcp_error: 其它 OSError
    TCP阶段 --> 探测完成: protocol=tcp 且连接成功
    TCP阶段 --> TLS阶段: protocol=https
    TCP阶段 --> HTTP阶段: protocol=http
    TLS阶段 --> tls_error: SSLError / 证书错误
    TLS阶段 --> tls_timeout: 握手超时
    TLS阶段 --> HTTP阶段: 握手成功
    HTTP阶段 --> http_timeout: 首字节或完整响应超时
    HTTP阶段 --> http_error: 连接重置/读写 OSError
    HTTP阶段 --> http_protocol_error: 空响应/首行非法
    HTTP阶段 --> http_status_error: 合法响应但状态码 >= 400
    HTTP阶段 --> 探测完成: 合法响应且状态码 < 400
    探测完成 --> [*]
```

## 4. 模块职责

| 模块 | 职责 | 关键设计 |
| --- | --- | --- |
| `models.py` | 数据结构与分类常量 | `PacketRecord`、`ParseResult`、`ProbeResult`；仅标准库，支持 `to_dict`/`from_dict` |
| `config.py` | 配置加载 | 读取 `NETLENS_CONFIG`、`config/settings.yaml` 或项目内默认配置，缺失/损坏时回退内置默认值；PyYAML 不可用时也可工作 |
| `external.py` | 外部命令封装 | `find_command` / `run_external` 不经过 shell；缺失、超时、非零退出码都转换为带工具名的中文错误 |
| `collect.py` | 本机网络状态采集 | `/proc/net/dev`、`/proc/net/route`、`/proc/net/{tcp,tcp6,udp,udp6}`、`/etc/resolv.conf` 纯 Python 解析；`ip -j addr`、`ip -j route`、`ss -H -tuln` 可选补充；缺失时记录 `tool_errors` 并回退 |
| `packet_parser.py` | PCAP 解析 | `PcapReader.read_packet()` 逐包读取；捕获 Scapy 截断告警以计入 `unknown_count`；`_ScapyWarningCapture` 临时挂载日志处理器；解析完成后统一推断方向 |
| `probe.py` | 受控探测 | DNS 在守护线程中执行 `getaddrinfo` 并由主线程等待超时；TCP 多地址共用超时预算；HTTP 自行构造请求并通过 socket 读取真实首字节，使用 `http.client.parse_headers` 解析后立即丢弃响应头；所有阶段共享同一分类模型 |
| `metrics.py` | 统计与证据 | pandas 负责协议分布、Top N 会话、DNS/HTTP 分组表；TCP 握手、匹配、RTT、重传使用逐包顺序逻辑，避免大整数 sequence number 的浮点精度问题 |
| `report.py` | 报告与导出 | Markdown 表格转义、空数据占位、分子/分母格式、探测结果汇总；CSV 使用英文列名便于程序读取；输入只保留文件名 |
| `storage.py` | SQLite | `batches` 与 `probe_results` 两张表；`input_name` 仅保存 basename；写入失败由调用方降级为警告 |
| `logging_utils.py` | 日志 | 默认 WARNING 到 stderr，`-v` 提升到 INFO/DEBUG，可选 `--log-file`；不记录载荷或头部 |
| `cli.py` | 命令行 | argparse 子命令与别名、统一错误出口、退出码约定、公共 `--db`/`--no-db` 选项可在子命令前后使用 |
| `scripts/lab_dns.py` | 实验 DNS | 仅标准库 UDP DNS 服务；只应答配置的 A 记录；已知名称的 AAAA 返回 NODATA，未知名称返回 NXDOMAIN |
| `scripts/lab_experiments.py` | 实验驱动 | 在 `client` 容器内启动 `tcpdump`（`--immediate-mode -U`）、调用 `python -m netlens diagnose`、在 `finally` 中清理 `tc qdisc`；缺少工具/权限时写入 `environment_limitation` |

## 5. 数据模型与脱敏

`PacketRecord` 的核心字段：

- 标识与时间：`packet_index`、`timestamp`、`timestamp_iso`
- 链路/网络：`src_mac`、`dst_mac`、`src_ip`、`dst_ip`、`ttl`、`protocol`、`transport`
- 传输层：`src_port`、`dst_port`、`direction`、`tcp_flags`、`tcp_seq`、`tcp_ack`、`tcp_payload_length`、`icmp_type`、`icmp_code`
- DNS：`dns_id`、`dns_query`、`dns_qtype`、`dns_is_response`、`dns_rcode`、`dns_rcode_name`
- HTTP：`http_method`、`http_path`、`http_status`、`http_version`、`http_malformed`
- 长度与错误：`packet_length`（PCAP 记录的线缆长度）、`captured_length`、`parse_error`

不存在的字段保持 `null`；不保存载荷本身。`http_path` 的生成规则：若为绝对 URI 先取 path，再在第一个 `#` 或 `?` 处截断，非可打印 ASCII 字符替换为 `?`，超过配置上限时追加 `...`。

`ProbeResult` 的核心字段：`seq`、`protocol`、`host`、`port`、`path`（脱敏）、`category`、`category_label`、`ok`、`resolved_ips`、`remote_ip`、`dns_ms`、`tcp_ms`、`tls_ms`、`first_byte_ms`、`total_ms`、`http_status`、`http_version`、`response_bytes`、`response_truncated`、`error_type`、`error_message`、`started_at`、`notes`。

## 6. 关键算法说明

### 6.1 PCAP 读取容错

1. 文件不存在/非普通文件：抛出 `PcapParseError`，CLI 返回 1。
2. 零字节文件或文件头损坏：返回空结果，写入 `warnings`；文件头损坏额外设置 `file_error`。
3. 逐个 `read_packet()`：
   - 读取前记录底层文件偏移；`EOFError` 时若偏移小于文件大小，说明末尾仍有未读完的记录头/记录体，计 1 个 `UNKNOWN`；
   - 若 Scapy 在读取某条记录时报告 `Pcap: packet has been truncated`，说明文件记录短于声明的 `caplen`，该包计为 `UNKNOWN` 并继续尝试下一条；
   - 其它读取异常计 1 个 `UNKNOWN` 并停止（记录边界已不可靠）；
   - 单包解析中的任何异常都被 `parse_packet` 捕获，记为 `UNKNOWN`。
4. 解析结束后统一执行 `assign_directions`，再计算 `parsed_count = packet_count - unknown_count`。

### 6.2 TCP 握手与 RTT

- 按 TCP 记录在 PCAP 中的顺序（不按时间戳重排）扫描：
  - 唯一 SYN 尝试键：`(src_ip, dst_ip, src_port, dst_port, seq)`；相同键的后续 SYN 只计入重传，不新增尝试。
  - 对每个尝试向后寻找第一个未使用的 SYN-ACK：方向相反、ACK 置位、RST 未置位，且 `tcp_ack == (syn.seq + 1) mod 2^32`（字段缺失时放宽为仅方向匹配）。
  - 找到即 `completed`，`rtt_ms = (synack.timestamp - syn.timestamp) × 1000`（仅记录非负值）。
  - 找不到 SYN-ACK 时，向后寻找服务端反向 RST（ACK 为 `seq+1` 或 0，或缺失）→ `refused`；否则 `unanswered`。
- 复杂度为 O(SYN 数 × 后续 TCP 包数)，对实验/示例规模足够；大文件可后续用哈希索引优化。

### 6.3 疑似重传

- 对每个 TCP 记录，若满足 `tcp_payload_length > 0` 或 flags 含 `SYN`/`FIN`，则计入分母 `tcp_retransmission_eligible`；
- 以 `(src_ip, dst_ip, src_port, dst_port, tcp_seq)` 为键，第二次及以后每次出现使分子 +1，并记录数据包序号；
- 纯 ACK 不参与：正常 TCP 连接中多个纯 ACK 的 sequence number 天然相同，若纳入会产生假阳性（实测干净实验 A 曾把正常 ACK 计为 11 次"重传"，修正后为 0/20）。

### 6.4 报告一致性

- `packet_count = len(records)`；协议分布按 `protocol` 分组，`sum(packets) == packet_count`；
- Top N 会话按"协议 + 无序端点对"聚合，所有会话（包括归并的 `UNKNOWN`）的包数/字节数之和等于总量；表格只显示前 N 个，占比分母始终是全部输入；
- 空输入时所有表为空表并保留列名，证据项保留 `0/0` 与口径，RTT 统计为 0 样本；
- `unknown_count` 优先采用解析元数据，并限制在 `[0, packet_count]` 内；`parsed_count = packet_count - unknown_count`。

## 7. 存储设计

```sql
CREATE TABLE batches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,              -- collect / parse / diagnose / report
    created_at TEXT NOT NULL,
    input_name TEXT,                 -- 仅文件名
    parameters_json TEXT NOT NULL,
    summary_json TEXT NOT NULL
);

CREATE TABLE probe_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_id INTEGER NOT NULL REFERENCES batches(id) ON DELETE CASCADE,
    seq INTEGER, protocol TEXT, host TEXT, port INTEGER,
    category TEXT, ok INTEGER, error_type TEXT, error_message TEXT,
    dns_ms REAL, tcp_ms REAL, tls_ms REAL, first_byte_ms REAL, total_ms REAL,
    http_status INTEGER, remote_ip TEXT, started_at TEXT,
    raw_json TEXT NOT NULL
);
```

设计取舍：只持久化摘要与探测结果，不把逐包记录写入 SQLite，避免数据库膨胀；PCAP 与完整解析结果留在文件系统中，由 `.gitignore` 忽略。

## 8. 隔离实验架构

```mermaid
flowchart LR
    subgraph LAB["Docker internal network: netlens-lab-net 172.28.0.0/24（无外网出口、不发布端口）"]
        WEB["web · nginx:latest<br/>172.28.0.10:80, :8080<br/>静态页面 + /health"]
        DNS["dns · python /lab/lab_dns.py<br/>172.28.0.53:53<br/>web.netlens.lab → 172.28.0.10<br/>其它名称 → NXDOMAIN"]
        CLIENT["client · UID 1000<br/>172.28.0.20<br/>cap_add NET_ADMIN/NET_RAW<br/>tcpdump --immediate-mode<br/>tc netem（eth0 出方向）<br/>python -m netlens diagnose"]
        CLIENT -- "DNS 查询 / HTTP 探测" --> WEB
        CLIENT -- "DNS 查询" --> DNS
    end
    HOST["宿主机<br/>只运行 compose 命令与 NetLens 解析/报告"]
    HOST -- "bind mount reports/exp" --> CLIENT
    HOST -- "bind mount scripts/src（只读）" --> CLIENT
```

- 客户端 `/etc/resolv.conf` 由 `deploy/lab/resolv.conf` 只读挂载，仅指向 `172.28.0.53`，确保 DNS 查询经过 `client` 的 `eth0` 并可被抓包；
- `client` 以宿主机 UID/GID 运行，镜像内通过 `setcap` 给 `tcpdump` 授予 `cap_net_raw,cap_net_admin`、给 `tc` 授予 `cap_net_admin`；Compose 的 `cap_add` 仅授予该容器，抓包与 `tc` 能力不触及宿主机；
- 驱动脚本在 `tc` 注入后使用 `try/finally` 执行 `tc qdisc del dev eth0 root`，并把 `tc qdisc show` 的前后输出写入原始 JSON；
- `tcpdump` 使用 `--immediate-mode -U`，停止前等待 0.2 秒再发送 `SIGINT`。未开启立即模式时，停止瞬间内核缓冲区中的报文可能未写出（开发中曾只写出 16/46 个包）；该细节记录在实验限制中。

## 9. 扩展点

- **新协议解析**：在 `packet_parser._parse_packet` 中增加分支，并在 `metrics.py` 增加对应统计与证据项；
- **新探测类型**：在 `probe.py` 增加 `protocol` 分支与分类常量，并更新 `models.CATEGORY_LABELS`、CLI choices 与报告分类表；
- **新报告章节**：`metrics.build_metrics` 返回的 `tables` 会自动写出 CSV（加入 `report.CSV_TABLES`），Markdown 在 `_render_markdown` 中扩展；
- **大批量 PCAP**：当前使用 `read_packet()` 流式读取且只保留精简记录；若需处理更大文件，可将握手匹配改为按流索引，或为 `parse` 增加分片输出；`--limit` 可用于截断调试。


## 10. 展示层：Dashboard、数据字典与示例日报

```mermaid
flowchart LR
    EXP["reports/exp/<br/>summary.json · timing.json · raw/*.json<br/>（实验产物，已忽略）"]
    SNAP["dashboard/data/snapshot.json<br/>netlens.snapshot.v1（已提交）"]
    HTML["dashboard/index.html<br/>自包含静态 HTML"]
    PNG["docs/images/dashboard.png<br/>1440×1980 PNG 截图（已提交）"]
    DAILY["docs/sample_daily_report.md<br/>示例日报（已提交）"]
    DOC["docs/data_dictionary.md<br/>字段、类型、口径（已提交）"]

    EXP -- "scripts/build_snapshot.py" --> SNAP
    SNAP -- "scripts/generate_dashboard.py<br/>render_dashboard_html" --> HTML
    HTML -- "firefox --headless --screenshot" --> PNG
    SNAP -- "scripts/generate_daily_report.py" --> DAILY
    HTML -. "字段说明" .-> DOC
    SNAP -. "快照 schema" .-> DOC
```

- **快照与原始产物解耦**：`reports/` 被 `.gitignore` 忽略；`build_snapshot.py` 把其中实际运行的摘要提取为精简的 `snapshot.json`（只保留统计、证据分子/分母、脱敏探针结果与实验元数据），因此全新克隆无需 Docker 即可重建 HTML、PNG 与示例日报。快照重新生成会改变 `created_at`，但展示数字仍来自同一份实验摘要。
- **Dashboard 形式选择**：数据的故事是"基线 12/12 成功，受损后 8/12 失败"，所以顶部用 1 个 hero 数字（`8/12`）加 4 个 stat tile；实验 C 的探测结果用两条 28px 高的分段条（part-to-whole，段间 2px 留白）；TCP 建连/首字节/总耗时量级相差大，拆成 3 个单轴线性小图（small multiples），不做双 Y 轴；实验 A 的协议构成用一条分段条；A/B/D 场景用带符号与文字的状态行。
- **颜色与可访问性**：分类色固定为基线蓝 `#257de0`、netem 橙 `#f47230`（经 dataviz 校验脚本：相邻色觉障碍 ΔE 26.6、正常视觉 ΔE 35.2；橙色对白底对比度 2.88:1 触发 relief 规则），因此所有图形都有可见数值标签与页尾数据表；成功/超时使用状态色并同时显示 `✓`/`✕`/`!` 符号与文字，不依赖颜色单独传达；页面无外部资源与脚本，图表元素带 `title` 悬停提示和 `aria-label`。
- **生成与截图**：`generate_dashboard.py` 先写出 `dashboard/index.html`，再调用 `firefox --headless --no-remote --profile <reports 下临时目录> --window-size=1440,1980 --screenshot=...` 生成 PNG；若环境没有 Firefox，仅更新 HTML 并保留已有 PNG，不伪造截图。
- **示例日报**：`generate_daily_report.py` 只读取 `snapshot.json`，输出今日结论、关键指标、异常与诊断证据、分场景说明、建议、口径限制与复现命令；文首明确标注"示例，非生产监控"，所有比例均为实际运行的分子/分母。
- **数据字典**：`docs/data_dictionary.md` 与 `models.py` / `metrics.py` / `report.py` 字段保持同步，覆盖 `collect`、`parse`、`diagnose`、报告 CSV、SQLite、snapshot 与实验原始 JSON。
