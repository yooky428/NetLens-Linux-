# 更新日志

本项目遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/) 的基本格式；日期均为 UTC。

## [0.1.1] - 2026-12-26

仓库化交付与展示物补充：把项目全部成果迁入独立仓库目录，并增加数据字典、静态仪表盘截图与示例日报。

### 新增

- **Git 仓库**：以独立目录为仓库根初始化 `main` 分支与本地提交；提交内容仅包含源码、测试、脚本、文档、配置、CI 与展示物，`.venv/`、`reports/`、`data/`、`logs/`、`*.pcap*`、`*.db` 与缓存保持忽略。README 增加“作为 GitHub 仓库”说明与推送步骤。
- **数据字典**：`docs/data_dictionary.md`，覆盖 `collect` JSON、`parse` / `PacketRecord`、`diagnose` / `ProbeResult` 与 12 类分类、报告 summary/证据/14 张 CSV、SQLite 两表、`netlens.snapshot.v1` 与实验原始 JSON（`reports/exp/raw/`）。
- **数据快照**：`scripts/build_snapshot.py` 从 `reports/exp/` 实际产物提取 `dashboard/data/snapshot.json`（`netlens.snapshot.v1`，只保留指标、证据分子/分母、脱敏探针结果与运行元数据）。
- **静态仪表盘与截图**：`scripts/generate_dashboard.py` 生成自包含的 `dashboard/index.html`（无外部资源/脚本），并用 Firefox headless 渲染 `docs/images/dashboard.png`（1440×1980）。页面包含 hero 数字、4 个 KPI、实验 C 分段条、故障注入参数、三张线性单轴耗时小图、实验 A 协议构成、A/B/D 场景结论与可访问数据表。
  - 颜色：基线固定蓝 `#257de0`、netem 固定橙 `#f47230`（dataviz 校验：CVD ΔE 26.6、正常视觉 ΔE 35.2；橙色对比度 2.88:1，按规则提供可见数值标签与数据表）；成功/超时使用状态色并同时配符号与文字；无脚本，悬停使用原生 `title`，图形带 `aria-label`，页尾表格为静态图的表格视图。
- **示例日报**：`scripts/generate_daily_report.py` 从 snapshot 生成 `docs/sample_daily_report.md`（今日结论、关键指标、异常与诊断证据、分场景说明、建议、口径与限制、复现命令；明确标注“示例，非生产监控”）。
- **测试**：`tests/test_artifacts.py` 校验 snapshot 实际指标、HTML 与生成器一致且离线自包含、PNG 签名与尺寸（1440×1980）、日报与生成器一致及必需章节、README 引用；隐私扫描扩展到 `.json`/`.html`（含 snapshot 与 dashboard）。
- **文档更新**：README 增加 dashboard 截图、仪表盘/数据字典/示例日报章节、GitHub 仓库说明、更新后的项目结构与文档索引；`docs/architecture.md` 增加第 10 节展示层数据流与可访问性说明；`docs/screenshots/README.md` 指向 `docs/images/dashboard.png` 与终端文本记录。

### 验证结果（实际运行）

- `python -m pytest`：**80 passed**（新增 6 项展示物测试）。
- `ruff check .`：**All checks passed!**。
- `python -m netlens --help` 与 `netlens --version`：正常（版本 `0.1.1`）。
- `scripts/generate_dashboard.py`：Firefox headless 退出码 0，生成 `docs/images/dashboard.png`（PNG，1440×1980，388,407 字节）；HTML 与生成器输出逐字节一致。
- `scripts/generate_daily_report.py`：与已提交样例日报逐字节一致；包含 8/12、3/3、3/6、3/32、2/4 等实际运行比例。
- 实验数字不变：仍为 2026-12-25 UTC 完整运行结果（A 46 包/握手 3/3/HTTP 3/3；B-1 `tcp_refused` 3/3；B-2 `tcp_timeout` 3/3；C 基线 12/12 → 受损 4/12，`tcp_ms` 中位数 0.075 → 98.098 ms；D NXDOMAIN 2/4）。

### 已知限制

- 展示物是离线静态 HTML/PNG，不是实时监控或后端服务；snapshot 固定在 2026-12-25 UTC 的一次运行，重新运行实验并更新快照后需重新生成展示物。
- PNG 重生成依赖 Firefox headless；缺少 Firefox 时脚本只更新 HTML 并保留已提交 PNG，不伪造截图。
- 本环境没有 `gh` CLI 且未配置远端凭据，因此只创建本地 Git 仓库与提交，未自动创建/推送 GitHub 远端；推送命令见 README。
- 仍保留 0.1.0 的全部已知限制（IPv4/明文 HTTP/UDP DNS 范围、抓包点估算、netem 单向且随机、缺少终端截图工具等）。

## [0.1.0] - 2026-12-25

首个可运行、可测试的最小可行完整版本。

### 新增功能

- **CLI**：`python -m netlens` / `netlens` 入口，支持 `collect`、`parse`、`diagnose`、`report`（别名 `analyze`）；公共 `--db` / `--no-db` 选项、`-v` 日志、`--version`。
- **collect**：
  - 解析 `/proc/net/dev`、`/proc/net/route`、`/proc/net/{tcp,tcp6,udp,udp6}`、`/etc/resolv.conf` 与主机名；
  - 可选合并 `ip -j addr`、`ip -j route`、`ss -H -tuln`；缺失或执行失败时写入 `tool_errors` / `warnings`，并回退 `/proc/net`；
  - 输出 JSON；`--csv-dir` 导出 `interfaces.csv`、`sockets.csv`、`listening_ports.csv`、`routes.csv`、`dns.csv`。
- **parse**：
  - Scapy `PcapReader` 流式解析 Ethernet + IPv4 + TCP/UDP/ICMP/DNS/明文 HTTP；
  - 字段：时间戳、源/目的 IP 与端口、协议、方向（推断）、包长度、TCP flags/seq/ack、DNS query/qtype/id/rcode、HTTP method/path/status/version、`http_malformed`；
  - 明文 HTTP 不限端口，支持 8080 等非标准端口的明文探针；HTTPS 仅做 TCP 层分析；
  - 不保存载荷、正文、Cookie、Authorization 与查询参数；
  - 空文件/空 PCAP/损坏文件头/未知协议/畸形报文/文件末尾截断记录的容错，无法解析的包计入 `unknown_count`。
- **diagnose**：
  - `dns`、`tcp`、`http`、`https` 四种受控探测；`--host`、`--port`、`--timeout`、`--path`、`--count`、`--interval`、`--format json|text`；
  - 分类：`success`、`dns_failure`、`dns_timeout`、`tcp_refused`、`tcp_timeout`、`tcp_error`、`tls_error`、`tls_timeout`、`http_timeout`、`http_error`、`http_protocol_error`、`http_status_error`；
  - 阶段耗时：DNS（线程超时）、TCP 建连（多地址共享预算）、TLS 握手、HTTP 首字节（真实 socket 首字节）、完整响应；响应最多读取 1 MiB；HTTP 4xx/5xx 归为 `http_status_error`；
  - 退出码：成功 0，探测失败 2，用法/内部错误 1。
- **report / analyze**：
  - 支持 PCAP/PCAPNG 或 `parse` JSON 输入，可选 `--probes` 附加 `diagnose` 结果；
  - Markdown 报告 + CSV 表格：协议分布、Top N 双向会话、DNS 查询类型/响应码/域名、TCP flags/握手/RTT/疑似重传、HTTP 方法/路径/状态码、诊断证据、受控探测汇总、口径与限制；
  - 全部异常/分布指标给出分子、分母与口径；空输入仍生成完整结构。
- **指标口径**：
  - TCP 握手：SYN / SYN-ACK 标志位 + 反向匹配（`ACK == SYN.seq + 1`）；同 seq 的 SYN 重传只计一次连接尝试；
  - 连接结果：`completed` / `refused`（服务端反向 RST）/ `unanswered`；
  - RTT：SYN → 匹配 SYN-ACK 的抓包点时间差（ms），明确标注为抓包点估算值；
  - 疑似重传：同向五元组 + 相同 seq 的可重传 TCP 段（payload>0 或 SYN/FIN 置位）重复出现；纯 ACK 不参与，避免正常连接误报；分母为可重传段数；
  - DNS：仅 UDP/53 且可解析；HTTP 状态码：仅首行可识别的明文响应。
- **storage**：SQLite（`batches`、`probe_results`）；`input_name` 仅保存文件名；默认 `data/netlens.db` 已被 `.gitignore` 忽略。
- **隔离实验**：
  - `deploy/docker-compose.yml`：`netlens-lab-net`（`172.28.0.0/24`，`internal`，不发布端口），包含 `web`（nginx）、`dns`（仅标准库受控 DNS）、`client`；
  - `client` 以普通 UID 运行，通过镜像内 `setcap` + `cap_add NET_ADMIN,NET_RAW` 仅在容器内使用 `tcpdump` 与 `tc`；
  - `scripts/lab_up.sh`、`lab_down.sh`、`run_experiments.sh`、`lab_dns.py`、`lab_experiments.py`、`summarize_experiments.py`、`generate_sample_pcap.py`；
  - 实验 A（正常 HTTP + 非标准端口）、B-1（未监听端口 → RST）、B-2（停止 web 容器 → 超时）、C（client `eth0` 出方向 `tc netem delay 100ms 10ms loss 35%` 基线对比）、可选的 D（受控 DNS NXDOMAIN）；
  - 工具缺失/权限不足时写入 `environment_limitation` 并跳过，不伪造数据；`tc` 在 `finally` 中清理并记录 `netem_removed`。
- **文档与工程**：中文 README（含 Mermaid 架构图）、`docs/architecture.md`、`docs/experiments.md`、`docs/runbook.md`、`docs/screenshots/README.md`、`config/settings.yaml`、`.github/workflows/ci.yml`、`pyproject.toml`、`requirements.txt`、`.gitignore`、`LICENSE`。

### 验证结果（实际运行）

- 环境：Linux `7.0.0-44-generic` x86_64，Python 3.12.3，Scapy 2.8.0，pandas 3.1.2，pytest 9.2.0，Ruff 0.17.8；Docker 29.10.0，Compose v5.7.2。
- `python -m pytest`：**74 passed**。
- `ruff check .`：**All checks passed!**。
- `python -m netlens --help`：正常列出 `collect / parse / diagnose / report / analyze` 与示例。
- 2026-12-25 UTC 完整运行 `./scripts/run_experiments.sh`（驱动阶段 27.098 秒，整个脚本约 35.4 秒）：
  - **A**：46 包（TCP 34、DNS 12，`unknown_count=0`）；3/3 握手完成；DNS 查询/响应 6/6（NOERROR）；HTTP 请求/响应 3/3（全部 200，含 8080 端口）；疑似重传 0/20；抓包 RTT 中位数 0.033 ms；`diagnose` 3/3 成功。
  - **B-1**：6 包；`tcp_refused = 3/3`，`tcp_rst = 3/6`；`diagnose` 3/3 为 `tcp_refused`。
  - **B-2**：6 包；`tcp_syn_unanswered = 3/3`，`tcp_retransmissions = 3/6`，无 RST；`diagnose` 3/3 为 `tcp_timeout`（约 2003–2010 ms，超时设为 2 秒）。
  - **C**：基线探测 12/12 成功、抓包 120 包、握手 12/12、重传 0/72、`tcp_ms` 中位数 0.075 ms、耗时中位数 0.423 ms；受损（netem 100 ms ± 10 ms、35% 丢包，超时 1 s）探测成功 4/12、`tcp_timeout` 7、`http_timeout` 1；建连中位数 98.098 ms（5 个样本）、首字节中位数 253.212 ms（4 个样本）、总耗时中位数 1001.416 ms（12 个样本）；抓包 53 包、可见握手 5/5、重传 3/32、RST 2、抓包 RTT 中位数 0.055 ms；`tc` 注入成功且 `netem_removed=true`。
  - **D**：8 个 DNS 包；查询/响应 4/4；NOERROR 2/4、NXDOMAIN 2/4；`diagnose` 成功 1 次、`dns_failure` 1 次。
  - 实际输出见被忽略的 `reports/exp/`；脱敏记录见 `docs/experiments.md`。

### 已知限制

- 解析仅覆盖 Ethernet + IPv4；IPv6、ARP、未知 EtherType 与畸形包计入 `unknown_count`；不做 IP 分片重组与 TCP 流重组；不解析 TLS；HTTP 仅识别 TCP 载荷首行的明文消息；DNS 仅 UDP/53。
- 重传、握手匹配、RTT 与方向均为基于抓包点顺序/时间戳的估算或启发式；纯 ACK 不参与重传分母。
- `diagnose` HTTP 仅支持单次 GET（无重定向、无认证、不协商 HTTP/2），HTTPS 默认校验证书；`dns` 探测基于 `getaddrinfo`，不细分 NXDOMAIN/SERVFAIL；响应体最多 1 MiB。
- 实验需要 Docker 与容器内 `NET_ADMIN`/`NET_RAW` 能力；没有 `tc netem` 权限时仅记录环境限制并跳过受损阶段；netem 丢包具有随机性，实验 C 数字仅对应一次运行。
- 实验 C 的 `tcpdump` 抓包点看不到被本机出方向 netem 丢弃的 SYN，因此 PCAP 握手数（5）少于 `diagnose` 记录的建连成功数以外的 7 次超时；必须结合两类证据解读。
- 当前环境没有可用的终端截图工具（且直接抓取 X 桌面会包含无关宿主机内容），未生成截图；提供 `docs/screenshots/terminal-transcript.txt` 作为真实终端输出的文本记录。
- 本次实验未覆盖真实公网、TLS 受控服务、IPv6、双向 netem、乱序/重复损伤或大规模 PCAP 性能测试。
