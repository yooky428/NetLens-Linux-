# NetLens 网络观测日报（示例）

> 报告日期：2026-12-25（UTC） · 类型：受控实验观测日报（示例，非生产监控）

- **覆盖范围**：NetLens 隔离实验网络 `172.28.0.0/24`（`web` `.10`、`dns` `.53`、`client` `.20`），不包含宿主机或外部主机流量。
- **数据来源**：2026-12-25 UTC 完整运行，`./scripts/run_experiments.sh` 实际运行；快照文件 `dashboard/data/snapshot.json`；原始 PCAP/JSON/报告位于被忽略的 `reports/exp/`。
- **运行环境**：内核 `7.0.0-44-generic`；容器内 Python `3.12.16`；`tcpdump version 4.99.5`；`tc utility, iproute2-6.15.0, libbpf 1.5.0`；隔离方式：Docker internal network 172.28.0.0/24；netem 仅作用于 client 容器 eth0 出方向。
- **耗时**：驱动阶段合计 27 秒（27098 ms）；各模式：A 1.487 s、B-1 1.369 s、B-2 7.392 s、C 13.043 s、D 1.285 s。

## 一、今日结论

1. **受控链路基线正常**：实验 C 基线 12/12 次 HTTP 探测成功，无超时、无 RST；PCAP 抓包 120 包，握手 12/12，疑似重传 0/72。
2. **时延与丢包注入造成明显失败**：在 client 容器 `eth0` 出方向注入 `delay 100ms 10ms loss 35%` 后，12 次探测中 4 次成功、8/12 次失败（`tcp_timeout` 7、`http_timeout` 1）；TCP 建连耗时中位数由 0.075 ms（n=12）升至 98.098 ms（n=5），总耗时中位数由 0.423 ms 升至 1001.416 ms。
3. **故障原因可被准确区分**：未监听端口 8081（B-1）得到 `tcp_refused` 3/3，PCAP 证据 `tcp_refused = 3/3`、`tcp_rst = 3/6`；停止 web 容器（B-2）得到 `tcp_timeout` 3/3，PCAP 证据 `tcp_syn_unanswered = 3/3`、SYN 重传 `tcp_retransmissions = 3/6`，说明工具没有把“拒绝”与“超时”混为一谈。
4. **正常 HTTP 链路可观测**：实验 A 共 46 包（TCP 34、DNS 12，`unknown_count=0`）；握手 3/3；DNS 查询/响应 6/6；HTTP 请求/响应 3/3（全部 200，含 8080 端口）；抓包点 RTT 中位数 0.033 ms。
5. **受控 DNS 失败可识别**：实验 D 抓包 DNS 查询/响应 4/4，`dns_nonzero_rcode = 2/4`（NXDOMAIN）；`diagnose` 成功 1/2，`dns_failure` 1/2。

> 读数提醒：受损阶段 7 次 `tcp_timeout` 的 SYN 在到达 `tcpdump` 抓包点前已被 netem 丢弃，因此 PCAP 只可见 5 次握手（4 次成功 + 1 次随后 HTTP 超时）；抓包点 RTT 也没有反映本机出方向排队时延。判断客户端握手耗时需以 `diagnose` 的 `tcp_ms` 为准。

## 二、关键指标

| 场景 | 探测成功 / 总数 | 探测失败 | PCAP 包数 | 关键证据（分子/分母） | 中位耗时 | 实际耗时 |
| --- | --- | --- | --- | --- | --- | --- |
| A 正常 HTTP | 3/3 | 0 | 46 | 握手 3/3 · HTTP 3/3 · 重传 0/20 | TCP 0.117 ms · 总 7.432 ms | 1.487 s |
| B-1 未监听 8081 | 0/3 | 3 | 6 | tcp_refused 3/3 · RST 3/6 | 总 7.054 ms | 1.369 s |
| B-2 停止 web 容器 | 0/3 | 3 | 6 | SYN 未响应 3/3 · SYN 重传 3/6 · RST 0 | 总 2009.379 ms（超时 2 s） | 7.392 s |
| C 基线（无 netem） | 12/12 | 0 | 120 | 握手 12/12 · 重传 0/72 · RST 0 | TCP 0.075 ms · 首字节 0.075 ms · 总 0.423 ms | 776.302 ms（阶段） |
| C netem 受损 | 4/12 | 8 | 53 | 可见握手 5/5 · 重传 3/32 · RST 2/53 | TCP 98.098 ms · 首字节 253.212 ms · 总 1001.416 ms | 10590.886 ms（阶段） |
| D 受控 DNS | 1/2 | 1 | 8 | 查询/响应 4/4 · NXDOMAIN 2/4 | DNS 6.879 ms · 总 6.816 ms | 1.285 s |

## 三、异常与诊断证据

| 证据项 | 分子/分母 | 出现场景 | 判读 |
| --- | --- | --- | --- |
| `tcp_refused` | 3/3 | B-1 未监听 8081 | 唯一 SYN 后收到服务端反向 RST 且无 SYN-ACK，说明端口拒绝而非超时。 |
| `tcp_rst` | 3/6 | B-1 未监听 8081 | RST 包数 / TCP 包总数；仅作辅助证据，需结合握手时间线判读。 |
| `tcp_syn_unanswered` | 3/3 | B-2 停止 web 容器 | 抓包中无 SYN-ACK 也无 RST；与 `tcp_timeout` 一致。 |
| `tcp_retransmissions` | 3/6 | B-2 停止 web 容器 | 可重传段中重复出现的 SYN（每次尝试重传 1 次）；纯 ACK 不计入分母。 |
| `tcp_retransmissions` | 3/32 | C netem 受损 | 受损阶段 3 次疑似重传（基线 0/72）；均为服务端 FIN 重传，与客户端 ACK 受丢包/延迟影响有关。 |
| `tcp_rst` | 2/53 | C netem 受损 | 一次 HTTP 阶段超时的连接关闭后仍有迟到响应/FIN，出现 RST 交互；不等同于端口拒绝。 |
| `dns_nonzero_rcode` | 2/4 | D 受控 DNS | 4 条响应中 2 条 NXDOMAIN，对应 `missing.netlens.lab` 的 A/AAAA 查询；其余 2 条 NOERROR。 |
| `http_error_responses` | 0/3 | A 正常 HTTP | 明文 HTTP 响应均为 200；C 的失败发生在连接/首字节阶段，不是 HTTP 4xx/5xx。 |

## 四、分场景说明

### 实验 A：正常 HTTP 通信

- 3 次 `diagnose` 全部成功并返回 HTTP 200：`GET /`（80 端口）、`GET /health`、`GET /`（8080 端口）；探测总耗时中位数 7.432 ms。
- PCAP：46 包 = TCP 34 + DNS 12 + 未解析 0；DNS 查询/响应 6/6（A 3、AAAA 3，全部 NOERROR）；疑似重传 0/20；抓包点握手 RTT 中位数 0.033 ms。

### 实验 B-1：未监听端口 8081

- `diagnose` 共 3 次（TCP 2 次 + HTTP 1 次），全部 `tcp_refused`（`ConnectionRefusedError`）。
- PCAP：6 个 TCP 包；唯一 SYN 3，拒绝 3；`tcp_refused = 3/3`、`tcp_rst = 3/6`，3 条握手均无 SYN-ACK。

### 实验 B-2：停止 web 容器（服务不可达）

- 停止 `web` 容器后，`diagnose` 3 次全部 `tcp_timeout`（TCP 2 次 + HTTP 1 次），每次等待到 2 秒超时（总耗时中位数 2009.379 ms）。
- PCAP：6 个 TCP 包，唯一 SYN 3 均未得到响应（`tcp_syn_unanswered = 3/3`）；每个 SYN 约 1 秒后重传一次（`tcp_retransmissions = 3/6`）；RST 0。

### 实验 C：tc netem 时延与丢包

- 注入参数：`delay 100ms 10ms loss 35%`，仅作用于 `client` 容器 `eth0` 出方向；12 次、间隔 0.05 s、单次超时 1.0 s；`netem_applied=True`，`netem_removed=True`。
- 基线：12/12 成功；TCP 建连中位数 0.075 ms（n=12），首字节 0.075 ms（n=12），总耗时 0.423 ms（n=12）；抓包点 RTT 中位数 0.019 ms（n=12）。
- 受损：4/12 成功，失败 8（`tcp_timeout` 7、`http_timeout` 1）；成功建连样本 TCP 建连中位数 98.098 ms（n=5），首字节中位数 253.212 ms（n=4），总耗时中位数 1001.416 ms（n=12）；抓包点 RTT 中位数 0.055 ms（n=5）。
- 抓包：53 包，可见握手 5/5，疑似重传 3/32，RST 2/53；基线抓包 120 包。

### 可选实验 D：受控 DNS

- `diagnose --protocol dns`：`web.netlens.lab` 成功解析到 `172.28.0.10`；`missing.netlens.lab` 返回 `dns_failure`（`gaierror`）。
- PCAP：8 个 DNS 包，查询/响应 4/4；响应码 NOERROR 2/4、NXDOMAIN 2/4（证据 `dns_nonzero_rcode = 2/4`）。

## 五、建议与后续

- **先定位故障阶段再处置**：`dns_failure` → 查域名与解析配置；`tcp_refused` → 查服务是否监听与端口/绑定地址；`tcp_timeout` → 查主机/容器存活、路由/ARP 与 DROP 策略；`http_status_error` → 查路径/鉴权/服务端 5xx。
- **不要只看 PCAP 的 RTT 或握手数**：本机出方向 netem 丢弃的 SYN 不在抓包点可见，且抓包 RTT 不含出方向排队；排障时把 `diagnose` 结果与 PCAP 报告第 7 节证据一起看。
- **重传指标看分子与分母**：纯 ACK 不计入可重传段；本日 C 受损的 3 次疑似重传均为 FIN 重传，不能直接推断为数据段丢包。
- **实验结论不夸大**：本次仅 12 次探测/阶段且 netem 丢包具有随机性；如需评估稳定性，应重复运行并记录多次结果，而不是引用单次百分比作为长期成功率。
- **隐私与隔离**：抓包与 `tc` 只允许在隔离实验容器/网络命名空间中执行；不要把 `reports/`、PCAP 或 SQLite 提交到仓库。

## 六、口径与限制

- 所有比例均来自实际运行：基线 12/12、受损 4/12；失败分类以 `diagnose` 的 category 为准。
- 抓包点 RTT = 同一连接唯一 SYN 首次出现到匹配 SYN-ACK（ACK = seq+1）的时间差；是估算值，不是纯链路 RTT。
- 疑似重传 = 同向五元组 + 相同 seq 的可重传 TCP 段（payload>0 或 SYN/FIN 置位）重复出现；纯 ACK 的 seq 天然不变，不参与。
- DNS 仅统计 UDP/53 可解析报文；HTTP 仅统计 TCP 载荷首行的明文请求/响应；HTTPS 不解析加密内容。
- 本次数据只来自隔离实验网络 `172.28.0.0/24`，不包含真实用户流量、HTTP 正文、Cookie 或 Authorization；完整口径见 `README.md`、`docs/experiments.md` 与 `docs/runbook.md`。

## 七、复现命令

```bash
./scripts/run_experiments.sh                       # 重新执行隔离实验并生成 reports/exp/
python scripts/build_snapshot.py --exp-dir reports/exp --output dashboard/data/snapshot.json
python scripts/generate_dashboard.py               # 生成 dashboard/index.html 与 docs/images/dashboard.png
python scripts/generate_daily_report.py --output docs/sample_daily_report.md
```

---

*本文件为示例日报，由 `scripts/generate_daily_report.py` 根据 `dashboard/data/snapshot.json` 自动生成；数字来自 2026-12-25 UTC 的一次实际运行，不代表生产环境的长期状态。*
