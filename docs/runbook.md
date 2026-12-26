# NetLens 常见网络故障排查手册（Runbook）

本手册说明如何把 NetLens 的 `diagnose` 分类、PCAP 统计证据和只读系统命令结合起来判断问题。所有示例只针对本机、回环或已获授权的测试目标；不要对未授权主机执行扫描或抓包，也不要在宿主机上使用 `iptables -F`、修改默认路由或覆盖 `/etc/resolv.conf` 等方式"排查"。

> 排查顺序建议：**先确认故障阶段（DNS → TCP → TLS → HTTP）→ 再看 PCAP 的握手/重传/响应证据 → 最后结合服务端与路径状态定位根因**。NetLens 的结论是证据，不是自动修复；`diagnose` 退出码 2 只代表探测失败，不代表程序错误。

## 0. 通用命令

```bash
# 结构化探测（JSON 默认；--format text 便于人工阅读）
python -m netlens diagnose --host <target-host> --port <port> --protocol http --timeout 3 --format text
python -m netlens diagnose --host <target-host> --port <port> --protocol tcp --timeout 3 --count 3

# 采集本机状态（不修改任何配置）
python -m netlens collect --output reports/collect/state.json --csv-dir reports/collect/csv

# 解析抓包并生成带证据的报告
python -m netlens parse <capture.pcap> --output reports/incident/parsed.json
python -m netlens report <capture.pcap> --output-dir reports/incident --probes reports/incident/probes.json
```

读数时始终关注三件事：**分类（category）**、**分子/分母**、**口径**。例如 `tcp_refused = 3/3` 表示 3 次唯一 SYN 尝试全部被拒绝；`tcp_syn_unanswered = 3/3` 表示抓包中没有任何 SYN-ACK 或服务端 RST，两者指向完全不同的原因。

## 1. DNS 失败

### 证据特征

- `diagnose --protocol dns`（或 `--protocol tcp/http` 的 DNS 阶段）返回 `dns_failure` 或 `dns_timeout`；
  - `dns_failure` 常见 `error_type=gaierror`，消息形如 `Name or service not known`；
  - `dns_timeout` 表示 `getaddrinfo` 在 `timeout` 内未返回（NetLens 用守护线程等待实现超时，不会永久阻塞）。
- PCAP 报告第 7 节：
  - `dns_nonzero_rcode`：分子为 rcode≠0 的 DNS 响应数，分母为有效 DNS 响应数（例如 NXDOMAIN = 2/4）；
  - `dns_unanswered`：分子为找不到相同 DNS ID + 域名的响应的查询数，分母为有效 DNS 查询数；
  - 配套看第 4 节的查询类型（A/AAAA）、响应码（NOERROR/NXDOMAIN/SERVFAIL/…）与域名。
- `collect` 输出的 `dns.nameservers`、`dns.search`、`dns.options` 可确认本机实际使用的解析配置。

### 判读要点

| 观察 | 更可能的原因 | 说明 |
| --- | --- | --- |
| 查询有响应，rcode = NXDOMAIN (3) | 域名拼写错误、记录未发布、搜索域不匹配 | DNS 服务器可达且正常工作；`getaddrinfo` 层表现为 `dns_failure` |
| 查询有响应，rcode = SERVFAIL (2) / REFUSED (5) | 上游 DNS 故障、递归解析被拒绝、区域配置问题 | NetLens 的 `diagnose` 仍归为 `dns_failure`，需要看 PCAP 的 `dns_rcode` 细分 |
| 查询无响应（`dns_unanswered` 分子 > 0）或 `dns_timeout` | DNS 服务器不可达、UDP/53 被丢包或拦截、超时过短 | 结合 `tcp_timeout`/路由证据，确认是解析器还是网络路径问题 |
| A 查询有 NOERROR，AAAA 查询为 NODATA 或 NXDOMAIN | 只有 IPv4 记录或只有 IPv6 记录 | NODATA（NOERROR + 0 答案）不是失败；`getaddrinfo` 会尝试可用地址族 |
| `host` 是 IP 字面量 | 不产生 DNS 查询 | NetLens 会在 `notes` 中提示"host 为 IP 字面量"；`dns_ms` 只代表 `getaddrinfo` 数值解析耗时 |

### 后续只读排查命令

```bash
# 查看本机解析配置（只读）
cat /etc/resolv.conf
python -m netlens collect | python -c "import json,sys; d=json.load(sys.stdin); print(d['dns'])"

# 绕过 NetLens 观察系统解析结果（仅查询你负责的域名）
getent ahosts <target-host>
getent hosts <target-host>
command -v dig >/dev/null && dig +time=2 +tries=1 <target-host> A
command -v resolvectl >/dev/null && resolvectl query <target-host>

# 抓包确认 DNS 响应码（仅在隔离实验网络或已获授权的环境；不要在宿主机默认网卡抓个人流量）
# 例：在 NetLens 实验 client 容器内
docker compose -f deploy/docker-compose.yml -p netlens-lab exec -T client \
  tcpdump -ni eth0 -c 10 'udp port 53'
```

处置建议（由对应环境负责人执行）：核对域名拼写与搜索域；确认 DNS 服务/区域配置与上游可达性；检查解析器超时设置；不要通过清空防火墙或覆盖全局 DNS 来"测试"。

## 2. 端口拒绝（Connection refused / RST）

### 证据特征

- `diagnose --protocol tcp`（或 HTTP 的 TCP 阶段）返回 `tcp_refused`，`error_type=ConnectionRefusedError`，错误消息包含"被拒绝（对端返回 RST / Connection refused）"。
- 注意与 `tcp_error` 区分：`tcp_error` 是其它 `OSError`（例如网络不可达），并不是对端明确返回 RST。
- PCAP 报告：
  - 证据 `tcp_refused`：分子为"唯一 SYN 后先收到服务端反向 RST（ACK=seq+1 或 0）且无 SYN-ACK"的尝试数，分母为唯一 SYN 尝试数（实验 B-1：3/3）；
  - 证据 `tcp_rst`：分子为 RST 置位的 TCP 包数，分母为 TCP 包总数（3/6）；
  - 第 5.5 节握手明细中 `status=refused`，`syn_packet_index` 与 `rst_packet_index` 成对出现。

### 判读要点

- **SYN → RST,ACK**：目标主机的协议栈可达，但该端口没有进程监听（或被 REJECT 规则拒绝）。常见于：服务未启动、监听端口写错、只监听了 `127.0.0.1` 而客户端访问的是外部地址、容器端口未监听。
- **收到 ICMP 不可达导致的 `tcp_error`**：应归为网络层问题，而不是"端口拒绝"；看 `error_type` 是 `OSError` 而不是 `ConnectionRefusedError`。
- **连接建立后中途出现 RST**：不是 `tcp_refused`（该分类只针对握手阶段 SYN 后的拒绝）；应看第 4 节"TCP RST"。
- `tcp_rst` 只说明抓到了 RST 包，不能单独证明是"端口未监听"；必须结合握手明细与时间顺序。

### 后续只读排查命令

```bash
# 本机监听情况（只读）
ss -ltn
ss -ltnp 'sport = :<port>'        # 需要相应权限才能看到进程名
python -m netlens collect --output reports/collect/state.json

# 从客户端再次确认分类（仅限已授权目标）
python -m netlens diagnose --host <target-host> --port <port> --protocol tcp --timeout 3 --format text

# 查看本机服务状态（示例，按实际服务名替换；只读）
systemctl status <service-name> --no-pager
```

在 NetLens 实验环境中可对照 B-1 场景：web 容器内 nginx 只监听 80/8080，访问 8081 即可复现 `tcp_refused = 3/3`、`tcp_rst = 3/6`。

处置建议：确认服务进程存活与监听地址（`0.0.0.0`/`::` vs `127.0.0.1`）；核对客户端连接的目标端口；检查容器端口映射/服务配置；在受控环境确认防火墙策略是 REJECT（返回 RST）还是 DROP（静默丢弃，会表现为超时而不是拒绝）。

## 3. 连接超时（TCP timeout）

### 证据特征

- `diagnose` 返回 `tcp_timeout`，`error_type=TimeoutError`，消息形如"连接 172.28.0.10:80 超过 2 秒未完成"；若 TCP 建连成功但之后无响应，则是 `http_timeout` / `tls_timeout`，不要与 `tcp_timeout` 混淆。
- PCAP 报告：
  - 证据 `tcp_syn_unanswered`：分子为抓包中既无匹配 SYN-ACK 也无服务端 RST 的唯一 SYN 尝试数，分母为唯一 SYN 尝试数（实验 B-2：3/3）；
  - 证据 `tcp_retransmissions`：若同一 SYN 被重传，会以相同 seq 出现多次并计入分子（实验 B-2：3/6 个可重传段）；
  - 第 5.4 节列出重复 SYN 的 seq、包序号与次数；第 5.3 节 RTT 可能为 0 样本。
- 重要边界：`unanswered` 是**抓包窗口内的观测**。抓包结束时迟到的 SYN-ACK 也会让某个 SYN 看起来"未响应"，因此需要与 `diagnose` 的实时超时结果互相印证。

### 判读要点

| 组合 | 更可能的原因 |
| --- | --- |
| `diagnose tcp_timeout` + PCAP 有 SYN 重传且无 RST | 目标不可达/停机、路径丢包或防火墙 DROP；实验 B-2 是停止 web 容器后 SYN 无响应 |
| `diagnose tcp_timeout` + 抓包完全没有 SYN | 抓包点在本机丢包/排队之后（如 netem），或抓包过滤器/起点不对；参见实验 C 的 7 次 `tcp_timeout` 在 PCAP 中不可见 |
| `diagnose tcp_timeout` + 目标为域名且 `dns_ms` 正常 | 问题在 TCP 路径而非 DNS；对照 B-2 与 C |
| `diagnose tcp_timeout` 但 `dns_timeout` 也出现 | 先排查 DNS 与解析器超时，再谈 TCP |

### 后续只读排查命令

```bash
# 路由选择与接口状态（只读）
ip route get <target-ip>
ip -s link show dev <iface>

# 目标基本可达性（仅在已授权网络；ICMP 可能被过滤，超时不能单独证明故障）
ping -c 3 <target-ip>

# 再次探测并指定较短超时，观察是否为稳定超时
python -m netlens diagnose --host <target-host> --port <port> --protocol tcp --timeout 2 --count 3 --format text

# 仅在 NetLens 隔离实验容器内查看是否有人为注入的 qdisc（不要在宿主机随意改动 tc）
docker compose -f deploy/docker-compose.yml -p netlens-lab exec -T client tc qdisc show dev eth0
```

处置建议：确认目标主机/容器是否存活、路由与 ARP 邻居是否正常；检查中间防火墙是 DROP 还是 REJECT（DROP 表现为超时，REJECT 常表现为 RST/拒绝）；在受控环境用 `tc netem` 复现时，注意本机 egress qdisc 丢弃的出方向包在 `eth0` 抓包点不可见；不要通过在宿主机上修改路由/防火墙来"验证"。

## 4. TCP RST

### 证据特征

- PCAP 证据 `tcp_rst`：分子 = RST 置位 TCP 包数，分母 = TCP 包总数；第 5.5 节握手明细中 `refused` 记录会给出 `rst_packet_index`。
- 结合位置判断语义：
  - **握手阶段**（SYN 之后的第一个反向包是 RST）：通常对应 `tcp_refused`（端口未监听或 REJECT）；
  - **已建立连接后**出现 RST：`diagnose` 不一定会给出 `tcp_refused`；可能表现为 `http_error`（`ConnectionResetError`）或 HTTP 响应异常，也可能是服务端/中间设备主动重置。
- 实验 C 的受损阶段出现 2 个 RST（同一连接上客户端与服务端各 1 个），该连接正是 1 次 `http_timeout` 的探测：客户端在超时后关闭，而服务端迟到的响应/FIN 到达，抓包中可见 RST 交互。这说明"看到 RST"不等于"端口拒绝"。

### 判读要点

- 看 RST 的方向、序号/确认号与发生时间：`tcp_rst` 的分母是 TCP 包总数，不能单独用它推断故障率；
- 先查是否有 `tcp_refused`（握手阶段拒绝）；若没有，再查 RST 前的最后一条 HTTP/TCP 交互、服务端日志与超时设置；
- 结合 `diagnose` 的 `http_error` / `http_timeout` / 成功状态判断：RST 可能是超时关闭、服务重启、连接空闲回收、负载均衡/中间设备重置或应用主动中止。

### 后续只读排查命令

```bash
# 复现并观察 classify
python -m netlens diagnose --host <target-host> --port <port> --protocol http --timeout 3 --format text

# 报告中的握手与 RST 证据
python -m netlens report <capture.pcap> --output-dir reports/incident
# 查看 reports/incident/<stem>_tables/tcp_handshakes.csv 与 evidence.csv

# 服务端连接状态（在目标主机上，只读）
ss -tin
ss -ltn 'sport = :<port>'

# 仅在实验环境：抓取少量握手包（不要对生产或无授权环境抓包）
docker compose -f deploy/docker-compose.yml -p netlens-lab exec -T client \
  tcpdump -ni eth0 -c 20 'tcp port <port> and host <target-ip>'
```

处置建议：对比 RST 前后的请求/响应时间线；确认服务是否发生重启/超时关闭/连接数上限；检查中间设备（LB、NAT、防火墙）的空闲超时与重置策略；必要时在受控环境用 `tc netem` 或停止服务复现（参考实验 B/C）。

## 5. 重传升高

### 证据特征

- 报告第 5 节与第 7 节：
  - `tcp_retransmissions`：分子 = 同一源/目的 IP、源/目的端口和 sequence number 的同向可重传 TCP 段重复出现时，第二次及以后的出现次数；分母 = `tcp_retransmission_eligible`（payload>0 或 SYN/FIN 置位的 TCP 段数）。**纯 ACK 不计入**，因为纯 ACK 的 seq 天然不变，计入会产生误报。
  - `tcp_retransmissions.csv`：按"五元组 + seq"给出出现次数、疑似重传次数与数据包序号；报告第 5.4 节展示 Top 10。
  - 配套看 `tcp_rtt_ms`（抓包点估算）、`tcp_syn_unanswered`、`tcp_rst` 与 `diagnose` 的超时/耗时。
- 示例：实验 C 受损阶段 `tcp_retransmissions = 3/32`（基线 0/72），3 次均为服务端 FIN 重传；实验 B-2 `3/6` 为 SYN 重传。

### 判读要点

- 先看**分母规模**：`3/32` 与 `3/6` 的含义不同，不要只看分子；也不要只看百分比而忽略分母。
- 看**重传的是什么**：SYN 重传 → 建连阶段丢包/超时；数据重传 → 请求/响应阶段丢包；FIN 重传 → 关闭阶段 ACK 丢失或延迟（实验 C 即为 FIN 重传）。
- 结合 `diagnose`：若 `tcp_ms` / `total_ms` 明显增大并出现 `tcp_timeout`/`http_timeout`，且抓包可见重传，说明 TCP 正在通过重传恢复或已超过应用超时。
- 抓包点限制：本机 netem 丢弃的出方向包在 `eth0` 抓包点可能不可见；`tcpdump` 的 `packets dropped by kernel` 也必须在日志中确认是否为 0。PCAP 中"未响应 SYN"与"重传"数量可能低于实际发送量。
- 不要仅凭 RTT 升高下结论：如实验 C 所示，出方向排队时延可能出现在探测耗时中，而抓包点的 SYN→SYN-ACK 差值几乎不变。

### 后续只读排查命令

```bash
# 报告与重传明细
python -m netlens report <capture.pcap> --output-dir reports/incident --probes <probes.json>
column -s, -t < reports/incident/<stem>_tables/tcp_retransmissions.csv 2>/dev/null || cat reports/incident/<stem>_tables/tcp_retransmissions.csv

# 观察多次探测的耗时分布与超时（仅限已授权目标）
python -m netlens diagnose --host <target-host> --port <port> --protocol http --timeout 3 --count 10 --interval 0.2

# 本机接口错误/丢包计数（只读）
ip -s link show dev <iface>
nstat -az TcpRetransSegs TcpExtTCPLostRetransmit 2>/dev/null || true

# 仅在 NetLens 隔离实验网络中查看 tc 规则
docker compose -f deploy/docker-compose.yml -p netlens-lab exec -T client tc qdisc show dev eth0
```

处置建议：确认抓包日志中内核丢包计数；检查链路/无线质量、中间设备队列与限速；核对 MTU/分片；在受控环境复现时记录 `tc netem` 参数与清理结果（`netem_removed`），并注意实验 C 表明单次运行的失败次数会波动。

## 6. HTTP 4xx / 5xx

### 证据特征

- `diagnose --protocol http(s)` 收到合法响应但状态码 >= 400 时分类为 `http_status_error`，`http_status` 保留实际状态码，`error_type` 为 `HTTP404` / `HTTP500` 等；耗时字段照常记录，但 `ok=false`。
- PCAP 报告第 6 节与第 7 节：
  - 第 6.1/6.2/6.3 节：请求方法、去除查询串后的路径、状态码分布（分母为可识别明文 HTTP 请求/响应数）；
  - 证据 `http_error_responses`（状态码 >= 400 / 全部明文响应）、`http_4xx`（400–499 / 全部明文响应）、`http_5xx`（500–599 / 全部明文响应）；
  - 证据 `http_malformed`：TCP 载荷首行以 `HTTP/` 或标准方法开头但无法解析的包数，分母 = 请求包数 + 响应包数 + 首行异常包数；
  - 注意：首行合法但响应头/正文异常、或服务端返回非 HTTP 内容（如空响应、纯文本错误页）可能被归为 `http_protocol_error` / `http_error`，不一定进入 4xx/5xx 统计。
- HTTPS：`diagnose --protocol https` 会先完成 TLS 握手再发 HTTP 请求；若 TLS 失败为 `tls_error`/`tls_timeout`，不会产生 HTTP 状态码。PCAP 不解析加密内容，HTTP 统计只覆盖明文 HTTP。

### 判读要点

| 观察 | 方向 |
| --- | --- |
| 4xx 集中（如 404、401/403、405、429） | 请求侧/权限/路由/限流问题：核对 `http_paths`、`http_methods`、URL 端口与反代规则、鉴权与配额 |
| 5xx 集中（500、502、503、504） | 服务端或其上游异常：查应用日志、上游连接、超时、资源耗尽、发布变更 |
| 5xx 伴随 `diagnose` 的 `http_timeout` 或 `http_error` | 服务端响应慢/连接被重置；看 `first_byte_ms`、`total_ms` 与 PCAP RST/重传 |
| HTTP 响应正常但 `http_malformed > 0` | 对端返回了畸形响应或非 HTTP 内容（如误连到非 HTTP 端口、代理错误页），需要看响应元数据与端口 |
| `diagnose` 为 `tcp_refused` / `tcp_timeout` | 问题在连接阶段，不是 4xx/5xx；不要只看 HTTP 层 |
| 只有 HTTPS 流量且没有 HTTP 统计 | 预期行为：NetLens 不解析 TLS 加密内容，改用 `diagnose --protocol https` 分类 |

### 后续只读排查命令

```bash
# 对已授权目标执行单次 HTTP 诊断（不跟随重定向，不发送认证信息）
python -m netlens diagnose --host <target-host> --port <port> --protocol http --path /health --timeout 3 --format text
python -m netlens diagnose --host <target-host> --port <port> --protocol https --path /health --timeout 3 --format text

# 查看报告中的方法/路径/状态码与证据表
python -m netlens report <capture.pcap> --output-dir reports/incident
cat reports/incident/<stem>_tables/http_statuses.csv
cat reports/incident/<stem>_tables/http_paths.csv
cat reports/incident/<stem>_tables/evidence.csv

# 使用 curl 复看状态码与耗时的精简信息（仅限已授权目标；不要把 Cookie/Authorization 写进命令历史）
curl -sS -o /dev/null -D - --max-time 3 'http://<target-host>:<port>/health'

# 服务端日志（按实际部署方式选择；只读）
journalctl -u <service-name> -n 100 --no-pager
docker compose -f deploy/docker-compose.yml -p netlens-lab logs --tail=50 web
```

处置建议：4xx 优先核对请求路径/方法/端口映射、鉴权与限流；5xx 优先查服务端错误日志与上游依赖（数据库、缓存、代理）；同时对照 `diagnose` 的传输层分类，排除"其实是连接超时或 TLS 失败"的情况；在实验环境中可对照实验 A（3 次 200）与单元测试中的 404/500/畸形响应分类。

## 7. 一页式决策表

| `diagnose` 分类 | PCAP 证据 | 典型结论 | 首先检查 |
| --- | --- | --- | --- |
| `dns_failure` / `dns_timeout` | `dns_nonzero_rcode`、`dns_unanswered` | 域名解析失败或 DNS 不可达 | 域名/记录、解析器配置、`dns_rcode` |
| `tcp_refused` | `tcp_refused`、`tcp_rst`、握手 `refused` | 端口未监听或 REJECT | 服务是否监听、监听地址、端口 |
| `tcp_timeout` | `tcp_syn_unanswered`、SYN 重传 | 目标不可达/停机/丢包/静默 DROP | 主机/容器存活、路由/ARP、防火墙 DROP |
| `tls_error` / `tls_timeout` | 仅 TCP（不解析 TLS） | 证书/握手/协议不匹配或端口不是 TLS | 端口是否 TLS、证书与 SNI、超时 |
| `http_timeout` / `http_error` / `http_protocol_error` | 握手/重传/RST、`http_malformed` | 已建连但响应慢、被重置或非 HTTP | 服务端日志、上游依赖、端口是否 HTTP |
| `http_status_error` | `http_error_responses`、`http_4xx`/`http_5xx` | 服务可达且返回了错误状态码 | 请求路径/方法/鉴权、服务端 5xx 根因 |
| `success` 但 PCAP 有重传 | 重传/超时证据 | 本次成功但路径存在丢包/延迟 | 链路质量、重传趋势与抓包点位置 |
