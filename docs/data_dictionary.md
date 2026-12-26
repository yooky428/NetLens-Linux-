# NetLens 数据字典

本文档描述 NetLens 各命令输出、报告 CSV、SQLite、dashboard 快照与实验原始 JSON 的字段定义。所有字段名与当前实现（`src/netlens/`）一致。

## 0. 通用约定

| 约定 | 说明 |
| --- | --- |
| 时间 | JSON 中 `timestamp` 为 Unix 秒（浮点，UTC 基准）；带 `_iso` 的字段为 UTC ISO 8601 字符串；`*_ms` 为毫秒（浮点，保留 3 位小数） |
| 空值 | JSON 为 `null`；CSV 为空白；报告 Markdown 显示 `—`；比例分母为 0 时 `ratio` 为 `null` |
| IP 地址 | 仅来自受控环境或 RFC 5737 文档网段（合成夹具使用 `192.0.2.0/24`、`198.51.100.0/24`；实验使用 `172.28.0.0/24`） |
| 端点格式 | IPv4 为 `ip:port`；IPv6 为 `[ip]:port`；无端口时仅 `ip` |
| 不保存的数据 | 数据包载荷、HTTP 正文与响应头、Cookie、Authorization、URL 查询参数、TLS 明文均不进入任何结构化输出 |
| 方向值 | `client_to_server`、`server_to_client`、`unknown`（推断值，见 `README.md` 指标口径） |

## 1. `collect` 输出（JSON）

顶层对象：

| 字段 | 类型 | 可空 | 说明 |
| --- | --- | --- | --- |
| `schema_version` | string | 否 | 当前为 `"1.0"` |
| `tool` | string | 否 | 固定 `"netlens"` |
| `collected_at` | string | 否 | 采集时间（UTC ISO 8601，秒级） |
| `hostname` | string | 否 | 主机名（优先 `/proc/sys/kernel/hostname`，回退 `socket.gethostname()`） |
| `kernel` | string | 否 | `platform.release()` |
| `sources` | string[] | 否 | 实际成功读取的数据源，如 `"/proc/net/dev"`、`"ip -j addr"`、`"ss -H -tuln"` |
| `interfaces` | object[] | 否 | 网卡列表，按 `name` 排序；结构见下表 |
| `routes` | object[] | 否 | 路由表；优先来自 `ip -j route`，否则来自 `/proc/net/route` |
| `route_source` | string \| null | 是 | `"ip"`、`"/proc/net/route"` 或 `null` |
| `listening_ports` | object[] | 否 | 监听端口；优先 `ss -H -tuln`，回退 `/proc/net`；按协议、端口、地址排序去重 |
| `sockets` | object[] | 否 | `/proc/net/{tcp,tcp6,udp,udp6}` 中的 Socket 列表 |
| `dns` | object | 否 | `/etc/resolv.conf` 解析结果 |
| `statistics` | object | 否 | 汇总统计 |
| `tools` | object | 否 | `{"ip": {"available": bool, "errors": string[]}, "ss": {...}}` |
| `tool_errors` | object[] | 否 | 外部命令失败记录：`{"tool", "operation", "error"}` |
| `warnings` | string[] | 否 | 面向用户的警告（含工具缺失、`/proc` 读取失败等） |
| `csv_files` | string[] | 是 | 仅当 CLI 指定 `--csv-dir` 时出现，列出导出的 CSV 文件名 |

### 1.1 `interfaces[]`

| 字段 | 类型 | 可空 | 说明 |
| --- | --- | --- | --- |
| `name` | string | 否 | 接口名（如 `lo`、`eth0`） |
| `index` | integer | 是 | 接口索引（来自 `ip -j addr` 的 `ifindex`） |
| `mac` | string | 是 | MAC 地址（来自 `ip -j addr` 的 `address`） |
| `mtu` | integer | 是 | MTU |
| `operstate` | string | 是 | 操作状态（`UP`/`DOWN`/`UNKNOWN` 等） |
| `flags` | string[] | 否 | 接口 flags（如 `UP`、`LOOPBACK`） |
| `addresses` | object[] | 否 | `{"family": "inet"\|"inet6", "address": string, "prefixlen": int, "scope": string \| null}` |
| `stats` | object \| null | 是 | `/proc/net/dev` 的 16 项整数计数：`rx_bytes`, `rx_packets`, `rx_errors`, `rx_dropped`, `rx_fifo_errors`, `rx_frame_errors`, `rx_compressed`, `rx_multicast`, `tx_bytes`, `tx_packets`, `tx_errors`, `tx_dropped`, `tx_fifo_errors`, `tx_collisions`, `tx_carrier_errors`, `tx_compressed`；仅在 `ip` 中出现的接口为 `null` |

### 1.2 `routes[]`

| 字段 | 类型 | 可空 | 说明 |
| --- | --- | --- | --- |
| `raw_source` | string | 否 | `"ip"` 或 `"proc"` |
| `interface` | string \| null | 是 | 出接口（`ip`: `dev`；`proc`: `Iface`） |
| `destination` | string \| null | 是 | 目的网络；`ip` 下可能是 `"default"` 或 CIDR；`proc` 下为点分 IPv4 |
| `gateway` | string \| null | 是 | 网关地址 |
| `mask` | string \| null | 是 | 子网掩码（仅 `/proc/net/route` 提供） |
| `flags` | integer \| string \| null | 是 | `ip` 下为列表拼接的字符串，`proc` 下为整数位图 |
| `metric` | integer \| null | 是 | 路由度量值 |
| `mtu` | integer \| null | 是 | MTU（`ip` 路由项可选） |
| `protocol` | string \| null | 是 | 路由协议（`ip` 提供，如 `kernel`、`dhcp`） |
| `scope` | string \| null | 是 | 路由作用域（如 `link`、`global`） |
| `prefsrc` | string \| null | 是 | 首选源地址 |
| `default` | boolean | 否 | 是否默认路由（`default` 或 `0.0.0.0/0` / `0.0.0.0`+`0.0.0.0`） |

### 1.3 `sockets[]`（`/proc/net`）

| 字段 | 类型 | 可空 | 说明 |
| --- | --- | --- | --- |
| `protocol` | string | 否 | `"tcp"` 或 `"udp"` |
| `family` | string | 否 | `"ipv4"` 或 `"ipv6"` |
| `local_address` | string | 否 | 本地地址（`/proc/net` 十六进制按内核字节序解码） |
| `local_port` | integer | 否 | 本地端口 |
| `remote_address` | string | 否 | 远端地址（未连接时为 `0.0.0.0` 或 `::`） |
| `remote_port` | integer | 否 | 远端端口（未连接时为 0） |
| `state` | string | 否 | TCP：`ESTABLISHED`、`SYN_SENT`、`SYN_RECV`、`FIN_WAIT1`、`FIN_WAIT2`、`TIME_WAIT`、`CLOSE`、`CLOSE_WAIT`、`LAST_ACK`、`LISTEN`、`CLOSING`、`NEW_SYN_RECV`；UDP：`UNCONN`、`ESTABLISHED` 等；未知状态为 `UNKNOWN(XX)` |
| `uid` | integer \| null | 是 | Socket 所属 UID |
| `inode` | integer \| null | 是 | Socket inode |

### 1.4 `listening_ports[]`

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `protocol` | string | `"tcp"` 或 `"udp"` |
| `local_address` | string | 监听地址；`ss` 输出中的 `*` 保留，IPv6 不带方括号 |
| `port` | integer | 监听端口 |
| `state` | string | `"LISTEN"`（TCP）或 `"UNCONN"`（UDP） |
| `source` | string | `"ss"` 或 `"/proc/net"`（回退） |

### 1.5 `dns`、`statistics` 与 CSV

`dns`：`source`（文件路径）、`nameservers`（去重后的 string[]）、`search`（string[]）、`domain`（string \| null）、`options`（string[]）。

`statistics`：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `interface_totals` | object | 各接口 `/proc/net/dev` 中 `rx_bytes`、`rx_packets`、`rx_errors`、`rx_dropped`、`tx_bytes`、`tx_packets`、`tx_errors`、`tx_dropped` 之和（含 `lo`） |
| `interface_count` | integer | `len(interfaces)` |
| `socket_count` | integer | `len(sockets)` |
| `tcp_state_counts` | object | TCP 各状态计数 |
| `udp_state_counts` | object | UDP 各状态计数 |
| `listening_port_count` | integer | `len(listening_ports)` |
| `tool_error_count` | integer | `len(tool_errors)` |
| `warning_count` | integer | `len(warnings)` |

`--csv-dir` 导出文件：

| 文件 | 列 |
| --- | --- |
| `interfaces.csv` | `name, index, mac, mtu, operstate, addresses, rx_bytes, rx_packets, rx_errors, rx_dropped, tx_bytes, tx_packets, tx_errors, tx_dropped`（`addresses` 以 `; ` 连接） |
| `sockets.csv` | `protocol, family, local_address, local_port, remote_address, remote_port, state, uid, inode` |
| `listening_ports.csv` | `protocol, local_address, port, state, source` |
| `routes.csv` | `raw_source, interface, destination, gateway, mask, flags, metric, mtu, protocol, scope, prefsrc, default` |
| `dns.csv` | `type, value`（`type` 为 `nameservers` / `search` / `domain` / `options`） |

## 2. `parse` 输出（JSON）

顶层 `ParseResult`：

| 字段 | 类型 | 可空 | 说明 |
| --- | --- | --- | --- |
| `schema_version` | string | 否 | `"1.0"` |
| `tool` | string | 否 | `"netlens"` |
| `input` | string | 否 | 输入文件名（仅 basename，不含本地目录） |
| `generated_at` | string | 否 | 解析批次生成时间（UTC ISO 8601） |
| `packet_count` | integer | 否 | 读入的数据包总数（`len(records)`） |
| `parsed_count` | integer | 否 | `packet_count - unknown_count` |
| `unknown_count` | integer | 否 | 无法解析为受支持 IPv4 协议或文件截断的包数 |
| `parse_duration_ms` | number \| null | 是 | 本机解析耗时（毫秒，实测） |
| `truncated_by_limit` | boolean | 否 | 是否因 `--limit` 提前停止 |
| `warnings` | string[] | 否 | 解析警告（文件为 0 字节、记录截断、存在未知包等） |
| `file_error` | string \| null | 是 | 文件头无法读取时的错误；此时 `records` 为空、CLI 退出码为 1 |
| `records` | object[] | 否 | `PacketRecord` 列表，按 PCAP 记录顺序 |

### 2.1 `records[]`（`PacketRecord`）

| 字段 | 类型 | 可空 | 说明 | 示例 |
| --- | --- | --- | --- | --- |
| `packet_index` | integer | 否 | 从 1 开始的记录序号 | `8` |
| `timestamp` | number | 否 | Unix 时间戳（秒，微秒精度） | `1700000000.111` |
| `timestamp_iso` | string | 是 | UTC ISO 8601 | `"2023-11-14T22:13:20.111000+00:00"` |
| `src_mac` | string | 是 | 源 MAC（Ethernet） | `"02:00:00:00:00:01"` |
| `dst_mac` | string | 是 | 目的 MAC（Ethernet） | `"02:00:00:00:00:02"` |
| `src_ip` | string | 是 | 源 IPv4 | `"192.0.2.10"` |
| `dst_ip` | string | 是 | 目的 IPv4 | `"198.51.100.20"` |
| `src_port` | integer | 是 | TCP/UDP 源端口 | `40000` |
| `dst_port` | integer | 是 | TCP/UDP 目的端口 | `80` |
| `protocol` | string | 否 | `TCP` / `UDP` / `DNS` / `ICMP` / `OTHER` / `UNKNOWN` | `"TCP"` |
| `transport` | string | 是 | 传输层：`TCP` / `UDP` / `ICMP`；`UNKNOWN` 为 `null` | `"TCP"` |
| `direction` | string | 否 | `client_to_server` / `server_to_client` / `unknown`（推断值） | `"client_to_server"` |
| `packet_length` | integer | 否 | PCAP 记录的线缆长度（`wirelen`；缺失时用捕获长度） | `152` |
| `captured_length` | integer | 否 | 实际捕获字节数 `len(bytes(pkt))` | `152` |
| `ttl` | integer | 是 | IPv4 TTL | `64` |
| `tcp_flags` | string | 是 | 置位标志，逗号分隔；顺序 `SYN,ACK,FIN,RST,PSH,URG,ECE,CWR,NS`；空串表示无标志 | `"ACK,PSH"` |
| `tcp_seq` | integer | 是 | TCP sequence number（32 位无符号） | `1001` |
| `tcp_ack` | integer | 是 | TCP acknowledgment number | `5001` |
| `tcp_payload_length` | integer | 否 | TCP 载荷字节数（非 TCP 为 0） | `100` |
| `icmp_type` | integer | 是 | ICMP type（8=Echo Request，0=Echo Reply） | `8` |
| `icmp_code` | integer | 是 | ICMP code | `0` |
| `dns_id` | integer | 是 | DNS transaction ID | `4660` |
| `dns_query` | string | 是 | DNS 问题段域名（小写、去末尾点） | `"web.netlens.lab"` |
| `dns_qtype` | string | 是 | `A` / `AAAA` / `CNAME` / `PTR` / `TXT` / `MX` / `NS` / `SOA` / `SRV` / `HTTPS` / `ANY` 或数字字符串 | `"A"` |
| `dns_is_response` | boolean | 是 | `false`=查询（QR=0），`true`=响应（QR=1）；非 DNS 为 `null` | `false` |
| `dns_rcode` | integer | 是 | 仅响应的 RCODE（0=NOERROR，2=SERVFAIL，3=NXDOMAIN，5=REFUSED…） | `3` |
| `dns_rcode_name` | string | 是 | RCODE 名称（未知为 `RCODE<n>`） | `"NXDOMAIN"` |
| `http_method` | string | 是 | 明文 HTTP 请求方法（GET/POST/PUT/DELETE/HEAD/OPTIONS/PATCH/CONNECT/TRACE） | `"GET"` |
| `http_path` | string | 是 | 明文 HTTP 请求路径（去 scheme/host、查询串、片段，截断到配置上限并追加 `...`） | `"/search"` |
| `http_status` | integer | 是 | 明文 HTTP 响应状态码 | `200` |
| `http_version` | string | 是 | HTTP 版本 | `"1.1"` |
| `http_malformed` | boolean | 否 | 首行疑似 HTTP 但无法解析 | `false` |
| `parse_error` | string | 是 | `UNKNOWN` 记录的原因（非 IPv4、截断、畸形、读取失败） | `"非 IPv4 或无法解析网络层"` |

分类规则：

- `DNS`：UDP 源或目的端口为 53，且 DNS payload 可被 Scapy 解析（即使问题段缺失，只要 QR 可读仍记为 DNS）；解析失败的 UDP/53 包保留 `protocol="UDP"`。
- `OTHER`：可解析为 IPv4，但传输层不是 TCP/UDP/ICMP 的包（不算 `unknown_count`）。
- `UNKNOWN`：非 IPv4（ARP、IPv6、未知 EtherType）、畸形/截断记录、文件记录读取失败；计入 `unknown_count`。
- HTTP 识别：不限制端口，仅检查 TCP 载荷首行（最多前 4096 字节）是否匹配 `METHOD SP target SP HTTP/x.y` 或 `HTTP/x.y NNN`。

## 3. `diagnose` 输出（JSON）

顶层：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `schema_version` | string | `"1.0"` |
| `tool` / `command` | string | `"netlens"` / `"diagnose"` |
| `generated_at` | string | 生成时间（UTC ISO 8601） |
| `target` | object | `{"host": string, "port": integer, "protocol": "dns"\|"tcp"\|"http"\|"https"}` |
| `parameters` | object | `{"timeout_s": number, "count": integer, "interval_s": number, "path": string \| null}`；`path` 为去掉查询串/片段后的路径 |
| `summary` | object | 见 3.2 |
| `results` | ProbeResult[] | 见 3.1 |

### 3.1 `results[]`（`ProbeResult`）

| 字段 | 类型 | 可空 | 说明 |
| --- | --- | --- | --- |
| `seq` | integer | 否 | 本次批次中的序号，从 1 开始 |
| `protocol` | string | 否 | `dns` / `tcp` / `http` / `https` |
| `host` | string | 否 | 用户指定目标 |
| `port` | integer | 否 | 目标端口（默认 `dns=53, tcp=80, http=80, https=443`） |
| `path` | string \| null | 是 | 仅 HTTP(S)：脱敏后的路径（去查询串/片段，最多 200 字符） |
| `category` | string | 否 | 见 3.3 |
| `category_label` | string | 否 | `category` 的中文标签 |
| `ok` | boolean | 否 | 仅 `category == "success"` 为 `true` |
| `resolved_ips` | string[] | 否 | DNS 阶段返回的去重地址（保持 `getaddrinfo` 顺序） |
| `remote_ip` | string \| null | 是 | 实际建立 TCP 连接的对端 IP；建连失败为 `null` |
| `dns_ms` | number \| null | 是 | `getaddrinfo` 耗时；DNS 失败/超时为 `null` |
| `tcp_ms` | number \| null | 是 | TCP 建连耗时（多个解析地址共用同一超时预算）；建连失败为 `null` |
| `tls_ms` | number \| null | 是 | 仅 HTTPS：TLS 握手耗时（失败时为已消耗时间） |
| `first_byte_ms` | number \| null | 是 | 仅 HTTP(S)：从发出请求前到 `recv(1)` 收到首字节的耗时；首字节前失败为 `null` |
| `total_ms` | number \| null | 是 | 从探测开始到结束的总耗时（所有分类均有值） |
| `http_status` | integer \| null | 是 | 合法 HTTP 状态码（含 4xx/5xx） |
| `http_version` | string \| null | 是 | 响应首行中的 HTTP 版本（如 `"1.1"`） |
| `response_bytes` | integer \| null | 是 | 已读取的响应字节数（含状态行与头部；最大 1,048,576 字节） |
| `response_truncated` | boolean | 否 | 是否因超过 1 MiB 上限而截断 |
| `error_type` | string \| null | 是 | 异常类名或 `HTTP<status>`、`DnsTimeoutError`、`EmptyResponse`、`BadStatusLine`、`NoAddress` 等 |
| `error_message` | string \| null | 是 | 截断到 240 字符的错误摘要 |
| `started_at` | string | 否 | 探测开始时间（UTC ISO 8601，秒级） |
| `notes` | string[] | 否 | 补充说明（如 IP 字面量未发起 DNS 查询、多地址回退、响应截断等） |

### 3.2 `summary`

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `total` / `success` / `failed` | integer | 总次数 / 成功次数 / 失败次数 |
| `success_rate` | number \| null | `success / total`（保留 6 位小数） |
| `categories` | object | 各 category 次数，如 `{"success": 4, "tcp_timeout": 7, "http_timeout": 1}` |
| `category_labels` | object | 各 category 的中文标签 |
| `http_statuses` | object | 状态码字符串到次数的映射（仅 HTTP(S) 有状态码的结果） |
| `dns_failures` | integer | `dns_failure + dns_timeout` |
| `tcp_refused` / `tcp_timeouts` | integer | `tcp_refused` 次数 / `tcp_timeout` 次数 |
| `tls_errors` | integer | `tls_error + tls_timeout` |
| `http_errors` | integer | `http_timeout + http_error + http_protocol_error + http_status_error` |
| `timing_ms` | object | 键为 `dns_ms`、`tcp_ms`、`tls_ms`、`first_byte_ms`、`total_ms`；每项为 `{"count", "min", "mean", "median", "max"}`，仅统计非 `null` 样本 |

### 3.3 `category` 取值

| `category` | 中文标签 | 含义 | 退出码影响 |
| --- | --- | --- | --- |
| `success` | 成功响应 | DNS/TCP 成功，或 HTTP(S) 收到合法且状态码 < 400 的响应 | 0 |
| `dns_failure` | DNS 解析失败 | `getaddrinfo` 抛出 `gaierror` 等，或无返回地址 | 2 |
| `dns_timeout` | DNS 解析超时 | 等待 `getaddrinfo` 超过 `timeout` | 2 |
| `tcp_refused` | 端口拒绝连接 | `ConnectionRefusedError`（对端 RST） | 2 |
| `tcp_timeout` | TCP 连接超时 | 建连超过 `timeout` | 2 |
| `tcp_error` | TCP 连接错误 | 其它 `OSError`（如网络不可达） | 2 |
| `tls_error` | TLS 握手/证书异常 | `SSLError`、证书校验失败等 | 2 |
| `tls_timeout` | TLS 握手超时 | TLS 阶段超时 | 2 |
| `http_timeout` | HTTP 响应超时 | 首字节或完整响应读取超过 `timeout` | 2 |
| `http_error` | HTTP 响应读取异常 | 发送/读取时连接重置等 `OSError` | 2 |
| `http_protocol_error` | HTTP 响应格式异常 | 空响应或状态行不匹配 `HTTP/x.y NNN` | 2 |
| `http_status_error` | HTTP 错误状态码 | 收到合法响应但状态码 >= 400 | 2 |

CLI 退出码：`0` 全部成功；`2` 存在非 `success` 结果（结果仍完整输出）；`1` 用法、参数校验或内部错误；`130` 被中断。

## 4. `report` 输出

### 4.1 `summary.csv` / 报告摘要键

| 指标键 | 类型 | 说明 |
| --- | --- | --- |
| `packet_count` | integer | 输入记录中的总包数 |
| `parsed_count` | integer | `packet_count - unknown_count` |
| `unknown_count` | integer | 无法解析的包数（优先采用解析元数据，并限制在 `[0, packet_count]`） |
| `total_bytes` | integer | 所有 `packet_length` 之和 |
| `first_timestamp` / `last_timestamp` | number \| null | 最早 / 最晚时间戳（Unix 秒） |
| `capture_duration_s` | number \| null | 最晚 - 最早（秒），不是实验 wall time |
| `tcp_packets` | integer | `protocol == "TCP"` 的包数 |
| `tcp_syn_attempts` | integer | 唯一 SYN 尝试数（同五元组同 seq 的重复 SYN 只计一次） |
| `tcp_synack_packets` | integer | SYN+ACK 置位且 RST 未置位的包数（含重传） |
| `tcp_handshakes_completed` | integer | 匹配到反向 SYN-ACK（ACK=seq+1）的唯一 SYN 尝试数 |
| `tcp_connections_refused` | integer | 无 SYN-ACK 但收到服务端反向 RST 的尝试数 |
| `tcp_syn_unanswered` | integer | 抓包中既无 SYN-ACK 也无服务端 RST 的尝试数 |
| `tcp_retransmissions` | integer | 疑似重传分子（可重传段重复出现次数） |
| `tcp_retransmission_eligible` | integer | 参与重传判定的可重传 TCP 段数（payload>0 或 SYN/FIN 置位） |
| `tcp_rst_packets` | integer | RST 置位的 TCP 包数 |
| `tcp_rtt_ms` | object \| null | `{"count","min","mean","median","p95","max"}`；无样本时 `count=0` 其余为 `null` |
| `dns_valid_packets` | integer | 有效 DNS 包数（查询 + 响应） |
| `dns_queries` / `dns_responses` | integer | QR=0 / QR=1 的 DNS 包数 |
| `dns_unanswered_queries` | integer | 找不到相同 DNS ID + qname 响应的查询数 |
| `dns_nonzero_rcode_responses` | integer | rcode != 0 的响应数 |
| `http_requests` / `http_responses` | integer | 可识别明文 HTTP 请求 / 响应包数 |
| `http_malformed_packets` | integer | `http_malformed=true` 的包数 |
| `http_error_responses` | integer | 状态码 >= 400 的明文 HTTP 响应数 |
| `input` / `report` / `csv_dir` | string \| null | CLI `report` 输出 JSON 附加的产物信息 |
| `probes` | object | 仅 `--probes` 时出现，为 `diagnose` 结果摘要（结构同 3.2） |

### 4.2 证据项（`evidence.csv`）

列：`key, title, numerator, denominator, ratio, method, examples`。`ratio = numerator / denominator`（分母为 0 时为 `null`）；`examples` 为最多 3 条脱敏示例，用 ` | ` 连接。

| `key` | 分子 | 分母 |
| --- | --- | --- |
| `tcp_refused` | 被判为 `refused` 的唯一 SYN 尝试数 | 唯一 SYN 尝试数 |
| `tcp_syn_unanswered` | 被判为 `unanswered` 的唯一 SYN 尝试数 | 唯一 SYN 尝试数 |
| `tcp_retransmissions` | 可重传段中相同五元组+seq 的重复出现次数（第二次及以后） | 可重传 TCP 段数（payload>0 或 SYN/FIN 置位） |
| `tcp_rst` | RST 置位的 TCP 包数 | TCP 包总数 |
| `dns_unanswered` | 未观察到同 ID 同域名响应的查询数 | 有效 DNS 查询包数 |
| `dns_nonzero_rcode` | rcode != 0 的 DNS 响应数 | 有效 DNS 响应包数 |
| `http_error_responses` | 状态码 >= 400 的明文 HTTP 响应数 | 可识别明文 HTTP 响应数 |
| `http_4xx` | 状态码 400–499 的响应数 | 可识别明文 HTTP 响应数 |
| `http_5xx` | 状态码 500–599 的响应数 | 可识别明文 HTTP 响应数 |
| `http_malformed` | 首行疑似 HTTP 但无法解析的包数 | HTTP 请求包数 + 响应包数 + 首行异常包数 |

### 4.3 CSV 表格

单文件（`<stem>_tables/` 下除特别说明外，`share` 为对应分母的占比，小数）：

| 文件 | 列 | 说明 |
| --- | --- | --- |
| `protocols.csv` | `protocol, packets, packet_share, bytes, byte_share` | 包数/字节数分母分别为总包数/总字节数；合计等于总量 |
| `top_flows.csv` | `rank, flow, protocol, endpoint_a, endpoint_b, packets, bytes, packet_share, byte_share` | 按 `协议 + 无序端点对` 聚合，按字节数降序，仅保存 Top N；占比分母为全部输入 |
| `dns_qtypes.csv` | `qtype, queries, share` | 分母为 DNS 查询包数 |
| `dns_rcodes.csv` | `rcode, rcode_name, responses, share` | 分母为 DNS 响应包数 |
| `dns_domains.csv` | `dns_query, queries, share` | 查询域名 Top N，分母为 DNS 查询包数 |
| `tcp_flags.csv` | `flag, packets, tcp_packets, share` | 各标志位置位包数 / TCP 包总数；多个标志可重叠 |
| `tcp_handshakes.csv` | `connection, client, server, syn_timestamp, synack_timestamp, rtt_ms, status, syn_packet_index, synack_packet_index, rst_packet_index` | 每个唯一 SYN 尝试一行；`status` 为 `completed`/`refused`/`unanswered`；缺失值为空 |
| `tcp_retransmissions.csv` | `src_ip, dst_ip, src_port, dst_port, tcp_seq, occurrences, retransmissions, packet_indexes, first_position` | 每组疑似重传一行；`retransmissions = occurrences - 1`；`packet_indexes` 逗号分隔；`first_position` 为该组首次出现在 TCP 记录中的 0 基位置 |
| `http_methods.csv` | `method, requests, share` | 分母为明文 HTTP 请求数 |
| `http_paths.csv` | `path, requests, share` | 路径已脱敏；分母为明文 HTTP 请求数 |
| `http_statuses.csv` | `status, status_class, responses, share` | `status_class` 为 `2xx`/`4xx`/`5xx` 等；分母为明文 HTTP 响应数 |
| `evidence.csv` | 见 4.2 | 诊断证据 |
| `summary.csv` | `metric, value, description` | 摘要指标及说明；`tcp_rtt_ms` 以 JSON 字符串保存 |
| `probes.csv` | `seq, protocol, host, port, path, category, category_label, ok, resolved_ips, remote_ip, dns_ms, tcp_ms, tls_ms, first_byte_ms, total_ms, http_status, http_version, error_type, error_message, started_at` | 仅 `--probes` 时导出；`resolved_ips` 用 `;` 连接 |

## 5. SQLite（默认 `data/netlens.db`，已忽略）

```sql
CREATE TABLE batches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,              -- 'collect' | 'parse' | 'diagnose' | 'report'
    created_at TEXT NOT NULL,        -- UTC ISO 8601
    input_name TEXT,                 -- 仅文件名（basename）
    parameters_json TEXT NOT NULL,   -- 命令参数 JSON
    summary_json TEXT NOT NULL       -- 摘要 JSON
);
CREATE TABLE probe_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_id INTEGER NOT NULL REFERENCES batches(id) ON DELETE CASCADE,
    seq INTEGER, protocol TEXT, host TEXT, port INTEGER,
    category TEXT, ok INTEGER,       -- 0/1
    error_type TEXT, error_message TEXT,
    dns_ms REAL, tcp_ms REAL, tls_ms REAL, first_byte_ms REAL, total_ms REAL,
    http_status INTEGER, remote_ip TEXT, started_at TEXT,
    raw_json TEXT NOT NULL           -- 单条 ProbeResult JSON
);
CREATE INDEX idx_probe_batches ON probe_results(batch_id);
```

`parse` 批次的 `summary_json` 键：`packet_count`、`parsed_count`、`unknown_count`、`parse_duration_ms`、`truncated_by_limit`。`diagnose` 批次额外写入 `probe_results` 行。

## 6. dashboard 数据快照（`dashboard/data/snapshot.json`）

`schema = "netlens.snapshot.v1"`，由 `scripts/build_snapshot.py` 从 `reports/exp/` 实际产物提取，供 `scripts/generate_dashboard.py` 与 `scripts/generate_daily_report.py` 使用（不依赖被忽略的 `reports/` 即可重新生成展示物）。

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `schema` | string | `"netlens.snapshot.v1"` |
| `created_at` | string | 快照生成时间（UTC ISO 8601） |
| `run_date` | string | 实验运行日期（UTC，`YYYY-MM-DD`） |
| `run_label` | string | 展示标签，如 `"2026-12-25 UTC 完整运行"` |
| `source_note` | string | 数据来源说明 |
| `timing` | object | `driver_phase_seconds`、`driver_phase_ms`、`recorded_at`、`mode_duration_s`（`A/B1/B2/C/D` 秒）、`netem_baseline_wall_ms`、`netem_impaired_wall_ms` |
| `environment` | object | `kernel`、`container_python`、`tcpdump`、`tc`、`isolation` |
| `experiment_c_meta` | object | `parameters`、`netem_applied`、`netem_removed`、`duration_s`、`environment_limitation`、`tc_apply_command`、`tc_show_after_apply`、`tc_cleanup_command` |
| `mode_runs` | object | `A_normal`、`B_refused_port`、`B_service_down`、`D_dns` 各自的运行列表（`target`、`total`、`success`、`failed`、`categories`、`timing_ms`、`results`） |
| `captures` | object | 键为 `exp_a_normal`、`exp_b_refused_port`、`exp_b_service_down`、`exp_c_baseline`、`exp_c_netem`、`exp_d_dns`；每项含 `metrics`（第 4.1 节子集 + `evidence` 分子/分母）、`probe_summary`（第 3.2 节子集）、`probe_results`（精简 ProbeResult：`seq`、`category`、`category_label`、`http_status`、`tcp_ms`、`first_byte_ms`、`total_ms`、`error_type`） |
| `notes` | string[] | 数据解释与限制说明 |

## 7. 实验原始 JSON（`reports/exp/raw/`，已忽略）

`scripts/lab_experiments.py` 输出的 `exp_*.json` 不是对外 API，字段如下（供脚本与审计使用）：

| 文件 | 主要字段 |
| --- | --- |
| `exp_a_normal.json`、`exp_b_refused_port.json`、`exp_b_service_down.json`、`exp_d_dns.json` | `ok`、`experiment`、`name`、`duration_s`、`environment`（`hostname`/`kernel`/`python`/`uid`/`tcpdump`/`tc`）、`capture`（`pcap`、`filter`、`command`、`pcap_size_bytes`、`tcpdump_log_tail`）、`runs[]`（`command`、`exit_code`、`wall_time_ms`、`payload` = `diagnose` 完整 JSON） |
| `exp_c_netem.json` | 上述公共字段 + `parameters`（`attempts`/`timeout_s`/`interval_s`/`delay`/`jitter`/`loss`/`target_host`/`target_port`/`protocol`/`path`）、`baseline_capture`/`baseline`、`impaired_capture`/`impaired`、`netem_applied`、`tc`（`qdisc_before`、`apply`、`show_after_apply`、`cleanup`、`show_after_cleanup`、`netem_removed`）、`environment_limitation`（失败时） |
| 失败/环境限制 | `ok=false`，含 `error` 或 `environment_limitation`，以及 `environment`、`duration_s`；驱动退出码 1（错误）或 3（环境限制） |

`exp_*_parsed.json` 为 `parse` 输出（第 2 节）；`exp_*_probes.json` 为对应 `diagnose` 的 `results` 数组；`reports/exp/netlens.db` 为 SQLite；`reports/exp/reports/*_report.md` 与 `*_tables/*.csv` 为报告产物。这些文件全部位于 `.gitignore` 忽略的 `reports/` 下。

## 8. 版本与兼容性

- `schema_version` / `snapshot.schema` 目前为 `1.0` / `netlens.snapshot.v1`；新增字段保持向后兼容，删除或改变语义的字段需要提升版本号。
- `ParseResult.from_dict` 与 `ProbeResult.from_dict` 会忽略未知字段，便于读取旧版本或扩展字段。
- 报告读取 JSON 输入时要求顶层包含 `records` 列表；`--probes` 接受 `diagnose` JSON（含 `results`）、结果列表或 JSONL。
