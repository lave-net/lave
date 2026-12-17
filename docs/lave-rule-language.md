# Lave Rule Language (`WRL v1`) 规范与设计说明

Lave 自有规则用 **WRL v1** 编写，用 `expect` 锁定意图。织渡把能表示的条件编译到 `routing.json` v1，保持已有客户端可读。两条路径共用首匹配和按需解析的原则，支持范围见第三节。外部格式按字段导入，转换后要检查跳过项和实际出口。

[可执行的最小示例](examples/first-match.wrl) 包含域名例外、端口列表、IPv4 和 WAN 意图。运行 `laved check-wrl docs/examples/first-match.wrl` 可复验 7 条断言。

---

## 一、主流内核规则系统的痛点与 `WRL v1` 的现状

“现状”一列按代码和实测标注：**成立**＝按描述工作；**基本成立**＝主体工作，有一处小缺口；**部分**＝有明显缺口。缺口写在同一格里。

| # | 社区高频痛点 | `WRL v1` 的做法 | 现状 |
| :-: | :--- | :--- | :--- |
| **1** | 逻辑组合难读：Clash 前缀嵌套 `AND,((…),(NOT,((…))))`，sing-box 深层 JSON。 | 中缀布尔表达式 `&&`、`\|\|`、`!`、`()`，优先级同 C/Rust：`rule (set(ai) \|\| keyword(gemini)) && !tcp:22 -> AI`。 | **成立** |
| **2** | DNS 规则与分流规则分两套写，改一处漏一处。 | 规则上直接带 `@dns(fake \| direct \| proxy \| real)`。 | **基本成立**：`@dns(real)` 走策略路由 DNS（`nameserver-policy`），`@dns(direct)` 走直连 DNS，且 `rule default @dns(fake)` 不再越过 LAN 与 `fake-ip-filter`；若前面有未加 `@no-resolve` 的 IP 类规则，后面的 `@dns` 仍不生效。 |
| **3** | IP 规则忘加 `no-resolve`，纯域名流量也被迫等 DNS。 | `@no-resolve` 修饰符；`W005`、`W009` 编译期提示；运行时按 `ResolutionRequired` 按需解析。导入时 `RULE-SET … ,no-resolve`、逻辑规则外层的 `no-resolve` 都会保留，域名列表里的裸 IP 只按字面匹配、从不触发解析。 | **成立** |
| **4** | 规则被前面的规则覆盖、写在兜底之后的死规则不报错。 | 编译期 Linter：`W002` 死规则、`W003` 覆盖、`W006` 未用集合等，报行号。`W003` 用索引查找，4 万条规则编译约 40 ms。 | **基本成立**：`W003` 覆盖 `domain`/`suffix`/`keyword`/`ip`/`geo`/`asn`/`proto`/`port`/`sni`/`process`/`set` 及 `&&` 细化（含被前置代理规则遮蔽的 `reject(quic)`）；复杂取反与 `\|\|` 组合覆盖不报。 |
| **5** | 改完规则无法回归验证。 | 内联 `expect <host>:<port>/<proto> [@ip/@sni/@geo/@asn/@src_ip/@src_port/@process] -> <action \| fallthrough>`，编译时执行，不过则拒绝加载。 | **成立**：支持断言 `-> fallthrough` / `-> none`、全部查询上下文修饰符，并校验右侧指定的 `@dns(...)`、`@sticky`、`@wan(...)` 或 `@bond(...)`。 |
| **6** | 不知道流量命中了哪条规则。 | `explain()` 与 CLI `--explain-wrl`、运行时分层 `explain_route`：命中行号、规则原文、快路径、耗时。 | **基本成立**：运行时分层 `explain_route` 已在 WRL、模块与外部规则集三层一致报告 `PENDING-DNS` 并复用 `routing.json` 的 CN GeoIP；CLI 离线模式仍只解释单份 WRL。 |
| **7** | `REJECT` 对 UDP/443 让浏览器卡在 QUIC 超时。 | 动作分 `direct`、`reject`、`reject(drop)`、`reject(quic)`、`<策略组>`。 | **成立**：WRL 与外部规则集一致，未显式指定端口时 `reject(quic)` 只作用于 UDP/443（不误杀 DNS/53、STUN/WebRTC），显式写端口时按指定 UDP 端口生效。 |
| **8** | 直连 IP 的 App 缺少域名。 | 零分配嗅探器（TLS SNI、HTTP Host）与 `sni(...)` 谓词。 | **部分**：嗅探和 `sni(...)` 生效；`@sniff` / `@keepalive` 只有语法，运行时暂不读取（`W014`）。 |
| **9** | 大规则集逐条扫描，CPU 与耗电随行数上升。 | 精确域名进 `FxHashMap`，后缀进 `SuffixIndex`，单条 `ip()` 与纯 IP `set` 合并进 `FirstMatchIpMap`（含 IPv4 首字节跳表），CIDR 合并为 `PrefixSet`；导入的列表自动合并成集合。 | **成立**：4,096 条混合规则基准 <100 ns/次；**4 万条手写 `ip()` 规则经 `FirstMatchIpMap` 从 ~116 µs 降至 ~20 ns**；29 万条导入广告表未命中约 0.2–0.3 µs。 |
| **10** | 规则格式分散在各生态，迁移成本高。 | 导入器 `import_foreign_rules()` / `--convert-rules`，与运行时规则集、OpenWrt 规则订阅共用同一个列表读取器（见第三节）；机场订阅导入支持 Mihomo/Clash YAML、Base64/URI、SIP008 JSON。 | **部分**。支持第三节的文本及 JSON 子集。MRS/SRS 二进制、`GEOSITE` 和通用正则不在支持范围。 |
| **11** | 同一写法在不同生态含义相反（Mihomo `.x` 仅子域，Surge DOMAIN-SET `.x` 含主域）。 | 内部只有精确、后缀（含主域）、仅子域、单层通配、关键词、glob 六种匹配；读取器按方言翻译（第三节）。 | **按能力区分**。WRL 集合和 Rust 的 `DomainSet` 可区分三种语义。织渡交付还要看客户端是否声明 `domain-wildcards`。 |
| **12** | 动作或策略名拼错后静默回落到主代理。 | 内置动作大小写无关，识别 `REJECT-DROP`、`Reject-Quic`、`block` 等写法；`reject(dorp)` 直接报错；`direkt`、`DIRECT-DROP` 这类像内置动作的名字报 `W012`；带目标表编译时未知目标报 `W007`（Error），并提示应改成哪个内置动作。 | **基本成立**：运行时遇到未知目标仍改走主代理组，同时写入 `configWarnings`。 |
| **13** | 规则集被静默截断或丢条目。 | 跳过与截断都计数：检查报告有 `skippedCount`、`truncated`，导入结果有 `skippedTypes`；OpenWrt 规则订阅逐表报告条目数、截断数和是否沿用旧副本。 | **基本成立** |
| **14** | DNS 失败让规则判定出错或连接失败。 | 三值逻辑：`ip(lan) \|\| suffix(local)` 对 `nas.local` 不查 DNS 即可判定；查询失败时 IP/GeoIP/ASN 条件按不匹配处理，继续往下判定。 | **成立**：注意 `!geo(...)` 在查询失败时为真。 |
| **15** | 一个模块出错，所有模块一起失效。 | `# module: <名称>` 分隔的模块逐个编译，各有集合命名空间，坏模块单独停用并报模块名和行号。 | **成立** |
| **16** | 嗅探结果篡改真实拨号目标。 | 嗅探到的域名只用于规则匹配，拨号仍连应用选定的地址。 | **成立** |
| **17** | `reject(quic)` 误杀 TCP；各处判断互相矛盾。 | `reject(quic)` 只作用于 UDP；DNS 快速否定应答单独检查是否依赖传输条件，不能由 QUIC 拒绝推出。 | **成立** |

---

## 二、WRL v1 推荐写法

1. 首行写 `version 1`，集合在前，每行一条 `rule`，文件末尾写 `expect`。读取器接受 UTF-8 BOM 和制表符。输出建议使用 UTF-8、空格与 LF。
2. 优先写精确例外，再写集合或后缀。布尔优先级为 `!`、`&&`、`||`，混用时加括号。决定全部流量的文件只写一条末尾兜底，叠加模块通常省略兜底。
3. 端口用 `/` 列举、`-` 表示闭区间，如 `tcp:443/8000-8002`。同一谓词最多 32 项，范围 1 到 65535。也接受逗号列表、`a:b` 和 `a..b`。端口、范围或列表为空时编译失败。
4. `@no-resolve` 推荐放在条件之后，`@dns`、`@wan`、`@bond`、`@sticky` 跟在动作之后。同条规则 DNS 模式冲突或出口意图冲突会报错。带空格、井号、括号或保留名称 `bond` 的组用双引号，组名内部的双引号写两次，如 `"HK ""edge"" #1"`。
5. 每次调整至少覆盖一个命中和一个例外，范围写边界，涉及协议时测 TCP、UDP 两侧。修改出口意图时把对应修饰符写进断言。

```wrl
version 1

# 1. 可复用集合（自动去重并编译为 SuffixIndex / PrefixSet）
set lan = [ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7, ::1/128 ]
set streaming = [            # 集合可以跨行，逗号或换行分隔
  suffix(netflix.com)
  +.nflxvideo.net
  *.cdn.example              # 单层通配：a.cdn.example，不含 a.b.cdn.example
]
set ai  = [ suffix(openai.com), suffix(anthropic.com), domain(claude.ai) ]

# 2. 规则：从上到下首匹配，语义一目了然
rule ip(lan) @no-resolve                           -> direct
rule domain(www.google.com) && udp:443             -> reject(quic)
rule (set(ai) || keyword(gemini)) && !tcp:22       -> AI @dns(fake)
rule sni(github.com) || suffix(github.com)         -> Proxy @dns(fake)
rule set(streaming) @no-resolve                    -> "🎬 流媒体" @sticky
rule geo(CN) @no-resolve                           -> direct @dns(direct)
rule default                                       -> Proxy @dns(fake)

# 3. 编译期自检断言（不通过直接拒绝加载）
expect 192.168.1.10:80/tcp                         -> direct
expect www.google.com:443/udp                      -> reject(quic)
expect api.openai.com:443/tcp                      -> AI
expect claude.ai:22/tcp                            -> Proxy
expect nas.home.arpa:445/tcp @ip(192.168.1.20)     -> direct   # 断言从不查 DNS，用 @ip 指定地址
```

### 1. 顶层语句

| 语句 | 语法 | 说明 |
| :--- | :--- | :--- |
| 版本声明 | `version 1` | 显式锁定语言版本（缺失将触发 `W001` 告警）。 |
| 命名集合 | `set <name> = [ item1, item2, ... ]` | 支持 `domain(...)`、`suffix(...)`、`subdomain(...)`（仅子域，不含自身）、`keyword(...)`、`glob(...)`、裸域名、`+.后缀`、`*.单层通配`、CIDR、IP；可跨行书写。`!项` 是例外，把命中的域名从集合里去掉（只接受域名类项），例如 `[ +.ads.example, !ok.ads.example ]`。每一项在编译期校验，非法域名或 CIDR 报出行号，集合内自动去重与索引化。 |
| 路由规则 | `rule <expr> [mods] -> <action> [mods]` | 修饰符可写在 `->` 左侧或右侧，支持自由排版。 |
| 兜底规则 | `rule default -> <action> [mods]` | 等价于 `MATCH` / `FINAL`。 |
| 编译期断言 | `expect <host>:<port>/<tcp\|udp> [@ip(地址)] -> <action>` | 编译时立即执行，失败则阻止错误配置上线。断言从不发起 DNS 查询：需要测 IP 规则时用 `@ip(...)` 给出地址；失败信息会写出实际命中的行号和规则原文。IPv6 写作 `[2001:db8::1]:443`。 |

### 2. 谓词全集

| 谓词 | 示例 | 语义 |
| :--- | :--- | :--- |
| `domain(host)` | `domain(claude.ai)` | 精确域名匹配（自动归一化大小写与末尾点） |
| `suffix(host)` | `suffix(google.com)` | 域名本身及任意子域名（按标签边界，防 `notgoogle.com` 误匹配） |
| `keyword(str)` | `keyword(telemetry)` | 大小写无关子串匹配 |
| `sni(host)` | `sni(github.com)` | 匹配 TLS SNI / HTTP Host 嗅探域名（自身及子域名） |
| `ip(cidr \| ip \| set)` | `ip(10.0.0.0/8)`、`ip(lan)` | 目标 IP / CIDR 匹配（支持 IPv4 与 IPv6） |
| `src_ip(cidr \| ip)` | `src_ip(192.168.1.0/24)` | 来源 IP / CIDR 匹配 |
| `port(列表)` | `port(443)`、`port(8000-8080)` | 目标端口或端口区间 |
| `src_port(列表)` | `src_port(5353)` | 来源端口或端口区间 |
| `proto(tcp \| udp)` | `proto(udp)` | 传输层协议 |
| `tcp:p` / `udp:p` | `udp:443`、`tcp:8000-8080` | `proto(...) && port(...)` 的极简语法糖 |
| `geo(code)` | `geo(CN)`、`geo(US)`、`geo(LAN)` | GeoIP 国家/地区代码，需要加载对应的 GeoIP 表，缺表时报 `W013`。`geo(LAN)` 与 `geo(PRIVATE)` 是内置的私有、回环、链路本地网段，不需要表 |
| `asn(number)` | `asn(13335)` | 目标自治系统号（ASN），需要 ASN 表 |
| `process(name)` | `process(Safari)` | 进程名，大小写无关的精确匹配 |
| `set(name)` | `set(ai)` | 引用已定义的 `set`（自动匹配域名/后缀/IP） |
| `glob(pattern)` | `glob(cdn-??.example.com)` | 字符通配：`*` 匹配任意字符（含点），`?` 匹配一个字符，等同 Surge/Loon 的 `DOMAIN-WILDCARD` |

`src_ip`、`src_port`、`process` 依赖运行时提供来源信息，取不到时这些条件为假。

外部规则集（Clash `RULE-SET`、远程列表）不在 WRL 里引用，在 App 的“外部资源”里启用；它们排在用户规则和模块之后、`routing.json` 之前求值。OpenWrt 的规则订阅不同：订阅里的规则和外部列表编译成一段 WRL，接在用户规则之后、同一个引擎里求值（见第三节）。

### 3. 修饰符与动作

- **修饰符**：
  - `@no-resolve`：匹配 IP/GeoIP/ASN 时禁止触发额外 DNS 解析。
  - `@sniff`：保留语法，运行时暂不读取（编译时报 `W014`）。嗅探由内核自行决定，`sni(...)` 谓词照常可用。
  - `@sticky`：锁定出口 IP 稳定性（禁用投机对冲拨号与非必要故障切换，适用于 AI / 网银场景）。
  - `@keepalive`：保留语法，运行时暂不读取（编译时报 `W014`）。
  - `@dns(fake | direct | proxy | real)`：统一指定该规则对应域名的 DNS 解析策略。
  - `@wan(isp_auto | lowest_latency | primary | balance | <wan_or_isp>)`：向底层多 WAN 引擎（如 **WanFuse**）传递语义路由意图或指定物理口 / 运营商（例如 `@wan(ctcc)`、`@wan(cucc)`），支持与 `direct` 或任意代理策略组组合使用。
  - `@bond(dwb | smoothing | fusion | default)`：将流量送入 **WanFuse** 多链路聚合通道（`dwb` 动态加权提速 / `smoothing` 双发平滑 / `fusion` 自适应融合）。
- **动作**：
  - `direct`：直连出站
  - `wan(...)` / `bond(...)`：直连出站并附带 WanFuse 出口意图的语法糖（如 `-> bond(smoothing)`、`-> wan(isp_auto)`、`-> wan(primary) @sticky`）
  - `reject`：标准拒绝（TCP RST）
  - `reject(drop)`：静默丢弃（适用于广告/埋点防超时）
  - `reject(quic)`：返回 ICMPv4/v6 Port Unreachable，提示支持回退的客户端尝试 TCP/HTTP2
  - `<GroupOrNodeName>`：路由到指定策略组或出站节点（可叠加 `@wan(...)` / `@bond(...)` 指定代理隧道的底层物理运营商出口）；名称含空格或 `#` 时写在双引号里。`Proxy`（大小写不限）是“主代理组”的通用占位名，供共享模块使用。
- **内置动作是关键字**：大小写无关，并接受 `DIRECT`、`REJECT`、`REJECT-DROP`、`Reject-Quic`、`REJECT-TINYGIF`、`REJECT-NO-DROP`、`block`、`drop` 等常见写法，因此不能拿它们给策略组命名。`reject(...)` 括号里写错会直接报错；`direkt`、`DIRECT-DROP` 这类像内置动作、又不是内置动作的目标报 `W012`。
- **`reject(quic)` 只作用于 UDP**：TCP 请求不会被它拒绝，而是继续匹配后面的规则。

### 减少规则引起的 DNS 等待

按声明顺序匹配。对只依赖域名、协议或端口的规则，确认优先级后再放到需要真实地址的规则之前。`W009` 能指出哪些后续规则可能要等解析。给 `ip(...)` 加 `@no-resolve` 会让没有地址的请求跳过该条件，可能改变出口。调整前后用同一组 `expect` 检查首个命中和出口意图。

```wrl
version 1
rule suffix(meet.example) && udp -> bond(smoothing)
rule src_port(5000-5010) && udp -> wan(primary) @sticky
rule ip(192.0.2.0/24) -> direct @dns(real)
rule default -> Proxy

expect a.meet.example:443/udp @src_port(5000) -> bond(smoothing)
expect call.example:443/udp @src_port(5000) -> wan(primary) @sticky
expect host.example:443/tcp @ip(192.0.2.3) -> direct @dns(real)
expect host.example:443/tcp -> Proxy
```

`@src_port` 在断言左侧模拟单个来源端口，取值 1 到 65535。真实请求仍依赖接入端传入来源端口，只有客户端 IP 的接入端不会命中 `src_port`。`expect` 不发 DNS 查询，最后一条断言覆盖未获得地址的情况。

路由器按当前已加载的表判断 `geo` 和 `asn` 是否值得解析。缺表时相应谓词为假，表达式中其他 IP 条件仍可触发解析。`geo(LAN)`、`geo(PRIVATE)` 使用内置网段。Fake-IP 的 QUIC 分区在分配时保守处理未知地址，避免热加载改变原有分区。独立使用编译器时可以显式传入地理或 ASN 数据。

### 4. 与 WanFuse（Schema v1）联动

```wrl
version 1

# 1. 会议和语音请求双发（默认标记 0x00fd0000，DSCP EF 46）
rule (suffix(zoom.us) || suffix(teams.microsoft.com)) && udp  -> bond(smoothing)

# 2. 游戏更新请求动态加权（默认标记 0x00fc0000，DSCP AF21 18）
rule suffix(steampowered.com) || suffix(steamcontent.com)    -> bond(dwb)

# 3. 网银/支付/高频登录 -> 锁定单条主 WAN 防串 IP 踢下线
rule suffix(icbc.com.cn) || suffix(cmbchina.com)             -> wan(primary) @sticky

# 4. 国内双宽带同运营商直连（电信走电信、联通走联通）
rule geo(CN) @no-resolve                                     -> wan(isp_auto) @dns(direct)

# 5. 使用 AI 策略组并请求电信出口
rule suffix(openai.com) || suffix(anthropic.com)             -> AI @wan(ctcc) @sticky
rule default                                                 -> Proxy @wan(lowest_latency) @dns(fake)

expect us02web.zoom.us:8801/udp                              -> bond(smoothing)
expect ebank.icbc.com.cn:443/tcp                             -> wan(primary)
expect api.openai.com:443/tcp                                -> AI @wan(ctcc)
```

- **检查规则与出口**。用 `lave-proxy --check-wrl` 检查断言，用 `--explain-wrl` 查看出口决策。默认读取本机 `/var/run/wanfuse/state.json`，也可用 `--wanfuse-state <文件>` 离线复现。实时状态过期时只保留基础标记。需要实际拨号时使用 `--dial-wrl`。生成模板和通过断言都不能证明 `laved` 已将这份文件载入当前配置。
- **旁路由**。用 `--wanfuse-mode dscp` 模拟跨机传递。Schema v1 无法精确指定物理口，`ctcc` 等电信别名映射到主线，其他命名出口回退到 `isp_auto`。`bond(fusion)` 和 `bond(default)` 共用 `bond(dwb)` 的 AF21。主路由需启用 WanFuse 的 `dscp_intent_bridge`。
- **OpenWrt 上的 Shadowsocks**。启用 Lave 的 `wanfuse_dscp_bridge` 后，TCP 和 UDP 会话依次使用显式 WRL 意图、节点 `wanfuse-egress`、默认 AF31。关闭自动打标时仍保留显式 WRL 意图。联动可以与 CAKE 共存。

---

## 三、外部规则格式的读取与导入

### 写入路径与边界

| 入口 | 能表达的内容 | 需要检查 |
| --- | --- | --- |
| 原生 WRL | 组合条件、取反、集合例外、来源、进程、SNI、修饰符、内联断言 | 用 `--check-wrl` 或 `laved check-wrl` 检查。进程等字段依赖宿主提供信息，`@sniff`、`@keepalive` 只有语法。 |
| 外部规则转 WRL | 按下表读取列表、经典规则和 JSON 路由 | 默认允许部分转换。发布前建议用 `--strict` 并检查目标名、例外和默认出口。普通列表读取器不执行完整 JSON 配置。 |
| 织渡 `lave.json` 与本地 Mihomo 配置导入 | 版本 1 的 `rules[].atoms` 表示一条规则内的“且”，相邻同目标规则可表示“或”。支持域名、地址、网络、目标端口、GeoIP、ASN 和规则集 | 每条来源表达式展开最多 32 个分支，递归最多 64 层。超限或分支不支持时整条拒收并计数。规则包的严格入口会直接报错。不能在该结构中直接写 WRL 的 `!`、来源端口、进程或 WAN 修饰符。 |
| 织渡域名集合 | 声明 `domain-wildcards` 可保留仅子域、单层通配和 glob | 旧客户端的 `.x`、`*.x` 可能被扩为 `+.x`，复杂 glob 可能被略过。发布前应核对主域和多级子域。 |

两端对经典规则的别名采用同一写法。将 `HOST*` 归入对应的 `DOMAIN*`，`DEST-PORT` 和 `PORT` 归入 `DST-PORT`，`PROTOCOL` 归入 `NETWORK`，`IP6-CIDR` 归入 `IP-CIDR6`，`FINAL` 归入 `MATCH`。经典规则里的多端口用 `/` 分隔，逗号留给字段。外层 `no-resolve` 传入嵌套条件和展开的经典列表。任何不支持的分支都不能丢弃后把剩余的“且”当成完整规则。

### 外部规则转 WRL

`import_foreign_rules()` 和 OpenWrt 订阅转换器共用文本列表读取器。运行时的外部规则集只装载可索引的列表项。查看 `skippedTypes` 可了解转换器识别出的损失。

**合并成集合**：相邻、目标相同的条目合并成一个 `set` 和一条 `rule set(...) -> 目标`（少于 8 条的仍写成单独规则），首匹配顺序不变。29 万条的广告列表因此只编出 2 条规则，常驻内存从约 92 MiB 降到约 14 MiB。

| 来源 | 支持的写法 |
| :--- | :--- |
| **Clash / Mihomo 经典规则** | `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`DOMAIN-WILDCARD`、`IP-CIDR`、`IP-CIDR6`、`SRC-IP-CIDR`、`DST-PORT`、`SRC-PORT`、`GEOIP`、`IP-ASN`、`PROCESS-NAME`、`NETWORK`、`MATCH`、`,no-resolve`、嵌套 `AND` / `OR` / `NOT`（`NOT` 只能有一个参数，否则跳过）。逻辑规则外层的 `no-resolve` 会保留。`GEOIP,LAN` / `GEOIP,PRIVATE` 直接读成私有网段。 |
| **Mihomo `behavior: domain` / `ipcidr`** | `payload:` YAML 或纯文本。`+.x` 为后缀（含主域），`.x` 仅子域，`*.x` 单层通配。 |
| **Surge / Loon `DOMAIN-SET`、纯域名列表** | `.x` 为主域加子域；列表里出现 `+.` 写法时按 Mihomo 读。Hagezi 标注“Domains (without subdomains)”的 wildcard 版按后缀读。 |
| **Surge / Shadowrocket / Loon / Quantumult X** | `DOMAIN*`、`HOST*`、`IP-CIDR`、`IP6-CIDR`、`GEOIP`、`DEST-PORT`、`PROTOCOL`、`FINAL`、`no-resolve`；`[Rule]`、`[rules]`、`[filter_local]` 段。其他已知 INI 段整段跳过，不会把整份文件当成空表。 |
| **v2fly 域名列表** | `full:`、`domain:`、`keyword:`；`regexp:` 跳过计数。 |
| **AdGuard / Adblock / EasyList** | `\|\|domain^` 拦截（`reject(drop)`）。`$important`、`$all`、`$document` 照常；`$badfilter` 撤销对应规则；`$domain=`、`$popup`、`$third-party` 等非 DNS 选项整条跳过并按选项计数。`@@` 例外成为集合内的 `!项`，优先于同一次导入里的拦截，`$important` 的拦截不受例外影响。正则与元素隐藏规则跳过计数。`[Adblock Plus]` 头不会被当成 INI 段。 |
| **Hosts 文件** | 指向 `0.0.0.0`、`127.0.0.1`、`::`、`::1` 的名字视为拦截；`localhost`、`localhost.localdomain`、`broadcasthost` 等样板名忽略；指向真实地址的行是 DNS 映射，跳过计数。 |
| **sing-box JSON** | [路由配置](https://sing-box.sagernet.org/configuration/route/)的 `route.rules`、`route.final` 和 rule-set 源文件。`domain`、`domain_suffix`（`.x` 仅子域）、`domain_keyword`、`ip_cidr`、`ip_is_private` 之间为“或”，端口、来源、网络、进程各组之间为“且”，支持 `invert`、`port`/`port_range` 与嵌套 `logical`。超过 4 个目标的规则放进集合；`domain_regex` 能安全丢弃时计数跳过，否则整条跳过。 |
| **Xray JSON** | [路由字段](https://xtls.github.io/config/routing.html)的常用子集。读取 `routing.rules` 内的 `domain`（`full:`、`domain:`、`keyword:`、普通关键字）、`ip`、`source` 或 `sourceIP`、`port`、`sourcePort`、`network` 和 `outboundTag`。不同条件组取交集。默认 `AsIs` 加上 `@no-resolve`，支持 `IPOnDemand`。拒绝 `IPIfNonMatch` 和路由脚本，遇到正则、地理库标签或 `balancerTag` 跳过该条。使用首个出站的 tag 作兜底，缺失时使用调用方默认动作。 |

JSON 路由标签映射到 Lave 动作或策略名。外部列表有父级策略时，不允许列表覆盖整份配置的兜底。导入路由不会创建对应的传输节点。Rust 代理配置导入支持 AnyTLS、Trojan TCP、Shadowsocks AEAD（插件限 HTTP obfs）和带前置代理的认证 SOCKS5。Trojan Reality、SOCKS5 over TLS 和 Xray 脚本均不在此范围。

**通用规则**：行内 `#`、`//` 注释与 UTF-8 BOM 会被去掉；域名列表里的裸 IP 只按字面匹配（`@no-resolve`），不会让列表里的域名查询去等 DNS；只含 IP 的列表按 CIDR 处理。

**OpenWrt 规则订阅**：订阅正文与它引用的外部列表编译成一段 WRL，接在用户规则之后。

- 每份外部列表单独下载，上限 16 MiB（低内存模式 6 MiB），所有列表合计 64 MiB（低内存 16 MiB）。超过合计上限的列表逐表报告，不影响其他列表下载。
- 下载失败时沿用该列表上次成功的副本（保存在状态目录的 `rule-lists/`，内容不变不重写），标记为 stale；上次有失败或过期的列表时，即使订阅返回 304 也会重试。
- 整层最多 40 万条（低内存 12 万条）。列表合计超过上限时按公平份额分配：小表全收，大表截断到相同份额，截断数逐表报告。
- 刷新结果的 `stats.lists` 逐表给出 `name`、`policy`、`format`、`bytes`、`loaded`、`entries`、`dropped`、`truncated`、`skipped`、`stale`、`cachedAtMs`、`error`；另有 `failedLists`、`staleLists`、`truncatedLists`、`droppedEntries`、`entryBudget`。

---

## 四、CLI 与 C ABI 使用示例

### 1. 命令行工具（`lave-proxy`）

```bash
# 1. 编译检查 + 静态 Linter + 执行全部内联 expect 回归断言（有 Error 级诊断时退出码非 0）
lave-proxy --check-wrl my-rules.wrl
#    OpenWrt 上可带配置检查目标名：laved check-wrl my-rules.wrl --profile routing.json

# 2. 精确追踪某条流量的命中规则、行号、快路径、纳秒耗时与 WanFuse 出口标定（SO_MARK / DSCP）
lave-proxy --explain-wrl my-rules.wrl us02web.zoom.us:8801/udp --wanfuse-state /var/run/wanfuse/state.json

# 3. 检查本地 WanFuse Schema v1 契约状态（活跃 WAN、语义 Mark、DSCP 桥接状态）
lave-proxy --wanfuse-status /var/run/wanfuse/state.json

# 4. 把外部规则转成 WRL v1，先输出到候选文件，成功后再替换当前配置
#    条目数、集合数和各类跳过计数写到 stderr，stdout 只有 WRL
lave-proxy --convert-rules clash-rules.yaml Proxy --strict > candidate.wrl &&
  lave-proxy --check-wrl candidate.wrl
# OpenWrt 上可用 laved convert-rules clash-rules.yaml Proxy --strict

# 5. 运行 4,096 条规则混合索引基准测试
lave-proxy --bench-wrl
```

`--strict` 要求导入条目数大于零、没有已记录的跳过项、生成的 WRL 可编译。失败时返回非零状态，标准输出为空。它无法验证目标组在实际配置中存在，也无法证明跨格式完全等价。建议在 OpenWrt 上再用 `laved check-wrl candidate.wrl --profile routing.json` 检查目标。Shell 重定向会先截断文件，候选文件必须与当前配置分开。

### 2. C ABI（`Rust/crates/lave-ffi/include/lave_ffi.h`）

可供 Swift（iOS/macOS App 规则编辑器）、Kotlin（Android）或 Windows/Linux 客户端零依赖调用：

- `lave_wrl_compile_and_lint(...)` — 编译、跑断言、返回 `WrlCompileReport`（含行号与诊断码 `W001`–`W014`）。返回 -1 时，`*out_ptr` 非空即带有 `{line, message}` 错误 JSON，任何非空缓冲区都用 `lave_bytes_free` 释放
- `lave_wrl_compile_and_lint_with_targets(...)` — 同上，再传入当前配置的策略组和节点名（JSON 数组），对不存在的目标报 `W007`
- `lave_wrl_explain(...)` — 输入 JSON 查询，返回 `WrlExplanation`（含命中规则与快路径）
- `lave_wrl_import_foreign(...)` — 将外部规则文本转换为标准 `WRL v1` 及导入统计

---

## 五、静态 Linter 诊断码速查

| 诊断码 | 级别 | 含义 |
| :---: | :---: | :--- |
| `W001` | Warning | 缺少 `version 1` 声明，建议显式锁定版本以保障前向兼容 |
| `W002` | Warning | `rule default` 之后仍有不可达死规则 |
| `W003` | Warning | 规则被前面的规则完全覆盖：重复的 `domain(...)`；被更宽的 `suffix(...)` 或 `keyword(...)` 吞掉的域名、后缀、关键词；被更大网段包含的 `ip(...)` |
| `W004` | Warning | 没有兜底 `rule default`。未命中的流量会落到下一层（模块、外部规则集、配置自带的规则）；这份规则叠在配置之上时通常就该如此。只有需要它决定全部流量时才加兜底，因为兜底会让下面各层都不可达 |
| `W005` | Warning | IP 规则同时标注了 `@dns(fake)`，可能导致 Fake-IP 与真实 IP 语义冲突 |
| `W006` | Warning | 声明了 `set` 但从未在任何规则中引用 |
| `W007` | Error | 目标既不是内置动作，也不是当前配置里的策略组或节点（需在带目标列表的编译中启用；像内置动作的名字会提示应改成哪个；运行时改走主代理组并写入 `configWarnings`） |
| `W008` | Warning | `keyword(...)` 少于 4 个字符，会误配无关域名（如 `keyword(cn)` 命中 `cnn.com`），建议改用 `suffix(...)` 或 `domain(...)` |
| `W009` | Warning | 这条 IP/GeoIP/ASN 规则没有 `@no-resolve`，所有走到这里的域名请求都要先等 DNS，其后的纯域名规则也不例外；把那些规则移到前面或加 `@no-resolve` |
| `W010` | Warning | 对 `reject` / `reject(drop)` / `reject(quic)` 动作附加了 `@wan(...)` 或 `@bond(...)` 出口意图（无效） |
| `W011` | Warning | `@wan(balance)` 与 `@sticky` 语义冲突（多 WAN 轮询会切换公网出口 IP，建议改用 `@wan(primary)` 或 `@bond(dwb)`） |
| `W012` | Warning | 目标看起来像内置动作，却不是（如 `direkt`、`DIRECT-DROP`），会被当成同名策略组 |
| `W013` | Warning | `geo(...)` / `asn(...)` 没有加载对应的表。实际选路时该谓词为假，不为它单独等待 DNS。配置中已编译的 CN 网段也可供 `geo(CN)` 使用。OpenWrt 规则编辑器与 `configWarnings` 都会提示缺表 |
| `W014` | Warning | `@sniff` / `@keepalive` 只有语法、运行时不读取；每种修饰符报一次，带使用次数 |

诊断码与语义键（`key`）的版本由 `diagnosticSchemaVersion` 标明，当前为 3。

诊断按行号排序输出，同一份规则每次给出相同顺序。

---

## 六、求值语义

DNS 否定应答遵守分层顺序。WRL 和外部列表在地址尚未返回时沿用地址条件不匹配的约定，底层配置遇到需要解析的地址规则时保留正常 DNS 流程。仅当域名拒绝与协议、端口等连接条件无关时才能提前返回 NXDOMAIN。只拦截 80 到 443 的规则、只拦截 QUIC 的规则、前面有 TCP/22 放行例外时，均不可把整个域名判死。

- **首匹配**：同一层内自上而下取第一条命中的规则。层与层之间的顺序是：用户 WRL → 已启用模块（逐个）→ 外部规则集 → `routing.json`，第一层给出结果即停止。路由、Fake-IP 决策、QUIC 拒绝与 UDP 直连判断都走同一次分层求值。
- **按需解析**：只有当判定结果确实取决于目标 IP 时才查 DNS，每条连接最多查一次，结果在后续各层复用。`a || b` 中只要 `b` 已为真、`a && b` 中只要 `b` 已为假，就不会为 `a` 查 DNS。
- **解析失败**：IP、GeoIP、ASN 条件视为不匹配，继续判定剩余规则，不跳过整层，也不让连接失败。路由用途的查询只用配置的解析器，不回落到系统 DNS。
- **嗅探**：目标是真实 IP 时，嗅探到的 SNI/Host 只参与规则匹配，与真实 IP 一起交给规则；拨号仍连原地址。目标是 Fake-IP 时按嗅探结果自愈映射。
- **域名**：大小写无关，忽略末尾的根点，按标签边界匹配后缀；允许下划线（`_dmarc`、部分 CDN 主机名），浏览器能解析的主机名内核不会拒绝。
- **运行时告警**：未知目标、无法编译而被停用的模块、指向不存在策略的规则集、被跳过或截断的规则集条目、缺少 GeoIP/ASN 表的 `geo()`/`asn()`，都会写入隧道遥测的 `counters.configWarnings`，App 在「诊断」页顶部显示，OpenWrt 同时写进日志。规则照常加载，告警用来解释“为什么这个域名走了这条线”。
- **嗅探与 ECH**：ClientHello 带 ECH 扩展时，SNI 可能是前端服务器的公共名。此时它只在 Fake-IP 映射丢失时用于自愈，不会改写仍然有效的映射。
