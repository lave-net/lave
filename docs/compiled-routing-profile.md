# 离线编译与路由配置规范

> 注：本节开头示例脚本保留自早期 Swift 离线编译原型阶段（该 Swift 包未包含在独立开源仓库中）。在当前 Rust 2024 公开仓库，请直接通过 `laved convert-sub` / `laved check-config` 进行离线转换与校验，或运行 `cargo test --manifest-path Rust/Cargo.toml -p lave-core` 复验所有公开 fixture。

在已安装 PyYAML 的 Python 环境调用早期原型入口（含 IP-ASN/GEOIP 的配置还需安装 maxminddb 6.0.4 与 3.3.0）：

```sh
python3 Packages/LaveKernel/Tools/compile-profile.py private.yaml /private/output/profile.json \
  --asn-db /private/data/ASN.mmdb --country-db /private/data/geoip.metadb
```

编译器原子写入 0600 私有 JSON。文件包含节点凭证，须放在 App 私有容器，最后一个位置参数应指定单独的输出文件。编译器输出和失败诊断只含计数或异常类别。JSON 保留原始 DNS、hosts 与顶层设置，另含源配置哈希与 Geo 数据库哈希。App 使用 Swift 的 `CompiledRoutingProfile(json:)` 在启用前验证节点、组与规则目标，拒绝空悬、重复引用名和循环依赖。

`decide(host:port:network:resolvedIP:asn:country:selections:latencies:)` 返回零基规则编号、所经组和最终出口。入口按请求携带的原始域名或 IP 调用，可以提供已有的对应地址。若某条需要解析的规则决定了下一步而地址缺失，捕获 `ProfileError.resolutionRequired` 后用策略 DNS 取得地址并重试。对端接收的原始域名仍由拨号层保留。URL-test 的延迟单位为毫秒，调用方按组的 URL 与 interval 提供当次测量，并以上次选择应用 tolerance。没有任何有效样本时使用已有选择或第一个成员。测速、持久化选择、策略 DNS、Fake-IP 分配、节点握手、SOCKS5 二级 dialer 和系统监听由宿主接线。此 API 的职责限于出口决策。

iPhone 的包处理层拿不到发起连接的进程名。`PROCESS-NAME`、`PROCESS-PATH` 及其正则形式在 Mihomo 缺少进程信息时同样不会命中，因此编译器按原顺序跳过这类规则，在输出的 `skipped_process_rules` 中报告条数，其余规则的相对顺序不变。

## 冻结配置覆盖

2026-11-21 本地实测源 SHA-256 为 `8d26baac169c391f98af7ff06f8bc987b0af789dfdbe77ced9f44babd11dc777`，首次编译产物 SHA-256 为 `e264963c4405041d76eccb5e4993072af4ebab292515456e3e431b226f30f53a`。固定 Geo 表键序后，两次独立进程产生相同字节，规范产物 SHA-256 为 `69f92daed09292d157eb1e4da49fcba4cc902037d4c88a5c8997497c7347ea10`。原始配置、解析后的节点和数据库均未进入仓库。

| 数据 | 已核对的范围 |
| --- | --- |
| 出口与组 | 42 AnyTLS，1 个指定上游的 SOCKS5；26 select、9 url-test。保留顺序、空组策略、容差和节点字段 |
| 6254 条主规则 | DOMAIN-SUFFIX 5164、DOMAIN 875、IP-CIDR 66、IP-CIDR6 23、RULE-SET 21、AND 32、DOMAIN-KEYWORD 58、IP-ASN 11、GEOIP 1、NETWORK 2、MATCH 1 |
| 规则集 | 10 domain、6 ipcidr，合计 12,394 项。domain 支持普通精确名与加号点后缀 |
| Geo | 从冻结的 ASN、Geo 数据库提取被引用的 7 个值，合并为 9,885 个 IPv4/IPv6 前缀 |
| DNS 与 hosts | 保留原始 15 个 DNS 字段，含 4 条 nameserver-policy、17 个 fake-ip-filter 和顶层 2 项 hosts。路由测试未执行 DNS 传输或 Fake-IP 分配 |

在主机直接加载编译产物，未预取地址时，www.apple.com、www.gstatic.com、www.baidu.com、github.com、www.youtube.com 的零基命中分别为 5309、3619、5802、3185、1280。example.org 未给 IP 时命中 6251，人工指定 223.5.5.5 后命中 6250。人工地址仅用于验证规则优先级。公开 fixture 覆盖 AND、边界地址、域名规则集、no-resolve、补解析、组空回退与容差，在当前开源工作区运行 `cargo test --manifest-path Rust/Cargo.toml -p lave-core` 可复验（[public-routing.json](../Rust/crates/lave-core/tests/fixtures/public-routing.json)）。

组可带可选的 `icon`（与 Mihomo 同名字段），只用于界面展示，不参与路由。Rust 摘要只转交 `https://` 开头、不超过 2048 字节、不含空白、控制字符和反斜杠的地址，其余一律丢弃。织渡给 Lave 的配置与 Mihomo、Loon 使用同一套托管策略图标。

语义依据包括 Mihomo 的自上而下匹配、IP 规则补解析、域名规则集和测速容差。sing-box 的终止与继续动作仅用于架构对照。 [Mihomo 路由](https://wiki.metacubex.one/en/config/rules/) · [规则集](https://wiki.metacubex.one/en/config/rule-providers/content/) · [URL-test](https://wiki.metacubex.one/en/config/proxy-groups/url-test/) · [sing-box 规则动作](https://sing-box.sagernet.org/configuration/route/rule_action/)

## 真实 DNS 解析

`LaveApple.RuntimeDNS(json:)` 读取同一份编译数据。异步 `resolve(host:purpose:)` 输出可拨号的地址，目的包括 `.routing`、`.direct`、`.proxyServer`。为裸 DNS 数据报提供 `reply(to:purpose:)`，接收单个 IN 问题，保留上游的非地址记录类型、响应码及 authority 区段。真实解析与 Fake-IP 分配由两层分别完成，`fakeIPFilters` 与 `fakeIPRange` 可供包处理层读取。

路由解析按最具体的 nameserver-policy 或普通 nameserver 发出；本配置的直连与节点分别使用自己的 resolver。主机名形式的 DoH 服务先经 default-nameserver 解析，随后在明确的地址上连接并用原主机名校验系统信任和 SNI。支持 HTTP/1.1 POST，收到 405/415 重试 GET；不请求 HTTP/3。UDP 截断回复转 TCP。系统策略经 DNS-SD 查询。配置的 hosts 优先于本机 hosts，支持别名与双栈。地址缓存区分目的、查询类型与 bootstrap，用响应 TTL 和 CNAME 链最短 TTL 限期；512 条记录、合计至多 2,048 个地址的有界 LRU，未实现 Mihomo 的 ARC 淘汰算法。DNS 解析和转发不创建对外监听。

本地主机加载冻结配置，三种用途查询 www.apple.com 分别返回 3、1、1 个地址，另实测 type 65 的有效应答。合成测试验证原始数据报、报文标识、TTL、重定向链边界、错误 MIME、hosts 循环及本机 UDP 缓存独立性。运行私有 DNS 集成测试需要将 `LAVE_DNS_PROFILE` 设置为私有 JSON 路径。iPhone 15 Pro Max 已另外验证规则模式、公开 UDP 解析器和虚拟 DNS 的双栈 TCP 回退（详见内部真机与基准归档记录）。[Mihomo DNS](https://wiki.metacubex.one/en/config/dns/) · [RFC 8484](https://www.rfc-editor.org/rfc/rfc8484) · [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035)

iPhone 的系统扩展按实际命中的 url-test 组逐个采样成员，首次命中后至少 30 秒才安排下一次活跃请求触发的探测。全扩展只允许一个进行中的探测，低内存期间跳过。比较有效样本时遵守组的延迟容差。探测 URL 暂时无应答时，业务继续尝试组内既有选择。节点引导或前置 TLS 拨号连续失败时，可在同组配置的 AnyTLS 成员间切换。轮询频率受内存预算限制，42 个成员的全组排名会逐步更新。

## Rust 端的版本 1 查表与织渡交付

单独的 `IP-CIDR` 和 `IP-CIDR6` 进入首匹配区间索引。若地址已知，取区间命中、域名索引和普通规则中原始序号最小者。若地址未知，第一条需要解析的独立 CIDR 会保留原位置，前面的规则仍可先命中。解析失败后按原顺序继续。复合条件、GeoIP、ASN 和共享规则集保留原来的判定方式。

织渡将多端口和嵌套 AND、OR 编译成相邻规则，保持 `version: 1` 和现有目标名。共享[样例](../Rust/crates/lave-core/tests/fixtures/lave-routing-v1.json)含原始字段、织渡实际生成的规则和 16 组输入。两端都校验无地址请求不会多触发 DNS。具体写法与边界见 [WRL v1](lave-rule-language.md)（合成查表数据见内部真机与基准归档记录）。
