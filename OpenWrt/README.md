# Lave for OpenWrt（软路由代理插件）

**Lave OpenWrt** 与 Apple 客户端共用 Rust 2024 内核和 WRL v1 规则引擎。软路由端包含守护进程软件包 `lave`（`laved`）、内置的「道岔」管理面板和适用于 OpenWrt 24.10+ 的 LuCI 插件 `luci-app-lave`。核对部署版本时，请比对 `laved` 的 SHA-256 与对应发布包。Apple 客户端的构建号单独管理。

---

## 一、对标主流软路由插件高频痛点的架构级根治

针对 OpenClash、Nikki、HomeProxy、PassWall2、ShellCrash 长期被社区诟病的 12 大顽疾，Lave OpenWrt 从内核、防火墙、DNS、订阅与 UI 五层彻底重构：

| # | 主流软路由插件常见诟病 | Lave OpenWrt 根治方案 |
| :-: | :--- | :--- |
| **1** | **配置项成百上千、新手一改就断网** | 沿用 Lave「道岔」5 页导航（总览 / 出口 / 规则 / 插件 / 设置，LuCI 与独立 WebUI 完全一致） + 主路由/旁路由一键拓扑预设 + 规则编译期 `W001–W009` 静态验错与 `expect` 断言，错误配置直接拒绝加载、永不断网。 |
| **2** | **DNS 污染、DNS 泄漏、dnsmasq/MosDNS 双重劫持死循环** | 内置双栈 UDP+TCP Rust DNS 服务（SWR LRU + DoH Keep-Alive + 确定性 Fake-IP）+ `WRL @dns(...)` 统一声明 + `dnsmasq` 运行时 drop-in 接管/还原（不改 `/etc/config/dhcp`）+ **独立 MosDNS 协同模式**（不改 dnsmasq、不劫持 53）。 |
| **3** | **Fake-IP 导致微信/支付宝/UU远程/STUN/内网崩塌 & 重启错位** | 65,519 槽确定性 FNV-1a Fake-IP（重启零磁盘 I/O 映射一致）+ SNI 自动自愈（含 ECH 保护）+ 直连国内域名及微信/支付宝/UU/STUN/APNs/NTP/LAN 智能免 Fake-IP。 |
| **4** | **防火墙污染 `fw4`、崩服/重启锁死整网** | 纯 Rust 生成**独立隔离表 `table inet lave`**（绝不修改 `fw4` 链），加载前强制 `nft -c -f` 语法预检；停服或异常回滚一键 `nft delete table inet lave` + 清策略路由，永不砖网。 |
| **5** | **高内存占用 OOM / 低配软路由 CPU 吃紧** | Rust 2024 零 GC Fat-LTO 单二进制（约 4–6 MiB，常驻内存 ~6–12 MiB）+ 内核态 `nftables` 绕过私网/Docker/Tailscale/大陆 IP + `≤256 MiB` 低内存档位。 |
| **6** | **Docker / Tailscale / WireGuard / BT 下载被误劫持** | 默认绕过 `100.64.0.0/10`（Tailscale/CGNAT）与 `docker*`/`veth*`/`wg*`/`tailscale*`/`zt*` 接口 + 只接管 `lan_interface` 列表中的 LAN 入口（WAN 入站与已跟踪连接的回包永不进代理）+ 可选仅代理常用端口防 BT/PT 洪泛 + 按设备 IP/CIDR/**MAC 地址**精确 ACL。 |
| **7** | **旁路由（Side Router）回程不对称、微信发图失败** | 一键选择「旁路由模式」，自动在 `table inet lave` 的 `postrouting` 补齐 LAN 伪装，无需手写自定义防火墙规则。 |
| **8** | **IPv6 泄漏与安卓私人 DNS (DoT 853) 绕过** | 原生 `inet` 双栈 `nftables` + 三档 IPv6 策略（关闭 / 安全过滤 AAAA / 全双栈代理）+ Fake-IP 域名强制空 `AAAA` & `HTTPS(65)` + 可选拦截 `tcp/853` DoT 防绕过。 |
| **9** | **YouTube 4K 转圈 / 代理 UDP 跳 Ping** | AnyTLS v2 0-RTT 热会话池 + 预算 P80 对冲拨号 + 代理 UDP/443 QUIC 秒退 HTTP/2 + Full-Cone 直连 UDP NAT。 |
| **10** | **依赖第三方 Subconverter 泄露节点隐私、规则集骤降断网** | 纯 Rust 本机解析 `anytls://` / Base64 / Mihomo YAML / `routing.json`；内置 MMDB 编译器提取大陆 IPv4/IPv6；更新带 **>50% 骤降保护**。 |
| **11** | **黑盒排障、测速走代理套代理失真** | 内置「道岔行程追踪 `explain()`」精确到行号/快路径/微秒耗时；所有出站与并发全节点测速自带 `SO_MARK` 绕开透明代理走物理网卡测真延迟。 |
| **12** | **LuCI HTTPS 混合内容报错 / 精简固件无 LuCI 没法用** | **双界面同源**：① 现代 OpenWrt 24.10+ ES6 JS `luci-app-lave` 通过 `rpcd/ubus` 代理控制接口（零 CORS/混合内容问题）；② `laved` 内置独立「道岔」WebUI（`:9090`），无 LuCI 也能直接用。 |

---

## 二、目录结构

```text
OpenWrt/
├── lave/                              # 核心守护进程包 (laved + lave CLI + procd + nftables + UCI)
│   ├── Makefile
│   └── files/
│       ├── etc/config/lave            # UCI 默认配置
│       ├── etc/init.d/lave            # procd 启动脚本（含原子回滚与热重载）
│       ├── etc/uci-defaults/99-lave   # 仅新装：生成随机 api_secret（升级不改动）
│       ├── etc/hotplug.d/iface/99-lave    # WAN/PPPoE 重连自动发 SIGUSR1 清池清 DNS
│       ├── etc/hotplug.d/firewall/99-lave # fw4 重载后自动恢复独立 table inet lave
│       ├── lib/upgrade/keep.d/lave        # sysupgrade 升级保留 /etc/lave/ 与 sysctl
│       └── usr/share/lave/
│           ├── lave-firewall.sh       # nft -c -f 预检加载、策略路由与插件冲突检测
│           ├── lave-dns.sh            # dnsmasq 运行时接管/还原 & MosDNS 协同
│           ├── lave-subscribe.sh      # 零 Subconverter 订阅 & GeoIP 防骤降更新器
│           ├── lave-watchdog.sh       # procd 看门狗：守护异常自动撤出防断网
│           └── default-rules.wrl      # 默认 WRL v1 规则叠层（含内联 expect 断言）
├── luci-app-lave/                     # OpenWrt 24.10+ 客户端 ES6 JS LuCI 插件
│   ├── Makefile
│   ├── htdocs/luci-static/resources/
│   │   ├── lave/api.js                # ubus/rpcd 封装 + 道岔 Canvas 渲染引擎
│   │   ├── lave/switchyard.css        # Lave 道岔浅/深色设计令牌
│   │   └── view/lave/                 # overview / exits / rules / plugins / settings
│   └── root/
│       ├── usr/libexec/rpcd/luci.lave # 安全 ubus 后端代理
│       ├── usr/share/luci/menu.d/luci-app-lave.json
│       └── usr/share/rpcd/acl.d/luci-app-lave.json
└── scripts/
    ├── install-release.sh             # 路由器端一键下载 GitHub Release 并校验安装
    ├── build-openwrt-binary.sh        # musl 交叉编译脚本
    ├── install-to-router.sh           # 从 Mac/Linux 交叉编译并 SSH 一键部署
    └── chatgpt_voice_wrl.py           # 可选 ChatGPT Voice 规则块生成助手
```

---

## 三、构建与安装

### 0. 路由器端一键下载预编译包（无需任何编译环境）

```sh
wget -qO- https://raw.githubusercontent.com/lave-net/lave/main/OpenWrt/scripts/install-release.sh | sh -s -- --deps
```

- 支持 `--cake` 附加安装可选 CAKE/IFB/tc 整形依赖（可选包缺失不会中断核心安装）、`--version <tag>` 指定版本、`--mirror <前缀>` 自定义下载加速前缀、`--uninstall` 一键卸载并恢复 DNS/防火墙。
- 脚本会自动识别路由器架构（`x86_64` / `aarch64` / `armv7`）、验证 `SHA256SUMS` 摘要并安装 `/usr/bin/laved` 与 `/usr/bin/lave -> laved` 软链。

### 1. 从本机交叉编译一键装到路由器（无需 SDK）

```sh
# 一次性准备：Rust >= 1.91 + zig（下载解压即可）+ cargo-zigbuild
git clone https://github.com/lave-net/lave.git && cd lave
cargo install --locked cargo-zigbuild
export ZIG_HOME=/path/to/zig   # 或把 zig 放进 PATH

./OpenWrt/scripts/install-to-router.sh root@192.168.1.1              # 自动识别架构、交叉编译、上传安装
./OpenWrt/scripts/install-to-router.sh root@192.168.1.1 --deps       # 同时 opkg/apk 安装缺失的核心内核模块与工具
./OpenWrt/scripts/install-to-router.sh root@192.168.1.1 --deps --cake # 额外安装可选 CAKE 整形套件
./OpenWrt/scripts/install-to-router.sh root@192.168.1.1 --uninstall
```

- 新装后服务默认关闭：到 LuCI `服务 → Lave 道岔 → 总览` 按电源键启动，再到「设置 → 系统体检」点 **一键优化**（见 [§4](#4-系统体检与一键优化)）。升级时保留 `/etc/config/lave` 与 `/etc/lave/`。
- 依赖：`kmod-nft-tproxy kmod-nft-socket kmod-tun ip-full ca-bundle`（脚本会检查并提示；控制面、健康检查与订阅/GeoIP 下载均由 `laved` 自研内置完成，无需 `curl`）。
- **DNS 接管不改持久配置**：只在 dnsmasq 的运行时目录（`/tmp/dnsmasq*.d/lave.conf`）放一个 drop-in，停止、崩溃或重启路由器都会自动恢复原状；若在「DHCP/DNS」里手动加过上游服务器，部分查询会绕开 Lave（日志会提示）。
- **WAN 明文解析范围**。仅在引导 DoH 或 DoT 服务端域名、或代理节点域名需要应急恢复时，内核可以读取 `/tmp/resolv.conf.d/resolv.conf.auto` 中的 WAN DNS，避开本机 dnsmasq 递归。这些明文查询会向 ISP 暴露所查询的域名。普通局域网用户的域名查询不会进入该路径。
- **公网 DNS 劫持**（dnsmasq 模式）：局域网设备写死的公共 DNS（如 Chromecast 的 8.8.8.8）会被重定向到路由器 dnsmasq → Lave，避免拿到被污染的结果；发往局域网内部 DNS（AdGuard Home、Pi-hole）的查询不受影响。
- **大陆 IP 库**：默认从 jsDelivr 下载 Loyalsoldier `Country-only-cn-private.mmdb`（约 280 KB，并自动回退到 Cloudflare jsDelivr 镜像与 GitHub Release），首次启动自动拉取、之后每天 04:30 更新；用于内核级大陆 IP 绕过和订阅里的 `GEOIP,CN` 规则。设置 → 系统体检里能看到是否已加载。
- **看门狗**：`laved` 连续约 15 秒无响应时自动撤掉防火墙与 DNS 接管，恢复后自动重新接管，避免整屋断网。
- 卸载前若想先应急恢复网络：`/etc/init.d/lave stop`。


### 2. 集成进 OpenWrt SDK / 源码树编译 `.ipk` / `.apk`

将本仓库的 `OpenWrt/lave` 与 `OpenWrt/luci-app-lave` 软链接到 OpenWrt SDK 的 `package/` 目录；若是直接复制目录，编译时通过 `LAVE_RUST_DIR` 指向本仓库的 `Rust` 目录：

```sh
make menuconfig
# Network -> Web Servers/Proxies -> [*] lave
# LuCI -> 3. Applications -> [*] luci-app-lave

make package/lave/compile LAVE_RUST_DIR=/path/to/lave/Rust V=s
make package/luci-app-lave/compile V=s
```

### 3. 单独交叉编译 `laved` 二进制

```sh
# 例如 ARM64 软路由（NanoPi R4S/R5S/R6S、树莓派、红米 AX6000 等）
./OpenWrt/scripts/build-openwrt-binary.sh aarch64

# 或 x86_64 软路由（N100 / J4125 / 虚拟机）
./OpenWrt/scripts/build-openwrt-binary.sh x86_64
```

### 4. 快速上手与常用拓扑

- **主路由（默认）**：在 LuCI `服务 → Lave 道岔 → 总览` 按右上角电源键启动并接管 → 在「出口」绑定织渡账号后直接选用账号下任一订阅源与规则方案（或粘贴节点订阅链接）→ 在「规则」粘贴织渡 / Clash / Surge / Loon 规则订阅链接 → 回到「总览」查看实时道岔。
- **总开关**：总览英雄卡右上角的电源键与手机版一致。断开只释放局域网接管（隔离防火墙表与 dnsmasq 还原），`laved` 与面板保持运行；对应命令 `/etc/init.d/lave intercept on|off`，状态保存在 UCI `intercept`。
- **订阅自动更新**：节点订阅与规则订阅都由 `laved` 内置调度器定时拉取（每 6 小时到每周可选），下载经本机代理按规则选择直连或代理，失败自动在一小时内重试并保留上次结果；规则订阅会展开 RULE-SET / DOMAIN-SET / Loon `[Remote Rule]` 远程列表，按原位置插入、排在自定义规则之后。订阅源返回的 `Subscription-Userinfo` 会显示为流量与到期信息。
- **旁路由（Side Router）**：在「设置」将「路由拓扑」切为 **旁路由**，保存并应用即可自动补齐 LAN 伪装，无需手改防火墙。
- **访客网络 / 多 LAN**：在「设置 → 设备分流 → 接管的局域网接口」添加 `br-guest` 等接口，未列出的接口不会被代理。
- **搭配 MosDNS**：将「DNS 协同」切为 **MosDNS 协同**，在 MosDNS 中将需要走代理/分流的域名转发至 `127.0.0.1:7853`（Lave 内置 DNS），双向零环路。
- **无 LuCI 精简固件**：启动 `laved run --config /var/run/lave/runtime.json` 后直接浏览器访问 `http://<路由器IP>:9090/` 即可使用完整「道岔」WebUI；其「设置」页保存时会写回 UCI 并自动重启服务生效。
- **控制接口安全**：控制 API 默认只监听 `127.0.0.1:9090`，局域网访问须经「配对手机 App → 开启局域网配对」。**新装**时会生成 64 位十六进制随机 `api_secret`（写入 `0600` 的 `/etc/config/lave`，不打印、不进日志）；LuCI、订阅脚本与路由器上以 root 运行的 `lave`（软链至 `laved`）/ `laved ctl` / `laved ai`（`--url` 为本机回环时）会自动读取，手机 App 扫配对二维码获取。**升级**（`install-release.sh`、`install-to-router.sh`、opkg/apk）不改动已有的 `api_secret`、`mixed_listen`、`api_listen` 等任何取值。未设置 `api_secret` 时，控制 API 只接受局域网地址（IP、单标签主机名、`.lan` / `.local` / `.home.arpa` 等）访问，并拒绝跨站与非 JSON 的写请求（防 CSRF / DNS 重绑定）；需要通过公网域名或 DDNS 访问时请先设置 `api_secret`。
- **端口仅限局域网**（新装默认 `lan_only_ports '1'`）：混合代理、DNS、控制 API 与 TPROXY / 重定向端口即使监听 `0.0.0.0`，隔离表也会丢弃不是从回环或 `lan_interface` 接口进入的访问，WAN 与未列出的接口（含 WireGuard / Tailscale）都连不上；需要经 VPN 直连这些端口时，把该接口加入 `lan_interface`（它也会被接管），或执行 `uci set lave.main.lan_only_ports=0 && uci commit lave && /etc/init.d/lave reload`。旧安装没有此项，行为不变。该规则随 `table inet lave` 加载，总开关断开时只剩 fw4 WAN 区的默认拒绝。

#### 独立显式代理的路由标记

专用 SOCKS5 或 HTTP 入口可通过 `routingMark: 0` 让出站套接字不设置 `SO_MARK`。`laved check-config` 和面板体检仅在以下条件全部满足时接受这一配置，并提示检查外部策略路由。

- `proxyMode` 为 `mixed`，`dnsMode` 为 `disabled`。
- `intercept` 和 `proxyRouterSelf` 均为 `false`。
- `tideCake` 和 `tideCakeIngress` 均为 `false`。

透明入口即使暂时关闭接管，也需要有效的出站标记。检查会继续拒绝高 16 位越界、零拦截标记、两种标记相同或路由表号为零的配置。已有非零标记可以保留。检查不会改写标记、防火墙或系统路由。

#### 管理面板下载不完整时

如果浏览器可以打开页面，短连接客户端却在收到 HTTP 200 后超时，请在同一台局域网客户端上分别使用默认长连接和 `Connection: close` 下载 `/`、`/atlas.json` 和 `/atlas.webp`。检查正文是否达到 `Content-Length`，并与同一版内核源码中 `Rust/crates/lave-openwrt/src/` 下的 `webui.html`、`atlas.json`、`atlas.webp` 比对。面板资源不含用户配置。

还要检查明确请求关闭连接的客户端能否读到 EOF。正文完整和连接正常结束是两项独立检查。

Linux 上的管理接口只对最后一份响应启用 `TCP_CORK`，让内核尽量把末段数据和 FIN 一起发送。写完后立即关闭写入方向。如果数据还未确认，服务端会异步保留套接字最多 1 秒。连接复用期间不启用这项等待。可在仓库根目录运行以下测试，后两项需要 Linux。

```sh
cargo test --locked --manifest-path Rust/Cargo.toml -p lave-openwrt --test openwrt_integration api_keeps_pipelined_responses_intact_through_final_close
cargo test --locked --manifest-path Rust/Cargo.toml -p lave-openwrt --lib tcp_send_drain
cargo test --locked --manifest-path Rust/Cargo.toml -p lave-openwrt --lib only_the_final_http_response
```

#### 区分 DNS 错误来源

通过 `lave_get_dns_status` 的 `errorBreakdown` 或 `/ai/v1/context` 的 `subsystems.dns.errorBreakdown` 查看当前实例的累计计数。没有启动 DNS 监听器时该字段为 `null`。排查当前故障时先看同一位置的 `health.active`，再比较两次读数的增量。历史 `errors` 会保留到监听器重建。

| 字段 | 含义 |
| --- | --- |
| `invalidQuery` | 进入查询解析器后无法解析的请求 |
| `upstreamTimeout`、`upstreamIo` | 最终解析超时、其他 I/O 错误 |
| `upstreamTls`、`upstreamProtocol` | 最终解析返回的 TLS 错误、协议错误 |
| `upstreamPolicy`、`other` | 解析过程被策略拒绝或丢弃、其他运行时错误（含 UDP 上游并发已满） |

每次失败只按最终错误计一次。内部重试、规则直接返回的 NXDOMAIN 和正常过滤的空应答不会额外计入。分类只保留数字。排查时可比较同一进程两次读数的增量，重启后应重新取基线。

同一位置的 `encryptedReplyErrors` 按当前内核收到的 DoH 和 DoT 上游应答计数。字段包括 `servfail`、`refused`、`otherRcode`、`invalidReply` 和 `httpStatus`。正常的 NXDOMAIN 不计入错误。多个解析器并行查询时，一次客户端请求可能对应多份上游应答，即使其中一份失败，其他解析器也可能成功。因此该组数字不能与客户端的 `errors` 相加。切换配置或重建内核后需重新取样。

在复用的 DoH 连接上，完整匹配的 DNS REFUSED 或 SERVFAIL 应答会结束本次对该地址的请求，其他候选地址仍可继续尝试。只有 HTTP 帧完整且允许复用时才保留连接。上游提前断开或应答不匹配时，仍可通过新连接重试。

节点地址解析会先用已配置的上游。任一地址族返回可用地址即可使用。NXDOMAIN 或与问题匹配的 REFUSED 会阻止自动应急回退，后续连接失败不会覆盖拒绝。NODATA 仅表示对应地址族没有记录。如果另一族查询失败，WAN 只补查失败的一族。切网后会放弃旧查询及尚未交付的地址。

同一节点名和同一组待恢复地址族共享一次应急解析。WAN 返回的地址不写入缓存。若仍需系统解析且该节点解析池未配置系统解析器，内核会按原有条件调用系统。系统自行决定发出哪些请求。内核只采用缺失地址族的结果，将有效系统地址单独缓存 60 秒，仅在配置上游再次失败时使用，不使用过期值或后台刷新。

加密上游返回与问题匹配的 SERVFAIL 时，最终解析池最多在原加密端点、用原方法补查一次。一般情况下，所有候选都失败后退避 40 毫秒再补查。普通 A 或 AAAA 查询在最终池有至少两个加密候选且都在宽限期内返回匹配的 SERVFAIL 时，这一次补查还会等到该池启动至少 120 毫秒后再发出。持续失败时最多多等 80 毫秒。

首个 SERVFAIL 到达后，仍在等待的候选有 160 毫秒宽限期，到期后通常再退避 40 毫秒。普通 A 或 AAAA 的最终池若全部使用加密解析，首个失败在该池启动后 120 毫秒内到达，且宽限期结束时仍有候选未返回，已有至少两个不同的候选应答且全是匹配的 SERVFAIL，则把唯一一次补查再推迟 120 毫秒，到发出时才占用恢复名额。这样可避开部分错峰故障，代价是持续失败时可能多等 120 毫秒，补查本身约剩 160 毫秒收发。原候选继续参与，任何有效应答都能取消尚未完成的补查。有效的 NXDOMAIN 和无记录应答会阻止补查。REFUSED 本身不会触发补查。

公网直连查询经过优先加密池后，若满足错峰条件，且已有三个不同的上游都返回匹配的 SERVFAIL，仍有候选待答，内核会根据等待人数决定是否延后补查。160 毫秒宽限期结束时至少要有两个请求在等待。若此前已经符合错峰条件，内核还会在原有的 120 毫秒错峰期末复核一次，此时至少要有三个请求在等待。两次判断只采用各自截止前收到的应答。

若没有进入错峰，经过优先加密池的公网直连 A 或 AAAA 查询也能利用原有的 40 毫秒退避期收集应答。最终池必须全部加密、至少有四个候选，退避开始和结束时都至少有三个调用方等待。只有在原计划发出补查前，已有三个不同的候选一致返回匹配的 SERVFAIL 且仍有候选待答，才会延后。错误混杂、第三个应答过晚或等待人数不足时保留原定时间。`upstreamRecovery.lateServfail` 单独统计此类等待、实际补查及恢复次数，不计入错峰统计。

延后时，内核等到剩余候选都失败或最终池启动满 690 毫秒，两者取早，再按原来的最早补查时间发出同一次补查。有效正答或否定应答都能取消补查。若上游已恢复但另一路始终静默，错峰补查最多额外等待约 370 毫秒，未错峰的普通补查最多额外等待约 490 毫秒。单个等待者、只在后台刷新、局域网域名、专用域名策略以及节点解析均不触发这段额外等待。

普通补查从退避开始最多用 320 毫秒。延长等待时保留原有的收发预算。错峰补查最多用 160 毫秒收发，最晚在最终池启动后 850 毫秒结束。未错峰的补查最多用 280 毫秒收发，最晚在该池启动后 970 毫秒结束。原候选继续按各自时限应答。切网或显式失效会取消旧代次的合并地址查询、独立国内 DoT 查询及其他记录查询，涵盖等待首选上游、重建 TLS 和发出补查后的阶段。每个被取消的查询只计一次 `upstreamRecovery.invalidatedLookups`。所有路径仍受原请求总时限约束。独立的国内加密 A 和 AAAA 查询共用这套限制，保持国内 DoT 的 2.5 秒总时限和 120 毫秒主备间隔。如果只是直连解析前的优先尝试，就把补查机会留给后续解析池。补查不会改用明文解析，也不会将持续的 SERVFAIL 写入成功缓存。

收到一次 WAN 热插拔信号或管理接口重置时，共享路由只切换一次网络代次。TUN 收到通知后处理已有流。新网络的首次查询会丢弃旧 DoT 和 DoH 连接，延后执行的清理保留新请求及其连接。旧应答不能再写回新网络的真实 IP 关联表。休眠与内存回收只释放已有缓存及空闲连接，正在处理的查询和共同等待者继续接收回包。

排队中的解析沿用分流时的网络代次。若等待执行或等待上游期间切网，监听器向旧请求返回 SERVFAIL 以便客户端立即重试，计入错误总数和其他错误，不计作新网络的上游故障或 IPv6 降级。TUN 取出异步 DNS 回包时也会复核代次，已排队的旧地址不会交给应用。

宽限期按绝对时间计算。任务恢复运行时才收到的迟到错误不会触发错峰，已经等待的时间也不会再算一次。DoT 补查或重连的短时限只撤销当前查询，发送队列暂满或多个补查同时超时都不会关闭其他查询共用的连接。普通查询连续超时仍按原条件淘汰失联连接。

公网直连 A 和 AAAA 查询按原顺序选择解析池。各池都只含加密上游时，每个优先池先单独等待 650 毫秒。若仍无应答，下一个已配置的加密池也可参与应答。前一池明确失败时立即接力。两级静默时，最终池约在 1.3 秒后接手。已收到有效否定应答的优先池在等待同池其他结果时不会触发下一池。局域网域名、回环解析器、匹配专用域名策略或混合系统及 UDP 解析时保持串行。所有配置池都失败后才沿用原有的系统降级策略。

最终解析池中的 A 或 AAAA 查询如果复用了此前收到过匹配应答的 DoT 连接，且该连接连续 650 毫秒没有匹配应答，可以在原 IP、端口和 TLS 服务名上重连一次。原请求继续等待，重连最多占用原时限中的 800 毫秒。只有返回有效应答的新连接才能替换旧连接，其他查询可以复用已经验证的新连接。等待同一连接建好时不占恢复名额。复用已验证连接的查询最多在 800 毫秒预算内等待 160 毫秒获取名额。冷连接、引导解析和直连前的优先尝试不触发该重连。有效否定应答会阻止新的重连，已发出的查询仍可在原宽限期内返回正答。切网会使旧连接的修复失效。每次查询最多一次传输恢复和一次 SERVFAIL 补查，两者共用四个并发名额和每秒八次的额度。

* `upstreamRecovery` 记录补查的尝试、成功、失败、跳过和取消次数。`queryTypes` 按查询类型统计尝试次数。一个成功补查可以同时帮助多个客户端。
* `upstreamRecovery.unanimousServfail` 记录宽限期内所有候选一致返回 SERVFAIL 时的补查及恢复次数。`upstreamRecovery.staggeredServfail` 记录到期时尚有未返回候选的错峰补查及恢复次数。两项都计入总数，等待期间被取消的补查不算已发出。
* `upstreamRecovery.heldServfail` 记录上述合并查询的额外等待次数、实际补查次数和恢复次数。后两项也计入 `staggeredServfail`，不能相加。 `recheckedHolds` 是在第二次判断时才决定延长等待的次数，已包含在总等待次数中。
* `upstreamRecovery.exhaustedServfail` 仅统计普通 A 或 AAAA 最终池有多个候选、原候选全部返回匹配的 SERVFAIL 且该池仍失败的情况。自该池启动计至最后一个原候选返回，按 ≤160、(160, 320]、(320, 650]、>650 毫秒分别计数，每个池只计一次。此时其他优先池或原有系统降级仍可能成功。这些计数不包含域名、地址或解析器名称。
* `upstreamRecovery.mixedServfail` 用同一套耗时区间统计原候选既有匹配 SERVFAIL 又有其他失败、且最终池未能恢复的情况。两组统计均排除补查自身的耗时。
* `upstreamRecovery.proxyFallback` 区分加入节点应急解析的等待者（`joins`）与共享解析的恢复（`recovered`）、失败（`failed`）和切网取消（`canceled`）。上游或地址族失败后，节点仍可能正常连通。
* `upstreamRecovery.dotTransport` 单独记录 DoT 恢复。`dials` 统计新建连接的尝试，`joins` 统计复用已验证替代连接的次数。
* `upstreamRecovery.addressFailures` 分开记录直连、路由、节点和引导查询的失败。`leaders` 是实际发起的共享解析失败次数，包含后台刷新。`followers` 是等待该结果并收到失败的额外请求数。两项都不记录域名或地址。
* `health.queryFailures` 按查询类型统计最终向客户端返回的解析失败。`health.overloaded` 记录 UDP 上游并发已满的次数，已包含在 `other` 中。`domesticAaaaFallbacks` 单独记录可选 IPv6 解析失败后沿用 IPv4 的次数。
* 真实解析失败或过载立即触发 DNS 告警。路由、直连和可选国内 IPv6 路径分别跟踪。每条出错的路径都需要在最近一次失败后获得实时解析应答，并连续 60 秒没有新失败，告警才解除。缓存、Fake-IP、规则拒绝、过滤、格式错误的请求和单纯等待都不能证明上游恢复。

#### 查看代理首包耗时

在 `lave_get_warm_pool` 中查看 `ssPreconnect`。同一节点、地址和出口标记连续有建连需求时，普通 Shadowsocks 节点可以短暂保留空 TCP 连接。回环地址不会触发预连接，局域网内的代理节点仍可使用。软路由最多同时准备 8 条，普通路径每个地址最多 3 条。同一路径连续两次成功建连的间隔不超过 2 秒时，才会开始预连。软路由将第一条空 TCP 连接保留最多 6 秒，其余最多 3 秒。同一节点、端口、地址、流量标记和网络下有多条可互换的空连接时，先取最早到期的那条。

单调时钟和系统时钟都显示空闲至少 3 秒后，如果检查通过且连接已取出，这条路径接下来 30 秒内最多可以将一条普通备用连接保留 9 秒。实际命中才允许在更长的间隔后补充备用连接，仍受握手和容量上限约束。空连接到期不会自动续建。停止服务、切网、内存回收和配置更新会清理预连接。每条连接只交给一个业务流。

`retainedHits` 统计空闲至少 3 秒后仍可取用的次数，其中 `extendedHits` 统计普通备用连接空闲至少 6 秒后仍可取用的次数。计数以两个时钟记录的较短时长为准。实际首包成功率需要结合瀑布图判断。

若取用时只收到正常关闭信号，内核会丢弃连接。普通备用连接空闲满 6 秒才发现关闭，同一路径接下来 30 秒最多保留 6 秒。满 3 秒且不足 6 秒时发现关闭，上限缩短到 3 秒。多个限制同时生效时采用更短的上限。该限制最多记录 24 条路径，独立于普通访问历史。计数 `retainedFin` 包含在 `discarded` 中，表示在取用时发现关闭，不能据此确定对端关闭的具体时刻。更早发现的关闭、意外数据和套接字错误仍会暂停这条路径的预连接。若取用时连接已自然到期，只计入 `expired`，即使清理任务尚未运行。

当 SOCKS5 以 Shadowsocks 为前置时，同一路径 2 秒内两次成功协商后，可以在原有容量和握手预算内准备一条备用连接。软路由上若上游认证耗时达到 120 毫秒，两次成功协商的间隔可以放宽至 20 秒，备用连接最多空闲 10 秒。取用时若发现延长保留期间对端已正常关闭，接下来 30 秒内这条路径的空闲上限缩短到 3 秒。到期不自动续建，后台协商失败时暂停 30 秒。移动端仍遵守原有上限。

取用时再次匹配前置节点、地址、端口、出口、网络和流量标记。只允许前台请求发出 CONNECT 或 UDP ASSOCIATE，成功后才转发业务数据。已开启 UDP 的串联节点可以直接取用已就绪的备用连接。尚未就绪时直接发起新协商。每个 UDP 会话独占控制连接，切网或配置更新会使旧会话失效。

`chainPrepared`、`chainHits` 和 `chainErrors` 分别记录串联路径的备用连接准备完成、实际取用和协商失败次数，已包含在 `opened`、`hits` 和 `failed` 总数中。`chainUdpHits` 是 `chainHits` 中用于 UDP 的次数。

TCP 请求优先取用已就绪的链式连接或同一入口的空 TCP 连接。两者均不可用时，若备用连接已收到预期的协商方式，内核会根据这条路径上一次成功认证的耗时预估应答时间。接近该时间时，只允许一个请求等待，最多等上次认证耗时的三分之一，且不超过 96 毫秒。等待超时后该路径 30 秒内不再等待，已就绪的连接仍可取用。

从认证完成到请求取走连接前，连接始终留在池内。请求取消或等待超时后，其他请求可正常取用。内存回收会清空池，仍有效的前台请求可重新拨号。切网、停机或配置更新会取消旧路径上的等待。`chainWaits`、`chainWaitHits`、`chainWaitTimeouts` 分别记录等待、按时接手和超时次数。成功接手已计入 `chainHits`。

查看 `hits`、`misses` 判断实际使用情况，结合 `expired`、`discarded` 和 `failed` 检查空闲过期、取用前失效和预连接失败。瀑布图的 `warm` 表示用上已建立的连接。评估收益时同时比较建立业务流的耗时、首次上行到首次下行的时间和总首字节耗时。

单次后台拨号失败后，这条路径暂停预连接 2 秒。暂停结束后，若 2 秒内有两次成功建连，先准备一条空连接。业务实际取用新连接后才恢复原有上限。恢复前再次失败或取用时发现连接失效，暂停 30 秒。前台请求始终可以正常拨号。`dialTimeouts` 是 `failed` 中的超时次数，`cooldownSkips` 是暂停期间跳过补充的次数，`resumed` 是成功恢复的次数。

客户端发完请求并关闭写入方向后，普通缓冲转发、Trojan 和 Shadowsocks 会继续转发响应。收到新回包或向客户端写入部分数据都会重新计算 30 秒的空闲期限。

开启预连接后，若代理节点只有一个可用地址、没有待返回的另一个地址族，且业务没有要求固定会话，TCP 建连停顿时会再检查一次连接池。若原连接已经成功，优先使用它。否则可直接取用这段时间内就绪、仍可用且与当前路径匹配的备用连接，无须再等或消耗新握手额度。同一路径的备用连接若还在建立，最多通知一个仍在拨号的请求。通知不预留连接，收到通知后须重新检查可用性。原拨号一旦成功或失败，都不会停下来等通知。若没有这类备用连接，才可向同一地址再尝试一次，两次尝试共用原来的 8 秒总时限，额外连接受池容量和握手预算限制。只有胜出的连接会收到目标地址和请求数据。

上述单地址条件下，普通 Shadowsocks 还可以提前取用正在建立的备用连接。节点、地址、端口、流量类别和网络代次必须一致，且该路径上只有一到两条普通预连接。请求立即开始拨号，只有最早预约的预连接可以通知一个请求。有三条备用时沿用原来的取用方式。若两边同时完成，优先处理前台结果，包括错误。取用时重新核对原连接编号、有效期、连接状态和当前策略。链式出口、冷却恢复探测和停顿后额外发起的拨号均不参与提前取用。

备用连接先就绪且业务成功开流后，池中仍有需求和容量时，可以继续利用原本在拨、尚未写入数据的连接。900 毫秒的预连接时限从原拨号开始计算。接续沿用节点和全局容量限制，只有另发新连接才消耗握手额度。下一次请求也可以按相同条件监听这条连接，补位过慢仍可能影响它的等待时间。

`overlapHits` 统计停顿前提前取用的次数，瀑布图将这类连接记为预连接命中，仍保留实际等待时间。`overlapTransfers` 统计池接收原拨号的次数，其中可能包含后续超时的连接。`stalls` 统计停顿检查，`stallReuses` 统计停顿后复用的次数，其中 `stallWakeHits` 表示收到就绪通知后才取用成功的次数。`stallRaces` 统计实际发起的额外连接，`stallWins` 统计额外连接先成功的次数。提前或停顿后复用均只计一次 `hits`，未命中只计一次 `misses`。面板可继续按 `hits / (hits + misses)` 计算复用率。

瀑布图中，`client_abort` 表示客户端读写失败，`upstream_abort` 表示上游中断。Trojan 和 Shadowsocks 转发时，客户端取消不计为节点故障。收到第一段有效数据会打断连续失败计数。收到数据后上游再中断，仍向客户端报告中断并保留记录。

#### 排查语音和连续小包停顿

用 `lave_list_nodes` 核对出口时，`udp` 保留订阅中的值，缺省显示为 `true`。`udpRelayAllowed` 表示内核按当前节点和前置选择是否允许转发 UDP。SS 节点即使声明为 `false` 也允许尝试转发，链式 SOCKS5 必须明确启用 UDP 且前置节点也要支持。这个字段不会发包，不能证明远端已回包。

在开启智能选路的 `url-test` 组中，同一来源 IP 访问 `chatgpt.com`、`openai.com`、`oaistatic.com`、`oaiusercontent.com` 和专用语音域名 `chatgpt.livekit.cloud`（均含子域）时共用同一健康出口，最长保持 10 分钟。节点失效或移出候选集后允许重选。不同策略组互不覆盖。手选组、仅有 IP 的连接和其他 LiveKit 租户沿用原策略。

SS 和 Trojan 的 TCP 转发在每个方向累计交付 32 KiB 后主动让出一次执行时间，减少大文件传输对语音回包和连续小包的影响。短包会立即转发，无需等到 32 KiB。

在 `lave_get_telemetry` 中，`aiFirstReplyAborts` 按当前进程累计 AI 域名的 SS 和 Trojan 数据转发错误。仅统计首个下行到达前标记为 `upstream_abort` 的连接。上游读取错误按重置 `readReset`、意外结束 `readUnexpectedEof`、超时 `readTimeout`、其他错误 `readOther` 分列。上游写入或刷新失败计入 `write`。每条连接只记一种原因。`afterClientFin` 表示此前已读到客户端半关闭，`shortUpload` 表示上行计数为 1 至 256 字节，这两项可重叠。计数不含拨号失败、正常关闭和客户端读写错误，也不会触发重放或改变分流。

家庭透明代理、SOCKS5 CONNECT、HTTP CONNECT 与 `lave-packet-plane` 转发使用单跳 SS 访问 `chatgpt.com`、`openai.com`、`oaistatic.com`、`oaiusercontent.com` 或 `chatgpt.livekit.cloud`（含子域）的 TCP 443 端口时，若上游在首包前意外结束，内核可以在同一代理地址和流量类别上重新握手一次。仅接受与原目标同名、单条完整且独立的 TLS ClientHello（支持分两片发送的后量子 ML-KEM-768 握手，上限 4096 字节）。若已收到回包、客户端关闭或继续发送、路由已变更，或握手包含早期数据、PSK、非空会话票据、ECH，则放弃恢复。每个进程最多每秒尝试一次，额外建连限时 450 毫秒，重连后的首包限时 1100 毫秒。不会重发对话、请求正文或 UDP 包。

`ssHelloRecovery` 提供进程累计值。`attempted` 统计进入恢复流程的次数，`reopened` 统计已重新送出握手的次数，`replied` 统计随后收到首包的次数。`ineligible` 表示进入校验后不符合条件，`suppressed` 表示触发频率限制。没有预留握手副本的流量跳过恢复。重连成功建立后，瀑布图在同一条记录中显示 `redial`，首包耗时包含前一次等待，字节数按客户端侧计一次。收到首包只能说明传输有进展。

在已结束的 SS、Trojan 与 AnyTLS 流中，命中 AI 域名识别且有至少 5 次小块读取或一次慢写入时，`get_waterfall` 会返回 `streamTiming`。它只保留计数与最大耗时，不记录内容，不触发重试或换线。

- `smallReads` 统计不超过 4 KiB 的非空读取。连续三次小块读取的等待间隔均不超过 150 毫秒，之后出现 250 毫秒至不足 2 秒的间隔，且恢复后 150 毫秒内又读到小块数据，才会计入 `activePauses`。最长间隔记录在 `maxPauseUs`。
- 等待从上一次本地写入结束算起。`slowWrites` 单独统计耗时达到 20 毫秒的本地写入或入队，`maxWriteUs` 表示最长写入耗时。两个最大值的单位均为微秒。加密流的读取边界和逐字显示没有固定对应关系，单凭这些数字无法判断服务端耗时。

使用双栈 DNS 时，单跳 Shadowsocks 的 UDP 会话在取得可用的节点 IPv4 地址后即可启动，省去最多 25 毫秒的 AAAA 等待。共享的 AAAA 查询继续供其他连接使用。若先收到 IPv6 地址，仍按原有时限等待首选的 IPv4，只有 IPv6 地址的节点仍可使用。需要建立 SOCKS 控制连接的链式代理保留两组地址。关闭 IPv6 解析时本项无影响。

在透明代理（TPROXY）入口，新 UDP 会话的首包随解析任务保留。等待选路或节点 DNS 时，后续包按到达顺序暂存，准备就绪后立即转交。每条会话保留原有的 16 个位置，短包最多可以暂存 64 个。新增部分每包按实际长度和 256 字节中的较大值计算，每条会话最多占用 32 KiB，IPv4 与 IPv6 在同一守护进程内共用 512 KiB。预算耗尽时只丢弃放不下的包。已建立的会话沿用原有队列。

在 `/api/v1/telemetry` 或 `lave_get_telemetry` 中查看 `tproxyUdpSetup`。`extraReservedBytes` 表示当前额外占用的预算，其他字段从进程启动开始累计。`extendedPackets` 统计超过前 16 个位置后仍成功暂存的包，`overflowDrops` 统计暂存空间不足，`handoffDrops` 统计转交时队列已满或已关闭，`abandonedPackets` 统计出口拒绝、建立失败、过期或被替换时还没转交的包。这些计数不包含首包和已建立会话的网络丢包。

`tproxyUdpDelivery` 将本机可见的事件分成 `all` 和 `port3478` 两组。后一组只按原目标端口筛选，包含其他应用的 STUN 或媒体流量。两组都是进程累计值，不记录地址或消息内容。成功送入本机套接字后，网络中的延迟、丢包和对端状态仍需单独测量。

| 字段 | 统计口径 |
| --- | --- |
| `deniedFlows`、`deniedQueued` | 被策略或 UDP 能力限制拒绝的会话数，以及这些会话尚未转交的暂存包数 |
| `failedPlans`、`failedQueued` | 其他出口规划错误的会话数和暂存包数，例如地址解析失败 |
| `retiredQueued` | 暂存包随会话过期、替换或服务停止而被清理 |
| `overflowDrops`、`handoffDrops` | 暂存空间不足和转交到中继队列失败 |
| `activeQueueDrops` | 已建立中继的队列或字节预算已满 |
| `clientSendErrors`、`retiredReplies` | 本机向客户端发送失败，以及原会话已失效时到达的回包 |

在计数稳定时，`all` 的 `deniedQueued + failedQueued + retiredQueued` 与 `tproxyUdpSetup.abandonedPackets` 一致。只有发起规划的首包也可能被拒绝，此时会话数增加，暂存包数保持不变。不同字段按各自的原子计数读取，并发更新时可能暂时有差异。

#### 按需添加 ChatGPT 语音例外

若现有 WRL 有且仅有一条 `rule udp:3478 -> direct`（可带 `@wan(primary)`），并且配置中存在支持 UDP 的 `OpenAI` 策略组，可按 [OpenAI 网络建议](https://help.openai.com/en/articles/9247338-network-recommendations-for-chatgpt-errors-on-web-and-apps) 下载[官方地址清单](https://openai.com/chatgpt-voice.json)。在 OpenWrt 源码目录运行以下命令，保留原始规则并单独生成候选文件。

```sh
curl --fail --proto '=https' --max-filesize 524288 -o voice.json https://openai.com/chatgpt-voice.json
python3 -B scripts/chatgpt_voice_wrl.py existing.wrl voice.json > candidate.wrl
laved check-wrl candidate.wrl --profile routing.json
```

默认只匹配官方清单中的公网 IPv4 单地址。在通用直连规则之前，给清单中的 UDP 3478 和 TCP 443 添加 `OpenAI @wan(primary) @sticky`，且只匹配没有域名或域名属于 chatgpt.com、openai.com 的连接。规则使用 `@no-resolve`，不会为匹配新增解析。更靠前的规则仍然优先。应用前核对策略组实际节点、语音路径以及其它服务的 3478 端口。清单有变化时重新下载并以上次生成的规则为输入，写到另一个候选文件。脚本不会联网、安装或自动更新规则。

如果客户端给出域名或使用 Fake-IP，UDP 关联建立时可能没有真实地址。确认这些服务应该与对话使用同一出口后，可在生成时加上 `--include-voice-domains`。它仅为 `chatgpt.com`、`openai.com`、`chatgpt.livekit.cloud` 及其子域增加 UDP 3478 匹配，无需解析。其他 LiveKit 用户及共享的 `turn.livekit.cloud`、`host.livekit.cloud` 保留原有策略。TCP 443 仍需命中清单中的地址，纯域名的 HTTPS 和 WebSocket 沿用原规则。再次以上次的候选文件为输入会保留这一选择，使用 `--ip-only` 可以恢复默认范围。

### 4. 系统体检与一键优化

刚刷好的 OpenWrt 有不少默认值不适合做代理网关（UTC 时区、境外校时池、连接跟踪上限偏小、没装 TPROXY 模块等）。「设置 → 系统体检」把这些和 Lave 自身的检查放在一起，有问题的排最前，每项写明现状和将要改成什么；总览页有待处理项时会出一条横幅直达这里。

| 检查项 | 一键优化会做什么 |
|---|---|
| 透明代理组件 | 用 apk / opkg 补装当前模式缺的 `kmod-nft-tproxy` `kmod-nft-socket` `kmod-tun` `ip-full` `ca-bundle`（需联网；补装了内核模块会重启 Lave） |
| 其他代理插件 | Lave 已启用时，停用并取消自启 OpenClash、PassWall、HomeProxy、nikki 等同类插件（它们会抢 nft 表与 DNS） |
| 开机自启 | `/etc/init.d/lave enable` |
| 系统时间与校时 | 开启 NTP，把默认的 `*.openwrt.pool.ntp.org` 换成阿里云、腾讯云、国家授时中心 |
| 时区 | UTC → `Asia/Shanghai`（日志时间、凌晨定时更新才对得上） |
| 内核网络参数 | 按内存分档提高连接跟踪上限与 TCP 缓冲上限、长连接空闲不降速、开 MTU 探测；写入 `/etc/sysctl.d/90-lave.conf`，只升不降 |
| 代理出站 BBR | 内核没有 BBR 时装 `kmod-tcp-bbr`（系统默认随之改为 BBR）；有模块但系统仍用 cubic 时只让 Lave 出站连接用 BBR |
| 连接容量与内存档位 | 按内存设 `max_connections` / `max_udp_sessions` / `low_memory` |
| 流量分载与 CAKE | 开了 Lave 的 CAKE 负载守护时关掉 fw4 流量分载（分载会让整形失效） |
| dnsmasq 上游 | 不进一键优化，点该项的「单独修复」：删掉会绕开 Lave 的 dnsmasq 通用上游，保留 `/域名/` 定向转发 |

- 优化在后台进程里执行（`laved tune apply --detach`），Lave 重启或页面刷新都不会打断；进度和结果写在 `/var/run/lave/tune-job.json`。
- **可撤销**：每处改动先把原值记进 `/etc/lave/tune-undo.json`（同一处只记第一次的原值），体检卡片下方的「撤销，恢复原值」按相反顺序还原。装上的软件包不会卸载；撤销自启只取消开机自启，不会停掉正在运行的 Lave。
- `90-lave.conf` 与撤销记录都在 sysupgrade 保留列表里。
- 命令行：`laved tune check`（JSON 报告）、`laved tune apply [id,…]`（不带参数即一键优化的那几项）、`laved tune undo`。
