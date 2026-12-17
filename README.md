<img src="docs/design/logo/lave-icon.svg" width="88" alt="Lave 标志">

# Lave — Rust 2024 Proxy Kernel & OpenWrt Soft-Router Suite

Lave 是一个从零编写的 **Rust 2024** 现代代理内核与 **OpenWrt 软路由透明代理套件**，聚焦零不安全核心、后量子混合加密、统一多生态插件引擎与原生 AI / Agent 运维控制面。

- **开源协议**：`GPL-3.0-or-later`（见 [`LICENSE`](LICENSE)；商业/闭源嵌入需另行获得商业授权，参与代码贡献请先阅读 [`CONTRIBUTING.md`](CONTRIBUTING.md)）
- **Rust 工具链**：Rust 2024 Edition（MSRV `1.91`）
- **目标平台**：OpenWrt 24.10+（`fw4` / `nftables`、`x86_64` / `aarch64` / `armv7`）与 Linux / macOS / 跨平台 Rust 内核嵌入

---

## 核心组件架构

### Rust 代理内核 (`Rust/`)
| Crate | 职责 |
| :--- | :--- |
| `lave-core` | 零 `unsafe` 协议、多格式订阅解析器（Lave JSON / Clash / Mihomo / Base64 / URI / Loon / Surge / Stash / QX）、WRL v1 规则编译器与统一规则集读取器（ABP / AdGuard / Surge / Loon）、独立 CIDR 索引与统一插件 AST |
| `lave-runtime` | 异步路由与转发运行时、AnyTLS v2 0-RTT 预热会话池、Trojan / SS (AEAD + simple-obfs) / SOCKS5 协议栈、Fake-IP / DoH / DoT 零泄露 DNS 引擎、后量子 TLS 1.3 提供器、低延迟语音/流式调度与插件 JS 沙箱 |
| `lave-packet-plane` | 零回环用户态包处理平面（基于 `smoltcp`），面向 TUN / 虚拟网卡与嵌入式 FFI 场景 |
| `lave-cli` | 轻量级命令行内核工具（`lave-proxy`），用于离线规则校验、转换、路由追踪与协议调试 |
| `lave-ffi` | 供原生客户端（Swift / C ABI）嵌入的静态库接口层 |

### OpenWrt 软路由插件 (`OpenWrt/`)
| 模块 | 职责 |
| :--- | :--- |
| `lave-openwrt` (`laved` / `lave`) | 生产级 OpenWrt 守护进程：支持 TPROXY / TUN / Redirect / Mixed 四模数据面、隔离式 `table inet lave` nftables 规则生成、看门狗防断网保护、系统体检与一键优化（`laved tune`）、内置 Switchyard WebUI 与 AI 控制面 |
| `luci-app-lave` | 原生 LuCI 面板（总览 / 出口 / 规则 / 插件 / 设置 / 系统体检），通过受限 `ubus` / `rpcd` 代理与本机 `laved` 通信，支持二维码一键配对 |

---

## 核心亮点

- **微秒级 WRL v1 / DNS / 低延迟转发内核**：确定性 Fake-IP、加密 DNS（DoH/DoT）健康探测与静默恢复、AnyTLS v2 与 Shadowsocks 预连接池、独立 CIDR 区间索引、统一外部规则列表读取器（ABP / AdGuard / Clash / Surge / Loon），并针对实时语音 UDP 与流式响应做了双栈竞争与回包延迟优化。
- **原生多格式订阅与零热重启**：纯 Rust 原生支持 Lave JSON、Mihomo/Clash YAML、Base64 及标准代理 URI（AnyTLS / Trojan / Shadowsocks AEAD + simple-obfs / 链式 SOCKS5），无需第三方 Subconverter；支持分组切换与订阅更新零断流原子热替换。
- **系统体检与一键优化（`laved tune check|apply|undo`）**：面向 OpenWrt 的 10 项系统体检与按内存自适应调优（透明代理内核模块、BBR、内核网络参数、conntrack 容量、校时/时区、CAKE/流量分载冲突检查等），全程支持快照撤销恢复原值。
- **统一插件引擎（跨生态兼容）**：原生解析并热加载 **Loon (`.plugin`)、Surge (`.sgmodule`)、Stash (`.stoverride`)、Quantumult X 与 Lave (`.lplug`)**；内置纯 Rust ECDSA P-256 MITM 根证书签发器、Apple `.mobileconfig` 一键信任描述文件导出，以及基于 `boa_engine` 的隔离式 JavaScript 沙箱（按插件隔离 `$persistentStore` 命名空间、强制循环与堆栈上限、独立阻塞线程池 + 超时熔断）。
- **后量子混合 TLS 1.3（`X25519MLKEM768`）**：基于 `rustls` + `aws-lc-rs` 并默认启用 `prefer-post-quantum`，在代理隧道、DoH/DoT 与控制面出站 HTTPS 连接中优先协商抗量子混合密钥交换，并按 CPU 指令集自动优选 AES-GCM 或 ChaCha20-Poly1305。
- **新装默认强安全 & 零 `unsafe` 核心**：Workspace 级开启 `unsafe_code = "forbid"`，内存安全边界收口到最小化的平台系统调用适配层；OpenWrt 首次安装经 `uci-defaults` 自动生成 256-bit 随机 `api_secret` 写入 `0600` 配置，默认开启 `lan_only_ports`（隔离表丢弃非回环/非 LAN 接口入站），并支持独立显式代理路由标记校验。
- **标准化 Agent 原生 AI CLI (`lave ai`)**：内置 48+ 声明式只读诊断与可控变更工具（同时暴露 REST `/ai/*` 与 MCP JSON-RPC 接口），支持 `--dry-run` 预演、配置快照与 `--auto-rollback` 死人开关自动回滚，让本地 AI 助手安全排障而不触发断网。

---

## iPhone / iPad / macOS 原生客户端（敬请期待 / Coming Soon）

Lave 正在打造与本开源内核同源的 **Apple 全平台原生客户端（iPhone / iPad / macOS）**：

- **原生 NetworkExtension 引擎**：基于 SwiftUI 与同一套 Rust `LaveFFI.xcframework` 内核，极低内存占用与后台保活，兼容苹果生态原生网络切换。
- **一扫即连的双向插件与规则同步**：扫描 OpenWrt 面板二维码即可与家中软路由建立局域网协同，支持插件配置、参数、规则层与策略组选择双向同步。
- **防双重 MITM 智能调度**：在家里连入 Lave OpenWrt Wi-Fi 时自动识别对端状态，按插件策略（`auto` / `router-only` / `client-only` / `both`）避免手机端与软路由重复解密同一流量。
- **隐私优先设计**：全部凭据与证书私钥仅存本机安全存储（Keychain），局域网配对默认强制高强度随机密钥与显式 LAN 地址绑定。

---

## 推荐搭配：织渡（ZhiDu / RuleWeaver）

如果你希望以可视化方式维护跨设备分流规则、管理多节点订阅源并进行云端编译，推荐搭配使用 **[织渡（ZhiDu / RuleWeaver）](https://zhidu.app)**（工作台：[https://app.zhidu.app](https://app.zhidu.app)）：

- **可视化规则编排与订阅编译**：将多个订阅源与自定义服务分流规则编译为 Lave 原生配置（`lave.json`），支持 ETag / `304 Not Modified` 增量检查与零断网热更新。
- **规则混搭与一键下发**：支持保留当前订阅源节点的同时叠加独立规则方案，并可在规则页一键添加本机临时分流规则。
- **完全可选、支持自托管、零静默遥测**：Lave 本身可独立运行任意本地 WRL 规则或第三方标准订阅；织渡为可选集成，支持填写任意自托管 HTTPS 实例地址，未绑定时不产生任何后台上报或静默网络请求。

---

## 隐私与安全保证

- **本地优先、零遥测**：除用户显式配置的订阅链接、上游 DNS、GeoIP 数据源与代理节点外，不向任何第三方发送遥测、使用统计或设备指纹；通用插件/脚本/规则集下载使用最小化 `User-Agent`，仅向已验证的织渡端点发送能力协商头。
- **出站 SSRF 与重定向防护**：所有 HTTP/HTTPS 抓取默认 fail-closed 拦截回环、RFC 1918 私网、CGNAT (`100.64.0.0/10`)、链路本地 (`169.254.0.0/16`、`fe80::/10`)、ULA (`fc00::/7`)、Fake-IP (`198.18.0.0/15`)、多播/保留地址及 IPv4 映射 IPv6 地址；单次解析并校验全部解析 IP 后直连以阻断 DNS Rebinding TOCTOU，并禁止 `HTTPS -> HTTP` 重定向降级。
- **`0600` 凭据隔离与强认证**：`/etc/config/lave`、运行时配置、MITM 根证书私钥与账号状态文件均以 `0600` 权限原子落盘；控制面禁止在未设置 `api_secret` 时绑定非回环地址，采用固定 32 字节 SHA-256 常量时间令牌比对、OS CSPRNG (`getrandom`) 生成 256-bit 配对密钥、严格 CSP 响应头与 `sessionStorage` 令牌存储。
- **不导出明文 MITM 私钥**：API 与 WebUI 仅暴露 Root CA 证书指纹、公钥 PEM 与 Apple `.mobileconfig` 信任配置，私钥永不通过控制面接口或同步包明文外泄。
- **可复现路径重映射构建**：构建脚本与 OpenWrt `Makefile` 自动注入 `--remap-path-prefix`，避免构建机本地绝对路径写入发布二进制。

---

## 快速开始

### 1. OpenWrt 路由器一键下载预编译包安装（推荐，无需编译环境）

支持 `x86_64` / `aarch64` / `armv7` OpenWrt 24.10+ 与 ImmortalWrt：

```sh
wget -qO- https://raw.githubusercontent.com/lave-net/lave/main/OpenWrt/scripts/install-release.sh | sh -s -- --deps
```

> 安装包包含 `/usr/bin/laved`、`/usr/bin/lave -> laved` 命令行软链、`luci-app-lave` 面板与全部服务脚本，并通过 `SHA256SUMS` 校验完整性；支持 `--cake` 顺带安装可选流量整形包、`--uninstall` 干净卸载。

### 2. 从源码克隆并在本机交叉编译推送到路由器

```sh
# 1. 克隆仓库并运行全套 Rust 工作区测试（需要 Rust >= 1.91）
git clone https://github.com/lave-net/lave.git && cd lave
cargo test --manifest-path Rust/Cargo.toml --workspace

# 2. 准备交叉编译工具：zig + cargo-zigbuild（macOS/无 musl 交叉链环境需要）
cargo install --locked cargo-zigbuild
export ZIG_HOME=/path/to/zig   # 若 zig 已在 PATH 可省略

# 3. 交叉编译静态 musl 二进制（x86_64 | aarch64 | armv7 | native）并一键推送安装
./OpenWrt/scripts/build-openwrt-binary.sh aarch64
./OpenWrt/scripts/install-to-router.sh root@192.168.1.1 --deps
```

### 3. OpenWrt SDK 源码集成编译（`.ipk` / `.apk`）

可将 `OpenWrt/lave` 与 `OpenWrt/luci-app-lave` 软链或复制到 OpenWrt SDK 的 `package/` 目录，若复制出来编译可通过 `make package/lave/compile LAVE_RUST_DIR=/path/to/lave/Rust V=s` 指定 `Rust/` 路径（详见 [`OpenWrt/README.md`](OpenWrt/README.md)）。

更多文档请参阅：
- [`Rust/README.md`](Rust/README.md) — Rust 2024 工作区、延迟优化与各 Crate 详情
- [`docs/kernel.md`](docs/kernel.md) — 内核架构与数据面说明
- [`docs/lave-rule-language.md`](docs/lave-rule-language.md) — WRL v1 规则语言规范
- [`docs/compiled-routing-profile.md`](docs/compiled-routing-profile.md) — 编译路由配置规范
- [`docs/ai-cli-and-plugins.md`](docs/ai-cli-and-plugins.md) — AI CLI 与统一插件引擎指南
- [`docs/zhidu-integration.md`](docs/zhidu-integration.md) — 织渡（Weaveford）全端联动指南
- [`OpenWrt/README.md`](OpenWrt/README.md) — OpenWrt 软路由完整部署与运维手册
