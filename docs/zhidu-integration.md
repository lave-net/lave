# 织渡（Weaveford）全端联动指南

本文档描述 **Lave**（iPhone / macOS 原生客户端与 OpenWrt 软路由 `laved`）与 **织渡（Weaveford）** 之间的完整双向契约与联动链路。

## 1. 架构总览

```text
                织渡工作台 (app.zhidu.app)
                ├── 发布 Mihomo -> 自动派生 lave.json（含 zhidu 元数据）
                ├── 提供纯本地 QR 二维码 / lave:// 深链 / OpenWrt SSH 命令
                └── 接收 Lave 规则回流 (?laveRule=1&domain=...&action=...&kind=...)
                                │
             sub.zhidu.app/s/<token>/lave.json
          (ETag/304 · Subscription-Userinfo · Profile-Update-Interval)
                                │
            ┌───────────────────┴───────────────────┐
            ▼                                       ▼
   iPhone / macOS Lave                  OpenWrt 软路由 (laved)
   ├── 统一订阅（直连系统隧道 + 道岔规则）      ├── TPROXY / Redirect / Mixed / TUN 全模式零断线热更新
   ├── Packet Tunnel / SOCKS5 零断线热更新     ├── 自动升级 mihomo.yaml / shadowrocket.yaml -> lave.json
   ├── 自动同步 GEOIP:CN (loyal-cncidr.list)   ├── 自动清空旧版独立规则订阅，避免重复拉取
   ├── 扫码导入 & lave:// 深链              ├── ETag / 304 条件刷新 + CN GeoIP 自动补齐
   └── 软路由协同：状态/版本核对/总开关/一键推订阅 └── LuCI & WebUI 展示织渡元信息与一键回流工作台
```

## 2. `lave.json` 共享契约（`zhidu` 字段）

织渡交付 `https://sub.zhidu.app/s/<token>/lave.json` 时，在原生 `CompiledRoutingProfile v1` 顶层附加可选的 `zhidu` 对象（向后兼容旧版解析器）：

```json
{
  "version": 1,
  "sourceSHA256": "...",
  "nodes": [...],
  "groups": [...],
  "rules": [...],
  "providers": {...},
  "geo": { "GEOIP:PRIVATE": [...], "GEOIP:CN": [] },
  "settings": {...},
  "zhidu": {
    "schemaVersion": 1,
    "provider": "zhidu",
    "workbenchOrigin": "https://app.zhidu.app",
    "collectionName": "主力家庭机场",
    "releaseId": "rel-...",
    "publishedAt": "2026-11-30T08:00:00.000Z",
    "refreshIntervalHours": 6,
    "omittedNodes": [
      { "name": "JP SS", "type": "ss", "reason": "Lave 暂不支持 ss 协议" }
    ],
    "droppedRules": 1,
    "geoResources": {
      "cnCidrUrl": "https://app.zhidu.app/rules/github/loyal-cncidr.list"
    }
  }
}
```

配套 HTTP 响应头（交付面保持只读、无状态、不写 D1）：

- `ETag`：支持 `If-None-Match` 条件刷新，未变更返回 `304 Not Modified`。
- `Subscription-Userinfo`：流量用量与到期时间（`upload=...; download=...; total=...; expire=...`）。
- `Profile-Update-Interval`：按机场更新计划计算的小时间隔。
- `X-RuleWeaver-Release-Id`：发布版本标识。
- `Cache-Control: private,no-store,no-transform`。

### 客户端能力协商（`X-Lave-Capabilities`）

Lave 客户端（iPhone / macOS 的订阅与账号拉取、OpenWrt `laved` 的全部外部请求）都会发送请求头：

```http
X-Lave-Capabilities: anytls-ca,ss-aead-obfs-http
```

- 带 `anytls-ca` 时，织渡会保留**没有证书指纹的 AnyTLS 节点**（以前会作为 `omittedNodes` 略过，提示「缺少 Lave 必需的证书指纹或凭据字段」）：
  - 有 `fingerprint` → **固定指纹**（Pinned）：只接受该 SHA-256 叶证书。
  - 无指纹 → **系统 CA**：按 SNI 做完整证书链与主机名校验（与 Mihomo 默认行为一致）。
  - 无指纹且 `skip-cert-verify: true` → **跳过证书校验**：仍校验 TLS 握手签名，但不校验证书链（仅当机场原配置本身声明了跳过校验时才会出现）。
- 不带该请求头的旧客户端继续收到只含固定指纹节点的配置，不会拿到解析不了的节点；两种变体的 `ETag` 各自独立。
- 三端都声明 `ss-aead-obfs-http`。织渡按此能力下发使用 AES-128-GCM、AES-256-GCM 或 ChaCha20-IETF-Poly1305 的 Shadowsocks 节点，支持无插件及带 `mode: http` 和 `host` 的 simple-obfs。订阅保留节点的 UDP 开关。缺了这项能力，纯 Shadowsocks 订阅源的节点会全部被略过，策略组只剩 `REJECT`。
- App 的能力列表（`ZhiduURLHelper.clientCapabilities`）必须等于内核的 `LAVE_CLIENT_CAPABILITIES`，`lave-core` 有测试校验两者一致。
- Rust 内核：`lave_runtime::tls::NodeCertMode`，`lave-core` 的转换器同样接受 `anytls://…?insecure=1` 与 Clash `skip-cert-verify`。

### 同令牌自动升级规则

在织渡中，`mihomo.yaml`、`shadowrocket.yaml` 与 `lave.json` 共用同一份 capability token；`loon.conf` / `surge.conf` 与 `openclash.yaml` 使用各自独立的 token。

- 若用户在 Lave（iPhone / Mac / OpenWrt）粘贴了织渡的 `mihomo.yaml` 或 `shadowrocket.yaml` 链接，客户端与守护进程均会自动升级为同令牌的 `lave.json`，并在界面说明升级来源。
- 若误贴了 `loon.conf`、`surge.conf` 或 `openclash.yaml`，则会明确提示切换为织渡「订阅与下载」中 **Lave** 卡片的链接（避免静默失败）。

## 3. 零断线热更新（Zero-Downtime Hot-Swap）

- **Rust 内核**：`PacketEngine`（`lave-packet-plane`）与 `ProfileProxyServer`（`lave-runtime`）的路由表升级为 `Arc<ArcSwap<TunnelRouter>>`，热更新时完整保留 Fake-IP 映射池、DNS 关联、Waterfall 统计与 SmartRoute 状态，不中断已有连接。
- **C ABI (`lave-ffi`)**：新增 `lave_tunnel_swap_profile` 与 `lave_profile_proxy_swap_profile`，切换前自动清洗失效策略组/节点选择。
- **iPhone / macOS**：`PacketTunnelProvider` 新增 `swapProfile:` App Message 通道，订阅更新直接原子热替换，不再反复重启 VPN。
- **OpenWrt (`laved`)**：TPROXY、Redirect、Mixed 与 TUN (`TunBridge`) 全部共享 `Arc<ArcSwap<TunnelRouter>>`，订阅更新后所有模式均零重启、零断流热切换。

## 4. `GEOIP:CN` 自动补齐（用户态 + 内核态）

织渡导出的 `lave.json` 在包含 `GEOIP:CN` 规则时保留空数组并下发 `zhidu.geoResources.cnCidrUrl`（仅在确实使用 `GEOIP:CN` 时输出）以控制配置体积。当内核检测到 `summary.needs_cn_geo == true` 且本地尚未加载中国 IP 集合（即使订阅返回 `304 Not Modified`）时：

- **iPhone / macOS**：自动拉取公开 CN CIDR 列表并编译，无损合入 App Group `bundle.json`（不覆盖已有规则集/ASN），通过轻量 XPC 热重载生效（不跨 XPC 传输多 MB 资源）。
- **OpenWrt `laved`**：自动拉取并无损合入用户态 `geo-index.json`；当启用 `bypass_cn_ip` 且缺少内核列表时，同步原子写入 `cn_ipv4.txt` / `cn_ipv6.txt` 并触发 `lave-firewall.sh reload`，使内核 nftables `@cn_ipv4`/`@cn_ipv6` 绕过与用户态同时就绪。

## 5. 双向直达入口与极致交互闭环

### 5.1 织渡 → Lave

- **URL Scheme**（注册在 `Apps/LaveDemo/AppInfo.plist`）：
  - `lave://install?url=<lave.json>&name=<可选名称>&workbench=<可选工作台地址>`：一键唤起 Lave 并预填订阅。
  - `lave://refresh`：立即检查织渡订阅更新（等待冷启动加载完成后走 `If-None-Match`）。
  - `lave://router?url=<lave.json>`：打开软路由协同面板并预填待推送订阅。
  - `lave://router?host=<IP>&port=<端口>&name=<名称>&secret=<可选密钥>&https=<0|1>`：扫码一键完成家庭软路由配对。
- **纯本地扫码导入（纠错级别 M，v1–v20）**：织渡在浏览器内纯本地生成 ISO/IEC 18004 SVG 二维码（支持在「导入到手机 / Mac」与「推送到家庭软路由」之间切换，超长名称自动降级回退）；iPhone 支持相机扫码（含手电筒、错误码拦截提示）与零弹窗剪贴板识别，macOS 支持直接通过 Vision 识别剪贴板截图或本地二维码图片。
- **OpenWrt 三种接入**：织渡软路由弹窗同时提供 App 协同推送、带 `auto_update='1'` 的 SSH UCI 一键命令、以及 LuCI / WebUI 粘贴订阅指引。

### 5.2 Lave → 织渡（规则回流闭环）

- 在 iPhone / macOS 的本机临时 WRL 规则卡片、OpenWrt LuCI 面板或 `laved` 内置 WebUI 的 Trace 抽屉中，可选择匹配粒度（智能 eTLD+1 主域名后缀 / 精确域名 / IP 网段）与目标动作，点击 **「回流到织渡」/「同步到织渡 ↗」**，跳转：
  `https://app.zhidu.app/?laveRule=1&domain=<域名>&action=<direct|proxy|reject>&kind=<domain-suffix|domain|ip-cidr>&collectionName=<合集名>`
- 织渡登录态会话使用 `SameSite=Lax`（写接口严格校验 `Origin`），未登录时经白名单 `/login?next=` 自动保留回流参数；顶部横幅支持行内编辑匹配类型、规则值（含一键「提炼主域名」）、规则名称、目标机场与智能默认策略组，确认加入草稿后立即呈现 **「立即检查并发布」** 按钮（不静默发布）。
- 从织渡工作台切回 Lave App（15 分钟内）会自动触发一次轻量 `If-None-Match` 检查，实现「改完发布 → 切回即生效」。

## 6. iPhone / macOS ↔ OpenWrt 软路由协同

- **双监听与扫码配对**：OpenWrt `laved` 绑定具体局域网 IP 时自动附加 `127.0.0.1:<port>` 伴生监听，保证 `laved health` / `watchdog` / LuCI / 定时脚本持续可用；在 WebUI 或 LuCI 点击 **「开启局域网配对」** 即可自动切换为 `0.0.0.0:<port>`、生成随机 32 位十六进制 `api_secret` 并展示纯本地配对二维码。
- **多软路由与局域网快扫**：Lave 支持管理多台软路由档案（如家庭 / 工作室），支持扫码一键配对与局域网网关并发快扫发现。
- **全功能控制台**：查看在线状态、累计流量、CN GeoIP 状态、双端版本核对（优先比对 `releaseId` / `sourceSHA256` / `digest`），远程控制接管开关、全部策略组、一键同步手机策略组选择、远程全节点测速、一键体检（`/api/v1/doctor`）、重置连接池与查看软路由最近流日志。
- **到家防双重代理**：当检测到本机隧道与家庭软路由同时接管流量时，总览页弹出柔和提示条，一键暂停本机隧道避免双重代理与耗电。
- **macOS 菜单栏实况控制台**：驱动真实 Rust SOCKS5 代理、显示实时速率与连接计数、一键复制终端 `export all_proxy=socks5h://127.0.0.1:<port>` 命令、切换策略组、检查织渡更新并直接控制家庭软路由开关。

### 6.1 软路由直接绑定织渡账号（与 App 同款「全部机场 + 规则混搭」）

LuCI「Lave → 出口」顶部的 **织渡账号** 卡片（守护进程接口 `GET /api/v1/zhidu/account`、`POST /api/v1/zhidu/account/{connect,refresh,select,overlay,disconnect}`）：

- **绑定**：账号密码登录（`POST /api/lave/auth/login`，换取 90 天只读令牌 `lave:account:read`，**不保存明文密码**），或粘贴织渡「连接织渡账号到 Lave」对话框里的 `lave://account?…` 授权链接。
- **全部机场**：列出账号下所有机场（节点数、策略组、服务规则、剩余流量/到期、未发布/有待发布更新）。「选用此机场」= 节点与规则都切到该机场（与 App 一致），优先使用公开交付链接；没有公开链接的机场经账号接口 `…/account/collections/<id>/lave.json` 携带令牌读取。
- **规则混搭**：保留当前机场的节点，套用账号规则库方案（`…/account/schemes/<id>/rules.json`）或另一个机场的规则；内核 `lave_core::mix_rule_overlay`（`ProfileRuleMixer.swift` 的 Rust 移植）会补齐缺失策略组、修剪不可达策略组，并写入 `zhidu.ruleOverlay`。每次定时/手动更新都会重新混搭；混搭结果与在用配置字节一致时不重载引擎。混搭失败则保留上一次配置并在订阅卡片报错。
- **退出**：清除令牌；若当前机场只能经账号接口读取，则停止自动更新（节点保留）；若存在混搭，自动恢复机场自己的规则。

## 7. 安全边界

- 所有织渡订阅链接（含私有 token）与软路由 API 密钥均只保存在设备本机 Keychain（`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`）或 OpenWrt 仅 root 可读文件（`0600`），界面与日志仅展示脱敏形式（`https://sub.zhidu.app/s/…/lave.json`）。
- 拉取织渡订阅使用无缓存、无 Cookie 的 `URLSessionConfiguration.ephemeral`。
- 软路由的织渡账号令牌只存于 `/etc/lave/zhidu-account.json`（`0600`，随 sysupgrade 保留），任何接口、LuCI 与日志都不返回令牌或机场交付链接；`Authorization: Bearer` 只发往绑定时的织渡源站且仅限 `/api/lave/account/` 路径，公开交付链接 `/s/<token>/…` 从不携带令牌，POST 请求不跟随重定向。
- 织渡公网交付链路零 D1 写入、零表结构变更；规则回流严禁静默自动发布。
