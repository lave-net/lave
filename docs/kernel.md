# Lave 内核与宿主接入

> 注：本文记录早期未随本开源仓库一同发布的历史 Swift 显式代理原型实现与基础策略规范，仅作设计演变参考。当前全平台生产内核（OpenWrt / CLI / FFI）已统一迁移至 Rust 2024 工作区，详见 [`Rust/README.md`](../Rust/README.md) 与 [`docs/lave-rule-language.md`](lave-rule-language.md)。

`LaveKernel` 用 Foundation 表达目的地、策略、SOCKS 字段和 CONNECT 响应。`LaveApple` 管理监听、拨号、双向传输、超时和停止。`lave-proxy` 将同一套逻辑暴露给 Mac 上支持显式代理的应用。库声明 macOS 14、iOS 17 起可用（早期验收与基线记录见内部归档文档）。

```text
Mac 应用 / iPhone 应用内 URLSession
    │  SOCKS5 CONNECT，携带目标域名或 IP
    ▼
127.0.0.1 回环监听 → 连接级配置快照 → 首条命中规则
    ├─ reject   回复拒绝，结束连接
    ├─ direct   Network.framework 连接目标，域名由系统解析
    └─ forward  ┬─ HTTPS 网关 → 系统验证网关 TLS → HTTP CONNECT
                └─ 已配置 AnyTLS 节点 → 校验证书指纹 → AnyTLS TCP 流
```

规则和代理协议状态机依据公开规范独立编写。iOS 系统扩展另链接固定版本的 hev/lwIP，用于包与 TCP/UDP 会话的转换。Apple 提供 TCP、系统解析、TLS 和证书信任。首期选用 Swift 6，便于用同一工具链调试 Mac 和 iPhone。单一串行队列保证关闭、换配置和传输事件的顺序，后续用压力测试判断是否需要分片。[RFC 1928](https://www.rfc-editor.org/rfc/rfc1928) · [RFC 9110 第 9.3.6 节](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.6)

## 策略配置

将以下内容保存为自己的 JSON 文件，使用实际 HTTPS 代理地址替换示例网关，以 `lave-proxy 1080 /path/to/policy.json` 启动。网关需支持无需客户端凭据的 HTTP/1.1 CONNECT，其证书须受系统信任。网关地址支持 DNS 名称和点分 IPv4。

```json
{
  "version": 1,
  "default": "reject",
  "rules": [
    { "suffix": "build.example.net", "action": "direct" },
    { "suffix": "example.net", "action": "forward" }
  ],
  "gateway": { "host": "proxy.example.org", "port": 443 }
}
```

`build.example.net` 命中第 0 条并直连，`api.example.net` 命中第 1 条，网关收到域名与端口，`notexample.net` 走默认拒绝。域名按 ASCII 大小写、末尾根点和完整标签归一，支持转成 A-label 的国际化域名。IP 字面量走默认动作。IP 型请求缺少原始域名，内核不会反向解析来猜规则。网关地址同样拒绝八进制、十六进制或缩写等含糊数字主机名。规则编译为不可变的紧凑反向标签前缀树（Byte-Arena Trie），查询过程零堆分配，并在子树最小规则下标不优于已命中项时提前剪枝。

CLI 收到 `SIGHUP` 后完整校验文件，再在监听器队列切换策略。新接受的连接使用新策略，已有连接沿用接受时的快照，校验失败继续使用旧配置。未知规则、浮点数/布尔值伪装整数或缺少引用的网关均会报错。配置上限 1 MiB、4096 条规则。入口支持 SOCKS5 无认证 CONNECT，BIND 与 UDP ASSOCIATE 返回状态 7，拒绝规则返回 2，直连 `ECONNREFUSED` / `ENETUNREACH` / `EHOSTUNREACH` 分别映射 RFC 1928 状态 5 / 3 / 4。HTTPS 网关不提供远端绑定地址，此时 SOCKS 回包的 BND 地址与端口置零。

## 在 Apple 应用中使用（历史 Swift 原型参考）

在早期 Apple 宿主原型中，通过本地 Swift 包链接核心策略库；现代跨端接入请直接使用 Rust 工作区的 [`lave-ffi`](../Rust/crates/lave-ffi/include/lave_ffi.h) C ABI。应用可直接通过 `Policy(defaultRoute:rules:gateway:)` 或 `Policy(json:)` 构造策略，持有 `ProxyServer`，选择端口 0 让系统分配端口，调用 `start()`。收到 `.listening(port)` 后，用返回的端口创建业务 session。

```swift
import Foundation
import Network

func makeLaveSession(port: UInt16) -> URLSession {
    let endpoint = NWEndpoint.hostPort(host: "127.0.0.1", port: .init(rawValue: port)!)
    var proxy = ProxyConfiguration(socksv5Proxy: endpoint)
    proxy.allowFailover = false
    let configuration = URLSessionConfiguration.ephemeral
    configuration.proxyConfigurations = [proxy]
    return URLSession(configuration: configuration)
}
```

事件回调运行在内核队列，更新 UI 时交回主线程。`.decision` 提供动作与原规则下标。停止时调用 `stop()` 并等 `.stopped`，重新启动时创建新实例。监听无需客户端认证，同机可访问该端口的其他进程也能使用该代理。URLSession 对部分本地目标可能绕开代理，集成测试使用 `.invalid` 目标、规则回执及网关生成的随机正文验证实际路径。

## 资源与故障语义

实例最多接受 256 个会话，握手与拨号共用 15 秒截止时间（由服务级惰性共享定时器扫描，空闲或全部完成握手后自动停表以减少唤醒）。每个方向至多有一个 32 KiB 读操作及其待写内容，对端写完成才读取下一段；回环流复用持久 `DispatchSource`、共享读缓冲并启用 `TCP_NODELAY`，关闭时在全部源取消回调后确定性回收文件描述符。HTTP 响应头合计上限 16 KiB，严格按 RFC 9112 解析状态行并保留和最终响应头同批到达的业务字节。TCP FIN 只关闭一个方向，反向仍可传回最后一段响应。网络错误、证书失败及网关拒绝均结束当前尝试，forward 失败不会切换到 direct。已建立的空闲会话占用配额直至关闭。长时间资源曲线仍需测量。

## iPhone 系统隧道

系统接管由随 App 一起签名的 Packet Tunnel 扩展负责。扩展先读取并核对共享配置、创建每次连接独立的随机 SOCKS 凭据，完成数据面双向预检，再设置 IPv4、IPv6、DNS 和系统路由。启动失败或停止时释放该代扩展的监听、流、数据面及健康探针。默认接口 MTU 为 1500，配置的两端保持一致。AnyTLS 的 FIN 会关闭整条流，不能把该协议的 FIN 解释为完整的 TCP 半关闭语义。

规则匹配支持这份织渡配置的域名、IP、Geo、组合条件、内联 provider 与策略组。AnyTLS 和认证 SOCKS5 作为首跳和指定的次跳可用于 TCP 或 UDP。扩展通过客户端 TCP 生命周期约束 UDP 关联，DNS 映射和真实地址的关联按 TTL 管理。Apple 对 Packet Tunnel 内部监听等用法有部署限制（技术取舍与真机证据见内部归档记录）。OpenWrt、Windows 与 Android 的宿主仍需独立接入和设备验证。
