# Lave 统一插件引擎、全端同步与规范化 AI CLI（v1）

## 1. 统一代理插件引擎（iOS / macOS / OpenWrt 同构）

核心模块位于 `lave-core::plugin` 与 `lave-runtime::plugin_engine`，同一份 Rust 代码同时编译进 `LaveFFI.xcframework`（Apple 端）和 `laved`（OpenWrt 软路由）。

### 支持格式
- **Loon `.plugin`**：`#!name`/`#!desc`/`#!author`/`#!tag`、`[Argument]`、`[Rule]`、`[Host]`、`[Rewrite]`、`[Script]`、`[MitM]`
- **Surge `.sgmodule`**：`#!arguments`/`#!arguments-desc`、`[Rule]`、`[Host]`、`[URL Rewrite]`、`[Header Rewrite]`、`[Map Local]`、`[Body Rewrite]`、`[Script]`、`[MITM]`
- **Stash `.stoverride`**：YAML `name`/`desc`/`rules`/`hosts`/`http.mitm`/`http.rewrite`/`http.script`/`script-providers`
- **Quantumult X 模块**：`[filter_local]`、`[rewrite_local]`、`[mitm]`（含 `script-request-*` / `script-response-*`）
- **Lave 原生 `.lplug` JSON**

### 全端双向同步与防双重 MITM
- 跨端同步契约：`PluginSyncBundle`（`schemaVersion: 1`，含单调 `revision`、`bundleSha256`、开关、参数覆写、执行位置 `placement` 与离线 JS 脚本缓存 `scriptCache`）。
- 支持 4 种运行位置：`auto`（默认，防双重 MITM）、`both`、`client-only`、`router-only`。
- 当 iOS/macOS 处于已同步同一插件集的家庭 OpenWrt 软路由下，`auto` 插件的 `[Rule]`/`[Host]` 双方并行生效，而 MITM/Rewrite/Script 自动单边执行，彻底避免双重 TLS 终结冲突。
- MITM Root CA 基于纯 Rust `rcgen`（ECDSA P-256），一键生成 `.mobileconfig` 描述文件供 iOS/macOS 导入；嵌入式 JS 引擎采用纯 Rust `boa_engine`（支持 `$request`/`$response`/`$done`/`$argument`/`$environment`/`$persistentStore`/`$prefs`/`$notification`/`$notify`/`console`，并启用循环与栈上限保护）。

---

## 2. 规范化 AI CLI（Contract v1）

`lave` 与 `laved ai` 共享同一套规范化 CLI 契约（覆盖全部 48 个 AI 工具）：

### 标准 JSON 信封与确定性退出码
- 输出固定字段：`schemaVersion` (`"1.0.0"`), `product` (`"lave"`), `command`, `tool`, `ok`, `dryRun`, `exitCode`, `durationMs`, `data`, `error`, `snapshotId`, `changeId`, `nextActions`。
- 退出码：`0` 成功、`2` 参数/校验错误、`3` 鉴权失败、`4` 目标不可达、`5` 工具业务拒绝、`10` 已挂载自动回滚待 `confirm`、`1` 运行时错误。

### 常用命令
```sh
# 离线自描述（无需连守护进程）
lave ai catalog
lave ai catalog --category plugin
lave ai describe lave_import_plugin

# 通用工具调用 / 预演 / 自动回滚 / 批量事务 / MCP stdio 桥接
lave ai call lave_get_health --url http://192.168.1.1:9090 --token "$LAVE_API_TOKEN"
# 在路由器上以 root 运行、--url 为本机回环（默认）时，未给 --token / LAVE_API_TOKEN 会自动读取
# /var/run/lave/runtime.json 里的密钥（只发往回环地址）
laved ai status
lave ai call lave_set_routing_mode --arg mode=rules --dry-run
lave ai call lave_set_routing_mode --arg mode=global --auto-rollback 60 --reason "test"
lave ai confirm <change_id>
lave ai batch steps.json
lave ai mcp-stdio

# 插件管理与全端同步
lave plugins list
lave plugins import ./adclean.plugin --placement auto
lave plugins test https://api.example.com/v1/feed --response-body '{"ads":[1]}'
lave plugins sync --file ./bundle.json --strategy merge-latest
lave plugins ca generate
```
