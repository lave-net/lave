# Contributing to Lave / 参与贡献

感谢你关注并参与 Lave 开源内核与 OpenWrt 软路由套件的开发！

## 开源与双授权说明 / Licensing & Dual-License Grant

本开源仓库采用 **GNU General Public License v3.0 or later (`GPL-3.0-or-later`)** 发布，详见根目录 [`LICENSE`](LICENSE)。

Lave 官方同时维护闭源商业发行版（包括面向 iPhone / iPad / macOS 的原生客户端与企业商业授权版本）。为保证开源内核能够与官方原生客户端共享同一套核心代码：

- **提交 Pull Request、Patch 或代码贡献即表示你确认**：
  1. 你对所提交的内容拥有完整合法的著作权或已获得原著作权人的合法授权；
  2. 你同意在 **`GPL-3.0-or-later`** 协议下公开贡献该内容，**同时**向 Lave 项目维护方授予一项全球范围、永久、不可撤销、免版税、非独占的许可，允许项目维护方将该贡献用于其他开源或商业/闭源协议（包括 App Store 与 macOS 商业发行版）中再授权与分发；
  3. 你仍完全保留自己原创代码的著作权。

---

### English Summary

This open-source repository is licensed under **GNU General Public License v3.0 or later (`GPL-3.0-or-later`)** (see [`LICENSE`](LICENSE)).

Because the Lave maintainers also distribute proprietary/commercial products built on top of the Lave kernel (such as native iPhone, iPad, and macOS apps distributed via the Apple App Store), **by submitting a Pull Request or contribution to this repository, you represent and agree that**:

1. You have the legal right to submit the contribution;
2. Your contribution is licensed under `GPL-3.0-or-later`, **and** you additionally grant the Lave project maintainers a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright and patent license to reproduce, prepare derivative works of, publicly display, publicly perform, sublicense, and distribute your contributions under alternative open-source or commercial/proprietary licenses;
3. You retain full copyright ownership of your original contribution.

## 开发与提交流程 / Development Workflow

1. Fork 本仓库并基于 `main` 创建特性分支。
2. 提交前请确保工作区测试全部通过：
   ```sh
   cargo test --manifest-path Rust/Cargo.toml --workspace
   ```
3. 严禁提交任何个人代理订阅链接、节点密码、真实私钥、证书或包含个人内网地址的配置。
4. 在 PR 描述中简要说明改动目的、测试步骤与兼容性影响。
