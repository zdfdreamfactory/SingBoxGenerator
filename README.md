# SingBoxGenerator

![.NET Framework 4.0](https://img.shields.io/badge/.NET%20Framework-4.0-512BD4?style=flat-square)
![sing-box 1.14+](https://img.shields.io/badge/sing--box-1.14%2F1.15%2B-00563E?style=flat-square)
![Mihomo 1.19+](https://img.shields.io/badge/Mihomo-1.19%2B-2563EB?style=flat-square)
![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-196B50?style=flat-square)
![100% AI-Authored](https://img.shields.io/badge/Authored%20by-100%25%20AI-9B4500?style=flat-square)
![License: MIT](https://img.shields.io/badge/License-MIT-blue?style=flat-square)

> **声明：本项目从架构设计、5 层分流规则引擎、双内核编译器、QRS 喷泉码、UI/UX 设计（结合 Google Stitch `Sage Slate` 风格）到回归自检套件，全程由 AI 协作编写完成。**

零外部依赖的 Windows WPF 单文件 **sing-box 1.14/1.15+ & Mihomo 1.19+** 双内核分流配置编译器，基于 `.NET Framework 4.0` 原生 `csc.exe` 构建，开箱即用。

---

## 核心特性

- **四大模块化工作台 + 5 套热切主题**
  - **节点池**：多协议订阅拉取与粘贴导入、自动清洗假节点、并发 TCP 握手测速、单节点拓扑自动折叠、实时策略组合成预览。
  - **规则台**：顶部一键场景预设（`Lite / Balanced / Full`）+ `5 层 RuleIR` 可视化编排/覆写 + 业务模块开关与 `S1` 自定义域名 + 右侧常驻 3 段式实时路由模拟器（支持调用本地 `sing-box.exe` 对已缓存 `.srs` 做真实二进制匹配）。
  - **环境舱**：DNS 引擎（`DoH / DoH3 / DoQ` 自动回退、`ECS`）、`RealIP / FakeIP` 切换、静态 Hosts、Tailscale 原生 Endpoint、可信 Wi-Fi 自动直连、外部控制面板 4 选卡（Zashboard / Metacubexd / SingDeck / Native API 等）。
  - **发行室**：多平台编译矩阵（sing-box & Mihomo 均按 **Windows / Android / iOS** 独立分平台 × `TUN / NoTUN` × `Lite / Balanced / Full`）、真实 `sing-box check` 校验日志、**QRS 动态喷泉码**扫码同步、局域网免管理员 HTTP 临时分享。
  - 默认采用 **Sage Slate（鼠尾草青）** 主题（配套 Google Stitch 风格定制应用图标），支持零重启热切至瑞士国际红、巴塞尔钴蓝、博朗灰橙、暗夜石板。
- **全协议节点解析与反向分享**
  - 支持导入与导出 `VLESS`（含 Reality / flow / WS / gRPC / HTTPUpgrade）、`Trojan`、`Hysteria2`（含端口跳跃 `mport` 与 `salamander`）、`Hysteria`、`Shadowsocks`（含 SIP002 插件）、`VMess`、`TUIC`、`AnyTLS`、`Naive`、`SOCKS`、`HTTP(S)`、`WireGuard`。
  - 支持单/多节点 **分享链接（URI）/ 二维码扫码 / Base64 订阅 / sing-box JSON / `.txt` 导出**。
- **5 层正交 `RuleIR` 分流流水线（双核同源）**
  - 统一顺序：`S0 系统底盘 → S1 用户主权 → S2 自洽拦截 → S3 精细业务 → S4 地域兜底 → Final`。
  - **防误杀内联白名单**：采用 sing-box 原生 `invert: true` 逻辑取反零重复保护（定位、微信/支付宝/银联/12306、人机验证、YouTube 观看记录、AI/Stripe 风控）。
  - **跨平台深度适配**：
    - Windows：常用国内软件与 BT/网盘进程直连、微软商店/系统更新下载 CDN 直连（避免安装包耗费代理流量）、企业 VPN 旁路。
    - Android：FCM / Play / XTRA 强制 RealIP、内置国内常用 App 绕过 TUN、`services.googleapis.cn` 跨平台护航。
    - iOS：34KB `cn-lite` 防 50MB OOM、Apple Intelligence 归属地、APNs 直连、屏蔽 iCloud 专用代理与 `doh.dns.apple.com` 旁路（保留 `apple-relay.*`）。
    - 通用：国产 AI 与海外 AI 隔离、Copilot/Bing AI、Spotify 归入 `Media`、**STUN 国内外自动分流**（默认关闭全局 STUN 强制直连）、可选 **国内 App HTTPDNS 旁路屏蔽开关**（不伤 `223.5.5.5` / `119.29.29.29` 等常规 DNS）。
  - **外置热加载词典**：支持导出 `rules-catalog.json` 并置于程序同目录，免重编热加载域名/进程/包名。

---

## 项目目录结构（v6.0.0）

```text
src/
├── Core/        # Options, Profiles (settings.json), RuleIR, RuleOverrides, JsonHelper
├── Nodes/       # ParsedNode, NodeParser, NodeHygiene, NodeUriParser, NodeShare
├── Rules/       # RuleCatalog, RulePipeline (+ Overrides), RuleSimulator
├── Compile/     # SingBoxCompiler (+ Dns / Route), GroupBuilder, MihomoCompiler, MihomoProxyConverter, YamlWriter
├── Transfer/    # QrCodeEncoder (ISO 18004 V1-V40), QrsEncoder, LanShareServer
├── UI/
│   ├── Theme/   # UiTheme (+ Templates / Controls)
│   ├── Dialogs/ # AddNodeDialog, NodeShareDialog, QrShareDialog, RuleEditorDialog
│   └── ...      # MainWindow (+ Workflow), NodesTab (+ Actions), BlueprintTab (+ Simulator), RoutingTab, NetworkTab, OutputTab
├── Tests/       # SelfTest (+ V5Suite)
└── app.ico      # Sage Slate 多分辨率应用图标 (16–256px)
```

---

## 从源码编译与自检

仅需 Windows 自带的 `.NET Framework 4.0`（`csc.exe`），无需安装 Visual Studio、.NET SDK 或任何 NuGet 包：

```powershell
# 编译（不递增版本号）
powershell -ExecutionPolicy Bypass -File build.ps1 -Bump none

# 运行内置全量自检（含规则不变量、双核编译、协议往返、QRS 与 UI 回归）
.\SingBoxGenerator-v6.0.0.exe --self-test
```

> 可选：将官方 `sing-box.exe` 放在程序同目录（或在「发行室」指定路径），即可启用真实内核配置校验（`sing-box check`）以及路由模拟器的离线 `.srs` 精确匹配。

---

## 隐私与免责声明

- 本工具为**纯本地离线桌面程序**，仅在你主动点击「刷新订阅 / 同步 .srs / 测速」时发起相应网络请求；节点列表、API 密钥与自定义配置均仅保存在本地 `nodes-saved.json` / `settings.json` / `rule-overrides.json` 中（均已加入 `.gitignore`）。
- 仓库不包含任何真实代理节点、订阅链接或个人配置文件。
- 本项目仅用于合规网络研究、配置工程学习与日常工具自用，请遵守当地法律法规。

---

## License

[MIT License](./LICENSE)
