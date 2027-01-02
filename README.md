# 东风浩荡 威震寰宇 DF-5C P2P VPN

跨平台加密 P2P 虚拟快速组网项目（Go 服务端 / Cloudflare Workers 无服务器版 + Windows / Linux / macOS / 安卓客户端）。

## 界面预览

### 完整版（DF-5C P2P）
![DF-5C P2P 完整版预览](docs/preview-full.jpg)

### 清爽版（DF-5C P2P 清爽版）
![DF-5C P2P 清爽版预览](docs/preview-lite.jpg)

## 核心特性

- **单端口 HTTPS/WSS 组网**：服务端无需开放 UDP，支持 Go 自建、**Docker Compose** 与 Cloudflare Workers 无服务器部署，内置 `/admin` 后台并独立鉴权。
- **P2P 打洞 + 中继兜底**：公共 STUN 打洞直连，AES-256-GCM 随机 Nonce/填充混淆；中继死连接 30 秒自动自愈，对端重连自动清理旧密钥。
- **高清实时三卡片 + 本机 IP 常驻**：Windows / 安卓均支持网络速度、网络质量、流量统计实时图表，顶部状态栏显示并可点击复制本机虚拟 IP。
- **Windows 同仓库双版本**：
  - **完整版**：打洞/中继、端口检测、端口规则、应用连接、双击默认应用、内置免确认远程桌面。
  - **清爽版（`LITE`）**：仅保留打洞/中继、端口检测、双击复制 IP、高清图表与日志一键复制。
- **内置免确认远程桌面 / Web 终端（Windows / Linux / macOS）**：被控端仅绑定虚拟 IP `:5980`（密码校验+防爆破）；Linux 安装时可手动选择 **桌面模式** 或 **无桌面模式（Web Terminal）**；所有远程网页均支持**直接拖拽文件上传**（含进度与 FAT32 大文件自动分卷）；Windows 右键邻居仅在检测到 `22` 端口或配过专属 SSH 规则时显示 **SSH 终端连接**。

## 公共测试节点（欢迎测试学习）

- **中心节点 URL**：`https://p2p.ne.ac.cn`
- **认证 Token**：`123456`（**必填**，需与测试节点一致）
- **其他参数均可自定义**：同组互通的设备请保持相同的 `Network ID` 与混淆密钥（`obfs_psk`），`Node ID` 每台设备唯一即可。
- **提醒**：公共测试节点部署在 Cloudflare 上，国内网络打洞及中继可能偏慢，仅用于功能体验与学习测试，请勿用于敏感生产业务；追求更低延迟与稳定性，建议自行准备 VPS 或带公网 IP 的机器部署服务端。

![DF-5C P2P 配置示例](docs/config-example.png)

## 发布包一览（Releases）

推送 `main` 分支后由 GitHub Actions 自动编译发布：

| 平台 | 文件 | 说明 |
| :--- | :--- | :--- |
| Windows 10/11 完整版 | `df5c-p2p-windows-amd64.zip` / `df5c-p2p-windows-x86.zip` | 64 位 / 32 位全功能版 |
| Windows 10/11 清爽版 | `df5c-p2p-windows-lite-amd64.zip` / `df5c-p2p-windows-lite-x86.zip` | 64 位 / 32 位精简版 |
| Windows 7 SP1 完整版 | `df5c-p2p-windows7-amd64.zip` / `df5c-p2p-windows7-x86.zip` | Go 1.20 内核（需前置补丁） |
| Windows 7 SP1 清爽版 | `df5c-p2p-windows7-lite-amd64.zip` / `df5c-p2p-windows7-lite-x86.zip` | Go 1.20 内核（需前置补丁） |
| 安卓客户端 | `df5c-p2p-android.apk` | 控制端 + 实时三卡片 |
| Linux 服务端 / 客户端 | `p2p-server-linux-*` / `p2p-agent-linux-*` | `amd64` / `arm64`（支持 `-u` 一键卸载） |
| macOS 命令行客户端 | `p2p-agent-darwin-arm64` / `p2p-agent-darwin-amd64` | Apple Silicon / Intel |

## 使用说明文档

详细部署、配置、功能用法与排查步骤请查看 **`docs/`** 目录：

- **[详细使用说明 (`docs/USAGE.md`)](docs/USAGE.md)**：服务端与 Nginx 部署、双版本说明、内置远程桌面与手机触控操作、端口检测与应用规则、macOS / Linux 运行及常见问题排查。
- **[Windows 7 SP1 补丁说明 (`docs/WIN7.md`)](docs/WIN7.md)**：Win7 64/32 位必装微软官方补丁（KB4490628、KB4474419）及 .NET Framework 4.8 下载链接。
- **[Cloudflare Workers 部署 (`cloudflare-worker/README.md`)](cloudflare-worker/README.md)**：无服务器版部署与环境变量说明。

## 精简目录结构

```text
p2p-wg-https/
├── .github/workflows/build-apk.yml  # 全端与双版本自动编译发布
├── cmd/
│   ├── server/                      # Go 中心节点与 /admin 后台
│   └── agent/                       # 客户端（TUN、远程桌面、自启）
├── internal/                        # 加密混淆、协议、STUN、WebSocket
├── windows-gui/                     # Windows WinForms 客户端（完整版 / 清爽版）
├── mobile/ & android/               # 安卓绑定层与工程
├── cloudflare-worker/               # Cloudflare Workers 无服务器服务端
├── configs/                         # 配置示例文件
└── docs/                            # 使用说明、Win7 补丁文档与预览图
```
