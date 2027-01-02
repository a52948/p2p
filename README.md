# 东风浩荡 威震寰宇 DF-5C P2P VPN

跨平台加密 P2P 虚拟快速组网项目（Go 服务端 + Cloudflare Workers 无服务器版 + Linux / Windows / macOS / 安卓客户端）。

## 核心特性

- **中心节点纯 HTTPS（单端口 443）**：Go 服务端默认监听 `:8080`（HTTP），推荐通过 Nginx / Caddy 反向代理暴露 `443` HTTPS，同时承载 Web 管理后台（`/admin`）、WSS 信令（`/ws/signal`）和 WSS 兜底中继（`/ws/relay`）。
- **支持 Cloudflare Workers + Durable Objects 部署**：`cloudflare-worker/` 提供与 Go 服务端 **100% 协议兼容**的无服务器版，可直接关联 GitHub 分支自动部署。
- **管理后台与节点 Token 完全分离**：
  - 节点 `token` **仅**用于客户端接入（`/ws/signal`、`/ws/relay`、`/api/v1/peers`）。
  - `/admin` 后台使用独立的管理员账号密码登录，**连续输错 5 次锁定该 IP 30 分钟**。
  - Go 服务端将 `token`、`admin_user`、`admin_pass`（明文，`0600` 权限）、自定义网段与固定 IP 持久化到 `networks-state.json`；默认管理员账号密码为 `admin` / `admin123`（请务必修改）。
- **按 Network 自定义 IPv4 网段**：登录 `/admin` → **「网段管理」**，可为每个 `Network` 独立设置 CIDR 网段（`/8`–`/30`，默认 `10.10.0.0/24`）。不同 `Network` 相互隔离，可使用相同或不同网段。
- **公共 STUN 打洞 + AES-256-GCM 混淆**：中心节点无需开放 UDP 端口；数据经 **AES-256-GCM + 随机 12 字节 Nonce + 0~32 字节随机尾部填充** 封装，打洞成功走 `DIRECT` 直连，失败或手动切换时走 `RELAY`（服务端无法解密业务数据）。
- **Windows 同仓库双版本发布（完整版 + 清爽版 `LITE`）**：
  - 使用同一份 `windows-gui/P2PAgentGUI.cs` 通过条件编译（`/define:LITE`）同时编译发布两套 Release 包：
    - **完整版**（`df5c-p2p-windows-*.zip`、`df5c-p2p-windows7-*.zip`）：包含 P2P 打洞/中继、端口检测、应用连接规则、双击默认应用、内置免确认远程桌面与三张实时图表。
    - **清爽版**（`df5c-p2p-windows-lite-*.zip`、`df5c-p2p-windows7-lite-*.zip`）：仅保留 P2P 打洞/中继、端口检测、双击复制 IP 与三张实时图表，隐藏「端口规则」、应用连接菜单与内置远程桌面。
  - **高清图表与 DPI 适配**：启动时调用 `SetProcessDPIAware()` 解决高分屏（125%/150%）模糊问题，图表启用 `ClearTypeGridFit`、`PixelOffsetMode.HighQuality`、渐变面积填充、圆角线帽与环心数值展示。
- **实时监测三卡片（Windows / 安卓双端）**：
  - 后端 `cmd/agent/main.go` 与 `mobile/mobile.go` 每 1 秒输出 `[STATS]` 真实采样数据（覆盖直连 UDP 与中继 WebSocket 收发字节、探针 `seq` 精确 RTT 与在途超时丢包率）。
  - 双端均通过原生矢量绘图（Windows GDI+ / Android `Canvas`）实时展示 **网络速度**（滚动折线图）、**网络质量**（延迟/丢包环形图）、**流量统计**（累计上传/下载环形图）。
- **Windows / 安卓新版界面与端口规则**：
  - 两端**配置区均支持折叠**（已配置过时启动与连接后自动收起），把主要空间留给实时邻居列表；顶部均提供 **「关于」** 弹窗（含项目简介与仓库地址）。
  - Windows / 安卓顶部状态栏均常驻显示本机虚拟 IP（如 `● 运行中 · 10.10.0.2`），**点击状态文字即可一键复制本机 IP**；底部运行日志栏支持 **刷新 (`↻`)、一键复制、清空、折叠/展开 (`▾`/`▴`)**。
  - **邻居双击交互（Windows）**：双击 **IP 列**（虚拟 IP / 公网或直连 IP / 局域网 IP）复制地址；右键邻居可设置 **「设为双击默认规则」**（持久化到 `default-rules.ini`），之后双击其他列直接拉起对应主程序连接（未设置默认规则时回退为端口检测）。
  - **三个端口检测入口分工明确（均自动去重）**：行内蓝色「检测」/回车仅测**当前输入框**；右键邻居「检测 `<节点>` 应用端口」仅测**该邻居专属应用端口**（不含全局）；顶部「检测端口」测**全局规则 + 该邻居专属规则 + 下拉列表全部历史 + 当前输入框**。
  - **添加/管理规则支持选填帐号**：右键菜单中「规则」已统一改名为「应用」；添加或编辑规则时可填帐号（也可留空），双击或点击连接时直接拉起对应主程序，不再弹窗询问帐号。
  - **Windows 端口规则支持全局 / 单邻居专属隔离**：顶部「端口规则」对所有客户端生效；右键邻居添加的专属规则仅对该邻居生效（同端口专属优先）。无论是否检测到在线，均可直接点击拉起对应程序；未指定自定义 SSH 主程序时直接通过 `cmd.exe /k ssh` 连接。
- **内置免确认远程桌面（Windows 被控端，全平台浏览器/独立窗控制）**：
  - 在 Windows 客户端「配置」中勾选 **「允许被控远程桌面（输入密码免同意）」**、设置 **被控密码** 与端口（默认 `5980`），保存并重连即可生效；密码留空时出于安全考虑自动禁用。
  - **仅绑定本机虚拟网卡 IP**（不对公网或物理局域网暴露），启动时自动等待虚拟 IP 就绪重试绑定并添加仅限该虚拟 IP/端口的 Windows 防火墙入站放行规则；采用常量时间密码校验，**连续输错 5 次锁定该 IP 10 分钟**；输入正确密码后直接接管桌面，无需被控端弹窗确认。
  - 控制端可在 Windows 邻居列表右键点击 **「远程桌面（内置免确认）」** 自动以 Edge/Chrome 独立应用窗打开（无则回退默认浏览器），也可在 macOS / Linux / 安卓浏览器直接访问 `http://<对方虚拟IP>:5980/`。
  - 说明：基于用户态 GDI 抓屏与键鼠注入（~12 fps），适用于普通桌面会话；若遇到 Windows UAC 提权弹窗、Ctrl+Alt+Del 或锁屏界面，需系统本身或以系统服务运行才能操作。
- **中继死连接快速自愈**：Windows / Linux / macOS / 安卓客户端的 WSS 中继通道每 **10 秒**发送一次心跳 Ping、**30 秒**无回包自动判定断线并在 **1 秒**后重连，避免 Cloudflare 等边缘节点出现半开连接时长时间卡死（原 90 秒超时）。
- **离线邻居与旧密钥自动清理**：Go 客户端（`cmd/agent/main.go`、`mobile/mobile.go`）在 `syncPeers()` 中自动移除已下线节点，并在对端重连更换密钥时先移除旧公钥，避免残留节点反复触发 `invalid mac1` 握手报错；Cloudflare Workers 版记录信令 `lastSeen` 并在 90 秒无心跳时自动清理残留连接。
- **开机自启与节点名冲突保护**：
  - Windows GUI 支持托盘常驻与勾选「开机自启」（`--autostart`）。
  - Linux 服务端/客户端交互式启动时支持安装 systemd 自启服务（服务端 `df5c-p2ps`，客户端 `df5c-p2p`），也支持 `-no-prompt` 跳过。
  - 若同一 `Network` 内出现不同节点使用相同 `Node ID`，服务端会自动下发新随机 ID（如 `win-xxxxxx` / `node-xxxxxx`）避免踢掉在线节点。

## 目录结构

```text
p2p-wg-https/
├── go.mod
├── .github/workflows/build-apk.yml  # GitHub Actions 自动编译全端并发布 Release
├── cloudflare-worker/               # Cloudflare Workers + Durable Objects 服务端
│   ├── worker.js                    # 无服务器版主程序（含 /admin 与亚太 DO 调度）
│   ├── wrangler.toml                # 免费版兼容配置（keep_vars = true, new_sqlite_classes）
│   └── README.md                    # CF 部署与环境变量说明
├── cmd/
│   ├── server/
│   │   ├── main.go                  # Go 中心节点（含账号密码分离鉴权与防爆破）
│   │   ├── admin.html               # 内嵌单文件 Web 管理后台
│   │   ├── autostart_linux.go       # Linux systemd 服务安装（df5c-p2ps）
│   │   └── autostart_other.go
│   └── agent/
│       ├── main.go                  # 客户端（Linux / Windows，含实时 [STATS] 采样与离线清理）
│       ├── tun_linux.go
│       ├── tun_windows.go
│       ├── tun_darwin.go                # macOS utun 虚拟网卡与路由配置
│       ├── rdp_windows.go               # 内置免确认远程桌面服务（仅绑定虚拟 IP）
│       ├── rdp_other.go                 # 非 Windows 平台占位实现
│       ├── autostart_linux.go       # Linux systemd 服务安装（df5c-p2p）
│       └── autostart_other.go
├── internal/
│   ├── obfs/obfs.go                 # AES-256-GCM 随机 Nonce/填充混淆层
│   ├── p2pbind/bind.go              # 自定义传输绑定
│   ├── proto/proto.go               # 信令 JSON 与中继二进制帧
│   ├── stun/stun.go                 # RFC 5389 STUN 客户端（国内优先）
│   ├── wgkey/wgkey.go               # X25519 密钥对生成与格式转换
│   └── ws/ws.go                     # 零依赖 RFC 6455 WebSocket 实现
├── mobile/mobile.go                 # gomobile 绑定层（含 3s [PEERLIST] 与 1s [STATS] 输出）
├── android/                         # Android 工程（Kotlin + 独立 VpnService + 原生三卡片）
│   └── app/src/main/java/com/p2pwg/app/StatsCardView.kt
├── windows-gui/
│   ├── P2PAgentGUI.cs               # Windows 原生 WinForms 托盘客户端（自动识别 64/32 位内核）
│   └── app.ico                      # 多尺寸导弹图标
└── configs/
    ├── server.example.json
    ├── agent-a.example.json
    └── agent-b.example.json
```

## GitHub Actions 自动编译发布

推送到 `main` 分支后，Actions 会自动编译并发布到 **Releases**：
- `p2p-server-linux-amd64` / `p2p-server-linux-arm64`（服务端）
- `p2p-agent-linux-amd64` / `p2p-agent-linux-arm64`（Linux 客户端）
- `p2p-agent-darwin-amd64` / `p2p-agent-darwin-arm64`（macOS 命令行客户端，分别对应 Intel / Apple Silicon）
- `df5c-p2p-windows-amd64.zip` / `df5c-p2p-windows-x86.zip`（Windows 10/11 64 位 / 32 位版）
- `df5c-p2p-windows7-amd64.zip` / `df5c-p2p-windows7-x86.zip`（Windows 7 SP1 64 位 / 32 位兼容版：Go 1.20 编译内核 + `p2p-agent-gui.exe` + 对应位数 `wintun.dll`）
- `df5c-p2p-android.apk`（安卓客户端）

## Go 服务端运行与 Nginx 反代

```bash
./p2p-server-linux-amd64 \
  -addr :8080 \
  -token "你的节点Token" \
  -admin-user "admin" \
  -admin-pass "你的后台强密码"
```

- 参数优先级：命令行或 `-config` JSON 传入的值会覆盖并持久化到 `networks-state.json`；未传时自动沿用 `networks-state.json` 中保存的值。
- 也可以直接编辑 `networks-state.json` 修改 `token`、`admin_user`、`admin_pass`（明文）或各网段后重启服务。

Nginx HTTPS 反代参考：

```nginx
server {
    listen 443 ssl http2;
    server_name vpn.example.com;

    ssl_certificate     /path/to/fullchain.pem;
    ssl_certificate_key /path/to/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_read_timeout 120s;
        proxy_send_timeout 120s;
    }
}
```

访问 `https://vpn.example.com/admin`，使用 `admin_user` / `admin_pass` 登录管理后台。



## Windows 7 SP1 兼容版使用说明

主线版内核使用 Go 1.26 编译，仅支持 Windows 10 / 11（及 Win8/8.1）。**Windows 7 SP1 请按系统位数下载 Release 中的 `df5c-p2p-windows7-amd64.zip`（64 位）或 `df5c-p2p-windows7-x86.zip`（32 位）**（独立使用 Go 1.20 编译内核）。

使用前请**按顺序**安装以下微软官方前置补丁与运行库（缺一不可，安装补丁后建议重启一次电脑）：

1. **KB4490628（服务堆栈更新 SSU — 补丁安装器前置升级）**
   - 64 位（约 9.1 MB）：[KB4490628 (x64)](https://www.catalog.update.microsoft.com/Search.aspx?q=KB4490628+x64)
   - 32 位（约 4.0 MB）：[KB4490628 (x86)](https://www.catalog.update.microsoft.com/Search.aspx?q=KB4490628%20x86)
2. **KB4474419（SHA-2 代码签名支持 — 加载 `wintun.dll` 驱动必需）**
   - 64 位（约 53.3 MB）：[KB4474419 (x64)](https://www.catalog.update.microsoft.com/Search.aspx?q=kb4474419+x64)
   - 32 位（约 34.3 MB）：[KB4474419 (x86)](https://www.catalog.update.microsoft.com/Search.aspx?q=KB4474419+x86)
3. **.NET Framework 4.8（支持 Win7 SP1，界面运行库）** — 打开 `p2p-agent-gui.exe` 必需
   - [Microsoft .NET Framework 4.8 官方下载页（含离线安装包，通用 x64/x86）](https://dotnet.microsoft.com/en-us/download/dotnet-framework/net48)

> 提示：Win7 系统未内置 `ssh.exe`，如需连接 SSH，请在「端口规则」或右键「自定义连接 / 添加专属应用」中指定 PuTTY / Xshell 等 SSH 客户端主程序。

## macOS 命令行客户端快速运行

```bash
chmod +x p2p-agent-darwin-arm64   # Intel 芯片请换成 amd64
xattr -d com.apple.quarantine p2p-agent-darwin-arm64 2>/dev/null || true
sudo ./p2p-agent-darwin-arm64 -config agent.json
```

macOS 会自动创建 `utunX` 虚拟网卡并配置虚拟网段路由（无需付费开发者签名）。

## Cloudflare Workers 部署

详见 [`cloudflare-worker/README.md`](cloudflare-worker/README.md)。
