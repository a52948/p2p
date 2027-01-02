# 东风浩荡 威震寰宇 DF-5C P2P VPN

跨平台加密 P2P 虚拟快速组网项目（Go 服务端 + Cloudflare Workers 无服务器版 + Linux / Windows / 安卓客户端）。

## 核心特性

- **中心节点纯 HTTPS（单端口 443）**：Go 服务端默认监听 `:8080`（HTTP），推荐通过 Nginx / Caddy 反向代理暴露 `443` HTTPS，同时承载 Web 管理后台（`/admin`）、WSS 信令（`/ws/signal`）和 WSS 兜底中继（`/ws/relay`）。
- **支持 Cloudflare Workers + Durable Objects 部署**：`cloudflare-worker/` 提供与 Go 服务端 **100% 协议兼容**的无服务器版，可直接关联 GitHub 分支自动部署。
- **管理后台与节点 Token 完全分离**：
  - 节点 `token` **仅**用于客户端接入（`/ws/signal`、`/ws/relay`、`/api/v1/peers`）。
  - `/admin` 后台使用独立的管理员账号密码登录，**连续输错 5 次锁定该 IP 30 分钟**。
  - Go 服务端将 `token`、`admin_user`、`admin_pass`（明文，`0600` 权限）、自定义网段与固定 IP 持久化到 `networks-state.json`；默认管理员账号密码为 `admin` / `admin123`（请务必修改）。
- **按 Network 自定义 IPv4 网段**：登录 `/admin` → **「网段管理」**，可为每个 `Network` 独立设置 CIDR 网段（`/8`–`/30`，默认 `10.10.0.0/24`）。不同 `Network` 相互隔离，可使用相同或不同网段。
- **公共 STUN 打洞 + AES-256-GCM 混淆**：中心节点无需开放 UDP 端口；数据经 **AES-256-GCM + 随机 12 字节 Nonce + 0~32 字节随机尾部填充** 封装，打洞成功走 `DIRECT` 直连，失败或手动切换时走 `RELAY`（服务端无法解密业务数据）。
- **Windows / 安卓新版界面与端口规则**：
  - 两端**配置区均支持折叠**（已配置过时启动与连接后自动收起），把主要空间留给实时邻居列表；安卓端底部运行日志默认折叠，点击邻居卡片可复制虚拟 IP 或检测端口。
  - **已移除内置默认端口扫描与主动端口上报**：两端只在手动输入端口时检测（支持 `2222, 3306-3308` 写法、历史记忆下拉、`清除` 与 `清空记忆`；仅检测输入框当前显示的内容）。
  - **Windows 端口规则支持全局 / 单邻居专属隔离**：顶部「端口规则」对所有客户端生效；右键邻居添加的专属规则仅对该邻居生效（同端口专属优先）。无论是否检测到在线，均可直接点击拉起对应程序；未指定自定义 SSH 主程序时直接通过 `cmd.exe /k ssh` 连接。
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
│       ├── main.go                  # 客户端（Linux / Windows，支持 P2P/Relay 秒切）
│       ├── tun_linux.go
│       ├── tun_windows.go
│       ├── autostart_linux.go       # Linux systemd 服务安装（df5c-p2p）
│       └── autostart_other.go
├── internal/
│   ├── obfs/obfs.go                 # AES-256-GCM 随机 Nonce/填充混淆层
│   ├── p2pbind/bind.go              # 自定义传输绑定
│   ├── proto/proto.go               # 信令 JSON 与中继二进制帧
│   ├── stun/stun.go                 # RFC 5389 STUN 客户端（国内优先）
│   ├── wgkey/wgkey.go               # X25519 密钥对生成与格式转换
│   └── ws/ws.go                     # 零依赖 RFC 6455 WebSocket 实现
├── mobile/mobile.go                 # gomobile 绑定层（含 3 秒 [PEERLIST] 输出）
├── android/                         # Android 工程（Kotlin + 独立 VpnService + 导弹图标）
├── windows-gui/
│   ├── P2PAgentGUI.cs               # Windows 原生 WinForms 托盘客户端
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
- `p2p-wg-vpn-windows-amd64.zip`（含 `p2p-agent-gui.exe`、`p2p-agent-windows-amd64.exe`、`wintun.dll`）
- `p2p-wg-vpn-android.apk`（安卓客户端）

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

## Cloudflare Workers 部署

详见 [`cloudflare-worker/README.md`](cloudflare-worker/README.md)。
