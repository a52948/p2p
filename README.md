# p2p-wg-https

基于 Go 的**内嵌 WireGuard** 跨平台 P2P 虚拟组网项目（服务端 + Linux / Windows / 安卓客户端）。

## 核心特性

- **中心节点纯 HTTPS（单端口 443）**：程序默认监听 `:8080`（HTTP），推荐通过 Nginx / Caddy 反向代理暴露 `443` HTTPS，同时承载 Web 管理后台（`/admin`）、WSS 信令（`/ws/signal`）和 WSS 兜底中继（`/ws/relay`）。
- **零手动配置 WireGuard**：客户端已内嵌 `wireguard-go`，启动时自动生成密钥对，服务端自动分配虚拟 IP 并同步各节点公钥。**无需额外安装官方 WireGuard 客户端**。
- **网页后台按 Network 自定义网段**：登录 `https://你的域名/admin` → **「网段管理」**，可为每个 `Network` 独立设置 IPv4 CIDR 网段（如 `172.20.0.0/24`、`10.88.0.0/16`），配置自动持久化到 `networks-state.json`。
- **公共 STUN 打洞 + 协议特征混淆**：无需在中心节点开放 UDP 端口；客户端复用外部 UDP Socket 通过公共 STUN 探测公网地址并协调打洞。所有数据经 **AES-256-GCM + 随机 12 字节 Nonce + 随机尾部填充（0..32 字节）** 封装，隐藏原生 WireGuard 协议头与固定包长。
- **自动直连 / 中继切换**：打洞成功走混淆 UDP 直连（`DIRECT`）；双对称 NAT 或封禁 UDP 时自动回落至中心节点 `wss://.../ws/relay`（`RELAY`），服务端无法解密业务数据。
- **Windows 系统托盘界面 + 安卓独立 APK**：Windows 端附带原生 WinForms GUI（支持最小化到系统托盘常驻、自动打包 `wintun.dll`）；安卓端为独立 `VpnService` 应用，一键连接。

## 目录结构

```text
p2p-wg-https/
├── go.mod
├── .github/workflows/build-apk.yml  # GitHub Actions 自动编译三端并发布 Release
├── cmd/
│   ├── server/
│   │   ├── main.go                  # 中心节点（默认 :8080 HTTP，含 /admin 与自动 IP 分配）
│   │   └── admin.html               # 内嵌单文件 Web 管理后台
│   └── agent/
│       ├── main.go                  # 内嵌 wireguard-go 客户端（Linux / Windows）
│       ├── tun_linux.go             # Linux TUN 配置
│       └── tun_windows.go           # Windows Wintun 配置（动态 CIDR 掩码）
├── internal/
│   ├── obfs/obfs.go                 # AES-256-GCM 随机 Nonce/填充混淆层
│   ├── p2pbind/bind.go              # 自定义 wireguard-go conn.Bind
│   ├── proto/proto.go               # 信令 JSON 与中继二进制帧
│   ├── stun/stun.go                 # RFC 5389 STUN 客户端（共享 UDP Socket）
│   ├── wgkey/wgkey.go               # X25519 密钥对生成与格式转换
│   └── ws/ws.go                     # 零依赖 RFC 6455 WebSocket 实现
├── mobile/
│   └── mobile.go                    # gomobile 绑定层（内嵌 wireguard-go）
├── android/                         # Android 工程（Kotlin + 独立 VpnService）
├── windows-gui/
│   └── P2PAgentGUI.cs               # Windows 原生 WinForms 托盘客户端
└── configs/
    ├── server.example.json
    ├── agent-a.example.json
    └── agent-b.example.json
```

## 上传到 GitHub 自动编译并发布 Release

解压本压缩包后，在 `p2p-wg-https` 目录执行：

```bash
git init -b main
git add .
git commit -m "Clean upload: embedded WireGuard, Windows GUI, custom subnets, auto-release"
git remote add origin https://github.com/a52948/p2p.git
git push -f origin main
```

GitHub Actions 会自动编译全部文件并发布到仓库右侧 **Releases** 页面：
- `p2p-server-linux-amd64`（服务端）
- `p2p-agent-linux-amd64` / `p2p-agent-linux-arm64`（Linux 客户端）
- `p2p-wg-vpn-windows-amd64.zip`（含 `p2p-agent-gui.exe`、`p2p-agent-windows-amd64.exe`、`wintun.dll`）
- `p2p-wg-vpn-android.apk`（安卓独立 VPN 客户端）

## 服务端运行与 Nginx 反代

```bash
./p2p-server-linux-amd64 -addr :8080 -token "你的强随机Token"
```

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
        proxy_read_timeout 120s;
        proxy_send_timeout 120s;
    }
}
```

访问 `https://vpn.example.com/admin` 即可使用 `token` 登录管理后台。
