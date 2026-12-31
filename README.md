# p2p-wg-https

兼容**官方原生 WireGuard 客户端**的 P2P 伴生代理（Sidecar）项目，包含：
- **中心节点（`cmd/server`）**：纯 HTTPS/WSS 单端口 443，承载 REST、信令（`/ws/signal`）与中继兜底（`/ws/relay`），零外部 Go 依赖。
- **桌面/路由器客户端（`cmd/agent`）**：公共 STUN 探测 + UDP 打洞 + AES-256-GCM 随机 Nonce/填充混淆 + WSS 中继回落 + 本地 WireGuard 回环桥接。
- **安卓客户端（`android/` + `mobile/`）**：通过 `gomobile` 将 Go 核心编成 `.aar`，由 Kotlin 前台服务拉起并实时显示连接日志；配合 GitHub Actions 可在云端一键自动构建 APK。

## 目录结构

```text
p2p-wg-https/
├── go.mod
├── .github/workflows/build-apk.yml  # GitHub Actions 自动编译服务端/客户端/安卓 APK
├── cmd/
│   ├── server/main.go               # 中心节点（HTTPS/WSS 信令 + 中继）
│   └── agent/main.go                # 桌面/Linux/路由器 Sidecar
├── internal/
│   ├── obfs/obfs.go                 # AES-256-GCM 随机 Nonce/填充混淆层
│   ├── proto/proto.go               # 信令 JSON 与中继二进制帧
│   ├── stun/stun.go                 # RFC 5389 STUN 客户端（共享 UDP Socket）
│   └── ws/ws.go                     # 零依赖 RFC 6455 WebSocket 实现
├── mobile/
│   └── mobile.go                    # gomobile 绑定层（输出 p2pwg.aar）
├── android/                         # Android Studio / Gradle 工程（Kotlin）
│   └── app/src/main/
│       ├── AndroidManifest.xml
│       ├── java/com/p2pwg/app/
│       │   ├── MainActivity.kt
│       │   └── P2PForegroundService.kt
│       └── res/layout/activity_main.xml
└── configs/                         # 服务端 / 客户端 / WireGuard 示例配置
```

## 一键云端构建 APK（推荐，无需本地装 Android Studio）

1. 在 GitHub 新建一个仓库，将本压缩包解压后的**全部文件**（含隐藏目录 `.github/`）推送到 `main` 分支。
2. 打开仓库的 **Actions** 页面，等待 `Build Server, Agents & Android APK` 运行完成。
3. 在 Artifacts 里直接下载：
   - `p2p-wg-https-binaries`（Linux/Windows/ARM64 服务端与客户端二进制）
   - `p2p-wg-https-android-apk`（可直接安装的 `app-debug.apk`）

## 安卓端使用步骤

1. 安装 `app-debug.apk`，打开 **P2P WG Agent**，填入中心节点 HTTPS URL、`network`、`node_id`、`token`、`obfs_psk`、`peer_id`、本地代理端口（默认 `40001`）和 WG 监听端口（默认 `51820`），点击 **启动代理**。
2. 在系统电池设置中将 **P2P WG Agent** 设为「无限制/不优化后台」。
3. 打开**官方 WireGuard App**：
   - 将对应 Peer 的 `Endpoint` 设为 `127.0.0.1:40001`。
   - **重要**：在隧道编辑页的「**排除的应用 / Excluded Apps**」中勾选 **P2P WG Agent**，防止代理发出的 HTTPS/STUN/P2P 流量再次进入 VPN 隧道形成死循环。
4. 启用 WireGuard 隧道即可互通。

## 服务端与桌面端编译

需要 Go 1.22+：

```bash
GOOS=linux GOARCH=amd64 go build -o dist/p2p-server ./cmd/server
GOOS=linux GOARCH=amd64 go build -o dist/p2p-agent-linux ./cmd/agent
GOOS=windows GOARCH=amd64 go build -o dist/p2p-agent.exe ./cmd/agent
```

服务端可直接启用内置 TLS：

```bash
./p2p-server -addr :443 -cert /path/to/fullchain.pem -key /path/to/privkey.pem -token "你的认证Token"
```

或挂在 Nginx / Caddy 后面：

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header Host $host;
    proxy_read_timeout 120s;
}
```
