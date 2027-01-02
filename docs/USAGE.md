# DF-5C P2P 详细使用说明

## 一、核心机制与组网特性

- **中心节点纯 HTTPS（单端口 443）**：Go 服务端默认监听 `:8080`（HTTP），推荐通过 Nginx / Caddy 反代暴露 `443` HTTPS，同时承载 Web 管理后台（`/admin`）、WSS 信令（`/ws/signal`）和 WSS 兜底中继（`/ws/relay`）。
- **管理后台与节点 Token 完全分离**：
  - 节点 `token` **仅**用于客户端接入（`/ws/signal`、`/ws/relay`、`/api/v1/peers`）。
  - `/admin` 后台使用独立管理员账号密码登录，**连续输错 5 次锁定该 IP 30 分钟**。
  - 服务端将 `token`、`admin_user`、`admin_pass`（明文，`0600` 权限）、自定义网段与固定 IP 持久化到 `networks-state.json`；默认管理员账号密码为 `admin` / `admin123`（请务必修改）。
- **按 Network 自定义 IPv4 网段**：登录 `/admin` → **「网段管理」**，可为每个 `Network` 独立设置 CIDR（`/8`–`/30`，默认 `10.10.0.0/24`）。
- **公共 STUN 打洞 + AES-256-GCM 混淆**：中心节点无需开放 UDP 端口；数据经 AES-256-GCM + 随机 12 字节 Nonce + 0~32 字节随机填充封装。
- **中继死连接快速自愈**：各端 WSS 中继每 **10 秒**发送一次心跳 Ping、**30 秒**无回包判定断线并在 **1 秒**后重连，避免 Cloudflare 等边缘节点半开连接长时间卡死。
- **离线邻居与旧密钥自动清理**：`syncPeers()` 自动移除已下线节点，并在对端重连更换密钥时先移除旧公钥，避免残留节点反复触发 `invalid mac1` 握手报错。
- **节点名冲突保护**：同一 `Network` 内不同节点使用相同 `Node ID` 时，服务端会自动下发新随机 ID（如 `win-xxxxxx` / `node-xxxxxx`）避免踢掉在线节点。

## 快速体验：公共测试节点

如需先体验组网与远程桌面，无需自建服务端，可直接使用公共测试中心节点（仅用于测试学习）。

> **提示**：该测试节点部署在 Cloudflare 上，打洞与中继速度可能偏慢；如需更快、更稳定的体验，建议自行准备 VPS 或拥有公网 IP 的机器部署服务端。

| 参数 | 值 | 说明 |
| :--- | :--- | :--- |
| 中心节点 URL | `https://p2p.ne.ac.cn` | 公共测试服务端 |
| 认证 Token | `123456` | **必填项**，与服务端保持一致 |
| Network ID | 自定义（如 `my-lan`） | 同组互通设备需填写一致 |
| 本机 Node ID | 自定义（如 `win-01`） | 每台设备保持唯一 |
| 混淆密钥 (`obfs_psk`) | 自定义 | 同组互通设备需填写一致 |

![DF-5C P2P 配置示例](config-example.png)

## 二、Windows 客户端（完整版与清爽版）

同一份 `windows-gui/P2PAgentGUI.cs` 通过条件编译（`/define:LITE`）同时构建两套版本：

- **完整版**：包含 P2P 打洞/中继、端口检测、端口规则、应用连接、双击默认应用、内置免确认远程桌面与三张高清图表。
- **清爽版（`LITE`）**：仅保留 P2P 打洞/中继、端口检测、双击复制 IP、高清图表、日志一键复制与关于弹窗；隐藏「端口规则」、应用连接菜单与远程桌面配置。

### 通用界面操作
- **本机虚拟 IP 常驻显示**：顶部右上角显示 `● 运行中 · 10.10.0.x`，**点击即可一键复制本机虚拟 IP**。
- **日志栏**：底部运行日志标题栏支持 **刷新 (`↻`)、一键复制、清空、折叠/展开 (`▾`/`▴`)**。
- **高清图表与 DPI 适配**：启动时调用 `SetProcessDPIAware()` 适配高分屏（125%/150%），图表启用 `ClearTypeGridFit`、渐变面积填充、圆角线帽与环心数值展示。
- **开机自启与托盘**：支持关闭窗口缩小到托盘，勾选「开机自启」（`--autostart`）。

### 端口检测三种入口（自动去重）
1. 行内蓝色 **「检测」** / 回车：仅检测**当前输入框**。
2. 右键邻居 **「检测 `<节点>` 应用端口」**：仅检测**该邻居专属应用端口**（不含全局）。
3. 顶部 **「检测端口」**：检测**全局规则 + 该邻居专属规则 + 下拉历史 + 当前输入框**。

### 完整版应用连接与双击规则
- 双击 **IP 列**（虚拟 IP / 公网或直连 IP / 局域网 IP）复制地址；右键邻居可设置 **「设为双击默认应用」**（持久化到 `default-rules.ini`），之后双击其他列直接拉起对应主程序（未设置时回退为端口检测）。
- 添加/编辑规则时支持选填帐号（可留空），已移除繁琐的「参数模板」栏；SSH 客户端按程序名自动适配 **MobaXterm / PuTTY / Xshell / SecureCRT / OpenSSH** 参数，未指定自定义主程序时直接调用 `cmd.exe /k ssh`。邻居右键的 **`SSH 终端连接`** 仅在检测到 `22` 端口或为该邻居单独添加了 `SSH` 规则时显示。
- 端口规则支持全局 / 单邻居专属隔离（同端口专属优先）。

## 三、内置免确认远程桌面（Windows / Linux X11 被控 + 全平台控制）

1. **开启被控（仅 Windows 完整版）**：在「配置」中填写 **被控密码** 与端口（默认 `5980`），勾选 **「允许被控远程桌面（输入密码免同意）」** 后会自动保存配置；若当前正在连接且密码非空，会自动断开并重连使设置立即生效（密码留空时自动禁用）。监听成功后，状态栏（位于操作栏正下方，独立一行不遮挡按钮）会显示 **`● 运行中 · <虚拟IP> · 公网 <公网IP> · 允许被控`**（探测到 STUN 公网地址后自动显示；有远程连接正在操控时会变为橙色 **`正在被控(N)`**，断开后自动恢复为 **`允许被控`**），邻居列表在局域网直连时也会同时保留对端公网 IP:端口，系统托盘悬停也会同步提示。
2. **安全机制**：
   - **仅绑定本机虚拟网卡 IP**，不对公网或物理局域网暴露。
   - 启动时自动等待虚拟 IP 就绪并重试绑定（最多 15 次），同时自动添加仅限 `localip=<虚拟IP>` 和 `localport=<端口>` 的 Windows 防火墙入站放行规则。
   - 常量时间密码校验，**连续输错 5 次锁定当前 IP 10 分钟**；密码正确后直接接管，被控端不弹窗无需确认。
3. **控制端连接方式**：
   - **Linux 引导式选择与自动检测**：首次交互式安装时会自动检测是否有图形桌面并提示手动选择 **`1) 桌面模式`** 或 **`2) 无桌面模式（Web Terminal）`**（写入 `agent.json` 的 `remote_desktop_mode`：`"desktop"` / `"terminal"``，留空为自动检测）：
     - **检测到 X11 桌面**：自动选用 `ffmpeg` / `import`（ImageMagick）/ `scrot` 抓屏与 `xdotool` 键鼠注入，仅绑定虚拟 IP `:5980`（未装 `xdotool` 时仅可观看画面；Wayland 桌面需切回 X11 或走 VNC/SSH）。
     - **未检测到桌面（纯命令行服务器）**：自动切换为 **Web 终端模式**，仍仅绑定虚拟 IP `:5980` 并沿用同一个被控密码登录，浏览器打开后可直接执行命令（优先使用 `python3`/`script` PTY，否则回退基础管道）并通过右上角 **`↑ 上传文件`** 传输文件。
     - **有桌面但缺少抓屏工具**：不降级为 Web 终端，日志会提示安装 `ffmpeg`、`imagemagick` 或 `scrot`。
   - **Windows**：右键邻居可直接选择 **「远程桌面（内置免确认）」**（画面控制，优先 Edge/Chrome 独立窗打开）或 **「SSH 终端连接（22）」**（命令行控制）。
   - **安卓 App**：点击邻居节点弹出菜单，选择 **「远程桌面（免确认）」** 一键打开浏览器。
   - **其他平台浏览器**：访问 `http://<对方虚拟IP>:5980/`。
   - **文件上传（全平台通用）**：Windows、Linux X11 桌面、Linux Web Terminal 与 macOS 被控网页均支持点击右上角 **`↑`** 或**直接把文件拖入浏览器窗口**上传（单/多文件进度条，大于 `3500 MiB` 自动 FAT32 分卷）；默认保存到 `~/Downloads`（`systemd` 下为 `/root/Downloads`），不可写时自动回退 `/tmp/df5c-downloads`。
4. **手机触控与限制**：
   - 内嵌网页已适配手机触控：**单点=左键、滑动=按住拖拽、长按（550ms）=右键**，右上角 **`⌨` 按钮**可唤起软键盘输入字符。
   - 基于用户态 GDI 抓屏与键鼠注入（自动 DPI 适配、最大 `1280px` 宽压缩、~4 fps 适配中继链路），适用于普通桌面会话；UAC 提权弹窗、锁屏及 `Ctrl+Alt+Del` 界面无法直接接管。

## 四、Go 服务端运行与 Nginx 反代

```bash
./p2p-server-linux-amd64 \
  -addr :8080 \
  -token "你的节点Token" \
  -admin-user "admin" \
  -admin-pass "你的后台强密码"
```

- 命令行或 `-config` JSON 传入的参数会覆盖并持久化到 `networks-state.json`；未传时沿用已保存的值。
- 也可直接编辑 `networks-state.json` 后重启服务。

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

Linux 客户端直接执行 `sudo ./p2p-agent-linux-amd64`（无需事先手写 `agent.json`）会进入**引导式安装向导**：
1. 依次提示输入中心节点 URL、`Network ID`、`Node ID`、`Token`、`obfs_psk`、连接模式及 TLS 校验选项。
2. 自动检测是否有图形桌面并提示手动选择 **`1) 桌面模式`**（X11 图形控制，不降级）或 **`2) 无桌面模式`**（Web Terminal 网页终端，支持黑框直接输入、闪烁光标、`Ctrl+V` 粘贴），并设置被控密码与端口（默认 `5980`）。
3. 自动保存为 `agent.json`（权限 `0600`），随后询问**是否安装为 systemd 系统服务并加入开机自启**（`df5c-p2p.service`）。

Linux 服务端交互式启动同样支持安装 `df5c-p2ps` 自启服务；如需脚本化无交互运行，可追加 `-no-prompt`。

### Linux 一键卸载
执行 `sudo ./df5c-p2p-agent-linux-amd64 -u`（或 `-uninstall`），自动停止并移除 `df5c-p2p` 系统服务、删除 `agent.json` 配置与程序本身。


### Docker Compose 一键部署服务端
仓库根目录已提供 `Dockerfile`、`.dockerignore` 与 `docker-compose.yml`（多阶段构建，成品镜像约 10–15 MB，状态持久化在 `./data/networks-state.json`）。

> **说明**：
> - Docker 版仅在容器内运行 **HTTP**（默认映射 `8080:8080` 监听所有网卡，方便局域网直接打开 `/admin` 初始化配置），不在启动参数中配置 TLS 证书。
> - 服务端与客户端原生支持纯 `http://` / `ws://` 正常工作（公网部署且已有反代时，可按需改为 `127.0.0.1:8080:8080` 或用防火墙仅放行反代），隧道业务流量仍受隧道加密与 `obfs_psk`（AES-256-GCM）保护，但 `/admin` 登录密码、节点 `Token` 与信令元信息会明文传输。
> - 对外公网长期使用时，**必须**通过 Nginx / Caddy / 1Panel / 宝塔等反向代理终止为 **HTTPS/WSS** 后再开放访问。

```bash
# 1. 直接构建并后台启动（无需预先配置账号密码或 Token）
docker compose up -d --build
# 2. 查看日志
docker compose logs -f
```

启动后访问管理后台 **`/admin`**，使用默认账号密码 **`admin` / `admin123`** 登录，进入 **「安全设置」** 标签页修改管理员用户名/密码，并按需勾选开启节点 **Token 认证**（支持一键随机生成，自动持久化到 `./data/networks-state.json`）。


### Docker 命令行构建、运行与打包离线镜像
如果不使用 `docker compose`，也可以直接用 `docker` 命令构建和运行：

```bash
# 1. 在项目根目录构建镜像（注意末尾的点）
docker build -t df5c-p2p-server:latest .

# 2. 创建数据目录并后台启动（默认监听所有网卡 8080，方便局域网打开 /admin 配置）
mkdir -p ./data
docker run -d --name df5c-p2p-server --restart unless-stopped \
  -p 8080:8080 -v "$(pwd)/data:/data" df5c-p2p-server:latest

# 3. 查看日志 / 停止并删除容器
docker logs -f df5c-p2p-server
docker rm -f df5c-p2p-server
```

如需把镜像打包成离线文件迁移到另一台服务器：
```bash
# 打包导出
docker save -o df5c-p2p-server.tar df5c-p2p-server:latest
# 或压缩体积更小
docker save df5c-p2p-server:latest | gzip > df5c-p2p-server.tar.gz

# 目标服务器导入（然后按上面的 docker run 启动即可）
docker load -i df5c-p2p-server.tar
# 或 gzip 包
gunzip -c df5c-p2p-server.tar.gz | docker load
```

## 五、macOS 命令行客户端

```bash
chmod +x p2p-agent-darwin-arm64   # Intel 芯片请换成 amd64
xattr -d com.apple.quarantine p2p-agent-darwin-arm64 2>/dev/null || true
sudo ./p2p-agent-darwin-arm64 -config agent.json
```

macOS 会自动创建 `utunX` 虚拟网卡并配置虚拟网段路由（无需付费开发者签名）。

## 六、常见问题排查

- **日志反复出现 `Received packet with invalid mac1`**：通常是两端版本不一致，旧版客户端未清理对端重连更换密钥后的旧公钥。将旧端断开重连一次即可临时消除，更新至新版后永久避免。
- **远程桌面浏览器打开失败**：先确认控制端 `ping <对方虚拟IP>` 能通，再检查被控端日志是否打印 `[RDP] built-in remote desktop listening on http://<虚拟IP>:5980 (virtual IP only)`。
- **远程桌面登录后黑屏**：请确保被控端已更新至修复 Win32 GDI `GetDIBits` 顺序与 `CAPTUREBLT` 后的版本；若仍异常，查看被控端 `[RDP]` 日志中的具体报错信息。
- **Windows 7 SP1 无法启动或无法加载 `wintun.dll`**：请按 [`docs/WIN7.md`](WIN7.md) 安装前置补丁与 .NET Framework 4.8。
