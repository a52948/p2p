# DF-5C P2P Cloudflare Workers 服务端部署指南

使用 **Cloudflare Workers + Durable Objects** 实现的 DF-5C P2P 无服务器版服务端，与现有 Go 服务端及 Windows / Linux / Android 客户端 **100% 协议兼容**，无需修改客户端代码。

## 配置文件说明（`wrangler.toml`）

- `name = "p2p"`：需与 Cloudflare 控制台里的 Worker 名称保持一致（如名称不同请改成你自己的 Worker 名称）。
- `keep_vars = true`：确保每次通过 GitHub 重新部署时，**不会**覆盖掉控制台里配置的运行时变量。
- `new_sqlite_classes = ["HubDO"]`：兼容 **Cloudflare 免费版** 的 SQLite Durable Object 迁移写法。
- **不要**在公开仓库的 `wrangler.toml` 中写 `[vars]`、密码或 Token，全部放在 Cloudflare 控制台的 **运行时变量和密钥** 中。

## 环境变量说明

在 Worker 页面 → **Settings（设置）** → **Variables and Secrets（运行时变量和密钥）** → **Production（生产）** 中添加（类型推荐全部选 **Secret / 密钥**）：

| 变量名（区分大小写） | 说明 | 未设置时的默认值 |
| --- | --- | --- |
| `NODE_TOKEN` | 客户端组网 Token（仅用于 `/ws/signal`、`/ws/relay`、`/api/v1/peers`） | 空（不校验） |
| `ADMIN_USER` | `/admin` 管理后台管理员账号 | `admin` |
| `ADMIN_PASS` | `/admin` 管理后台管理员密码 | `admin123`（务必修改） |

> 后台登录已与 `NODE_TOKEN` 完全分离；连续输错 **5 次**账号或密码，该 IP 将被锁定 **30 分钟**（状态持久化在 Durable Object 中）。`worker.js` 在校验时会自动去掉首尾空格/换行。

## 方式一：关联 GitHub 仓库/分支部署（推荐，免装 Node.js）

1. 将 `cloudflare-worker/`（含 `worker.js` 和 `wrangler.toml`）提交到你的 GitHub 仓库或独立分支（如 `cf-worker`）。
2. 在 Cloudflare Dashboard → **Workers & Pages** → **Create** → 选择 **Import a repository / 连接到 Git**，选中仓库与目标分支。
3. 将 **Root directory（根目录）** 设为 `cloudflare-worker`，构建部署命令保持默认 `npx wrangler deploy`。
4. 点 **Save and Deploy**，Cloudflare 会自动创建并绑定 `HUB` → `HubDO`（纯网页粘贴编辑器无法新建 Durable Object 类）。
5. 部署完成后，进入 **Settings → Variables and Secrets → Production** 添加 `NODE_TOKEN`、`ADMIN_USER`、`ADMIN_PASS`（均选密钥类型）。

## 方式二：命令行部署

```bash
cd cloudflare-worker
npx wrangler login
npx wrangler deploy

# 通过 Secret 设置参数
npx wrangler secret put NODE_TOKEN
npx wrangler secret put ADMIN_USER
npx wrangler secret put ADMIN_PASS
```

## 验证与排查

1. 浏览器访问 `https://<你的域名>/healthz`，可看到如下诊断字段（**不包含任何密码原文**）：
   ```json
   {
     "status": "ok",
     "has_admin_user": true,
     "has_admin_pass": true,
     "has_node_token": true,
     "admin_user_len": 5,
     "admin_pass_len": 8
   }
   ```
   - 若 `has_admin_user` / `has_admin_pass` 为 `false`，检查是否加在了 `Production` 环境、变量名是否全大写。
   - 若提示「账号或密码错误」，对照 `admin_user_len` / `admin_pass_len` 确认保存密钥时没有多打/少打字符或引号，必要时点铅笔图标重填并在无痕窗口重试。
2. **自定义域名**：建议在 **Settings → Domains & Routes** 绑定自己的域名，避免默认 `*.workers.dev` 在部分网络环境丢包或无法直连。
3. **区域调度**：当前 `worker.js` 使用 `env.HUB.idFromName("global-apac")` 搭配 `{ locationHint: "apac" }`，尽量将信令 Durable Object 落在亚太机房以加快国内局域网打洞信令速度。P2P 打洞成功（`DIRECT`）后，业务数据走设备直连，不经过 Cloudflare。
4. **客户端接入**：将客户端 `server_url` 填写为 Worker 的 HTTPS 地址，`token` 填写 `NODE_TOKEN` 即可直接连接。

> **说明**：Cloudflare Workers / Durable Objects 适合信令协调与中轻量级 WSS Relay 回退；大流量长期走中继时请注意 Workers 的额度与 CPU 时间限制。
