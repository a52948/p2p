# DF-5C P2P Cloudflare Workers 服务端部署指南

使用 **Cloudflare Workers + Durable Objects** 实现的 DF-5C P2P 无服务器版服务端，与现有 Go 服务端及 Windows / Linux / Android 客户端 **100% 协议兼容**，无需修改客户端代码。

## 环境变量说明

在 Cloudflare 控制台（Worker -> **Settings** -> **Variables and Secrets**）或 `wrangler` 命令中配置：

| 变量名 | 说明 | 默认值（未设置时） |
| --- | --- | --- |
| `NODE_TOKEN` | 客户端组网 Token（仅用于 `/ws/signal`、`/ws/relay`、`/api/v1/peers`） | 空（不校验） |
| `ADMIN_USER` | `/admin` 管理后台管理员账号 | `admin` |
| `ADMIN_PASS` | `/admin` 管理后台管理员密码 | `admin123`（请务必修改） |

> 后台登录已与 `NODE_TOKEN` 完全分离；连续输错 **5 次**账号或密码，该 IP 将被锁定 **30 分钟**（状态持久化在 Durable Object 中）。

## 方式一：命令行部署（推荐）

```bash
cd cloudflare-worker
npx wrangler deploy

# 通过 Secret / 环境变量设置敏感参数
npx wrangler secret put NODE_TOKEN
npx wrangler secret put ADMIN_PASS
```

如需指定自定义管理员账号，可在 `wrangler.toml` 的 `[vars]` 中修改 `ADMIN_USER = "你的账号"` 后重新执行 `npx wrangler deploy`。

## 方式二：Cloudflare 网页控制台部署

1. 登录 Cloudflare Dashboard -> **Workers & Pages** -> **Create** -> 创建一个 Worker。
2. 将 `worker.js` 内容完整粘贴进编辑器并保存部署。
3. 进入 Worker 的 **Settings** -> **Bindings**，添加 Durable Object 绑定：
   - Variable name: `HUB`
   - Class name: `HubDO`（若通过 Wrangler 部署过会自动创建）
4. 在 **Settings** -> **Variables and Secrets** 添加 `NODE_TOKEN`、`ADMIN_USER`、`ADMIN_PASS`。
5. （可选）在 **Settings** -> **Domains & Routes** 绑定自己的域名，即可避免 `*.workers.dev` 在部分网络环境无法直连。

## 客户端接入

部署完成后，将客户端的 `server_url` 填写为 Worker 的 HTTPS 地址（如 `https://df5c-p2p.<你的子域>.workers.dev` 或自定义域名），`token` 填写 `NODE_TOKEN` 即可直接连接。

> **说明**：Cloudflare Workers / Durable Objects 适合信令协调与中轻量级 WSS Relay 回退；大流量持续走中继时请注意 Workers 请求/CPU 与连接时长限制。
