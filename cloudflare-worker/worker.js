// DF-5C P2P Serverless Server (Cloudflare Workers + Durable Objects)
// Wire-compatible with DF-5C P2P Go server & Windows / Linux / Android clients.
//
// Environment variables:
//   NODE_TOKEN  - Shared token for client nodes (/ws/signal, /ws/relay, /api/v1/peers)
//   ADMIN_USER  - Admin UI username (default: "admin")
//   ADMIN_PASS  - Admin UI password (default: "admin123" - please change!)

const DEFAULT_SUBNET = "10.10.0.0/24";
const DEFAULT_ADMIN_USER = "admin";
const DEFAULT_ADMIN_PASS = "admin123";
const MAX_LOGIN_FAILURES = 5;
const LOGIN_LOCK_MS = 30 * 60 * 1000; // 30 minutes
const ADMIN_SESSION_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours

const ADMIN_HTML = "<!doctype html>\n<html lang=\"zh-CN\">\n<head>\n  <meta charset=\"utf-8\">\n  <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n  <title>DF-5C P2P 管理后台</title>\n  <style>\n    :root {\n      --bg: #0f172a;\n      --card: #1e293b;\n      --border: #334155;\n      --text: #e2e8f0;\n      --muted: #94a3b8;\n      --primary: #3b82f6;\n      --primary-hover: #2563eb;\n      --radius: 10px;\n    }\n    * { box-sizing: border-box; }\n    body {\n      margin: 0;\n      font-family: -apple-system, BlinkMacSystemFont, \"Segoe UI\", Roboto, \"PingFang SC\", \"Microsoft YaHei\", sans-serif;\n      background: var(--bg);\n      color: var(--text);\n      line-height: 1.5;\n    }\n    .wrap { max-width: 1120px; margin: 0 auto; padding: 20px 16px 40px; }\n    header {\n      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;\n      gap: 12px; margin-bottom: 20px;\n    }\n    header h1 { margin: 0; font-size: 20px; }\n    .toolbar { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }\n    button, input {\n      font: inherit; color: var(--text);\n      background: var(--card); border: 1px solid var(--border);\n      border-radius: 8px; padding: 7px 12px;\n    }\n    button { cursor: pointer; background: var(--primary); border-color: var(--primary); font-weight: 500; }\n    button:hover { background: var(--primary-hover); }\n    button:disabled { opacity: 0.6; cursor: not-allowed; }\n    button.ghost { background: transparent; border-color: var(--border); color: var(--text); }\n    button.ghost:hover { background: #334155; }\n    button.danger { background: rgba(239,68,68,0.15); border-color: rgba(239,68,68,0.4); color: #fca5a5; padding: 4px 10px; font-size: 13px; }\n    button.danger:hover { background: rgba(239,68,68,0.3); }\n    button.small { padding: 4px 10px; font-size: 13px; }\n    .card {\n      background: var(--card); border: 1px solid var(--border);\n      border-radius: var(--radius); padding: 16px; margin-bottom: 16px;\n    }\n    .kpis {\n      display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));\n      gap: 12px; margin-bottom: 16px;\n    }\n    .kpi { background: var(--card); border: 1px solid var(--border); border-radius: var(--radius); padding: 14px 16px; }\n    .kpi .label { color: var(--muted); font-size: 13px; }\n    .kpi .val { font-size: 26px; font-weight: 700; margin-top: 4px; }\n    .tabs { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }\n    .tab { background: transparent; border: 1px solid var(--border); color: var(--muted); }\n    .tab.active { background: var(--primary); border-color: var(--primary); color: #fff; }\n    table { width: 100%; border-collapse: collapse; font-size: 14px; }\n    th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid var(--border); }\n    th { color: var(--muted); font-weight: 500; }\n    .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 12px; font-weight: 600; }\n    .badge.ok { background: rgba(34,197,94,0.16); color: #86efac; }\n    .badge.off { background: rgba(148,163,184,0.15); color: #cbd5e1; }\n    .badge.warn { background: rgba(245,158,11,0.18); color: #fcd34d; }\n    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; }\n    .grid-form {\n      display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));\n      gap: 10px; margin-bottom: 12px;\n    }\n    .field label { display: block; font-size: 12px; color: var(--muted); margin-bottom: 4px; }\n    .field input { width: 100%; }\n    pre {\n      background: #0b1220; border: 1px solid var(--border); border-radius: 8px;\n      padding: 12px; overflow-x: auto; margin: 6px 0 12px; font-size: 12.5px;\n    }\n    .login-box { max-width: 380px; margin: 90px auto; }\n    .err { color: #fca5a5; font-size: 13px; margin-top: 8px; min-height: 20px; }\n    .ok-msg { color: #86efac; font-size: 13px; margin-top: 8px; min-height: 20px; }\n    .muted { color: var(--muted); font-size: 13px; }\n    .table-wrap { overflow-x: auto; }\n    .row-between { display: flex; align-items: center; justify-content: space-between; gap: 8px; }\n    .hidden { display: none !important; }\n  </style>\n</head>\n<body>\n  <div id=\"loginView\" class=\"wrap\">\n    <div class=\"card login-box\">\n      <h2 style=\"margin:0 0 6px;\">DF-5C P2P 管理后台</h2>\n      <p class=\"muted\" style=\"margin:0 0 14px;\">请使用管理员账号和密码登录（连续输错 5 次将锁定 30 分钟）。</p>\n      <div class=\"field\" style=\"margin-bottom:10px;\">\n        <label for=\"userInput\">管理员账号</label>\n        <input id=\"userInput\" type=\"text\" autocomplete=\"username\" placeholder=\"默认 admin\">\n      </div>\n      <div class=\"field\">\n        <label for=\"passInput\">管理员密码</label>\n        <input id=\"passInput\" type=\"password\" autocomplete=\"current-password\" placeholder=\"输入管理员密码\">\n      </div>\n      <div style=\"margin-top:14px;\">\n        <button id=\"loginBtn\" style=\"width:100%;\">登录</button>\n      </div>\n      <div id=\"loginErr\" class=\"err\"></div>\n    </div>\n  </div>\n\n  <div id=\"appView\" class=\"wrap hidden\">\n    <header>\n      <div>\n        <h1>DF-5C P2P 管理后台</h1>\n        <div class=\"muted\" id=\"subInfo\">运行状态加载中...</div>\n      </div>\n      <div class=\"toolbar\">\n        <label class=\"muted\" style=\"display:flex;align-items:center;gap:6px;\">\n          <input type=\"checkbox\" id=\"autoRefresh\" checked> 自动刷新(5s)\n        </label>\n        <button class=\"ghost\" id=\"refreshBtn\">刷新</button>\n        <button class=\"ghost\" id=\"logoutBtn\">退出</button>\n      </div>\n    </header>\n\n    <div class=\"kpis\">\n      <div class=\"kpi\"><div class=\"label\">在线节点</div><div class=\"val\" id=\"kpiNodes\">0</div></div>\n      <div class=\"kpi\"><div class=\"label\">活跃网络 (Network)</div><div class=\"val\" id=\"kpiNetworks\">0</div></div>\n      <div class=\"kpi\"><div class=\"label\">WSS Relay 连接</div><div class=\"val\" id=\"kpiRelays\">0</div></div>\n      <div class=\"kpi\"><div class=\"label\">服务端运行时间</div><div class=\"val\" id=\"kpiUptime\" style=\"font-size:20px;margin-top:9px;\">-</div></div>\n    </div>\n\n    <div class=\"tabs\">\n      <button class=\"tab active\" data-tab=\"nodes\">在线节点</button>\n      <button class=\"tab\" data-tab=\"subnets\">网段管理</button>\n      <button class=\"tab\" data-tab=\"gen\">配置生成器</button>\n    </div>\n\n    <div id=\"tabNodes\" class=\"card\">\n      <div class=\"row-between\" style=\"margin-bottom:10px;flex-wrap:wrap;\">\n        <strong>节点列表</strong>\n        <input id=\"filterInput\" placeholder=\"按 Network / Node ID / IP 搜索...\" style=\"min-width:220px;\">\n      </div>\n      <div class=\"table-wrap\">\n        <table>\n          <thead>\n            <tr>\n              <th>Network</th>\n              <th>Node ID</th>\n              <th>虚拟 IP</th>\n              <th>STUN 公网地址</th>\n              <th>信令状态</th>\n              <th>Relay 状态</th>\n              <th>操作</th>\n            </tr>\n          </thead>\n          <tbody id=\"nodesBody\">\n            <tr><td colspan=\"7\" class=\"muted\">暂无在线节点</td></tr>\n          </tbody>\n        </table>\n      </div>\n    </div>\n\n    <div id=\"tabSubnets\" class=\"card hidden\">\n      <strong style=\"display:block;margin-bottom:6px;\">按 Network 自定义 IPv4 网段</strong>\n      <p class=\"muted\" style=\"margin:0 0 12px;\">修改某个网络的网段后，会自动断开该网络当前在线节点，使其重连后获取新网段 IP。未单独配置的 Network 默认使用 <span class=\"mono\">10.10.0.0/24</span>，配置会自动持久化到服务端状态存储。</p>\n      <div class=\"grid-form\" style=\"align-items:end;\">\n        <div class=\"field\"><label>Network ID</label><input id=\"sNetwork\" placeholder=\"例如 my-lan 或 office\"></div>\n        <div class=\"field\"><label>IPv4 CIDR 网段</label><input id=\"sSubnet\" placeholder=\"例如 172.20.0.0/24\"></div>\n        <div><button id=\"saveSubnetBtn\" style=\"width:100%;\">保存网段</button></div>\n      </div>\n      <div id=\"subnetMsg\" class=\"ok-msg\"></div>\n      <div class=\"table-wrap\" style=\"margin-top:8px;\">\n        <table>\n          <thead>\n            <tr>\n              <th>Network</th>\n              <th>分配网段 (CIDR)</th>\n              <th>类型</th>\n              <th>在线节点</th>\n              <th>操作</th>\n            </tr>\n          </thead>\n          <tbody id=\"subnetsBody\">\n            <tr><td colspan=\"5\" class=\"muted\">暂无网络记录</td></tr>\n          </tbody>\n        </table>\n      </div>\n    </div>\n\n    <div id=\"tabGen\" class=\"card hidden\">\n      <strong style=\"display:block;margin-bottom:10px;\">一键生成客户端 agent.json（仅客户端使用，后台账号密码已与节点 Token 分离）</strong>\n      <div class=\"grid-form\">\n        <div class=\"field\"><label>中心节点 HTTPS URL</label><input id=\"gServer\" placeholder=\"https://vpn.example.com\"></div>\n        <div class=\"field\"><label>Network ID</label><input id=\"gNetwork\" value=\"my-lan\"></div>\n        <div class=\"field\"><label>本机 Node ID</label><input id=\"gNode\" value=\"node-a\"></div>\n        <div class=\"field\"><label>节点 Token</label><input id=\"gToken\" placeholder=\"输入服务端配置的节点 Token\"></div>\n        <div class=\"field\"><label>混淆 PSK (obfs_psk)</label><input id=\"gPsk\" value=\"change-me-strong-obfuscation-psk\"></div>\n        <div class=\"field\"><label>虚拟网卡名称 (tun_name)</label><input id=\"gTun\" value=\"df5cp2p0\"></div>\n      </div>\n\n      <div class=\"row-between\">\n        <strong>agent.json</strong>\n        <button class=\"ghost\" onclick=\"copyText('outAgent')\">复制 agent.json</button>\n      </div>\n      <pre id=\"outAgent\" class=\"mono\"></pre>\n    </div>\n  </div>\n\n  <script>\n    const SESSION_KEY = \"df5c_admin_session\";\n    let timer = null;\n    let lastData = null;\n\n    const $ = id => document.getElementById(id);\n    function getSession() { return sessionStorage.getItem(SESSION_KEY) || \"\"; }\n    function setSession(t) { sessionStorage.setItem(SESSION_KEY, t); }\n    function clearSession() { sessionStorage.removeItem(SESSION_KEY); }\n\n    async function api(path, opts = {}) {\n      const headers = Object.assign({ \"Authorization\": \"Bearer \" + getSession() }, opts.headers || {});\n      const res = await fetch(path, Object.assign({}, opts, { headers }));\n      if (res.status === 401) {\n        clearSession();\n        showLogin(\"登录状态已失效，请重新登录。\");\n        throw new Error(\"unauthorized\");\n      }\n      return res;\n    }\n\n    function showLogin(msg = \"\") {\n      if (timer) { clearInterval(timer); timer = null; }\n      $(\"loginView\").classList.remove(\"hidden\");\n      $(\"appView\").classList.add(\"hidden\");\n      $(\"loginErr\").textContent = msg;\n    }\n\n    function showApp() {\n      $(\"loginView\").classList.add(\"hidden\");\n      $(\"appView\").classList.remove(\"hidden\");\n      $(\"gServer\").value = location.origin;\n      renderConfigs();\n      loadStatus();\n      restartTimer();\n    }\n\n    function restartTimer() {\n      if (timer) clearInterval(timer);\n      if ($(\"autoRefresh\").checked) timer = setInterval(loadStatus, 5000);\n    }\n\n    function formatUptime(sec) {\n      const d = Math.floor(sec / 86400);\n      const h = Math.floor((sec % 86400) / 3600);\n      const m = Math.floor((sec % 3600) / 60);\n      if (d > 0) return `${d}天 ${h}小时`;\n      if (h > 0) return `${h}小时 ${m}分`;\n      return `${m}分 ${sec % 60}秒`;\n    }\n\n    function esc(s) {\n      return String(s || \"\").replace(/[&<>\"']/g, c => ({\n        \"&\": \"&amp;\", \"<\": \"&lt;\", \">\": \"&gt;\", '\"': \"&quot;\", \"'\": \"&#39;\"\n      }[c]));\n    }\n\n    async function loadStatus() {\n      try {\n        const res = await api(\"/api/v1/status\");\n        const data = await res.json();\n        lastData = data;\n        $(\"kpiNodes\").textContent = data.total_nodes;\n        $(\"kpiNetworks\").textContent = data.total_networks;\n        $(\"kpiRelays\").textContent = data.total_relays;\n        $(\"kpiUptime\").textContent = formatUptime(data.uptime_seconds || 0);\n        $(\"subInfo\").textContent = `上次刷新：${new Date().toLocaleTimeString()} · 中心节点 ${location.host}`;\n        renderTable();\n        renderSubnets();\n      } catch (_) {}\n    }\n\n    function renderTable() {\n      const tbody = $(\"nodesBody\");\n      const q = ($(\"filterInput\").value || \"\").trim().toLowerCase();\n      const nodes = (lastData && lastData.nodes || []).filter(n =>\n        !q || n.network.toLowerCase().includes(q) || n.node_id.toLowerCase().includes(q) ||\n        (n.virtual_ip || \"\").includes(q) || (n.endpoint || \"\").includes(q)\n      );\n      if (!nodes.length) {\n        tbody.innerHTML = '<tr><td colspan=\"7\" class=\"muted\">暂无匹配节点</td></tr>';\n        return;\n      }\n      tbody.innerHTML = nodes.map(n => `\n        <tr>\n          <td><span class=\"mono\">${esc(n.network)}</span></td>\n          <td><strong class=\"mono\">${esc(n.node_id)}</strong></td>\n          <td class=\"mono\">${esc(n.virtual_ip || \"-\")}</td>\n          <td class=\"mono\">${esc(n.endpoint || \"探测中...\")}</td>\n          <td>${n.signal_online ? '<span class=\"badge ok\">在线</span>' : '<span class=\"badge off\">离线</span>'}</td>\n          <td>${n.relay_online ? '<span class=\"badge ok\">已连</span>' : '<span class=\"badge warn\">未连</span>'}</td>\n          <td><button class=\"danger\" onclick=\"kickNode('${esc(n.network)}','${esc(n.node_id)}')\">踢出</button></td>\n        </tr>\n      `).join(\"\");\n    }\n\n    function renderSubnets() {\n      const tbody = $(\"subnetsBody\");\n      const nets = (lastData && lastData.networks) || [];\n      if (!nets.length) {\n        tbody.innerHTML = '<tr><td colspan=\"5\" class=\"muted\">暂无网络记录</td></tr>';\n        return;\n      }\n      tbody.innerHTML = nets.map(n => `\n        <tr>\n          <td><strong class=\"mono\">${esc(n.network)}</strong></td>\n          <td class=\"mono\">${esc(n.subnet)}</td>\n          <td>${n.custom ? '<span class=\"badge ok\">自定义</span>' : '<span class=\"badge off\">默认</span>'}</td>\n          <td>${n.online_nodes}</td>\n          <td style=\"display:flex;gap:6px;\">\n            <button class=\"ghost small\" onclick=\"fillSubnet('${esc(n.network)}','${esc(n.subnet)}')\">编辑</button>\n            ${n.custom ? `<button class=\"danger\" onclick=\"delSubnet('${esc(n.network)}')\">恢复默认</button>` : ''}\n          </td>\n        </tr>\n      `).join(\"\");\n    }\n\n    function fillSubnet(network, subnet) {\n      $(\"sNetwork\").value = network;\n      $(\"sSubnet\").value = subnet;\n      $(\"sSubnet\").focus();\n    }\n\n    async function saveSubnet() {\n      const network = $(\"sNetwork\").value.trim();\n      const subnet = $(\"sSubnet\").value.trim();\n      const msg = $(\"subnetMsg\");\n      if (!network || !subnet) {\n        msg.className = \"err\";\n        msg.textContent = \"请填写 Network ID 和 CIDR 网段（如 172.20.0.0/24）。\";\n        return;\n      }\n      try {\n        const res = await api(\"/api/v1/networks\", {\n          method: \"POST\",\n          headers: { \"Content-Type\": \"application/json\" },\n          body: JSON.stringify({ network, subnet })\n        });\n        if (!res.ok) {\n          msg.className = \"err\";\n          msg.textContent = await res.text();\n          return;\n        }\n        msg.className = \"ok-msg\";\n        msg.textContent = `已保存：${network} -> ${subnet}`;\n        loadStatus();\n      } catch (e) {\n        msg.className = \"err\";\n        msg.textContent = \"保存失败：\" + e.message;\n      }\n    }\n\n    async function delSubnet(network) {\n      if (!confirm(`确定删除 ${network} 的自定义网段并恢复默认 10.10.0.0/24 吗？`)) return;\n      try {\n        await api(\"/api/v1/networks?network=\" + encodeURIComponent(network), { method: \"DELETE\" });\n        loadStatus();\n      } catch (_) {}\n    }\n\n    async function kickNode(network, nodeId) {\n      if (!confirm(`确定要断开 ${network}/${nodeId} 的连接吗？`)) return;\n      try {\n        await api(\"/api/v1/kick\", {\n          method: \"POST\",\n          headers: { \"Content-Type\": \"application/json\" },\n          body: JSON.stringify({ network, node_id: nodeId })\n        });\n        loadStatus();\n      } catch (_) {}\n    }\n\n    function renderConfigs() {\n      const cfg = {\n        server_url: $(\"gServer\").value.trim() || location.origin,\n        network: $(\"gNetwork\").value.trim() || \"my-lan\",\n        node_id: $(\"gNode\").value.trim() || \"node-a\",\n        token: $(\"gToken\").value.trim(),\n        obfs_psk: $(\"gPsk\").value.trim() || \"change-me-strong-obfuscation-psk\",\n        tun_name: $(\"gTun\").value.trim() || \"df5cp2p0\",\n        udp_bind_addr: \"0.0.0.0:0\",\n        stun_servers: [\n          \"stun.miwifi.com:3478\",\n          \"stun.chat.bilibili.com:3478\",\n          \"stun.cloudflare.com:3478\",\n          \"stun.l.google.com:19302\"\n        ],\n        insecure_skip_verify: false\n      };\n      $(\"outAgent\").textContent = JSON.stringify(cfg, null, 2);\n    }\n\n    function copyText(id) {\n      navigator.clipboard.writeText($(id).textContent).catch(() => {});\n    }\n\n    async function doLogin() {\n      const username = $(\"userInput\").value.trim();\n      const password = $(\"passInput\").value;\n      const errEl = $(\"loginErr\");\n      const btn = $(\"loginBtn\");\n      if (!username || !password) {\n        errEl.textContent = \"请输入管理员账号和密码。\";\n        return;\n      }\n      btn.disabled = true;\n      errEl.textContent = \"\";\n      try {\n        const res = await fetch(\"/api/v1/login\", {\n          method: \"POST\",\n          headers: { \"Content-Type\": \"application/json\" },\n          body: JSON.stringify({ username, password })\n        });\n        const data = await res.json().catch(() => ({}));\n        if (!res.ok) {\n          errEl.textContent = data.error || (res.status === 429 ? \"失败次数过多，已锁定 30 分钟。\" : \"账号或密码错误。\");\n          return;\n        }\n        setSession(data.session_token);\n        $(\"passInput\").value = \"\";\n        showApp();\n      } catch (e) {\n        errEl.textContent = \"无法连接服务端：\" + e.message;\n      } finally {\n        btn.disabled = false;\n      }\n    }\n\n    $(\"loginBtn\").onclick = doLogin;\n    $(\"userInput\").addEventListener(\"keydown\", e => { if (e.key === \"Enter\") $(\"passInput\").focus(); });\n    $(\"passInput\").addEventListener(\"keydown\", e => { if (e.key === \"Enter\") doLogin(); });\n    $(\"logoutBtn\").onclick = async () => {\n      try {\n        await fetch(\"/api/v1/logout\", {\n          method: \"POST\",\n          headers: { \"Authorization\": \"Bearer \" + getSession() }\n        });\n      } catch (_) {}\n      clearSession();\n      showLogin();\n    };\n    $(\"refreshBtn\").onclick = loadStatus;\n    $(\"autoRefresh\").onchange = restartTimer;\n    $(\"filterInput\").oninput = renderTable;\n    $(\"saveSubnetBtn\").onclick = saveSubnet;\n\n    document.querySelectorAll(\".tab\").forEach(btn => {\n      btn.onclick = () => {\n        document.querySelectorAll(\".tab\").forEach(b => b.classList.remove(\"active\"));\n        btn.classList.add(\"active\");\n        const t = btn.dataset.tab;\n        $(\"tabNodes\").classList.toggle(\"hidden\", t !== \"nodes\");\n        $(\"tabSubnets\").classList.toggle(\"hidden\", t !== \"subnets\");\n        $(\"tabGen\").classList.toggle(\"hidden\", t !== \"gen\");\n      };\n    });\n\n    [\"gServer\",\"gNetwork\",\"gNode\",\"gToken\",\"gPsk\",\"gTun\"].forEach(id => $(id).addEventListener(\"input\", renderConfigs));\n\n    (async () => {\n      if (!getSession()) return;\n      const res = await fetch(\"/api/v1/status\", { headers: { \"Authorization\": \"Bearer \" + getSession() } }).catch(() => null);\n      if (res && res.ok) showApp();\n      else clearSession();\n    })();\n  </script>\n</body>\n</html>\n";

export default {
  async fetch(request, env) {
    const id = env.HUB.idFromName("global-apac");
    const stub = env.HUB.get(id, { locationHint: "apac" });
    return stub.fetch(request);
  },
};

function jsonResp(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}

function extractToken(request, url) {
  const auth = request.headers.get("Authorization") || "";
  if (auth.startsWith("Bearer ")) {
    return auth.slice(7).trim();
  }
  return url.searchParams.get("token") || "";
}

function extractClientIP(request) {
  const cf = (request.headers.get("CF-Connecting-IP") || "").trim();
  if (cf) return cf;
  const xff = request.headers.get("X-Forwarded-For") || "";
  if (xff) {
    const first = xff.split(",")[0].trim();
    if (first) return first;
  }
  const xri = (request.headers.get("X-Real-IP") || "").trim();
  if (xri) return xri;
  return "unknown";
}

function timingSafeEqualStr(a, b) {
  const enc = new TextEncoder();
  const ba = enc.encode(String(a || ""));
  const bb = enc.encode(String(b || ""));
  let diff = ba.length ^ bb.length;
  const len = Math.max(ba.length, bb.length);
  for (let i = 0; i < len; i++) {
    diff |= (ba[i] || 0) ^ (bb[i] || 0);
  }
  return diff === 0;
}

function randomHex(byteLen) {
  const buf = new Uint8Array(byteLen);
  crypto.getRandomValues(buf);
  return Array.from(buf, b => b.toString(16).padStart(2, "0")).join("");
}

function parseIPv4(str) {
  const parts = String(str || "").trim().split(".");
  if (parts.length !== 4) return null;
  let num = 0;
  for (const p of parts) {
    if (!/^\d+$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    num = ((num << 8) | n) >>> 0;
  }
  return num;
}

function formatIPv4(num) {
  return [
    (num >>> 24) & 255,
    (num >>> 16) & 255,
    (num >>> 8) & 255,
    num & 255,
  ].join(".");
}

function parseIPv4Subnet(cidr) {
  const s = String(cidr || "").trim();
  const idx = s.indexOf("/");
  if (idx === -1) return { error: "无效的网段格式，请使用 CIDR（如 10.88.0.0/24）" };
  const ipStr = s.slice(0, idx);
  const bitsStr = s.slice(idx + 1);
  if (!/^\d+$/.test(bitsStr)) return { error: "无效的网段格式，请使用 CIDR（如 10.88.0.0/24）" };
  const bits = Number(bitsStr);
  if (bits < 8 || bits > 30) return { error: "前缀长度需在 /8 到 /30 之间" };
  const ipNum = parseIPv4(ipStr);
  if (ipNum === null) return { error: "目前仅支持有效的 IPv4 网段" };
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  const net = (ipNum & mask) >>> 0;
  const size = Math.pow(2, 32 - bits);
  const bcast = (net + size - 1) >>> 0;
  return { net, bcast, bits, cidr: `${formatIPv4(net)}/${bits}` };
}

function decodeRelayFrame(bytes) {
  if (bytes.length < 4) return null;
  let off = 0;
  const srcLen = bytes[off++];
  if (srcLen === 0 || off + srcLen + 1 > bytes.length) return null;
  const dec = new TextDecoder();
  const srcID = dec.decode(bytes.subarray(off, off + srcLen));
  off += srcLen;
  const dstLen = bytes[off++];
  if (dstLen === 0 || off + dstLen > bytes.length) return null;
  const dstID = dec.decode(bytes.subarray(off, off + dstLen));
  return { srcID, dstID };
}

export class HubDO {
  constructor(state, env) {
    this.state = state;
    this.env = env;
    this.startedAt = Date.now();
    this.signals = new Map(); // network -> Map(nodeID -> signalClient)
    this.relays = new Map();  // network -> Map(nodeID -> relayClient)
    this.loaded = false;
    this.subnets = {};
    this.ipAlloc = {};
    this.adminSessions = new Map(); // sessionToken -> expiresAtMs
    this.loginAttempts = {};      // clientIP -> { failures, lockedUntil }
  }

  async ensureLoaded() {
    if (this.loaded) return;
    const [subnets, ipAlloc, loginAttempts] = await Promise.all([
      this.state.storage.get("subnets"),
      this.state.storage.get("ip_alloc"),
      this.state.storage.get("login_attempts"),
    ]);
    this.subnets = subnets && typeof subnets === "object" ? subnets : {};
    this.ipAlloc = ipAlloc && typeof ipAlloc === "object" ? ipAlloc : {};
    this.loginAttempts = loginAttempts && typeof loginAttempts === "object" ? loginAttempts : {};
    this.loaded = true;
  }

  async saveState() {
    await Promise.all([
      this.state.storage.put("subnets", this.subnets),
      this.state.storage.put("ip_alloc", this.ipAlloc),
    ]);
  }

  async saveLoginAttempts() {
    await this.state.storage.put("login_attempts", this.loginAttempts);
  }

  getNodeToken() {
    return typeof this.env.NODE_TOKEN === "string" ? this.env.NODE_TOKEN.trim() : "";
  }

  getAdminUser() {
    if (typeof this.env.ADMIN_USER === "string" && this.env.ADMIN_USER.trim() !== "") {
      return this.env.ADMIN_USER.trim();
    }
    return DEFAULT_ADMIN_USER;
  }

  getAdminPass() {
    if (typeof this.env.ADMIN_PASS === "string" && this.env.ADMIN_PASS.trim() !== "") {
      return this.env.ADMIN_PASS.trim();
    }
    return DEFAULT_ADMIN_PASS;
  }

  nodeAuthOK(provided) {
    const tok = this.getNodeToken();
    if (!tok) return true;
    return timingSafeEqualStr(provided, tok);
  }

  adminAuthOK(request, url) {
    const tok = extractToken(request, url);
    if (!tok) return false;
    const exp = this.adminSessions.get(tok);
    if (!exp) return false;
    if (Date.now() > exp) {
      this.adminSessions.delete(tok);
      return false;
    }
    return true;
  }

  subnetFor(network) {
    return this.subnets[network] || DEFAULT_SUBNET;
  }

  async allocateIP(network, nodeID) {
    let parsed = parseIPv4Subnet(this.subnetFor(network));
    if (parsed.error) {
      parsed = parseIPv4Subnet(DEFAULT_SUBNET);
    }
    if (!this.ipAlloc[network]) {
      this.ipAlloc[network] = {};
    }
    const existing = this.ipAlloc[network][nodeID];
    if (existing) {
      const num = parseIPv4(existing);
      if (num !== null && num >= parsed.net && num <= parsed.bcast) {
        return { vip: existing, subnet: parsed.cidr };
      }
    }

    const used = new Set();
    for (const s of Object.values(this.ipAlloc[network])) {
      const n = parseIPv4(s);
      if (n !== null && n >= parsed.net && n <= parsed.bcast) {
        used.add(n);
      }
    }

    const startOffset = parsed.bits >= 30 ? 1 : 2;
    for (let cand = (parsed.net + startOffset) >>> 0; cand < parsed.bcast; cand = (cand + 1) >>> 0) {
      if (!used.has(cand)) {
        const vip = formatIPv4(cand);
        this.ipAlloc[network][nodeID] = vip;
        await this.saveState();
        return { vip, subnet: parsed.cidr };
      }
    }

    return { vip: formatIPv4((parsed.net + 1) >>> 0), subnet: parsed.cidr };
  }

  listNetworks() {
    const all = new Map();
    for (const [netName, cidr] of Object.entries(this.subnets)) {
      all.set(netName, {
        network: netName,
        subnet: cidr,
        online_nodes: 0,
        custom: true,
      });
    }
    for (const netName of Array.from(this.signals.keys())) {
      this.pruneStaleSignals(netName);
    }
    for (const [netName, m] of this.signals.entries()) {
      let ns = all.get(netName);
      if (!ns) {
        ns = {
          network: netName,
          subnet: DEFAULT_SUBNET,
          online_nodes: 0,
          custom: false,
        };
        all.set(netName, ns);
      }
      ns.online_nodes = m.size;
    }
    return Array.from(all.values()).sort((a, b) => a.network.localeCompare(b.network));
  }

  pruneStaleSignals(network) {
    const m = this.signals.get(network);
    if (!m) return false;
    const now = Date.now();
    let changed = false;
    for (const [id, sc] of Array.from(m.entries())) {
      if (sc.lastSeen && now - sc.lastSeen > 90 * 1000) {
        m.delete(id);
        changed = true;
        try { sc.ws.close(1000, "idle timeout"); } catch (_) {}
      }
    }
    if (m.size === 0) this.signals.delete(network);
    return changed;
  }

  snapshotPeers(network) {
    this.pruneStaleSignals(network);
    const m = this.signals.get(network);
    if (!m) return [];
    const out = [];
    for (const sc of m.values()) {
      out.push({
        id: sc.nodeID,
        endpoint: sc.endpoint || "",
        lan_addrs: sc.lanAddrs || [],
        wg_pubkey: sc.wgPubKey || "",
        virtual_ip: sc.virtualIP || "",
        online: true,
      });
    }
    return out;
  }

  broadcastPeers(network) {
    this.pruneStaleSignals(network);
    const m = this.signals.get(network);
    if (!m) return;
    const msg = JSON.stringify({
      type: "peers",
      network,
      subnet: this.subnetFor(network),
      peers: this.snapshotPeers(network),
    });
    let dropped = false;
    for (const [id, sc] of Array.from(m.entries())) {
      try {
        sc.ws.send(msg);
      } catch (_) {
        m.delete(id);
        dropped = true;
      }
    }
    if (m.size === 0) this.signals.delete(network);
    if (dropped && m.size > 0) {
      const updated = JSON.stringify({
        type: "peers",
        network,
        subnet: this.subnetFor(network),
        peers: this.snapshotPeers(network),
      });
      for (const sc of m.values()) {
        try { sc.ws.send(updated); } catch (_) {}
      }
    }
  }

  async fetch(request) {
    await this.ensureLoaded();
    const url = new URL(request.url);
    const path = url.pathname;

    if (path === "/") {
      return Response.redirect(url.origin + "/admin", 302);
    }
    if (path === "/admin") {
      return new Response(ADMIN_HTML, {
        status: 200,
        headers: { "Content-Type": "text/html; charset=utf-8" },
      });
    }
    if (path === "/healthz") {
      const hasU = typeof this.env.ADMIN_USER === "string" && this.env.ADMIN_USER.trim() !== "";
      const hasP = typeof this.env.ADMIN_PASS === "string" && this.env.ADMIN_PASS.trim() !== "";
      const hasT = typeof this.env.NODE_TOKEN === "string" && this.env.NODE_TOKEN.trim() !== "";
      return jsonResp({
        status: "ok",
        time: new Date().toISOString(),
        has_admin_user: hasU,
        has_admin_pass: hasP,
        has_node_token: hasT,
        admin_user_len: this.getAdminUser().length,
        admin_pass_len: this.getAdminPass().length,
      });
    }
    if (path === "/api/v1/login") return this.handleLogin(request);
    if (path === "/api/v1/logout") return this.handleLogout(request, url);
    if (path === "/api/v1/status") return this.handleStatus(request, url);
    if (path === "/api/v1/networks") return this.handleNetworks(request, url);
    if (path === "/api/v1/kick") return this.handleKick(request, url);
    if (path === "/api/v1/peers") return this.handleListPeers(request, url);
    if (path === "/ws/signal") return this.handleSignalWS(request);
    if (path === "/ws/relay") return this.handleRelayWS(request, url);

    return new Response("Not Found", { status: 404 });
  }

  async handleLogin(request) {
    if (request.method !== "POST") {
      return new Response("method not allowed", { status: 405 });
    }
    const clientIP = extractClientIP(request);
    const now = Date.now();
    const att = this.loginAttempts[clientIP];
    if (att && att.lockedUntil && now < att.lockedUntil) {
      const remMin = Math.max(1, Math.ceil((att.lockedUntil - now) / 60000));
      return jsonResp({
        error: `登录失败次数过多，该 IP 已被锁定，请在 ${remMin} 分钟后重试`,
        locked_until: new Date(att.lockedUntil).toISOString(),
        remaining_minutes: remMin,
      }, 429);
    }
    if (att && att.lockedUntil && now >= att.lockedUntil) {
      delete this.loginAttempts[clientIP];
    }

    let body;
    try {
      body = await request.json();
    } catch (_) {
      return jsonResp({ error: "请求格式错误" }, 400);
    }

    const userOK = timingSafeEqualStr(String(body.username || "").trim(), this.getAdminUser());
    const passOK = timingSafeEqualStr(String(body.password || "").trim(), this.getAdminPass());

    if (!userOK || !passOK) {
      const cur = this.loginAttempts[clientIP] || { failures: 0, lockedUntil: 0 };
      cur.failures += 1;
      if (cur.failures >= MAX_LOGIN_FAILURES) {
        cur.lockedUntil = now + LOGIN_LOCK_MS;
        this.loginAttempts[clientIP] = cur;
        await this.saveLoginAttempts();
        return jsonResp({
          error: "连续输错 5 次，该 IP 已被锁定 30 分钟后再试",
          locked_until: new Date(cur.lockedUntil).toISOString(),
          remaining_minutes: 30,
        }, 429);
      }
      this.loginAttempts[clientIP] = cur;
      await this.saveLoginAttempts();
      const left = MAX_LOGIN_FAILURES - cur.failures;
      return jsonResp({
        error: `账号或密码错误，还可尝试 ${left} 次`,
        remaining_attempts: left,
      }, 401);
    }

    if (this.loginAttempts[clientIP]) {
      delete this.loginAttempts[clientIP];
      await this.saveLoginAttempts();
    }

    for (const [k, exp] of this.adminSessions.entries()) {
      if (now > exp) this.adminSessions.delete(k);
    }
    const sessionToken = randomHex(32);
    this.adminSessions.set(sessionToken, now + ADMIN_SESSION_TTL_MS);
    return jsonResp({
      ok: true,
      session_token: sessionToken,
      username: this.getAdminUser(),
      expires_in: Math.floor(ADMIN_SESSION_TTL_MS / 1000),
    });
  }

  handleLogout(request, url) {
    if (request.method !== "POST") {
      return new Response("method not allowed", { status: 405 });
    }
    const tok = extractToken(request, url);
    if (tok) this.adminSessions.delete(tok);
    return jsonResp({ ok: true });
  }

  handleStatus(request, url) {
    if (!this.adminAuthOK(request, url)) {
      return new Response("unauthorized", { status: 401 });
    }
    const nodeMap = new Map();
    const networksSet = new Set();
    let totalRelays = 0;

    for (const [netName, m] of this.signals.entries()) {
      networksSet.add(netName);
      for (const [id, sc] of m.entries()) {
        nodeMap.set(netName + "\0" + id, {
          network: netName,
          node_id: id,
          virtual_ip: sc.virtualIP || "",
          wg_pubkey: sc.wgPubKey || "",
          endpoint: sc.endpoint || "",
          signal_online: true,
          relay_online: false,
          connected_at: new Date(sc.connectedAt).toISOString(),
        });
      }
    }
    for (const [netName, m] of this.relays.entries()) {
      networksSet.add(netName);
      for (const [id, rc] of m.entries()) {
        totalRelays += 1;
        const key = netName + "\0" + id;
        const existing = nodeMap.get(key);
        if (existing) {
          existing.relay_online = true;
        } else {
          const vip = (this.ipAlloc[netName] && this.ipAlloc[netName][id]) || "";
          nodeMap.set(key, {
            network: netName,
            node_id: id,
            virtual_ip: vip,
            signal_online: false,
            relay_online: true,
            connected_at: new Date(rc.connectedAt).toISOString(),
          });
        }
      }
    }

    const nodes = Array.from(nodeMap.values()).sort((a, b) =>
      a.network !== b.network ? a.network.localeCompare(b.network) : a.node_id.localeCompare(b.node_id)
    );

    return jsonResp({
      uptime_seconds: Math.floor((Date.now() - this.startedAt) / 1000),
      total_nodes: nodes.length,
      total_networks: networksSet.size,
      total_relays: totalRelays,
      default_subnet: DEFAULT_SUBNET,
      networks: this.listNetworks(),
      nodes,
    });
  }

  async handleNetworks(request, url) {
    if (!this.adminAuthOK(request, url)) {
      return new Response("unauthorized", { status: 401 });
    }

    if (request.method === "GET") {
      return jsonResp({ networks: this.listNetworks() });
    }

    if (request.method === "POST") {
      let body;
      try {
        body = await request.json();
      } catch (_) {
        return new Response("invalid json", { status: 400 });
      }
      const netName = String(body.network || "").trim();
      if (!netName) {
        return new Response("network name is required", { status: 400 });
      }
      const parsed = parseIPv4Subnet(body.subnet);
      if (parsed.error) {
        return new Response(parsed.error, { status: 400 });
      }
      const oldCIDR = this.subnetFor(netName);
      this.subnets[netName] = parsed.cidr;
      if (oldCIDR !== parsed.cidr) {
        delete this.ipAlloc[netName];
        this.closeNetwork(netName);
      }
      await this.saveState();
      return jsonResp({ ok: true, network: netName, subnet: parsed.cidr });
    }

    if (request.method === "DELETE") {
      const netName = String(url.searchParams.get("network") || "").trim();
      if (!netName) {
        return new Response("missing network", { status: 400 });
      }
      delete this.subnets[netName];
      delete this.ipAlloc[netName];
      this.closeNetwork(netName, true);
      await this.saveState();
      return jsonResp({ ok: true });
    }

    return new Response("method not allowed", { status: 405 });
  }

  closeNetwork(netName, signalOnly = false) {
    const sigMap = this.signals.get(netName);
    if (sigMap) {
      for (const sc of sigMap.values()) {
        try { sc.ws.close(1000, "subnet updated"); } catch (_) {}
      }
      this.signals.delete(netName);
    }
    if (!signalOnly) {
      const relMap = this.relays.get(netName);
      if (relMap) {
        for (const rc of relMap.values()) {
          try { rc.ws.close(1000, "subnet updated"); } catch (_) {}
        }
        this.relays.delete(netName);
      }
    }
  }

  async handleKick(request, url) {
    if (request.method !== "POST") {
      return new Response("method not allowed", { status: 405 });
    }
    if (!this.adminAuthOK(request, url)) {
      return new Response("unauthorized", { status: 401 });
    }
    let body;
    try {
      body = await request.json();
    } catch (_) {
      return new Response("invalid request", { status: 400 });
    }
    const netName = String(body.network || "");
    const nodeID = String(body.node_id || "");
    if (!netName || !nodeID) {
      return new Response("invalid request", { status: 400 });
    }
    const sigMap = this.signals.get(netName);
    if (sigMap && sigMap.has(nodeID)) {
      const sc = sigMap.get(nodeID);
      sigMap.delete(nodeID);
      try { sc.ws.close(1000, "kicked"); } catch (_) {}
    }
    const relMap = this.relays.get(netName);
    if (relMap && relMap.has(nodeID)) {
      const rc = relMap.get(nodeID);
      relMap.delete(nodeID);
      try { rc.ws.close(1000, "kicked"); } catch (_) {}
    }
    this.broadcastPeers(netName);
    return jsonResp({ ok: true });
  }

  handleListPeers(request, url) {
    if (!this.nodeAuthOK(extractToken(request, url))) {
      return new Response("unauthorized", { status: 401 });
    }
    const network = url.searchParams.get("network") || "default";
    return jsonResp({
      network,
      subnet: this.subnetFor(network),
      peers: this.snapshotPeers(network),
    });
  }

  handleSignalWS(request) {
    if ((request.headers.get("Upgrade") || "").toLowerCase() !== "websocket") {
      return new Response("Expected Upgrade: websocket", { status: 426 });
    }
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    server.accept();

    let registered = false;
    let sc = null;

    const cleanup = () => {
      if (!sc) return;
      const m = this.signals.get(sc.network);
      if (m && m.get(sc.nodeID) === sc) {
        m.delete(sc.nodeID);
        if (m.size === 0) this.signals.delete(sc.network);
        this.broadcastPeers(sc.network);
      }
      sc = null;
    };

    server.addEventListener("message", async evt => {
      if (typeof evt.data !== "string") return;
      let msg;
      try {
        msg = JSON.parse(evt.data);
      } catch (_) {
        return;
      }

      if (!registered) {
        if (msg.type !== "register") {
          server.send(JSON.stringify({ type: "error", error: "expected register message" }));
          server.close(1008, "expected register");
          return;
        }
        if (!this.nodeAuthOK(msg.token || "")) {
          server.send(JSON.stringify({ type: "error", error: "unauthorized" }));
          server.close(1008, "unauthorized");
          return;
        }
        if (!msg.node_id) {
          server.send(JSON.stringify({ type: "error", error: "missing node_id" }));
          server.close(1008, "missing node_id");
          return;
        }
        const network = msg.network || "default";
        let m = this.signals.get(network);
        if (!m) {
          m = new Map();
          this.signals.set(network, m);
        }
        const old = m.get(msg.node_id);
        if (old) {
          if (old.wgPubKey && msg.wg_pubkey && old.wgPubKey !== msg.wg_pubkey) {
            const suggested = "node-" + randomHex(3);
            server.send(JSON.stringify({
              type: "node_id_conflict",
              node_id: suggested,
              error: `node_id ${msg.node_id} is already online`,
            }));
            server.close(1008, "node_id_conflict");
            return;
          }
          try { old.ws.close(1000, "replaced"); } catch (_) {}
        }

        const { vip, subnet } = await this.allocateIP(network, msg.node_id);
        sc = {
          network,
          nodeID: msg.node_id,
          endpoint: msg.endpoint || "",
          lanAddrs: Array.isArray(msg.lan_addrs) ? msg.lan_addrs : [],
          wgPubKey: msg.wg_pubkey || "",
          virtualIP: vip,
          connectedAt: Date.now(),
          lastSeen: Date.now(),
          ws: server,
        };
        m.set(sc.nodeID, sc);
        registered = true;

        server.send(JSON.stringify({
          type: "welcome",
          network,
          node_id: sc.nodeID,
          virtual_ip: sc.virtualIP,
          subnet,
        }));
        this.broadcastPeers(network);
        return;
      }

      if (sc) sc.lastSeen = Date.now();
      switch (msg.type) {
        case "ping":
          server.send(JSON.stringify({ type: "pong" }));
          break;
        case "stun_update": {
          const hasEP = msg.endpoint && msg.endpoint !== sc.endpoint;
          const hasLAN = Array.isArray(msg.lan_addrs) && msg.lan_addrs.length > 0;
          if (hasEP || hasLAN) {
            if (msg.endpoint) sc.endpoint = msg.endpoint;
            if (hasLAN) sc.lanAddrs = msg.lan_addrs;
            this.broadcastPeers(sc.network);
          }
          break;
        }
        case "peer_mode": {
          if (!msg.target_id || (msg.mode !== "p2p" && msg.mode !== "relay")) break;
          const target = this.signals.get(sc.network)?.get(msg.target_id);
          if (target) {
            try {
              target.ws.send(JSON.stringify({
                type: "peer_mode",
                network: sc.network,
                from_id: sc.nodeID,
                mode: msg.mode,
              }));
            } catch (_) {}
          }
          break;
        }
        case "punch": {
          if (!msg.target_id) break;
          const target = this.signals.get(sc.network)?.get(msg.target_id);
          if (target) {
            try {
              target.ws.send(JSON.stringify({
                type: "punch",
                network: sc.network,
                from_id: sc.nodeID,
                endpoint: sc.endpoint,
                lan_addrs: sc.lanAddrs,
              }));
            } catch (_) {}
          }
          break;
        }
      }
    });

    server.addEventListener("close", cleanup);
    server.addEventListener("error", cleanup);

    return new Response(null, { status: 101, webSocket: client });
  }

  handleRelayWS(request, url) {
    if (!this.nodeAuthOK(extractToken(request, url))) {
      return new Response("unauthorized", { status: 401 });
    }
    const network = url.searchParams.get("network") || "default";
    const nodeID = url.searchParams.get("node_id") || "";
    if (!nodeID) {
      return new Response("missing node_id", { status: 400 });
    }
    if ((request.headers.get("Upgrade") || "").toLowerCase() !== "websocket") {
      return new Response("Expected Upgrade: websocket", { status: 426 });
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    server.accept();

    const rc = { network, nodeID, connectedAt: Date.now(), ws: server };
    let m = this.relays.get(network);
    if (!m) {
      m = new Map();
      this.relays.set(network, m);
    }
    const old = m.get(nodeID);
    if (old) {
      try { old.ws.close(1000, "replaced"); } catch (_) {}
    }
    m.set(nodeID, rc);

    const cleanup = () => {
      const nm = this.relays.get(network);
      if (nm && nm.get(nodeID) === rc) {
        nm.delete(nodeID);
        if (nm.size === 0) this.relays.delete(network);
      }
    };

    server.addEventListener("message", evt => {
      if (typeof evt.data === "string") return;
      const buf = evt.data instanceof ArrayBuffer
        ? new Uint8Array(evt.data)
        : (ArrayBuffer.isView(evt.data) ? new Uint8Array(evt.data.buffer, evt.data.byteOffset, evt.data.byteLength) : null);
      if (!buf) return;
      const decoded = decodeRelayFrame(buf);
      if (!decoded || decoded.srcID !== nodeID) return;
      const dst = this.relays.get(network)?.get(decoded.dstID);
      if (dst) {
        try { dst.ws.send(buf); } catch (_) {}
      }
    });

    server.addEventListener("close", cleanup);
    server.addEventListener("error", cleanup);

    return new Response(null, { status: 101, webSocket: client });
  }
}
