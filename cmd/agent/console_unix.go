//go:build linux || darwin

package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

func hasLocalDesktopGUI() bool {
	if runtime.GOOS == "darwin" {
		// macOS has a desktop GUI unless running without any WindowServer/display context
		return os.Getenv("SSH_TTY") == "" || os.Getenv("DISPLAY") != "" || os.Getenv("TERM_PROGRAM") != ""
	}
	// Linux: check X11 or Wayland environment or active X11 socket
	if strings.TrimSpace(os.Getenv("DISPLAY")) != "" || strings.TrimSpace(os.Getenv("WAYLAND_DISPLAY")) != "" {
		return true
	}
	if matches, err := filepath.Glob("/tmp/.X11-unix/X*"); err == nil && len(matches) > 0 {
		return true
	}
	return false
}

func openLocalBrowser(url string) {
	// Skip auto-open when invoked by systemd / non-interactive background service
	if os.Getenv("INVOCATION_ID") != "" || os.Getenv("JOURNAL_STREAM") != "" {
		return
	}
	var cmd *exec.Cmd
	if runtime.GOOS == "darwin" {
		cmd = exec.Command("open", url)
	} else {
		if _, err := exec.LookPath("xdg-open"); err != nil {
			return
		}
		cmd = exec.Command("xdg-open", url)
	}
	_ = cmd.Start()
}

func (a *Agent) maybeStartLocalConsole(virtualIP string) {
	if !hasLocalDesktopGUI() {
		log.Printf("[CONSOLE] no desktop environment detected; running in headless node mode")
		return
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(localConsoleHTML))
	})

	mux.HandleFunc("/api/state", func(w http.ResponseWriter, r *http.Request) {
		a.mu.RLock()
		vip := a.virtualIP
		if vip == "" {
			vip = virtualIP
		}
		peers := make([]map[string]any, 0, len(a.peers))
		for _, ps := range a.peers {
			ps.mu.RLock()
			mode := ps.mode
			if mode == "" {
				mode = "RELAY"
			}
			forced := ps.localForceRelay || ps.remoteForceRelay || a.cfg.Mode == "relay"
			modeLabel := "自动中继"
			if mode == "DIRECT" {
				modeLabel = "直连"
			} else if forced {
				modeLabel = "手动中继"
			}
			addr := ""
			if ps.directAddr != nil && time.Since(ps.lastDirectSeen) < 25*time.Second {
				addr = ps.directAddr.String()
			} else if ps.remoteSTUN != nil {
				addr = ps.remoteSTUN.String()
			}
			lans := make([]string, 0, len(ps.lanAddrs))
			for _, la := range ps.lanAddrs {
				lans = append(lans, la.String())
			}
			peers = append(peers, map[string]any{
				"id":         ps.id,
				"vip":        ps.virtualIP,
				"mode":       mode,
				"mode_label": modeLabel,
				"addr":       addr,
				"lan_addrs":  lans,
				"forced":     forced,
			})
			ps.mu.RUnlock()
		}
		a.mu.RUnlock()

		sort.Slice(peers, func(i, j int) bool {
			return fmt.Sprint(peers[i]["id"]) < fmt.Sprint(peers[j]["id"])
		})

		rdpPort := a.cfg.RemoteDesktopPort
		if rdpPort <= 0 || rdpPort > 65535 {
			rdpPort = 5980
		}

		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"node_id":     a.cfg.NodeID,
			"network":     a.cfg.Network,
			"virtual_ip":  vip,
			"server_url":  a.cfg.ServerURL,
			"mode":        a.cfg.Mode,
			"rdp_enabled": a.cfg.RemoteDesktopEnabled && strings.TrimSpace(a.cfg.RemoteDesktopPassword) != "",
			"rdp_port":    rdpPort,
			"tx_total":    a.txBytes.Load(),
			"rx_total":    a.rxBytes.Load(),
			"rtt_ms":      a.lastRTTMs.Load(),
			"peers":       peers,
		})
	})

	mux.HandleFunc("/api/mode", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			PeerID string `json:"peer_id"`
			Mode   string `json:"mode"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		a.setPeerMode(req.PeerID, req.Mode, true)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})

	go func() {
		ln, err := net.Listen("tcp", "127.0.0.1:18980")
		if err != nil {
			ln, err = net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				log.Printf("[CONSOLE] failed to start local control console: %v", err)
				return
			}
		}
		url := "http://" + ln.Addr().String() + "/"
		log.Printf("[CONSOLE] desktop detected -> local control console ready at %s (127.0.0.1 only)", url)
		openLocalBrowser(url)
		if err := http.Serve(ln, mux); err != nil {
			log.Printf("[CONSOLE] server stopped: %v", err)
		}
	}()
}

const localConsoleHTML = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>DF-5C P2P 桌面控制台</title>
<style>
  *{box-sizing:border-box}
  body{margin:0;background:#0f172a;color:#e2e8f0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei UI",sans-serif}
  .wrap{max-width:1040px;margin:0 auto;padding:20px 16px 40px}
  header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;margin-bottom:18px}
  h1{margin:0;font-size:20px}
  .sub{font-size:13px;color:#94a3b8;margin-top:4px}
  .kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin-bottom:16px}
  .kpi{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:12px 14px}
  .kpi .lbl{font-size:12px;color:#94a3b8}
  .kpi .val{font-size:18px;font-weight:700;margin-top:4px;cursor:pointer}
  .card{background:#1e293b;border:1px solid #334155;border-radius:12px;padding:14px;overflow-x:auto}
  table{width:100%;border-collapse:collapse;font-size:14px}
  th,td{text-align:left;padding:10px 8px;border-bottom:1px solid #334155;white-space:nowrap}
  th{color:#94a3b8;font-weight:500;font-size:13px}
  .mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px}
  .badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;font-weight:600}
  .b-direct{background:rgba(34,197,94,.16);color:#86efac}
  .b-auto{background:rgba(148,163,184,.18);color:#cbd5e1}
  .b-manual{background:rgba(245,158,11,.18);color:#fcd34d}
  button{border:1px solid #334155;background:#0f172a;color:#e2e8f0;border-radius:7px;padding:5px 10px;font-size:12px;cursor:pointer;margin-right:4px}
  button:hover{background:#334155}
  button.primary{background:#2563eb;border-color:#2563eb;color:#fff;font-weight:600}
  button.primary:hover{background:#1d4ed8}
  #toast{position:fixed;bottom:18px;left:50%;transform:translateX(-50%);background:#020617;border:1px solid #334155;color:#e2e8f0;padding:8px 14px;border-radius:999px;font-size:13px;display:none}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>DF-5C P2P 桌面控制台</h1>
      <div class="sub" id="sub">正在加载状态...</div>
    </div>
    <div id="rdpBadge"></div>
  </header>
  <div class="kpis">
    <div class="kpi"><div class="lbl">本机节点</div><div class="val mono" id="kNode">-</div></div>
    <div class="kpi"><div class="lbl">本机虚拟 IP（点击复制）</div><div class="val mono" id="kVip" style="color:#4ade80">-</div></div>
    <div class="kpi"><div class="lbl">延迟</div><div class="val" id="kRtt">-</div></div>
    <div class="kpi"><div class="lbl">累计流量</div><div class="val" id="kBytes">-</div></div>
  </div>
  <div class="card">
    <strong style="display:block;margin-bottom:10px">在线邻居节点（点击「远程桌面」直接控制对方）</strong>
    <table>
      <thead>
        <tr><th>节点名</th><th>虚拟 IP</th><th>模式</th><th>公网/直连地址</th><th>操作</th></tr>
      </thead>
      <tbody id="tbody"><tr><td colspan="5" style="color:#94a3b8">加载中...</td></tr></tbody>
    </table>
  </div>
</div>
<div id="toast"></div>
<script>
const $ = id => document.getElementById(id);
let toastTimer = null;
function toast(msg) {
  const el = $('toast');
  el.textContent = msg;
  el.style.display = 'block';
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.style.display = 'none', 2200);
}
function fmtBytes(n) {
  if (n < 1024) return n + ' B';
  if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
  if (n < 1073741824) return (n / 1048576).toFixed(1) + ' MB';
  return (n / 1073741824).toFixed(2) + ' GB';
}
function esc(s) {
  return String(s || '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
function copyText(txt, label) {
  navigator.clipboard.writeText(txt).then(() => toast('已复制 ' + (label || txt))).catch(() => toast(txt));
}
async function setMode(peerId, mode) {
  await fetch('/api/mode', {
    method: 'POST',
    headers: {'Content-Type':'application/json'},
    body: JSON.stringify({peer_id: peerId, mode})
  });
  toast('已请求切换 ' + peerId + ' 为 ' + (mode === 'p2p' ? '直连' : '中继'));
  load();
}
async function load() {
  try {
    const r = await fetch('/api/state');
    const d = await r.json();
    $('sub').textContent = '网络: ' + d.network + ' · 服务端: ' + d.server_url;
    $('kNode').textContent = d.node_id || '-';
    $('kVip').textContent = d.virtual_ip || '-';
    $('kVip').onclick = () => { if (d.virtual_ip) copyText(d.virtual_ip, '本机虚拟 IP'); };
    $('kRtt').textContent = d.rtt_ms >= 0 ? (d.rtt_ms + ' ms') : '-';
    $('kBytes').textContent = fmtBytes((d.tx_total || 0) + (d.rx_total || 0));
    $('rdpBadge').innerHTML = d.rdp_enabled
      ? '<span class="badge b-direct">本机被控已开启 (:' + d.rdp_port + ')</span>'
      : '<span class="badge b-auto">本机未开启被控</span>';

    const peers = d.peers || [];
    if (!peers.length) {
      $('tbody').innerHTML = '<tr><td colspan="5" style="color:#94a3b8">暂无在线邻居</td></tr>';
      return;
    }
    $('tbody').innerHTML = peers.map(p => {
      const cls = p.mode === 'DIRECT' ? 'b-direct' : (p.forced ? 'b-manual' : 'b-auto');
      const rdpUrl = 'http://' + encodeURIComponent(p.vip) + ':5980/';
      return '<tr>' +
        '<td class="mono"><strong>' + esc(p.id) + '</strong></td>' +
        '<td class="mono"><a href="javascript:void(0)" style="color:#93c5fd;text-decoration:none" onclick="copyText(\'' + esc(p.vip) + '\')">' + esc(p.vip) + '</a></td>' +
        '<td><span class="badge ' + cls + '">' + esc(p.mode_label) + '</span></td>' +
        '<td class="mono">' + esc(p.addr || '-') + '</td>' +
        '<td>' +
          '<button class="primary" onclick="window.open(\'' + rdpUrl + '\',\'_blank\')">远程桌面</button>' +
          '<button onclick="copyText(\'ssh root@' + esc(p.vip) + '\',\'SSH 命令\')">SSH</button>' +
          '<button onclick="setMode(\'' + esc(p.id) + '\',\'p2p\')">切直连</button>' +
          '<button onclick="setMode(\'' + esc(p.id) + '\',\'relay\')">切中继</button>' +
        '</td>' +
      '</tr>';
    }).join('');
  } catch (_) {}
}
load();
setInterval(load, 2500);
</script>
</body>
</html>`
