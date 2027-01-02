//go:build linux

package main

import (
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
)

type linuxTermInput struct {
	Type string `json:"type"`
	Data string `json:"data"`
}

type linuxTermServer struct {
	password string
	hostName string
	userName string
	shell    string
	mu       sync.Mutex
	attempts map[string]*rdpLoginState
	sessions map[string]time.Time
}

func detectLinuxShell() string {
	if sh := strings.TrimSpace(os.Getenv("SHELL")); sh != "" {
		if _, err := exec.LookPath(sh); err == nil {
			return sh
		}
	}
	for _, cand := range []string{"/bin/bash", "/usr/bin/bash", "/bin/sh"} {
		if _, err := exec.LookPath(cand); err == nil {
			return cand
		}
	}
	return "/bin/sh"
}

func (a *Agent) startLinuxWebTerminal(virtualIP string, port int, pwd, reason string) {
	host, _ := os.Hostname()
	if host == "" {
		host = a.cfg.NodeID
	}
	user := strings.TrimSpace(os.Getenv("USER"))
	if user == "" {
		user = strings.TrimSpace(os.Getenv("LOGNAME"))
	}
	if user == "" {
		if out, err := exec.Command("id", "-un").Output(); err == nil {
			user = strings.TrimSpace(string(out))
		}
	}
	if user == "" {
		user = "root"
	}

	srv := &linuxTermServer{
		password: pwd,
		hostName: host,
		userName: user,
		shell:    detectLinuxShell(),
		attempts: make(map[string]*rdpLoginState),
		sessions: make(map[string]time.Time),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", srv.handleIndex)
	mux.HandleFunc("/api/login", srv.handleLogin)
	mux.HandleFunc("/api/info", srv.handleInfo)
	mux.HandleFunc("/api/upload", func(w http.ResponseWriter, r *http.Request) { handleRDPUpload(w, r, srv.validToken) })
	mux.HandleFunc("/ws/term", srv.handleWS)

	addr := fmt.Sprintf("%s:%d", virtualIP, port)
	go func() {
		var ln net.Listener
		var err error
		for i := 0; i < 10; i++ {
			ln, err = net.Listen("tcp", addr)
			if err == nil {
				break
			}
			time.Sleep(1 * time.Second)
		}
		if err != nil {
			log.Printf("[RDP] Web Terminal failed to listen on %s: %v", addr, err)
			return
		}
		log.Printf("[RDP] %s -> fallback to Web Terminal mode, listening on http://%s (virtual IP only)", reason, addr)
		if err := http.Serve(ln, mux); err != nil {
			log.Printf("[RDP] Web Terminal server stopped: %v", err)
		}
	}()
}

func (s *linuxTermServer) handleIndex(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(linuxTermViewerHTML))
}

func (s *linuxTermServer) handleInfo(w http.ResponseWriter, r *http.Request) {
	tok := r.URL.Query().Get("token")
	if tok == "" {
		auth := r.Header.Get("Authorization")
		if strings.HasPrefix(auth, "Bearer ") {
			tok = strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
		}
	}
	if !s.validToken(tok) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"host":  s.hostName,
		"user":  s.userName,
		"shell": s.shell,
		"mode":  "terminal",
	})
}

func (s *linuxTermServer) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ip := rdpLinuxClientIP(r)
	s.mu.Lock()
	st := s.attempts[ip]
	if st != nil && time.Now().Before(st.LockedTo) {
		remain := int(time.Until(st.LockedTo).Seconds())
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": fmt.Sprintf("错误次数过多，已锁定 %d 秒", remain)})
		return
	}
	s.mu.Unlock()

	var req struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	ok := subtle.ConstantTimeCompare([]byte(req.Password), []byte(s.password)) == 1
	s.mu.Lock()
	defer s.mu.Unlock()
	if !ok {
		if s.attempts[ip] == nil {
			s.attempts[ip] = &rdpLoginState{}
		}
		s.attempts[ip].Failures++
		if s.attempts[ip].Failures >= rdpMaxFailures {
			s.attempts[ip].Failures = 0
			s.attempts[ip].LockedTo = time.Now().Add(rdpLockoutPeriod)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "连续输错 5 次，已锁定 10 分钟"})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "被控密码错误"})
		return
	}
	delete(s.attempts, ip)
	var tb [24]byte
	_, _ = rand.Read(tb[:])
	token := hex.EncodeToString(tb[:])
	s.sessions[token] = time.Now().Add(rdpSessionTTL)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"token": token, "mode": "terminal"})
}

func (s *linuxTermServer) validToken(token string) bool {
	if token == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.sessions[token]
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		delete(s.sessions, token)
		return false
	}
	return true
}

func (s *linuxTermServer) buildShellCmd() (*exec.Cmd, bool) {
	var cmd *exec.Cmd
	hasPTY := false
	if py, err := exec.LookPath("python3"); err == nil {
		cmd = exec.Command(py, "-u", "-c", "import pty,sys; pty.spawn(sys.argv[1])", s.shell)
		hasPTY = true
	} else if sc, err := exec.LookPath("script"); err == nil {
		cmd = exec.Command(sc, "-qfc", s.shell, "/dev/null")
		hasPTY = true
	} else {
		cmd = exec.Command(s.shell)
	}
	env := append([]string{}, os.Environ()...)
	env = append(env, "TERM=xterm", "COLUMNS=120", "LINES=36")
	cmd.Env = env
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		cmd.Dir = home
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return cmd, hasPTY
}

func (s *linuxTermServer) handleWS(w http.ResponseWriter, r *http.Request) {
	if !s.validToken(r.URL.Query().Get("token")) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		http.Error(w, "missing websocket key", http.StatusBadRequest)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()

	h := sha1.New()
	h.Write([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	accept := base64.StdEncoding.EncodeToString(h.Sum(nil))
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
	if _, err := rw.WriteString(resp); err != nil {
		return
	}
	if err := rw.Flush(); err != nil {
		return
	}

	log.Printf("[RDP] Linux Web Terminal connected from %s", rdpLinuxClientIP(r))

	cmd, hasPTY := s.buildShellCmd()
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		_ = linuxWriteWSFrame(conn, 2, []byte("启动 Shell 失败: "+err.Error()+"\r\n"))
		return
	}
	defer func() {
		_ = stdin.Close()
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		_ = cmd.Wait()
	}()

	var writeMu sync.Mutex
	sendBytes := func(p []byte) error {
		writeMu.Lock()
		_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
		err := linuxWriteWSFrame(conn, 2, p)
		writeMu.Unlock()
		return err
	}

	modeTip := "PTY"
	if !hasPTY {
		modeTip = "基础管道"
	}
	_ = sendBytes([]byte(fmt.Sprintf("\r\n[DF-5C P2P Web 终端已连接] %s@%s (%s / %s)\r\n", s.userName, s.hostName, s.shell, modeTip)))

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, err := stdout.Read(buf)
			if n > 0 {
				if werr := sendBytes(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				_ = sendBytes([]byte("\r\n[会话已结束]\r\n"))
				return
			}
		}
	}()

	br := rw.Reader
	for {
		opcode, payload, err := linuxReadWSFrame(br)
		if err != nil || opcode == 8 {
			return
		}
		if opcode == 9 {
			writeMu.Lock()
			_ = linuxWriteWSFrame(conn, 10, payload)
			writeMu.Unlock()
			continue
		}
		if opcode == 1 {
			var ev linuxTermInput
			if err := json.Unmarshal(payload, &ev); err == nil {
				if ev.Type == "input" && ev.Data != "" {
					_, _ = io.WriteString(stdin, ev.Data)
				}
				continue
			}
			_, _ = stdin.Write(payload)
		} else if opcode == 2 && len(payload) > 0 {
			_, _ = stdin.Write(payload)
		}
		select {
		case <-done:
			return
		default:
		}
	}
}

const linuxTermViewerHTML = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,viewport-fit=cover">
<title>DF-5C P2P Web 终端</title>
<style>
  *{box-sizing:border-box}
  html,body{margin:0;width:100%;height:100%;height:100dvh;background:#0b1120;color:#e2e8f0;font-family:-apple-system,"Microsoft YaHei UI",sans-serif;overflow:hidden}
  #login{position:fixed;inset:0;display:flex;align-items:center;justify-content:center;background:#0f172a;padding:16px;z-index:20}
  .box{width:min(350px,100%);background:#1e293b;border:1px solid #334155;border-radius:12px;padding:24px;box-shadow:0 20px 50px rgba(0,0,0,.45)}
  h2{margin:0 0 6px;font-size:18px}
  p{margin:0 0 16px;font-size:13px;color:#94a3b8}
  input[type=password]{width:100%;padding:10px 12px;border-radius:8px;border:1px solid #334155;background:#0f172a;color:#fff;font-size:14px;outline:none}
  .btn-primary{width:100%;margin-top:12px;padding:10px;border:0;border-radius:8px;background:#2563eb;color:#fff;font-weight:600;font-size:14px;cursor:pointer}
  .btn-primary:hover{background:#1d4ed8}
  #err{min-height:18px;margin-top:8px;font-size:12px;color:#fca5a5}
  #app{display:none;flex-direction:column;width:100%;height:100%;height:100dvh}
  #hdr{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:8px 12px;background:#111827;border-bottom:1px solid #1f2937;flex-shrink:0;flex-wrap:wrap}
  #title{font-size:13px;color:#e2e8f0;font-weight:600;display:flex;align-items:center;gap:8px}
  .badge{font-size:11px;padding:2px 8px;border-radius:999px;background:rgba(34,197,94,.16);color:#86efac;font-weight:500}
  .badge.off{background:rgba(239,68,68,.18);color:#fca5a5}
  #acts{display:flex;gap:6px;flex-wrap:wrap}
  #acts button,.quick button{padding:5px 10px;border:1px solid #334155;border-radius:7px;background:#1e293b;color:#e2e8f0;font-size:12px;cursor:pointer}
  #acts button:hover,.quick button:hover{background:#334155}
  #out{flex:1;margin:0;padding:12px 14px;overflow-y:auto;background:#020617;color:#e2e8f0;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,"Courier New",monospace;font-size:13px;line-height:1.45;white-space:pre-wrap;word-break:break-all;outline:none;cursor:text;border:1px solid transparent}
  #out:focus{border-color:rgba(59,130,246,.35)}
  #out .cur{display:inline-block;width:7px;height:14px;background:#38bdf8;vertical-align:-2px;margin-left:1px;animation:blink 1s steps(1,end) infinite}
  @keyframes blink{0%,49%{opacity:1}50%,100%{opacity:0}}
  #toast{position:fixed;top:52px;left:50%;transform:translateX(-50%);background:#1e293b;border:1px solid #475569;color:#f8fafc;padding:6px 14px;border-radius:999px;font-size:12px;display:none;z-index:30}
  #dropOverlay{position:fixed;inset:12px;display:none;align-items:center;justify-content:center;background:rgba(15,23,42,.82);border:2px dashed #38bdf8;border-radius:14px;color:#e0f2fe;font-size:18px;font-weight:600;z-index:40;pointer-events:none;backdrop-filter:blur(2px)}
  #composer{display:flex;gap:6px;padding:8px 10px;background:#111827;border-top:1px solid #1f2937;flex-shrink:0;align-items:center;flex-wrap:wrap}
  #cmdIn{flex:1;min-width:180px;padding:8px 11px;border-radius:8px;border:1px solid #334155;background:#020617;color:#f8fafc;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px;outline:none}
  #cmdIn:focus{border-color:#3b82f6}
  .quick{display:flex;gap:4px;flex-wrap:wrap}
  #sendBtn{padding:8px 14px;border:0;border-radius:8px;background:#2563eb;color:#fff;font-weight:600;font-size:13px;cursor:pointer}
</style>
</head>
<body>
<div id="login">
  <div class="box">
    <h2>DF-5C P2P Web 终端</h2>
    <p>检测到此 Linux 为无桌面环境，已自动启用网页终端模式，输入被控密码登录。</p>
    <input id="pwd" type="password" placeholder="被控密码" autofocus>
    <button id="go" class="btn-primary" type="button">连接终端</button>
    <div id="err"></div>
  </div>
</div>

<div id="app">
  <div id="hdr">
    <div id="title">
      <span id="hostLabel">DF-5C P2P Web 终端</span>
      <span id="statusBadge" class="badge off">连接中</span>
    </div>
    <div id="acts">
      <button id="upBtn" type="button" title="上传文件到被控端下载目录">↑ 上传文件</button>
      <button id="clrBtn" type="button">清屏</button>
      <button id="reconnBtn" type="button">重连</button>
    </div>
  </div>
  <pre id="out" tabindex="0"></pre>
  <div id="composer">
    <div class="quick">
      <button type="button" data-k="\x03">Ctrl+C</button>
      <button type="button" data-k="\x04">Ctrl+D</button>
      <button type="button" data-k="\t">Tab</button>
      <button type="button" data-k="\x1b[A">↑</button>
      <button type="button" data-k="\x1b[B">↓</button>
    </div>
    <input id="cmdIn" type="text" placeholder="可选：手机或中文输入法可在此输入回车发送（桌面端直接点上方黑框打字）" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false">
    <button id="sendBtn" type="button">发送</button>
  </div>
</div>
<input id="fileInput" type="file" multiple style="display:none">
<div id="dropOverlay">松开鼠标上传文件到被控端下载目录</div>
<div id="toast"></div>

<script>
const $ = id => document.getElementById(id);
let ws = null, sessionToken = '', termText = '', toastTimer = null, hist = [], histIdx = -1;
const decoder = new TextDecoder('utf-8');

function showToast(msg, ms) {
  const el = $('toast');
  el.textContent = msg;
  el.style.display = 'block';
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.style.display = 'none'; }, ms || 2800);
}

function stripAnsiAndApply(chunk) {
  // Handle clear screen sequence
  if (chunk.indexOf('\x1b[2J') !== -1) {
    termText = '';
    chunk = chunk.slice(chunk.lastIndexOf('\x1b[2J') + 4);
  }
  // Remove OSC and CSI control sequences
  let clean = chunk
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, '')
    .replace(/\x1b\[[0-?]*[ -\/]*[@-~]/g, '')
    .replace(/\x1b[@-Z\\-_]/g, '');

  for (let i = 0; i < clean.length; i++) {
    const ch = clean[i];
    if (ch === '\r') {
      if (clean[i + 1] === '\n') continue;
      const lastNL = termText.lastIndexOf('\n');
      termText = lastNL === -1 ? '' : termText.slice(0, lastNL + 1);
    } else if (ch === '\b' || ch === '\x7f') {
      if (termText.length > 0 && termText[termText.length - 1] !== '\n') {
        termText = termText.slice(0, -1);
      }
    } else if (ch !== '\x07') {
      termText += ch;
    }
  }
  if (termText.length > 200000) {
    termText = termText.slice(-160000);
  }
  const out = $('out');
  out.textContent = termText;
  const cur = document.createElement('span');
  cur.className = 'cur';
  out.appendChild(cur);
  out.scrollTop = out.scrollHeight;
}

function sendRaw(data) {
  if (!ws || ws.readyState !== 1) return;
  ws.send(JSON.stringify({type: 'input', data}));
}

function connectWS() {
  if (ws) { try { ws.close(); } catch (_) {} }
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  ws = new WebSocket(proto + '//' + location.host + '/ws/term?token=' + encodeURIComponent(sessionToken));
  ws.binaryType = 'arraybuffer';
  $('statusBadge').textContent = '连接中';
  $('statusBadge').className = 'badge off';
  ws.onopen = () => {
    $('statusBadge').textContent = '已连接';
    $('statusBadge').className = 'badge';
    $('out').focus();
  };
  ws.onmessage = ev => {
    if (ev.data instanceof ArrayBuffer) {
      stripAnsiAndApply(decoder.decode(new Uint8Array(ev.data), {stream: true}));
    } else {
      stripAnsiAndApply(String(ev.data || ''));
    }
  };
  ws.onclose = () => {
    $('statusBadge').textContent = '已断开';
    $('statusBadge').className = 'badge off';
  };
  ws.onerror = () => {
    $('statusBadge').textContent = '连接异常';
    $('statusBadge').className = 'badge off';
  };
}

async function login() {
  $('err').textContent = '';
  const r = await fetch('/api/login', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({password: $('pwd').value})
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok || !d.token) {
    $('err').textContent = d.error || '登录失败';
    return;
  }
  sessionToken = d.token;
  $('login').style.display = 'none';
  $('app').style.display = 'flex';
  try {
    const ir = await fetch('/api/info?token=' + encodeURIComponent(sessionToken));
    if (ir.ok) {
      const info = await ir.json();
      $('hostLabel').textContent = (info.user || 'user') + '@' + (info.host || 'linux');
    }
  } catch (_) {}
  connectWS();
}

$('go').onclick = login;
$('pwd').addEventListener('keydown', e => { if (e.key === 'Enter') login(); });
$('clrBtn').onclick = () => { termText = ''; $('out').textContent = ''; sendRaw('clear\n'); $('out').focus(); };
$('out').addEventListener('click', () => {
  const sel = window.getSelection ? String(window.getSelection()) : '';
  if (!sel) $('out').focus();
});
window.addEventListener('paste', e => {
  if ($('login').style.display !== 'none') return;
  if (document.activeElement === $('cmdIn')) return;
  const txt = (e.clipboardData || window.clipboardData)?.getData('text') || '';
  if (txt) {
    e.preventDefault();
    sendRaw(txt);
    $('out').focus();
  }
});
$('reconnBtn').onclick = connectWS;

function submitCmd() {
  const val = $('cmdIn').value;
  if (val) {
    hist.push(val);
    if (hist.length > 50) hist.shift();
    histIdx = hist.length;
  }
  sendRaw(val + '\n');
  $('cmdIn').value = '';
  $('cmdIn').focus();
}

$('sendBtn').onclick = submitCmd;
$('cmdIn').addEventListener('keydown', e => {
  if (e.key === 'Enter') {
    e.preventDefault();
    submitCmd();
  } else if (e.key === 'ArrowUp' && hist.length) {
    e.preventDefault();
    if (histIdx > 0) histIdx--;
    $('cmdIn').value = hist[histIdx] || '';
  } else if (e.key === 'ArrowDown' && hist.length) {
    e.preventDefault();
    if (histIdx < hist.length - 1) {
      histIdx++;
      $('cmdIn').value = hist[histIdx] || '';
    } else {
      histIdx = hist.length;
      $('cmdIn').value = '';
    }
  } else if (e.ctrlKey && e.key.toLowerCase() === 'c' && $('cmdIn').value === '') {
    e.preventDefault();
    sendRaw('\x03');
  }
});

$('out').addEventListener('keydown', e => {
  if (e.ctrlKey || e.metaKey) {
    const k = e.key.toLowerCase();
    if (k === 'c') {
      const sel = window.getSelection ? String(window.getSelection()) : '';
      if (sel) return;
      e.preventDefault();
      sendRaw('\x03');
      return;
    }
    if (k === 'd') { e.preventDefault(); sendRaw('\x04'); return; }
    if (k === 'l') { e.preventDefault(); termText = ''; $('out').textContent = ''; sendRaw('\x0c'); return; }
    return;
  }
  if (e.key === 'Enter') { e.preventDefault(); sendRaw('\n'); }
  else if (e.key === 'Backspace') { e.preventDefault(); sendRaw('\x7f'); }
  else if (e.key === 'Tab') { e.preventDefault(); sendRaw('\t'); }
  else if (e.key === 'ArrowUp') { e.preventDefault(); sendRaw('\x1b[A'); }
  else if (e.key === 'ArrowDown') { e.preventDefault(); sendRaw('\x1b[B'); }
  else if (e.key === 'ArrowRight') { e.preventDefault(); sendRaw('\x1b[C'); }
  else if (e.key === 'ArrowLeft') { e.preventDefault(); sendRaw('\x1b[D'); }
  else if (e.key.length === 1) { e.preventDefault(); sendRaw(e.key); }
});

document.querySelectorAll('.quick button').forEach(btn => {
  btn.onclick = () => {
    const raw = btn.getAttribute('data-k').replace(/\\x([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16))).replace(/\\t/g, '\t');
    sendRaw(raw);
    $('out').focus();
  };
});

async function uploadFiles(files) {
  for (const file of files) {
    await new Promise(resolve => {
      const fd = new FormData();
      fd.append('file', file);
      const xhr = new XMLHttpRequest();
      xhr.open('POST', '/api/upload?token=' + encodeURIComponent(sessionToken));
      xhr.upload.onprogress = e => {
        if (e.lengthComputable) {
          const pct = Math.round((e.loaded / e.total) * 100);
          showToast('上传 ' + file.name + ' ' + pct + '%', 60000);
        }
      };
      xhr.onload = () => {
        try {
          const res = JSON.parse(xhr.responseText || '{}');
          if (xhr.status >= 200 && xhr.status < 300) {
            const first = (res.saved && res.saved[0]) || {};
            if (first.split && first.parts) {
              showToast('已分卷保存 ' + first.parts.length + ' 份到 ' + (res.dir || ''), 6500);
            } else {
              showToast('已上传到: ' + (first.path || ((res.dir ? res.dir + '/' : '') + file.name)), 6000);
            }
          } else {
            showToast('上传失败: ' + (res.error || xhr.status), 4500);
          }
        } catch (_) {
          showToast('上传完成', 3000);
        }
        resolve();
      };
      xhr.onerror = () => { showToast('上传网络错误', 4000); resolve(); };
      xhr.send(fd);
    });
  }
}

$('upBtn').onclick = () => $('fileInput').click();
$('fileInput').onchange = () => {
  const files = Array.from($('fileInput').files || []);
  $('fileInput').value = '';
  if (files.length) uploadFiles(files);
};

let dragDepth = 0;
function hasDraggedFiles(e) {
  return e.dataTransfer && e.dataTransfer.types && Array.from(e.dataTransfer.types).includes('Files');
}
window.addEventListener('dragenter', e => {
  if ($('login').style.display !== 'none' || !hasDraggedFiles(e)) return;
  e.preventDefault();
  dragDepth++;
  $('dropOverlay').style.display = 'flex';
});
window.addEventListener('dragover', e => {
  if ($('login').style.display !== 'none' || !hasDraggedFiles(e)) return;
  e.preventDefault();
});
window.addEventListener('dragleave', e => {
  if ($('login').style.display !== 'none' || !hasDraggedFiles(e)) return;
  e.preventDefault();
  dragDepth = Math.max(0, dragDepth - 1);
  if (dragDepth === 0) $('dropOverlay').style.display = 'none';
});
window.addEventListener('drop', e => {
  if ($('login').style.display !== 'none' || !hasDraggedFiles(e)) return;
  e.preventDefault();
  dragDepth = 0;
  $('dropOverlay').style.display = 'none';
  const files = Array.from((e.dataTransfer && e.dataTransfer.files) || []);
  if (files.length) uploadFiles(files);
});
</script>
</body>
</html>`
