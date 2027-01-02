//go:build windows

package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"image"
	"image/jpeg"
	"io"
	"log"
	"net"
	"net/http"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	defaultRDPPort   = 5980
	rdpMaxFailures   = 5
	rdpLockoutPeriod = 10 * time.Minute
	rdpSessionTTL    = 12 * time.Hour

	smCXScreen = 0
	smCYScreen = 1
	srcCopy    = 0x00CC0020
	biRGB      = 0

	mouseEventLeftDown   = 0x0002
	mouseEventLeftUp     = 0x0004
	mouseEventRightDown  = 0x0008
	mouseEventRightUp    = 0x0010
	mouseEventMiddleDown = 0x0020
	mouseEventMiddleUp   = 0x0040
	mouseEventWheel      = 0x0800
	keyEventKeyUp        = 0x0002
)

var (
	rdpUser32 = syscall.NewLazyDLL("user32.dll")
	rdpGdi32  = syscall.NewLazyDLL("gdi32.dll")

	procGetSystemMetrics = rdpUser32.NewProc("GetSystemMetrics")
	procGetDC            = rdpUser32.NewProc("GetDC")
	procReleaseDC        = rdpUser32.NewProc("ReleaseDC")
	procSetCursorPos     = rdpUser32.NewProc("SetCursorPos")
	procMouseEvent       = rdpUser32.NewProc("mouse_event")
	procKeybdEvent       = rdpUser32.NewProc("keybd_event")

	procCreateCompatibleDC     = rdpGdi32.NewProc("CreateCompatibleDC")
	procDeleteDC               = rdpGdi32.NewProc("DeleteDC")
	procCreateCompatibleBitmap = rdpGdi32.NewProc("CreateCompatibleBitmap")
	procSelectObject           = rdpGdi32.NewProc("SelectObject")
	procDeleteObject           = rdpGdi32.NewProc("DeleteObject")
	procBitBlt                 = rdpGdi32.NewProc("BitBlt")
	procGetDIBits              = rdpGdi32.NewProc("GetDIBits")
)

type bitmapInfoHeader struct {
	BiSize          uint32
	BiWidth         int32
	BiHeight        int32
	BiPlanes        uint16
	BiBitCount      uint16
	BiCompression   uint32
	BiSizeImage     uint32
	BiXPelsPerMeter int32
	BiYPelsPerMeter int32
	BiClrUsed       uint32
	BiClrImportant  uint32
}

type rdpLoginState struct {
	Failures int
	LockedTo time.Time
}

type rdpServer struct {
	password string
	mu       sync.Mutex
	attempts map[string]*rdpLoginState
	sessions map[string]time.Time
}

func (a *Agent) maybeStartRemoteDesktop(virtualIP string) {
	if !a.cfg.RemoteDesktopEnabled {
		return
	}
	pwd := strings.TrimSpace(a.cfg.RemoteDesktopPassword)
	if pwd == "" {
		log.Printf("[RDP] remote_desktop_enabled=true but password is empty; disabled for safety")
		return
	}
	port := a.cfg.RemoteDesktopPort
	if port < 1 || port > 65535 {
		port = defaultRDPPort
	}
	addr := fmt.Sprintf("%s:%d", virtualIP, port)
	srv := &rdpServer{
		password: pwd,
		attempts: make(map[string]*rdpLoginState),
		sessions: make(map[string]time.Time),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", srv.handleIndex)
	mux.HandleFunc("/api/login", srv.handleLogin)
	mux.HandleFunc("/ws/rdp", srv.handleWS)

	go func() {
		// Add a scoped inbound firewall rule strictly for this virtual IP and port
		ruleName := "DF-5C P2P Remote Desktop"
		_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name="+ruleName).Run()
		if out, ferr := exec.Command("netsh", "advfirewall", "firewall", "add", "rule",
			"name="+ruleName, "dir=in", "action=allow", "protocol=TCP",
			fmt.Sprintf("localport=%d", port), "localip="+virtualIP, "profile=any").CombinedOutput(); ferr != nil {
			log.Printf("[RDP] firewall rule note: %v (%s)", ferr, strings.TrimSpace(string(out)))
		}

		var ln net.Listener
		var err error
		for i := 0; i < 15; i++ {
			ln, err = net.Listen("tcp", addr)
			if err == nil {
				break
			}
			time.Sleep(1 * time.Second)
		}
		if err != nil {
			log.Printf("[RDP] failed to listen on %s after retries: %v", addr, err)
			return
		}
		log.Printf("[RDP] built-in remote desktop listening on http://%s (virtual IP only)", addr)
		if err := http.Serve(ln, mux); err != nil {
			log.Printf("[RDP] server stopped: %v", err)
		}
	}()
}

func rdpClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *rdpServer) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ip := rdpClientIP(r)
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
	_ = json.NewEncoder(w).Encode(map[string]string{"token": token})
}

func (s *rdpServer) validToken(token string) bool {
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

func (s *rdpServer) handleWS(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	if !s.validToken(token) {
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

	var writeMu sync.Mutex
	done := make(chan struct{})

	// Frame sender goroutine (~12 FPS JPEG)
	go func() {
		defer close(done)
		ticker := time.NewTicker(85 * time.Millisecond)
		defer ticker.Stop()
		for range ticker.C {
			jpg, err := captureScreenJPEG(60)
			if err != nil {
				return
			}
			writeMu.Lock()
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			err = writeWSFrame(conn, 2, jpg)
			writeMu.Unlock()
			if err != nil {
				return
			}
		}
	}()

	// Control event reader
	br := rw.Reader
	for {
		opcode, payload, err := readWSFrame(br)
		if err != nil || opcode == 8 {
			return
		}
		if opcode == 9 { // ping -> pong
			writeMu.Lock()
			_ = writeWSFrame(conn, 10, payload)
			writeMu.Unlock()
			continue
		}
		if opcode != 1 {
			continue
		}
		var ev rdpInputEvent
		if err := json.Unmarshal(payload, &ev); err != nil {
			continue
		}
		applyInputEvent(ev)
	}
}

type rdpInputEvent struct {
	Type  string  `json:"type"`
	X     float64 `json:"x"`
	Y     float64 `json:"y"`
	Btn   string  `json:"btn"`
	Delta int32   `json:"delta"`
	VK    uint32  `json:"vk"`
}

func captureScreenJPEG(quality int) ([]byte, error) {
	sw, _, _ := procGetSystemMetrics.Call(smCXScreen)
	sh, _, _ := procGetSystemMetrics.Call(smCYScreen)
	w, h := int(sw), int(sh)
	if w <= 0 || h <= 0 {
		return nil, fmt.Errorf("invalid screen size %dx%d", w, h)
	}
	hdc, _, _ := procGetDC.Call(0)
	if hdc == 0 {
		return nil, fmt.Errorf("GetDC failed")
	}
	defer procReleaseDC.Call(0, hdc)

	memDC, _, _ := procCreateCompatibleDC.Call(hdc)
	if memDC == 0 {
		return nil, fmt.Errorf("CreateCompatibleDC failed")
	}
	defer procDeleteDC.Call(memDC)

	bmp, _, _ := procCreateCompatibleBitmap.Call(hdc, uintptr(w), uintptr(h))
	if bmp == 0 {
		return nil, fmt.Errorf("CreateCompatibleBitmap failed")
	}
	defer procDeleteObject.Call(bmp)

	old, _, _ := procSelectObject.Call(memDC, bmp)
	defer procSelectObject.Call(memDC, old)

	ok, _, _ := procBitBlt.Call(memDC, 0, 0, uintptr(w), uintptr(h), hdc, 0, 0, srcCopy)
	if ok == 0 {
		return nil, fmt.Errorf("BitBlt failed")
	}

	var bi bitmapInfoHeader
	bi.BiSize = uint32(unsafe.Sizeof(bi))
	bi.BiWidth = int32(w)
	bi.BiHeight = -int32(h) // top-down DIB
	bi.BiPlanes = 1
	bi.BiBitCount = 32
	bi.BiCompression = biRGB

	buf := make([]byte, w*h*4)
	ret, _, _ := procGetDIBits.Call(memDC, bmp, 0, uintptr(h), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&bi)), 0)
	if ret == 0 {
		return nil, fmt.Errorf("GetDIBits failed")
	}

	// Convert BGRA -> RGBA for stdlib image/jpeg
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	pix := img.Pix
	for i := 0; i < len(buf); i += 4 {
		pix[i+0] = buf[i+2] // R
		pix[i+1] = buf[i+1] // G
		pix[i+2] = buf[i+0] // B
		pix[i+3] = 255      // A
	}

	var out bytes.Buffer
	if err := jpeg.Encode(&out, img, &jpeg.Options{Quality: quality}); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func applyInputEvent(ev rdpInputEvent) {
	sw, _, _ := procGetSystemMetrics.Call(smCXScreen)
	sh, _, _ := procGetSystemMetrics.Call(smCYScreen)
	w, h := float64(sw), float64(sh)
	if w <= 0 || h <= 0 {
		return
	}
	x := int(ev.X * w)
	y := int(ev.Y * h)
	if x < 0 {
		x = 0
	}
	if y < 0 {
		y = 0
	}
	switch ev.Type {
	case "move":
		procSetCursorPos.Call(uintptr(x), uintptr(y))
	case "down":
		procSetCursorPos.Call(uintptr(x), uintptr(y))
		switch ev.Btn {
		case "right":
			procMouseEvent.Call(mouseEventRightDown, 0, 0, 0, 0)
		case "middle":
			procMouseEvent.Call(mouseEventMiddleDown, 0, 0, 0, 0)
		default:
			procMouseEvent.Call(mouseEventLeftDown, 0, 0, 0, 0)
		}
	case "up":
		procSetCursorPos.Call(uintptr(x), uintptr(y))
		switch ev.Btn {
		case "right":
			procMouseEvent.Call(mouseEventRightUp, 0, 0, 0, 0)
		case "middle":
			procMouseEvent.Call(mouseEventMiddleUp, 0, 0, 0, 0)
		default:
			procMouseEvent.Call(mouseEventLeftUp, 0, 0, 0, 0)
		}
	case "wheel":
		procMouseEvent.Call(mouseEventWheel, 0, 0, uintptr(int32(ev.Delta)), 0)
	case "keydown":
		if ev.VK > 0 && ev.VK < 256 {
			procKeybdEvent.Call(uintptr(ev.VK), 0, 0, 0)
		}
	case "keyup":
		if ev.VK > 0 && ev.VK < 256 {
			procKeybdEvent.Call(uintptr(ev.VK), 0, keyEventKeyUp, 0)
		}
	}
}

func writeWSFrame(w io.Writer, opcode byte, payload []byte) error {
	header := make([]byte, 0, 10)
	header = append(header, 0x80|opcode)
	n := len(payload)
	if n < 126 {
		header = append(header, byte(n))
	} else if n <= 65535 {
		header = append(header, 126, byte(n>>8), byte(n))
	} else {
		var l [8]byte
		binary.BigEndian.PutUint64(l[:], uint64(n))
		header = append(header, 127)
		header = append(header, l[:]...)
	}
	if _, err := w.Write(header); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

func readWSFrame(br *bufio.Reader) (byte, []byte, error) {
	b1, err := br.ReadByte()
	if err != nil {
		return 0, nil, err
	}
	b2, err := br.ReadByte()
	if err != nil {
		return 0, nil, err
	}
	opcode := b1 & 0x0f
	masked := (b2 & 0x80) != 0
	length := uint64(b2 & 0x7f)
	if length == 126 {
		var ext [2]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	} else if length == 127 {
		var ext [8]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return 0, nil, err
		}
		length = binary.BigEndian.Uint64(ext[:])
	}
	if length > 1024*1024 {
		return 0, nil, fmt.Errorf("frame too large")
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(br, mask[:]); err != nil {
			return 0, nil, err
		}
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(br, payload); err != nil {
		return 0, nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return opcode, payload, nil
}

func (s *rdpServer) handleIndex(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(rdpViewerHTML))
}

const rdpViewerHTML = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>DF-5C P2P 远程桌面</title>
<style>
  *{box-sizing:border-box}
  html,body{margin:0;height:100%;background:#0b1120;color:#e2e8f0;font-family:-apple-system,"Microsoft YaHei UI",sans-serif;overflow:hidden}
  #login{position:fixed;inset:0;display:flex;align-items:center;justify-content:center;background:#0f172a}
  .box{width:340px;background:#1e293b;border:1px solid #334155;border-radius:12px;padding:24px;box-shadow:0 20px 50px rgba(0,0,0,.45)}
  h2{margin:0 0 6px;font-size:18px}
  p{margin:0 0 16px;font-size:13px;color:#94a3b8}
  input{width:100%;padding:10px 12px;border-radius:8px;border:1px solid #334155;background:#0f172a;color:#fff;font-size:14px;outline:none}
  button{width:100%;margin-top:12px;padding:10px;border:0;border-radius:8px;background:#2563eb;color:#fff;font-weight:600;font-size:14px;cursor:pointer}
  button:hover{background:#1d4ed8}
  #err{min-height:18px;margin-top:8px;font-size:12px;color:#fca5a5}
  #stage{position:fixed;inset:0;display:none;align-items:center;justify-content:center;background:#000}
  #screen{max-width:100%;max-height:100%;outline:none;cursor:crosshair;user-select:none}
  #bar{position:fixed;top:8px;left:50%;transform:translateX(-50%);background:rgba(15,23,42,.82);border:1px solid #334155;border-radius:999px;padding:4px 12px;font-size:12px;color:#cbd5e1;display:none;z-index:10}
</style>
</head>
<body>
<div id="login">
  <div class="box">
    <h2>DF-5C P2P 远程桌面</h2>
    <p>输入被控端设置的密码即可直接控制</p>
    <input id="pwd" type="password" placeholder="被控密码" autofocus>
    <button id="go">连接桌面</button>
    <div id="err"></div>
  </div>
</div>
<div id="bar">已连接 · 点击画面后可使用鼠标与键盘</div>
<div id="stage"><img id="screen" tabindex="0" draggable="false" alt=""></div>
<script>
const pwdEl = document.getElementById('pwd');
const errEl = document.getElementById('err');
const img = document.getElementById('screen');
let ws = null, lastUrl = null;

async function login() {
  errEl.textContent = '';
  const r = await fetch('/api/login', {
    method: 'POST',
    headers: {'Content-Type':'application/json'},
    body: JSON.stringify({password: pwdEl.value})
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok || !d.token) {
    errEl.textContent = d.error || '登录失败';
    return;
  }
  document.getElementById('login').style.display = 'none';
  document.getElementById('stage').style.display = 'flex';
  document.getElementById('bar').style.display = 'block';
  startWS(d.token);
}

function btnName(b) { return b === 2 ? 'right' : (b === 1 ? 'middle' : 'left'); }
function norm(e) {
  const r = img.getBoundingClientRect();
  return {
    x: Math.max(0, Math.min(1, (e.clientX - r.left) / (r.width || 1))),
    y: Math.max(0, Math.min(1, (e.clientY - r.top) / (r.height || 1)))
  };
}
function send(obj) { if (ws && ws.readyState === 1) ws.send(JSON.stringify(obj)); }

function startWS(token) {
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  ws = new WebSocket(proto + '://' + location.host + '/ws/rdp?token=' + encodeURIComponent(token));
  ws.binaryType = 'blob';
  ws.onmessage = e => {
    const url = URL.createObjectURL(e.data);
    img.src = url;
    if (lastUrl) URL.revokeObjectURL(lastUrl);
    lastUrl = url;
  };
  ws.onclose = () => {
    document.getElementById('bar').textContent = '连接已断开，刷新页面重试';
  };
}

img.addEventListener('contextmenu', e => e.preventDefault());
img.addEventListener('mousemove', e => { const p = norm(e); send({type:'move', x:p.x, y:p.y}); });
img.addEventListener('mousedown', e => { img.focus(); const p = norm(e); send({type:'down', x:p.x, y:p.y, btn:btnName(e.button)}); });
img.addEventListener('mouseup', e => { const p = norm(e); send({type:'up', x:p.x, y:p.y, btn:btnName(e.button)}); });
img.addEventListener('wheel', e => { e.preventDefault(); send({type:'wheel', delta: e.deltaY < 0 ? 120 : -120}); }, {passive:false});
window.addEventListener('keydown', e => { if (ws && ws.readyState === 1) { e.preventDefault(); send({type:'keydown', vk: e.keyCode}); } });
window.addEventListener('keyup', e => { if (ws && ws.readyState === 1) { e.preventDefault(); send({type:'keyup', vk: e.keyCode}); } });

document.getElementById('go').onclick = login;
pwdEl.addEventListener('keydown', e => { if (e.key === 'Enter') login(); });
</script>
</body>
</html>`
