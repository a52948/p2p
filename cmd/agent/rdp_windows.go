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
	captureBlt = 0x40000000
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
	rdpKernel32 = syscall.NewLazyDLL("kernel32.dll")
	rdpGdi32  = syscall.NewLazyDLL("gdi32.dll")

	procGetSystemMetrics = rdpUser32.NewProc("GetSystemMetrics")
	procGetDC            = rdpUser32.NewProc("GetDC")
	procReleaseDC        = rdpUser32.NewProc("ReleaseDC")
	procSetCursorPos     = rdpUser32.NewProc("SetCursorPos")
	procMouseEvent       = rdpUser32.NewProc("mouse_event")
	procKeybdEvent         = rdpUser32.NewProc("keybd_event")
	procOpenClipboard      = rdpUser32.NewProc("OpenClipboard")
	procCloseClipboard     = rdpUser32.NewProc("CloseClipboard")
	procEmptyClipboard     = rdpUser32.NewProc("EmptyClipboard")
	procSetClipboardData   = rdpUser32.NewProc("SetClipboardData")
	procGlobalAlloc        = rdpKernel32.NewProc("GlobalAlloc")
	procGlobalLock         = rdpKernel32.NewProc("GlobalLock")
	procGlobalUnlock       = rdpKernel32.NewProc("GlobalUnlock")
	procGlobalFree         = rdpKernel32.NewProc("GlobalFree")
	procSetProcessDPIAware = rdpUser32.NewProc("SetProcessDPIAware")
	rdpDPIOnce             sync.Once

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
	attempts      map[string]*rdpLoginState
	sessions      map[string]time.Time
	activeViewers int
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
	mux.HandleFunc("/api/upload", func(w http.ResponseWriter, r *http.Request) { handleRDPUpload(w, r, srv.validToken) })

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

	rdpDPIOnce.Do(func() { _, _, _ = procSetProcessDPIAware.Call() })
	viewerIP := rdpClientIP(r)
	s.mu.Lock()
	s.activeViewers++
	curActive := s.activeViewers
	s.mu.Unlock()
	log.Printf("[RDP] viewer connected from %s (active=%d)", viewerIP, curActive)
	defer func() {
		s.mu.Lock()
		if s.activeViewers > 0 {
			s.activeViewers--
		}
		remActive := s.activeViewers
		s.mu.Unlock()
		log.Printf("[RDP] viewer disconnected from %s (active=%d)", viewerIP, remActive)
	}()

	var qmu sync.Mutex
	capW, capQ := 1920, 78
	getCap := func() (int, int) {
		qmu.Lock()
		defer qmu.Unlock()
		return capW, capQ
	}
	setCap := func(w, q int, mode string) {
		qmu.Lock()
		if w > 0 {
			if w < 640 {
				w = 640
			} else if w > 3840 {
				w = 3840
			}
			capW = w
		}
		if q > 0 {
			if q < 40 {
				q = 40
			} else if q > 92 {
				q = 92
			}
			capQ = q
		} else if mode == "hd" {
			capQ = 86
		} else if mode == "std" {
			capQ = 76
		}
		qmu.Unlock()
	}
	frameWake := make(chan struct{}, 1)
	stopSend := make(chan struct{})
	defer close(stopSend)
	wakeFrame := func() {
		select {
		case frameWake <- struct{}{}:
		default:
		}
	}

	// Frame sender goroutine (~12 FPS with dirty-frame skip & immediate wake on input)
	go func() {
		defer close(done)
		capState := &rdpCaptureState{}
		sendOne := func(force bool) error {
			mw, q := getCap()
			jpg, skipped, err := capState.captureJPEG(q, mw, force)
			if err != nil {
				log.Printf("[RDP] captureScreenJPEG error: %v", err)
				return err
			}
			if skipped {
				return nil
			}
			writeMu.Lock()
			_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
			err = writeWSFrame(conn, 2, jpg)
			writeMu.Unlock()
			if err != nil {
				log.Printf("[RDP] writeWSFrame error: %v", err)
			}
			return err
		}
		if err := sendOne(true); err != nil {
			return
		}
		ticker := time.NewTicker(80 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopSend:
				return
			case <-ticker.C:
				if err := sendOne(false); err != nil {
					return
				}
			case <-frameWake:
				if err := sendOne(false); err != nil {
					return
				}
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
		if ev.Type == "quality" || ev.Type == "viewport" {
			setCap(ev.Width, ev.Quality, ev.Mode)
			wakeFrame()
			continue
		}
		applyInputEvent(ev)
		if ev.Type == "down" || ev.Type == "up" || ev.Type == "wheel" || ev.Type == "keydown" || ev.Type == "paste" {
			wakeFrame()
		}
	}
}

type rdpInputEvent struct {
	Type  string  `json:"type"`
	X     float64 `json:"x"`
	Y     float64 `json:"y"`
	Btn   string  `json:"btn"`
	Delta int32   `json:"delta"`
	VK    uint32  `json:"vk"`
	Text  string  `json:"text,omitempty"`
	Mode    string `json:"mode,omitempty"`
	Width   int    `json:"width,omitempty"`
	Quality int    `json:"quality,omitempty"`
}

type rdpCaptureState struct {
	buf      []byte
	img      *image.RGBA
	out      bytes.Buffer
	lastHash uint64
	lastW    int
	lastQ    int
	lastSent time.Time
}

func sampleBGRAHash(buf []byte) uint64 {
	var h uint64 = 14695981039346656037
	const prime uint64 = 1099511628211
	// Sample every ~97th pixel for microsecond dirty-frame detection
	step := 97 * 4
	for i := 0; i+3 < len(buf); i += step {
		v := uint64(buf[i]) | (uint64(buf[i+1]) << 8) | (uint64(buf[i+2]) << 16)
		h ^= v
		h *= prime
	}
	return h
}

func (cs *rdpCaptureState) captureJPEG(quality, maxW int, force bool) ([]byte, bool, error) {
	sw, _, _ := procGetSystemMetrics.Call(smCXScreen)
	sh, _, _ := procGetSystemMetrics.Call(smCYScreen)
	w, h := int(sw), int(sh)
	if w <= 0 || h <= 0 {
		return nil, false, fmt.Errorf("invalid screen size %dx%d", w, h)
	}
	hdc, _, _ := procGetDC.Call(0)
	if hdc == 0 {
		return nil, false, fmt.Errorf("GetDC failed")
	}
	defer procReleaseDC.Call(0, hdc)

	memDC, _, _ := procCreateCompatibleDC.Call(hdc)
	if memDC == 0 {
		return nil, false, fmt.Errorf("CreateCompatibleDC failed")
	}
	defer procDeleteDC.Call(memDC)

	bmp, _, _ := procCreateCompatibleBitmap.Call(hdc, uintptr(w), uintptr(h))
	if bmp == 0 {
		return nil, false, fmt.Errorf("CreateCompatibleBitmap failed")
	}
	defer procDeleteObject.Call(bmp)

	old, _, _ := procSelectObject.Call(memDC, bmp)
	ok, _, _ := procBitBlt.Call(memDC, 0, 0, uintptr(w), uintptr(h), hdc, 0, 0, srcCopy|captureBlt)
	// Win32 GDI requirement: deselect bmp from memDC before calling GetDIBits!
	procSelectObject.Call(memDC, old)
	if ok == 0 {
		return nil, false, fmt.Errorf("BitBlt failed")
	}

	var bi bitmapInfoHeader
	bi.BiSize = uint32(unsafe.Sizeof(bi))
	bi.BiWidth = int32(w)
	bi.BiHeight = -int32(h) // top-down DIB
	bi.BiPlanes = 1
	bi.BiBitCount = 32
	bi.BiCompression = biRGB

	need := w * h * 4
	if cap(cs.buf) < need {
		cs.buf = make([]byte, need)
	} else {
		cs.buf = cs.buf[:need]
	}
	ret, _, _ := procGetDIBits.Call(memDC, bmp, 0, uintptr(h), uintptr(unsafe.Pointer(&cs.buf[0])), uintptr(unsafe.Pointer(&bi)), 0)
	if ret == 0 {
		return nil, false, fmt.Errorf("GetDIBits failed")
	}

	hash := sampleBGRAHash(cs.buf)
	if !force && hash == cs.lastHash && maxW == cs.lastW && quality == cs.lastQ && time.Since(cs.lastSent) < 1500*time.Millisecond {
		return nil, true, nil
	}

	outW, outH := w, h
	if maxW > 0 && outW > maxW {
		outH = h * maxW / w
		outW = maxW
	}
	if cs.img == nil || cs.img.Bounds().Dx() != outW || cs.img.Bounds().Dy() != outH {
		cs.img = image.NewRGBA(image.Rect(0, 0, outW, outH))
	}
	pix := cs.img.Pix
	buf := cs.buf
	if outW == w && outH == h {
		for i := 0; i < len(buf); i += 4 {
			pix[i+0] = buf[i+2] // R
			pix[i+1] = buf[i+1] // G
			pix[i+2] = buf[i+0] // B
			pix[i+3] = 255      // A
		}
	} else {
		for y := 0; y < outH; y++ {
			sy := y * h / outH
			rowDst := y * outW * 4
			rowSrc := sy * w * 4
			for x := 0; x < outW; x++ {
				sx := x * w / outW
				si := rowSrc + sx*4
				di := rowDst + x*4
				pix[di+0] = buf[si+2]
				pix[di+1] = buf[si+1]
				pix[di+2] = buf[si+0]
				pix[di+3] = 255
			}
		}
	}

	cs.out.Reset()
	if err := jpeg.Encode(&cs.out, cs.img, &jpeg.Options{Quality: quality}); err != nil {
		return nil, false, err
	}
	cs.lastHash = hash
	cs.lastW = maxW
	cs.lastQ = quality
	cs.lastSent = time.Now()
	return cs.out.Bytes(), false, nil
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
	case "paste":
		if ev.Text != "" {
			if err := setWindowsClipboardText(ev.Text); err != nil {
				log.Printf("[RDP] clipboard error: %v", err)
				return
			}
			time.Sleep(30 * time.Millisecond)
			const vkControl = 0x11
			const vkV = 0x56
			procKeybdEvent.Call(vkControl, 0, 0, 0)
			procKeybdEvent.Call(vkV, 0, 0, 0)
			procKeybdEvent.Call(vkV, 0, keyEventKeyUp, 0)
			procKeybdEvent.Call(vkControl, 0, keyEventKeyUp, 0)
		}
	}
}

func setWindowsClipboardText(text string) error {
	utf16, err := syscall.UTF16FromString(text)
	if err != nil {
		return err
	}
	const gmemMoveable = 0x0002
	const cfUnicodeText = 13
	byteLen := uintptr(len(utf16) * 2)
	hMem, _, _ := procGlobalAlloc.Call(gmemMoveable, byteLen)
	if hMem == 0 {
		return fmt.Errorf("GlobalAlloc failed")
	}
	ptr, _, _ := procGlobalLock.Call(hMem)
	if ptr == 0 {
		procGlobalFree.Call(hMem)
		return fmt.Errorf("GlobalLock failed")
	}
	dst := unsafe.Slice((*uint16)(unsafe.Pointer(ptr)), len(utf16))
	copy(dst, utf16)
	procGlobalUnlock.Call(hMem)

	opened := false
	for i := 0; i < 5; i++ {
		if r, _, _ := procOpenClipboard.Call(0); r != 0 {
			opened = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !opened {
		procGlobalFree.Call(hMem)
		return fmt.Errorf("OpenClipboard failed")
	}
	defer procCloseClipboard.Call()
	procEmptyClipboard.Call()
	if r, _, _ := procSetClipboardData.Call(cfUnicodeText, hMem); r == 0 {
		procGlobalFree.Call(hMem)
		return fmt.Errorf("SetClipboardData failed")
	}
	return nil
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
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,viewport-fit=cover">
<title>DF-5C P2P 远程桌面</title>
<style>
  *{box-sizing:border-box}
  html,body{margin:0;width:100%;height:100%;height:100dvh;background:#0b1120;color:#e2e8f0;font-family:-apple-system,"Microsoft YaHei UI",sans-serif;overflow:hidden}
  #login{position:fixed;inset:0;display:flex;align-items:center;justify-content:center;background:#0f172a;padding:16px}
  .box{width:min(340px,100%);background:#1e293b;border:1px solid #334155;border-radius:12px;padding:24px;box-shadow:0 20px 50px rgba(0,0,0,.45)}
  h2{margin:0 0 6px;font-size:18px}
  p{margin:0 0 16px;font-size:13px;color:#94a3b8}
  input{width:100%;padding:10px 12px;border-radius:8px;border:1px solid #334155;background:#0f172a;color:#fff;font-size:14px;outline:none}
  button{width:100%;margin-top:12px;padding:10px;border:0;border-radius:8px;background:#2563eb;color:#fff;font-weight:600;font-size:14px;cursor:pointer}
  button:hover{background:#1d4ed8}
  #err{min-height:18px;margin-top:8px;font-size:12px;color:#fca5a5}
  #stage{position:fixed;inset:0;display:none;align-items:center;justify-content:center;background:#000;overflow:hidden}
  #screen{width:100%;height:100%;object-fit:contain;image-rendering:auto;outline:none;cursor:default;user-select:none;touch-action:none;-webkit-touch-callout:none}
  #stage.rotated{top:50%;left:50%;right:auto;bottom:auto;width:100dvh;width:100vh;height:100vw;transform:translate(-50%,-50%) rotate(90deg);transform-origin:center center}
  #tools{position:fixed;top:max(8px,env(safe-area-inset-top));right:max(10px,env(safe-area-inset-right));display:none;gap:6px;z-index:12}
  #tools button{width:auto;margin:0;padding:6px 10px;border-radius:999px;background:rgba(15,23,42,.82);border:1px solid #334155;color:#e2e8f0;font-size:13px;font-weight:500;backdrop-filter:blur(4px)}
  #tools button:active{background:#2563eb}
  #kbInput{position:fixed;opacity:0;width:1px;height:1px;top:-100px;left:-100px}
  #bar{position:fixed;top:max(8px,env(safe-area-inset-top));left:50%;transform:translateX(-50%);background:rgba(15,23,42,.82);border:1px solid #334155;border-radius:999px;padding:4px 12px;font-size:12px;color:#cbd5e1;display:none;z-index:10;transition:opacity .35s;pointer-events:none;white-space:nowrap}
  #bar.fade{opacity:0}
  #pasteModal{position:fixed;inset:0;display:none;align-items:center;justify-content:center;background:rgba(2,6,23,.68);z-index:20;padding:16px}
  #pasteBox{width:min(420px,100%);background:#1e293b;border:1px solid #334155;border-radius:12px;padding:16px;box-shadow:0 20px 50px rgba(0,0,0,.5)}
  #pasteBox textarea{width:100%;height:120px;padding:10px;border-radius:8px;border:1px solid #334155;background:#0f172a;color:#fff;font-size:14px;outline:none;resize:vertical;font-family:inherit}
  #pasteActs{display:flex;gap:8px;margin-top:10px}
  #pasteActs button{margin:0}
  #pasteCancel{background:#334155}
  #dropOverlay{position:fixed;inset:12px;display:none;align-items:center;justify-content:center;background:rgba(15,23,42,.82);border:2px dashed #38bdf8;border-radius:14px;color:#e0f2fe;font-size:18px;font-weight:600;z-index:40;pointer-events:none;backdrop-filter:blur(2px)}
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
<div id="bar">已连接 · 点击/拖拽操作，长按右键</div>
<div id="tools">
  <button id="rotBtn" type="button" title="横屏/竖屏切换">↻ 横屏</button>
  <button id="qBtn" type="button" title="切换画质：自动 / 省流 / 高清 / 原画">画质:自动</button>
  <button id="zoomBtn" type="button" title="放大/还原 (1×/2×)">🔍</button>
  <button id="fsBtn" type="button" title="全屏">⛶</button>
  <button id="upBtn" type="button" title="上传文件到被控端下载目录">↑</button>
  <button id="pasteBtn" type="button" title="发送/粘贴文本到远程桌面">📋</button>
  <button id="kbBtn" type="button" title="软键盘">⌨</button>
</div>
<input id="fileInput" type="file" multiple style="display:none">
<input id="kbInput" type="text" autocomplete="off" autocorrect="off" autocapitalize="off">
<div id="dropOverlay">松开鼠标上传文件到被控端下载目录</div>
<div id="stage"><img id="screen" tabindex="0" draggable="false" alt=""></div>
<div id="pasteModal">
  <div id="pasteBox">
    <h2 style="margin:0 0 6px;font-size:16px">发送 / 粘贴文本到远程桌面</h2>
    <p style="margin:0 0 10px;font-size:12px;color:#94a3b8">粘贴中文、密码或命令后，将写入被控端剪贴板并自动执行 Ctrl+V</p>
    <textarea id="pasteText" placeholder="在此长按粘贴或输入文本..."></textarea>
    <div id="pasteActs">
      <button id="pasteSend" type="button">发送并粘贴</button>
      <button id="pasteCancel" type="button">取消</button>
    </div>
  </div>
</div>
<script>
const pwdEl = document.getElementById('pwd');
const errEl = document.getElementById('err');
const stage = document.getElementById('stage');
const img = document.getElementById('screen');
const bar = document.getElementById('bar');
const tools = document.getElementById('tools');
const rotBtn = document.getElementById('rotBtn');
const qBtn = document.getElementById('qBtn');
const zoomBtn = document.getElementById('zoomBtn');
const fsBtn = document.getElementById('fsBtn');
const kbBtn = document.getElementById('kbBtn');
const upBtn = document.getElementById('upBtn');
const fileInput = document.getElementById('fileInput');
const pasteBtn = document.getElementById('pasteBtn');
const pasteModal = document.getElementById('pasteModal');
const pasteText = document.getElementById('pasteText');
const pasteSend = document.getElementById('pasteSend');
const pasteCancel = document.getElementById('pasteCancel');
const kbInput = document.getElementById('kbInput');
let ws = null, lastUrl = null, isRotated = false, barTimer = null, sessionToken = '', zoom = 1, panX = 0, panY = 0;

function showBar(msg, autoFade) {
  bar.textContent = msg;
  bar.style.display = 'block';
  bar.classList.remove('fade');
  clearTimeout(barTimer);
  if (autoFade) barTimer = setTimeout(() => bar.classList.add('fade'), 3500);
}

function applyZoom() {
  zoom = Math.max(1, Math.min(3, zoom));
  if (zoom <= 1.02) {
    zoom = 1;
    panX = 0;
    panY = 0;
  } else {
    const maxX = (stage.clientWidth * (zoom - 1)) / 2;
    const maxY = (stage.clientHeight * (zoom - 1)) / 2;
    panX = Math.max(-maxX, Math.min(maxX, panX));
    panY = Math.max(-maxY, Math.min(maxY, panY));
  }
  img.style.transform = zoom === 1 ? '' : ('translate(' + panX + 'px,' + panY + 'px) scale(' + zoom + ')');
  zoomBtn.textContent = zoom > 1 ? ('🔍 ' + zoom.toFixed(1) + '×') : '🔍';
  scheduleViewport();
}
function toggleZoom() {
  if (zoom > 1.05) { zoom = 1; panX = 0; panY = 0; }
  else { zoom = 2; panX = 0; panY = 0; }
  applyZoom();
}
document.addEventListener('fullscreenchange', () => { fitRotatedStage(); applyZoom(); });
function updateRotLabel() {
  rotBtn.textContent = isRotated ? '↺ 竖屏' : '↻ 横屏';
}

function fitRotatedStage() {
  if (!isRotated) {
    stage.style.width = '';
    stage.style.height = '';
    stage.classList.remove('rotated');
    return;
  }
  const vw = window.innerWidth;
  const vh = window.innerHeight;
  stage.style.width = vh + 'px';
  stage.style.height = vw + 'px';
  stage.classList.add('rotated');
}
window.addEventListener('resize', () => {
  if (isRotated && window.innerWidth > window.innerHeight) {
    isRotated = false;
    fitRotatedStage();
    updateRotLabel();
  } else if (isRotated) {
    fitRotatedStage();
  }
  scheduleViewport();
});

async function toggleRotate() {
  if (!isRotated) {
    try {
      const el = document.documentElement;
      if (!document.fullscreenElement && el.requestFullscreen) {
        await el.requestFullscreen().catch(() => {});
      }
      if (screen.orientation && screen.orientation.lock) {
        await screen.orientation.lock('landscape');
        if (window.innerWidth > window.innerHeight) {
          isRotated = false;
          fitRotatedStage();
          updateRotLabel();
          return;
        }
      }
    } catch (_) {}
    isRotated = true;
    fitRotatedStage();
    updateRotLabel();
  } else {
    isRotated = false;
    fitRotatedStage();
    updateRotLabel();
    try {
      if (screen.orientation && screen.orientation.unlock) screen.orientation.unlock();
    } catch (_) {}
  }
}

async function toggleFullscreen() {
  try {
    const el = document.documentElement;
    if (!document.fullscreenElement && el.requestFullscreen) {
      await el.requestFullscreen();
    } else if (document.fullscreenElement && document.exitFullscreen) {
      await document.exitFullscreen();
    } else if (!document.webkitFullscreenElement && el.webkitRequestFullscreen) {
      el.webkitRequestFullscreen();
    }
  } catch (_) {}
}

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
  stage.style.display = 'flex';
  tools.style.display = 'flex';
  showBar('已连接 · 点击/拖拽操作，长按右键', true);
  sessionToken = d.token;
  startWS(d.token);
}

function btnName(b) { return b === 2 ? 'right' : (b === 1 ? 'middle' : 'left'); }
function mapCoords(clientX, clientY) {
  const r = img.getBoundingClientRect();
  const nw = img.naturalWidth || 0;
  const nh = img.naturalHeight || 0;
  if (isRotated) {
    const bw = r.height || 1;
    const bh = r.width || 1;
    let drawW = bw, drawH = bh, offX = 0, offY = 0;
    if (nw > 0 && nh > 0) {
      const ir = nw / nh, br = bw / bh;
      if (br > ir) { drawW = bh * ir; offX = (bw - drawW) / 2; }
      else { drawH = bw / ir; offY = (bh - drawH) / 2; }
    }
    return {
      x: Math.max(0, Math.min(1, (clientY - r.top - offX) / (drawW || 1))),
      y: Math.max(0, Math.min(1, (r.right - clientX - offY) / (drawH || 1)))
    };
  }
  const bw = r.width || 1;
  const bh = r.height || 1;
  let drawW = bw, drawH = bh, offX = 0, offY = 0;
  if (nw > 0 && nh > 0) {
    const ir = nw / nh, br = bw / bh;
    if (br > ir) { drawW = bh * ir; offX = (bw - drawW) / 2; }
    else { drawH = bw / ir; offY = (bh - drawH) / 2; }
  }
  return {
    x: Math.max(0, Math.min(1, (clientX - r.left - offX) / (drawW || 1))),
    y: Math.max(0, Math.min(1, (clientY - r.top - offY) / (drawH || 1)))
  };
}
function norm(e) { return mapCoords(e.clientX, e.clientY); }
function send(obj) { if (ws && ws.readyState === 1) ws.send(JSON.stringify(obj)); }
const qPresets = [
  {id:'auto', label:'自动'},
  {id:'low',  label:'省流', width:1024, quality:50},
  {id:'hd',   label:'高清', width:1920, quality:82},
  {id:'raw',  label:'原画', width:3840, quality:92}
];
let qIdx = 0;
try {
  const savedQ = localStorage.getItem('df5c_rdp_quality');
  const fi = qPresets.findIndex(p => p.id === savedQ);
  if (fi >= 0) qIdx = fi;
} catch (_) {}
qBtn.textContent = '画质:' + qPresets[qIdx].label;

let vpTimer = null, lastVPKey = '';
function sendViewportNow() {
  if (!ws || ws.readyState !== 1) return;
  const preset = qPresets[qIdx];
  let targetW, quality;
  if (preset.id === 'auto') {
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const baseW = isRotated ? window.innerHeight : window.innerWidth;
    targetW = Math.round(Math.max(800, Math.min(3840, baseW * dpr * zoom)));
    quality = zoom > 1.2 ? 86 : 78;
  } else {
    targetW = preset.width;
    quality = preset.quality;
  }
  const key = preset.id + ':' + targetW + 'x' + quality;
  if (key === lastVPKey) return;
  lastVPKey = key;
  send({type:'viewport', width: targetW, quality: quality});
}
qBtn.addEventListener('click', () => {
  qIdx = (qIdx + 1) % qPresets.length;
  const preset = qPresets[qIdx];
  qBtn.textContent = '画质:' + preset.label;
  try { localStorage.setItem('df5c_rdp_quality', preset.id); } catch (_) {}
  lastVPKey = '';
  sendViewportNow();
  showBar('已切换画质：' + preset.label, true);
});
function scheduleViewport() {
  clearTimeout(vpTimer);
  vpTimer = setTimeout(sendViewportNow, 180);
}

function startWS(token) {
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  ws = new WebSocket(proto + '://' + location.host + '/ws/rdp?token=' + encodeURIComponent(token));
  ws.binaryType = 'blob';
  ws.onopen = () => { lastVPKey = ''; sendViewportNow(); };
  ws.onmessage = e => {
    const url = URL.createObjectURL(e.data);
    img.src = url;
    if (lastUrl) URL.revokeObjectURL(lastUrl);
    lastUrl = url;
  };
  ws.onclose = () => {
    showBar('连接已断开，刷新页面重试', false);
  };
}

function uploadRDPFiles(files) {
  if (!files || !files.length) return;
  if (!sessionToken) { showBar('请先登录后再上传', true); return; }
  const fd = new FormData();
  for (let i = 0; i < files.length; i++) fd.append('file', files[i]);
  const xhr = new XMLHttpRequest();
  xhr.open('POST', '/api/upload?token=' + encodeURIComponent(sessionToken), true);
  xhr.upload.onprogress = e => {
    if (e.lengthComputable) {
      const pct = Math.round((e.loaded / e.total) * 100);
      showBar('正在上传到下载目录... ' + pct + '%', false);
    }
  };
  xhr.onload = () => {
    let data = {};
    try { data = JSON.parse(xhr.responseText || '{}'); } catch (_) {}
    if (xhr.status >= 200 && xhr.status < 300 && data.ok) {
      const first = data.saved && data.saved[0];
      const label = data.count === 1 && first
        ? (first.split
            ? ('已自动切片保存: ' + first.name + ' (' + (first.parts ? first.parts.length : 2) + ' 卷，见 .merge.txt)')
            : ('已保存到下载目录: ' + first.name))
        : ('已上传 ' + data.count + ' 个文件到下载目录');
      showBar(label, true);
    } else {
      showBar('上传失败: ' + (data.error || ('HTTP ' + xhr.status)), true);
    }
  };
  xhr.onerror = () => showBar('上传失败：网络异常或连接已断开', true);
  showBar('正在准备上传...', false);
  xhr.send(fd);
}
upBtn.addEventListener('click', () => { fileInput.value = ''; fileInput.click(); });
fileInput.addEventListener('change', () => {
  if (fileInput.files && fileInput.files.length) uploadRDPFiles(fileInput.files);
});
const dropOverlay = document.getElementById('dropOverlay');
let dragDepth = 0;
function hasDraggedFiles(e) {
  return e.dataTransfer && e.dataTransfer.types && Array.from(e.dataTransfer.types).includes('Files');
}
window.addEventListener('dragenter', e => {
  if (!sessionToken || !hasDraggedFiles(e)) return;
  e.preventDefault();
  dragDepth++;
  dropOverlay.style.display = 'flex';
});
window.addEventListener('dragover', e => {
  if (!sessionToken || !hasDraggedFiles(e)) return;
  e.preventDefault();
});
window.addEventListener('dragleave', e => {
  if (!sessionToken || !hasDraggedFiles(e)) return;
  e.preventDefault();
  dragDepth = Math.max(0, dragDepth - 1);
  if (dragDepth === 0) dropOverlay.style.display = 'none';
});
window.addEventListener('drop', e => {
  if (!sessionToken || !hasDraggedFiles(e)) return;
  e.preventDefault();
  dragDepth = 0;
  dropOverlay.style.display = 'none';
  if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length) uploadRDPFiles(e.dataTransfer.files);
});
zoomBtn.addEventListener('click', toggleZoom);
rotBtn.addEventListener('click', toggleRotate);
fsBtn.addEventListener('click', toggleFullscreen);
img.addEventListener('contextmenu', e => e.preventDefault());
img.addEventListener('mousemove', e => { const p = norm(e); send({type:'move', x:p.x, y:p.y}); });
img.addEventListener('mousedown', e => { img.focus(); const p = norm(e); send({type:'down', x:p.x, y:p.y, btn:btnName(e.button)}); });
img.addEventListener('mouseup', e => { const p = norm(e); send({type:'up', x:p.x, y:p.y, btn:btnName(e.button)}); });
img.addEventListener('wheel', e => { e.preventDefault(); send({type:'wheel', delta: e.deltaY < 0 ? 120 : -120}); }, {passive:false});
function isLocalInput(el) {
  return el === pwdEl || el === pasteText || el === kbInput;
}
function sendPasteText(txt) {
  if (!txt || !ws || ws.readyState !== 1) return;
  send({type:'paste', text: txt});
  showBar('已发送到远程桌面 (' + txt.length + ' 字)', true);
}
pasteBtn.addEventListener('click', () => {
  pasteModal.style.display = 'flex';
  pasteText.value = '';
  setTimeout(() => pasteText.focus(), 50);
});
pasteCancel.addEventListener('click', () => { pasteModal.style.display = 'none'; });
pasteModal.addEventListener('click', e => { if (e.target === pasteModal) pasteModal.style.display = 'none'; });
pasteSend.addEventListener('click', () => {
  const txt = pasteText.value;
  pasteModal.style.display = 'none';
  sendPasteText(txt);
});
window.addEventListener('paste', e => {
  if (isLocalInput(e.target) || !ws || ws.readyState !== 1) return;
  const txt = (e.clipboardData || window.clipboardData).getData('text');
  if (txt) {
    e.preventDefault();
    sendPasteText(txt);
  }
});
window.addEventListener('keydown', e => {
  if (isLocalInput(e.target) || pasteModal.style.display === 'flex') return;
  if ((e.ctrlKey || e.metaKey) && e.key && e.key.toLowerCase() === 'v') return;
  if (ws && ws.readyState === 1) { e.preventDefault(); send({type:'keydown', vk: e.keyCode}); }
});
window.addEventListener('keyup', e => {
  if (isLocalInput(e.target) || pasteModal.style.display === 'flex') return;
  if ((e.ctrlKey || e.metaKey) && e.key && e.key.toLowerCase() === 'v') return;
  if (ws && ws.readyState === 1) { e.preventDefault(); send({type:'keyup', vk: e.keyCode}); }
});

kbBtn.addEventListener('click', () => { kbInput.focus(); });
kbInput.addEventListener('input', () => {
  const val = kbInput.value;
  kbInput.value = '';
  for (let i = 0; i < val.length; i++) {
    const code = val.toUpperCase().charCodeAt(i);
    if (code >= 32 && code <= 126) {
      send({type:'keydown', vk: code});
      send({type:'keyup', vk: code});
    }
  }
});

// Mobile touch support: 1-finger tap/double-tap/drag/long-press, 2-finger pinch zoom & pan
let tTimer = null, tStart = null, tMoved = false, tLong = false, tDown = false;
let pinchActive = false, pinchStartDist = 0, pinchStartZoom = 1, pinchMidX = 0, pinchMidY = 0;
function tPoint(t) { return mapCoords(t.clientX, t.clientY); }
function touchDist(a, b) { return Math.hypot(a.clientX - b.clientX, a.clientY - b.clientY); }
img.addEventListener('touchstart', e => {
  if (e.touches.length === 2) {
    e.preventDefault();
    clearTimeout(tTimer);
    if (tDown && tStart) { send({type:'up', x:tStart.p.x, y:tStart.p.y, btn:'left'}); tDown = false; }
    tStart = null;
    pinchActive = true;
    pinchStartDist = touchDist(e.touches[0], e.touches[1]) || 1;
    pinchStartZoom = zoom;
    pinchMidX = (e.touches[0].clientX + e.touches[1].clientX) / 2;
    pinchMidY = (e.touches[0].clientY + e.touches[1].clientY) / 2;
    return;
  }
  if (e.touches.length !== 1 || pinchActive) return;
  e.preventDefault();
  const t = e.touches[0];
  const p = tPoint(t);
  tStart = {x: t.clientX, y: t.clientY, p};
  tMoved = false; tLong = false; tDown = false;
  send({type:'move', x:p.x, y:p.y});
  clearTimeout(tTimer);
  tTimer = setTimeout(() => {
    if (!tMoved && !pinchActive) {
      tLong = true;
      send({type:'down', x:p.x, y:p.y, btn:'right'});
      send({type:'up', x:p.x, y:p.y, btn:'right'});
    }
  }, 550);
}, {passive:false});
img.addEventListener('touchmove', e => {
  if (pinchActive && e.touches.length === 2) {
    e.preventDefault();
    const d = touchDist(e.touches[0], e.touches[1]);
    const mx = (e.touches[0].clientX + e.touches[1].clientX) / 2;
    const my = (e.touches[0].clientY + e.touches[1].clientY) / 2;
    const dx = mx - pinchMidX;
    const dy = my - pinchMidY;
    pinchMidX = mx;
    pinchMidY = my;
    zoom = pinchStartZoom * (d / (pinchStartDist || 1));
    if (isRotated) { panX += dy; panY -= dx; }
    else { panX += dx; panY += dy; }
    applyZoom();
    return;
  }
  if (e.touches.length !== 1 || !tStart || pinchActive) return;
  e.preventDefault();
  const t = e.touches[0];
  const p = tPoint(t);
  if (!tMoved && Math.hypot(t.clientX - tStart.x, t.clientY - tStart.y) > 10) {
    tMoved = true;
    clearTimeout(tTimer);
    if (!tLong) {
      tDown = true;
      send({type:'down', x:tStart.p.x, y:tStart.p.y, btn:'left'});
    }
  }
  if (tMoved && !tLong) send({type:'move', x:p.x, y:p.y});
}, {passive:false});
function endTouch(e) {
  clearTimeout(tTimer);
  if (pinchActive) {
    if (!e.touches || e.touches.length === 0) pinchActive = false;
    return;
  }
  if (!tStart) return;
  const t = (e.changedTouches && e.changedTouches[0]) || null;
  const p = t ? tPoint(t) : tStart.p;
  if (!tLong) {
    if (tDown) {
      send({type:'up', x:p.x, y:p.y, btn:'left'});
    } else if (!tMoved) {
      send({type:'down', x:p.x, y:p.y, btn:'left'});
      send({type:'up', x:p.x, y:p.y, btn:'left'});
    }
  }
  tStart = null; tMoved = false; tLong = false; tDown = false;
}
img.addEventListener('touchend', e => { e.preventDefault(); endTouch(e); }, {passive:false});
img.addEventListener('touchcancel', endTouch, {passive:false});

document.getElementById('go').onclick = login;
pwdEl.addEventListener('keydown', e => { if (e.key === 'Enter') login(); });
</script>
</body>
</html>`
