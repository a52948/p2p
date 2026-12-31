package mobile

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"p2p-wg-https/internal/obfs"
	"p2p-wg-https/internal/proto"
	"p2p-wg-https/internal/stun"
	"p2p-wg-https/internal/ws"
)

// SocketProtector is implemented in Kotlin via VpnService.protect(fd) so outbound
// P2P UDP and HTTPS/WSS sockets bypass the VPN tunnel and never loop.
type SocketProtector interface {
	Protect(fd int) bool
}

// LogSink receives live status messages for display in the Android UI.
type LogSink interface {
	OnLog(line string)
}

type PeerMapping struct {
	PeerID    string `json:"peer_id"`
	LocalPort int    `json:"local_port"`
}

type Config struct {
	ServerURL          string        `json:"server_url"`
	Network            string        `json:"network"`
	NodeID             string        `json:"node_id"`
	Token              string        `json:"token"`
	ObfsPSK            string        `json:"obfs_psk"`
	WGListenPort       int           `json:"wg_listen_port"`
	STUNServers        []string      `json:"stun_servers"`
	Peers              []PeerMapping `json:"peers"`
	InsecureSkipVerify bool          `json:"insecure_skip_verify"`
}

type peerState struct {
	id        string
	localPort int
	localConn *net.UDPConn

	mu             sync.RWMutex
	remoteSTUN     *net.UDPAddr
	directAddr     *net.UDPAddr
	lastDirectSeen time.Time
	mode           string
}

func (p *peerState) recordDirect(addr *net.UDPAddr, logf func(string, ...any)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.directAddr = addr
	p.lastDirectSeen = time.Now()
	if p.mode != "DIRECT" {
		p.mode = "DIRECT"
		logf("[P2P] peer=%s mode=DIRECT addr=%s", p.id, addr.String())
	}
}

func (p *peerState) getDirectAddr() *net.UDPAddr {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.directAddr != nil && time.Since(p.lastDirectSeen) < 25*time.Second {
		return p.directAddr
	}
	return nil
}

func (p *peerState) checkFallback(logf func(string, ...any)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.mode == "DIRECT" && time.Since(p.lastDirectSeen) >= 25*time.Second {
		p.mode = "RELAY"
		logf("[P2P] peer=%s mode=RELAY (direct timeout)", p.id)
	}
}

type engine struct {
	cfg        Config
	cipher     *obfs.Cipher
	protector  SocketProtector
	sink       LogSink
	udpConn    *net.UDPConn
	wgLocalDst *net.UDPAddr
	peers      map[string]*peerState

	stopCh   chan struct{}
	stopOnce sync.Once

	mu         sync.RWMutex
	sigConn    *ws.Conn
	relayConn  *ws.Conn
	myEndpoint string

	stunMu   sync.Mutex
	stunWait map[[12]byte]chan *net.UDPAddr

	probeSeq atomic.Uint64
}

var (
	globalMu     sync.Mutex
	globalEngine *engine
)

func (e *engine) logf(format string, args ...any) {
	line := fmt.Sprintf(format, args...)
	if e.sink != nil {
		e.sink.OnLog(line)
	}
}

func protectUDP(conn *net.UDPConn, p SocketProtector) {
	if p == nil || conn == nil {
		return
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		p.Protect(int(fd))
	})
}

// Start launches the P2P obfuscation sidecar engine using a JSON config string.
func Start(configJSON string, protector SocketProtector, sink LogSink) error {
	globalMu.Lock()
	defer globalMu.Unlock()

	if globalEngine != nil {
		globalEngine.stop()
		globalEngine = nil
	}

	var cfg Config
	if err := json.Unmarshal([]byte(configJSON), &cfg); err != nil {
		return fmt.Errorf("invalid config json: %w", err)
	}
	if cfg.Network == "" {
		cfg.Network = "default"
	}
	if cfg.NodeID == "" || cfg.ServerURL == "" || cfg.ObfsPSK == "" {
		return fmt.Errorf("server_url, node_id, and obfs_psk are required")
	}
	if cfg.WGListenPort == 0 {
		cfg.WGListenPort = 51820
	}
	if len(cfg.STUNServers) == 0 {
		cfg.STUNServers = []string{
			"stun.cloudflare.com:3478",
			"stun.l.google.com:19302",
			"stun.miwifi.com:3478",
		}
	}

	c, err := obfs.NewCipher(cfg.ObfsPSK)
	if err != nil {
		return err
	}

	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return err
	}
	protectUDP(udpConn, protector)

	wgDst, err := net.ResolveUDPAddr("udp", fmt.Sprintf("127.0.0.1:%d", cfg.WGListenPort))
	if err != nil {
		_ = udpConn.Close()
		return err
	}

	e := &engine{
		cfg:        cfg,
		cipher:     c,
		protector:  protector,
		sink:       sink,
		udpConn:    udpConn,
		wgLocalDst: wgDst,
		peers:      make(map[string]*peerState),
		stopCh:     make(chan struct{}),
		stunWait:   make(map[[12]byte]chan *net.UDPAddr),
	}

	for _, pm := range cfg.Peers {
		if pm.PeerID == "" || pm.LocalPort == 0 {
			continue
		}
		laddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: pm.LocalPort}
		lconn, err := net.ListenUDP("udp", laddr)
		if err != nil {
			e.stop()
			return fmt.Errorf("listen 127.0.0.1:%d failed: %w", pm.LocalPort, err)
		}
		e.peers[pm.PeerID] = &peerState{
			id:        pm.PeerID,
			localPort: pm.LocalPort,
			localConn: lconn,
			mode:      "RELAY",
		}
		e.logf("[BRIDGE] peer=%s WG Endpoint=127.0.0.1:%d -> 127.0.0.1:%d", pm.PeerID, pm.LocalPort, cfg.WGListenPort)
	}

	globalEngine = e
	go e.readExternalUDP()
	for _, p := range e.peers {
		go e.readLocalWG(p)
	}
	go e.stunLoop()
	go e.punchLoop()
	go e.relayLoop()
	go e.signalLoop()

	e.logf("[READY] node=%s network=%s server=%s", cfg.NodeID, cfg.Network, cfg.ServerURL)
	return nil
}

// Stop shuts down the running engine and closes all sockets.
func Stop() {
	globalMu.Lock()
	defer globalMu.Unlock()
	if globalEngine != nil {
		globalEngine.stop()
		globalEngine = nil
	}
}

// IsRunning reports whether the engine is currently active.
func IsRunning() bool {
	globalMu.Lock()
	defer globalMu.Unlock()
	return globalEngine != nil
}

// Status returns a concise JSON status summary for the Android UI.
func Status() string {
	globalMu.Lock()
	e := globalEngine
	globalMu.Unlock()
	if e == nil {
		return `{"running":false}`
	}
	e.mu.RLock()
	ep := e.myEndpoint
	sigOK := e.sigConn != nil
	relOK := e.relayConn != nil
	e.mu.RUnlock()

	peerModes := make(map[string]string, len(e.peers))
	for id, ps := range e.peers {
		ps.mu.RLock()
		peerModes[id] = ps.mode
		ps.mu.RUnlock()
	}
	b, _ := json.Marshal(map[string]any{
		"running":   true,
		"endpoint":  ep,
		"signal_ok": sigOK,
		"relay_ok":  relOK,
		"peers":     peerModes,
	})
	return string(b)
}

func (e *engine) stop() {
	e.stopOnce.Do(func() {
		close(e.stopCh)
		_ = e.udpConn.Close()
		for _, ps := range e.peers {
			_ = ps.localConn.Close()
		}
		e.mu.Lock()
		if e.sigConn != nil {
			_ = e.sigConn.Close()
			e.sigConn = nil
		}
		if e.relayConn != nil {
			_ = e.relayConn.Close()
			e.relayConn = nil
		}
		e.mu.Unlock()
		e.logf("[STOP] engine stopped")
	})
}

func (e *engine) isStopped() bool {
	select {
	case <-e.stopCh:
		return true
	default:
		return false
	}
}

func (e *engine) wsURL(path string, query url.Values) (string, error) {
	u, err := url.Parse(e.cfg.ServerURL)
	if err != nil {
		return "", err
	}
	switch strings.ToLower(u.Scheme) {
	case "https", "wss":
		u.Scheme = "wss"
	case "http", "ws":
		u.Scheme = "ws"
	default:
		return "", fmt.Errorf("unsupported scheme: %s", u.Scheme)
	}
	u.Path = strings.TrimRight(u.Path, "/") + path
	if query != nil {
		u.RawQuery = query.Encode()
	}
	return u.String(), nil
}

func (e *engine) tlsConfig() *tls.Config {
	return &tls.Config{InsecureSkipVerify: e.cfg.InsecureSkipVerify}
}

func (e *engine) readExternalUDP() {
	buf := make([]byte, 65535)
	for {
		n, raddr, err := e.udpConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		pkt := buf[:n]
		if stun.IsSTUNPacket(pkt) {
			e.handleSTUNResponse(pkt)
			continue
		}
		pktType, payload, err := e.cipher.Open(pkt)
		if err != nil {
			continue
		}
		switch pktType {
		case obfs.PacketProbe:
			_, senderID, err := proto.DecodeProbe(payload)
			if err != nil {
				continue
			}
			if ps := e.peers[senderID]; ps != nil {
				ps.recordDirect(raddr, e.logf)
				if pong, err := e.cipher.Seal(obfs.PacketPong, proto.EncodeProbe(e.probeSeq.Add(1), e.cfg.NodeID)); err == nil {
					_, _ = e.udpConn.WriteToUDP(pong, raddr)
				}
			}
		case obfs.PacketPong:
			_, senderID, err := proto.DecodeProbe(payload)
			if err != nil {
				continue
			}
			if ps := e.peers[senderID]; ps != nil {
				ps.recordDirect(raddr, e.logf)
			}
		case obfs.PacketWGData:
			srcID, _, wgPayload, err := proto.DecodeRelayFrame(payload)
			if err != nil {
				continue
			}
			if ps := e.peers[srcID]; ps != nil {
				ps.recordDirect(raddr, e.logf)
				_, _ = ps.localConn.WriteToUDP(wgPayload, e.wgLocalDst)
			}
		}
	}
}

func (e *engine) handleSTUNResponse(pkt []byte) {
	e.stunMu.Lock()
	defer e.stunMu.Unlock()
	for txID, ch := range e.stunWait {
		if addr, err := stun.ParseBindingResponse(pkt, txID); err == nil {
			select {
			case ch <- addr:
			default:
			}
			delete(e.stunWait, txID)
			return
		}
	}
}

func (e *engine) discoverPublicAddr() string {
	for _, srv := range e.cfg.STUNServers {
		ch := make(chan *net.UDPAddr, 1)
		txID, err := stun.SendRequest(e.udpConn, srv)
		if err != nil {
			continue
		}
		e.stunMu.Lock()
		e.stunWait[txID] = ch
		e.stunMu.Unlock()

		select {
		case addr := <-ch:
			return addr.String()
		case <-e.stopCh:
			return ""
		case <-time.After(2 * time.Second):
			e.stunMu.Lock()
			delete(e.stunWait, txID)
			e.stunMu.Unlock()
		}
	}
	return ""
}

func (e *engine) stunLoop() {
	for !e.isStopped() {
		ep := e.discoverPublicAddr()
		if ep != "" {
			e.mu.Lock()
			changed := ep != e.myEndpoint
			e.myEndpoint = ep
			sig := e.sigConn
			e.mu.Unlock()
			if changed {
				e.logf("[STUN] public endpoint: %s", ep)
				if sig != nil {
					_ = sig.WriteJSON(proto.SignalMessage{
						Type:     proto.MsgSTUNUpdate,
						Endpoint: ep,
					})
				}
			}
		}
		select {
		case <-e.stopCh:
			return
		case <-time.After(30 * time.Second):
		}
	}
}

func (e *engine) readLocalWG(ps *peerState) {
	buf := make([]byte, 65535)
	for {
		n, _, err := ps.localConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		inner, err := proto.EncodeRelayFrame(e.cfg.NodeID, ps.id, buf[:n])
		if err != nil {
			continue
		}
		obfsPkt, err := e.cipher.Seal(obfs.PacketWGData, inner)
		if err != nil {
			continue
		}
		if directAddr := ps.getDirectAddr(); directAddr != nil {
			if _, err := e.udpConn.WriteToUDP(obfsPkt, directAddr); err == nil {
				continue
			}
		}
		e.mu.RLock()
		rc := e.relayConn
		e.mu.RUnlock()
		if rc != nil {
			if frame, err := proto.EncodeRelayFrame(e.cfg.NodeID, ps.id, obfsPkt); err == nil {
				_ = rc.WriteMessage(ws.OpBinary, frame)
			}
		}
	}
}

func (e *engine) sendPunchProbe(ps *peerState, addr *net.UDPAddr) {
	if addr == nil {
		return
	}
	if probe, err := e.cipher.Seal(obfs.PacketProbe, proto.EncodeProbe(e.probeSeq.Add(1), e.cfg.NodeID)); err == nil {
		_, _ = e.udpConn.WriteToUDP(probe, addr)
	}
}

func (e *engine) punchLoop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-e.stopCh:
			return
		case <-ticker.C:
			for _, ps := range e.peers {
				ps.checkFallback(e.logf)
				ps.mu.RLock()
				remoteSTUN := ps.remoteSTUN
				directAddr := ps.directAddr
				isDirect := ps.directAddr != nil && time.Since(ps.lastDirectSeen) < 25*time.Second
				ps.mu.RUnlock()
				if isDirect && directAddr != nil {
					e.sendPunchProbe(ps, directAddr)
					continue
				}
				if remoteSTUN != nil {
					e.mu.RLock()
					sig := e.sigConn
					e.mu.RUnlock()
					if sig != nil {
						_ = sig.WriteJSON(proto.SignalMessage{Type: proto.MsgPunch, TargetID: ps.id})
					}
					go func(p *peerState, target *net.UDPAddr) {
						for i := 0; i < 4 && !e.isStopped(); i++ {
							e.sendPunchProbe(p, target)
							time.Sleep(150 * time.Millisecond)
						}
					}(ps, remoteSTUN)
				}
			}
		}
	}
}

func (e *engine) signalLoop() {
	for !e.isStopped() {
		sigURL, err := e.wsURL("/ws/signal", nil)
		if err != nil {
			e.logf("[SIGNAL] bad URL: %v", err)
			return
		}
		conn, err := ws.Dial(sigURL, nil, e.tlsConfig(), 10*time.Second)
		if err != nil {
			e.logf("[SIGNAL] connect failed: %v", err)
			select {
			case <-e.stopCh:
				return
			case <-time.After(3 * time.Second):
			}
			continue
		}

		e.mu.RLock()
		ep := e.myEndpoint
		e.mu.RUnlock()
		if ep == "" {
			ep = e.discoverPublicAddr()
			e.mu.Lock()
			e.myEndpoint = ep
			e.mu.Unlock()
		}

		if err := conn.WriteJSON(proto.SignalMessage{
			Type:     proto.MsgRegister,
			Network:  e.cfg.Network,
			NodeID:   e.cfg.NodeID,
			Token:    e.cfg.Token,
			Endpoint: ep,
		}); err != nil {
			_ = conn.Close()
			continue
		}

		e.mu.Lock()
		e.sigConn = conn
		e.mu.Unlock()
		e.logf("[SIGNAL] connected (%s)", ep)

		done := make(chan struct{})
		go func() {
			t := time.NewTicker(25 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-done:
					return
				case <-e.stopCh:
					return
				case <-t.C:
					_ = conn.WriteJSON(proto.SignalMessage{Type: proto.MsgPing})
				}
			}
		}()

		for !e.isStopped() {
			_ = conn.SetReadDeadline(time.Now().Add(90 * time.Second))
			op, data, err := conn.ReadMessage()
			if err != nil {
				break
			}
			if op != ws.OpText {
				continue
			}
			var msg proto.SignalMessage
			if err := json.Unmarshal(data, &msg); err != nil {
				continue
			}
			switch msg.Type {
			case proto.MsgPeers:
				for _, info := range msg.Peers {
					if ps := e.peers[info.ID]; ps != nil && info.Endpoint != "" {
						if addr, err := net.ResolveUDPAddr("udp", info.Endpoint); err == nil {
							ps.mu.Lock()
							ps.remoteSTUN = addr
							ps.mu.Unlock()
						}
					}
				}
			case proto.MsgPunch:
				if ps := e.peers[msg.FromID]; ps != nil && msg.Endpoint != "" {
					if addr, err := net.ResolveUDPAddr("udp", msg.Endpoint); err == nil {
						ps.mu.Lock()
						ps.remoteSTUN = addr
						ps.mu.Unlock()
						go func(p *peerState, target *net.UDPAddr) {
							for i := 0; i < 4 && !e.isStopped(); i++ {
								e.sendPunchProbe(p, target)
								time.Sleep(150 * time.Millisecond)
							}
						}(ps, addr)
					}
				}
			}
		}

		close(done)
		_ = conn.Close()
		e.mu.Lock()
		if e.sigConn == conn {
			e.sigConn = nil
		}
		e.mu.Unlock()
		if !e.isStopped() {
			e.logf("[SIGNAL] disconnected, retrying...")
			time.Sleep(3 * time.Second)
		}
	}
}

func (e *engine) relayLoop() {
	for !e.isStopped() {
		q := url.Values{}
		q.Set("network", e.cfg.Network)
		q.Set("node_id", e.cfg.NodeID)
		relayURL, err := e.wsURL("/ws/relay", q)
		if err != nil {
			return
		}
		headers := http.Header{}
		if e.cfg.Token != "" {
			headers.Set("Authorization", "Bearer "+e.cfg.Token)
		}
		conn, err := ws.Dial(relayURL, headers, e.tlsConfig(), 10*time.Second)
		if err != nil {
			e.logf("[RELAY] connect failed: %v", err)
			select {
			case <-e.stopCh:
				return
			case <-time.After(3 * time.Second):
			}
			continue
		}

		e.mu.Lock()
		e.relayConn = conn
		e.mu.Unlock()
		e.logf("[RELAY] connected")

		done := make(chan struct{})
		go func() {
			t := time.NewTicker(25 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-done:
					return
				case <-e.stopCh:
					return
				case <-t.C:
					_ = conn.WriteMessage(ws.OpPing, nil)
				}
			}
		}()

		for !e.isStopped() {
			_ = conn.SetReadDeadline(time.Now().Add(90 * time.Second))
			op, data, err := conn.ReadMessage()
			if err != nil {
				break
			}
			if op != ws.OpBinary {
				continue
			}
			srcID, dstID, obfsPkt, err := proto.DecodeRelayFrame(data)
			if err != nil || dstID != e.cfg.NodeID {
				continue
			}
			pktType, payload, err := e.cipher.Open(obfsPkt)
			if err != nil || pktType != obfs.PacketWGData {
				continue
			}
			_, _, wgPayload, err := proto.DecodeRelayFrame(payload)
			if err != nil {
				continue
			}
			if ps := e.peers[srcID]; ps != nil {
				_, _ = ps.localConn.WriteToUDP(wgPayload, e.wgLocalDst)
			}
		}

		close(done)
		_ = conn.Close()
		e.mu.Lock()
		if e.relayConn == conn {
			e.relayConn = nil
		}
		e.mu.Unlock()
		if !e.isStopped() {
			e.logf("[RELAY] disconnected, retrying...")
			time.Sleep(3 * time.Second)
		}
	}
}

// Keep syscall import referenced on non-Android platforms if needed.
var _ = syscall.SOL_SOCKET
