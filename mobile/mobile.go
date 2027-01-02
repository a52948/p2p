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
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"p2p-wg-https/internal/obfs"
	"p2p-wg-https/internal/p2pbind"
	"p2p-wg-https/internal/proto"
	"p2p-wg-https/internal/stun"
	"p2p-wg-https/internal/wgkey"
	"p2p-wg-https/internal/ws"
)

// SocketProtector is implemented in Kotlin via VpnService.protect(fd) so outbound
// P2P UDP sockets bypass the Android VPN tunnel.
type SocketProtector interface {
	Protect(fd int32) bool
}

// LogSink receives live status messages for display in the Android UI.
type LogSink interface {
	OnLog(line string)
}

// TunnelCallback is invoked once the server assigns a virtual IP so Kotlin can
// call VpnService.Builder.establish() and pass the resulting fd to AttachTunFD.
type TunnelCallback interface {
	OnTunnelReady(virtualIP string, subnet string)
}

type Config struct {
	ServerURL          string   `json:"server_url"`
	Network            string   `json:"network"`
	NodeID             string   `json:"node_id"`
	Token              string   `json:"token"`
	ObfsPSK            string   `json:"obfs_psk"`
	STUNServers        []string `json:"stun_servers,omitempty"`
	InsecureSkipVerify bool     `json:"insecure_skip_verify,omitempty"`
}

type peerState struct {
	id        string
	wgPubKey  string
	virtualIP string

	mu             sync.RWMutex
	remoteSTUN     *net.UDPAddr
	lanAddrs       []*net.UDPAddr
	directAddr     *net.UDPAddr
	lastDirectSeen time.Time
	mode           string
}

func (p *peerState) recordDirect(addr *net.UDPAddr, logf func(string, ...any)) {
	if addr == nil || (p.virtualIP != "" && addr.IP.String() == p.virtualIP) {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.directAddr = addr
	p.lastDirectSeen = time.Now()
	if p.mode != "DIRECT" {
		p.mode = "DIRECT"
		logf("[P2P] peer=%s vip=%s mode=DIRECT addr=%s", p.id, p.virtualIP, addr.String())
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
		logf("[P2P] peer=%s vip=%s mode=RELAY (direct timeout)", p.id, p.virtualIP)
	}
}

type engine struct {
	cfg       Config
	keys      wgkey.KeyPair
	cipher    *obfs.Cipher
	protector SocketProtector
	sink      LogSink
	tunCb     TunnelCallback
	udpConn   *net.UDPConn
	bind      *p2pbind.Bind

	stopCh   chan struct{}
	stopOnce sync.Once

	mu           sync.RWMutex
	peers        map[string]*peerState
	lastPeerList []proto.PeerInfo
	sigConn      *ws.Conn
	relayConn    *ws.Conn
	myEndpoint   string
	virtualIP    string
	tunNotified  bool
	wgDev        *device.Device
	tunDev       tun.Device

	stunMu   sync.Mutex
	stunWait map[[12]byte]chan *net.UDPAddr

	probeSeq   atomic.Uint64
	txBytes    atomic.Uint64
	rxBytes    atomic.Uint64
	probeSent  atomic.Uint64
	probeRecv  atomic.Uint64
	lastRTTMs  atomic.Int64
	probeTimes sync.Map // map[uint64]int64 (seq -> unixNano)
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
		p.Protect(int32(fd))
	})
}

// Start launches the embedded WireGuard + P2P obfuscated transport engine.
// When the server replies with the assigned virtual IP, tunCb.OnTunnelReady is
// called; Android then builds the VpnService TUN and calls AttachTunFD(fd).
func Start(configJSON string, protector SocketProtector, sink LogSink, tunCb TunnelCallback) error {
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
	if len(cfg.STUNServers) == 0 {
		cfg.STUNServers = []string{
			"stun.miwifi.com:3478",
			"stun.chat.bilibili.com:3478",
			"stun.cloudflare.com:3478",
			"stun.l.google.com:19302",
		}
	}

	keys, err := wgkey.Generate()
	if err != nil {
		return err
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

	e := &engine{
		cfg:       cfg,
		keys:      keys,
		cipher:    c,
		protector: protector,
		sink:      sink,
		tunCb:     tunCb,
		udpConn:   udpConn,
		peers:     make(map[string]*peerState),
		stopCh:    make(chan struct{}),
		stunWait:  make(map[[12]byte]chan *net.UDPAddr),
	}
	e.lastRTTMs.Store(-1)
	e.bind = p2pbind.New(e.sendWGPacket)

	globalEngine = e
	go e.readExternalUDP()
	go e.stunLoop()
	go e.punchLoop()
	go e.relayLoop()
	go e.signalLoop()
	go e.peerStatusLoop()
	go e.statsLoop()

	e.logf("[READY] node=%s network=%s server=%s", cfg.NodeID, cfg.Network, cfg.ServerURL)
	return nil
}

// AttachTunFD binds the Android VpnService TUN file descriptor to wireguard-go.
func AttachTunFD(fd int32) error {
	globalMu.Lock()
	e := globalEngine
	globalMu.Unlock()
	if e == nil {
		return fmt.Errorf("engine is not running")
	}

	e.mu.Lock()
	if e.wgDev != nil {
		e.mu.Unlock()
		return nil
	}
	e.mu.Unlock()

	tunDev, _, err := tun.CreateUnmonitoredTUNFromFD(int(fd))
	if err != nil {
		return fmt.Errorf("CreateUnmonitoredTUNFromFD: %w", err)
	}

	logger := device.NewLogger(device.LogLevelError, "[TUN] ")
	wgDev := device.NewDevice(tunDev, e.bind, logger)

	privHex, err := wgkey.Base64ToHex(e.keys.PrivateKeyBase64)
	if err != nil {
		wgDev.Close()
		return err
	}
	if err := wgDev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=0\n", privHex)); err != nil {
		wgDev.Close()
		return fmt.Errorf("wg IpcSet private_key: %w", err)
	}
	if err := wgDev.Up(); err != nil {
		wgDev.Close()
		return fmt.Errorf("wg Up: %w", err)
	}

	e.mu.Lock()
	e.tunDev = tunDev
	e.wgDev = wgDev
	cached := append([]proto.PeerInfo(nil), e.lastPeerList...)
	vip := e.virtualIP
	e.mu.Unlock()

	e.logf("[TUN] DF-5C P2P tunnel UP (vip=%s)", vip)
	if len(cached) > 0 {
		e.syncPeers(cached)
	}
	return nil
}

// Stop shuts down wireguard-go and all transport sockets.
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

func (e *engine) stop() {
	e.stopOnce.Do(func() {
		close(e.stopCh)
		e.mu.Lock()
		if e.wgDev != nil {
			e.wgDev.Close()
			e.wgDev = nil
		}
		if e.sigConn != nil {
			_ = e.sigConn.Close()
			e.sigConn = nil
		}
		if e.relayConn != nil {
			_ = e.relayConn.Close()
			e.relayConn = nil
		}
		e.mu.Unlock()
		_ = e.udpConn.Close()
		e.logf("[STOP] VPN stopped")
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

func (e *engine) sendWGPacket(peerID string, wgPayload []byte) error {
	inner, err := proto.EncodeRelayFrame(e.cfg.NodeID, peerID, wgPayload)
	if err != nil {
		return err
	}
	obfsPkt, err := e.cipher.Seal(obfs.PacketWGData, inner)
	if err != nil {
		return err
	}
	e.mu.RLock()
	ps := e.peers[peerID]
	rc := e.relayConn
	e.mu.RUnlock()
	if ps != nil {
		if directAddr := ps.getDirectAddr(); directAddr != nil {
			if _, err := e.udpConn.WriteToUDP(obfsPkt, directAddr); err == nil {
				e.txBytes.Add(uint64(len(obfsPkt)))
				return nil
			}
		}
	}
	if rc == nil {
		return fmt.Errorf("relay not connected")
	}
	frame, err := proto.EncodeRelayFrame(e.cfg.NodeID, peerID, obfsPkt)
	if err != nil {
		return err
	}
	err = rc.WriteMessage(ws.OpBinary, frame)
	if err == nil {
		e.txBytes.Add(uint64(len(obfsPkt)))
	}
	return err
}

func (e *engine) syncPeers(infos []proto.PeerInfo) {
	e.mu.Lock()
	e.lastPeerList = append([]proto.PeerInfo(nil), infos...)
	wgDev := e.wgDev
	online := make(map[string]struct{}, len(infos))
	var ipcBuf strings.Builder
	for _, info := range infos {
		if info.ID == "" || info.ID == e.cfg.NodeID {
			continue
		}
		online[info.ID] = struct{}{}
		ps, ok := e.peers[info.ID]
		if !ok {
			ps = &peerState{id: info.ID, mode: "RELAY"}
			e.peers[info.ID] = ps
		}
		if ps.wgPubKey != "" && info.WGPubKey != "" && ps.wgPubKey != info.WGPubKey {
			if oldHex, err := wgkey.Base64ToHex(ps.wgPubKey); err == nil {
				fmt.Fprintf(&ipcBuf, "public_key=%s\nremove=true\n", oldHex)
				e.logf("[PEER] ~ %s key rotated, removing stale tunnel peer", info.ID)
			}
		}
		ps.wgPubKey = info.WGPubKey
		ps.virtualIP = info.VirtualIP
		punchNow := false
		if info.Endpoint != "" {
			if addr, err := net.ResolveUDPAddr("udp", info.Endpoint); err == nil {
				ps.mu.Lock()
				if ps.remoteSTUN == nil || ps.remoteSTUN.String() != addr.String() {
					punchNow = true
				}
				ps.remoteSTUN = addr
				ps.mu.Unlock()
			}
		}
		if len(info.LANAddrs) > 0 {
			var lAddrs []*net.UDPAddr
			for _, ls := range info.LANAddrs {
				if la, err := net.ResolveUDPAddr("udp", ls); err == nil {
					lAddrs = append(lAddrs, la)
				}
			}
			ps.mu.Lock()
			ps.lanAddrs = lAddrs
			ps.mu.Unlock()
			punchNow = true
		}
		if punchNow && ps.getDirectAddr() == nil {
			go e.burstPunch(ps)
		}
		if info.WGPubKey != "" && info.VirtualIP != "" {
			_ = e.bind.RegisterPeer(info.ID, info.VirtualIP)
			if pubHex, err := wgkey.Base64ToHex(info.WGPubKey); err == nil {
				fmt.Fprintf(&ipcBuf, "public_key=%s\nendpoint=%s:51820\nallowed_ip=%s/32\npersistent_keepalive_interval=25\n",
					pubHex, info.VirtualIP, info.VirtualIP)
			}
		}
	}
	for id, ps := range e.peers {
		if _, stillOnline := online[id]; !stillOnline {
			if ps.wgPubKey != "" {
				if pubHex, err := wgkey.Base64ToHex(ps.wgPubKey); err == nil {
					fmt.Fprintf(&ipcBuf, "public_key=%s\nremove=true\n", pubHex)
				}
			}
			delete(e.peers, id)
			e.logf("[PEER] - %s (vip=%s offline)", id, ps.virtualIP)
		}
	}
	e.mu.Unlock()

	if wgDev != nil && ipcBuf.Len() > 0 {
		if err := wgDev.IpcSet(ipcBuf.String()); err != nil {
			e.logf("[TUN] IpcSet peers error: %v", err)
		}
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
			seq, senderID, err := proto.DecodeProbe(payload)
			if err != nil {
				continue
			}
			e.mu.RLock()
			ps := e.peers[senderID]
			e.mu.RUnlock()
			if ps != nil {
				ps.recordDirect(raddr, e.logf)
				if pong, err := e.cipher.Seal(obfs.PacketPong, proto.EncodeProbe(seq, e.cfg.NodeID)); err == nil {
					_, _ = e.udpConn.WriteToUDP(pong, raddr)
				}
			}
		case obfs.PacketPong:
			seq, senderID, err := proto.DecodeProbe(payload)
			if err != nil {
				continue
			}
			e.mu.RLock()
			ps := e.peers[senderID]
			e.mu.RUnlock()
			if ps != nil {
				ps.recordDirect(raddr, e.logf)
				e.probeRecv.Add(1)
				if sentVal, ok := e.probeTimes.LoadAndDelete(seq); ok {
					if ts, ok := sentVal.(int64); ok {
						rtt := (time.Now().UnixNano() - ts) / int64(time.Millisecond)
						if rtt < 1 {
							rtt = 1
						}
						e.lastRTTMs.Store(rtt)
					}
				}
			}
		case obfs.PacketWGData:
			srcID, _, wgPayload, err := proto.DecodeRelayFrame(payload)
			if err != nil {
				continue
			}
			e.mu.RLock()
			ps := e.peers[srcID]
			e.mu.RUnlock()
			if ps != nil {
				e.rxBytes.Add(uint64(len(pkt)))
				ps.recordDirect(raddr, e.logf)
				e.bind.Inject(srcID, wgPayload)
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

func collectLANAddrs(udpConn *net.UDPConn) []string {
	laddr, ok := udpConn.LocalAddr().(*net.UDPAddr)
	if !ok || laddr.Port == 0 {
		return nil
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			ip4 := ip.To4()
			if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() {
				continue
			}
			out = append(out, net.JoinHostPort(ip4.String(), fmt.Sprintf("%d", laddr.Port)))
		}
	}
	return out
}

func (e *engine) discoverPublicAddr() string {
	servers := e.cfg.STUNServers
	if len(servers) == 0 {
		return ""
	}
	winner := make(chan *net.UDPAddr, len(servers))
	txIDs := make([][12]byte, 0, len(servers))

	for _, srv := range servers {
		ch := make(chan *net.UDPAddr, 1)
		txID, err := stun.SendRequest(e.udpConn, srv)
		if err != nil {
			continue
		}
		e.stunMu.Lock()
		e.stunWait[txID] = ch
		e.stunMu.Unlock()
		txIDs = append(txIDs, txID)

		go func(c chan *net.UDPAddr) {
			select {
			case addr := <-c:
				select {
				case winner <- addr:
				default:
				}
			case <-time.After(2 * time.Second):
			}
		}(ch)
	}

	if len(txIDs) == 0 {
		return ""
	}

	var res string
	select {
	case addr := <-winner:
		res = addr.String()
	case <-time.After(2 * time.Second):
	}

	e.stunMu.Lock()
	for _, id := range txIDs {
		delete(e.stunWait, id)
	}
	e.stunMu.Unlock()
	return res
}

func (e *engine) burstPunch(ps *peerState) {
	ps.mu.RLock()
	var targets []*net.UDPAddr
	for _, la := range ps.lanAddrs {
		if la != nil {
			targets = append(targets, la)
		}
	}
	if ps.remoteSTUN != nil {
		targets = append(targets, ps.remoteSTUN)
	}
	ps.mu.RUnlock()
	if len(targets) == 0 {
		return
	}
	for i := 0; i < 6; i++ {
		for _, t := range targets {
			e.sendPunchProbe(ps, t)
		}
		time.Sleep(50 * time.Millisecond)
	}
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
						LANAddrs: collectLANAddrs(e.udpConn),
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

func (e *engine) sendPunchProbe(ps *peerState, addr *net.UDPAddr) {
	if addr == nil {
		return
	}
	seq := e.probeSeq.Add(1)
	if probe, err := e.cipher.Seal(obfs.PacketProbe, proto.EncodeProbe(seq, e.cfg.NodeID)); err == nil {
		e.probeTimes.Store(seq, time.Now().UnixNano())
		if _, err := e.udpConn.WriteToUDP(probe, addr); err == nil {
			e.probeSent.Add(1)
		} else {
			e.probeTimes.Delete(seq)
		}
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
			e.mu.RLock()
			snapshot := make([]*peerState, 0, len(e.peers))
			for _, ps := range e.peers {
				snapshot = append(snapshot, ps)
			}
			sig := e.sigConn
			e.mu.RUnlock()

			for _, ps := range snapshot {
				ps.checkFallback(e.logf)
				ps.mu.RLock()
				remoteSTUN := ps.remoteSTUN
				lanCopy := make([]*net.UDPAddr, len(ps.lanAddrs))
				copy(lanCopy, ps.lanAddrs)
				directAddr := ps.directAddr
				isDirect := ps.directAddr != nil && time.Since(ps.lastDirectSeen) < 25*time.Second
				ps.mu.RUnlock()
				if isDirect && directAddr != nil {
					e.sendPunchProbe(ps, directAddr)
					continue
				}
				if remoteSTUN != nil || len(lanCopy) > 0 {
					if sig != nil {
						_ = sig.WriteJSON(proto.SignalMessage{Type: proto.MsgPunch, TargetID: ps.id})
					}
					go func(p *peerState, stun *net.UDPAddr, lans []*net.UDPAddr) {
						targets := make([]*net.UDPAddr, 0, len(lans)+1)
						targets = append(targets, lans...)
						if stun != nil {
							targets = append(targets, stun)
						}
						for i := 0; i < 4 && !e.isStopped(); i++ {
							for _, t := range targets {
								e.sendPunchProbe(p, t)
							}
							time.Sleep(150 * time.Millisecond)
						}
					}(ps, remoteSTUN, lanCopy)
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
			LANAddrs: collectLANAddrs(e.udpConn),
			WGPubKey: e.keys.PublicKeyBase64,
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
			case proto.MsgError:
				e.logf("[SIGNAL] server error: %s", msg.Error)
			case proto.MsgWelcome:
				if msg.VirtualIP != "" {
					e.mu.Lock()
					e.virtualIP = msg.VirtualIP
					shouldNotify := !e.tunNotified
					e.tunNotified = true
					cb := e.tunCb
					e.mu.Unlock()
					e.logf("[IP] assigned virtual IP: %s (%s)", msg.VirtualIP, msg.Subnet)
					if shouldNotify && cb != nil {
						subnet := msg.Subnet
						if subnet == "" {
							subnet = "10.10.0.0/24"
						}
						cb.OnTunnelReady(msg.VirtualIP, subnet)
					}
				}
			case proto.MsgPeers:
				e.syncPeers(msg.Peers)
			case proto.MsgPunch:
				e.mu.RLock()
				ps := e.peers[msg.FromID]
				e.mu.RUnlock()
				if ps != nil && msg.Endpoint != "" {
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
			t := time.NewTicker(10 * time.Second)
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
			_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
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
			e.rxBytes.Add(uint64(len(obfsPkt)))
			e.bind.Inject(srcID, wgPayload)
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
			time.Sleep(1 * time.Second)
		}
	}
}

func (e *engine) peerStatusLoop() {
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-e.stopCh:
			return
		case <-ticker.C:
			type peerStatus struct {
				ID         string   `json:"id"`
				VIP        string   `json:"vip"`
				Mode       string   `json:"mode"`
				DirectAddr string   `json:"direct_addr,omitempty"`
				StunAddr   string   `json:"stun_addr,omitempty"`
				LanAddrs   []string `json:"lan_addrs,omitempty"`
			}
			e.mu.RLock()
			list := make([]peerStatus, 0, len(e.peers))
			for _, p := range e.peers {
				p.mu.RLock()
				mode := p.mode
				if mode == "" {
					mode = "RELAY"
				}
				direct := ""
				if p.directAddr != nil && time.Since(p.lastDirectSeen) < 25*time.Second {
					direct = p.directAddr.String()
				}
				stunAddr := ""
				if p.remoteSTUN != nil {
					stunAddr = p.remoteSTUN.String()
				}
				var lans []string
				for _, la := range p.lanAddrs {
					if la != nil {
						lans = append(lans, la.String())
					}
				}
				p.mu.RUnlock()
				list = append(list, peerStatus{
					ID:         p.id,
					VIP:        p.virtualIP,
					Mode:       mode,
					DirectAddr: direct,
					StunAddr:   stunAddr,
					LanAddrs:   lans,
				})
			}
			e.mu.RUnlock()
			if b, err := json.Marshal(list); err == nil {
				e.logf("[PEERLIST] %s", string(b))
			}
		}
	}
}


func (e *engine) statsLoop() {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	var prevTx, prevRx uint64
	type agentStats struct {
		TxBPS       uint64  `json:"tx_bps"`
		RxBPS       uint64  `json:"rx_bps"`
		TxTotal     uint64  `json:"tx_total"`
		RxTotal     uint64  `json:"rx_total"`
		RTTMs       int64   `json:"rtt_ms"`
		LossPct     float64 `json:"loss_pct"`
		OnlinePeers int     `json:"online_peers"`
		VirtualIP   string  `json:"virtual_ip,omitempty"`
	}
	for {
		select {
		case <-e.stopCh:
			return
		case <-ticker.C:
			curTx := e.txBytes.Load()
			curRx := e.rxBytes.Load()
			var txBPS, rxBPS uint64
			if curTx >= prevTx {
				txBPS = curTx - prevTx
			}
			if curRx >= prevRx {
				rxBPS = curRx - prevRx
			}
			prevTx = curTx
			prevRx = curRx

			var inFlight uint64
			now := time.Now().UnixNano()
			e.probeTimes.Range(func(k, v any) bool {
				if ts, ok := v.(int64); !ok || now-ts > int64(15*time.Second) {
					e.probeTimes.Delete(k)
				} else {
					inFlight++
				}
				return true
			})

			sent := e.probeSent.Load()
			recv := e.probeRecv.Load()
			lossPct := 0.0
			if sent > inFlight {
				settled := sent - inFlight
				if settled > recv {
					lossPct = float64(settled-recv) * 100.0 / float64(settled)
				}
			}

			e.mu.RLock()
			online := len(e.peers)
			myVIP := e.virtualIP
			e.mu.RUnlock()

			rtt := e.lastRTTMs.Load()
			if online == 0 {
				rtt = -1
			}

			if b, err := json.Marshal(agentStats{
				TxBPS:       txBPS,
				RxBPS:       rxBPS,
				TxTotal:     curTx,
				RxTotal:     curRx,
				RTTMs:       rtt,
				LossPct:     lossPct,
				OnlinePeers: online,
				VirtualIP:   myVIP,
			}); err == nil {
				e.logf("[STATS] %s", string(b))
			}
		}
	}
}
