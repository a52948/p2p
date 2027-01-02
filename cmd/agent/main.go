package main

import (
	"bufio"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"net/http"
	"net/url"
	"os"
	"runtime"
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

const (
	defaultTUNName = "df5cp2p0"
	defaultMTU     = 1280
)

type AgentConfig struct {
	ServerURL          string   `json:"server_url"`
	Network            string   `json:"network"`
	NodeID             string   `json:"node_id"`
	Token              string   `json:"token"`
	ObfsPSK            string   `json:"obfs_psk"`
	TUNName            string   `json:"tun_name,omitempty"`
	UDPBindAddr        string   `json:"udp_bind_addr,omitempty"`
	STUNServers        []string `json:"stun_servers,omitempty"`
	InsecureSkipVerify bool     `json:"insecure_skip_verify,omitempty"`
	Mode                  string   `json:"mode,omitempty"` // "p2p" (default) or "relay"
	Debug                 bool     `json:"debug,omitempty"`
	RemoteDesktopEnabled  bool     `json:"remote_desktop_enabled,omitempty"`
	RemoteDesktopPassword string   `json:"remote_desktop_password,omitempty"`
	RemoteDesktopPort     int      `json:"remote_desktop_port,omitempty"`
	RemoteDesktopMode     string   `json:"remote_desktop_mode,omitempty"` // "desktop", "terminal", or "" (auto)
}

type peerState struct {
	id        string
	wgPubKey  string
	virtualIP string

	mu             sync.RWMutex
	remoteSTUN     *net.UDPAddr
	lanAddrs       []*net.UDPAddr
	directAddr     *net.UDPAddr
	lastDirectSeen   time.Time
	mode             string // "DIRECT" or "RELAY"
	localForceRelay  bool
	remoteForceRelay bool
}

func (p *peerState) isRelayForced() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.localForceRelay || p.remoteForceRelay
}

func (p *peerState) recordDirect(addr *net.UDPAddr) {
	if addr == nil || (p.virtualIP != "" && addr.IP.String() == p.virtualIP) {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.localForceRelay || p.remoteForceRelay {
		return
	}
	p.directAddr = addr
	p.lastDirectSeen = time.Now()
	if p.mode != "DIRECT" {
		p.mode = "DIRECT"
		log.Printf("[P2P] peer=%s vip=%s mode=DIRECT addr=%s", p.id, p.virtualIP, addr.String())
	}
}

func (p *peerState) getDirectAddr() *net.UDPAddr {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if !p.localForceRelay && !p.remoteForceRelay && p.directAddr != nil && time.Since(p.lastDirectSeen) < 25*time.Second {
		return p.directAddr
	}
	return nil
}

func (p *peerState) checkFallback() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.mode == "DIRECT" && time.Since(p.lastDirectSeen) >= 25*time.Second {
		p.mode = "RELAY"
		log.Printf("[P2P] peer=%s vip=%s mode=RELAY (direct timeout)", p.id, p.virtualIP)
	}
}

type Agent struct {
	cfg     AgentConfig
	keys    wgkey.KeyPair
	cipher  *obfs.Cipher
	udpConn *net.UDPConn
	bind    *p2pbind.Bind

	mu         sync.RWMutex
	peers      map[string]*peerState
	sigConn    *ws.Conn
	relayConn  *ws.Conn
	myEndpoint string
	virtualIP  string
	wgDev      *device.Device
	tunDev     tun.Device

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

func NewAgent(cfg AgentConfig) (*Agent, error) {
	if cfg.Network == "" {
		cfg.Network = "default"
	}
	if cfg.NodeID == "" {
		var rb [3]byte
		_, _ = rand.Read(rb[:])
		cfg.NodeID = "node-" + hex.EncodeToString(rb[:])
		log.Printf("[NODEID] %s", cfg.NodeID)
	}
	if cfg.ServerURL == "" || cfg.ObfsPSK == "" {
		return nil, fmt.Errorf("server_url, node_id, and obfs_psk are required")
	}
	if cfg.TUNName == "" {
		cfg.TUNName = defaultTUNName
	}
	if runtime.GOOS == "darwin" && !strings.HasPrefix(cfg.TUNName, "utun") {
		cfg.TUNName = "utun"
	}
	cfg.Mode = strings.ToLower(strings.TrimSpace(cfg.Mode))
	if cfg.Mode != "relay" {
		cfg.Mode = "p2p"
	}
	if cfg.UDPBindAddr == "" {
		cfg.UDPBindAddr = "0.0.0.0:0"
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
		return nil, err
	}
	c, err := obfs.NewCipher(cfg.ObfsPSK)
	if err != nil {
		return nil, err
	}
	bindAddr, err := net.ResolveUDPAddr("udp", cfg.UDPBindAddr)
	if err != nil {
		return nil, err
	}
	udpConn, err := net.ListenUDP("udp", bindAddr)
	if err != nil {
		return nil, err
	}

	a := &Agent{
		cfg:      cfg,
		keys:     keys,
		cipher:   c,
		udpConn:  udpConn,
		peers:    make(map[string]*peerState),
		stunWait: make(map[[12]byte]chan *net.UDPAddr),
	}
	a.lastRTTMs.Store(-1)
	a.bind = p2pbind.New(a.sendWGPacket)
	return a, nil
}

func (a *Agent) sendWGPacket(peerID string, wgPayload []byte) error {
	inner, err := proto.EncodeRelayFrame(a.cfg.NodeID, peerID, wgPayload)
	if err != nil {
		return err
	}
	obfsPkt, err := a.cipher.Seal(obfs.PacketWGData, inner)
	if err != nil {
		return err
	}

	a.mu.RLock()
	ps := a.peers[peerID]
	rc := a.relayConn
	a.mu.RUnlock()

	if peerID == "" {
		if a.cfg.Debug {
			log.Printf("[P2P-DBG] sendWGPacket dropped: empty peerID (len=%d)", len(wgPayload))
		}
		return fmt.Errorf("empty peerID")
	}
	if a.cfg.Mode != "relay" && ps != nil {
		if directAddr := ps.getDirectAddr(); directAddr != nil {
			if _, err := a.udpConn.WriteToUDP(obfsPkt, directAddr); err == nil {
				a.txBytes.Add(uint64(len(obfsPkt)))
				if a.cfg.Debug && (len(wgPayload) == 148 || len(wgPayload) == 92 || len(wgPayload) == 64 || len(wgPayload) == 32) {
					log.Printf("[P2P-TX] to=%s via=DIRECT addr=%s wg_len=%d", peerID, directAddr, len(wgPayload))
				}
				return nil
			} else if a.cfg.Debug {
				log.Printf("[P2P-DBG] UDP send to %s (%s) failed: %v (fallback relay)", peerID, directAddr, err)
			}
		}
	}

	if rc == nil {
		return fmt.Errorf("relay not connected")
	}
	frame, err := proto.EncodeRelayFrame(a.cfg.NodeID, peerID, obfsPkt)
	if err != nil {
		return err
	}
	if a.cfg.Debug && (len(wgPayload) == 148 || len(wgPayload) == 92 || len(wgPayload) == 64 || len(wgPayload) == 32) {
		log.Printf("[P2P-TX] to=%s via=RELAY wg_len=%d", peerID, len(wgPayload))
	}
	err = rc.WriteMessage(ws.OpBinary, frame)
	if err == nil {
		a.txBytes.Add(uint64(len(obfsPkt)))
	}
	return err
}

func (a *Agent) ensureWireGuardUp(virtualIP, subnet string) error {
	prefixLen := 24
	if subnet != "" {
		if pfx, err := netip.ParsePrefix(subnet); err == nil {
			prefixLen = pfx.Bits()
		}
	}
	a.mu.Lock()
	if a.wgDev != nil {
		a.mu.Unlock()
		return nil
	}
	a.virtualIP = virtualIP
	a.mu.Unlock()

	tunDev, err := tun.CreateTUN(a.cfg.TUNName, defaultMTU)
	if err != nil {
		return fmt.Errorf("create TUN %s failed (run as Administrator/root; on Windows ensure wintun.dll is beside exe): %w", a.cfg.TUNName, err)
	}
	realName, err := tunDev.Name()
	if err != nil {
		realName = a.cfg.TUNName
	}

	if err := configureInterface(realName, virtualIP, prefixLen, defaultMTU); err != nil {
		_ = tunDev.Close()
		return err
	}

	logLevel := device.LogLevelError
	if a.cfg.Debug {
		logLevel = device.LogLevelVerbose
	}
	logger := device.NewLogger(logLevel, "[TUN] ")
	wgDev := device.NewDevice(tunDev, a.bind, logger)

	privHex, err := wgkey.Base64ToHex(a.keys.PrivateKeyBase64)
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

	a.mu.Lock()
	a.tunDev = tunDev
	a.wgDev = wgDev
	a.mu.Unlock()

	log.Printf("[TUN] DF-5C P2P tunnel UP on %s (%s/%d, mtu=%d)", realName, virtualIP, prefixLen, defaultMTU)
	a.maybeStartRemoteDesktop(virtualIP)
	a.maybeStartLocalConsole(virtualIP)
	return nil
}

func (a *Agent) syncPeers(infos []proto.PeerInfo) {
	a.mu.Lock()
	wgDev := a.wgDev
	online := make(map[string]struct{}, len(infos))
	var ipcBuf strings.Builder
	for _, info := range infos {
		if info.ID == "" || info.ID == a.cfg.NodeID {
			continue
		}
		online[info.ID] = struct{}{}
		ps, ok := a.peers[info.ID]
		if !ok {
			ps = &peerState{id: info.ID, mode: "RELAY"}
			a.peers[info.ID] = ps
		}
		if ps.wgPubKey != "" && info.WGPubKey != "" && ps.wgPubKey != info.WGPubKey {
			if oldHex, err := wgkey.Base64ToHex(ps.wgPubKey); err == nil {
				fmt.Fprintf(&ipcBuf, "public_key=%s\nremove=true\n", oldHex)
				log.Printf("[PEER] ~ %s key rotated, removing stale tunnel peer", info.ID)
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
					if info.VirtualIP != "" && la.IP.String() == info.VirtualIP {
						continue
					}
					lAddrs = append(lAddrs, la)
				}
			}
			ps.mu.Lock()
			ps.lanAddrs = lAddrs
			ps.mu.Unlock()
			punchNow = true
		}
		if a.cfg.Mode != "relay" && !ps.isRelayForced() && punchNow && ps.getDirectAddr() == nil {
			go a.burstPunch(ps)
		}
		if info.WGPubKey != "" && info.VirtualIP != "" {
			_ = a.bind.RegisterPeer(info.ID, info.VirtualIP)
			if pubHex, err := wgkey.Base64ToHex(info.WGPubKey); err == nil {
				fmt.Fprintf(&ipcBuf, "public_key=%s\nendpoint=%s:51820\nallowed_ip=%s/32\npersistent_keepalive_interval=25\n",
					pubHex, info.VirtualIP, info.VirtualIP)
			}
		}
	}
	for id, ps := range a.peers {
		if _, stillOnline := online[id]; !stillOnline {
			if ps.wgPubKey != "" {
				if pubHex, err := wgkey.Base64ToHex(ps.wgPubKey); err == nil {
					fmt.Fprintf(&ipcBuf, "public_key=%s\nremove=true\n", pubHex)
				}
			}
			delete(a.peers, id)
			log.Printf("[PEER] - %s (vip=%s offline)", id, ps.virtualIP)
		}
	}
	a.mu.Unlock()

	if wgDev == nil && ipcBuf.Len() > 0 {
		if a.cfg.Debug {
			log.Printf("[TUN] warning: tunnel not initialized yet, skipping peer sync")
		}
	} else if wgDev != nil && ipcBuf.Len() > 0 {
		if err := wgDev.IpcSet(ipcBuf.String()); err != nil {
			log.Printf("[TUN] IpcSet peers error: %v", err)
		} else if a.cfg.Debug {
			log.Printf("[TUN] synced %d peer(s)", len(infos)-1)
		}
	}
}

func (a *Agent) wsURL(path string, query url.Values) (string, error) {
	u, err := url.Parse(a.cfg.ServerURL)
	if err != nil {
		return "", err
	}
	switch strings.ToLower(u.Scheme) {
	case "https", "wss":
		u.Scheme = "wss"
	case "http", "ws":
		u.Scheme = "ws"
	default:
		return "", fmt.Errorf("unsupported server_url scheme: %s", u.Scheme)
	}
	u.Path = strings.TrimRight(u.Path, "/") + path
	if query != nil {
		u.RawQuery = query.Encode()
	}
	return u.String(), nil
}

func (a *Agent) tlsConfig() *tls.Config {
	return &tls.Config{InsecureSkipVerify: a.cfg.InsecureSkipVerify}
}

func (a *Agent) Run() {
	if a.cfg.Mode != "relay" {
		go a.readExternalUDP()
		go a.stunLoop()
		go a.punchLoop()
	} else {
		log.Printf("[MODE] relay-only mode enabled (STUN and UDP punching disabled)")
	}
	go a.peerStatusLoop()
	go a.statsLoop()
	go a.commandLoop()
	go a.relayLoop()
	a.signalLoop()
}

type peerStatusItem struct {
	ID         string   `json:"id"`
	VIP        string   `json:"vip"`
	Mode       string   `json:"mode"`
	DirectAddr string   `json:"direct_addr,omitempty"`
	STUNAddr   string   `json:"stun_addr,omitempty"`
	LANAddrs   []string `json:"lan_addrs,omitempty"`
}

func (a *Agent) peerStatusLoop() {
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		a.mu.RLock()
		items := make([]peerStatusItem, 0, len(a.peers))
		for _, ps := range a.peers {
			ps.mu.RLock()
			mode := ps.mode
			if mode == "" {
				mode = "RELAY"
			}
			if ps.localForceRelay || ps.remoteForceRelay {
				mode = "RELAY*"
			}
			item := peerStatusItem{
				ID:   ps.id,
				VIP:  ps.virtualIP,
				Mode: mode,
			}
			if ps.directAddr != nil && time.Since(ps.lastDirectSeen) < 25*time.Second {
				item.DirectAddr = ps.directAddr.String()
			}
			if ps.remoteSTUN != nil {
				item.STUNAddr = ps.remoteSTUN.String()
			}
			for _, la := range ps.lanAddrs {
				if la != nil {
					item.LANAddrs = append(item.LANAddrs, la.String())
				}
			}
			ps.mu.RUnlock()
			items = append(items, item)
		}
		a.mu.RUnlock()

		b, err := json.Marshal(items)
		if err != nil {
			continue
		}
		log.Printf("[PEERLIST] %s", string(b))
	}
}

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

func (a *Agent) statsLoop() {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	var prevTx, prevRx uint64
	for range ticker.C {
		curTx := a.txBytes.Load()
		curRx := a.rxBytes.Load()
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
		a.probeTimes.Range(func(k, v any) bool {
			if ts, ok := v.(int64); !ok || now-ts > int64(15*time.Second) {
				a.probeTimes.Delete(k)
			} else {
				inFlight++
			}
			return true
		})

		sent := a.probeSent.Load()
		recv := a.probeRecv.Load()
		lossPct := 0.0
		if sent > inFlight {
			settled := sent - inFlight
			if settled > recv {
				lossPct = float64(settled-recv) * 100.0 / float64(settled)
			}
		}

		a.mu.RLock()
		online := len(a.peers)
		myVIP := a.virtualIP
		a.mu.RUnlock()

		rtt := a.lastRTTMs.Load()
		if online == 0 {
			rtt = -1
		}

		s := agentStats{
			TxBPS:       txBPS,
			RxBPS:       rxBPS,
			TxTotal:     curTx,
			RxTotal:     curRx,
			RTTMs:       rtt,
			LossPct:     lossPct,
			OnlinePeers: online,
			VirtualIP:   myVIP,
		}
		if b, err := json.Marshal(s); err == nil {
			log.Printf("[STATS] %s", string(b))
		}
	}
}

func (a *Agent) readExternalUDP() {
	buf := make([]byte, 65535)
	for {
		n, raddr, err := a.udpConn.ReadFromUDP(buf)
		if err != nil {
			log.Printf("[UDP] read error: %v", err)
			return
		}
		pkt := buf[:n]
		if stun.IsSTUNPacket(pkt) {
			a.handleSTUNResponse(pkt)
			continue
		}
		pktType, payload, err := a.cipher.Open(pkt)
		if err != nil {
			if a.cfg.Debug {
				log.Printf("[OBFS] UDP decrypt failed from %s (len=%d): %v", raddr, len(pkt), err)
			}
			continue
		}
		switch pktType {
		case obfs.PacketProbe:
			seq, senderID, err := proto.DecodeProbe(payload)
			if err != nil {
				continue
			}
			a.mu.RLock()
			ps := a.peers[senderID]
			a.mu.RUnlock()
			if ps != nil {
				ps.recordDirect(raddr)
				if pong, err := a.cipher.Seal(obfs.PacketPong, proto.EncodeProbe(seq, a.cfg.NodeID)); err == nil {
					_, _ = a.udpConn.WriteToUDP(pong, raddr)
				}
			}
		case obfs.PacketPong:
			seq, senderID, err := proto.DecodeProbe(payload)
			if err != nil {
				continue
			}
			a.mu.RLock()
			ps := a.peers[senderID]
			a.mu.RUnlock()
			if ps != nil {
				ps.recordDirect(raddr)
				a.probeRecv.Add(1)
				if sentVal, ok := a.probeTimes.LoadAndDelete(seq); ok {
					if ts, ok := sentVal.(int64); ok {
						rtt := (time.Now().UnixNano() - ts) / int64(time.Millisecond)
						if rtt < 1 {
							rtt = 1
						}
						a.lastRTTMs.Store(rtt)
					}
				}
			}
		case obfs.PacketWGData:
			srcID, _, wgPayload, err := proto.DecodeRelayFrame(payload)
			if err != nil {
				continue
			}
			a.mu.RLock()
			ps := a.peers[srcID]
			a.mu.RUnlock()
			if ps != nil {
				if a.cfg.Debug && (len(wgPayload) == 148 || len(wgPayload) == 92 || len(wgPayload) == 64 || len(wgPayload) == 32) {
					log.Printf("[P2P-RX] from=%s via=DIRECT addr=%s wg_len=%d", srcID, raddr, len(wgPayload))
				}
				a.rxBytes.Add(uint64(len(pkt)))
				ps.recordDirect(raddr)
				a.bind.Inject(srcID, wgPayload)
			} else if a.cfg.Debug {
				log.Printf("[P2P-DBG] RX WG packet from unknown peer %q", srcID)
			}
		}
	}
}

func (a *Agent) handleSTUNResponse(pkt []byte) {
	a.stunMu.Lock()
	defer a.stunMu.Unlock()
	for txID, ch := range a.stunWait {
		if addr, err := stun.ParseBindingResponse(pkt, txID); err == nil {
			select {
			case ch <- addr:
			default:
			}
			delete(a.stunWait, txID)
			return
		}
	}
}

func collectLANAddrs(udpConn *net.UDPConn, excludeIface, excludeIP string) []string {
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
		if excludeIface != "" && strings.EqualFold(iface.Name, excludeIface) {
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
			if excludeIP != "" && ip4.String() == excludeIP {
				continue
			}
			out = append(out, net.JoinHostPort(ip4.String(), fmt.Sprintf("%d", laddr.Port)))
		}
	}
	return out
}

func (a *Agent) discoverPublicAddr() string {
	servers := a.cfg.STUNServers
	if len(servers) == 0 {
		return ""
	}
	winner := make(chan *net.UDPAddr, len(servers))
	txIDs := make([][12]byte, 0, len(servers))

	for _, srv := range servers {
		ch := make(chan *net.UDPAddr, 1)
		txID, err := stun.SendRequest(a.udpConn, srv)
		if err != nil {
			continue
		}
		a.stunMu.Lock()
		a.stunWait[txID] = ch
		a.stunMu.Unlock()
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

	a.stunMu.Lock()
	for _, id := range txIDs {
		delete(a.stunWait, id)
	}
	a.stunMu.Unlock()
	return res
}

func (a *Agent) burstPunch(ps *peerState) {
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
			a.sendPunchProbe(ps, t)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (a *Agent) stunLoop() {
	for {
		ep := a.discoverPublicAddr()
		if ep != "" {
			a.mu.Lock()
			changed := ep != a.myEndpoint
			a.myEndpoint = ep
			sig := a.sigConn
			a.mu.Unlock()
			if changed {
				log.Printf("[STUN] public endpoint: %s", ep)
				if sig != nil {
					_ = sig.WriteJSON(proto.SignalMessage{
						Type:     proto.MsgSTUNUpdate,
						Endpoint: ep,
						LANAddrs: collectLANAddrs(a.udpConn, a.cfg.TUNName, a.virtualIP),
					})
				}
			}
		}
		time.Sleep(30 * time.Second)
	}
}

func (a *Agent) sendPunchProbe(ps *peerState, addr *net.UDPAddr) {
	if addr == nil {
		return
	}
	seq := a.probeSeq.Add(1)
	if probe, err := a.cipher.Seal(obfs.PacketProbe, proto.EncodeProbe(seq, a.cfg.NodeID)); err == nil {
		a.probeTimes.Store(seq, time.Now().UnixNano())
		if _, err := a.udpConn.WriteToUDP(probe, addr); err == nil {
			a.probeSent.Add(1)
		} else {
			a.probeTimes.Delete(seq)
		}
	}
}

func (a *Agent) punchLoop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		a.mu.RLock()
		snapshot := make([]*peerState, 0, len(a.peers))
		for _, ps := range a.peers {
			snapshot = append(snapshot, ps)
		}
		sig := a.sigConn
		a.mu.RUnlock()

		for _, ps := range snapshot {
			ps.checkFallback()
			ps.mu.RLock()
			remoteSTUN := ps.remoteSTUN
			lanCount := len(ps.lanAddrs)
			directAddr := ps.directAddr
			isDirect := ps.directAddr != nil && time.Since(ps.lastDirectSeen) < 25*time.Second
			ps.mu.RUnlock()

			if ps.isRelayForced() {
				continue
			}
			if isDirect && directAddr != nil {
				a.sendPunchProbe(ps, directAddr)
				continue
			}
			if remoteSTUN != nil || lanCount > 0 {
				if a.cfg.Debug {
					stunStr := "none"
					if remoteSTUN != nil {
						stunStr = remoteSTUN.String()
					}
					log.Printf("[P2P-PUNCH] peer=%s stun=%s lan=%d", ps.id, stunStr, lanCount)
				}
				if sig != nil {
					_ = sig.WriteJSON(proto.SignalMessage{Type: proto.MsgPunch, TargetID: ps.id})
				}
				go a.burstPunch(ps)
			}
		}
	}
}

func (a *Agent) setPeerMode(peerID, mode string, notify bool) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != "p2p" && mode != "relay" {
		return
	}
	a.mu.RLock()
	ps := a.peers[peerID]
	sig := a.sigConn
	a.mu.RUnlock()
	if ps == nil {
		log.Printf("[MODE] peer=%s not found", peerID)
		return
	}

	ps.mu.Lock()
	if notify {
		ps.localForceRelay = (mode == "relay")
	} else {
		ps.remoteForceRelay = (mode == "relay")
	}
	forced := ps.localForceRelay || ps.remoteForceRelay
	if forced {
		ps.directAddr = nil
		ps.lastDirectSeen = time.Time{}
		ps.mode = "RELAY"
	}
	ps.mu.Unlock()

	if notify && sig != nil {
		_ = sig.WriteJSON(proto.SignalMessage{
			Type:     proto.MsgPeerMode,
			TargetID: peerID,
			Mode:     mode,
		})
	}

	if forced {
		src := "remote"
		if notify {
			src = "local"
		}
		log.Printf("[MODE] peer=%s -> RELAY (instant switch, by=%s)", peerID, src)
	} else {
		log.Printf("[MODE] peer=%s -> P2P (resuming direct punch)", peerID)
		if a.cfg.Mode != "relay" {
			go func() {
				if ep := a.discoverPublicAddr(); ep != "" {
					a.mu.Lock()
					a.myEndpoint = ep
					s := a.sigConn
					a.mu.Unlock()
					if s != nil {
						_ = s.WriteJSON(proto.SignalMessage{
							Type:     proto.MsgSTUNUpdate,
							Endpoint: ep,
							LANAddrs: collectLANAddrs(a.udpConn, a.cfg.TUNName, a.virtualIP),
						})
					}
				}
				a.burstPunch(ps)
			}()
		}
	}
}

func (a *Agent) commandLoop() {
	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 3 && strings.EqualFold(fields[0], "MODE") {
			a.setPeerMode(fields[1], fields[2], true)
		}
	}
}

func (a *Agent) signalLoop() {
	for {
		sigURL, err := a.wsURL("/ws/signal", nil)
		if err != nil {
			log.Fatalf("bad server_url: %v", err)
		}
		conn, err := ws.Dial(sigURL, nil, a.tlsConfig(), 10*time.Second)
		if err != nil {
			log.Printf("[SIGNAL] connect failed: %v (retry in 3s)", err)
			time.Sleep(3 * time.Second)
			continue
		}

		a.mu.RLock()
		ep := a.myEndpoint
		a.mu.RUnlock()
		var lanAddrs []string
		if a.cfg.Mode != "relay" {
			if ep == "" {
				ep = a.discoverPublicAddr()
				a.mu.Lock()
				a.myEndpoint = ep
				a.mu.Unlock()
			}
			lanAddrs = collectLANAddrs(a.udpConn, a.cfg.TUNName, a.virtualIP)
		}

		if err := conn.WriteJSON(proto.SignalMessage{
			Type:     proto.MsgRegister,
			Network:  a.cfg.Network,
			NodeID:   a.cfg.NodeID,
			Token:    a.cfg.Token,
			Endpoint: ep,
			LANAddrs: lanAddrs,
			WGPubKey: a.keys.PublicKeyBase64,
		}); err != nil {
			_ = conn.Close()
			time.Sleep(3 * time.Second)
			continue
		}

		a.mu.Lock()
		a.sigConn = conn
		a.mu.Unlock()
		log.Printf("[SIGNAL] connected as %s/%s (ep=%s)", a.cfg.Network, a.cfg.NodeID, ep)

		done := make(chan struct{})
		go func() {
			t := time.NewTicker(25 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-done:
					return
				case <-t.C:
					_ = conn.WriteJSON(proto.SignalMessage{Type: proto.MsgPing})
				}
			}
		}()

		for {
			_ = conn.SetReadDeadline(time.Now().Add(90 * time.Second))
			op, data, err := conn.ReadMessage()
			if err != nil {
				log.Printf("[SIGNAL] disconnected: %v", err)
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
			case proto.MsgIDConflict:
				newID := strings.TrimSpace(msg.NodeID)
				if newID == "" {
					var rb [3]byte
					_, _ = rand.Read(rb[:])
					newID = "node-" + hex.EncodeToString(rb[:])
				}
				oldID := a.cfg.NodeID
				a.mu.Lock()
				a.cfg.NodeID = newID
				rc := a.relayConn
				a.mu.Unlock()
				log.Printf("[SIGNAL] NodeID %s 冲突，自动切换为 %s 并重连", oldID, newID)
				log.Printf("[NODEID] %s", newID)
				if rc != nil {
					_ = rc.Close()
				}
				_ = conn.Close()
			case proto.MsgError:
				log.Printf("[SIGNAL] server error: %s", msg.Error)
			case proto.MsgWelcome:
				if msg.VirtualIP != "" {
					if err := a.ensureWireGuardUp(msg.VirtualIP, msg.Subnet); err != nil {
						log.Printf("[TUN] init error: %v", err)
					}
				}
			case proto.MsgPeers:
				a.syncPeers(msg.Peers)
			case proto.MsgPeerMode:
				if msg.FromID != "" && (msg.Mode == "p2p" || msg.Mode == "relay") {
					a.setPeerMode(msg.FromID, msg.Mode, false)
				}
			case proto.MsgPunch:
				if a.cfg.Mode == "relay" {
					continue
				}
				a.mu.RLock()
				ps := a.peers[msg.FromID]
				a.mu.RUnlock()
				if ps != nil && msg.Endpoint != "" {
					if addr, err := net.ResolveUDPAddr("udp", msg.Endpoint); err == nil {
						ps.mu.Lock()
						ps.remoteSTUN = addr
						ps.mu.Unlock()
						go func(p *peerState, target *net.UDPAddr) {
							for i := 0; i < 4; i++ {
								a.sendPunchProbe(p, target)
								time.Sleep(150 * time.Millisecond)
							}
						}(ps, addr)
					}
				}
			}
		}

		close(done)
		_ = conn.Close()
		a.mu.Lock()
		if a.sigConn == conn {
			a.sigConn = nil
		}
		a.mu.Unlock()
		time.Sleep(3 * time.Second)
	}
}

func (a *Agent) relayLoop() {
	for {
		q := url.Values{}
		q.Set("network", a.cfg.Network)
		q.Set("node_id", a.cfg.NodeID)
		relayURL, err := a.wsURL("/ws/relay", q)
		if err != nil {
			log.Fatalf("bad server_url: %v", err)
		}
		headers := http.Header{}
		if a.cfg.Token != "" {
			headers.Set("Authorization", "Bearer "+a.cfg.Token)
		}
		conn, err := ws.Dial(relayURL, headers, a.tlsConfig(), 10*time.Second)
		if err != nil {
			log.Printf("[RELAY] connect failed: %v (retry in 1s)", err)
			time.Sleep(1 * time.Second)
			continue
		}

		a.mu.Lock()
		a.relayConn = conn
		a.mu.Unlock()
		log.Printf("[RELAY] connected")

		done := make(chan struct{})
		go func() {
			t := time.NewTicker(10 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-done:
					return
				case <-t.C:
					_ = conn.WriteMessage(ws.OpPing, nil)
				}
			}
		}()

		for {
			_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
			op, data, err := conn.ReadMessage()
			if err != nil {
				log.Printf("[RELAY] disconnected: %v", err)
				break
			}
			if op != ws.OpBinary {
				continue
			}
			srcID, dstID, obfsPkt, err := proto.DecodeRelayFrame(data)
			if err != nil || dstID != a.cfg.NodeID {
				continue
			}
			pktType, payload, err := a.cipher.Open(obfsPkt)
			if err != nil || pktType != obfs.PacketWGData {
				continue
			}
			_, _, wgPayload, err := proto.DecodeRelayFrame(payload)
			if err != nil {
				continue
			}
			a.rxBytes.Add(uint64(len(obfsPkt)))
			if a.cfg.Debug && (len(wgPayload) == 148 || len(wgPayload) == 92 || len(wgPayload) == 64 || len(wgPayload) == 32) {
				log.Printf("[P2P-RX] from=%s via=RELAY wg_len=%d", srcID, len(wgPayload))
			}
			a.bind.Inject(srcID, wgPayload)
		}

		close(done)
		_ = conn.Close()
		a.mu.Lock()
		if a.relayConn == conn {
			a.relayConn = nil
		}
		a.mu.Unlock()
		time.Sleep(3 * time.Second)
	}
}

func main() {
	cfgPath := flag.String("config", "agent.json", "path to agent JSON config file")
	modeFlag := flag.String("mode", "", "connection mode: p2p (default) or relay")
	debugFlag := flag.Bool("debug", false, "enable verbose tunnel handshake and P2P debug logs")
	noPrompt := flag.Bool("no-prompt", false, "skip interactive systemd autostart prompt on Linux")
	uninstallFlag := flag.Bool("uninstall", false, "uninstall Linux service, config, and binary")
	uFlag := flag.Bool("u", false, "shorthand for -uninstall")
	flag.Parse()

	if *uninstallFlag || *uFlag {
		uninstallAgent(*cfgPath)
		return
	}

	b, err := os.ReadFile(*cfgPath)
	if err != nil {
		if os.IsNotExist(err) && !*noPrompt && maybeGuidedSetup(*cfgPath) {
			b, err = os.ReadFile(*cfgPath)
		}
		if err != nil {
			log.Fatalf("read config %s: %v", *cfgPath, err)
		}
	}
	var cfg AgentConfig
	if err := json.Unmarshal(b, &cfg); err != nil {
		log.Fatalf("parse config: %v", err)
	}
	if *modeFlag != "" {
		cfg.Mode = *modeFlag
	}
	if *debugFlag {
		cfg.Debug = true
	}

	if !*noPrompt && maybeInstallAgentService(*cfgPath, *modeFlag, *debugFlag) {
		return
	}

	agent, err := NewAgent(cfg)
	if err != nil {
		log.Fatalf("init agent: %v", err)
	}
	log.Printf("DF-5C P2P agent started (node=%s network=%s server=%s)", cfg.NodeID, cfg.Network, cfg.ServerURL)
	agent.Run()
}
