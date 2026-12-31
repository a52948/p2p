package main

import (
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"p2p-wg-https/internal/obfs"
	"p2p-wg-https/internal/proto"
	"p2p-wg-https/internal/stun"
	"p2p-wg-https/internal/ws"
)

type PeerMapping struct {
	PeerID    string `json:"peer_id"`
	LocalPort int    `json:"local_port"` // Local UDP port where official WireGuard sets Endpoint = 127.0.0.1:<local_port>
}

type AgentConfig struct {
	ServerURL          string        `json:"server_url"` // e.g. https://vpn.example.com
	Network            string        `json:"network"`
	NodeID             string        `json:"node_id"`
	Token              string        `json:"token"`
	ObfsPSK            string        `json:"obfs_psk"`
	WGListenPort       int           `json:"wg_listen_port"` // Local official WireGuard ListenPort
	UDPBindAddr        string        `json:"udp_bind_addr"`  // External UDP socket shared by STUN + P2P (default :0)
	STUNServers        []string      `json:"stun_servers"`
	Peers              []PeerMapping `json:"peers"`
	InsecureSkipVerify bool          `json:"insecure_skip_verify"`
}

type peerState struct {
	id         string
	localPort  int
	localConn  *net.UDPConn
	wgPeerAddr *net.UDPAddr // Observed 127.0.0.1:<ephemeral_or_listen_port> of local WG

	mu             sync.RWMutex
	remoteSTUN     *net.UDPAddr // Public endpoint reported by signaling server
	directAddr     *net.UDPAddr // Verified working direct UDP address
	lastDirectSeen time.Time
	mode           string // "DIRECT" or "RELAY"
}

func (p *peerState) isDirect() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.directAddr != nil && time.Since(p.lastDirectSeen) < 25*time.Second
}

func (p *peerState) recordDirect(addr *net.UDPAddr) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.directAddr = addr
	p.lastDirectSeen = time.Now()
	if p.mode != "DIRECT" {
		p.mode = "DIRECT"
		log.Printf("[P2P] peer=%s mode=DIRECT addr=%s", p.id, addr.String())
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

func (p *peerState) checkFallback() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.mode == "DIRECT" && time.Since(p.lastDirectSeen) >= 25*time.Second {
		p.mode = "RELAY"
		log.Printf("[P2P] peer=%s mode=RELAY (direct timeout)", p.id)
	}
}

type Agent struct {
	cfg        AgentConfig
	cipher     *obfs.Cipher
	udpConn    *net.UDPConn
	wgLocalDst *net.UDPAddr
	peers      map[string]*peerState

	mu         sync.RWMutex
	sigConn    *ws.Conn
	relayConn  *ws.Conn
	myEndpoint string

	stunMu   sync.Mutex
	stunWait map[[12]byte]chan *net.UDPAddr

	probeSeq atomic.Uint64
}

func NewAgent(cfg AgentConfig) (*Agent, error) {
	if cfg.Network == "" {
		cfg.Network = "default"
	}
	if cfg.NodeID == "" {
		return nil, fmt.Errorf("node_id is required")
	}
	if cfg.ServerURL == "" {
		return nil, fmt.Errorf("server_url is required")
	}
	if cfg.WGListenPort == 0 {
		cfg.WGListenPort = 51820
	}
	if cfg.UDPBindAddr == "" {
		cfg.UDPBindAddr = "0.0.0.0:0"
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

	wgDst, err := net.ResolveUDPAddr("udp", fmt.Sprintf("127.0.0.1:%d", cfg.WGListenPort))
	if err != nil {
		_ = udpConn.Close()
		return nil, err
	}

	a := &Agent{
		cfg:        cfg,
		cipher:     c,
		udpConn:    udpConn,
		wgLocalDst: wgDst,
		peers:      make(map[string]*peerState),
		stunWait:   make(map[[12]byte]chan *net.UDPAddr),
	}

	for _, pm := range cfg.Peers {
		if pm.PeerID == "" || pm.LocalPort == 0 {
			continue
		}
		laddr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("127.0.0.1:%d", pm.LocalPort))
		if err != nil {
			return nil, fmt.Errorf("resolve local port %d for peer %s: %w", pm.LocalPort, pm.PeerID, err)
		}
		lconn, err := net.ListenUDP("udp", laddr)
		if err != nil {
			return nil, fmt.Errorf("listen local port %d for peer %s: %w", pm.LocalPort, pm.PeerID, err)
		}
		a.peers[pm.PeerID] = &peerState{
			id:        pm.PeerID,
			localPort: pm.LocalPort,
			localConn: lconn,
			mode:      "RELAY",
		}
		log.Printf("[BRIDGE] peer=%s WG Endpoint=127.0.0.1:%d -> local WG=127.0.0.1:%d",
			pm.PeerID, pm.LocalPort, cfg.WGListenPort)
	}

	return a, nil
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
	return &tls.Config{
		InsecureSkipVerify: a.cfg.InsecureSkipVerify,
	}
}

func (a *Agent) Run() {
	go a.readExternalUDP()
	for _, p := range a.peers {
		go a.readLocalWG(p)
	}
	go a.stunLoop()
	go a.punchLoop()
	go a.relayLoop()
	a.signalLoop()
}

// readExternalUDP demultiplexes incoming STUN responses and obfuscated P2P packets
// sharing the exact same external UDP socket.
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
			// Silently drop unknown/unauthenticated/malformed packets.
			continue
		}

		switch pktType {
		case obfs.PacketProbe:
			_, senderID, err := proto.DecodeProbe(payload)
			if err != nil {
				continue
			}
			if ps := a.peers[senderID]; ps != nil {
				ps.recordDirect(raddr)
				if pong, err := a.cipher.Seal(obfs.PacketPong, proto.EncodeProbe(a.probeSeq.Add(1), a.cfg.NodeID)); err == nil {
					_, _ = a.udpConn.WriteToUDP(pong, raddr)
				}
			}

		case obfs.PacketPong:
			_, senderID, err := proto.DecodeProbe(payload)
			if err != nil {
				continue
			}
			if ps := a.peers[senderID]; ps != nil {
				ps.recordDirect(raddr)
			}

		case obfs.PacketWGData:
			srcID, _, wgPayload, err := proto.DecodeRelayFrame(payload)
			if err != nil {
				continue
			}
			if ps := a.peers[srcID]; ps != nil {
				ps.recordDirect(raddr)
				a.deliverToLocalWG(ps, wgPayload)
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

func (a *Agent) discoverPublicAddr() string {
	for _, srv := range a.cfg.STUNServers {
		ch := make(chan *net.UDPAddr, 1)
		txID, err := stun.SendRequest(a.udpConn, srv)
		if err != nil {
			continue
		}
		a.stunMu.Lock()
		a.stunWait[txID] = ch
		a.stunMu.Unlock()

		select {
		case addr := <-ch:
			return addr.String()
		case <-time.After(2 * time.Second):
			a.stunMu.Lock()
			delete(a.stunWait, txID)
			a.stunMu.Unlock()
		}
	}
	return ""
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
				log.Printf("[STUN] public endpoint discovered: %s", ep)
				if sig != nil {
					_ = sig.WriteJSON(proto.SignalMessage{
						Type:     proto.MsgSTUNUpdate,
						Endpoint: ep,
					})
				}
			}
		}
		time.Sleep(30 * time.Second)
	}
}

// readLocalWG receives standard WireGuard UDP packets from the official local client,
// encrypts/obfuscates them, and sends them either DIRECT via P2P UDP or via WSS Relay.
func (a *Agent) readLocalWG(ps *peerState) {
	buf := make([]byte, 65535)
	for {
		n, srcAddr, err := ps.localConn.ReadFromUDP(buf)
		if err != nil {
			log.Printf("[BRIDGE] peer=%s local read error: %v", ps.id, err)
			return
		}
		ps.mu.Lock()
		ps.wgPeerAddr = srcAddr
		ps.mu.Unlock()

		// Wrap raw WG payload with srcID/dstID inside the encrypted envelope.
		inner, err := proto.EncodeRelayFrame(a.cfg.NodeID, ps.id, buf[:n])
		if err != nil {
			continue
		}
		obfsPkt, err := a.cipher.Seal(obfs.PacketWGData, inner)
		if err != nil {
			continue
		}

		if directAddr := ps.getDirectAddr(); directAddr != nil {
			if _, err := a.udpConn.WriteToUDP(obfsPkt, directAddr); err == nil {
				continue
			}
		}

		// Fallback to WSS relay on the same HTTPS 443 server port.
		a.sendRelay(ps.id, obfsPkt)
	}
}

func (a *Agent) deliverToLocalWG(ps *peerState, wgPayload []byte) {
	_, _ = ps.localConn.WriteToUDP(wgPayload, a.wgLocalDst)
}

func (a *Agent) sendRelay(dstID string, obfsPkt []byte) {
	a.mu.RLock()
	rc := a.relayConn
	a.mu.RUnlock()
	if rc == nil {
		return
	}
	frame, err := proto.EncodeRelayFrame(a.cfg.NodeID, dstID, obfsPkt)
	if err != nil {
		return
	}
	_ = rc.WriteMessage(ws.OpBinary, frame)
}

func (a *Agent) sendPunchProbe(ps *peerState, addr *net.UDPAddr) {
	if addr == nil {
		return
	}
	probe, err := a.cipher.Seal(obfs.PacketProbe, proto.EncodeProbe(a.probeSeq.Add(1), a.cfg.NodeID))
	if err != nil {
		return
	}
	_, _ = a.udpConn.WriteToUDP(probe, addr)
}

func (a *Agent) punchLoop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		for _, ps := range a.peers {
			ps.checkFallback()
			ps.mu.RLock()
			remoteSTUN := ps.remoteSTUN
			directAddr := ps.directAddr
			isDirect := ps.directAddr != nil && time.Since(ps.lastDirectSeen) < 25*time.Second
			ps.mu.RUnlock()

			if isDirect && directAddr != nil {
				// Keep NAT pinhole alive with encrypted probes.
				a.sendPunchProbe(ps, directAddr)
				continue
			}

			if remoteSTUN != nil {
				// Ask server to trigger simultaneous punch on peer, then burst probes.
				a.mu.RLock()
				sig := a.sigConn
				a.mu.RUnlock()
				if sig != nil {
					_ = sig.WriteJSON(proto.SignalMessage{
						Type:     proto.MsgPunch,
						TargetID: ps.id,
					})
				}
				go func(p *peerState, target *net.UDPAddr) {
					for i := 0; i < 4; i++ {
						a.sendPunchProbe(p, target)
						time.Sleep(150 * time.Millisecond)
					}
				}(ps, remoteSTUN)
			}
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
		if ep == "" {
			ep = a.discoverPublicAddr()
			a.mu.Lock()
			a.myEndpoint = ep
			a.mu.Unlock()
		}

		err = conn.WriteJSON(proto.SignalMessage{
			Type:     proto.MsgRegister,
			Network:  a.cfg.Network,
			NodeID:   a.cfg.NodeID,
			Token:    a.cfg.Token,
			Endpoint: ep,
		})
		if err != nil {
			_ = conn.Close()
			time.Sleep(3 * time.Second)
			continue
		}

		a.mu.Lock()
		a.sigConn = conn
		a.mu.Unlock()
		log.Printf("[SIGNAL] connected to %s as %s/%s (ep=%s)", sigURL, a.cfg.Network, a.cfg.NodeID, ep)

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
			case proto.MsgError:
				log.Printf("[SIGNAL] server error: %s", msg.Error)
			case proto.MsgPeers:
				for _, info := range msg.Peers {
					if ps := a.peers[info.ID]; ps != nil && info.Endpoint != "" {
						if addr, err := net.ResolveUDPAddr("udp", info.Endpoint); err == nil {
							ps.mu.Lock()
							ps.remoteSTUN = addr
							ps.mu.Unlock()
						}
					}
				}
			case proto.MsgPunch:
				if ps := a.peers[msg.FromID]; ps != nil && msg.Endpoint != "" {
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
			log.Printf("[RELAY] connect failed: %v (retry in 3s)", err)
			time.Sleep(3 * time.Second)
			continue
		}

		a.mu.Lock()
		a.relayConn = conn
		a.mu.Unlock()
		log.Printf("[RELAY] connected to %s", relayURL)

		done := make(chan struct{})
		go func() {
			t := time.NewTicker(25 * time.Second)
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
			_ = conn.SetReadDeadline(time.Now().Add(90 * time.Second))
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
			if ps := a.peers[srcID]; ps != nil {
				a.deliverToLocalWG(ps, wgPayload)
			}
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
	flag.Parse()

	b, err := os.ReadFile(*cfgPath)
	if err != nil {
		log.Fatalf("read config %s: %v", *cfgPath, err)
	}
	var cfg AgentConfig
	if err := json.Unmarshal(b, &cfg); err != nil {
		log.Fatalf("parse config: %v", err)
	}

	agent, err := NewAgent(cfg)
	if err != nil {
		log.Fatalf("init agent: %v", err)
	}
	log.Printf("p2p-wg-https agent started (node=%s network=%s server=%s)", cfg.NodeID, cfg.Network, cfg.ServerURL)
	agent.Run()
}
