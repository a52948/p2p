package main

import (
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"p2p-wg-https/internal/proto"
	"p2p-wg-https/internal/ws"
)

//go:embed admin.html
var adminHTML []byte

type ServerConfig struct {
	Addr     string `json:"addr"`
	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
	Token    string `json:"token"`
}

type signalClient struct {
	network     string
	nodeID      string
	endpoint    string
	connectedAt time.Time
	conn        *ws.Conn
}

type relayClient struct {
	network     string
	nodeID      string
	connectedAt time.Time
	conn        *ws.Conn
}

type NodeStatus struct {
	Network      string `json:"network"`
	NodeID       string `json:"node_id"`
	Endpoint     string `json:"endpoint,omitempty"`
	SignalOnline bool   `json:"signal_online"`
	RelayOnline  bool   `json:"relay_online"`
	ConnectedAt  string `json:"connected_at,omitempty"`
}

type Hub struct {
	token     string
	startedAt time.Time

	mu      sync.RWMutex
	signals map[string]map[string]*signalClient // network -> nodeID -> client
	relays  map[string]map[string]*relayClient  // network -> nodeID -> client
}

func NewHub(token string) *Hub {
	return &Hub{
		token:     token,
		startedAt: time.Now(),
		signals:   make(map[string]map[string]*signalClient),
		relays:    make(map[string]map[string]*relayClient),
	}
}

func (h *Hub) authOK(provided string) bool {
	if h.token == "" {
		return true
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(h.token)) == 1
}

func extractToken(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	if strings.HasPrefix(auth, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	}
	if t := r.URL.Query().Get("token"); t != "" {
		return t
	}
	return ""
}

func (h *Hub) handleAdminPage(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/" {
		http.Redirect(w, r, "/admin", http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(adminHTML)
}

func (h *Hub) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status": "ok",
		"time":   time.Now().UTC().Format(time.RFC3339),
	})
}

func (h *Hub) handleStatus(w http.ResponseWriter, r *http.Request) {
	if !h.authOK(extractToken(r)) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	h.mu.RLock()
	nodeMap := make(map[string]*NodeStatus)
	networks := make(map[string]struct{})
	totalRelays := 0

	for netName, m := range h.signals {
		networks[netName] = struct{}{}
		for id, sc := range m {
			key := netName + "\x00" + id
			nodeMap[key] = &NodeStatus{
				Network:      netName,
				NodeID:       id,
				Endpoint:     sc.endpoint,
				SignalOnline: true,
				ConnectedAt:  sc.connectedAt.UTC().Format(time.RFC3339),
			}
		}
	}
	for netName, m := range h.relays {
		networks[netName] = struct{}{}
		for id, rc := range m {
			totalRelays++
			key := netName + "\x00" + id
			if ns, ok := nodeMap[key]; ok {
				ns.RelayOnline = true
			} else {
				nodeMap[key] = &NodeStatus{
					Network:     netName,
					NodeID:      id,
					RelayOnline: true,
					ConnectedAt: rc.connectedAt.UTC().Format(time.RFC3339),
				}
			}
		}
	}
	h.mu.RUnlock()

	nodes := make([]NodeStatus, 0, len(nodeMap))
	for _, ns := range nodeMap {
		nodes = append(nodes, *ns)
	}
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].Network != nodes[j].Network {
			return nodes[i].Network < nodes[j].Network
		}
		return nodes[i].NodeID < nodes[j].NodeID
	})

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"uptime_seconds": int64(time.Since(h.startedAt).Seconds()),
		"total_nodes":    len(nodes),
		"total_networks": len(networks),
		"total_relays":   totalRelays,
		"nodes":          nodes,
	})
}

func (h *Hub) handleKick(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.authOK(extractToken(r)) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var req struct {
		Network string `json:"network"`
		NodeID  string `json:"node_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Network == "" || req.NodeID == "" {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}

	h.mu.Lock()
	var sc *signalClient
	var rc *relayClient
	if m := h.signals[req.Network]; m != nil {
		sc = m[req.NodeID]
		delete(m, req.NodeID)
	}
	if m := h.relays[req.Network]; m != nil {
		rc = m[req.NodeID]
		delete(m, req.NodeID)
	}
	h.mu.Unlock()

	if sc != nil {
		_ = sc.conn.Close()
	}
	if rc != nil {
		_ = rc.conn.Close()
	}
	log.Printf("[ADMIN] kicked %s/%s", req.Network, req.NodeID)
	h.broadcastPeers(req.Network)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
}

func (h *Hub) handleListPeers(w http.ResponseWriter, r *http.Request) {
	if !h.authOK(extractToken(r)) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	network := r.URL.Query().Get("network")
	if network == "" {
		network = "default"
	}
	peers := h.snapshotPeers(network)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"network": network,
		"peers":   peers,
	})
}

func (h *Hub) snapshotPeers(network string) []proto.PeerInfo {
	h.mu.RLock()
	defer h.mu.RUnlock()
	netMap := h.signals[network]
	out := make([]proto.PeerInfo, 0, len(netMap))
	for _, c := range netMap {
		out = append(out, proto.PeerInfo{
			ID:       c.nodeID,
			Endpoint: c.endpoint,
			Online:   true,
		})
	}
	return out
}

func (h *Hub) broadcastPeers(network string) {
	h.mu.RLock()
	netMap := h.signals[network]
	clients := make([]*signalClient, 0, len(netMap))
	peers := make([]proto.PeerInfo, 0, len(netMap))
	for _, c := range netMap {
		clients = append(clients, c)
		peers = append(peers, proto.PeerInfo{
			ID:       c.nodeID,
			Endpoint: c.endpoint,
			Online:   true,
		})
	}
	h.mu.RUnlock()

	msg := proto.SignalMessage{
		Type:    proto.MsgPeers,
		Network: network,
		Peers:   peers,
	}
	for _, c := range clients {
		go func(sc *signalClient) {
			_ = sc.conn.WriteJSON(msg)
		}(c)
	}
}

func (h *Hub) handleSignalWS(w http.ResponseWriter, r *http.Request) {
	conn, err := ws.Upgrade(w, r)
	if err != nil {
		return
	}
	defer conn.Close()

	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	op, data, err := conn.ReadMessage()
	if err != nil || op != ws.OpText {
		return
	}
	var reg proto.SignalMessage
	if err := json.Unmarshal(data, &reg); err != nil || reg.Type != proto.MsgRegister {
		_ = conn.WriteJSON(proto.SignalMessage{Type: proto.MsgError, Error: "expected register message"})
		return
	}
	if !h.authOK(reg.Token) {
		_ = conn.WriteJSON(proto.SignalMessage{Type: proto.MsgError, Error: "unauthorized"})
		return
	}
	if reg.NodeID == "" {
		_ = conn.WriteJSON(proto.SignalMessage{Type: proto.MsgError, Error: "missing node_id"})
		return
	}
	network := reg.Network
	if network == "" {
		network = "default"
	}

	sc := &signalClient{
		network:     network,
		nodeID:      reg.NodeID,
		endpoint:    reg.Endpoint,
		connectedAt: time.Now(),
		conn:        conn,
	}

	h.mu.Lock()
	if h.signals[network] == nil {
		h.signals[network] = make(map[string]*signalClient)
	}
	if old := h.signals[network][sc.nodeID]; old != nil {
		_ = old.conn.Close()
	}
	h.signals[network][sc.nodeID] = sc
	h.mu.Unlock()

	log.Printf("[SIGNAL] + %s/%s endpoint=%s", network, sc.nodeID, sc.endpoint)
	_ = conn.WriteJSON(proto.SignalMessage{
		Type:    proto.MsgWelcome,
		Network: network,
		NodeID:  sc.nodeID,
	})
	h.broadcastPeers(network)

	defer func() {
		h.mu.Lock()
		if netMap := h.signals[network]; netMap != nil && netMap[sc.nodeID] == sc {
			delete(netMap, sc.nodeID)
			if len(netMap) == 0 {
				delete(h.signals, network)
			}
		}
		h.mu.Unlock()
		log.Printf("[SIGNAL] - %s/%s", network, sc.nodeID)
		h.broadcastPeers(network)
	}()

	for {
		_ = conn.SetReadDeadline(time.Now().Add(90 * time.Second))
		op, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		if op != ws.OpText {
			continue
		}
		var msg proto.SignalMessage
		if err := json.Unmarshal(data, &msg); err != nil {
			continue
		}

		switch msg.Type {
		case proto.MsgPing:
			_ = conn.WriteJSON(proto.SignalMessage{Type: proto.MsgPong})

		case proto.MsgSTUNUpdate:
			if msg.Endpoint != "" && msg.Endpoint != sc.endpoint {
				h.mu.Lock()
				sc.endpoint = msg.Endpoint
				h.mu.Unlock()
				log.Printf("[STUN] %s/%s -> %s", network, sc.nodeID, msg.Endpoint)
				h.broadcastPeers(network)
			}

		case proto.MsgPunch:
			if msg.TargetID == "" {
				continue
			}
			h.mu.RLock()
			target := h.signals[network][msg.TargetID]
			srcEndpoint := sc.endpoint
			h.mu.RUnlock()
			if target != nil {
				_ = target.conn.WriteJSON(proto.SignalMessage{
					Type:     proto.MsgPunch,
					Network:  network,
					FromID:   sc.nodeID,
					Endpoint: srcEndpoint,
				})
			}
		}
	}
}

func (h *Hub) handleRelayWS(w http.ResponseWriter, r *http.Request) {
	if !h.authOK(extractToken(r)) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	network := r.URL.Query().Get("network")
	if network == "" {
		network = "default"
	}
	nodeID := r.URL.Query().Get("node_id")
	if nodeID == "" {
		http.Error(w, "missing node_id", http.StatusBadRequest)
		return
	}

	conn, err := ws.Upgrade(w, r)
	if err != nil {
		return
	}
	defer conn.Close()

	rc := &relayClient{network: network, nodeID: nodeID, connectedAt: time.Now(), conn: conn}
	h.mu.Lock()
	if h.relays[network] == nil {
		h.relays[network] = make(map[string]*relayClient)
	}
	if old := h.relays[network][nodeID]; old != nil {
		_ = old.conn.Close()
	}
	h.relays[network][nodeID] = rc
	h.mu.Unlock()

	log.Printf("[RELAY] + %s/%s", network, nodeID)
	defer func() {
		h.mu.Lock()
		if netMap := h.relays[network]; netMap != nil && netMap[nodeID] == rc {
			delete(netMap, nodeID)
			if len(netMap) == 0 {
				delete(h.relays, network)
			}
		}
		h.mu.Unlock()
		log.Printf("[RELAY] - %s/%s", network, nodeID)
	}()

	for {
		_ = conn.SetReadDeadline(time.Now().Add(90 * time.Second))
		op, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		if op != ws.OpBinary {
			continue
		}
		srcID, dstID, _, err := proto.DecodeRelayFrame(data)
		if err != nil || srcID != nodeID {
			continue
		}
		h.mu.RLock()
		dst := h.relays[network][dstID]
		h.mu.RUnlock()
		if dst != nil {
			_ = dst.conn.WriteMessage(ws.OpBinary, data)
		}
	}
}

func loadConfig(path string, cfg *ServerConfig) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, cfg)
}

func main() {
	cfgPath := flag.String("config", "", "path to JSON config file")
	addr := flag.String("addr", ":8080", "listen address (e.g. :8080, 127.0.0.1:8080, or :443)")
	certFile := flag.String("cert", "", "TLS certificate file (omit when behind Nginx/Caddy)")
	keyFile := flag.String("key", "", "TLS private key file (omit when behind Nginx/Caddy)")
	token := flag.String("token", "", "shared authentication token for nodes and admin UI")
	flag.Parse()

	cfg := ServerConfig{
		Addr:     *addr,
		CertFile: *certFile,
		KeyFile:  *keyFile,
		Token:    *token,
	}
	if *cfgPath != "" {
		if err := loadConfig(*cfgPath, &cfg); err != nil {
			log.Fatalf("load config: %v", err)
		}
	}

	hub := NewHub(cfg.Token)
	mux := http.NewServeMux()
	mux.HandleFunc("/", hub.handleAdminPage)
	mux.HandleFunc("/admin", hub.handleAdminPage)
	mux.HandleFunc("/healthz", hub.handleHealth)
	mux.HandleFunc("/api/v1/status", hub.handleStatus)
	mux.HandleFunc("/api/v1/kick", hub.handleKick)
	mux.HandleFunc("/api/v1/peers", hub.handleListPeers)
	mux.HandleFunc("/ws/signal", hub.handleSignalWS)
	mux.HandleFunc("/ws/relay", hub.handleRelayWS)

	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	if cfg.CertFile != "" && cfg.KeyFile != "" {
		log.Printf("p2p-wg-https server listening on https://%s (admin UI at /admin)", cfg.Addr)
		log.Fatal(srv.ListenAndServeTLS(cfg.CertFile, cfg.KeyFile))
	} else {
		log.Printf("p2p-wg-https server listening on http://%s (reverse-proxy mode, admin UI at /admin)", cfg.Addr)
		log.Fatal(srv.ListenAndServe())
	}
}
