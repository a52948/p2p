package main

import (
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/netip"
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

const (
	defaultSubnet     = "10.10.0.0/24"
	defaultAdminUser  = "admin"
	defaultAdminPass  = "admin123"
	maxLoginFailures  = 5
	loginLockDuration = 30 * time.Minute
	adminSessionTTL   = 24 * time.Hour
)

type ServerConfig struct {
	Addr      string `json:"addr"`
	CertFile  string `json:"cert_file"`
	KeyFile   string `json:"key_file"`
	Token     string `json:"token"`
	AdminUser string `json:"admin_user"`
	AdminPass string `json:"admin_pass"`
	StateFile string `json:"state_file"`
}

type PersistedState struct {
	Token     string                       `json:"token,omitempty"`
	AdminUser string                       `json:"admin_user,omitempty"`
	AdminPass string                       `json:"admin_pass,omitempty"`
	Subnets   map[string]string            `json:"subnets"`
	IPAlloc   map[string]map[string]string `json:"ip_alloc"`
}

type loginAttempt struct {
	failures    int
	lockedUntil time.Time
}

type signalClient struct {
	network     string
	nodeID      string
	endpoint    string
	lanAddrs    []string
	wgPubKey    string
	virtualIP   string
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
	VirtualIP    string `json:"virtual_ip,omitempty"`
	WGPubKey     string `json:"wg_pubkey,omitempty"`
	Endpoint     string `json:"endpoint,omitempty"`
	SignalOnline bool   `json:"signal_online"`
	RelayOnline  bool   `json:"relay_online"`
	ConnectedAt  string `json:"connected_at,omitempty"`
}

type NetworkSummary struct {
	Network     string `json:"network"`
	Subnet      string `json:"subnet"`
	OnlineNodes int    `json:"online_nodes"`
	Custom      bool   `json:"custom"`
}

type Hub struct {
	token     string
	adminUser string
	adminPass string
	stateFile string
	startedAt time.Time

	mu            sync.RWMutex
	signals       map[string]map[string]*signalClient // network -> nodeID -> client
	relays        map[string]map[string]*relayClient  // network -> nodeID -> client
	subnets       map[string]string                   // network -> CIDR
	ipAlloc       map[string]map[string]string        // network -> nodeID -> virtualIP
	adminSessions map[string]time.Time                // sessionToken -> expiresAt
	loginAttempts map[string]*loginAttempt            // clientIP -> attempt state
}

func NewHub(token, adminUser, adminPass, stateFile string) *Hub {
	h := &Hub{
		token:         token,
		adminUser:     adminUser,
		adminPass:     adminPass,
		stateFile:     stateFile,
		startedAt:     time.Now(),
		signals:       make(map[string]map[string]*signalClient),
		relays:        make(map[string]map[string]*relayClient),
		subnets:       make(map[string]string),
		ipAlloc:       make(map[string]map[string]string),
		adminSessions: make(map[string]time.Time),
		loginAttempts: make(map[string]*loginAttempt),
	}
	h.loadState()
	return h
}

func (h *Hub) loadState() {
	dirty := false
	var st PersistedState
	if h.stateFile != "" {
		if b, err := os.ReadFile(h.stateFile); err == nil {
			if err := json.Unmarshal(b, &st); err != nil {
				log.Printf("[STATE] parse %s failed: %v", h.stateFile, err)
			} else {
				if st.Subnets != nil {
					h.subnets = st.Subnets
				}
				if st.IPAlloc != nil {
					h.ipAlloc = st.IPAlloc
				}
				log.Printf("[STATE] loaded %d custom network subnets from %s", len(h.subnets), h.stateFile)
			}
		}
	}

	if h.token != "" {
		if h.token != st.Token {
			dirty = true
			log.Printf("[STATE] updated node token in %s", h.stateFile)
		}
	} else if st.Token != "" {
		h.token = st.Token
		log.Printf("[STATE] loaded saved node token from %s", h.stateFile)
	}

	if h.adminUser != "" {
		if h.adminUser != st.AdminUser {
			dirty = true
			log.Printf("[STATE] updated admin_user in %s", h.stateFile)
		}
	} else if st.AdminUser != "" {
		h.adminUser = st.AdminUser
	} else {
		h.adminUser = defaultAdminUser
		dirty = true
	}

	if h.adminPass != "" {
		if h.adminPass != st.AdminPass {
			dirty = true
			log.Printf("[STATE] updated admin_pass in %s", h.stateFile)
		}
	} else if st.AdminPass != "" {
		h.adminPass = st.AdminPass
	} else {
		h.adminPass = defaultAdminPass
		dirty = true
		log.Printf("[SECURITY] admin_pass not configured; defaulting to %q (please change it via -admin-pass or %s)", defaultAdminPass, h.stateFile)
	}

	if dirty {
		h.saveStateLocked()
	}
}

func (h *Hub) saveStateLocked() {
	if h.stateFile == "" {
		return
	}
	st := PersistedState{
		Token:     h.token,
		AdminUser: h.adminUser,
		AdminPass: h.adminPass,
		Subnets:   h.subnets,
		IPAlloc:   h.ipAlloc,
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return
	}
	if err := os.WriteFile(h.stateFile, b, 0600); err != nil {
		log.Printf("[STATE] write %s failed: %v", h.stateFile, err)
	}
}

func validateIPv4Subnet(cidr string) (netip.Prefix, error) {
	pfx, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("无效的网段格式，请使用 CIDR（如 10.88.0.0/24）")
	}
	pfx = pfx.Masked()
	if !pfx.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("目前仅支持 IPv4 网段")
	}
	if pfx.Bits() < 8 || pfx.Bits() > 30 {
		return netip.Prefix{}, fmt.Errorf("前缀长度需在 /8 到 /30 之间")
	}
	return pfx, nil
}

func (h *Hub) subnetForLocked(network string) string {
	if cidr, ok := h.subnets[network]; ok && cidr != "" {
		return cidr
	}
	return defaultSubnet
}

// allocateIPLocked assigns a sticky IP within the network's configured IPv4 CIDR.
// Skips network address (.0) and reserves .1 as conceptual gateway, starting from .2.
func (h *Hub) allocateIPLocked(network, nodeID string) (string, string) {
	cidr := h.subnetForLocked(network)
	pfx, err := validateIPv4Subnet(cidr)
	if err != nil {
		cidr = defaultSubnet
		pfx = netip.MustParsePrefix(defaultSubnet)
	}

	if h.ipAlloc[network] == nil {
		h.ipAlloc[network] = make(map[string]string)
	}
	if ipStr, ok := h.ipAlloc[network][nodeID]; ok {
		if ipAddr, err := netip.ParseAddr(ipStr); err == nil && pfx.Contains(ipAddr) {
			return ipStr, pfx.String()
		}
	}

	used := make(map[netip.Addr]bool, len(h.ipAlloc[network]))
	for _, s := range h.ipAlloc[network] {
		if a, err := netip.ParseAddr(s); err == nil && pfx.Contains(a) {
			used[a] = true
		}
	}

	// Start from network+2 (skip network addr and .1); for tiny /30 use network+1.
	startOffset := 2
	if pfx.Bits() >= 30 {
		startOffset = 1
	}
	cand := pfx.Addr()
	for i := 0; i < startOffset; i++ {
		cand = cand.Next()
	}

	for pfx.Contains(cand) {
		next := cand.Next()
		// Stop before broadcast address.
		if !pfx.Contains(next) {
			break
		}
		if !used[cand] {
			ipStr := cand.String()
			h.ipAlloc[network][nodeID] = ipStr
			h.saveStateLocked()
			return ipStr, pfx.String()
		}
		cand = next
	}

	// Fallback if pool exhausted.
	ipStr := pfx.Addr().Next().String()
	return ipStr, pfx.String()
}

// authOK checks the shared node token for client data/signaling endpoints only.
func (h *Hub) authOK(provided string) bool {
	if h.token == "" {
		return true
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(h.token)) == 1
}

// adminAuthOK validates an admin session token returned by /api/v1/login.
// The node token is never accepted for admin endpoints.
func (h *Hub) adminAuthOK(r *http.Request) bool {
	tok := extractToken(r)
	if tok == "" {
		return false
	}
	now := time.Now()
	h.mu.Lock()
	defer h.mu.Unlock()
	exp, ok := h.adminSessions[tok]
	if !ok {
		return false
	}
	if now.After(exp) {
		delete(h.adminSessions, tok)
		return false
	}
	return true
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

func extractClientIP(r *http.Request) string {
	if cf := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cf != "" {
		return cf
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		if ip := strings.TrimSpace(parts[0]); ip != "" {
			return ip
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		return xri
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (h *Hub) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	clientIP := extractClientIP(r)
	now := time.Now()

	h.mu.Lock()
	if att := h.loginAttempts[clientIP]; att != nil {
		if now.Before(att.lockedUntil) {
			remMin := int(math.Ceil(att.lockedUntil.Sub(now).Minutes()))
			if remMin < 1 {
				remMin = 1
			}
			lockedUntilStr := att.lockedUntil.UTC().Format(time.RFC3339)
			h.mu.Unlock()
			writeJSON(w, http.StatusTooManyRequests, map[string]any{
				"error":             fmt.Sprintf("登录失败次数过多，该 IP 已被锁定，请在 %d 分钟后重试", remMin),
				"locked_until":      lockedUntilStr,
				"remaining_minutes": remMin,
			})
			return
		}
		if !att.lockedUntil.IsZero() && now.After(att.lockedUntil) {
			delete(h.loginAttempts, clientIP)
		}
	}
	h.mu.Unlock()

	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请求格式错误"})
		return
	}

	userOK := subtle.ConstantTimeCompare([]byte(req.Username), []byte(h.adminUser)) == 1
	passOK := subtle.ConstantTimeCompare([]byte(req.Password), []byte(h.adminPass)) == 1

	h.mu.Lock()
	defer h.mu.Unlock()

	if !userOK || !passOK {
		att := h.loginAttempts[clientIP]
		if att == nil {
			att = &loginAttempt{}
			h.loginAttempts[clientIP] = att
		}
		att.failures++
		if att.failures >= maxLoginFailures {
			att.lockedUntil = now.Add(loginLockDuration)
			log.Printf("[ADMIN] IP %s locked out for 30m after %d failed logins", clientIP, att.failures)
			writeJSON(w, http.StatusTooManyRequests, map[string]any{
				"error":             "连续输错 5 次，该 IP 已被锁定 30 分钟后再试",
				"locked_until":      att.lockedUntil.UTC().Format(time.RFC3339),
				"remaining_minutes": 30,
			})
			return
		}
		left := maxLoginFailures - att.failures
		log.Printf("[ADMIN] failed login from %s (%d/%d)", clientIP, att.failures, maxLoginFailures)
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"error":              fmt.Sprintf("账号或密码错误，还可尝试 %d 次", left),
			"remaining_attempts": left,
		})
		return
	}

	delete(h.loginAttempts, clientIP)
	// Clean up expired sessions opportunistically.
	for tok, exp := range h.adminSessions {
		if now.After(exp) {
			delete(h.adminSessions, tok)
		}
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "生成会话失败"})
		return
	}
	sessionTok := hex.EncodeToString(raw[:])
	h.adminSessions[sessionTok] = now.Add(adminSessionTTL)
	log.Printf("[ADMIN] login success user=%s ip=%s", h.adminUser, clientIP)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"session_token": sessionTok,
		"username":      h.adminUser,
		"expires_in":    int(adminSessionTTL.Seconds()),
	})
}

func (h *Hub) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if tok := extractToken(r); tok != "" {
		h.mu.Lock()
		delete(h.adminSessions, tok)
		h.mu.Unlock()
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Hub) handleSettings(w http.ResponseWriter, r *http.Request) {
	if !h.adminAuthOK(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	switch r.Method {
	case http.MethodGet:
		h.mu.RLock()
		resp := map[string]any{
			"admin_user":    h.adminUser,
			"token_enabled": h.token != "",
			"token":         h.token,
			"default_pass":  h.adminPass == defaultAdminPass,
		}
		h.mu.RUnlock()
		writeJSON(w, http.StatusOK, resp)
	case http.MethodPost:
		var req struct {
			AdminUser    string  `json:"admin_user"`
			AdminPass    string  `json:"admin_pass"`
			TokenEnabled *bool   `json:"token_enabled"`
			Token        *string `json:"token"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		h.mu.Lock()
		newUser := strings.TrimSpace(req.AdminUser)
		if newUser != "" {
			h.adminUser = newUser
		}
		if req.AdminPass != "" {
			h.adminPass = req.AdminPass
		}
		if req.TokenEnabled != nil {
			if !*req.TokenEnabled {
				h.token = ""
			} else if req.Token != nil {
				tok := strings.TrimSpace(*req.Token)
				if tok == "" {
					h.mu.Unlock()
					http.Error(w, "开启 Token 认证时必须填写非空 Token", http.StatusBadRequest)
					return
				}
				h.token = tok
			}
		} else if req.Token != nil {
			h.token = strings.TrimSpace(*req.Token)
		}
		h.saveStateLocked()
		resp := map[string]any{
			"ok":            true,
			"admin_user":    h.adminUser,
			"token_enabled": h.token != "",
			"token":         h.token,
			"default_pass":  h.adminPass == defaultAdminPass,
		}
		h.mu.Unlock()
		log.Printf("[SECURITY] admin settings updated via /admin (admin_user=%s token_enabled=%v)", resp["admin_user"], resp["token_enabled"])
		writeJSON(w, http.StatusOK, resp)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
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
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok",
		"time":   time.Now().UTC().Format(time.RFC3339),
	})
}

func (h *Hub) listNetworksLocked() []NetworkSummary {
	all := make(map[string]*NetworkSummary)
	for netName, cidr := range h.subnets {
		all[netName] = &NetworkSummary{
			Network: netName,
			Subnet:  cidr,
			Custom:  true,
		}
	}
	for netName, m := range h.signals {
		ns, ok := all[netName]
		if !ok {
			ns = &NetworkSummary{
				Network: netName,
				Subnet:  defaultSubnet,
				Custom:  false,
			}
			all[netName] = ns
		}
		ns.OnlineNodes = len(m)
	}
	out := make([]NetworkSummary, 0, len(all))
	for _, ns := range all {
		out = append(out, *ns)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Network < out[j].Network
	})
	return out
}

func (h *Hub) handleNetworks(w http.ResponseWriter, r *http.Request) {
	if !h.adminAuthOK(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	switch r.Method {
	case http.MethodGet:
		h.mu.RLock()
		nets := h.listNetworksLocked()
		h.mu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{"networks": nets})

	case http.MethodPost:
		var req struct {
			Network string `json:"network"`
			Subnet  string `json:"subnet"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		netName := strings.TrimSpace(req.Network)
		if netName == "" {
			http.Error(w, "network name is required", http.StatusBadRequest)
			return
		}
		pfx, err := validateIPv4Subnet(req.Subnet)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		newCIDR := pfx.String()

		var toClose []*ws.Conn
		h.mu.Lock()
		oldCIDR := h.subnetForLocked(netName)
		h.subnets[netName] = newCIDR
		if oldCIDR != newCIDR {
			delete(h.ipAlloc, netName)
			if m := h.signals[netName]; m != nil {
				for _, sc := range m {
					toClose = append(toClose, sc.conn)
				}
				delete(h.signals, netName)
			}
			if m := h.relays[netName]; m != nil {
				for _, rc := range m {
					toClose = append(toClose, rc.conn)
				}
				delete(h.relays, netName)
			}
		}
		h.saveStateLocked()
		h.mu.Unlock()

		for _, c := range toClose {
			_ = c.Close()
		}
		log.Printf("[ADMIN] set subnet %s -> %s (reconnected=%d)", netName, newCIDR, len(toClose))

		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "network": netName, "subnet": newCIDR})

	case http.MethodDelete:
		netName := strings.TrimSpace(r.URL.Query().Get("network"))
		if netName == "" {
			http.Error(w, "missing network", http.StatusBadRequest)
			return
		}
		var toClose []*ws.Conn
		h.mu.Lock()
		delete(h.subnets, netName)
		delete(h.ipAlloc, netName)
		if m := h.signals[netName]; m != nil {
			for _, sc := range m {
				toClose = append(toClose, sc.conn)
			}
			delete(h.signals, netName)
		}
		h.saveStateLocked()
		h.mu.Unlock()

		for _, c := range toClose {
			_ = c.Close()
		}
		log.Printf("[ADMIN] deleted custom subnet for %s (reverted to %s)", netName, defaultSubnet)

		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (h *Hub) handleStatus(w http.ResponseWriter, r *http.Request) {
	if !h.adminAuthOK(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	h.mu.RLock()
	nodeMap := make(map[string]*NodeStatus)
	networksSet := make(map[string]struct{})
	totalRelays := 0

	for netName, m := range h.signals {
		networksSet[netName] = struct{}{}
		for id, sc := range m {
			key := netName + "\x00" + id
			nodeMap[key] = &NodeStatus{
				Network:      netName,
				NodeID:       id,
				VirtualIP:    sc.virtualIP,
				WGPubKey:     sc.wgPubKey,
				Endpoint:     sc.endpoint,
				SignalOnline: true,
				ConnectedAt:  sc.connectedAt.UTC().Format(time.RFC3339),
			}
		}
	}
	for netName, m := range h.relays {
		networksSet[netName] = struct{}{}
		for id, rc := range m {
			totalRelays++
			key := netName + "\x00" + id
			if ns, ok := nodeMap[key]; ok {
				ns.RelayOnline = true
			} else {
				vip := ""
				if h.ipAlloc[netName] != nil {
					vip = h.ipAlloc[netName][id]
				}
				nodeMap[key] = &NodeStatus{
					Network:     netName,
					NodeID:      id,
					VirtualIP:   vip,
					RelayOnline: true,
					ConnectedAt: rc.connectedAt.UTC().Format(time.RFC3339),
				}
			}
		}
	}
	nets := h.listNetworksLocked()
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

	writeJSON(w, http.StatusOK, map[string]any{
		"uptime_seconds": int64(time.Since(h.startedAt).Seconds()),
		"total_nodes":    len(nodes),
		"total_networks": len(networksSet),
		"total_relays":   totalRelays,
		"default_subnet": defaultSubnet,
		"networks":       nets,
		"nodes":          nodes,
	})
}

func (h *Hub) handleKick(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.adminAuthOK(r) {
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

	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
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
	h.mu.RLock()
	subnet := h.subnetForLocked(network)
	h.mu.RUnlock()
	peers := h.snapshotPeers(network)
	writeJSON(w, http.StatusOK, map[string]any{
		"network": network,
		"subnet":  subnet,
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
			ID:        c.nodeID,
			Endpoint:  c.endpoint,
			LANAddrs:  c.lanAddrs,
			WGPubKey:  c.wgPubKey,
			VirtualIP: c.virtualIP,
			Online:    true,
		})
	}
	return out
}

func (h *Hub) broadcastPeers(network string) {
	h.mu.RLock()
	netMap := h.signals[network]
	subnet := h.subnetForLocked(network)
	clients := make([]*signalClient, 0, len(netMap))
	peers := make([]proto.PeerInfo, 0, len(netMap))
	for _, c := range netMap {
		clients = append(clients, c)
		peers = append(peers, proto.PeerInfo{
			ID:        c.nodeID,
			Endpoint:  c.endpoint,
			LANAddrs:  c.lanAddrs,
			WGPubKey:  c.wgPubKey,
			VirtualIP: c.virtualIP,
			Online:    true,
		})
	}
	h.mu.RUnlock()

	msg := proto.SignalMessage{
		Type:    proto.MsgPeers,
		Network: network,
		Subnet:  subnet,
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

	h.mu.Lock()
	vip, subnet := h.allocateIPLocked(network, reg.NodeID)
	sc := &signalClient{
		network:     network,
		nodeID:      reg.NodeID,
		endpoint:    reg.Endpoint,
		lanAddrs:    reg.LANAddrs,
		wgPubKey:    reg.WGPubKey,
		virtualIP:   vip,
		connectedAt: time.Now(),
		conn:        conn,
	}
	if h.signals[network] == nil {
		h.signals[network] = make(map[string]*signalClient)
	}
	if old := h.signals[network][reg.NodeID]; old != nil {
		// Same WGPubKey means the same client instance reconnecting; otherwise reject conflict.
		if old.wgPubKey != "" && reg.WGPubKey != "" && old.wgPubKey != reg.WGPubKey {
			var rb [3]byte
			_, _ = rand.Read(rb[:])
			suggested := fmt.Sprintf("node-%s", hex.EncodeToString(rb[:]))
			h.mu.Unlock()
			log.Printf("[SIGNAL] conflict %s/%s (already online), suggesting %s", network, reg.NodeID, suggested)
			_ = conn.WriteJSON(proto.SignalMessage{
				Type:   proto.MsgIDConflict,
				NodeID: suggested,
				Error:  fmt.Sprintf("node_id %s is already online", reg.NodeID),
			})
			return
		}
		_ = old.conn.Close()
	}
	h.signals[network][sc.nodeID] = sc
	h.mu.Unlock()

	log.Printf("[SIGNAL] + %s/%s vip=%s subnet=%s endpoint=%s", network, sc.nodeID, sc.virtualIP, subnet, sc.endpoint)
	_ = conn.WriteJSON(proto.SignalMessage{
		Type:      proto.MsgWelcome,
		Network:   network,
		NodeID:    sc.nodeID,
		VirtualIP: sc.virtualIP,
		Subnet:    subnet,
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
			if (msg.Endpoint != "" && msg.Endpoint != sc.endpoint) || len(msg.LANAddrs) > 0 {
				h.mu.Lock()
				if msg.Endpoint != "" {
					sc.endpoint = msg.Endpoint
				}
				if len(msg.LANAddrs) > 0 {
					sc.lanAddrs = msg.LANAddrs
				}
				h.mu.Unlock()
				log.Printf("[STUN] %s/%s -> %s", network, sc.nodeID, msg.Endpoint)
				h.broadcastPeers(network)
			}

		case proto.MsgPeerMode:
			if msg.TargetID == "" || (msg.Mode != "p2p" && msg.Mode != "relay") {
				continue
			}
			h.mu.RLock()
			target := h.signals[network][msg.TargetID]
			h.mu.RUnlock()
			if target != nil {
				_ = target.conn.WriteJSON(proto.SignalMessage{
					Type:    proto.MsgPeerMode,
					Network: network,
					FromID:  sc.nodeID,
					Mode:    msg.Mode,
				})
				log.Printf("[MODE] %s/%s -> %s mode=%s", network, sc.nodeID, msg.TargetID, msg.Mode)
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
				h.mu.RLock()
				srcLAN := sc.lanAddrs
				h.mu.RUnlock()
				_ = target.conn.WriteJSON(proto.SignalMessage{
					Type:     proto.MsgPunch,
					Network:  network,
					FromID:   sc.nodeID,
					Endpoint: srcEndpoint,
					LANAddrs: srcLAN,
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
	token := flag.String("token", "", "shared authentication token for nodes only")
	adminUser := flag.String("admin-user", "", "admin UI username (persisted plaintext in state JSON)")
	adminPass := flag.String("admin-pass", "", "admin UI password (persisted plaintext in state JSON)")
	stateFile := flag.String("state", "networks-state.json", "path to persist token, admin credentials, subnets and sticky IPs")
	noPrompt := flag.Bool("no-prompt", false, "skip interactive systemd autostart prompt on Linux")
	flag.Parse()

	cfg := ServerConfig{
		Addr:      *addr,
		CertFile:  *certFile,
		KeyFile:   *keyFile,
		Token:     *token,
		AdminUser: *adminUser,
		AdminPass: *adminPass,
		StateFile: *stateFile,
	}
	if *cfgPath != "" {
		if err := loadConfig(*cfgPath, &cfg); err != nil {
			log.Fatalf("load config: %v", err)
		}
	}

	hub := NewHub(cfg.Token, cfg.AdminUser, cfg.AdminPass, cfg.StateFile)
	if !*noPrompt && maybeInstallSystemdService(cfg, *cfgPath) {
		return
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", hub.handleAdminPage)
	mux.HandleFunc("/admin", hub.handleAdminPage)
	mux.HandleFunc("/healthz", hub.handleHealth)
	mux.HandleFunc("/api/v1/login", hub.handleLogin)
	mux.HandleFunc("/api/v1/logout", hub.handleLogout)
	mux.HandleFunc("/api/v1/status", hub.handleStatus)
	mux.HandleFunc("/api/v1/networks", hub.handleNetworks)
	mux.HandleFunc("/api/v1/kick", hub.handleKick)
	mux.HandleFunc("/api/v1/settings", hub.handleSettings)
	mux.HandleFunc("/api/v1/peers", hub.handleListPeers)
	mux.HandleFunc("/ws/signal", hub.handleSignalWS)
	mux.HandleFunc("/ws/relay", hub.handleRelayWS)

	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	if cfg.CertFile != "" && cfg.KeyFile != "" {
		log.Printf("DF-5C P2P server listening on https://%s (admin UI at /admin, admin_user=%s)", cfg.Addr, hub.adminUser)
		log.Fatal(srv.ListenAndServeTLS(cfg.CertFile, cfg.KeyFile))
	} else {
		log.Printf("DF-5C P2P server listening on http://%s (reverse-proxy mode, admin UI at /admin, admin_user=%s)", cfg.Addr, hub.adminUser)
		log.Fatal(srv.ListenAndServe())
	}
}
