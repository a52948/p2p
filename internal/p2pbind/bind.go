package p2pbind

import (
	"errors"
	"net"
	"net/netip"
	"sync"

	"golang.zx2c4.com/wireguard/conn"
)

// SenderFn delivers a raw WireGuard packet addressed to peerID via the P2P/Relay transport.
type SenderFn func(peerID string, pkt []byte) error

type incomingPacket struct {
	peerID string
	data   []byte
}

// Endpoint implements conn.Endpoint backed by a peer's assigned virtual IP and NodeID.
type Endpoint struct {
	peerID string
	vip    netip.Addr
}

func (e *Endpoint) ClearSrc()           {}
func (e *Endpoint) SrcToString() string { return "" }
func (e *Endpoint) DstToString() string { return net.JoinHostPort(e.vip.String(), "51820") }
func (e *Endpoint) DstToBytes() []byte  { return e.vip.AsSlice() }
func (e *Endpoint) DstIP() netip.Addr   { return e.vip }
func (e *Endpoint) SrcIP() netip.Addr   { return netip.Addr{} }

// Bind implements conn.Bind for embedded wireguard-go, routing all WireGuard traffic
// through our AES-256-GCM obfuscated P2P UDP / WSS Relay transport instead of raw UDP.
type Bind struct {
	sender SenderFn

	mu        sync.RWMutex
	ipToPeer  map[netip.Addr]string
	peerToEP  map[string]*Endpoint
	recvCh    chan incomingPacket
	closeOnce sync.Once
	closed    bool
}

func New(sender SenderFn) *Bind {
	return &Bind{
		sender:   sender,
		ipToPeer: make(map[netip.Addr]string),
		peerToEP: make(map[string]*Endpoint),
		recvCh:   make(chan incomingPacket, 256),
	}
}

// RegisterPeer binds a peer's virtual IP to its NodeID for wireguard-go Endpoint routing.
func (b *Bind) RegisterPeer(peerID string, virtualIP string) error {
	addr, err := netip.ParseAddr(virtualIP)
	if err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ipToPeer[addr] = peerID
	b.peerToEP[peerID] = &Endpoint{peerID: peerID, vip: addr}
	return nil
}

// Inject delivers an unwrapped WireGuard packet from the network into wireguard-go.
func (b *Bind) Inject(peerID string, data []byte) {
	cp := make([]byte, len(data))
	copy(cp, data)
	b.mu.RLock()
	closed := b.closed
	b.mu.RUnlock()
	if closed {
		return
	}
	select {
	case b.recvCh <- incomingPacket{peerID: peerID, data: cp}:
	default:
		// Drop under extreme backpressure instead of blocking network reader.
	}
}

func (b *Bind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fn := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		pkt, ok := <-b.recvCh
		if !ok {
			return 0, net.ErrClosed
		}
		if len(packets) == 0 || len(pkt.data) > len(packets[0]) {
			return 0, errors.New("p2pbind: receive buffer too small")
		}
		n := copy(packets[0], pkt.data)
		sizes[0] = n

		b.mu.RLock()
		ep := b.peerToEP[pkt.peerID]
		b.mu.RUnlock()
		if ep == nil {
			ep = &Endpoint{peerID: pkt.peerID}
		}
		eps[0] = ep
		return 1, nil
	}
	return []conn.ReceiveFunc{fn}, 0, nil
}

func (b *Bind) Close() error {
	b.closeOnce.Do(func() {
		b.mu.Lock()
		b.closed = true
		close(b.recvCh)
		b.mu.Unlock()
	})
	return nil
}

func (b *Bind) SetMark(mark uint32) error { return nil }

func (b *Bind) Send(bufs [][]byte, ep conn.Endpoint) error {
	pe, ok := ep.(*Endpoint)
	if !ok || pe == nil {
		return errors.New("p2pbind: invalid endpoint type")
	}
	var lastErr error
	for _, buf := range bufs {
		if len(buf) == 0 {
			continue
		}
		if err := b.sender(pe.peerID, buf); err != nil {
			lastErr = err
		}
	}
	return lastErr
}

func (b *Bind) ParseEndpoint(s string) (conn.Endpoint, error) {
	host, _, err := net.SplitHostPort(s)
	if err != nil {
		host = s
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return nil, err
	}
	b.mu.RLock()
	peerID := b.ipToPeer[addr]
	b.mu.RUnlock()
	return &Endpoint{peerID: peerID, vip: addr}, nil
}

func (b *Bind) BatchSize() int { return 1 }
