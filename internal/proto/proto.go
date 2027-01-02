package proto

import (
	"encoding/binary"
	"errors"
)

// Signaling message types exchanged over wss://<server>/ws/signal.
const (
	MsgRegister   = "register"
	MsgWelcome    = "welcome"
	MsgPeers      = "peers"
	MsgSTUNUpdate = "stun_update"
	MsgPunch      = "punch"
	MsgPeerMode   = "peer_mode"
	MsgIDConflict = "node_id_conflict"
	MsgPing       = "ping"
	MsgPong       = "pong"
	MsgError      = "error"
)

// PeerInfo describes a connected node in the same network namespace.
type PeerInfo struct {
	ID        string `json:"id"`
	Endpoint  string `json:"endpoint,omitempty"`   // Public IP:Port discovered via public STUN
	LANAddrs  []string `json:"lan_addrs,omitempty"` // Local LAN IP:Port candidates
	WGPubKey  string `json:"wg_pubkey,omitempty"`  // Base64 WireGuard public key
	VirtualIP string `json:"virtual_ip,omitempty"` // Assigned VPN IP (e.g. 10.10.0.2)
	Online    bool   `json:"online"`
}

// SignalMessage is the JSON envelope used on /ws/signal.
type SignalMessage struct {
	Type      string     `json:"type"`
	Network   string     `json:"network,omitempty"`
	NodeID    string     `json:"node_id,omitempty"`
	Token     string     `json:"token,omitempty"`
	TargetID  string     `json:"target_id,omitempty"`
	FromID    string     `json:"from_id,omitempty"`
	Endpoint  string     `json:"endpoint,omitempty"`
	LANAddrs  []string   `json:"lan_addrs,omitempty"`
	WGPubKey  string     `json:"wg_pubkey,omitempty"`
	VirtualIP string     `json:"virtual_ip,omitempty"`
	Subnet    string     `json:"subnet,omitempty"` // e.g. 10.10.0.0/24
	Mode      string     `json:"mode,omitempty"`   // "p2p" or "relay"
	Peers     []PeerInfo `json:"peers,omitempty"`
	Error     string     `json:"error,omitempty"`
}

// Relay frame binary layout on wss://<server>/ws/relay:
// [srcLen:1][srcID:srcLen][dstLen:1][dstID:dstLen][obfuscatedPayload...]
// The server only reads srcID/dstID for routing and never decrypts the payload.
func EncodeRelayFrame(srcID, dstID string, payload []byte) ([]byte, error) {
	if len(srcID) == 0 || len(srcID) > 255 || len(dstID) == 0 || len(dstID) > 255 {
		return nil, errors.New("proto: node id length must be 1..255")
	}
	buf := make([]byte, 2+len(srcID)+len(dstID)+len(payload))
	off := 0
	buf[off] = byte(len(srcID))
	off++
	copy(buf[off:], srcID)
	off += len(srcID)
	buf[off] = byte(len(dstID))
	off++
	copy(buf[off:], dstID)
	off += len(dstID)
	copy(buf[off:], payload)
	return buf, nil
}

func DecodeRelayFrame(frame []byte) (srcID, dstID string, payload []byte, err error) {
	if len(frame) < 4 {
		return "", "", nil, errors.New("proto: relay frame too short")
	}
	off := 0
	srcLen := int(frame[off])
	off++
	if srcLen == 0 || off+srcLen+1 > len(frame) {
		return "", "", nil, errors.New("proto: invalid src id length")
	}
	srcID = string(frame[off : off+srcLen])
	off += srcLen

	dstLen := int(frame[off])
	off++
	if dstLen == 0 || off+dstLen > len(frame) {
		return "", "", nil, errors.New("proto: invalid dst id length")
	}
	dstID = string(frame[off : off+dstLen])
	off += dstLen

	payload = frame[off:]
	return srcID, dstID, payload, nil
}

// Helper for probe payloads carried inside obfs.PacketProbe / obfs.PacketPong:
// [seq:8][senderID...]
func EncodeProbe(seq uint64, senderID string) []byte {
	buf := make([]byte, 8+len(senderID))
	binary.BigEndian.PutUint64(buf[:8], seq)
	copy(buf[8:], senderID)
	return buf
}

func DecodeProbe(data []byte) (seq uint64, senderID string, err error) {
	if len(data) < 9 {
		return 0, "", errors.New("proto: probe payload too short")
	}
	return binary.BigEndian.Uint64(data[:8]), string(data[8:]), nil
}
