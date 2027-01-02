package stun

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"
)

const (
	magicCookie        uint32 = 0x2112A442
	bindingRequestType uint16 = 0x0001
	bindingSuccessType uint16 = 0x0101
	attrMappedAddr     uint16 = 0x0001
	attrXORMappedAddr  uint16 = 0x0020
	headerSize                = 20
)

var (
	ErrInvalidResponse = errors.New("stun: invalid binding response")
	ErrNoMappedAddr    = errors.New("stun: no mapped address attribute")
	ErrTxMismatch      = errors.New("stun: transaction id mismatch")
)

// BuildBindingRequest constructs a minimal 20-byte RFC 5389 STUN Binding Request.
func BuildBindingRequest() (req []byte, txID [12]byte, err error) {
	if _, err = rand.Read(txID[:]); err != nil {
		return nil, txID, err
	}
	req = make([]byte, headerSize)
	binary.BigEndian.PutUint16(req[0:2], bindingRequestType)
	binary.BigEndian.PutUint16(req[2:4], 0)
	binary.BigEndian.PutUint32(req[4:8], magicCookie)
	copy(req[8:20], txID[:])
	return req, txID, nil
}

// IsSTUNPacket performs a fast heuristic check to separate incoming STUN responses
// from encrypted P2P traffic sharing the same UDP socket.
func IsSTUNPacket(pkt []byte) bool {
	if len(pkt) < headerSize {
		return false
	}
	// RFC 5389 requires the first two bits to be 00 and magic cookie at bytes 4..8.
	if pkt[0]&0xC0 != 0 {
		return false
	}
	return binary.BigEndian.Uint32(pkt[4:8]) == magicCookie
}

// ParseBindingResponse extracts the discovered public UDPAddr (IPv4 or IPv6).
func ParseBindingResponse(pkt []byte, expectedTxID [12]byte) (*net.UDPAddr, error) {
	if len(pkt) < headerSize {
		return nil, ErrInvalidResponse
	}
	msgType := binary.BigEndian.Uint16(pkt[0:2])
	msgLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	cookie := binary.BigEndian.Uint32(pkt[4:8])
	if msgType != bindingSuccessType || cookie != magicCookie {
		return nil, ErrInvalidResponse
	}
	if headerSize+msgLen > len(pkt) {
		return nil, ErrInvalidResponse
	}
	var tx [12]byte
	copy(tx[:], pkt[8:20])
	if tx != expectedTxID {
		return nil, ErrTxMismatch
	}

	var fallback *net.UDPAddr
	off := headerSize
	end := headerSize + msgLen
	for off+4 <= end {
		attrType := binary.BigEndian.Uint16(pkt[off : off+2])
		attrLen := int(binary.BigEndian.Uint16(pkt[off+2 : off+4]))
		off += 4
		if off+attrLen > end {
			break
		}
		val := pkt[off : off+attrLen]
		// Attributes are padded to 4-byte boundaries.
		padded := (attrLen + 3) &^ 3
		off += padded

		switch attrType {
		case attrXORMappedAddr:
			if addr, err := parseAddr(val, true, expectedTxID); err == nil {
				return addr, nil
			}
		case attrMappedAddr:
			if addr, err := parseAddr(val, false, expectedTxID); err == nil {
				fallback = addr
			}
		}
	}
	if fallback != nil {
		return fallback, nil
	}
	return nil, ErrNoMappedAddr
}

func parseAddr(val []byte, xor bool, txID [12]byte) (*net.UDPAddr, error) {
	if len(val) < 8 {
		return nil, ErrInvalidResponse
	}
	family := val[1]
	port := binary.BigEndian.Uint16(val[2:4])
	if xor {
		port ^= uint16(magicCookie >> 16)
	}

	switch family {
	case 0x01: // IPv4
		if len(val) < 8 {
			return nil, ErrInvalidResponse
		}
		ipBytes := make([]byte, 4)
		copy(ipBytes, val[4:8])
		if xor {
			var cookieBytes [4]byte
			binary.BigEndian.PutUint32(cookieBytes[:], magicCookie)
			for i := 0; i < 4; i++ {
				ipBytes[i] ^= cookieBytes[i]
			}
		}
		return &net.UDPAddr{IP: net.IP(ipBytes), Port: int(port)}, nil
	case 0x02: // IPv6
		if len(val) < 20 {
			return nil, ErrInvalidResponse
		}
		ipBytes := make([]byte, 16)
		copy(ipBytes, val[4:20])
		if xor {
			var mask [16]byte
			binary.BigEndian.PutUint32(mask[0:4], magicCookie)
			copy(mask[4:16], txID[:])
			for i := 0; i < 16; i++ {
				ipBytes[i] ^= mask[i]
			}
		}
		return &net.UDPAddr{IP: net.IP(ipBytes), Port: int(port)}, nil
	default:
		return nil, fmt.Errorf("stun: unsupported address family %d", family)
	}
}

// Discover sends a binding request over an existing UDP socket and waits on respCh.
// Using the same UDP socket guarantees the discovered mapping matches the P2P socket.
func SendRequest(conn *net.UDPConn, server string) ([12]byte, error) {
	var zero [12]byte
	raddr, err := net.ResolveUDPAddr("udp", server)
	if err != nil {
		return zero, err
	}
	req, txID, err := BuildBindingRequest()
	if err != nil {
		return zero, err
	}
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, err = conn.WriteToUDP(req, raddr)
	_ = conn.SetWriteDeadline(time.Time{})
	return txID, err
}
