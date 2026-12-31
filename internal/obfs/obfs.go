package obfs

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	nonceSize   = 12
	lenPrefix   = 2
	maxPadBytes = 32
)

// PacketType distinguishes WireGuard payloads from internal P2P hole-punch probes
// inside the encrypted envelope so external observers see only random bytes.
const (
	PacketWGData byte = 0x01
	PacketProbe  byte = 0x02
	PacketPong   byte = 0x03
)

var (
	ErrPacketTooShort = errors.New("obfs: packet too short")
	ErrBadLength      = errors.New("obfs: invalid inner payload length")
	ErrEmptyKey       = errors.New("obfs: pre-shared key cannot be empty")
)

// Cipher wraps packets with AES-256-GCM using a random nonce and random trailing
// padding. This eliminates fixed WireGuard headers (0x01..0x04) and fixed
// handshake packet sizes (148 / 92 / 64 bytes) on the wire.
type Cipher struct {
	aead cipher.AEAD
}

// NewCipher derives a 256-bit key from the provided pre-shared key string.
func NewCipher(psk string) (*Cipher, error) {
	if psk == "" {
		return nil, ErrEmptyKey
	}
	sum := sha256.Sum256([]byte("p2p-wg-https/obfs/v1:" + psk))
	block, err := aes.NewCipher(sum[:])
	if err != nil {
		return nil, fmt.Errorf("obfs: aes init: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("obfs: gcm init: %w", err)
	}
	return &Cipher{aead: aead}, nil
}

// Seal encrypts (pktType || payload || random_padding) with a fresh 12-byte nonce.
// Wire layout: [nonce:12][ciphertext + gcm_tag]
// Plaintext layout: [pktType:1][payloadLen:2][payload][randomPad:0..32]
func (c *Cipher) Seal(pktType byte, payload []byte) ([]byte, error) {
	if len(payload) > 65000 {
		return nil, fmt.Errorf("obfs: payload too large: %d", len(payload))
	}

	var padLenBuf [1]byte
	if _, err := rand.Read(padLenBuf[:]); err != nil {
		return nil, err
	}
	padLen := int(padLenBuf[0] % (maxPadBytes + 1))

	plain := make([]byte, 1+lenPrefix+len(payload)+padLen)
	plain[0] = pktType
	binary.BigEndian.PutUint16(plain[1:3], uint16(len(payload)))
	copy(plain[3:], payload)
	if padLen > 0 {
		if _, err := rand.Read(plain[3+len(payload):]); err != nil {
			return nil, err
		}
	}

	out := make([]byte, nonceSize, nonceSize+len(plain)+c.aead.Overhead())
	if _, err := rand.Read(out[:nonceSize]); err != nil {
		return nil, err
	}
	out = c.aead.Seal(out, out[:nonceSize], plain, nil)
	return out, nil
}

// Open authenticates and decrypts an obfuscated packet, stripping random padding.
func (c *Cipher) Open(packet []byte) (pktType byte, payload []byte, err error) {
	minSize := nonceSize + 1 + lenPrefix + c.aead.Overhead()
	if len(packet) < minSize {
		return 0, nil, ErrPacketTooShort
	}

	nonce := packet[:nonceSize]
	ciphertext := packet[nonceSize:]
	plain, err := c.aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return 0, nil, err
	}
	if len(plain) < 1+lenPrefix {
		return 0, nil, ErrBadLength
	}

	pktType = plain[0]
	n := int(binary.BigEndian.Uint16(plain[1:3]))
	if n < 0 || 1+lenPrefix+n > len(plain) {
		return 0, nil, ErrBadLength
	}

	out := make([]byte, n)
	copy(out, plain[3:3+n])
	return pktType, out, nil
}
