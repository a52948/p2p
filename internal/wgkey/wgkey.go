package wgkey

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
)

// KeyPair holds a WireGuard Curve25519 key pair encoded in base64.
type KeyPair struct {
	PrivateKeyBase64 string `json:"private_key"`
	PublicKeyBase64  string `json:"public_key"`
}

// Generate creates a fresh WireGuard-compatible X25519 key pair using the Go stdlib.
func Generate() (KeyPair, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return KeyPair{}, fmt.Errorf("wgkey: generate: %w", err)
	}
	return KeyPair{
		PrivateKeyBase64: base64.StdEncoding.EncodeToString(priv.Bytes()),
		PublicKeyBase64:  base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()),
	}, nil
}

// Base64ToHex converts a WireGuard base64 key to lowercase hex for wireguard-go IpcSet.
func Base64ToHex(b64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", err
	}
	if len(raw) != 32 {
		return "", fmt.Errorf("wgkey: expected 32-byte key, got %d", len(raw))
	}
	return hex.EncodeToString(raw), nil
}
