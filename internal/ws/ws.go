package ws

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

	OpContinuation byte = 0x0
	OpText         byte = 0x1
	OpBinary       byte = 0x2
	OpClose        byte = 0x8
	OpPing         byte = 0x9
	OpPong         byte = 0xA

	maxFrameSize = 1 << 20 // 1 MiB safety limit
)

var (
	ErrClosed          = errors.New("ws: connection closed")
	ErrFrameTooLarge   = errors.New("ws: frame exceeds maximum size")
	ErrInvalidUpgrade  = errors.New("ws: invalid upgrade response")
	ErrUnsupportedHost = errors.New("ws: unsupported scheme")
)

// Conn is a minimal, thread-safe RFC 6455 WebSocket connection with zero
// external dependencies.
type Conn struct {
	netConn net.Conn
	br      *bufio.Reader
	bw      *bufio.Writer
	mu          sync.Mutex
	closed      bool
	isCli       bool
	readTimeout time.Duration
}

// Upgrade upgrades an incoming HTTP request to a WebSocket connection.
func Upgrade(w http.ResponseWriter, r *http.Request) (*Conn, error) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		http.Error(w, "upgrade required", http.StatusUpgradeRequired)
		return nil, ErrInvalidUpgrade
	}
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if key == "" {
		http.Error(w, "missing websocket key", http.StatusBadRequest)
		return nil, ErrInvalidUpgrade
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return nil, errors.New("ws: response writer does not support hijack")
	}

	netConn, rw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}

	accept := computeAccept(key)
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
	if _, err := rw.WriteString(resp); err != nil {
		_ = netConn.Close()
		return nil, err
	}
	if err := rw.Flush(); err != nil {
		_ = netConn.Close()
		return nil, err
	}

	return &Conn{
		netConn: netConn,
		br:      rw.Reader,
		bw:      rw.Writer,
		isCli:   false,
	}, nil
}

// Dial connects to a ws:// or wss:// endpoint over HTTP/1.1 Upgrade.
func Dial(rawURL string, headers http.Header, tlsCfg *tls.Config, timeout time.Duration) (*Conn, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}

	host := u.Host
	var useTLS bool
	switch u.Scheme {
	case "ws":
		if !strings.Contains(host, ":") {
			host += ":80"
		}
	case "wss":
		useTLS = true
		if !strings.Contains(host, ":") {
			host += ":443"
		}
	default:
		return nil, ErrUnsupportedHost
	}

	dialer := &net.Dialer{Timeout: timeout}
	var netConn net.Conn
	if useTLS {
		cfg := &tls.Config{ServerName: u.Hostname()}
		if tlsCfg != nil {
			cfg = tlsCfg.Clone()
			if cfg.ServerName == "" {
				cfg.ServerName = u.Hostname()
			}
		}
		netConn, err = tls.DialWithDialer(dialer, "tcp", host, cfg)
	} else {
		netConn, err = dialer.Dial("tcp", host)
	}
	if err != nil {
		return nil, err
	}

	var keyBytes [16]byte
	if _, err := rand.Read(keyBytes[:]); err != nil {
		_ = netConn.Close()
		return nil, err
	}
	wsKey := base64.StdEncoding.EncodeToString(keyBytes[:])

	path := u.RequestURI()
	if path == "" {
		path = "/"
	}

	var req strings.Builder
	fmt.Fprintf(&req, "GET %s HTTP/1.1\r\n", path)
	fmt.Fprintf(&req, "Host: %s\r\n", u.Host)
	req.WriteString("Upgrade: websocket\r\n")
	req.WriteString("Connection: Upgrade\r\n")
	fmt.Fprintf(&req, "Sec-WebSocket-Key: %s\r\n", wsKey)
	req.WriteString("Sec-WebSocket-Version: 13\r\n")
	for k, vals := range headers {
		for _, v := range vals {
			fmt.Fprintf(&req, "%s: %s\r\n", k, v)
		}
	}
	req.WriteString("\r\n")

	_ = netConn.SetDeadline(time.Now().Add(timeout))
	if _, err := netConn.Write([]byte(req.String())); err != nil {
		_ = netConn.Close()
		return nil, err
	}

	br := bufio.NewReader(netConn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = netConn.Close()
		return nil, err
	}
	_ = resp.Body.Close()
	_ = netConn.SetDeadline(time.Time{})

	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = netConn.Close()
		return nil, fmt.Errorf("%w: status %d", ErrInvalidUpgrade, resp.StatusCode)
	}
	if resp.Header.Get("Sec-WebSocket-Accept") != computeAccept(wsKey) {
		_ = netConn.Close()
		return nil, ErrInvalidUpgrade
	}

	return &Conn{
		netConn: netConn,
		br:      br,
		bw:      bufio.NewWriter(netConn),
		isCli:   true,
	}, nil
}

func computeAccept(key string) string {
	h := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(h[:])
}

// ReadMessage reads a complete text or binary WebSocket message, handling control
// frames (Ping/Pong/Close) transparently.
func (c *Conn) ReadMessage() (opcode byte, data []byte, err error) {
	var msgBuf []byte
	var msgOp byte

	for {
		var hdr [2]byte
		if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
			return 0, nil, err
		}
		fin := (hdr[0] & 0x80) != 0
		op := hdr[0] & 0x0F
		masked := (hdr[1] & 0x80) != 0
		payloadLen := uint64(hdr[1] & 0x7F)

		switch payloadLen {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return 0, nil, err
			}
			payloadLen = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return 0, nil, err
			}
			payloadLen = binary.BigEndian.Uint64(ext[:])
		}

		if payloadLen > maxFrameSize {
			return 0, nil, ErrFrameTooLarge
		}

		var maskKey [4]byte
		if masked {
			if _, err := io.ReadFull(c.br, maskKey[:]); err != nil {
				return 0, nil, err
			}
		}

		payload := make([]byte, payloadLen)
		if payloadLen > 0 {
			if _, err := io.ReadFull(c.br, payload); err != nil {
				return 0, nil, err
			}
			if masked {
				for i := range payload {
					payload[i] ^= maskKey[i%4]
				}
			}
		}

		switch op {
		case OpPing:
			c.refreshReadDeadline()
			_ = c.WriteMessage(OpPong, payload)
			continue
		case OpPong:
			c.refreshReadDeadline()
			continue
		case OpClose:
			_ = c.Close()
			return 0, nil, io.EOF
		case OpText, OpBinary:
			msgOp = op
			msgBuf = payload
			if fin {
				return msgOp, msgBuf, nil
			}
		case OpContinuation:
			if len(msgBuf)+len(payload) > maxFrameSize {
				return 0, nil, ErrFrameTooLarge
			}
			msgBuf = append(msgBuf, payload...)
			if fin {
				return msgOp, msgBuf, nil
			}
		}
	}
}

// WriteMessage writes a single WebSocket frame safely under mutex.
func (c *Conn) WriteMessage(opcode byte, payload []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return ErrClosed
	}

	var hdr [14]byte
	off := 0
	hdr[off] = 0x80 | (opcode & 0x0F)
	off++

	n := len(payload)
	maskBit := byte(0)
	if c.isCli {
		maskBit = 0x80
	}

	switch {
	case n < 126:
		hdr[off] = maskBit | byte(n)
		off++
	case n <= 65535:
		hdr[off] = maskBit | 126
		off++
		binary.BigEndian.PutUint16(hdr[off:off+2], uint16(n))
		off += 2
	default:
		hdr[off] = maskBit | 127
		off++
		binary.BigEndian.PutUint64(hdr[off:off+8], uint64(n))
		off += 8
	}

	var maskKey [4]byte
	if c.isCli {
		if _, err := rand.Read(maskKey[:]); err != nil {
			return err
		}
		copy(hdr[off:off+4], maskKey[:])
		off += 4
	}

	_ = c.netConn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.bw.Write(hdr[:off]); err != nil {
		return err
	}
	if n > 0 {
		if c.isCli {
			masked := make([]byte, n)
			for i := 0; i < n; i++ {
				masked[i] = payload[i] ^ maskKey[i%4]
			}
			if _, err := c.bw.Write(masked); err != nil {
				return err
			}
		} else {
			if _, err := c.bw.Write(payload); err != nil {
				return err
			}
		}
	}
	return c.bw.Flush()
}

func (c *Conn) WriteJSON(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return c.WriteMessage(OpText, b)
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	if !t.IsZero() {
		if d := time.Until(t); d > 0 {
			c.readTimeout = d
		}
	}
	return c.netConn.SetReadDeadline(t)
}

func (c *Conn) refreshReadDeadline() {
	if c.readTimeout > 0 {
		_ = c.netConn.SetReadDeadline(time.Now().Add(c.readTimeout))
	}
}

func (c *Conn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	return c.netConn.Close()
}
