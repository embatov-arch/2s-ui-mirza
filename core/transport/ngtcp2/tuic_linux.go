//go:build linux && cgo && with_ngtcp2

package transport

// #include "engine.h"
import "C"

import (
	"context"
	"errors"
	"os"
)

func DialProxy(ctx context.Context, file *os.File, ca, host, alpn string, cc CongestionControl, password string, gecko bool, minp, maxp int, hy2, insecure, browser bool) (*EventConn, error) {
	mode := 4
	if hy2 {
		mode = 1
	}
	raw, err := newFileTLS(file, ca, host, alpn, cc, password, gecko, minp, maxp, mode, insecure, browser)
	if err != nil {
		return nil, err
	}
	return dialEventRaw(ctx, raw)
}

func (l *ServerListener) ConfigureTUIC(alpn string, cc CongestionControl) error {
	if C.mq_tuic_configure(l.raw, ptr([]byte(alpn)), C.size_t(len(alpn)), C.int(cc)) != 0 {
		return errors.New("invalid TUIC listener configuration")
	}
	return nil
}
func (s ServerSession) VerifyTUIC(auth []byte, password string) bool {
	return len(auth) == 50 && C.mq_tuic_verify(s.raw, ptr(auth), ptr([]byte(password)), C.size_t(len(password))) == 0
}
func (s ServerSession) ReceiveTUICStream(b []byte) int {
	return int(C.mq_tuic_receive(s.raw, ptr(b), C.size_t(len(b))))
}
func (s ServerSession) SendTUIC(sid, seq uint16, addr, data []byte, stream bool) (bool, error) {
	var rv C.int
	if stream {
		rv = C.mq_tuic_stream(s.raw, C.uint16_t(sid), C.uint16_t(seq), ptr(addr), C.size_t(len(addr)), ptr(data), C.size_t(len(data)))
	} else {
		rv = C.mq_tuic_send(s.raw, C.uint16_t(sid), C.uint16_t(seq), ptr(addr), C.size_t(len(addr)), ptr(data), C.size_t(len(data)))
	}
	if rv < 0 {
		return false, errors.New("TUIC packet send failed")
	}
	return rv == 1, nil
}
func (c *EventConn) SendTUICStream(ctx context.Context, sid, seq uint16, addr, data []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for {
		if e := c.stateLocked(ctx); e != nil {
			return e
		}
		ok, e := (ServerSession{raw: c.raw.engine}).SendTUIC(sid, seq, addr, data, true)
		c.signalLocked()
		if e != nil || ok {
			return e
		}
		if e = c.waitLocked(ctx); e != nil {
			return e
		}
	}
}
func (c *EventConn) ReceiveTUICStream(ctx context.Context, b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for {
		if e := c.stateLocked(ctx); e != nil {
			return 0, e
		}
		n := int(C.mq_tuic_receive(c.raw.engine, ptr(b), C.size_t(len(b))))
		if n < 0 {
			return 0, errors.New("TUIC stream receive failed")
		}
		if n > 0 {
			c.signalLocked()
			return n, nil
		}
		if e := c.waitLocked(ctx); e != nil {
			return 0, e
		}
	}
}

func (s ServerSession) TUICHeartbeat() error {
	b := []byte{5, 4}
	if C.mq_send_datagram(s.raw, ptr(b), 2) < 0 {
		return errors.New("TUIC heartbeat failed")
	}
	return nil
}
