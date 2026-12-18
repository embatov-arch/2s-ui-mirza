//go:build linux && cgo && with_ngtcp2 && with_quic

package core

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	reference "github.com/sagernet/sing-quic/tuic"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Use the upstream client exclusively as a wire compatibility fixture.
func TestNativeTUICInterop(t *testing.T) {
	cert, key := writeTestCert(t)
	id := uuid.Must(uuid.NewV4())
	var port int
	c := startTestCore(t, func() map[string]any {
		port = freeUDPPort(t)
		return map[string]any{
			"log": map[string]any{"disabled": true},
			"inbounds": []any{map[string]any{"type": "tuic", "tag": "tuic-in", "listen": "127.0.0.1", "listen_port": port,
				"users": []any{map[string]any{"name": "alice", "uuid": id.String(), "password": "test"}},
				"tls":   map[string]any{"enabled": true, "certificate_path": cert, "key_path": key, "alpn": []string{"h3"}}}},
			"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}}}
	})
	in, ok := c.GetInstance().Inbound().Get("tuic-in")
	if !ok || !in.(interface{ NativeServerActive() bool }).NativeServerActive() {
		t.Fatal("missing native TUIC listener")
	}
	tcp := echoServer(t)
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	go func() {
		b := make([]byte, 65535)
		for {
			n, a, e := udp.ReadFrom(b)
			if e != nil {
				return
			}
			if _, e = udp.WriteTo(b[:n], a); e != nil {
				return
			}
		}
	}()
	for _, mode := range []string{"wrong-password", "datagram", "stream", "reconnect"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			config, err := tls.NewClient(ctx, nil, "t.example.com", option.OutboundTLSOptions{Enabled: true, ServerName: "t.example.com", CertificatePath: cert, ALPN: []string{"h3"}})
			if err != nil {
				t.Fatal(err)
			}
			pass := "test"
			if mode == "wrong-password" {
				pass = "bad"
			}
			client, err := reference.NewClient(reference.ClientOptions{Context: ctx, Dialer: &N.DefaultDialer{}, ServerAddress: M.ParseSocksaddrHostPort("127.0.0.1", uint16(port)), TLSConfig: config, UUID: id, Password: pass, UDPStream: mode == "stream"})
			if err != nil {
				t.Fatal(err)
			}
			defer client.CloseWithError(net.ErrClosed)
			conn, err := client.DialConn(ctx, tcp)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(4 * time.Second))
			_, err = conn.Write([]byte("ping"))
			var out [4]byte
			if err == nil {
				_, err = io.ReadFull(conn, out[:])
			}
			if mode == "wrong-password" {
				if err == nil {
					t.Fatal("unauthenticated relay")
				}
				return
			}
			if err != nil || string(out[:]) != "ping" {
				t.Fatalf("TCP %q: %v", out, err)
			}
			pc, err := client.ListenPacket(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			for i := 0; i < 140; i++ {
				size := 64
				if i == 0 {
					size = 8500
				}
				data := bytes.Repeat([]byte{byte(i)}, size)
				pc.SetReadDeadline(time.Now().Add(3 * time.Second))
				if _, err = pc.WriteTo(data, udp.LocalAddr()); err != nil {
					t.Fatal(err)
				}
				b := make([]byte, size+1)
				n, a, err := pc.ReadFrom(b)
				if err != nil || a.String() != udp.LocalAddr().String() || !bytes.Equal(b[:n], data) {
					t.Fatalf("UDP %d: received %d bytes from %v: %v", i, n, a, err)
				}
			}
		})
	}
}
