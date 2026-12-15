//go:build with_mirzaquic_purego && linux && (amd64 || arm64)

package core

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/proxy"
)

// Run the same real panel/native-client test on the unmodified J3 baseline
// and again on the candidate. No legacy fallback or test-only QUIC engine.
func TestMirzaTUICDataPathRegression(t *testing.T) {
	target := echoServer(t)
	cert, key := writeTestCert(t)
	udpEcho, e := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = udpEcho.Close() })
	go func() {
		b := make([]byte, 65535)
		for {
			n, a, e := udpEcho.ReadFromUDP(b)
			if e != nil {
				return
			}
			_, _ = udpEcho.WriteToUDP(b[:n], a)
		}
	}()
	const user = "b831381d-6324-4d53-ad4f-8cda48b30811"
	var port, mixedPort int
	startTestCore(t, func() map[string]any {
		port = freeUDPPort(t)
		return map[string]any{"log": map[string]any{"disabled": true}, "inbounds": []any{map[string]any{
			"type": "tuic", "tag": "tuic-in", "listen": "127.0.0.1", "listen_port": port,
			"users":              []any{map[string]any{"name": "tuic-user", "uuid": user, "password": "test"}},
			"congestion_control": "bbr", "tls": map[string]any{"enabled": true, "alpn": []string{"h3"}, "certificate_path": cert, "key_path": key},
		}}, "outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}}}
	})
	startTestCore(t, func() map[string]any {
		mixedPort = freeTCPPort(t)
		return map[string]any{"log": map[string]any{"disabled": true}, "inbounds": []any{map[string]any{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": mixedPort}},
			"outbounds": []any{map[string]any{"type": "tuic", "tag": "out", "server": "127.0.0.1", "server_port": port,
				"uuid": user, "password": "test", "congestion_control": "bbr", "udp_relay_mode": "native",
				"tls": map[string]any{"enabled": true, "server_name": "t.example.com", "alpn": []string{"h3"}, "certificate_path": cert},
			}}}
	})
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(mixedPort))
	d, e := proxy.SOCKS5("tcp", address, nil, proxy.Direct)
	if e != nil {
		t.Fatal(e)
	}
	// Concurrent streams exercise credit, retransmission ownership, and
	// multiplexing. Write and read simultaneously so the echo is not
	// artificially limited by alternating application-side round trips.
	const size = 4 << 20
	const flows = 4
	errCh := make(chan error, flows)
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < flows; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errCh <- func() error {
				c, e := d.Dial("tcp", target.String())
				if e != nil {
					return e
				}
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(25 * time.Second))
				want := bytes.Repeat([]byte{byte(i + 1)}, size)
				writeDone := make(chan error, 1)
				go func() {
					n, e := c.Write(want)
					if e == nil && n != len(want) {
						e = io.ErrShortWrite
					}
					writeDone <- e
				}()
				got := make([]byte, size)
				if _, e = io.ReadFull(c, got); e != nil {
					_ = c.Close()
					<-writeDone
					return e
				}
				if e = <-writeDone; e != nil {
					return e
				}
				if !bytes.Equal(got, want) {
					return fmt.Errorf("TUIC stream %d payload mismatch", i)
				}
				return nil
			}()
		}(i)
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		if e != nil {
			t.Fatal(e)
		}
	}
	elapsed := time.Since(start)
	t.Logf("MIRZA_TUIC_TCP_PASS bytes_each_direction=%d streams=%d elapsed=%s aggregate_mbps=%.2f", size*flows, flows, elapsed, float64(size*flows*2*8)/elapsed.Seconds()/1e6)
	// Existing real SOCKS UDP echo helper sends both a small and a fragmented
	// UDP payload. The same test body is used in the baseline and candidate.
	mirzaHysteria2SOCKSUDP(t, address, udpEcho.LocalAddr().(*net.UDPAddr))
	t.Log("MIRZA_TUIC_UDP_PASS small_and_fragmented=1")
}
