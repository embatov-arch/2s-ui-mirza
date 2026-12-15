//go:build with_mirzaquic_purego && linux && (amd64 || arm64)

package core

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"golang.org/x/net/proxy"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"
)

type localHopEvent struct {
	at                            time.Time
	destination, source, upstream int
}
type localHopRelay struct {
	fronts  [4]*net.UDPConn
	mu      sync.Mutex
	entries map[string]*net.UDPConn
	events  []localHopEvent
	active  string
	closed  bool
	server  *net.UDPAddr
}

func newLocalHopRelay(t *testing.T, serverPort int) *localHopRelay {
	t.Helper()
	r := &localHopRelay{entries: make(map[string]*net.UDPConn), server: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: serverPort}}
	t.Cleanup(func() {
		r.mu.Lock()
		r.closed = true
		for _, u := range r.entries {
			_ = u.Close()
		}
		r.mu.Unlock()
		for _, f := range r.fronts {
			if f != nil {
				_ = f.Close()
			}
		}
	})
	for i := range r.fronts {
		f, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if e != nil {
			t.Fatal(e)
		}
		r.fronts[i] = f
		go r.read(f, i)
	}
	return r
}
func (r *localHopRelay) read(f *net.UDPConn, i int) {
	b := make([]byte, 65535)
	for {
		n, a, e := f.ReadFromUDP(b)
		if e != nil {
			return
		}
		k := fmt.Sprintf("%d/%s", i, a.String())
		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			return
		}
		u := r.entries[k]
		if u == nil {
			u, e = net.DialUDP("udp4", nil, r.server)
			if e != nil {
				r.mu.Unlock()
				return
			}
			r.entries[k] = u
			r.active = k
			r.events = append(r.events, localHopEvent{time.Now(), f.LocalAddr().(*net.UDPAddr).Port, a.Port, u.LocalAddr().(*net.UDPAddr).Port})
			go r.reply(f, u, a, k)
		}
		active := r.active == k
		r.mu.Unlock()
		// The earlier mapping is blocked in both directions. A new UDP socket
		// really must reach the same server QUIC session, no fixed upstream tuple.
		if active {
			if _, e = u.Write(b[:n]); e != nil {
				return
			}
		}
	}
}
func (r *localHopRelay) reply(f, u *net.UDPConn, a *net.UDPAddr, k string) {
	b := make([]byte, 65535)
	for {
		n, e := u.Read(b)
		if e != nil {
			return
		}
		r.mu.Lock()
		active := r.active == k && !r.closed
		r.mu.Unlock()
		if active {
			if _, e = f.WriteToUDP(b[:n], a); e != nil {
				return
			}
		}
	}
}
func (r *localHopRelay) blackholeActive() {
 r.mu.Lock();r.active="";r.mu.Unlock()
}
func (r *localHopRelay) snapshot() []localHopEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]localHopEvent(nil), r.events...)
}
func (r *localHopRelay) ports() []string {
	a := make([]string, len(r.fronts))
	for i, f := range r.fronts {
		p := f.LocalAddr().(*net.UDPAddr).Port
		a[i] = fmt.Sprintf("%d:%d", p, p)
	}
	return a
}

// Keep one SOCKS UDP association (including its original TCP control socket)
// for the entire hop test. DATAGRAM loss is measured separately from streams.
func localHopUDP(t *testing.T, addr string, dst *net.UDPAddr) (*net.UDPConn, net.Conn, []byte) {
	t.Helper()
	control, e := net.DialTimeout("tcp", addr, 5*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = control.Close() })
	_ = control.SetDeadline(time.Now().Add(5 * time.Second))
	if _, e = control.Write([]byte{5, 1, 0}); e != nil {
		t.Fatal(e)
	}
	var method [2]byte
	if _, e = io.ReadFull(control, method[:]); e != nil || method != [2]byte{5, 0} {
		t.Fatalf("SOCKS greeting %v %v", method, e)
	}
	if _, e = control.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); e != nil {
		t.Fatal(e)
	}
	var hdr [4]byte
	if _, e = io.ReadFull(control, hdr[:]); e != nil || hdr[0] != 5 || hdr[1] != 0 {
		t.Fatalf("SOCKS UDP associate %v %v", hdr, e)
	}
	var ip net.IP
	switch hdr[3] {
	case 1:
		ip = make(net.IP, 4)
	case 4:
		ip = make(net.IP, 16)
	default:
		t.Fatalf("unexpected SOCKS address type %d", hdr[3])
	}
	if _, e = io.ReadFull(control, ip); e != nil {
		t.Fatal(e)
	}
	var port [2]byte
	if _, e = io.ReadFull(control, port[:]); e != nil {
		t.Fatal(e)
	}
	if ip.IsUnspecified() {
		ip = net.IPv4(127, 0, 0, 1)
	}
	pc, e := net.DialUDP("udp", nil, &net.UDPAddr{IP: ip, Port: int(binary.BigEndian.Uint16(port[:]))})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = pc.Close() })
	_ = control.SetDeadline(time.Time{})
	prefix := append([]byte{0, 0, 0, 1}, dst.IP.To4()...)
	prefix = binary.BigEndian.AppendUint16(prefix, uint16(dst.Port))
	return pc, control, prefix
}

type hopUDPStats struct {
	mu          sync.Mutex
	last        time.Time
	lastRequest time.Time
	maxGap      time.Duration
	good, lost  int
	err         error
}

func (s *hopUDPStats) snapshot() (time.Time, time.Time, time.Duration, int, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last, s.lastRequest, s.maxGap, s.good, s.lost, s.err
}
func (s *hopUDPStats) run(stop <-chan struct{}, pc *net.UDPConn, prefix []byte) {
	b := make([]byte, 65535)
	payload := make([]byte, 120)
	for i := uint64(1); ; i++ {
		select {
		case <-stop:
			return
		default:
		}
		binary.BigEndian.PutUint64(payload, i)
		packet := append(append([]byte(nil), prefix...), payload...)
		sentAt := time.Now()
		deadline := sentAt.Add(300 * time.Millisecond)
		_ = pc.SetDeadline(deadline)
		_, e := pc.Write(packet)
		ok := false
		if e == nil {
			for {
				var n int
				n, e = pc.Read(b)
				if e != nil {
					break
				}
				if n == 10+len(payload) && bytes.Equal(b[10:n], payload) {
					ok = true
					break
				}
			}
		}
		s.mu.Lock()
		if ok {
			now := time.Now()
			if !s.last.IsZero() {
				s.maxGap = max(s.maxGap, now.Sub(s.last))
			}
			s.last = now
			s.lastRequest = sentAt
			s.good++
		} else {
			s.lost++
			if ne, yes := e.(net.Error); e != nil && (!yes || !ne.Timeout()) {
				s.err = e
				s.mu.Unlock()
				return
			}
		}
		s.mu.Unlock()
		select {
		case <-stop:
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
}
func TestMirzaHysteria2LocalSocketHop(t *testing.T) { testMirzaHysteria2LocalSocketHop(t,false) }
func TestMirzaHysteria2EmergencySocketHop(t *testing.T) { testMirzaHysteria2LocalSocketHop(t,true) }
func testMirzaHysteria2LocalSocketHop(t *testing.T, emergency bool) {
 testMirzaHysteria2LocalSocketHopProfile(t,emergency,false)
}
func TestMirzaHysteria2ChromePlannedHop(t *testing.T){testMirzaHysteria2LocalSocketHopProfile(t,false,true)}
func TestMirzaHysteria2ChromeEmergencyHop(t *testing.T){testMirzaHysteria2LocalSocketHopProfile(t,true,true)}
func testMirzaHysteria2LocalSocketHopProfile(t *testing.T, emergency, chrome bool) {
	target := echoServer(t)
	cert, key := writeTestCert(t)
	udpEcho, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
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
	for _, server := range []string{"1", "0"} {
		for _, mode := range []string{"plain", "salamander", "gecko"} {
			t.Run("server-"+server+"-"+mode, func(t *testing.T) {
				t.Setenv("MQ_HYSTERIA2_SERVER", server)
				t.Setenv("MQ_HYSTERIA2_CLIENT", "1")
				var serverPort int
				apply := func(x map[string]any) {
					if mode != "plain" {
						x["obfs"] = map[string]any{"type": mode, "password": "interop"}
					}
				}
				startTestCore(t, func() map[string]any {
					serverPort = freeUDPPort(t)
					in := map[string]any{"type": "hysteria2", "tag": "hy2-in", "listen": "127.0.0.1", "listen_port": serverPort, "users": []any{map[string]any{"name": "u", "password": "p"}}, "up_mbps": 100, "down_mbps": 100, "tls": map[string]any{"enabled": true, "alpn": []string{"h3"}, "certificate_path": cert, "key_path": key}}
					apply(in)
					return map[string]any{"log": map[string]any{"disabled": true}, "inbounds": []any{in}, "outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}}}
				})
				relay := newLocalHopRelay(t, serverPort)
				var mixedPort int
				startTestCore(t, func() map[string]any {
					mixedPort = freeTCPPort(t)
					out := map[string]any{"type": "hysteria2", "tag": "out", "disable_chrome_parrot": !chrome, "server": "127.0.0.1", "server_port": relay.fronts[0].LocalAddr().(*net.UDPAddr).Port, "server_ports": relay.ports(), "hop_interval": "5s", "password": "p", "up_mbps": 100, "down_mbps": 100, "tls": map[string]any{"enabled": true, "server_name": "t.example.com", "alpn": []string{"h3"}, "certificate_path": cert}}
					if emergency{out["hop_interval"]="30s"}
					apply(out)
					return map[string]any{"log": map[string]any{"disabled": true}, "inbounds": []any{map[string]any{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": mixedPort}}, "outbounds": []any{out}}
				})
				addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(mixedPort))
				socks, e := proxy.SOCKS5("tcp", addr, nil, proxy.Direct)
				if e != nil {
					t.Fatal(e)
				}
				c, e := socks.Dial("tcp", target.String())
				if e != nil {
					t.Fatal(e)
				}
				defer c.Close()
				pc, _, prefix := localHopUDP(t, addr, udpEcho.LocalAddr().(*net.UDPAddr))
				stats := &hopUDPStats{}
				stop, done := make(chan struct{}), make(chan struct{})
				go func() { defer close(done); stats.run(stop, pc, prefix) }()
				defer func() { close(stop); _ = pc.Close(); <-done }()
				echo := func(i int) {
					_ = c.SetDeadline(time.Now().Add(4 * time.Second))
					p := bytes.Repeat([]byte{byte(i), 43, 99, 77}, 1024)
					if _, e := c.Write(p); e != nil {
						t.Fatalf("stream write %d: %v", i, e)
					}
					b := make([]byte, len(p))
					if _, e := io.ReadFull(c, b); e != nil || !bytes.Equal(b, p) {
						t.Fatalf("stream echo %d events=%v: %v", i, relay.snapshot(), e)
					}
				}
				echo(0)
				initialEnd := time.Now().Add(3 * time.Second)
				for {
					_, _, _, good, _, err := stats.snapshot()
					if err != nil {
						t.Fatal(err)
					}
					if good > 0 {
						break
					}
					if time.Now().After(initialEnd) {
						t.Fatal("initial UDP echo absent")
					}
					time.Sleep(20 * time.Millisecond)
				}
    if emergency{
     events:=relay.snapshot()
     if len(events)!=1{t.Fatalf("unexpected initial paths %v",events)}
     initial:=events[0]
     failedAt:=time.Now()
     relay.blackholeActive()
     echo(1)
     events=relay.snapshot()
     if len(events)!=2{t.Fatalf("expected one automatic switch, got %v",events)}
     next:=events[1]
     if next.destination==initial.destination||next.source==initial.source||next.upstream==initial.upstream||next.at.Before(failedAt){t.Fatalf("not a new path: %v",events)}
     // The existing 4s TCP echo deadline is retained; the regular hop
     // deadline is 30s away, so this cannot be a scheduled switch.
     elapsed:=time.Since(failedAt)
     end:=time.Now().Add(3*time.Second)
     for {
      last,request,_,_,_,err:=stats.snapshot()
      if err!=nil{t.Fatal(err)}
      if !request.Before(next.at)&&!last.Before(next.at){break}
      if time.Now().After(end){t.Fatal("original UDP association did not recover")}
      time.Sleep(20*time.Millisecond)
     }
     echo(2)
     if len(relay.snapshot())!=2{t.Fatal("extra emergency hop after recovery")}
     if chrome{t.Logf("MIRZA_HY2_CHROME_HOP=PASS kind=emergency server=%s mode=%s",server,mode)}
     t.Logf("MIRZA_HY2_EMERGENCY_HOP=PASS server=%s mode=%s stream_resume=%s",server,mode,elapsed.Round(time.Millisecond))
     return
    }
				seen := map[int]bool{}
				sources := map[int]bool{}
				upstreams := map[int]bool{}
				measured := 0
				var prior localHopEvent
				end := time.Now().Add(35 * time.Second)
 targetPaths:=5
 if chrome{targetPaths=2}
 for i := 1; measured < targetPaths && time.Now().Before(end); i++ {
					echo(i)
					events := relay.snapshot()
					if len(events) > measured {
						if len(events) != measured+1 {
							t.Fatalf("missed hop observation %v", events)
						}
						ev := events[measured]
						seen[ev.destination] = true
						sources[ev.source] = true
						upstreams[ev.upstream] = true
						if measured > 0 {
							interval := ev.at.Sub(prior.at)
							if ev.source == prior.source || ev.destination == prior.destination || ev.upstream == prior.upstream {
								t.Fatalf("socket/port did not rotate: %v -> %v", prior, ev)
							}
							if interval < 4800*time.Millisecond || interval > 5500*time.Millisecond {
								t.Fatalf("unexpected hop interval %s", interval)
							}
							echo(i + 10000)
							streamResume := time.Since(ev.at)
							udpEnd := time.Now().Add(3 * time.Second)
							var udpResume time.Duration
							for {
								last, request, _, _, _, err := stats.snapshot()
								if err != nil {
									t.Fatal(err)
								}
								if !request.Before(ev.at) && !last.Before(ev.at) {
									udpResume = last.Sub(ev.at)
									break
								}
								if time.Now().After(udpEnd) {
									t.Fatal("UDP association did not recover")
								}
								time.Sleep(20 * time.Millisecond)
							}
							if streamResume > 750*time.Millisecond || udpResume > 750*time.Millisecond { t.Errorf("slow hop %d: stream=%s udp=%s", measured,streamResume,udpResume) }
							t.Logf("MIRZA_HOP_TIMING hop=%d src=%d dst=%d interval=%s stream_resume_bound=%s udp_resume_bound=%s", measured, ev.source, ev.destination, interval.Round(time.Millisecond), streamResume.Round(time.Millisecond), udpResume.Round(time.Millisecond))
						}
						prior = ev
						measured++
					}
					time.Sleep(80 * time.Millisecond)
				}
				if measured != targetPaths || len(seen) != min(4,targetPaths) || len(sources) < min(4,targetPaths) || len(upstreams) != targetPaths {
					t.Fatalf("unexpected switch count or tuple reuse, switches=%d destination=%d source=%d upstream=%d", measured-1, len(seen),len(sources),len(upstreams))
				}
				for i := 100; i < 104; i++ {
					echo(i)
				}
				_, _, gap, good, lost, err := stats.snapshot()
				if err != nil {
					t.Fatal(err)
				}
				if good < 10 || gap > 750*time.Millisecond {
					t.Fatalf("UDP continuity good=%d lost=%d max_gap=%s", good, lost, gap)
				}
				if chrome{t.Logf("MIRZA_HY2_CHROME_HOP=PASS kind=planned server=%s mode=%s",server,mode)}
 t.Logf("MIRZA_LOCAL_HOP=PASS server=%s mode=%s hops=%d ports=%d source_ports=%d upstream_ports=%d udp_good=%d udp_lost=%d max_udp_gap=%s", server, mode,measured-1,len(seen),len(sources),len(upstreams), good, lost, gap.Round(time.Millisecond))
			})
		}
	}
}
