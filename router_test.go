package zeptun

import (
	"bytes"
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/sys/unix"
)

func TestR1Policy(t *testing.T) {
	for _, cfg := range []string{
		`{"route":{"rules":[{"action":"sniff"}]}}`,
		`{"route":{"rules":[{"action":"route","override_port":8080}]}}`,
		`{"dns":{"reverse_mapping":true}}`,
		`{"outbounds":[{"type":"selector"}]}`,
		`{"outbounds":[{"type":"direct","detour":"peer"}]}`,
	} {
		if plainPolicy([]byte(cfg)) {
			t.Fatalf("incorrect direct shortcut for %s", cfg)
		}
	}
	if !plainPolicy([]byte(`{"route":{"rules":[{"port":443,"action":"route","outbound":"proxy"}]}}`)) {
		t.Fatal("port policy")
	}
	if validateDevice([]byte(`{"stack":{"mode":"system"}}`)) == nil {
		t.Fatal("accepted kernel bypass")
	}
}

func fixture(t *testing.T, tcp bool) *link {
	t.Helper()
	var x exchange
	if !x.initPool(300) {
		t.Fatal("pool")
	}
	fd, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	addr := M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), 5201)
	l := x.newLink(fd, addr, addr, tcp)
	x.links.Store(fd, l)
	t.Cleanup(func() {
		x.detach(fd)
		unix.Close(fd)
		if n := x.held.Load(); n != 0 {
			t.Errorf("%d outstanding loans", n)
			return
		}
		x.shutdown()
		x.freePool()
	})
	return l
}
func inject(t *testing.T, l *link, data []byte, segment uint16) span {
	t.Helper()
	var v [1]span
	if l.x.acquire(v[:]) != 1 {
		t.Fatal("acquire")
	}
	v[0].size = uint32(copy(v[0].bytes(), data))
	v[0].segment = segment
	l.x.relinquish(1) // act as worker
	if l.push(v[:]) != 1 {
		t.Fatal("push")
	}
	return v[0]
}
func TestR1LoanLifetime(t *testing.T) {
	l := fixture(t, false)
	s := inject(t, l, []byte("abcdefg"), 3)
	var got [1]span
	if n, err := l.take(got[:]); err != nil || n != 1 || got[0] != s {
		t.Fatalf("descriptor changed: %d %v", n, err)
	}
	l.x.detach(l.fd)
	var other [1]span
	if l.x.acquire(other[:]) != 1 || other[0].token == s.token {
		t.Fatal("reused a live frame")
	}
	l.x.release(other[:])
	if string(got[0].bytes()) != "abcdefg" {
		t.Fatal("loan overwritten")
	}
	l.x.release(got[:])
}
func TestR1PacketFrames(t *testing.T) {
	l := fixture(t, false)
	inject(t, l, []byte("abcdefg"), 3)
	inject(t, l, nil, 0)
	var b [16]byte
	if _, err := l.readInto(b[:1]); err != io.ErrShortBuffer {
		t.Fatal(err)
	}
	for _, want := range []string{"abc", "def", "g", ""} {
		n, err := l.readInto(b[:])
		if err != nil || string(b[:n]) != want {
			t.Fatalf("read %q %v", b[:n], err)
		}
	}
}
func TestR1Window(t *testing.T) {
	l := fixture(t, true)
	for i := 0; i < len(l.in.slots); i++ {
		inject(t, l, []byte{byte(i)}, 0)
	}
	if l.push([]span{{}}) != 0 || !l.credit {
		t.Fatal("no backpressure")
	}
	var v [burst]span
	n, err := l.take(v[:])
	if err != nil || !l.woken || l.credit {
		t.Fatal("no credit on drain")
	}
	l.x.release(v[:n])
	for i := 0; i < burst; i++ {
		inject(t, l, []byte{byte(i + 128)}, 0)
	}
	l.push(nil)
	for i := 64; i < 192; i++ {
		var b [1]byte
		if _, err = l.readInto(b[:]); err != nil || b[0] != byte(i) {
			t.Fatal(i, err)
		}
	}
	if _, err = l.readInto(nil); err != io.EOF {
		t.Fatal("lost half-close")
	}
}
func TestR1BackpressureClose(t *testing.T) {
	l := fixture(t, true)
	for i := 0; i < len(l.out.slots); i++ {
		var v [1]span
		if l.x.acquire(v[:]) != 1 {
			t.Fatal("reserve")
		}
		if _, err := l.send(v[:]); err != nil {
			t.Fatal(err)
		}
	}
	l.SetWriteDeadline(time.Now().Add(5 * time.Millisecond))
	if _, err := (&stream{l}).Write([]byte("blocked")); err != os.ErrDeadlineExceeded {
		t.Fatal("missing deadline", err)
	}
	l.SetWriteDeadline(time.Time{})
	done := make(chan error, 1)
	go func() { _, err := (&stream{l}).Write([]byte("blocked")); done <- err }()
	l.x.detach(l.fd)
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("write after close")
		}
	case <-time.After(time.Second):
		t.Fatal("blocked")
	}
}
func TestR1UDPSegments(t *testing.T) {
	for _, mode := range []string{"protocol", "gso", "plain", "single"} {
		l := fixture(t, false)
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(2 * time.Second))
		w := sender{p: &packets{l}, dst: conn.LocalAddr(), remote: conn}
		if mode != "protocol" {
			w.batch = openBatch(conn, conn.LocalAddr().(*net.UDPAddr).AddrPort())
			if w.batch == nil {
				t.Fatal("no raw socket")
			}
			// The test receiver must see individual datagrams even on a GSO sender.
			if err := w.batch.raw.Control(func(fd uintptr) { _ = unix.SetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO, 0) }); err != nil {
				t.Fatal(err)
			}
			w.noGSO = mode != "gso"
			w.tx = &batchWriter{}
			w.tx.single = mode == "single"
		}
		data := append(append(bytes.Repeat([]byte{1}, 256), bytes.Repeat([]byte{2}, 256)...), bytes.Repeat([]byte{3}, 89)...)
		inject(t, l, data, 256)
		inject(t, l, nil, 0)
		var v [2]span
		n, err := l.take(v[:])
		if err != nil || n != 2 {
			t.Fatal(n, err)
		}
		if err = w.send(v[:n]); err != nil {
			t.Fatal(err)
		}
		l.x.release(v[:n])
		for i, want := range []int{256, 256, 89, 0} {
			var b [1024]byte
			n, _, err = conn.ReadFrom(b[:])
			if err != nil || n != want || !bytes.Equal(b[:n], bytes.Repeat([]byte{byte(i + 1)}, want)) {
				t.Fatal(i, n, err)
			}
		}
		if l.x.copied.Load() != 0 {
			t.Fatal("unexpected staging copy")
		}
	}
}

func TestR1IdlePolicy(t *testing.T) {
	l := fixture(t, false)
	l.setIdle(1500 * time.Microsecond)
	var ms uint32
	if !l.woken || l.pull(nil, 0, &ms) != 0 || ms != 2 {
		t.Fatal("missing idle deadline", ms)
	}
	if l.pull(nil, 0, &ms) != 0 || ms != 0 || l.woken {
		t.Fatal("timer reset by ordinary wake")
	}
	l.setIdle(time.Duration(1<<63 - 1))
	l.pull(nil, 0, &ms)
	if ms != ^uint32(0) {
		t.Fatal("timeout overflow", ms)
	}
}

func TestR1BatchRead(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "::1"} {
		t.Run(ip, func(t *testing.T) {
			l := fixture(t, false)
			addr := &net.UDPAddr{IP: net.ParseIP(ip)}
			c, err := net.ListenUDP("udp", addr)
			if err != nil && ip == "::1" {
				t.Skip(err)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(2 * time.Second))
			peer := c.LocalAddr().(*net.UDPAddr)
			other, err := net.ListenUDP("udp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer other.Close()
			b := openBatch(c, peer.AddrPort())
			if b == nil {
				t.Fatal("no raw socket")
			}
			rx := new(batchReader)
			if _, err = other.WriteToUDP([]byte("other peer"), peer); err != nil {
				t.Fatal(err)
			}
			for _, msg := range []string{"one", "", "last"} {
				if _, err = c.WriteToUDP([]byte(msg), peer); err != nil {
					t.Fatal(err)
				}
			}
			var v [4]span
			if l.x.acquire(v[:]) != len(v) {
				t.Fatal("no receive window")
			}
			n, _, err := rx.read(&packets{l}, b, v[:])
			defer l.x.release(v[:n])
			if err != nil || n != 3 || string(v[0].bytes()) != "one" || v[1].size != 0 || string(v[2].bytes()) != "last" {
				t.Fatalf("recvmmsg count=%d error=%v", n, err)
			}
		})
	}
}

func TestR1HandoffOverflow(t *testing.T) {
	l := fixture(t, true)
	var offer [1]span
	// Producer sees an already waiting reader with room for one descriptor.
	l.offer = offer[:]
	first := inject(t, l, []byte("a"), 0)
	second := inject(t, l, []byte("b"), 0)
	if l.offered != 1 || offer[0] != first || l.in.count != 1 {
		t.Fatal("lost direct handoff")
	}
	l.offer, l.offered = nil, 0
	l.x.release(offer[:])
	if n, err := l.take(offer[:]); err != nil || n != 1 || offer[0] != second {
		t.Fatal("spill order", n, err)
	}
	l.x.release(offer[:])
}
