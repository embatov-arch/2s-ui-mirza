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
	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

func TestR1Policy(t *testing.T) {
	for _, cfg := range []string{
		`{"route":{"rules":[{"action":"sniff"}]}}`,
		`{"route":{"rules":[{"action":"route","override_port":8080}]}}`,
		`{"dns":{"reverse_mapping":true}}`,
		`{"outbounds":[{"type":"selector"}]}`,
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
	for _, raw := range []bool{false, true} {
		l := fixture(t, false)
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(2 * time.Second))
		w := sender{p: &packets{l}, dst: conn.LocalAddr(), remote: conn}
		if raw {
			w.batch = ipv4.NewPacketConn(conn)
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
