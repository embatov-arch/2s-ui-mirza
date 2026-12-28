package zeptun

import (
	"bytes"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/sys/unix"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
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

func TestR1PacketFrames(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pair[0])
	f := os.NewFile(uintptr(pair[1]), "test")
	peer, err := net.FileConn(f)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	dst := M.SocksaddrFrom(netip.MustParseAddr("192.0.2.1"), 443)
	p := &packets{c: peer.(*net.UnixConn), dst: dst}
	if err = p.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, frame := range [][]byte{{0, 3, 1, 2, 3, 4, 5, 6, 7}, {0, 0}} {
		if err = unix.Send(pair[0], frame, unix.MSG_NOSIGNAL); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range [][]byte{{1, 2, 3}, {4, 5, 6}, {7}, {}} {
		b := buf.NewPacket()
		got, err := p.ReadPacket(b)
		if err != nil || got != dst || !bytes.Equal(b.Bytes(), want) {
			t.Fatalf("read: %v %v %x", err, got, b.Bytes())
		}
		if err = p.WritePacket(b, dst); err != nil {
			t.Fatal(err)
		}
		raw := make([]byte, 16)
		n, err := unix.Read(pair[0], raw)
		if err != nil || n < 1 || raw[0] != 1 || !bytes.Equal(raw[1:n], want) {
			t.Fatalf("reply: %d %v", n, err)
		}
	}
}
