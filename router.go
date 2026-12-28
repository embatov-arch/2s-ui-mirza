package zeptun

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/sys/unix"
)

// PreMatch is enough only for rules decided entirely from L3/L4 metadata.
// Do not use a raw descriptor if inspection, mapping or action options are involved.
func plainPolicy(data []byte) bool {
	var config struct {
		Route        map[string]json.RawMessage
		DNS          map[string]json.RawMessage
		Outbounds    []map[string]json.RawMessage
		Experimental json.RawMessage
		Endpoints    json.RawMessage
		Services     json.RawMessage
	}
	if json.Unmarshal(data, &config) != nil || len(config.Experimental)+len(config.Endpoints)+len(config.Services) > 0 {
		return false
	}
	for _, v := range config.Outbounds {
		var typ string
		if json.Unmarshal(v["type"], &typ) != nil {
			return false
		}
		switch typ {
		case "selector", "urltest":
			return false
		}
	}
	for k := range config.DNS {
		if k != "servers" && k != "final" {
			return false
		}
	}
	if len(config.DNS) > 0 {
		var servers []map[string]json.RawMessage
		if json.Unmarshal(config.DNS["servers"], &servers) != nil {
			return false
		}
		for _, s := range servers {
			if string(s["type"]) != "\"hosts\"" {
				return false
			}
		}
	}
	for k := range config.Route {
		if k != "rules" && k != "final" {
			return false
		}
	}
	raw, ok := config.Route["rules"]
	if !ok {
		return true
	}
	var rules []map[string]json.RawMessage
	if json.Unmarshal(raw, &rules) != nil {
		return false
	}
	for _, r := range rules {
		switch string(r["action"]) {
		case "\"route\"", "\"reject\"", "\"hijack-dns\"":
		default:
			return false
		}
		for k := range r {
			switch k {
			case "action", "network", "ip_cidr", "port", "inbound", "outbound", "ip_version", "source_ip_cidr", "source_port":
			default:
				return false
			}
		}
	}
	return true
}

func validateDevice(raw []byte) error {
	var d struct {
		Stack struct {
			Mode string
			NAT  string `json:"udp_nat"`
			ICMP string
		}
		Handler struct{ Kind string }
		DNS     struct {
			Resolved *bool `json:"systemd_resolved"`
			Hijack   bool
			Fake     bool `json:"fake_ip"`
			Upstream json.RawMessage
		}
		Route struct {
			Redirect bool `json:"auto_redirect"`
		}
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		return err
	}
	if d.Stack.Mode != "userspace" || d.Stack.NAT != "address_port" || d.Stack.ICMP != "drop" || d.Handler.Kind != "direct" || d.Route.Redirect || d.DNS.Resolved == nil || *d.DNS.Resolved || d.DNS.Hijack || d.DNS.Fake || len(d.DNS.Upstream) > 0 {
		return fmt.Errorf("requires userspace, address_port, icmp drop and direct socket handler; set dns.systemd_resolved=false and route DNS only in sing-box")
	}
	return nil
}

// One connected Unix pair per routed flow. Go owns the router side, Zig the other.
// The TCP setup signal is separate so sniffing can read the first payload.
func (z *Inbound) handoff(m adapter.InboundContext) int {
	kind := unix.SOCK_STREAM
	if m.Network == "udp" {
		kind = unix.SOCK_SEQPACKET
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, kind|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return z.fail(err)
	}
	f := os.NewFile(uintptr(pair[1]), "zeptun-session")
	peer, err := net.FileConn(f)
	f.Close()
	if err != nil {
		unix.Close(pair[0])
		return z.fail(err)
	}
	c, ok := peer.(*net.UnixConn)
	if !ok {
		peer.Close()
		unix.Close(pair[0])
		return z.fail("unexpected local socket type")
	}
	// The router can keep the connection after Route*Ex returns.
	ctx, cancel := context.WithCancel(z.root)
	stop := context.AfterFunc(ctx, func() { c.Close() })
	closed := N.OnceClose(func(_ error) { stop(); cancel(); c.Close() })
	z.wg.Add(1)
	go func() {
		defer z.wg.Done()
		if m.Network == "tcp" {
			z.routedTCP.Add(1)
			z.router.RouteConnectionEx(ctx, c, m, closed)
		} else {
			z.routedUDP.Add(1)
			z.router.RoutePacketConnectionEx(ctx, &packets{c: c, src: m.Source, dst: m.Destination}, m, closed)
		}
	}()
	return pair[0]
}

// One address_port mapping per session. A 2-byte segment size accompanies a
// complete GSO batch. The sing packet reader requests one datagram at a time.
// Replies carry one leading byte to distinguish zero-length datagrams from EOF.
type packets struct {
	c           *net.UnixConn
	src, dst    M.Socksaddr
	mu          sync.Mutex
	frame, rest []byte
	segment     int
}

var _ N.PacketConn = (*packets)(nil)

func (p *packets) LocalAddr() net.Addr                { return net.UDPAddrFromAddrPort(p.src.AddrPort()) }
func (p *packets) Close() error                       { return p.c.Close() }
func (p *packets) SetDeadline(t time.Time) error      { return p.c.SetDeadline(t) }
func (p *packets) SetReadDeadline(t time.Time) error  { return p.c.SetReadDeadline(t) }
func (p *packets) SetWriteDeadline(t time.Time) error { return p.c.SetWriteDeadline(t) }
func (p *packets) ReadPacket(b *buf.Buffer) (M.Socksaddr, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.rest) == 0 {
		if p.frame == nil {
			p.frame = make([]byte, 65535+2)
		}
		n, _, flags, _, err := p.c.ReadMsgUnix(p.frame, nil)
		if err != nil {
			return M.Socksaddr{}, err
		}
		if n == 0 {
			return M.Socksaddr{}, io.EOF
		}
		if n < 2 || flags&unix.MSG_TRUNC != 0 {
			return M.Socksaddr{}, io.ErrUnexpectedEOF
		}
		p.segment = int(binary.BigEndian.Uint16(p.frame[:2]))
		p.rest = p.frame[2:n]
	}
	n := len(p.rest)
	if p.segment > 0 && n > p.segment {
		n = p.segment
	}
	if n > b.FreeLen() {
		return M.Socksaddr{}, io.ErrShortBuffer
	}
	copy(b.Extend(n), p.rest[:n])
	p.rest = p.rest[n:]
	return p.dst, nil
}
func (p *packets) FrontHeadroom() int { return 1 }
func (p *packets) WritePacket(b *buf.Buffer, from M.Socksaddr) error {
	defer b.Release()
	// Replies for another endpoint must never be attributed to this session.
	if from != p.dst {
		return nil
	}
	var data []byte
	if b.Start() > 0 {
		b.ExtendHeader(1)[0] = 1
		data = b.Bytes()
	} else {
		data = make([]byte, b.Len()+1)
		data[0] = 1
		copy(data[1:], b.Bytes())
	}
	n, err := p.c.Write(data)
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}
