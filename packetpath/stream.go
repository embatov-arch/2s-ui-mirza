// Package r1packet joins a selected sing-box outbound to a single R1 flow.
// Only the unwrapped Zeptun inbound asks for these adapters.
package r1packet

import (
	"context"
	"io"
	"net"
	"sync"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

type activeKey struct{}
func WithRelay(ctx context.Context) context.Context {
	return context.WithValue(ctx,activeKey{},true)
}
func Enabled(ctx context.Context) bool { return ctx.Value(activeKey{}) == true }

// Put this BELOW the protocol's per-datagram framing and ABOVE its stream.
// One flush per ready vector (or 32 KiB). Never hold data across a call.
type collector struct {
	net.Conn
	queued *buf.Buffer
}

func (s *collector) flush() error {
	if s.queued.Len()==0 { return nil }
	n,err := s.Conn.Write(s.queued.Bytes())
	if err == nil && n!=s.queued.Len() { err=io.ErrShortWrite }
	s.queued.Resize(0,0)
	return err
}

func (s *collector) Write(b []byte) (int,error) {
	if s.queued==nil { return s.Conn.Write(b) }
	if len(b)>s.queued.FreeLen() {
		if err:=s.flush(); err!=nil { return 0,err }
		if len(b)>s.queued.FreeLen() { return s.Conn.Write(b) }
	}
	return s.queued.Write(b)
}

type streamPackets struct {
	net.PacketConn
	s *collector
	mu sync.Mutex
}

func Stream(conn net.Conn, open func(net.Conn)(net.PacketConn,error)) (net.PacketConn,error) {
	s:=&collector{Conn:conn}
	pc,err:=open(s)
	if err!=nil { conn.Close();return nil,err }
	return &streamPackets{PacketConn:pc,s:s},nil
}

func (p *streamPackets) WriteTo(data []byte, addr net.Addr)(int,error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.PacketConn.WriteTo(data,addr)
}

func address(dst M.Socksaddr) net.Addr {
	if dst.IsIP() { return dst.UDPAddr() }
	return dst
}

func (p *streamPackets) ReadPacket(b *buf.Buffer) (M.Socksaddr,error) {
	n,from,err:=p.ReadFrom(b.FreeBytes())
	if err!=nil {return M.Socksaddr{},err}
	b.Extend(n)
	return M.SocksaddrFromNet(from).Unwrap(),nil
}
func (p *streamPackets) WritePacket(b *buf.Buffer,dst M.Socksaddr)error{
	defer b.Release()
	n,err:=p.WriteTo(b.Bytes(),address(dst))
	if err==nil && n!=b.Len(){return io.ErrShortWrite}
	return err
}

func (p *streamPackets) R1WriteBatch(data [][]byte, dst M.Socksaddr) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	addr:=address(dst)
	if len(data)>1 {
		p.s.queued=buf.NewSize(32768)
		defer func(){ p.s.queued.Release(); p.s.queued=nil }()
	}
	for _,b:=range data {
		n,err:=p.PacketConn.WriteTo(b,addr)
		if err!=nil{return err}
		if n!=len(b){return io.ErrShortWrite}
	}
	if p.s.queued!=nil { return p.s.flush() }
	return nil
}

// Trojan's dialer promises a net.Conn to callers of DialContext.
type bound struct {
	*streamPackets
	peer net.Addr
}
func (p *bound) Read(b []byte)(int,error){n,_,err:=p.ReadFrom(b);return n,err}
func (p *bound) Write(b []byte)(int,error){return p.WriteTo(b,p.peer)}
func (p *bound) RemoteAddr() net.Addr{return p.peer}

func Bound(conn net.Conn, dst M.Socksaddr, open func(net.Conn) net.PacketConn) net.Conn {
	s:=&collector{Conn:conn}
	return &bound{streamPackets:&streamPackets{PacketConn:open(s),s:s},peer:address(dst)}
}
