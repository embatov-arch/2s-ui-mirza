package quic

import (
	"bytes"
	"net"
	"testing"

	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/udp"
)

type r1TestCodec struct{ PacketCodec }
func (r1TestCodec) R1ShortOverhead()int{return 1}
func (r1TestCodec) Encode(b []byte, write func([]byte)error)error{
	return write(append([]byte{0xff},b...))
}

type r1Wire struct {
	udp.Conn
	n int
	b []byte
	stride uint16
}
func (w *r1Wire) WritePacket(b []byte,_ net.Addr,_ []byte,sz uint16,_ protocol.ECN)(int,error){
	w.n++
	w.b=bytes.Clone(b)
	w.stride=sz
	return len(b),nil
}

func TestR1CodecBoundary(t *testing.T) {
	w:=new(r1Wire)
	c:=codecConn{Conn:w,codec:r1TestCodec{}}
	data:=[]byte{1,2,3,4,5}
	n,err:=c.writeR1Group(data,nil,nil,2,protocol.ECNUnsupported)
	if err!=nil || n!=5 || w.n!=1 || w.stride!=3 || !bytes.Equal(w.b,[]byte{255,1,2,255,3,4,255,5}) { t.Fatal(w,err) }
	data[2]=0x80
	if _,err:=c.writeR1Group(data,nil,nil,2,protocol.ECNUnsupported);err==nil || w.n!=1 { t.Fatal("partial emission before fallback") }
}
