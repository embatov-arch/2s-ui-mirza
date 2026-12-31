package zeptun

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"unsafe"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
)

type r1RecordingPeer struct {
	net.PacketConn
	out [][]byte
	calls int
	fail bool
}

func (c *r1RecordingPeer) WriteTo(p []byte,_ net.Addr)(int,error) {
	c.out=append(c.out,bytes.Clone(p))
	return len(p),nil
}

func (c *r1RecordingPeer) R1WriteBatch(v [][]byte, dst M.Socksaddr) error {
	c.calls++
	for _,p:=range v {
		if cap(p)!=len(p){return errors.New("adjacent segment exposed")}
		c.WriteTo(p,dst)
		if c.fail {return io.ErrClosedPipe}
	}
	return nil
}

func TestR1SniffAndLoan(t *testing.T) {
	dst:=M.ParseSocksaddr("192.0.2.42:53")
	p:=&packets{&link{x:new(exchange),dst:dst}}
	c:=new(r1RecordingPeer)
	cache:=bufio.NewCachedPacketConn(bufio.NewCachedPacketConn(p,buf.As([]byte("second")),dst),buf.As([]byte("first")),dst)
	for i:=0;i<2;i++ {
		if err:=replaySniffed(cache,c);err!=nil {t.Fatal(err)}
	}
	if len(c.out)!=2 || string(c.out[0])!="first" || string(c.out[1])!="second" {t.Fatal(c.out)}
	b:=make([]byte,2*burst+1)
	for i:=range b { b[i]=byte(i) }
	v:=[]span{{data:unsafe.Pointer(&b[0]),size:uint32(len(b)),segment:2},{}}
	w:=newProtocolSender(c)
	if err:=w.write(p,v);err!=nil {t.Fatal(err)}
	if c.calls!=2 || len(c.out)!=burst+4 || len(c.out[burst+2])!=1 || len(c.out[burst+3])!=0 || !bytes.Equal(bytes.Join(c.out[2:],nil),b) {t.Fatalf("calls=%d count=%d",c.calls,len(c.out))}
	c.fail=true
	if !errors.Is(w.write(p,v),io.ErrClosedPipe) || c.calls!=3 || len(c.out)!=burst+5 {t.Fatal("retried a failed batch")}
	for _,b:=range w.views {if b!=nil{t.Fatal("retained native loan")}}
}
