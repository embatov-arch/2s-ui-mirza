package quic

import (
	"io"
	"net"
	"os"
	"sync"
	"syscall"

	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/udp"
)

func R1Offloads() (uint64,uint64) {
	return udp.R1GSOGroups.Load(),udp.R1GROGroups.Load()
}

func R1BatchWrites()(uint64,uint64) {return udp.R1MMSGGroups.Load(),udp.R1MMSGPackets.Load()}

// Opt-in for codecs with fixed expansion on QUIC short-header datagrams.
// Long-header and variable-chunk encodings always keep the scalar path.
type shortCodec interface { R1ShortOverhead() int }

var encodedPool=sync.Pool{New:func()any{return new([65507]byte)}}

func (c *codecConn) writeR1Group(b []byte, addr net.Addr, oob []byte, size uint16, ecn protocol.ECN)(int,error) {
	invalid:=os.NewSyscallError("sendmsg",syscall.EINVAL)
	codec,ok:=c.codec.(shortCodec)
	if !ok || size==0 {return 0,invalid}
	step:=int(size)
	extra:=codec.R1ShortOverhead()
	count:=(len(b)+step-1)/step
	if extra<0 || extra>65507-step || count>64 || len(b)+count*extra>65507 {return 0,invalid}
	// Prepare before any socket write. On rejection quic-go can safely retry
	// the original frames separately. Never retransmit a committed prefix.
	wire:=encodedPool.Get().(*[65507]byte)
	defer encodedPool.Put(wire)
	n:=0
	for i:=0;i<len(b);i+=step {
		part:=b[i:min(i+step,len(b))]
		if part[0]&0x80!=0 {return 0,invalid}
		before:=n
		err:=c.codec.Encode(part,func(d []byte)error{
			if n!=before || len(d)!=len(part)+extra {return invalid}
			n+=copy(wire[n:],d)
			return nil
		})
		if err!=nil{return 0,err}
		if n==before{return 0,invalid}
	}
	sent,err:=c.Conn.WritePacket(wire[:n],addr,oob,uint16(step+extra),ecn)
	if err!=nil{return 0,err}
	if sent!=n{return 0,io.ErrShortWrite}
	return len(b),nil
}
