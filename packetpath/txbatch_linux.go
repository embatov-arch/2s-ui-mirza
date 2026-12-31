//go:build linux

package udp

import (
	"errors"
	"net"
	"sync"

	"github.com/sagernet/quic-go/internal/protocol"
	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

// A group only contains ready datagrams; this is storage capacity, not a
// wait target. The current QUIC send queue provides at most nine entries.
const r1TXBatchCapacity = 64
type r1TXBatch struct {
	msgs [r1TXBatchCapacity]ipv4.Message
	vecs [r1TXBatchCapacity][1][]byte
	oob [128]byte
}
var r1TXBatches = sync.Pool{New:func()any{return new(r1TXBatch)}}

// Restrict the initial implementation to native IPv4 sockets. Do not bypass
// user-supplied batch readers or codec wrappers; use their existing I/O path.
func (c *oobConn) R1CanWriteBatch() bool {
	if !c.ipv4Socket || c.r1BatchDisabled.Load() {return false}
	if _,custom:=c.PacketConn.(batchConn);custom {return false}
	if cc,ok:=c.PacketConn.(*connectedCompatConn);ok {
		if _,custom:=cc.Conn.(batchConn);custom{return false}
	}
	_,ok:=c.batchConn.(*ipv4.PacketConn)
	return ok
}

func (c *oobConn) R1WriteBatch(payloads [][]byte, addr net.Addr, packetInfoOOB []byte, ecn protocol.ECN) (int,error) {
	if !c.R1CanWriteBatch() || len(payloads)<2 || len(payloads)>r1TXBatchCapacity || len(packetInfoOOB)>64 {
		return 0,errors.ErrUnsupported
	}
	var destination net.Addr
	if c.remoteAddr==nil {
		a,ok:=addr.(*net.UDPAddr)
		if !ok || !normalizedAddrPort(a).Addr().Is4() {return 0,errors.ErrUnsupported}
		destination=a
	} else if addr!=c.remoteAddr && normalizedAddrPort(addr)!=c.remoteAddrPort {
		return 0,errors.ErrUnsupported
	}
	if ecn!=protocol.ECNUnsupported && !c.cap.ECN {return 0,errors.ErrUnsupported}
	batch:=r1TXBatches.Get().(*r1TXBatch)
	defer r1TXBatches.Put(batch)
	control:=append(batch.oob[:0],packetInfoOOB...)
	if ecn!=protocol.ECNUnsupported {control=appendIPv4ECNMsg(control,ecn)}
	for i,p:=range payloads {
		batch.vecs[i][0]=p
		batch.msgs[i]=ipv4.Message{Buffers:batch.vecs[i][:],OOB:control,Addr:destination}
	}
	n,err:=c.batchConn.(*ipv4.PacketConn).WriteBatch(batch.msgs[:len(payloads)],0)
	// x/net v0.56.0 returns the raw -1 syscall result on failure.
	// Such an error commits no messages. Keep the scalar path available.
	if n<0 && err!=nil {n=0}
	if errors.Is(err,unix.ENOSYS) || errors.Is(err,unix.EOPNOTSUPP) || errors.Is(err,unix.EPERM) {
		c.r1BatchDisabled.Store(true)
	}

	// Linux returns the count of datagrams committed. Keep that count
	// independent of err; never replay a committed prefix.
	if n>=0 && n<=len(payloads) {
		if n>1 { R1MMSGGroups.Add(1); R1MMSGPackets.Add(uint64(n)) }
		if c.onWrite!=nil {
			for _,p:=range payloads[:n] {c.onWrite(len(p))}
		}
	}
	for i:=range payloads {batch.vecs[i][0]=nil;batch.msgs[i]=ipv4.Message{}}
	return n,err
}
