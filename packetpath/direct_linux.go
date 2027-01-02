//go:build linux

package udp

import (
	"net"
    "errors"
    "golang.org/x/net/ipv4"
    "golang.org/x/sys/unix"

	"github.com/sagernet/quic-go/internal/protocol"
)

// Use the same address, GSO and ECN control message construction as the
// regular writer. RawConn.Control pins the fd; MSG_DONTWAIT never waits for
// a shared socket. UDP sends are atomic. Return false only for an unaccepted
// group, which the caller then gives to the normal writable-socket path.
func (c *oobConn) R1TryWritePacket(b []byte,addr net.Addr,oob []byte,step uint16,ecn protocol.ECN) bool {
	if c.r1==nil || c.segmentWriter!=nil || !c.Capabilities().GSO ||
		len(b)<=int(step) { return false }
	n,_:=c.r1WritePacket(b,addr,oob,step,ecn,true)
	return n>0
}

func (c *oobConn) NQCanPoll() bool {
    _,native:=c.batchConn.(*ipv4.PacketConn)
    return native && c.r1!=nil && !c.r1.expand && c.r1ReadErr==nil
}

func (c *oobConn) NQBuffered() bool {
    return c.NQCanPoll() && (c.r1.step>0 ||
        (int(c.readPos)<len(c.messages) && c.messages[c.readPos].N>0))
}

// A single socket message, even a small GRO group, can be passed
// directly through the ordinary dispatcher. Lend the socket only if
// a second message or a full receive vector is already in memory.
func (c *oobConn) NQBurst(width int) bool {
    if !c.NQCanPoll() {return false}
    if int(c.readPos)<len(c.messages) && c.messages[c.readPos].N>0 {return true}
    g:=c.r1
    return g.step>0 && width>1 && len(g.pending.Data)>(width-2)*g.step
}

func (c *oobConn) NQReadReady() (Packet,bool) {
    if !c.NQCanPoll() {return Packet{},false}
    if c.r1.step>0 {return c.r1.take(c),true}
    p,err:=c.r1ReadOne(true)
    if err!=nil {
        // The listener must see permanent socket and ancillary-data
        // errors in order. Never turn EAGAIN into a transport error.
        if err!=errSkipR1 && !errors.Is(err,unix.EAGAIN) && !errors.Is(err,unix.EINTR) {
            c.r1ReadErr=err
        }
        return Packet{},false
    }
    return p,p.Buffer!=nil
}
