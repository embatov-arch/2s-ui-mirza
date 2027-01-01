//go:build linux

package udp

import (
	"net"

	"github.com/sagernet/quic-go/internal/protocol"
)

// Use the same address, GSO and ECN control message construction as the
// regular writer. RawConn.Control pins the fd; MSG_DONTWAIT never waits for
// a shared socket. UDP sends are atomic. Return false only for an unaccepted
// group, which the caller then gives to the normal writable-socket path.
func (c *oobConn) R1TryWritePacket(b []byte,addr net.Addr,oob []byte,step uint16,ecn protocol.ECN) bool {
	if c.r1==nil || c.segmentWriter!=nil || !c.Capabilities().GSO ||
		step==0 || len(b)<=int(step) { return false }
	n,_:=c.r1WritePacket(b,addr,oob,step,ecn,true)
	return n>0
}
