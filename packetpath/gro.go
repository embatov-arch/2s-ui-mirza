package udp

import (
	"errors"
	"sync/atomic"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

var R1GSOGroups, R1GROGroups atomic.Uint64
var R1MMSGGroups, R1MMSGPackets atomic.Uint64
var errSkipR1 = errors.New("discard incomplete UDP aggregate")

// A packet returned to QUIC can outlive the next ReadPacket call. The first
// segment already lives in a normal packet buffer. Keep the remaining bytes
// in the second iovec until each can be handed off independently.
type groInput struct {
	spill [batchSize][]byte
	pending Packet
	step int
}

func (c *oobConn) enableR1GRO() {
	if c.maxReceivePacketSize<=0 || c.maxReceivePacketSize>=65535 { return }
	ok:=false
	err:=c.sysConn.Control(func(fd uintptr){
		ok=unix.SetsockoptInt(int(fd),unix.IPPROTO_UDP,unix.UDP_GRO,1)==nil
	})
	if err!=nil || !ok {return}
	g:=new(groInput)
	for i:=range c.messages {
		g.spill[i]=make([]byte,65535)
		c.messages[i].Buffers=[][]byte{nil,g.spill[i][c.maxReceivePacketSize:]}
	}
	c.r1=g
}

// Only the standard x/net scatter reader is installed by the GRO setup.
// Caller-supplied batch readers keep their own socket and framing policy.
func (c *oobConn) ReadPacket()(Packet,error) {
	if g:=c.r1;g!=nil && g.step>0 {
		p:=g.pending
		n:=min(g.step,len(p.Data))
		p.Buffer=c.bufferPool.Get()
		p.Buffer.Data=append(p.Buffer.Data[:0],p.Data[:n]...)
		p.Data=p.Buffer.Data
		g.pending.Data=g.pending.Data[n:]
		if len(g.pending.Data)==0 {g.pending=Packet{};g.step=0}
		return p,nil
	}
	for {
		p,err:=c.r1ReadOne()
		if err!=errSkipR1 { return p,err }
	}
}

func (c *oobConn) r1Split(p Packet,msg ipv4.Message,step int)(Packet,error) {
	if msg.Flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC)!=0 || msg.N>65535 {
		p.Buffer.Release()
		return Packet{},errSkipR1
	}
	if step<0 || step>c.maxReceivePacketSize {p.Buffer.Release();return Packet{},errSkipR1}
	if step==0 && msg.N>c.maxReceivePacketSize {p.Buffer.Release();return Packet{},errSkipR1}
	if step==0 || msg.N<=step {return p,nil}
	g:=c.r1
	tmp:=g.spill[int(c.readPos)-1]
	copy(tmp[step:],p.Data[step:])
	g.pending=p
	g.pending.Buffer=nil
	g.pending.Data=tmp[step:msg.N:msg.N]
	g.step=step
	// The remaining segments now live in spill. A decoder such as Gecko
	// can expand the first segment in its own packet buffer during reassembly.
	p.Data=p.Data[:step:c.maxReceivePacketSize]
	R1GROGroups.Add(1)
	return p,nil
}
