package udp

import (
	"errors"
	"sync"
	"sync/atomic"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

var R1GSOGroups, R1GROGroups atomic.Uint64
var R1MMSGGroups, R1MMSGPackets atomic.Uint64
var errSkipR1 = errors.New("discard incomplete UDP aggregate")

// The UDP payload must fit in an IPv4 packet including IP and UDP headers.
// Ordinary streams retain the upstream buffer size.
var r1SendPool = getPacketBufferPool(65507)
func R1SendBuffer(datagrams bool) *PacketBuffer {
	if datagrams { return r1SendPool.Get() }
	return GetLargePacketBuffer()
}

// The first iovec is a normal receive buffer, including when GRO produces
// just one datagram. Each subsequent segment can be owned by a different
// connection. Only their storage is shared. Each view retains its own
// non-concurrent refCount for QUIC coalescing, with a separate atomic count
// for the lifetime of the block across connections.
type r1GROBlock struct {
	data [65535]byte
	views [64]PacketBuffer
	left atomic.Int32
}
var r1Blocks = sync.Pool{New:func()any{return new(r1GROBlock)}}

func (b *r1GROBlock) release() {
	if b.left.Add(-1) == 0 { r1Blocks.Put(b) }
}

type groInput struct {
	spill [batchSize]*r1GROBlock
	pending Packet
	step int
	shared *r1GROBlock
	index int
	expand bool
}

// Decoders that may expand a segment need independent writable capacity.
func (c *oobConn) R1RequireExpansion() {
	if c.r1 != nil { c.r1.expand = true }
}

func (c *oobConn) r1Refill(i int) {
	b := r1Blocks.Get().(*r1GROBlock)
	c.r1.spill[i] = b
	c.messages[i].Buffers[1] = b.data[c.maxReceivePacketSize:]
}

func (c *oobConn) enableR1GRO() {
	if c.maxReceivePacketSize<=0 || c.maxReceivePacketSize>=65535 { return }
	ok:=false
	err:=c.sysConn.Control(func(fd uintptr){
		ok=unix.SetsockoptInt(int(fd),unix.IPPROTO_UDP,unix.UDP_GRO,1)==nil
	})
	if err!=nil || !ok {return}
	c.r1 = new(groInput)
	for i:=range c.messages {
		c.messages[i].Buffers=make([][]byte,2)
		c.r1Refill(i)
	}
}

func (g *groInput) take(c *oobConn) Packet {
	p := g.pending
	n := min(g.step,len(p.Data))
	if g.shared != nil {
		p.Buffer = &g.shared.views[g.index]
		g.index++
		*p.Buffer = PacketBuffer{Data:p.Data[:n:n],refCount:1,r1Owner:g.shared}
	} else {
		// Expanding decoders and exceptionally long aggregates.
		p.Buffer = c.bufferPool.Get()
		p.Buffer.Data = append(p.Buffer.Data[:0],p.Data[:n]...)
	}
	p.Data = p.Buffer.Data
	g.pending.Data = g.pending.Data[n:]
	if len(g.pending.Data)==0 {
		g.pending = Packet{}
		g.step, g.index, g.shared = 0, 0, nil
	}
	return p
}

func (c *oobConn) ReadPacket()(Packet,error) {
	if g:=c.r1; g!=nil && g.step>0 { return g.take(c),nil }
	for {
		p,err:=c.r1ReadOne()
		if err!=errSkipR1 { return p,err }
	}
}

func (c *oobConn) r1Split(p Packet,msg ipv4.Message,step int)(Packet,error) {
	if msg.Flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC)!=0 || msg.N>65535 ||
		step<0 || step>c.maxReceivePacketSize || (step==0 && msg.N>c.maxReceivePacketSize) {
		p.Buffer.Release()
		return Packet{},errSkipR1
	}
	if step==0 || msg.N<=step {return p,nil}
	g:=c.r1
	i:=int(c.readPos)-1
	block:=g.spill[i]
	// Only the bytes straddling the iovec boundary need moving. A reader
	// can immediately reuse the entire capacity of the first packet.
	copy(block.data[step:],p.Data[step:])
	g.pending=p
	g.pending.Buffer=nil
	g.pending.Data=block.data[step:msg.N:msg.N]
	g.step=step
	tails:=(msg.N-1)/step
	if !g.expand && tails<=len(block.views) {
		block.left.Store(int32(tails))
		g.shared=block
		c.r1Refill(i)
	}
	p.Data=p.Data[:step:c.maxReceivePacketSize]
	R1GROGroups.Add(1)
	return p,nil
}

// Pull only the tail of the current aggregate. Never read or wait for
// another message, including when a group exceeds the caller's scratch.
func (c *oobConn) R1DrainGRO(dst []Packet) int {
	g:=c.r1
	n:=0
	for g!=nil && g.step!=0 && n<len(dst) {
		dst[n]=g.take(c)
		n++
	}
	return n
}
