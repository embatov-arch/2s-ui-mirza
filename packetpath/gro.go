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

// Materialize independent views from the reserved GRO block, advancing
// the shared cursor once per vector. Never read more from the socket here.
func (g *groInput) drainShared(dst []Packet) int {
    block,step,p:=g.shared,g.step,g.pending
    data:=p.Data
    n:=min(len(dst),(len(data)+step-1)/step)
    views:=block.views[g.index:g.index+n]
    for i:=range n {
        off:=i*step
        end:=min(len(data),off+step)
        p.Data=data[off:end:end]
        p.Buffer=&views[i]
        *p.Buffer=PacketBuffer{Data:p.Data,refCount:1,r1Owner:block}
        dst[i]=p
    }
    if n*step>=len(data) {
        g.pending=Packet{}
        g.step,g.index,g.shared=0,0,nil
    } else {
        g.index+=n
        g.pending.Data=data[n*step:]
    }
    return n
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
	if err := c.r1ReadErr; err != nil {
		c.r1ReadErr = nil
		return Packet{}, err
	}
	if g:=c.r1; g!=nil && g.step>0 { return g.take(c),nil }
	for {
		p,err:=c.r1ReadOne(false)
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

// Both ReadPacket and R1DrainReady consume the slot before decoding control
// records. Return the slot here, even when the error is reported later.
func r1RejectControl(b *PacketBuffer, err error) (Packet, error) {
	b.Release()
	return Packet{}, err
}

// Consume one ReadBatch in wire order, finishing each GRO tail before
// advancing to the next message. Never refill here, even after a drop.
func (c *oobConn) R1DrainReady(dst []Packet) int {
	if c.r1ReadErr != nil { return 0 }
	if c.r1 == nil {
		// Native recvmmsg still works on kernels without UDP_GRO.
		// Leave custom batch readers on their original dispatch path.
		if _, ok := c.batchConn.(*ipv4.PacketConn); !ok { return 0 }
	}
	n := 0
	for n < len(dst) {
		if g := c.r1; g != nil && g.step != 0 {
            if g.shared!=nil {
                n+=g.drainShared(dst[n:])
            } else {
                dst[n]=g.take(c)
                n++
            }
			continue
		}
		pos := int(c.readPos)
		// Keep zero-length datagrams and the platform EOF check in ReadPacket.
		if pos >= len(c.messages) || c.messages[pos].N == 0 { break }
		p, err := c.r1ReadBuffered()
		if err == errSkipR1 { continue }
		if err != nil {
			// A control-message error follows the valid prefix. Report it
			// exactly once through the listener's ordinary error handling.
			c.r1ReadErr = err
			break
		}
		dst[n] = p
		n++
	}
	return n
}

// Require the same backing storage and end capacity. Independent codec
// scratch continues through the copying parser.
func(b *PacketBuffer) R1Contains(data []byte)bool{
 if b==nil||len(data)==0{return false}
 raw:=b.Data[:cap(b.Data)]
 off:=len(raw)-cap(data)
 return off>=0 && &raw[off]==&data[0]
}

// Only the connection loop retains, while readers can release concurrently.
// The first handoff reserves one pin for putBack and one for the reader.
func(b *PacketBuffer) R1Retain(){
 if b.r1Pins.Load()==0{b.r1Pins.Store(2)}else{b.r1Pins.Add(1)}
}
func(b *PacketBuffer) R1Release(){
 n:=b.r1Pins.Add(-1)
 if n<0{panic("datagram released twice")}
 if n==0{b.r1Recycle()}
}

// NQGRO is a range of segments of one received UDP message. The socket
// reader already owns a separate buffer for segment zero. Subsequent
// segments have one reservation each on the spill block, made by r1Split.
// After handoff only the connection materializes individual PacketBuffers.
type NQGRO struct {
	first Packet
	block *r1GROBlock
	tail []byte
	step, next, end int
}

// Peek is valid until the reader advances. Only native, non-expanding GRO
// messages can move to a connection without running a codec per segment.
func (c *oobConn) NQPeekGRO() ([]byte,int) {
	g:=c.r1
	if g==nil || g.shared==nil || g.index!=0 || g.step<=0 {return nil,0}
	return g.pending.Data,g.step
}

// Called once, by the listener, only after admission to the active path.
func (c *oobConn) NQTakeGRO(first Packet) NQGRO {
	g:=c.r1
	b:=NQGRO{first:first,block:g.shared,tail:g.pending.Data,step:g.step,
		end:1+(len(g.pending.Data)+g.step-1)/g.step}
	g.pending=Packet{}
	g.step,g.index,g.shared=0,0,nil
	return b
}

func (b *NQGRO) Len() int {return b.end-b.next}

// Split the ownership range under the receive lock. The detached views are
// disjoint and can be created outside the lock, within the normal ACK budget.
func (b *NQGRO) Prefix(limit int) NQGRO {
	if limit<=0 || b.Len()==0 {return NQGRO{}}
	part:=*b
	part.end=min(b.end,b.next+limit)
	b.next=part.end
	b.first.Buffer=nil
	b.first.Data=nil
	if b.next==b.end {*b=NQGRO{}}
	return part
}

func (b *NQGRO) Pop() Packet {
	i:=b.next
	b.next++
	p:=b.first
	if i>0 {
		off:=(i-1)*b.step
		end:=min(off+b.step,len(b.tail))
		p.Data=b.tail[off:end:end]
		p.Buffer=&b.block.views[i-1]
		*p.Buffer=PacketBuffer{Data:p.Data,refCount:1,r1Owner:b.block}
	}
	if b.next==b.end {*b=NQGRO{}}
	return p
}
