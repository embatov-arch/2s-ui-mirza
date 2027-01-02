package quic

import (
	"bytes"
	"sync/atomic"

	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/udp"
	"github.com/sagernet/quic-go/internal/wire"
)

type r1ReadyReader interface {
	R1DrainReady([]udp.Packet) int
}

// Only the in-place one-to-one decoder opts in. Interceptors and codecs
// with reassembly retain their original ordering relative to dispatch.
func (c *codecConn) R1DrainReady(dst []udp.Packet) int {
	if c.interceptor!=nil { return 0 }
	if _,ok:=c.codec.(interface{ R1InPlaceDecode() }); !ok || !c.codec.OneToOne() { return 0 }
	reader,ok:=c.Conn.(r1ReadyReader)
	if !ok {return 0}
	n:=reader.R1DrainReady(dst)
	kept:=0
	for _,p:=range dst[:n] {
		if decoded,ok:=c.r1Decode(p); ok {
			dst[kept]=decoded
			kept++
		}
	}
	clear(dst[kept:n])
	return kept
}

func r1Incoming(p udp.Packet) receivedPacket {
	return receivedPacket{buffer:p.Buffer,remoteAddr:p.RemoteAddr,rcvTime:p.RcvTime,
		data:p.Data,ecn:p.ECN,info:p.Info}
}

// A socket batch may contain multiple flows and connections. Validate every
// short header before sharing a lookup. Keep handshake, unknown ID, non-QUIC
// and stateless reset handling in the regular transport dispatcher.
func r1ShortRun(group []udp.Packet, cidLen int) int {
	first:=group[0].Data
	if len(first)<=cidLen || wire.IsLongHeaderPacket(first[0]) || !wire.IsPotentialQUICPacket(first[0]) {return 0}
	id:=first[1:1+cidLen]
	for i:=1; i<len(group); i++ {
		b:=group[i].Data
		if len(b)<=cidLen || wire.IsLongHeaderPacket(b[0]) || !wire.IsPotentialQUICPacket(b[0]) ||
			!bytes.Equal(b[1:1+cidLen],id) {return i}
	}
	return len(group)
}

type r1GroupHandler interface { r1QueueGroup([]udp.Packet) }

func (t *Transport) r1DispatchReady(group []udp.Packet) {
	for len(group)>0 {
		n:=r1ShortRun(group,t.connIDLen)
		if n>1 {
			id,err:=wire.ParseConnectionID(group[0].Data,t.connIDLen)
			if err==nil {
				handler,_:=(*packetHandlerMap)(t).Get(id)
				if h,ok:=handler.(r1GroupHandler); ok {
					h.r1QueueGroup(group[:n])
					group=group[n:]
					continue
				}
			}
		}
		// In the fallback, every packet still goes through handlePacket.
		n=max(1,n)
		for _,p:=range group[:n] { t.handlePacket(r1Incoming(p)) }
		group=group[n:]
	}
}

var r1IngressDrops atomic.Uint64
func R1IngressDrops() uint64 {return r1IngressDrops.Load()}

// Snapshot the active path and admit an ordered prefix under one lock.
// No parsing, logging, buffer recycling or channel operations under q.mx.
func (r *pathReceiver) r1QueueGroup(group []udp.Packet) {
	q:=&r.receivedPackets
	q.mx.Lock()
	notify:=q.nqEmptyLocked()
	n:=0
	for _,p:=range group {
		if !q.r1PushLocked(r1Incoming(p),r) {break}
		n++
	}
	q.mx.Unlock()
	if n>0 && notify {
		select { case r.notifyReceivedPacket<-struct{}{}: default: }
	}
	for _,p:=range group[n:] { r.r1DropIncoming(r1Incoming(p)) }
}

// The connection loop alone switches paths. Keep each packet's path ID
// and drain the side queue first, as in a single Pop.
type r1Input struct {
	packet receivedPacket
	path pathID
}

func (q *receivedPacketQueue) r1Take(dst []r1Input) int {
    if len(dst)==0 {return 0}
	q.mx.Lock()
    if d:=q.nqSocket;d!=nil && q.nqEmptyLocked() {
        active:=q.active
        q.mx.Unlock()
        return d.take(q,active,dst)
    }
	n:=0
	// Preserve side-path priority, then the direct prefix, then any
	// packets that arrived after it. Only this loop switches paths.
	for n<len(dst) && !q.side.Empty() {
		p,path,_:=q.r1PopLocked()
		dst[n]=r1Input{packet:p,path:path}
		n++
	}
	start:=n
	part:=q.nqGRO.Prefix(len(dst)-n)
	n+=part.Len()
	for n<len(dst) {
		p,path,ok:=q.r1PopLocked()
		if !ok {break}
		dst[n]=r1Input{packet:p,path:path}
		n++
	}
	q.mx.Unlock()
	for i:=start;part.Len()>0;i++ {
		dst[i]=r1Input{packet:r1Incoming(part.Pop()),path:activePathID}
	}
	return n
}

func r1DiscardInputs(rest []r1Input) {
	for _,item:=range rest {
		item.packet.buffer.Decrement()
		item.packet.buffer.MaybeRelease()
	}
}

// A listener can serve many connections. Only transfer an entire raw GRO
// message if every short header selects the same connection. Never read a
// shared socket from two goroutines, or bypass a codec or interceptor.
type nqGROReader interface {
	NQPeekGRO() ([]byte,int)
	NQTakeGRO(udp.Packet) udp.NQGRO
}

func nqSameConnection(first,tail []byte,step,cidLen int) bool {
	if step<=cidLen || len(first)!=step || len(tail)==0 ||
		wire.IsLongHeaderPacket(first[0]) || !wire.IsPotentialQUICPacket(first[0]) {return false}
	id:=first[1:1+cidLen]
	for len(tail)>0 {
		n:=min(step,len(tail))
		if n<=cidLen || wire.IsLongHeaderPacket(tail[0]) || !wire.IsPotentialQUICPacket(tail[0]) ||
			!bytes.Equal(tail[1:1+cidLen],id) {return false}
		tail=tail[n:]
	}
	return true
}

var nqGROPackets atomic.Uint64
func NQGROPackets() uint64 {return nqGROPackets.Load()}

// Both wrappedConn and a migrated path embed or implement pathReceiver.
func (r *pathReceiver) nqReceiver() *pathReceiver {return r}

func (t *Transport) nqDispatchGRO(reader nqGROReader,p udp.Packet) bool {
	tail,step:=reader.NQPeekGRO()
	if step==0 || !nqSameConnection(p.Data,tail,step,t.connIDLen) {return false}
	id,err:=wire.ParseConnectionID(p.Data,t.connIDLen)
	if err!=nil {return false}
	handler,_:=(*packetHandlerMap)(t).Get(id)
	owner,ok:=handler.(interface{nqReceiver() *pathReceiver})
	if !ok {return false}
	r:=owner.nqReceiver()
	if r.config==nil || !r.config.EnableDatagrams {return false}
	q:=&r.receivedPackets
	n:=1+(len(tail)+step-1)/step
	q.mx.Lock()
	if q.active!=r || !q.nqEmptyLocked() || n>protocol.MaxConnUnprocessedPackets {
		q.mx.Unlock()
		return false
	}
	q.nqGRO=reader.NQTakeGRO(p)
	q.mx.Unlock()
	nqGROPackets.Add(uint64(n))
	select {case r.notifyReceivedPacket<-struct{}{}:default:}
	return true
}

func (q *receivedPacketQueue) nqEmptyLocked() bool {
	return q.nqGRO.Len()==0 && q.main.Empty() && q.side.Empty()
}
