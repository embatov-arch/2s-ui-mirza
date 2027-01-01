package quic

import (
	"errors"
	"net"
	"sync/atomic"
	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/udp"
)

// The first encrypted datagram sets the GSO stride. A shorter last
// datagram is legal. A larger one needs a separate write, but can still
// travel in the same queue entry without moving any ciphertext.
type r1Series struct {
	step, tail uint16
	count int
}

const r1MaxSegments = 64

func (s *r1Series) record(size protocol.ByteCount) bool {
	if size == 0 { return false } // errNothingToPack
	if s.count == 0 { s.step = uint16(size) }
	if size > protocol.ByteCount(s.step) {
		s.tail = uint16(size)
		return false
	}
	s.count++
	return size == protocol.ByteCount(s.step) && s.count < r1MaxSegments
}

// The native reference writes a completed aggregate before returning to its
// receive turn. The fast path is available only when the older async writer
// has committed every previous entry, and the complete group can be sent in
// one nonblocking socket operation. Retain the readiness worker for a busy
// socket, a separate tail, a codec, or a GSO failure.
var nqDirectWrites atomic.Uint64
var nqDirectSingles atomic.Uint64

func NQDirectWrites() uint64 { return nqDirectWrites.Load() }
func NQDirectSingles() uint64 {return nqDirectSingles.Load()}

type nqDirectWriter interface {
	nqTryWriteDirect([]byte,uint16,protocol.ECN) bool
}

type nqDirectSocket interface {
	R1TryWritePacket([]byte,net.Addr,[]byte,uint16,protocol.ECN) bool
}

func (c *sconn) nqTryWriteDirect(p []byte,step uint16,ecn protocol.ECN) bool {
	w,ok:=c.Conn.(nqDirectSocket)
	if !ok || !c.wroteFirstPacket || c.gotGSOError.Load() { return false }
	ai:=c.remoteAddrInfo.Load()
	if ai==nil { return false }
	return w.R1TryWritePacket(p,ai.addr,ai.oob,step,ecn)
}

func (h *sendQueue) nqTryDirect(e queueEntry) bool {
	if !e.nqDirect || e.r1Tail!=0 || h.r1Pending.Load()!=0 || len(e.buf.Data)==0 {return false}
	select {case <-h.runStopped: return false; default:}
	step:=e.gsoSize
	if len(e.buf.Data)<=int(step) {step=0}
	w,ok:=h.conn.(nqDirectWriter)
	if !ok || !w.nqTryWriteDirect(e.buf.Data,step,e.ecn) {return false}
	if step==0 {nqDirectSingles.Add(1)} else {nqDirectWrites.Add(1)}
	e.buf.Release()
	return true
}

func (h *sendQueue) writeR1Ready(e queueEntry) error {
	remaining := len(h.queue)
	initial:=remaining
	// A dequeued entry remains in flight while Write blocks. Count both
	// that entry and every extra entry drained by writeR1NonGSO.
	defer func(){h.r1Pending.Add(-int64(1+initial-remaining))}()
	for {
		if sender, ok := h.conn.(r1ReadyBatchSender); ok && e.gsoSize == 0 && remaining > 0 && sender.r1CanWriteReadyBatch() {
			next, err := h.writeR1NonGSO(e, &remaining, sender)
			if err != nil {
				if next.buf != nil { next.buf.Release() }
				return err
			}
			if next.buf == nil { return nil }
			e = next
			continue
		}
		err := h.writeR1One(e)
		e.buf.Release()
		return err
	}
}

func (h *sendQueue) writeR1One(e queueEntry) error {
	b := e.buf.Data
	end := len(b) - int(e.r1Tail)
	if err := h.writeR1Part(b[:end:end], e.gsoSize, e.ecn); err != nil { return err }
	if end < len(b) { return h.writeR1Part(b[end:], 0, e.ecn) }
	return nil
}

// A size error can be specific to the current path or aggregate. Keep the
// socket eligible for the next group. Other GSO failures disable it, even
// for packets already queued before the capability flag changed.
func (c *sconn) writeR1Segments(p []byte, ai *remoteAddrInfo, step int, ecn protocol.ECN) error {
	// Reuse the sealed GSO buffer and the original path snapshot. A codec
	// wrapper must keep its own per-packet encoding path.
	if w, ok := c.Conn.(r1SocketBatchWriter); ok && c.wroteFirstPacket && w.R1CanWriteBatch() {
		var parts [r1MaxSegments][]byte
		count := 0
		for i := 0; i < len(p) && count < len(parts); i += step {
			end := min(i+step, len(p))
			parts[count] = p[i:end:end]
			count++
		}
		batch := parts[:count]
		for len(batch) > 1 {
			n, err := w.R1WriteBatch(batch, ai.addr, ai.oob, ecn)
			if n < 0 || n > len(batch) { return errors.New("invalid UDP batch write count") }
			p = p[min(n*step, len(p)):]
			if n == 0 || err != nil { break }
			batch = batch[n:]
		}
	}
	// Scalar error handling applies only to the uncommitted suffix.
	var sizeErr error
	for len(p)>0 {
		n:=min(len(p),step)
		if err:=c.writePacket(p[:n],ai.addr,ai.oob,0,ecn);err!=nil {
			if !udp.IsSendMsgSizeErr(err) {return err}
			sizeErr=err
		}
		p=p[n:]
	}
	return sizeErr
}

// Only packets already approved by QUIC's pacer are considered. No waiting,
// no padding, and no payload concatenation. Keep marking and GSO boundaries.
type r1ReadyBatchSender interface {
	r1CanWriteReadyBatch() bool
	r1WriteReadyBatch([][]byte, protocol.ECN) int
}

type r1SocketBatchWriter interface {
	R1CanWriteBatch() bool
	R1WriteBatch([][]byte, net.Addr, []byte, protocol.ECN) (int,error)
}

func (c *sconn) r1CanWriteReadyBatch() bool {
	w,ok:=c.Conn.(r1SocketBatchWriter)
	return ok && c.wroteFirstPacket && w.R1CanWriteBatch()
}

func (c *sconn) r1WriteReadyBatch(payloads [][]byte, ecn protocol.ECN) int {
	w,ok:=c.Conn.(r1SocketBatchWriter)
	if !ok || !c.wroteFirstPacket {return 0}
	ai:=c.remoteAddrInfo.Load()
	if ai==nil {return 0}
	n,_:=w.R1WriteBatch(payloads,ai.addr,ai.oob,ecn)
	return n
}

func (h *sendQueue) writeR1NonGSO(e queueEntry, remaining *int, sender r1ReadyBatchSender) (queueEntry,error) {
	var entries [sendQueueCapacity+1]queueEntry
	var payloads [sendQueueCapacity+1][]byte
	entries[0],payloads[0]=e,e.buf.Data
	count:=1
	var next queueEntry
	for *remaining>0 && count<len(entries) {
		*remaining = *remaining-1
		next=<-h.queue
		if next.gsoSize!=0 || next.ecn!=e.ecn {break}
		entries[count],payloads[count]=next,next.buf.Data
		count++
		next=queueEntry{}
	}
	accepted:=0
	if count>1 {accepted=sender.r1WriteReadyBatch(payloads[:count],e.ecn)}
	if accepted<0 || accepted>count {
		for _,entry:=range entries[:count] {entry.buf.Release()}
		return next,errors.New("invalid UDP batch write count")
	}
	if accepted>0 {
		select {case h.available<-struct{}{}:default:}
	}
	// The socket reports an accepted prefix, even on a short write. Never
	// replay that prefix. Use the existing per-packet error path for the suffix.
	for i,entry:=range entries[:count] {
		var err error
		if i>=accepted {err=h.writeR1One(entry)}
		entry.buf.Release()
		if err!=nil {
			for _,rest:=range entries[i+1:count] {rest.buf.Release()}
			return next,err
		}
	}
	return next,nil
}
