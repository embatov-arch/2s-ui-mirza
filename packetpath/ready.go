package quic

import (
	"errors"
	"net"
	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/udp"
)

// The pacer has already approved these packets. Prefixes packed by the
// normal full-MTU path stay intact. For short packets only, reuse the first
// large buffer if we can combine adjacent equal-length UDP payloads.
func (h *sendQueue) writeR1Ready(e queueEntry) error {
	remaining:=len(h.queue) // Run is the sole consumer. Never wait for new work.
	for {
		step:=len(e.buf.Data)
		var next queueEntry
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
		if remaining>0 && step>0 && step<int(e.gsoSize) && h.conn.capabilities().GSO {
			for remaining>0 {
				remaining--
				next=<-h.queue
				if next.ecn!=e.ecn || next.gsoSize!=e.gsoSize || len(next.buf.Data)!=step ||
					len(e.buf.Data)+step>cap(e.buf.Data) {break}
				e.buf.Data=append(e.buf.Data,next.buf.Data...)
				next.buf.Release()
				next=queueEntry{}
			}
			if len(e.buf.Data)>step {e.gsoSize=uint16(step)}
		}
		err:=h.writeR1One(e)
		e.buf.Release()
		if next.buf==nil {return err}
		if err!=nil {next.buf.Release();return err}
		e=next
	}
}

// A size error can be specific to the current path or aggregate. Keep the
// socket eligible for the next group. Other GSO failures disable it, even
// for packets already queued before the capability flag changed.
func (c *sconn) writeR1Segments(p []byte, ai *remoteAddrInfo, step int, ecn protocol.ECN) error {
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
