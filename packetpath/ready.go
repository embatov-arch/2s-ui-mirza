package quic

import (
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
