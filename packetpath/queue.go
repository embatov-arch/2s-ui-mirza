package quic

import (
	"context"
	"errors"
	"sync/atomic"

	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/wire"
)

// Match SendDatagram's peer and current path limits, including the frame length.
func (c *Conn) R1DatagramLimit() int {
	size := c.peerMaxDatagramFrameSize(c.peerParams.Load())
	if size <= 1 { return 0 }
	f := wire.DatagramFrame{DataLenPresent:true}
	return int(min(f.MaxDataLen(size,c.version), protocol.ByteCount(c.maxPayloadSizeEstimate.Load())))
}

// A positive result is a smaller limit observed before the first enqueue.
// Errors may follow an accepted prefix and are never a signal to retry.
func (c *Conn) R1QueueDatagrams(ctx context.Context, data [][]byte) (int,error) {
	return c.datagramQueue.addR1(ctx,data,c.R1DatagramLimit)
}

func (h *datagramQueue) addR1(ctx context.Context, data [][]byte, currentLimit func()int) (int,error) {
	largest:=0
	if len(data)==0 {return 0,nil}
	if err:=ctx.Err();err!=nil{return 0,err}
	// Allocate descriptors outside the queue lock. The queue retains the
	// pointers, never the temporary slice of native views.
	waited:=false
	frames:=make([]wire.DatagramFrame,len(data))
	for i,b:=range data {
		largest=max(largest,len(b))
		frames[i]=wire.DatagramFrame{DataLenPresent:true,Data:b}
	}
	for len(data)>0 {
		if err:=ctx.Err();err!=nil {return 0,err}
		h.sendMx.Lock()
		select {
		case <-h.closed:
			h.sendMx.Unlock()
			return 0,h.closeErr
		default:
		}
		n:=min(len(data),maxDatagramSendQueueLen-int(h.sendQueue.Len()))
		if n>0 {
			// A full queue may have delayed us. Check the current MTU at
			// admission, before making any fragment visible to the sender.
			if currentLimit!=nil {
				limit:=currentLimit()
				if limit<=0 {h.sendMx.Unlock();return 0,errors.New("datagram support disabled")}
				if largest>limit {h.sendMx.Unlock();return limit,nil}
				currentLimit=nil
			}
			for i:=0;i<n;i++ {h.sendQueue.PushBack(&frames[i])}
			frames=frames[n:]
			// A coalesced Pop notification can wake just one of several
			// sessions. Pass on spare capacity after a short submission.
			if waited && h.sendQueue.Len()<maxDatagramSendQueueLen {
				select {case h.sent<-struct{}{}: default:}
			}
			h.sendMx.Unlock()
			h.hasData()
			data=data[n:]
			continue
		}
		// Pop holds sendMx when it signals. Clear stale signals only while full.
		select { case <-h.sent: default: }
		h.sendMx.Unlock()
		select {
		case <-ctx.Done(): return 0,ctx.Err()
		case <-h.closed: return 0,h.closeErr
		case <-h.sent: waited=true
		}
	}
	return 0,nil
}

// As in Linux UDP __skb_recv_udp (net/ipv4/udp.c), move the whole
// ready queue to the sole reader. No payload copy, timer or fill target.
// Recycle the descriptor slice after processing, as in NATS ipQueue
// (nats-io/nats-server, server/ipqueue.go, pop/recycle). With one reader
// the previous vector is available directly without a shared pool.
func (c *Conn) R1ReceiveDatagrams(ctx context.Context, reuse [][]byte) ([][]byte,error) {
	if !c.config.EnableDatagrams {return nil,errors.New("datagram support disabled")}
	return c.datagramQueue.receiveR1(ctx,reuse)
}

func (h *datagramQueue) receiveR1(ctx context.Context, reuse [][]byte) ([][]byte,error) {
	clear(reuse)
	for {
		if err:=context.Cause(ctx);err!=nil {return nil,err}
		h.rcvMx.Lock()
		if len(h.rcvQueue)>0 {
			ready:=h.rcvQueue
			h.rcvQueue=reuse[:0]
			h.rcvMx.Unlock()
			return ready,nil
		}
		h.rcvMx.Unlock()
		select {
		case <-h.rcvd:
		case <-h.closed: return nil,h.closeErr
		case <-ctx.Done(): return nil,context.Cause(ctx)
		}
	}
}

// Count drops at the shared QUIC queue separately from full UDP sessions.
var r1QueueDrops atomic.Uint64
func R1QueueDrops()uint64 {return r1QueueDrops.Load()}
