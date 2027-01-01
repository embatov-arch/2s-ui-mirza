package quic

import (
	"context"
	"errors"
	"math/bits"
	"sync"
	"sync/atomic"

	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/wire"
)

// A single QUIC drain can contain this many frames for the same session.
const R1ReceiveCapacity = maxDatagramRcvQueueLen

// Construct the descriptors directly in their final storage. Once submitted,
// neither the producer nor another batch can reuse the frames or their bytes.
type R1DatagramBatch struct {
	frames []wire.DatagramFrame
	largest int
	block *r1PayloadBlock
}

func NewR1DatagramBatch(n int) R1DatagramBatch {
	return R1DatagramBatch{frames:make([]wire.DatagramFrame, 0, n)}
}

// Allocate contiguous payload storage for one batch. Only the submitting
// producer fills this memory. It is not safe to retain it after submission.
// Ordinary Append calls using external memory never enter the block pool.
var r1BlockPools [7]sync.Pool // 1, 2, 4, ... 64 KiB

type r1PayloadBlock struct {
	data []byte
	frames []wire.DatagramFrame
	next *r1PayloadBlock
	pool *sync.Pool
}

func (b *R1DatagramBatch) R1Storage(n int) []byte {
	if len(b.frames)!=0 || b.block!=nil {panic("batch storage already in use")}
	if n<1024 || n>65536 {return make([]byte,n)}
	power:=bits.Len(uint(n-1))
	pool:=&r1BlockPools[power-10]
	block,_:=pool.Get().(*r1PayloadBlock)
	if block==nil {
		block=&r1PayloadBlock{data:make([]byte,1<<power),pool:pool}
	} else {
		clear(block.data[:n])
	}
	b.block=block
	return block.data[:n:n]
}

func (b *R1DatagramBatch) Append(data []byte) {
	b.largest = max(b.largest, len(data))
	b.frames = append(b.frames, wire.DatagramFrame{DataLenPresent:true, Data:data})
}

func (b R1DatagramBatch) Len() int { return len(b.frames) }
func (b R1DatagramBatch) Data(i int) []byte { return b.frames[i].Data }

// Match SendDatagram's peer and current path limits, including the frame length.
func (c *Conn) R1DatagramLimit() int {
	params := c.peerParams.Load()
	if params == nil { return 0 }
	size := c.peerMaxDatagramFrameSize(params)
	if size <= 1 { return 0 }
	f := wire.DatagramFrame{DataLenPresent:true}
	return int(min(f.MaxDataLen(size,c.version), protocol.ByteCount(c.maxPayloadSizeEstimate.Load())))
}

// A positive result is a smaller limit observed before the first enqueue.
// Errors may follow an accepted prefix and are never a signal to retry.
func (c *Conn) R1QueueDatagrams(ctx context.Context, batch R1DatagramBatch) (int,error) {
	return c.datagramQueue.addR1(ctx,batch,c.R1DatagramLimit)
}

// Writers reserve slots under sendMx. The connection loop is the only
// packer. It takes a snapshot of the published tail, then processes slots
// without locking. Freed slots stay charged to the queue until commit.
// The ring has the original capacity, even with a partially consumed burst.
type r1SendWindow struct {
	slots [maxDatagramSendQueueLen]*wire.DatagramFrame
	last [maxDatagramSendQueueLen]*r1PayloadBlock
	retired *r1PayloadBlock
	released, written uint64 // protected by sendMx
	next, end uint64         // connection loop only
	packing bool
}

func (h *datagramQueue) r1Space() int {
	return maxDatagramSendQueueLen-int(h.r1TX.written-h.r1TX.released)
}

func (h *datagramQueue) r1Store(f *wire.DatagramFrame) {
	q:=&h.r1TX
	q.slots[q.written%maxDatagramSendQueueLen]=f
	q.written++
}

func (h *datagramQueue) r1SignalWriter() {
	select { case h.sent<-struct{}{}: default: }
}

func (h *datagramQueue) Add(f *wire.DatagramFrame) error {
	_,err:=h.addR1(context.Background(),R1DatagramBatch{frames:[]wire.DatagramFrame{*f}},nil)
	return err
}

func (h *datagramQueue) Peek() *wire.DatagramFrame {
	q:=&h.r1TX
	if q.next==q.end {
		h.sendMx.Lock()
		q.end=q.written
		h.sendMx.Unlock()
		if q.next==q.end {return nil}
	}
	return q.slots[q.next%maxDatagramSendQueueLen]
}

func (h *datagramQueue) Pop() {
	q:=&h.r1TX
	if q.next==q.end && h.Peek()==nil {panic("empty DATAGRAM send queue")}
	slot:=q.next%maxDatagramSendQueueLen
	q.slots[slot]=nil
	// Pop precedes serialization. Hold the batch until the send turn
	// has finished writing frames to independent, encrypted buffers.
	if block:=q.last[slot]; block!=nil {
		block.next=q.retired
		q.retired=block
		q.last[slot]=nil
	}
	q.next++
	if q.next==q.end || !q.packing {h.r1Commit()}
}

// Publish consumed slots even when the pacer, congestion control, a new
// path or a full send queue interrupts the burst. Never replay a prefix.
func (h *datagramQueue) r1Commit() {
	q:=&h.r1TX
	if q.next==q.released {return}
	h.sendMx.Lock()
	q.released=q.next
	h.r1SignalWriter()
	h.sendMx.Unlock()
}

func (h *datagramQueue) r1EndSend() {
	q:=&h.r1TX
	q.packing=false
	h.r1Commit()
	for block:=q.retired;block!=nil;block=q.retired {
		q.retired=block.next
		// ACK history retains frame metadata. DATAGRAM payloads are never
		// retransmitted and no longer belong to those descriptors.
		for i:=range block.frames {block.frames[i].Data=nil}
		block.frames=nil
		block.next=nil
		block.pool.Put(block)
	}
}

func (h *datagramQueue) addR1(ctx context.Context, batch R1DatagramBatch, currentLimit func()int) (int,error) {
	frames:=batch.frames
	waited:=false
	// A cancelled writer or a reduced MTU must not eat the only wakeup.
	defer func(){
		if waited {
			h.sendMx.Lock()
			if h.r1Space()>0 {h.r1SignalWriter()}
			h.sendMx.Unlock()
		}
	}()
	for len(frames)>0 {
		if err:=ctx.Err();err!=nil {return 0,err}
		h.sendMx.Lock()
		select {
		case <-h.closed:
			h.sendMx.Unlock()
			return 0,h.closeErr
		default:
		}
		n:=min(len(frames),h.r1Space())
		if n>0 {
			// A full queue may delay admission. A new path can have a smaller MTU.
			// Repack only before the first enqueue. Once a prefix has escaped,
			// stop on an oversized suffix without asking the caller to replay it.
			if currentLimit != nil {
				limit := currentLimit()
				if limit <= 0 {
					h.sendMx.Unlock()
					return 0, errors.New("datagram support disabled")
				}
				if batch.largest > limit {
					if len(frames) == len(batch.frames) {
						h.sendMx.Unlock()
						return limit, nil
					}
					for i := 0; i < n; i++ {
						if len(frames[i].Data) > limit {
							h.sendMx.Unlock()
							return 0, &DatagramTooLargeError{MaxDatagramPayloadSize:int64(limit)}
						}
					}
				}
			}
			for i:=0;i<n;i++ {h.r1Store(&frames[i])}
			if batch.block!=nil && n==len(frames) {
				// Only the final committed slot transfers ownership. On a
				// cancelled prefix the GC owns the storage; never pool it.
				batch.block.frames=batch.frames
				h.r1TX.last[(h.r1TX.written-1)%maxDatagramSendQueueLen]=batch.block
			}
			frames=frames[n:]
			// A coalesced Pop notification can wake just one of several
			// sessions. Pass on spare capacity after a short submission.
			if waited && h.r1Space()>0 {h.r1SignalWriter()}
			waited=false
			h.sendMx.Unlock()
			h.hasData()
			continue
		}
		// Commit signals under sendMx. Clear stale signals only while full.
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

// One producer (the QUIC run loop) accumulates parsed, owned payloads.
// Never wait for more traffic. Publish even a single frame on turn exit.
type r1ReceiveWindow struct {
	pending [][]byte
	collect bool
}

func (h *datagramQueue) HandleDatagramFrame(f *wire.DatagramFrame) {
	w:=&h.r1RX
	w.pending=append(w.pending,f.Data)
	if !w.collect || len(w.pending)==maxPacketsToProcess {h.r1Publish()}
}

func (h *datagramQueue) r1EndReceive() {
	h.r1RX.collect=false
	h.r1Publish()
}

func (h *datagramQueue) r1Publish() {
	group:=h.r1RX.pending
	if len(group)==0 {return}
	h.rcvMx.Lock()
	n:=min(len(group),maxDatagramRcvQueueLen-len(h.rcvQueue))
	swapped:=len(h.rcvQueue)==0 && n==len(group)
	if swapped {
		// Transfer the descriptor vector itself on the common empty inbox.
		h.rcvQueue,h.r1RX.pending=group,h.rcvQueue[:0]
	} else {
		h.rcvQueue=append(h.rcvQueue,group[:n]...)
		h.r1RX.pending=group[:0]
	}
	if n>0 {h.r1SignalReader()}
	h.rcvMx.Unlock()
	// The transferred vector belongs to the reader. Only clear a vector
	// still owned by this producer. Log drops outside the critical section.
	if n<len(group) {
		r1QueueDrops.Add(uint64(len(group)-n))
		for _,data:=range group[n:] {h.r1LogDrop(data)}
	}
	if !swapped {clear(group)}
}

func (h *datagramQueue) r1SignalReader() {
	select {case h.rcvd<-struct{}{}:default:}
}
