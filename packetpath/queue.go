package quic

import (
	"context"
	"errors"
	"math/bits"
	"sync"
	"sync/atomic"

	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/udp"
	"github.com/sagernet/quic-go/internal/wire"
)

// A single QUIC drain can contain this many frames for the same session.
const R1ReceiveCapacity = maxDatagramRcvQueueLen

// Construct the descriptors directly in their final storage. Once submitted,
// neither the producer nor another batch can reuse the frames or their bytes.
type R1DatagramBatch struct {
	frames []wire.DatagramFrame
	hint int
	largest int
	block *r1PayloadBlock
    space []byte // private unwritten suffix of a packed batch
    final bool // last batch of a finite producer
}

func NewR1DatagramBatch(n int) R1DatagramBatch {
	// R1Storage can supply the frame vector along with the payload bytes.
	// Scalar callers allocate their own vector on the first Append.
	if n<0 {panic("negative datagram batch size")}
	return R1DatagramBatch{hint:n}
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
    packed bool
    size int
    offsets [maxDatagramSendQueueLen]uint16
}

func (b *R1DatagramBatch) R1Storage(n int) []byte {
    return b.r1Storage(n,true)
}

// A packed producer can only obtain a view after fully initializing it.
// Keep R1Storage's zero-filled contract for all callers writing arbitrary
// subranges. Reserve one byte per frame for the lengthless wire encoding.
func NewR1PackedBatch(count, size int) R1DatagramBatch {
    b:=NewR1DatagramBatch(count)
    if size<0 || size+count<size {panic("invalid DATAGRAM batch size")}
    b.space=b.r1Storage(size+count,false)
    return b
}

func (b *R1DatagramBatch) r1Storage(n int, zero bool) []byte {
	if len(b.frames)!=0 || b.block!=nil || b.space!=nil {panic("batch storage already in use")}
	if n<1024 || n>65536 {return make([]byte,n)}
	power:=bits.Len(uint(n-1))
	pool:=&r1BlockPools[power-10]
	block,_:=pool.Get().(*r1PayloadBlock)
	if block==nil {
		block=&r1PayloadBlock{data:make([]byte,1<<power),pool:pool}
	} else if zero {
		clear(block.data[:n])
	}
	block.packed=!zero && b.hint>0 && b.hint<=maxDatagramSendQueueLen
    block.size=n
    b.block=block
	if cap(block.frames)>=b.hint {
		b.frames=block.frames[:0]
	}
	return block.data[:n:n]
}

// AppendParts copies the producer's input once. Only the initialized
// application bytes are exposed, with no capacity to access another frame.
func (b *R1DatagramBatch) AppendParts(header, payload []byte) []byte {
    if len(b.frames)>=b.hint || len(header)>=len(b.space) ||
        len(payload)>len(b.space)-1-len(header) {panic("invalid packed DATAGRAM")}
    n:=1+len(header)+len(payload)
    part:=b.space[:n:n]
    part[0]=byte(wire.FrameTypeDatagramNoLength)
    copy(part[1:],header)
    copy(part[1+len(header):],payload)
    if b.block!=nil && b.block.packed {
        b.block.offsets[len(b.frames)]=uint16(b.block.size-len(b.space))
    }
    b.space=b.space[n:]
    b.r1Append(part[1:])
    return part[1:]
}

func (b *R1DatagramBatch) Append(data []byte) {
    if b.space!=nil {panic("use AppendParts for a packed batch")}
    b.r1Append(data)
}

func (b *R1DatagramBatch) r1Append(data []byte) {
	if b.frames==nil && b.hint>0 {b.frames=make([]wire.DatagramFrame,0,b.hint)}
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

// As in the native engine, detach the pending DATAGRAM list in one turn.
// Never wait to form a list. Only complete owned vectors can link directly,
// so a scalar or partial write cannot overtake the list or alias a slot.
// Bound both the published and detached lists to four vectors each.
const nqReadyBatches = 4

type r1SendWindow struct {
    source atomic.Pointer[nqProducer]
    spare atomic.Pointer[nqProducer] // one completed registration, no application references
    filling bool // protected by sendMx
    pullEnabled bool
    pullLeft int // connection loop only
    resume bool
    finished *nqProducer
    ready, tail *r1PayloadBlock // published under sendMx
    active *r1PayloadBlock // detached, owned only by the connection loop
    pulling bool // set by the packer under sendMx, read by producers under sendMx
    waiters int // number of producers awaiting space, under sendMx
	slots [maxDatagramSendQueueLen]*wire.DatagramFrame
	last [maxDatagramSendQueueLen]*r1PayloadBlock
	retired *r1PayloadBlock
	released, written uint64 // protected by sendMx
	next, end uint64         // connection loop only
	packing bool
}

func (h *datagramQueue) r1Space() int {
	if h.r1TX.filling || h.r1TX.ready!=nil {return 0}
    return maxDatagramSendQueueLen-int(h.r1TX.written-h.r1TX.released)
}

func (h *datagramQueue) r1Store(f *wire.DatagramFrame) {
	q:=&h.r1TX
	q.slots[q.written%maxDatagramSendQueueLen]=f
	q.written++
}

func (h *datagramQueue) r1SignalWriter() {
    if h.r1TX.waiters==0 {return}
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
        if q.packing && q.finished==nil && q.written==q.released && q.next==q.written {
            if source:=q.source.Load();source!=nil && q.pullEnabled {
                h.nqPullLocked(source)
            }
        }
        q.end=q.written
        if q.ready!=nil {
            // Return the whole list's credits but expose only one vector
            // at a time to the packer and its control-frame checks.
            q.pulling=q.packing
            q.active=q.ready
            q.ready,q.tail=nil,nil
            q.released=q.written
            q.end=q.next+uint64(len(q.active.frames))
            h.r1SignalWriter()
        }
        h.sendMx.Unlock()
		if q.next==q.end {return nil}
	}
	if q.active!=nil {
        return &q.active.frames[len(q.active.frames)-int(q.end-q.next)]
    }
    return q.slots[q.next%maxDatagramSendQueueLen]
}

func (h *datagramQueue) Pop() {
	q:=&h.r1TX
	if q.next==q.end && h.Peek()==nil {panic("empty DATAGRAM send queue")}
	if q.active!=nil {
        q.next++
        if q.next==q.end {
            done:=q.active
            q.active=done.next
            done.next=q.retired
            q.retired=done
            if q.active!=nil {q.end+=uint64(len(q.active.frames))}
        }
        return
    }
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
	// The active batch already returned its credits at handoff.
    if q.active!=nil || q.next==q.released {return}
	h.sendMx.Lock()
	q.released=q.next
	h.r1SignalWriter()
	h.sendMx.Unlock()
}

func (h *datagramQueue) r1EndSend() {
	q:=&h.r1TX
    q.packing=false
    h.r1Commit()
    // The consumer may already have taken the next vector. Re-arm only
    // an outstanding head when pacing or backpressure ended this turn.
    if q.pulling {
        h.sendMx.Lock()
        q.pulling=false
        pending:=q.ready!=nil
        h.sendMx.Unlock()
        if pending {h.hasData()}
    }
	for block:=q.retired;block!=nil;block=q.retired {
		q.retired=block.next
		// The packet history no longer references DATAGRAM descriptors.
		// Return them with the data, only after the entire batch was consumed.
		clear(block.frames)
		if cap(block.frames)<=r1MaxSegments {
			block.frames=block.frames[:0]
		} else {
			block.frames=nil
		}
		block.next=nil
        block.pool.Put(block)
    }
    q.pullEnabled=false
    if q.resume {
        q.resume=false
        if q.source.Load()!=nil {h.hasData()}
    }
    if p:=q.finished;p!=nil {
        q.finished=nil
        p.done<-p.result
    }
}

func (h *datagramQueue) addR1(ctx context.Context, batch R1DatagramBatch, currentLimit func()int) (int,error) {
	frames:=batch.frames
	waited:=false
    registered:=false
	// A cancelled writer or a reduced MTU must not eat the only wakeup.
	defer func(){
		if waited || registered {
            h.sendMx.Lock()
            if registered {h.r1TX.waiters--}
			if h.r1Space()>0 {h.r1SignalWriter()}
			h.sendMx.Unlock()
		}
	}()
	for len(frames)>0 {
		if err:=ctx.Err();err!=nil {return 0,err}
        h.sendMx.Lock()
        if registered {
            h.r1TX.waiters--
            registered=false
        }
        select {
        case <-h.closed:
			h.sendMx.Unlock()
			return 0,h.closeErr
		default:
		}
		q:=&h.r1TX
        full:=batch.block!=nil && len(batch.frames)==maxDatagramSendQueueLen && len(frames)==len(batch.frames)
        n:=min(len(frames),h.r1Space())
        if full && q.ready!=nil && q.written-q.released<nqReadyBatches*maxDatagramSendQueueLen {
            n=len(frames)
        }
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
			notify:=true
            if full && n==len(frames) {
                batch.block.frames=batch.frames
                if q.tail==nil {
                    q.ready=batch.block
                    notify=!q.pulling
                } else {
                    q.tail.next=batch.block
                    notify=false // the head already schedules the whole list
                }
                q.tail=batch.block
                q.written+=uint64(n)
            } else {
                for i:=0;i<n;i++ {h.r1Store(&frames[i])}
                if batch.block!=nil && n==len(frames) {
                    // Only the final committed slot transfers ownership. On a
                    // cancelled prefix the GC owns the storage; never pool it.
                    batch.block.frames=batch.frames
                    q.last[(q.written-1)%maxDatagramSendQueueLen]=batch.block
                }
            }
            frames=frames[n:]
			// A coalesced Pop notification can wake just one of several
			// sessions. Pass on spare capacity after a short submission.
			if waited && h.r1Space()>0 {h.r1SignalWriter()}
			waited=false
			h.sendMx.Unlock()
			if notify {h.hasData()}
			continue
		}
		// Commit signals under sendMx. Clear stale signals only while full.
		if q.waiters==0 {select { case <-h.sent: default: }}
        q.waiters++
        registered=true
        h.sendMx.Unlock()
		select {
		case <-ctx.Done(): return 0,ctx.Err()
		case <-h.closed: return 0,h.closeErr
		case <-h.sent: waited=true
		}
	}
	return 0,nil
}

// Count drops at the shared QUIC queue separately from full UDP sessions.
var r1QueueDrops atomic.Uint64
func R1QueueDrops()uint64 {return r1QueueDrops.Load()}

// One producer (the QUIC run loop) accumulates parsed payloads.
// Never wait for more traffic. Publish even a single frame on turn exit.
type r1ReceiveWindow struct {
	pending [][]byte
	source *udp.PacketBuffer
	owners []*udp.PacketBuffer
	borrowed int
	collect bool
    fullVector bool // connection loop only, reset before each receive pass
	reader atomic.Pointer[r1DatagramReader]
	scalarReaders int // protected by rcvMx
}

func (h *datagramQueue) HandleDatagramFrame(f *wire.DatagramFrame) {
	w:=&h.r1RX
	if w.collect && w.pending==nil {w.pending=make([][]byte,0,maxPacketsToProcess)}
	if w.source!=nil {w.borrow(len(w.pending))}
	w.pending=append(w.pending,f.Data)
	if !w.collect || len(w.pending)==maxPacketsToProcess {h.r1Publish()}
}

func (h *datagramQueue) r1EndReceive() {
	h.r1RX.collect=false
	h.r1Publish()
}

func (h *datagramQueue) r1Publish() {
	w:=&h.r1RX
	group:=w.pending
	if len(group)==0 {return}
	// The connection loop owns the descriptors, the downstream session
	// may keep each payload. The next turn can reuse the vector immediately.
	if d:=w.reader.Load(); d!=nil && d.active {
		if d.ctx.Err()==nil {
			err:=d.consume(w.batch())
            if err==nil && len(group)==maxPacketsToProcess {w.fullVector=true}
			w.reset()
			if err!=nil { h.r1FinishReader(d,err) }
			return
		}
		h.r1FinishReader(d,context.Cause(d.ctx))
	}

	// Until the consumer is installed (including authentication), or for
	// users of the standard ReceiveDatagram API, retain the bounded inbox.
	h.rcvMx.Lock()
	n:=min(len(group),maxDatagramRcvQueueLen-len(h.rcvQueue))
	w.ownPrefix(n)
	h.rcvQueue=append(h.rcvQueue,group[:n]...)
	if n>0 {h.r1SignalReader()}
	h.rcvMx.Unlock()
	if n<len(group) {
		r1QueueDrops.Add(uint64(len(group)-n))
		for _,data:=range group[n:] {h.r1LogDrop(data)}
	}
	w.reset()
}

func (h *datagramQueue) r1SignalReader() {
	select {case h.rcvd<-struct{}{}:default:}
}
