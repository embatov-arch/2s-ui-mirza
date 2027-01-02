package quic

import (
    "context"
    "errors"
)

var errNQProducerBusy = errors.New("datagram producer already registered")

// R1ProduceDatagrams runs one ready source on the connection goroutine.
// next receives the current payload limit and transfers ownership of up to
// 32 datagrams. An empty batch ends the run. next must not block, close
// the connection, or call another connection method. Use R1QueueDatagrams
// for sources that must wait for input. A returned error never retracts
// previously accepted batches. No callback remains in flight on return.
func (c *Conn) R1ProduceDatagrams(ctx context.Context, next func(int) (R1DatagramBatch,error)) error {
    if !c.config.EnableDatagrams || c.R1DatagramLimit()<=0 {
        return errors.New("datagram support disabled")
    }
    return c.datagramQueue.nqProduce(ctx,next,c.R1DatagramLimit)
}

// R1ProducerCapacity is the maximum frame count per pull.
const R1ProducerCapacity = maxDatagramSendQueueLen

// FinishProducer releases the caller after this send turn. The queue
// retains the last owned batch even when pacing defers some frames.
func (b *R1DatagramBatch) FinishProducer() {b.final=true}

// R1TryProduceDatagrams accepts finite, already available session input.
// A false result guarantees next was never called.
func (c *Conn) R1TryProduceDatagrams(ctx context.Context,next func(int)(R1DatagramBatch,error)) (bool,error) {
    rx:=&c.receivedPackets
    rx.mx.Lock()
    enabled:=rx.nqEnabled
    rx.mx.Unlock()
    if !enabled {return false,nil}
    err:=c.R1ProduceDatagrams(ctx,next)
    if err==errNQProducerBusy {return false,nil}
    return true,err
}

type nqProducer struct {
    ctx context.Context
    next func(int) (R1DatagramBatch,error)
    limit func() int
    done chan error
    result error
}

func (h *datagramQueue) nqProduce(ctx context.Context, next func(int)(R1DatagramBatch,error),limit func()int) error {
    if err:=context.Cause(ctx);err!=nil {return err}
    if next==nil {return errors.New("nil datagram producer")}
    q:=&h.r1TX
    h.sendMx.Lock()
    select {
    case <-h.closed:
        h.sendMx.Unlock()
        return h.closeErr
    default:
    }
    if q.source.Load()!=nil {
        h.sendMx.Unlock()
        return errNQProducerBusy
    }
    // Registration and pulling are serialized by sendMx. A paced source
    // can go idle many times per second. Reuse its drained completion
    // channel only after r1EndSend has relinquished the callback.
    p:=q.spare.Swap(nil)
    if p==nil {p=&nqProducer{done:make(chan error,1)}}
    p.ctx,p.next,p.limit=ctx,next,limit
    q.source.Store(p)
    h.sendMx.Unlock()
    h.hasData()
    cancel:=ctx.Done()
    for {
        select {
        case err:=<-p.done:
            p.ctx,p.next,p.limit,p.result=nil,nil,nil,nil
            q.spare.CompareAndSwap(nil,p)
            return err
        case <-h.closed:
            // QUIC closes the queue after its last send turn.
            q.source.CompareAndSwap(p,nil)
            select {case err:=<-p.done:return err; default:return h.closeErr}
        case <-cancel:
            // If congestion or a busy socket prevents another send turn,
            // unregister immediately. A running callback acknowledges at
            // the end of its turn, including a cancellation during next.
            h.sendMx.Lock()
            detached:=!q.filling && q.source.CompareAndSwap(p,nil)
            h.sendMx.Unlock()
            if detached {return context.Cause(ctx)}
            cancel=nil
        }
    }
}

func (p *nqProducer) batch() (R1DatagramBatch,error) {
    if err:=context.Cause(p.ctx);err!=nil {return R1DatagramBatch{},err}
    limit:=p.limit()
    if limit<=0 {return R1DatagramBatch{},errors.New("datagram support disabled")}
    b,err:=p.next(limit)
    if err!=nil {return R1DatagramBatch{},err}
    if b.Len()>maxDatagramSendQueueLen {return R1DatagramBatch{},errors.New("too many datagrams in producer batch")}
    if b.largest>limit {return R1DatagramBatch{},&DatagramTooLargeError{MaxDatagramPayloadSize:int64(limit)}}
    return b,nil
}

// Enter and leave with sendMx held, only on an empty window. Reserve it
// while calling user code without the mutex. A concurrent ordinary sender
// waits on the existing space notification, never the connection loop.
func (h *datagramQueue) nqPullLocked(p *nqProducer) {
    q:=&h.r1TX
    if q.pullLeft==0 {
        q.resume=true
        return
    }
    q.pullLeft--
    q.filling=true
    h.sendMx.Unlock()
    b,err:=p.batch()
    h.sendMx.Lock()
    q.filling=false
    if err==nil {err=context.Cause(p.ctx)}
    if err!=nil || b.Len()==0 {
        p.result=err
        q.source.Store(nil)
        q.finished=p
        h.r1SignalWriter()
        return
    }
    if b.final {
        q.source.Store(nil)
        q.finished=p
    }
    if b.block!=nil {
        // The packer is already running. Its normal Peek detaches this
        // block immediately and Pop retains it until sealing completes.
        b.block.frames=b.frames
        q.ready,q.tail=b.block,b.block
        q.written+=uint64(b.Len())
        return
    }
    for i:=range b.frames {h.r1Store(&b.frames[i])}
    if h.r1Space()>0 {h.r1SignalWriter()}
}
