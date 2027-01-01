package quic

import (
	"context"
	"errors"
)

var errR1ReaderBusy = errors.New("datagram reader already registered")

// The caller publishes an immutable request. Only the connection loop
// changes active or invokes consume. No callback runs under a queue lock.
type r1DatagramReader struct {
	ctx context.Context
	consume func(R1ReceivedBatch) error
	borrow bool
	done chan error
	active bool
}

// R1ConsumeDatagrams runs a single bounded, nonblocking consumer at the end
// of each receive turn. The vector is borrowed for the call. Its individual
// payloads can be retained. Do not wait on this connection or close it from
// consume. Return an error and handle shutdown on the calling goroutine.
// On return no callback is running and none can start for this registration.
func (c *Conn) R1ConsumeDatagrams(ctx context.Context, consume func([][]byte) error) error {
	if !c.config.EnableDatagrams {return errors.New("datagram support disabled")}
	return c.datagramQueue.r1Consume(ctx,consume,c.notifyReceivedPacket)
}

func (h *datagramQueue) r1Consume(ctx context.Context, consume func([][]byte) error, wake chan<- struct{}) error {
	if err:=context.Cause(ctx);err!=nil {return err}
	if consume==nil {return errors.New("nil datagram consumer")}
	return h.r1Register(ctx,func(v R1ReceivedBatch)error{return consume(v.Frames)},wake,false)
}

func (h *datagramQueue) r1Register(ctx context.Context, consume func(R1ReceivedBatch) error, wake chan<- struct{}, borrow bool) error {
	if err:=context.Cause(ctx);err!=nil {return err}
	if consume==nil {return errors.New("nil datagram consumer")}
	d:=&r1DatagramReader{ctx:ctx,consume:consume,borrow:borrow,done:make(chan error,1)}
	h.rcvMx.Lock()
	select {
	case <-h.closed:
		h.rcvMx.Unlock()
		return h.closeErr
	default:
	}
	if h.r1RX.scalarReaders!=0 || !h.r1RX.reader.CompareAndSwap(nil,d) {
		h.rcvMx.Unlock()
		return errR1ReaderBusy
	}
	h.rcvMx.Unlock()
	// Wake the existing loop even if all datagrams arrived before registration.
	// Only registration and cancellation need an extra event.
	select {case wake<-struct{}{}:default:}
	cancel:=ctx.Done()
	for {
		select {
		case err:=<-d.done:
			return err
		case <-h.closed:
			// CloseWithError runs after the connection has left its receive loop.
			h.r1RX.reader.CompareAndSwap(d,nil)
			select {case err:=<-d.done:return err;default:return h.closeErr}
		case <-cancel:
			cancel=nil
			select {case wake<-struct{}{}:default:}
			// The loop may be inside consume. Wait for its acknowledgement.
		}
	}
}

// Run on the connection goroutine, including on an otherwise empty turn.
// Deliver buffered authentication-era datagrams before any newly parsed ones.
func (h *datagramQueue) r1BeginReceive() {
	d:=h.r1RX.reader.Load()
	if d==nil {return}
	if d.ctx.Err()!=nil {
		h.r1FinishReader(d,context.Cause(d.ctx))
		return
	}
	if d.active {return}
	h.rcvMx.Lock()
	early:=h.rcvQueue
	h.rcvQueue=nil
	select {case <-h.rcvd:default:}
	h.rcvMx.Unlock()
	d.active=true
	if len(early)>0 {
		err:=d.consume(R1ReceivedBatch{Frames:early})
		clear(early)
		if err!=nil {h.r1FinishReader(d,err)}
	}
}

func (h *datagramQueue) r1FinishReader(d *r1DatagramReader, err error) {
	d.active=false
	h.r1RX.reader.CompareAndSwap(d,nil)
	d.done<-err
}

// Keep the upstream one-at-a-time contract for other QUIC users. Reserve
// the scalar mode across a blocking wait, so a new batch reader cannot
// silently steal a waiting reader's first datagram.
func (h *datagramQueue) Receive(ctx context.Context) ([]byte,error) {
	if err:=context.Cause(ctx);err!=nil {return nil,err}
	h.rcvMx.Lock()
	if h.r1RX.reader.Load()!=nil {h.rcvMx.Unlock();return nil,errR1ReaderBusy}
	h.r1RX.scalarReaders++
	defer func(){
		h.r1RX.scalarReaders--
		h.rcvMx.Unlock()
	}()
	for {
		if len(h.rcvQueue)>0 {
			data:=h.rcvQueue[0]
			h.rcvQueue[0]=nil
			if len(h.rcvQueue)==1 {h.rcvQueue=h.rcvQueue[:0]} else {
				h.rcvQueue=h.rcvQueue[1:]
				h.r1SignalReader()
			}
			return data,nil
		}
		h.rcvMx.Unlock()
		var err error
		select {
		case <-h.rcvd:
		case <-h.closed: err=h.closeErr
		case <-ctx.Done(): err=context.Cause(ctx)
		}
		h.rcvMx.Lock()
		if err!=nil {return nil,err}
	}
}
