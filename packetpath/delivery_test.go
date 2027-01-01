package quic

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sagernet/quic-go/internal/wire"
)

func r1ReadScalar(h *datagramQueue,n int) ([][]byte,error) {
	ctx,cancel:=context.WithTimeout(context.Background(),2*time.Second)
	defer cancel()
	out:=make([][]byte,n)
	for i:=range out {
		b,err:=h.Receive(ctx)
		if err!=nil {return nil,err}
		out[i]=b
	}
	return out,nil
}

func r1Await[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case value:=<-ch:return value
	case <-time.After(2*time.Second):
		t.Fatal("timed out waiting for delivery control")
		var zero T
		return zero
	}
}

func r1Watch(t *testing.T,h *datagramQueue,ctx context.Context,handle func([][]byte)error) (chan struct{},chan error) {
	t.Helper()
	wake:=make(chan struct{},1)
	done:=make(chan error,1)
	go func(){done<-h.r1Consume(ctx,handle,wake)}()
	r1Await(t,wake)
	return wake,done
}

func TestR1OrderedDirectDelivery(t *testing.T) {
	h:=newDatagramQueue(func(){},nil,nil)
	ctx,cancel:=context.WithCancelCause(context.Background())
	defer cancel(context.Canceled)
	// Early datagrams remain queued until authentication installs the reader.
	early:=[]byte{0}
	h.HandleDatagramFrame(&wire.DatagramFrame{Data:early})
	var got [][]byte
	calls:=0
	wake,done:=r1Watch(t,h,ctx,func(v [][]byte) error {
		if !h.rcvMx.TryLock() {t.Fatal("callback under receive lock")}
		h.rcvMx.Unlock()
		calls++
		got=append(got,v...)
		return nil
	})
	// Registration racing with an ongoing turn must not overtake early data.
	h.HandleDatagramFrame(&wire.DatagramFrame{Data:[]byte{1}})
	h.r1BeginReceive()
	if calls!=1 || len(got)!=2 || &got[0][0]!=&early[0] {t.Fatal("startup order or copy")}
	if _,err:=h.Receive(ctx);!errors.Is(err,errR1ReaderBusy) {t.Fatal("competing scalar reader",err)}
	if err:=h.r1Consume(ctx,func([][]byte)error{return nil},wake);!errors.Is(err,errR1ReaderBusy) {t.Fatal("second subscriber",err)}
	before:=R1QueueDrops()
	const count=3*maxDatagramRcvQueueLen+1
	for i:=0;i<count;i++ {
		h.r1RX.collect=true
		h.HandleDatagramFrame(&wire.DatagramFrame{Data:[]byte{byte(i+2)}})
	}
	h.r1EndReceive()
	if len(h.rcvQueue)!=0 || len(h.rcvd)!=0 || before!=R1QueueDrops() {t.Fatal("intermediate queue used")}
	if len(got)!=count+2 || calls!=1+(count+maxPacketsToProcess-1)/maxPacketsToProcess {t.Fatal("wrong burst size or delivery count",calls,len(got))}
	for i,d:=range got {if d[0]!=byte(i) {t.Fatal("reordered payload",i)}}
	stop:=errors.New("stop")
	cancel(stop)
	r1Await(t,wake)
	h.r1BeginReceive()
	if !errors.Is(r1Await(t,done),stop) {t.Fatal("cancellation cause lost")}
	h.HandleDatagramFrame(&wire.DatagramFrame{Data:[]byte{99}})
	if d,err:=h.Receive(context.Background());err!=nil || d[0]!=99 || len(got)!=count+2 {t.Fatal("callback after cancellation",err)}
}

func TestR1DeliveryFailure(t *testing.T) {
	h:=newDatagramQueue(func(){},nil,nil)
	stop:=errors.New("invalid datagram")
	calls:=0
	_,done:=r1Watch(t,h,context.Background(),func([][]byte)error{calls++;return stop})
	h.r1BeginReceive()
	h.HandleDatagramFrame(&wire.DatagramFrame{Data:[]byte{1}})
	if !errors.Is(r1Await(t,done),stop) {t.Fatal("handler error lost")}
	h.HandleDatagramFrame(&wire.DatagramFrame{Data:[]byte{2}})
	if calls!=1 {t.Fatal("failed callback called again")}
	_,done=r1Watch(t,h,context.Background(),func(v [][]byte)error{
		if len(v)!=1 || v[0][0]!=2 {t.Fatal("replayed failed delivery")}
		return nil
	})
	h.r1BeginReceive()
	h.CloseWithError(stop)
	if !errors.Is(r1Await(t,done),stop) {t.Fatal("close did not release reader")}
	if err:=h.r1Consume(context.Background(),func([][]byte)error{return nil},nil);!errors.Is(err,stop) {t.Fatal("registered after close",err)}
}

func TestR1DeliveryCancelInFlight(t *testing.T) {
	h:=newDatagramQueue(func(){},nil,nil)
	ctx,cancel:=context.WithCancel(context.Background())
	defer cancel()
	entered:=make(chan struct{})
	resume:=make(chan struct{})
	wake,done:=r1Watch(t,h,ctx,func([][]byte)error{
		close(entered)
		<-resume
		return nil
	})
	finished:=make(chan struct{})
	go func(){
		h.r1BeginReceive()
		h.HandleDatagramFrame(&wire.DatagramFrame{Data:[]byte{1}})
		h.r1BeginReceive()
		close(finished)
	}()
	r1Await(t,entered)
	cancel()
	r1Await(t,wake)
	select {
	case <-done:t.Fatal("reader returned while callback still active")
	default:
	}
	close(resume)
	r1Await(t,finished)
	if !errors.Is(r1Await(t,done),context.Canceled) {t.Fatal("missed cancellation")}
}

func TestR1ReaderCancelledBeforeStart(t *testing.T) {
	h:=newDatagramQueue(func(){},nil,nil)
	ctx,cancel:=context.WithCancel(context.Background())
	cancel()
	handle:=func([][]byte)error{t.Fatal("unexpected callback");return nil}
	if err:=h.r1Consume(ctx,handle,nil);!errors.Is(err,context.Canceled) {t.Fatal("registered cancelled reader",err)}
	h.r1RX.scalarReaders=1
	if err:=h.r1Consume(context.Background(),handle,nil);!errors.Is(err,errR1ReaderBusy) {t.Fatal("took over active scalar read",err)}
	h.r1RX.scalarReaders=0
	ctx,cancel=context.WithCancel(context.Background())
	wake,done:=r1Watch(t,h,ctx,handle)
	h.HandleDatagramFrame(&wire.DatagramFrame{Data:[]byte{1}})
	cancel()
	r1Await(t,wake)
	h.r1BeginReceive()
	if !errors.Is(r1Await(t,done),context.Canceled) {t.Fatal("missed pending cancellation")}
	if d,err:=h.Receive(context.Background());err!=nil || d[0]!=1 {t.Fatal("lost early packet",err)}
}
