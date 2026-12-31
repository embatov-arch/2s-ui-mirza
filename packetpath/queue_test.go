package quic

import (
	"context"
	"errors"
	"testing"
)

func TestR1QueueOwnership(t *testing.T) {
	wakeups:=0
	q:=newDatagramQueue(func(){wakeups++},nil,nil)
	v:=make([][]byte,maxDatagramSendQueueLen)
	for i:=range v {v[i]=[]byte{byte(i)}}
	if err:=q.addR1(context.Background(),v);err!=nil{t.Fatal(err)}
	if wakeups!=1 {t.Fatalf("wakeups: %d",wakeups)}
	ctx,cancel:=context.WithCancel(context.Background())
	cancel()
	if !errors.Is(q.addR1(ctx,v),context.Canceled){t.Fatal("ignored cancellation")}
	for i,b:=range v {
		frame:=q.Peek()
		if frame==nil || &frame.Data[0]!=&b[0] || frame.Data[0]!=byte(i) {t.Fatal("copied or reordered",i)}
		q.Pop()
	}
	stop:=errors.New("stop")
	q.CloseWithError(stop)
	if !errors.Is(q.addR1(context.Background(),v),stop){t.Fatal("enqueue after close")}
}
