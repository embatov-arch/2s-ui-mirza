package quic

import (
	"context"
	"errors"
	"testing"
	"net"
	"syscall"

	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/udp"
)

func TestR1QueueOwnership(t *testing.T) {
	wakeups:=0
	q:=newDatagramQueue(func(){wakeups++},nil,nil)
	v:=make([][]byte,maxDatagramSendQueueLen)
	for i:=range v {v[i]=[]byte{byte(i)}}
	limit:=func()int{return 1200}
	if smaller,err:=q.addR1(context.Background(),v,limit);err!=nil || smaller!=0{t.Fatal(smaller,err)}
	if wakeups!=1 {t.Fatalf("wakeups: %d",wakeups)}
	ctx,cancel:=context.WithCancel(context.Background())
	cancel()
	if _,err:=q.addR1(ctx,v,limit);!errors.Is(err,context.Canceled){t.Fatal("ignored cancellation")}
	for i,b:=range v {
		frame:=q.Peek()
		if frame==nil || &frame.Data[0]!=&b[0] || frame.Data[0]!=byte(i) {t.Fatal("copied or reordered",i)}
		q.Pop()
	}
	stop:=errors.New("stop")
	q.CloseWithError(stop)
	if _,err:=q.addR1(context.Background(),v,limit);!errors.Is(err,stop){t.Fatal("enqueue after close")}
}

func TestR1AdmissionBeforeCommit(t *testing.T) {
	ctx,cancel:=context.WithCancel(context.Background())
	defer cancel()
	q:=newDatagramQueue(cancel,nil,nil)
	data:=[][]byte{{1},{2,3}}
	limit,err:=q.addR1(ctx,data,func()int{return 1})
	if err!=nil || limit!=1 || q.Peek()!=nil || ctx.Err()!=nil {t.Fatal("preflight committed data",limit,err)}
	// Simulate cancellation immediately after a partially committed batch.
	extra:=make([][]byte,maxDatagramSendQueueLen+1)
	for i:=range extra {extra[i]=[]byte{byte(i)}}
	limit,err=q.addR1(ctx,extra,func()int{return 2})
	if limit!=0 || !errors.Is(err,context.Canceled) || q.Peek()==nil {t.Fatal("partial send must not retry",limit,err)}
}

func TestR1ReceiveReady(t *testing.T) {
	q:=newDatagramQueue(func(){},nil,nil)
	v:=make([][]byte,19)
	for i:=range v {v[i]=[]byte{byte(i)}}
	q.rcvQueue=v
	ctx,cancel:=context.WithCancel(context.Background())
	cancel()
	if _,err:=q.receiveR1(ctx);!errors.Is(err,context.Canceled){t.Fatal(err)}
	first,err:=q.receiveR1(context.Background())
	if err!=nil || len(first)!=16 || cap(first)!=16 || &first[0][0]!=&v[0][0] {t.Fatal("bad batch",err)}
	first=append(first,[]byte{99})
	last,err:=q.receiveR1(context.Background())
	if err!=nil || len(last)!=3 || last[0][0]!=16 || last[2][0]!=18 || first[0][0]!=0 {t.Fatal("reordered tail",err)}
	stop:=errors.New("closed")
	q.CloseWithError(stop)
	if _,err:=q.receiveR1(context.Background());!errors.Is(err,stop){t.Fatal(err)}
}

type r1Recorder struct {
	sendConn
	writes []string
	steps []uint16
	marks []protocol.ECN
}
func (r *r1Recorder) capabilities() udp.Capabilities {return udp.Capabilities{GSO:true}}
func (r *r1Recorder) Write(b []byte,step uint16,ecn protocol.ECN) error {
	r.writes=append(r.writes,string(b))
	r.steps=append(r.steps,step)
	r.marks=append(r.marks,ecn)
	return nil
}

func TestR1ShortReady(t *testing.T) {
	r:=new(r1Recorder)
	h:=&sendQueue{queue:make(chan queueEntry,sendQueueCapacity),conn:r}
	entry:=func(s string,step uint16,mark protocol.ECN)queueEntry{
		b:=udp.GetLargePacketBuffer()
		b.Data=append(b.Data[:0],s...)
		return queueEntry{buf:b,gsoSize:step,ecn:mark}
	}
	h.queue<-entry("def",1200,1)
	h.queue<-entry("ghi",1200,2)
	h.queue<-entry("jk",1200,2)
	h.queue<-entry("lm",0,2)
	if err:=h.writeR1Ready(entry("abc",1200,1));err!=nil{t.Fatal(err)}
	if len(h.queue)!=0 || len(r.writes)!=4 || r.writes[0]!="abcdef" || r.steps[0]!=3 || r.marks[0]!=1 ||
		r.writes[1]!="ghi" || r.marks[1]!=2 || r.writes[2]!="jk" || r.writes[3]!="lm" || r.steps[3]!=0 {
		t.Fatal("wrong size, order, marking or scalar boundary",r.writes,r.steps,r.marks)
	}
}

type r1SizeWire struct {
	udp.Conn
	writes []string
}
func (w *r1SizeWire) WritePacket(b []byte,_ net.Addr,_ []byte,step uint16,_ protocol.ECN)(int,error){
	w.writes=append(w.writes,string(b))
	if len(w.writes)==1 && step>0 {return 0,syscall.EMSGSIZE}
	return len(b),nil
}

func TestR1TransientSize(t *testing.T) {
	w:=new(r1SizeWire)
	c:=&sconn{Conn:w}
	c.remoteAddrInfo.Store(&remoteAddrInfo{})
	for _,s:=range []string{"aabbc","ddeeff"} {
		if err:=c.Write([]byte(s),2,protocol.ECNUnsupported);err!=nil{t.Fatal(err)}
	}
	if c.gotGSOError.Load() || len(w.writes)!=5 || w.writes[1]!="aa" || w.writes[2]!="bb" ||
		w.writes[3]!="c" || w.writes[4]!="ddeeff" {t.Fatal("permanent fallback",w.writes)}
}
