package quic

import (
	"context"
	"errors"
	"testing"
	"net"
	"syscall"

	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/udp"
	"github.com/sagernet/quic-go/internal/wire"
)

func r1TestBatch(data [][]byte) R1DatagramBatch {
	b:=NewR1DatagramBatch(len(data))
	for _, p:=range data { b.Append(p) }
	return b
}

func TestR1QueueOwnership(t *testing.T) {
	wakeups:=0
	q:=newDatagramQueue(func(){wakeups++},nil,nil)
	v:=make([][]byte,maxDatagramSendQueueLen)
	for i:=range v {v[i]=[]byte{byte(i)}}
	limit:=func()int{return 1200}
	if smaller,err:=q.addR1(context.Background(),r1TestBatch(v),limit);err!=nil || smaller!=0{t.Fatal(smaller,err)}
	if wakeups!=1 {t.Fatalf("wakeups: %d",wakeups)}
	ctx,cancel:=context.WithCancel(context.Background())
	cancel()
	if _,err:=q.addR1(ctx,r1TestBatch(v),limit);!errors.Is(err,context.Canceled){t.Fatal("ignored cancellation")}
	for i,b:=range v {
		frame:=q.Peek()
		if frame==nil || !frame.DataLenPresent || &frame.Data[0]!=&b[0] || frame.Data[0]!=byte(i) {t.Fatal("copied or reordered",i)}
		q.Pop()
	}
	stop:=errors.New("stop")
	q.CloseWithError(stop)
	if _,err:=q.addR1(context.Background(),r1TestBatch(v),limit);!errors.Is(err,stop){t.Fatal("enqueue after close")}
}

func TestR1AdmissionBeforeCommit(t *testing.T) {
	ctx,cancel:=context.WithCancel(context.Background())
	defer cancel()
	q:=newDatagramQueue(cancel,nil,nil)
	data:=[][]byte{{1},{2,3}}
	limit,err:=q.addR1(ctx,r1TestBatch(data),func()int{return 1})
	if err!=nil || limit!=1 || q.Peek()!=nil || ctx.Err()!=nil {t.Fatal("preflight committed data",limit,err)}
	// Simulate cancellation immediately after a partially committed batch.
	extra:=make([][]byte,maxDatagramSendQueueLen+1)
	for i:=range extra {extra[i]=[]byte{byte(i)}}
	limit,err=q.addR1(ctx,r1TestBatch(extra),func()int{return 2})
	if limit!=0 || !errors.Is(err,context.Canceled) || q.Peek()==nil {t.Fatal("partial send must not retry",limit,err)}
}

func TestR1ReceiveReady(t *testing.T) {
	q:=newDatagramQueue(func(){},nil,nil)
	v:=make([][]byte,maxDatagramRcvQueueLen)
	for i:=range v {v[i]=[]byte{byte(i)}}
	q.rcvQueue=v
	ctx,cancel:=context.WithCancel(context.Background())
	cancel()
	if _,err:=q.receiveR1(ctx,nil);!errors.Is(err,context.Canceled){t.Fatal(err)}
	first,err:=q.receiveR1(context.Background(),nil)
	if err!=nil || len(first)!=len(v) || len(q.rcvQueue)!=0 {t.Fatal("did not take the entire queue",len(first),err)}
	for i,frame:=range first {
		if &frame[0]!=&v[i][0] || frame[0]!=byte(i){t.Fatal("copied or reordered",i)}
	}
	// The producer can append immediately without touching the old vector.
	tail:=first[len(first)-1]
	q.rcvQueue=append(q.rcvQueue,[]byte{99})
	if first[0][0]!=0 {t.Fatal("active batch overwritten")}
	storage:=&first[0]
	second,err:=q.receiveR1(context.Background(),first)
	if err!=nil || len(second)!=1 || second[0][0]!=99 || tail[0]!=byte(len(v)-1) {t.Fatal("damaged payload",err)}
	if cap(q.rcvQueue)==0 || &q.rcvQueue[:1][0]!=storage || q.rcvQueue[:1][0]!=nil {t.Fatal("descriptor storage not recycled")}
	q.rcvQueue=append(q.rcvQueue,[]byte{42})
	if second[0][0]!=99 {t.Fatal("producer aliased reader")}
	third,err:=q.receiveR1(context.Background(),second)
	if err!=nil || len(third)!=1 || third[0][0]!=42 {t.Fatal("lost next delivery",err)}
	stop:=errors.New("closed")
	q.CloseWithError(stop)
	if _,err:=q.receiveR1(context.Background(),third);!errors.Is(err,stop){t.Fatal(err)}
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
	emit:=func(mark protocol.ECN,segments ...string){
		t.Helper()
		var series r1Series
		b:=udp.R1SendBuffer(true)
		for i,part:=range segments {
			b.Data=append(b.Data,part...)
			if !series.record(protocol.ByteCount(len(part))) && i+1!=len(segments) {t.Fatal("premature flush")}
		}
		if err:=h.writeR1Ready(queueEntry{buf:b,gsoSize:series.step,ecn:mark,r1Tail:series.tail});err!=nil {t.Fatal(err)}
	}
	emit(1,"abc","def","gh")
	emit(2,"ij","kl","mno")
	emit(1,"p")
	if len(r.writes)!=4 || r.writes[0]!="abcdefgh" || r.steps[0]!=3 || r.marks[0]!=1 ||
		r.writes[1]!="ijkl" || r.steps[1]!=2 || r.marks[1]!=2 ||
		r.writes[2]!="mno" || r.steps[2]!=0 || r.marks[2]!=2 || r.writes[3]!="p" || r.marks[3]!=1 {
		t.Fatal("wrong size, order, marking or scalar boundary",r.writes,r.steps,r.marks)
	}
	var series r1Series
	for i:=1;i<=64;i++ {
		if series.record(100)!=(i<64) {t.Fatal("GSO count boundary",i)}
	}
	if series.record(0) || series.tail!=0 {t.Fatal("empty flush")}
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


// The parser owns a copy separate from the decrypted packet buffer.
// Transfer that copy, not a second allocation, to the application queue.
func TestR1DatagramReceiveOwnership(t *testing.T) {
    q := newDatagramQueue(func(){},nil,nil)
    parser := wire.NewFrameParser(true,false,false)
    packet := []byte{3,10,20,30,99}
    first, n, err := parser.ParseDatagramFrame(wire.FrameTypeDatagramWithLength,packet,protocol.Version1)
    if err != nil || n != 4 {t.Fatal("length-bearing DATAGRAM",n,err)}
    second, n, err := parser.ParseDatagramFrame(wire.FrameTypeDatagramNoLength,packet[1:4],protocol.Version1)
    if err != nil || n != 3 {t.Fatal("lengthless DATAGRAM",n,err)}
    if &first.Data[0] == &packet[1] || &second.Data[0] == &packet[1] || &first.Data[0] == &second.Data[0] {
        t.Fatal("parser did not create independent payloads")
    }
    q.HandleDatagramFrame(first)
    q.HandleDatagramFrame(second)
    clear(packet)
    batch, err := q.receiveR1(context.Background(),nil)
    if err != nil || len(batch) != 2 {t.Fatal("receive batch",len(batch),err)}
    if &batch[0][0] != &first.Data[0] || &batch[1][0] != &second.Data[0] {t.Fatal("redundant payload copy")}
    if batch[0][0] != 10 || batch[0][2] != 30 || batch[1][0] != 10 || batch[1][2] != 30 {
        t.Fatal("packet-buffer reuse damaged queued payload")
    }
    batch[0][0] = 77
    if batch[1][0] != 10 {t.Fatal("different DATAGRAM payloads alias")}
    // Receiving another group must not overwrite previously returned payloads.
    next, _, err := parser.ParseDatagramFrame(wire.FrameTypeDatagramNoLength,[]byte{42},protocol.Version1)
    if err != nil {t.Fatal(err)}
    q.HandleDatagramFrame(next)
    keep := batch[1]
    result,err := q.receiveR1(context.Background(),batch)
    if err != nil || len(result) != 1 || result[0][0] != 42 || keep[0] != 10 {t.Fatal("payload reused early",err)}
}


type r1PartialBatchRecorder struct {
	r1Recorder
	batches int
}
func (r *r1PartialBatchRecorder) r1CanWriteReadyBatch()bool{return true}
func (r *r1PartialBatchRecorder) r1WriteReadyBatch(payloads [][]byte, ecn protocol.ECN)int {
	r.batches++
	// Simulate a short sendmmsg: only the first entry reached the socket.
	r.writes=append(r.writes,string(payloads[0]))
	r.steps=append(r.steps,0)
	r.marks=append(r.marks,ecn)
	return 1
}
func TestR1ReadyBatchPartial(t *testing.T) {
	r:=new(r1PartialBatchRecorder)
	h:=&sendQueue{queue:make(chan queueEntry,sendQueueCapacity),conn:r,available:make(chan struct{},1)}
	entry:=func(s string,step uint16,mark protocol.ECN)queueEntry {
		b:=udp.GetLargePacketBuffer()
		b.Data=append(b.Data[:0],s...)
		return queueEntry{buf:b,gsoSize:step,ecn:mark}
	}
	h.queue<-entry("bb",0,1)
	h.queue<-entry("ccc",0,1)
	h.queue<-entry("dddd",0,2)
	h.queue<-entry("eeee",1200,2)
	if err:=h.writeR1Ready(entry("a",0,1));err!=nil {t.Fatal(err)}
	want:=[]string{"a","bb","ccc","dddd","eeee"}
	if r.batches!=1 || len(r.writes)!=len(want) || len(h.queue)!=0 {t.Fatal(r.batches,r.writes)}
	for i,v:=range want {if r.writes[i]!=v {t.Fatal("replayed, reordered or lost packet",r.writes)}}
	if r.marks[0]!=1 || r.marks[3]!=2 || r.steps[4]!=1200 {t.Fatal("metadata changed",r.marks,r.steps)}
}

func TestR1ShrinkAfterPrefix(t *testing.T) {
	var q *datagramQueue
	limit, calls := 2, 0
	q = newDatagramQueue(func(){
		calls++
		// Make one slot available and change paths during admission.
		q.Pop()
		limit = 1
	},nil,nil)
	b := NewR1DatagramBatch(maxDatagramSendQueueLen+1)
	for i:=0; i<=maxDatagramSendQueueLen; i++ { b.Append([]byte{byte(i),1}) }
	smaller,err := q.addR1(context.Background(),b,func()int{return limit})
	var tooLarge *DatagramTooLargeError
	if smaller!=0 || !errors.As(err,&tooLarge) || calls!=1 || tooLarge.MaxDatagramPayloadSize!=1 {
		t.Fatal("partial admission retry",smaller,err,calls)
	}
	for i:=1; i<maxDatagramSendQueueLen; i++ {
		f:=q.Peek()
		if f==nil || int(f.Data[0])!=i {t.Fatal("committed prefix",i)}
		q.Pop()
	}
	if q.Peek()!=nil {t.Fatal("admitted oversize suffix")}
}
