package quic

import (
	"context"
	"errors"
	"testing"
    "time"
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
		h.r1Pending.Add(1)
		if err:=h.writeR1Ready(queueEntry{buf:b,gsoSize:series.step,ecn:mark,r1Tail:series.tail});err!=nil {t.Fatal(err)}
		if h.r1Pending.Load()!=0 {t.Fatal("uncommitted write")}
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
    batch, err := r1ReadScalar(q,2)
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
    result,err := r1ReadScalar(q,1)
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
	h.r1Pending.Add(5)
	if err:=h.writeR1Ready(entry("a",0,1));err!=nil {t.Fatal(err)}
	if h.r1Pending.Load()!=0 {t.Fatal("uncommitted batch")}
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

type r1SplitWire struct {
	udp.Conn
	accept int
	err error
	messages []string
	batches, singles int
}

func (w *r1SplitWire) R1CanWriteBatch() bool { return true }

func (w *r1SplitWire) R1WriteBatch(parts [][]byte, addr net.Addr, oob []byte, mark protocol.ECN) (int,error) {
	w.batches++
	if addr.String() != "127.0.0.1:42" || string(oob) != "info" || mark != protocol.ECT0 {
		return -1, errors.New("batch metadata changed")
	}
	n := min(w.accept, len(parts))
	for _, p := range parts[:n] {
		if cap(p) != len(p) { return -1, errors.New("unbounded segment") }
		w.messages = append(w.messages, string(p))
	}
	return n, w.err
}

func (w *r1SplitWire) WritePacket(b []byte, addr net.Addr, oob []byte, step uint16, mark protocol.ECN) (int,error) {
	if step != 0 { return 0, syscall.EMSGSIZE }
	if addr.String() != "127.0.0.1:42" || string(oob) != "info" || mark != protocol.ECT0 {
		return 0, errors.New("scalar metadata changed")
	}
	w.singles++
	w.messages = append(w.messages, string(b))
	return len(b), nil
}

func TestR1GSOSplitBatch(t *testing.T) {
	for _, tc := range []struct {
		accept int
		err error
		batches, singles int
	}{
		{3, nil, 1, 0},
		{1, nil, 2, 1},
		{1, syscall.EAGAIN, 1, 2},
		{0, syscall.EOPNOTSUPP, 1, 3},
	} {
		w := &r1SplitWire{accept: tc.accept, err: tc.err}
		c := &sconn{Conn: w}
		c.remoteAddrInfo.Store(&remoteAddrInfo{addr: &net.UDPAddr{IP: net.IPv4(127,0,0,1), Port: 42}, oob: []byte("info")})
		if err := c.Write([]byte("abcdx"), 2, protocol.ECT0); err != nil { t.Fatal(err) }
		if w.batches != tc.batches || w.singles != tc.singles || len(w.messages) != 3 ||
			w.messages[0] != "ab" || w.messages[1] != "cd" || w.messages[2] != "x" {
			t.Fatal("wrong fallback or duplicate delivery", tc, w.batches, w.singles, w.messages)
		}
	}
}

type nqTestWriter struct {
	r1Recorder
	allow bool
	calls int
}
func (w *nqTestWriter) nqTryWriteDirect(p []byte,step uint16,ecn protocol.ECN) bool {
	w.calls++
	if !w.allow {return false}
	_ = w.Write(p,step,ecn)
	return true
}

func TestR1NQDirectPreservesPendingOrder(t *testing.T) {
	w:=&nqTestWriter{}
	h:=newSendQueue(w).(*sendQueue)
	entry:=func(s string)queueEntry{
		b:=udp.GetLargePacketBuffer()
		b.Data=append(b.Data,s...)
		return queueEntry{buf:b,gsoSize:2,ecn:protocol.ECT0,nqDirect:true}
	}
	// The first native attempt cannot write. It must enter the readiness
	// worker; the next aggregate cannot pass it, even if it is dequeued.
	h.sendR1Entry(entry("aabb"))
	a:=<-h.queue
	if h.r1Pending.Load()!=1 || w.calls!=1 {t.Fatal("missing blocked entry")}
	w.allow=true
	h.sendR1Entry(entry("ccdd"))
	if w.calls!=1 {t.Fatal("overtook in-flight write")}
	if err:=h.writeR1Ready(a);err!=nil {t.Fatal(err)}
	if h.r1Pending.Load()!=1 {t.Fatal("lost waiting suffix")}
	b:=<-h.queue
	if err:=h.writeR1Ready(b);err!=nil {t.Fatal(err)}
	before:=NQDirectWrites()
	h.sendR1Entry(entry("eeff"))
	if h.r1Pending.Load()!=0 || len(h.queue)!=0 || NQDirectWrites()!=before+1 || w.calls!=2 {
		t.Fatal("idle group crossed writer queue")
	}
	want:=[]string{"aabb","ccdd","eeff"}
	if len(w.writes)!=len(want){t.Fatal(w.writes)}
	for i,s:=range want {if w.writes[i]!=s || w.steps[i]!=2 || w.marks[i]!=protocol.ECT0 {t.Fatal(w.writes,w.steps,w.marks)}}
}

func TestR1OwnedHandoff(t *testing.T) {
    q:=newDatagramQueue(func(){},nil,nil)
    const n=maxDatagramSendQueueLen
    makeBatch:=func(id byte)R1DatagramBatch{
        b:=NewR1DatagramBatch(n)
        buf:=b.R1Storage(n*64)
        for i:=range n {
            d:=buf[i*64:(i+1)*64:(i+1)*64]
            d[0],d[1]=id,byte(i)
            b.Append(d)
        }
        return b
    }
    push:=func(b R1DatagramBatch){
        t.Helper()
        if _,err:=q.addR1(context.Background(),b,nil);err!=nil {t.Fatal(err)}
    }
    first:=makeBatch(1)
    push(first)
    if q.r1Space()!=0 {t.Fatal("unbounded pending batch")}
    q.r1TX.packing=true
    head:=q.Peek()
    if head!=&first.frames[0] || q.Peek()!=head || q.r1Space()!=n {t.Fatal("handoff")}
    // Fill the pending queue before serializing even the first descriptor.
    push(makeBatch(2))
    for id:=byte(1);id<=2;id++ {
        for i:=range n {
            f:=q.Peek()
            if f==nil || len(f.Data)!=64 || f.Data[0]!=id || f.Data[1]!=byte(i) {t.Fatal("order",id,i)}
            q.Pop()
            if i==3 {
                q.r1EndSend()
                if id==1 && (q.r1Space()!=0 || head.Data==nil) {t.Fatal("partial turn returned credits twice")}
                q.r1TX.packing=true
            }
        }
        if id==1 && head.Data==nil {t.Fatal("recycled before serialization")}
        q.r1EndSend()
        if id==1 {
            if head.Data!=nil {t.Fatal("not recycled")}
            q.r1TX.packing=true
            if q.Peek()==nil {t.Fatal("lost second batch")}
            push(r1TestBatch([][]byte{{3}}))
        }
    }
    if f:=q.Peek();f==nil || f.Data[0]!=3 {t.Fatal("lost scalar suffix")}
    q.Pop()
    if q.Peek()!=nil || q.r1Space()!=n {t.Fatal("queue failed to drain")}
}

func TestR1NQDirectSingle(t *testing.T) {
	w:=&nqTestWriter{allow:true}
	h:=newSendQueue(w).(*sendQueue)
	send:=func(text string,step uint16){
		b:=udp.GetPacketBuffer()
		b.Data=append(b.Data,text...)
		h.sendR1Entry(queueEntry{buf:b,gsoSize:step,ecn:protocol.ECT0,nqDirect:true})
	}
	send("ack",3)
	if w.calls!=1 || len(w.writes)!=1 || w.steps[0]!=0 || w.writes[0]!="ack" {t.Fatal("single used GSO")}
	w.allow=false
	send("blocked",0)
	first:=<-h.queue
	w.allow=true
	send("later",0)
	if w.calls!=2 || len(h.queue)!=1 {t.Fatal("single passed blocked writer")}
	if err:=h.writeR1Ready(first);err!=nil {t.Fatal(err)}
	if len(h.queue)>0 {if err:=h.writeR1Ready(<-h.queue);err!=nil {t.Fatal(err)}}
	if len(w.writes)!=3 || w.writes[1]!="blocked" || w.writes[2]!="later" || h.r1Pending.Load()!=0 {
		t.Fatal("lost, reordered or duplicate write",w.writes)
	}
}

func TestR1NQReadyList(t *testing.T) {
    wakes:=0
    q:=newDatagramQueue(func(){wakes++},nil,nil)
    const n=maxDatagramSendQueueLen
    makeBatch:=func(id int)R1DatagramBatch{
        b:=NewR1DatagramBatch(n)
        buf:=b.R1Storage(n*64)
        for i:=range n {
            d:=buf[i*64:(i+1)*64:(i+1)*64]
            d[0],d[1]=byte(id),byte(i)
            b.Append(d)
        }
        return b
    }
    push:=func(b R1DatagramBatch) {
        t.Helper()
        if _,err:=q.addR1(context.Background(),b,nil);err!=nil {t.Fatal(err)}
    }
    for i:=range nqReadyBatches {push(makeBatch(i))}
    if wakes!=1 || q.r1Space()!=0 {t.Fatal("redundant wake or scalar bypass",wakes)}
    if q.r1TX.written-q.r1TX.released!=nqReadyBatches*n {t.Fatal("wrong credits")}
    ctx,cancel:=context.WithTimeout(context.Background(),20*time.Millisecond)
    defer cancel()
    if _,err:=q.addR1(ctx,makeBatch(77),nil);!errors.Is(err,context.DeadlineExceeded) {
        t.Fatal("accepted a fifth vector before handoff",err)
    }
    q.r1TX.packing=true
    if q.Peek()==nil || q.r1Space()!=n || q.r1TX.tail!=nil {t.Fatal("did not detach full list")}
    // Fill the next list while the first one is still being serialized.
    for i:=range nqReadyBatches {push(makeBatch(nqReadyBatches+i))}
    if wakes!=1 {t.Fatal("notified the active packer",wakes)}
    if q.r1TX.waiters!=0 || len(q.sent)!=0 {t.Fatal("stale writer wake after timeout")}
    for id:=range 2*nqReadyBatches {
        for i:=range n {
            f:=q.Peek()
            if f==nil || len(f.Data)!=64 || f.Data[0]!=byte(id) || f.Data[1]!=byte(i) {
                t.Fatal("bad vector order",id,i)
            }
            if id==nqReadyBatches && i==0 {push(r1TestBatch([][]byte{{99}}))}
            q.Pop()
            if i==n/2 || i==n-1 {
                q.r1EndSend()
                if id==0 && wakes!=2 {t.Fatal("pending list not re-armed",wakes)}
                q.r1TX.packing=true
            }
        }
    }
    if f:=q.Peek();f==nil || len(f.Data)!=1 || f.Data[0]!=99 {t.Fatal("lost scalar suffix")}
    q.Pop()
    q.r1EndSend()
    if q.Peek()!=nil || q.r1Space()!=n || q.r1TX.active!=nil {t.Fatal("leaked vector credits")}
}

func TestR1NQConsumeWithoutRearm(t *testing.T) {
    wakes:=0
    q:=newDatagramQueue(func(){wakes++},nil,nil)
    const n=maxDatagramSendQueueLen
    push:=func() {
        b:=NewR1PackedBatch(n,n*64)
        var payload [64]byte
        for i:=range n {payload[0]=byte(i);b.AppendParts(nil,payload[:])}
        if _,err:=q.addR1(context.Background(),b,nil);err!=nil {t.Fatal(err)}
    }
    push()
    q.r1TX.packing=true
    if q.Peek()==nil {t.Fatal("missing first vector")}
    push()
    for i:=range 2*n {
        f:=q.Peek()
        if f==nil || f.Data[0]!=byte(i%n) {t.Fatal("lost frame",i)}
        q.Pop()
    }
    q.r1EndSend()
    if wakes!=1 || len(q.sent)!=0 {t.Fatal("redundant wake on empty queue",wakes)}
    push()
    if wakes!=2 {t.Fatal("new data failed to wake idle packer")}
    for range n {q.Pop()}
    q.r1EndSend()
}
