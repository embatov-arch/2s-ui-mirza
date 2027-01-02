package quic

import (
    "context"
    "errors"
    "testing"
    "time"
)

func nqTestStart(t *testing.T,ctx context.Context, next func(int)(R1DatagramBatch,error)) (*datagramQueue,<-chan struct{},<-chan error) {
    t.Helper()
    wake:=make(chan struct{},1)
    h:=newDatagramQueue(func(){select {case wake<-struct{}{}:default:}},nil,nil)
    done:=make(chan error,1)
    go func(){done<-h.nqProduce(ctx,next,func()int{return 1200})}()
    select {
    case <-wake:
    case <-time.After(time.Second): t.Fatal("registration did not wake the connection")
    }
    return h,wake,done
}

func nqTestSendTurn(h *datagramQueue) {
    h.r1TX.packing=true
    h.r1TX.pullEnabled=true
    h.r1TX.pullLeft=nqReadyBatches
}

func nqTestCompletion(t *testing.T,done <-chan error,want error) {
    t.Helper()
    select {
    case err:=<-done: if !errors.Is(err,want) {t.Fatalf("producer returned %v, want %v",err,want)}
    case <-time.After(time.Second):t.Fatal("producer did not stop")
    }
}

func TestR1NQProducerOrder(t *testing.T) {
    ctx,cancel:=context.WithCancel(context.Background())
    defer cancel()
    calls:=0
    var h *datagramQueue
    next:=func(limit int)(R1DatagramBatch,error) {
        if limit!=1200 || !h.sendMx.TryLock() {t.Fatal("called under lock or wrong payload limit")}
        h.sendMx.Unlock()
        calls++
        if calls>nqReadyBatches {return R1DatagramBatch{},nil}
        b:=NewR1PackedBatch(maxDatagramSendQueueLen,64*maxDatagramSendQueueLen)
        var payload [64]byte
        for i:=range maxDatagramSendQueueLen {
            payload[0],payload[1]=byte(calls),byte(i)
            b.AppendParts(nil,payload[:])
        }
        return b,nil
    }
    h0,wake,done:=nqTestStart(t,ctx,next)
    h=h0
    if h.Peek()!=nil || calls!=0 {t.Fatal("produced outside SendAny")}
    if err:=h.nqProduce(ctx,next,func()int{return 1200});!errors.Is(err,errNQProducerBusy) {
        t.Fatal("duplicate registration",err)
    }
    b:=NewR1DatagramBatch(1)
    b.Append([]byte{77})
    if _,err:=h.addR1(ctx,b,nil);err!=nil {t.Fatal(err)}
    <-wake
    nqTestSendTurn(h)
    if f:=h.Peek();f==nil || f.Data[0]!=77 || calls!=0 {t.Fatal("passed an older queued frame")}
    h.Pop()
    for block:=1;block<=nqReadyBatches;block++ {
        for i:=range maxDatagramSendQueueLen {
            f:=h.Peek()
            if f==nil || f!=h.Peek() || f.Data[0]!=byte(block) || f.Data[1]!=byte(i) {
                t.Fatal("reordered or repeated source",block,i)
            }
            h.Pop()
        }
    }
    if h.Peek()!=nil || calls!=nqReadyBatches || len(wake)!=0 {t.Fatal("exceeded turn budget")}
    h.r1EndSend()
    select {case <-wake:default:t.Fatal("no resume after yielding")}
    nqTestSendTurn(h)
    if h.Peek()!=nil || calls!=nqReadyBatches+1 {t.Fatal("source did not end")}
    select {case <-done:t.Fatal("finished before send cleanup");default:}
    h.r1EndSend()
    nqTestCompletion(t,done,nil)
    if h.r1TX.retired!=nil || h.r1TX.source.Load()!=nil || h.r1Space()!=maxDatagramSendQueueLen {
        t.Fatal("leaked producer state")
    }
}

func TestR1NQProducerCancel(t *testing.T) {
    for _,mode:=range []string{"idle","callback","close","error","oversize","count"} {
        t.Run(mode,func(t *testing.T) {
            ctx,cancel:=context.WithCancel(context.Background())
            defer cancel()
            stop:=errors.New("source stopped")
            h,_,done:=nqTestStart(t,ctx,func(int)(R1DatagramBatch,error){
                b:=NewR1DatagramBatch(1)
                switch mode {
                case "callback":cancel();b.Append([]byte{1})
                case "oversize":b.Append(make([]byte,1201))
                case "count":for range maxDatagramSendQueueLen+1 {b.Append([]byte{1})}
                default:return b,stop
                }
                return b,nil
            })
            switch mode {
            case "idle":cancel()
            case "close":h.CloseWithError(stop)
            default:
                nqTestSendTurn(h)
                if h.Peek()!=nil {t.Fatal("accepted rejected payload")}
                h.r1EndSend()
            }
            select {
            case err:=<-done:
                switch mode {
                case "idle","callback":if !errors.Is(err,context.Canceled){t.Fatal(err)}
                case "oversize":var large *DatagramTooLargeError; if !errors.As(err,&large) {t.Fatal(err)}
                case "count":if err==nil {t.Fatal("oversized batch accepted")}
                default:if !errors.Is(err,stop) {t.Fatal(err)}
                }
            case <-time.After(time.Second):t.Fatal("producer stuck")
            }
            if h.r1TX.source.Load()!=nil || h.r1TX.filling {t.Fatal("source still registered")}
        })
    }
}

func TestR1NQFiniteProducer(t *testing.T) {
    ctx,cancel:=context.WithCancel(context.Background())
    defer cancel()
    calls:=0
    h,_,done:=nqTestStart(t,ctx,func(int)(R1DatagramBatch,error){
        calls++
        b:=NewR1PackedBatch(2,1200)
        b.AppendParts(nil,make([]byte,600))
        b.AppendParts([]byte{77},make([]byte,599))
        b.FinishProducer()
        return b,nil
    })
    nqTestSendTurn(h)
    if h.Peek()==nil {t.Fatal("empty finite producer")}
    h.Pop()
    h.r1EndSend()
    nqTestCompletion(t,done,nil)
    nqTestSendTurn(h)
    if f:=h.Peek();f==nil || f.Data[0]!=77 {t.Fatal("lost paced suffix")}
    h.Pop()
    if h.Peek()!=nil || calls!=1 || h.r1TX.source.Load()!=nil {t.Fatal("producer not retired")}
    h.r1EndSend()
}

func TestR1NQProducerReuse(t *testing.T) {
    ctx,cancel:=context.WithCancel(context.Background())
    defer cancel()
    wake:=make(chan struct{},1)
    h:=newDatagramQueue(func(){wake<-struct{}{}},nil,nil)
    var first *nqProducer
    for i:=range 5 {
        var want error
        if i%2==0 {want=errors.New("source error")}
        done:=make(chan error,1)
        go func(){done<-h.nqProduce(ctx,func(int)(R1DatagramBatch,error){
            if want!=nil {return R1DatagramBatch{},want}
            b:=NewR1PackedBatch(3,3300)
            for range 3 {b.AppendParts([]byte{byte(i)},make([]byte,1099))}
            b.FinishProducer()
            return b,nil
        },func()int{return 1200})}()
        select {case <-wake:case <-time.After(time.Second):t.Fatal("no producer wake")}
        nqTestSendTurn(h)
        p:=r1TestPacker(h)
        if want==nil {
            for range 3 {
                frame:=h.Peek()
                if frame==nil {t.Fatal("missing short batch")}
                plain:=p.nqPlaintext(frame)
                if len(plain)!=1101 || plain[0]!=0x30 || plain[1]!=byte(i) || &plain[1]!=&frame.Data[0] {
                    t.Fatal("short vector no longer uses owned source")
                }
                h.Pop()
            }
        }
        if h.Peek()!=nil {t.Fatal("unexpected data")}
        h.r1EndSend()
        nqTestCompletion(t,done,want)
        spare:=h.r1TX.spare.Load()
        if spare==nil || spare.ctx!=nil || spare.next!=nil || spare.limit!=nil ||
            spare.result!=nil || len(spare.done)!=0 {t.Fatal("retained application state")}
        if i==0 {first=spare} else if first!=spare {t.Fatal("unnecessary allocation")}
    }
}
