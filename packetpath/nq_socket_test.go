package quic

import (
    "testing"
    "time"
    "github.com/sagernet/quic-go/internal/protocol"
    "github.com/sagernet/quic-go/internal/udp"
)

type nqTestSocket struct {
    udp.Conn
    ready []udp.Packet
    chunk int
    polls int
    failed bool
}

func (s *nqTestSocket) NQBurst(int) bool {return s.NQBuffered()}
func (s *nqTestSocket) NQBuffered() bool {return !s.failed && len(s.ready)>0}
func (s *nqTestSocket) NQCanPoll() bool {return !s.failed}
func (s *nqTestSocket) NQReadReady() (udp.Packet,bool) {
    s.polls++
    if len(s.ready)==0 {return udp.Packet{},false}
    p:=s.ready[0]
    s.ready=s.ready[1:]
    return p,true
}
func (s *nqTestSocket) R1DrainReady(dst []udp.Packet) int {
    n:=min(len(dst),len(s.ready),s.chunk)
    copy(dst,s.ready[:n])
    s.ready=s.ready[n:]
    return n
}

func nqSocketFixture(t *testing.T) (*nqSocketTurn,*pathReceiver,*nqTestSocket) {
    t.Helper()
    r:=r1TestPath()
    r.id=8
    s:=&nqTestSocket{chunk:maxPacketsToProcess}
    tr:=&Transport{connIDLen:1,handlers:map[protocol.ConnectionID]packetHandler{
        protocol.ParseConnectionID([]byte{1}):r,
    }}
    if tr.nqNewSocketTurn(s,false)!=nil {t.Fatal("shared socket entered dedicated mode")}
    d:=tr.nqNewSocketTurn(s,true)
    p:=r1TestInput(1,0)
    if d.offer(p) {t.Fatal("handshake entered dedicated mode")}
    p.Buffer.Release()
    r.receivedPackets.nqEnable()
    return d,r,s
}

func nqTestOffer(t *testing.T,d *nqSocketTurn,r *pathReceiver) func() {
    t.Helper()
    done:=make(chan bool,1)
    go func(){done<-d.offer(r1TestInput(1,1))}()
    select {
    case <-r.notifyReceivedPacket:
    case <-time.After(time.Second):t.Fatal("no wakeup")
    }
    select {case <-done:t.Fatal("listener resumed while connection owns socket");default:}
    return func(){
        t.Helper()
        select {
        case ok:=<-done:if !ok {t.Fatal("handoff rejected")}
        case <-time.After(time.Second):t.Fatal("listener stranded")
        }
    }
}

func TestR1NQSocketReceiveTurn(t *testing.T) {
    d,r,s:=nqSocketFixture(t)
    for i:=2;i<=2*maxPacketsToProcess;i++ {s.ready=append(s.ready,r1TestInput(1,byte(i)))}
    q:=&r.receivedPackets
    finish:=nqTestOffer(t,d,r)
    q.nqPark() // A handoff raced with sleeping. Don't discard its first packet.
    var items [maxPacketsToProcess]r1Input
    for turn:=range 2 {
        n:=q.r1Take(items[:])
        if n!=len(items) {t.Fatal("wrong turn size",n)}
        for i,p:=range items {
            if p.path!=activePathID || p.packet.data[2]!=byte(turn*len(items)+i+1) {
                t.Fatal("wrong packet order",turn,i)
            }
        }
        r1DiscardInputs(items[:])
    }
    if q.r1Take(items[:])!=0 || s.polls!=2 {t.Fatal("unexpected receive polling",s.polls)}
    if q.nqSocket!=d {t.Fatal("empty read woke the listener during TX")}
    s.ready=[]udp.Packet{r1TestInput(1,99)}
    if q.r1Take(items[:])!=1 || items[0].packet.data[2]!=99 {t.Fatal("missed ACK on next pass")}
    r1DiscardInputs(items[:1])
    q.nqPark()
    finish()
    if q.nqSocket!=nil || !q.Empty() {t.Fatal("reader not released")}
}

func TestR1NQSocketReadFailure(t *testing.T) {
    d,r,s:=nqSocketFixture(t)
    finish:=nqTestOffer(t,d,r)
    q:=&r.receivedPackets
    var items [maxPacketsToProcess]r1Input
    if q.r1Take(items[:])!=1 {t.Fatal("missing initial packet")}
    r1DiscardInputs(items[:1])
    s.failed=true
    if q.r1Take(items[:])!=0 {t.Fatal("read after failure")}
    finish()
    if q.nqSocket!=nil {t.Fatal("listener did not get deferred error")}
}

func TestR1NQSocketCIDRotation(t *testing.T) {
    d,r,s:=nqSocketFixture(t)
    // Distinct live IDs, same path. A foreign peer is covered separately.
    d.tr.handlers[protocol.ParseConnectionID([]byte{2})]=r
    s.ready=[]udp.Packet{r1TestInput(1,2),r1TestInput(2,3),r1TestInput(1,4)}
    q:=&r.receivedPackets
    finish:=nqTestOffer(t,d,r)
    var items [maxPacketsToProcess]r1Input
    n:=q.r1Take(items[:])
    if n!=4 || q.nqSocket!=d || !q.Empty() {t.Fatal("CID rotation returned socket",n)}
    for i,p:=range items[:n] {
        if p.path!=activePathID || p.packet.data[2]!=byte(i+1) {t.Fatal("CID order",i)}
    }
    r1DiscardInputs(items[:n])
    q.nqPark()
    finish()
    a,b:=r1TestInput(1,5),r1TestInput(2,6)
    delete(d.tr.handlers,protocol.ParseConnectionID([]byte{2}))
    if d.receiver([]udp.Packet{a,b})!=nil {t.Fatal("retired CID admitted")}
    a.Buffer.Release()
    b.Buffer.Release()
}

func TestR1NQSocketBacklog(t *testing.T) {
    for _,migrate:=range []bool{false,true} {
        d,r,_:=nqSocketFixture(t)
        q:=&r.receivedPackets
        before:=R1IngressDrops()
        for i:=range protocol.MaxConnUnprocessedPackets {
            if !q.Push(r1Incoming(r1TestInput(1,byte(i))),r) {t.Fatal("early overflow")}
        }
        finish:=nqTestOffer(t,d,r)
        want:=pathID(activePathID)
        if migrate {
            q.SwapActive(&pathReceiver{Conn:r.Conn,id:9})
            want=r.id
        }
        var items [maxPacketsToProcess]r1Input
        seen:=0
        for seen<protocol.MaxConnUnprocessedPackets+1 {
            n:=q.r1Take(items[:])
            if n==0 {t.Fatal("stranded prefix",seen)}
            for _,p:=range items[:n] {
                seq:=byte(seen)
                if seen==protocol.MaxConnUnprocessedPackets {seq=1}
                if p.packet.data[2]!=seq || p.path!=want {t.Fatal("reordered backlog",seen)}
                seen++
            }
            r1DiscardInputs(items[:n])
        }
        q.nqPark()
        finish()
        if seen!=protocol.MaxConnUnprocessedPackets+1 || !q.Empty() || R1IngressDrops()!=before {
            t.Fatal("lost or duplicated handoff",seen)
        }
    }
}

func TestR1NQSocketBoundedDrain(t *testing.T) {
    d,r,s:=nqSocketFixture(t)
    c:=r.Conn
    c.config=&Config{EnableDatagrams:true}
    c.handshakeConfirmed=true
    c.datagramQueue=newDatagramQueue(func(){},nil,nil)
    c.sendingScheduled=make(chan struct{},1)
    finish:=nqTestOffer(t,d,r)
    var items [maxPacketsToProcess]r1Input
    if c.receivedPackets.r1Take(items[:])!=1 {t.Fatal("missing initial packet")}
    r1DiscardInputs(items[:1])
    c.datagramQueue.r1RX.fullVector=true
    if c.nqContinueRX(maxPacketsToProcess) || s.polls!=0 {t.Fatal("polled for a future message")}
    s.ready=[]udp.Packet{r1TestInput(1,2)}
    c.sendingScheduled<-struct{}{}
    if c.nqContinueRX(maxPacketsToProcess) {t.Fatal("ignored pending write")}
    <-c.sendingScheduled
    if c.nqContinueRX(nqMaxRXVectors*maxPacketsToProcess) {t.Fatal("ignored fairness limit")}
    if !c.nqContinueRX(maxPacketsToProcess) || c.nqContinueRX(maxPacketsToProcess) {
        t.Fatal("continuation must consume one delivery credit")
    }
    if c.receivedPackets.r1Take(items[:])!=1 {t.Fatal("lost buffered message")}
    r1DiscardInputs(items[:1])
    c.receivedPackets.nqPark()
    finish()
}

func TestR1NQSocketMixedPeers(t *testing.T) {
    d,r,s:=nqSocketFixture(t)
    other:=r1TestPath()
    d.tr.handlers[protocol.ParseConnectionID([]byte{2})]=other
    s.ready=[]udp.Packet{r1TestInput(2,2),r1TestInput(1,3)}
    finish:=nqTestOffer(t,d,r)
    var items [maxPacketsToProcess]r1Input
    if n:=r.receivedPackets.r1Take(items[:]);n!=0 {t.Fatal("cross-connection dispatch",n)}
    finish()
    for path,want:=range map[*pathReceiver][]byte{r:{1,3},other:{2}} {
        n:=path.receivedPackets.r1Take(items[:])
        if n!=len(want) {t.Fatal("lost packets",n,len(want))}
        for i,v:=range want {if items[i].packet.data[2]!=v {t.Fatal("reordered packets")}}
        r1DiscardInputs(items[:n])
    }
}

func TestR1NQSocketRelease(t *testing.T) {
    for _,mode:=range []string{"close","migrate","park"} {
        d,r,_:=nqSocketFixture(t)
        finish:=nqTestOffer(t,d,r)
        q:=&r.receivedPackets
        var items [maxPacketsToProcess]r1Input
        switch mode {
        case "close":
            q.Clear()
        case "migrate":
            q.SwapActive(&pathReceiver{Conn:r.Conn,id:9})
            if q.r1Take(items[:])!=1 || items[0].path!=r.id {t.Fatal("old path dropped")}
            r1DiscardInputs(items[:1])
        case "park":
            if q.r1Take(items[:])!=1 {t.Fatal("missing packet")}
            r1DiscardInputs(items[:1])
            q.nqPark()
        }
        finish()
        if !q.Empty() || q.nqSocket!=nil {t.Fatal("incomplete handback",mode)}
    }
}
