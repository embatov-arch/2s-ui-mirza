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
