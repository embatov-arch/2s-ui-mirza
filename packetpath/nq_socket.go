package quic

import (
    "sync/atomic"

    "github.com/sagernet/quic-go/internal/udp"
    "github.com/sagernet/quic-go/internal/wire"
)

// The listener remains the only blocking reader. A dedicated socket can
// lend its buffered recvmmsg slots and GRO cursor to the connection while
// it is running. It never waits for a new packet in the connection loop.
type nqSocketReader interface {
    r1ReadyReader
    NQCanPoll() bool
    NQBuffered() bool
    NQBurst(int) bool
    NQReadReady() (udp.Packet, bool)
}

type nqSocketTurn struct {
    tr *Transport
    reader nqSocketReader
    returned chan struct{}
    group [maxPacketsToProcess]udp.Packet
    n int
}

var nqTurns, nqLoopPackets, nqLoopMisses, nqRedirects atomic.Uint64

func NQSocketCounts() (uint64,uint64,uint64,uint64) {
    return nqTurns.Load(),nqLoopPackets.Load(),nqLoopMisses.Load(),nqRedirects.Load()
}

func (t *Transport) nqNewSocketTurn(conn udp.Conn,dedicated bool) *nqSocketTurn {
    if !dedicated || t.PacketCodec!=nil || t.PacketInterceptor!=nil {return nil}
    reader,ok:=conn.(nqSocketReader)
    if !ok || !reader.NQCanPoll() {return nil}
    return &nqSocketTurn{tr:t,reader:reader,returned:make(chan struct{},1)}
}

var nqCIDBatches, nqBehindQueue, nqExtraRX atomic.Uint64

func NQReceiveCounts() (uint64,uint64,uint64) {
    return nqCIDBatches.Load(),nqBehindQueue.Load(),nqExtraRX.Load()
}

// A peer can rotate its destination CID in the middle of a GRO or
// recvmmsg batch. Verify every run against the live transport map.
// A retired CID, long header or different path goes to normal dispatch.
func (d *nqSocketTurn) receiver(group []udp.Packet) *pathReceiver {
    var receiver *pathReceiver
    rotated:=false
    for len(group)>0 {
        n:=r1ShortRun(group,d.tr.connIDLen)
        if n==0 {return nil}
        id,err:=wire.ParseConnectionID(group[0].Data,d.tr.connIDLen)
        if err!=nil {return nil}
        handler,_:=(*packetHandlerMap)(d.tr).Get(id)
        owner,ok:=handler.(interface{nqReceiver() *pathReceiver})
        if !ok {return nil}
        r:=owner.nqReceiver()
        if r==nil || (receiver!=nil && receiver!=r) {return nil}
        if receiver!=nil {rotated=true}
        receiver=r
        group=group[n:]
    }
    if rotated {nqCIDBatches.Add(1)}
    return receiver
}

// Continue only when the previous vector was delivered to an active
// DATAGRAM consumer and the dedicated reader still owns buffered data.
// Do not poll for more traffic or delay scheduled application writes.
const nqMaxRXVectors = 4

func (c *Conn) nqContinueRX(budget int) bool {
    if budget>=nqMaxRXVectors*maxPacketsToProcess || !c.handshakeConfirmed ||
        !c.config.EnableDatagrams || !c.datagramQueue.r1RX.fullVector ||
        len(c.sendingScheduled)>0 {return false}
    q:=&c.receivedPackets
    q.mx.Lock()
    d:=q.nqSocket
    ready:=d!=nil && d.n==0 && q.nqEmptyLocked() && d.reader.NQBuffered()
    q.mx.Unlock()
    if ready {
        c.datagramQueue.r1RX.fullVector=false
        nqExtraRX.Add(1)
    }
    return ready
}

// Publish the first packet under the same lock as the ordinary receive
// queue. After publication only the connection can access d or the socket
// read cursor, until the corresponding return is received on the channel.
func (d *nqSocketTurn) offer(p udp.Packet) bool {
    d.group[0]=p
    r:=d.receiver(d.group[:1])
    if r==nil {d.group[0]=udp.Packet{};return false}
    q:=&r.receivedPackets
    q.mx.Lock()
    if !q.nqEnabled || q.active!=r || q.nqSocket!=nil {
        q.mx.Unlock()
        d.group[0]=udp.Packet{}
        return false
    }
    // After a redirect the dispatcher may already have queued a prefix.
    // Park the sole reader here instead of feeding the queue until full.
    // r1Take drains that prefix before touching this socket cursor.
    if !q.nqEmptyLocked() {nqBehindQueue.Add(1)}
    d.n=1
    q.nqSocket=d
    q.mx.Unlock()
    nqTurns.Add(1)
    select {case r.notifyReceivedPacket<-struct{}{}:default:}
    <-d.returned
    if d.n>0 {
        // Preserve wire order if the next batch belongs to another peer.
        d.tr.r1DispatchReady(d.group[:d.n])
        clear(d.group[:d.n])
        d.n=0
    }
    return true
}

func (q *receivedPacketQueue) nqReturnLocked() {
    d:=q.nqSocket
    if d==nil {return}
    q.nqSocket=nil
    d.returned<-struct{}{}
}

func (q *receivedPacketQueue) nqEnable() {
    q.mx.Lock()
    q.nqEnabled=true
    q.mx.Unlock()
}

// Called before sleeping. If a new handoff raced with this turn, its
// first packet and notification must remain available for the next turn.
func (q *receivedPacketQueue) nqPark() {
    q.mx.Lock()
    if d:=q.nqSocket;d!=nil {
        if d.n==0 {
            q.nqReturnLocked()
        } else {
            // A side-path packet can consume the initial notification.
            // Re-arm the pending first packet before entering select.
            select {case q.active.notifyReceivedPacket<-struct{}{}:default:}
        }
    }
    q.mx.Unlock()
}

func (q *receivedPacketQueue) nqStopLocked() {
    q.nqEnabled=false
    if d:=q.nqSocket;d!=nil {
        if d.n!=0 {
            d.group[0].Buffer.Release()
            d.group[0]=udp.Packet{}
            d.n=0
        }
        q.nqReturnLocked()
    }
}

// Called after moving the older GRO and main queue prefix to the side
// queue. The parked socket packet is last on the previous path.
func (q *receivedPacketQueue) nqSwitchLocked(prev *pathReceiver) {
    if d:=q.nqSocket;d!=nil {
        if d.n!=0 {
            q.side.PushBack(sidePacket{receivedPacket:r1Incoming(d.group[0]),source:prev})
            d.group[0]=udp.Packet{}
            d.n=0
        }
        q.nqReturnLocked()
    }
}

// Only Conn.run calls take, SwapActive, park and Clear. One nonblocking
// refill per receive pass, then drain only data already in userspace.
// Extra GRO vectors consume only entries already buffered in userspace.
func (d *nqSocketTurn) take(q *receivedPacketQueue,active *pathReceiver,dst []r1Input) int {
    n:=d.n
    if n==0 && len(dst)==maxPacketsToProcess {
        p,ok:=d.reader.NQReadReady()
        if !ok {
            nqLoopMisses.Add(1)
            // EAGAIN ends this RX pass, not the socket turn. If TX
            // can still progress, the next pass reads ACKs directly.
            // Conn.run hands back the socket before its blocking select.
            // A deferred read error must reach the listener immediately.
            if !d.reader.NQCanPoll() {q.nqPark()}
            return 0
        }
        d.group[0]=p
        n=1
    }
    n+=d.reader.R1DrainReady(d.group[n:len(dst)])
    if n==0 {return 0}
    if d.receiver(d.group[:n])!=active {
        nqRedirects.Add(1)
        q.mx.Lock()
        d.n=n
        q.nqReturnLocked()
        q.mx.Unlock()
        return 0
    }
    for i,p:=range d.group[:n] {
        dst[i]=r1Input{packet:r1Incoming(p),path:activePathID}
    }
    clear(d.group[:n])
    d.n=0
    nqLoopPackets.Add(uint64(n))
    return n
}
