package quic

import (
    "errors"

    "github.com/sagernet/quic-go/internal/ackhandler"
    "github.com/sagernet/quic-go/internal/monotime"
    "github.com/sagernet/quic-go/internal/protocol"
    "github.com/sagernet/quic-go/internal/udp"
    "github.com/sagernet/quic-go/internal/wire"
)

// As in ngtcp2_conn_write_aggregate_pkt2, the first packet fixes the
// segment size. Preserve NQ's ability to aggregate unpadded equal sizes.
// Reserve room for per-segment codec expansion, including previous packets.
func (s *r1Series) nqRoom(left, extra protocol.ByteCount) int {
    if s.count<1 || s.count>=r1MaxSegments || s.step==0 || s.tail!=0 || extra<0 {return 0}
    left-=protocol.ByteCount(s.count)*extra
    if left<=0 {return 0}
    return min(r1MaxSegments-s.count,int(left/(protocol.ByteCount(s.step)+extra)))
}

// A lone DATAGRAM can omit its length. Short frames can share a packet
// and must go through the general packer, as must any ambiguous MTU case.
func nqFits(f *wire.DatagramFrame, limit,peer,want protocol.ByteCount, v protocol.Version) bool {
    n:=protocol.ByteCount(len(f.Data))+1
    return n==want && n>=4 && n<=limit && n>limit/2 && f.Length(v)<=peer
}

// Only a detached owned vector can supply a contiguous DATAGRAM frame.
// Keep the original application slice unchanged for the general packer.
// Pop retires the block until r1EndSend, after the last group is sealed.
func (p *packetPacker) nqPlaintext(f *wire.DatagramFrame) []byte {
    if p.datagramQueue==nil || len(f.Data)==0 {return nil}
    q:=&p.datagramQueue.r1TX
    b:=q.active
    if b==nil || !b.packed || q.next==q.end {return nil}
    i:=len(b.frames)-int(q.end-q.next)
    if &b.frames[i]!=f {return nil}
    off:=int(b.offsets[i])
    end:=off+1+len(f.Data)
    if end>b.size || &b.data[off+1]!=&f.Data[0] {return nil}
    return b.data[off:end:end]
}

func (p *packetPacker) nqWrite(buf *udp.PacketBuffer, s sealer, id protocol.ConnectionID,
    pn protocol.PacketNumber, width protocol.PacketNumberLen, kp protocol.KeyPhaseBit,
    f *wire.DatagramFrame, size protocol.ByteCount, v protocol.Version) error {
    start:=len(buf.Data)
    if size<=0 || size>buf.Cap()-buf.Len() {return errors.New("NQ: short aggregate buffer")}
    raw,err:=wire.AppendShortHeader(buf.Data[start:start:start+int(size)],id,pn,width,kp)
    if err!=nil {return err}
    off:=protocol.ByteCount(len(raw))
    if protocol.ByteCount(len(raw)+1+len(f.Data)+s.Overhead())!=size {return errors.New("NQ: segment size changed")}
    plain:=p.nqPlaintext(f)
    if plain==nil {
        frame:=wire.DatagramFrame{Data:f.Data}
        raw,err=frame.Append(raw,v)
        if err!=nil {return err}
        plain=raw[off:]
    } else {
        raw=raw[:len(raw)+len(plain)]
    }
    raw=p.encryptPacketFrom(raw,plain,s,pn,off,protocol.ByteCount(width))
    buf.Data=buf.Data[:start+len(raw)]
    return nil
}

// Run only in the connection's GSO turn after normal ACK and control
// selection at this timestamp. No incoming event is handled mid-run.
// Never wait for another writer. Recheck stream/control work at each
// owned batch boundary, at most 32 packets apart.
func (c *Conn) nqFill(buf *udp.PacketBuffer, series *r1Series, limit,extra protocol.ByteCount,
    ecn protocol.ECN, now monotime.Time) (protocol.ECN,bool,error) {
    if !c.handshakeConfirmed || !c.config.EnableDatagrams || c.qlogger!=nil || c.logger.Debug() {
        return ecn,false,nil
    }
    q:=&c.datagramQueue.r1TX
    if q.active==nil || !q.packing {return ecn,false,nil}
    p,ok:=c.packer.(*packetPacker)
    if !ok || p.datagramQueue!=c.datagramQueue || p.framer.HasData() ||
        p.retransmissionQueue.HasData(protocol.Encryption1RTT) {return ecn,false,nil}
    n:=min(int(q.end-q.next),series.nqRoom(buf.Cap()-buf.Len(),extra))
    if n==0 {return ecn,false,nil}
    s,err:=p.cryptoSetup.Get1RTTSealer()
    if err!=nil {return ecn,false,err}
    size:=protocol.ByteCount(series.step)
    id:=c.connIDManager.activeConnectionID
    overhead:=protocol.ByteCount(s.Overhead())
    for range n {
        if c.connIDManager.shouldUpdateConnID() {break}
        pn,width:=p.pnManager.PeekPacketNumber(protocol.PacketNumberSpaceAppData)
        hdr:=wire.ShortHeaderLen(id,width)
        f:=p.datagramQueue.Peek()
        if f==nil || !nqFits(f,limit-hdr-overhead,p.maxDatagramFrameSize,size-hdr-overhead,c.version) {break}
        kp:=s.KeyPhase()
        if err:=p.nqWrite(buf,s,id,pn,width,kp,f,size,c.version);err!=nil {return ecn,false,err}
        if p.pnManager.PopPacketNumber(protocol.PacketNumberSpaceAppData)!=pn {
            return ecn,false,errors.New("NQ: unexpected packet number")
        }
        f.DataLenPresent=false
        p.datagramQueue.Pop()
        p.peekTimes=0
        p.numNonAckElicitingAcks=0
        p.r1Single[0]=ackhandler.Frame{Frame:f}
        c.registerPackedShortHeaderPacket(shortHeaderPacket{
            PacketNumber:pn, PacketNumberLen:width, KeyPhase:kp, DestConnID:id,
            Frames:p.r1Single[:], Length:size,
        },ecn,now)
        series.count++
        mode:=c.sentPacketHandler.SendMode(now)
        next:=c.sentPacketHandler.ECNMode(true)
        if mode==ackhandler.SendPacingLimited {c.resetPacingDeadline()}
        if mode!=ackhandler.SendAny || next!=ecn {return next,mode!=ackhandler.SendAny,nil}
    }
    return ecn,false,nil
}
