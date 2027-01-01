package ackhandler

import (
	"testing"
	"time"

	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/utils"
	"github.com/sagernet/quic-go/internal/wire"
)

func nqTestSender() *sentPacketHandler {
	rtt:=new(utils.RTTStats)
	rtt.UpdateRTT(20*time.Millisecond,0)
	return NewSentPacketHandler(0,1252,rtt,new(utils.ConnectionStats),true,false,nil,
		protocol.PerspectiveServer,false,nil,utils.DefaultLogger).(*sentPacketHandler)
}

func TestR1NQBurstAccounting(t *testing.T) {
	now:=monotime.Now()
	batch,scalar:=nqTestSender(),nqTestSender()
	if batch.NQBeginBurst(now) {t.Fatal("handshake entered application send window")}
	for _,h:=range []*sentPacketHandler{batch,scalar} {
		h.DropPackets(protocol.EncryptionInitial,now)
		h.DropPackets(protocol.EncryptionHandshake,now)
	}
	if !batch.NQBeginBurst(now) {t.Fatal("missing send window")}
	batch.NQEndBurst()
	if batch.connStats.PacketsSent.Load()!=0 || !batch.GetLossDetectionTimeout().IsZero(){t.Fatal("empty turn published traffic")}
	if !batch.NQBeginBurst(now) {t.Fatal("window not reusable")}
	for i:=0;i<7;i++ {
		for _,h:=range []*sentPacketHandler{scalar,batch} {
			pn:=h.PopPacketNumber(protocol.PacketNumberSpaceAppData)
			var frames []Frame
			if i!=3 {frames=[]Frame{{Frame:&wire.DatagramFrame{}}}}
			h.SentPacket(now,pn,protocol.InvalidPacketNumber,nil,frames,protocol.Encryption1RTT,
				protocol.ECNNon,1100,false,false)
		}
		if batch.bytesInFlight!=scalar.bytesInFlight || batch.bytesSent!=scalar.bytesSent ||
			batch.SendMode(now)!=scalar.SendMode(now) {t.Fatal("deferred flight accounting",i)}
	}
	if batch.connStats.PacketsSent.Load()!=0 || !batch.GetLossDetectionTimeout().IsZero(){t.Fatal("published mid-turn")}
	batch.NQEndBurst()
	batch.NQEndBurst()
	if batch.GetLossDetectionTimeout()!=scalar.GetLossDetectionTimeout() || batch.GetLossDetectionTimeout().IsZero() ||
		batch.connStats.PacketsSent.Load()!=7 || batch.connStats.BytesSent.Load()!=7700 ||
		batch.bytesInFlight!=6600 || batch.appDataPackets.numOutstanding!=6 {
		t.Fatal("wrong deadline or aggregate accounting")
	}
}

func TestR1NQControllerBoundary(t *testing.T) {
	h:=nqTestSender()
	now:=monotime.Now()
	h.handshakeConfirmed=true
	h.peerAddressValidated=false
	if h.NQBeginBurst(now) {t.Fatal("unvalidated path")}
	h.peerAddressValidated=true
	h.injectedCongestion=new(injectedCongestionControl)
	if h.NQBeginBurst(now) {t.Fatal("external controller entered Reno window")}
}

func TestR1NQRecordReuse(t *testing.T) {
	h:=nqTestSender()
	p:=getPacket()
	p.SendTime=monotime.Now()
	p.Length=1100
	p.includedInBytesInFlight=true
	p.r1Datagram=true
	p.Frames=[]Frame{{Frame:&wire.PingFrame{}}}
	h.nqRecyclePacket(p)
	h.nq.at=monotime.Now()
	next:=h.nqAcquirePacket()
	if next!=p || next.IsAckEliciting() || next.Length!=0 || !next.SendTime.IsZero() ||
		next.includedInBytesInFlight || next.Frames!=nil || len(h.nqFree)!=0 {t.Fatal("stale packet on reuse")}
	putPacket(next)
	for range nqRecordLimit+5 {
		p:=getPacket()
		p.r1Datagram=true
		h.nqRecyclePacket(p)
	}
	if len(h.nqFree)!=nqRecordLimit {t.Fatal("unbounded record cache")}
}

func TestR1NQAckHistoryGaps(t *testing.T) {
	h:=newSentPacketHistory()
	for _,pn:=range []protocol.PacketNumber{3,4,8,11,12} {
		h.SentPacket(pn,&packet{r1Datagram:true})
	}
	if err:=h.Remove(8);err!=nil {t.Fatal(err)}
	h.DeclareLost(4)
	if h.FirstPacketNumber()!=3 || h.NumOutstanding()!=3 {t.Fatal("lost live prefix")}
	if err:=h.Remove(3);err!=nil {t.Fatal(err)}
	if h.FirstPacketNumber()!=11 || h.NumOutstanding()!=2 {t.Fatal("wrong ACK gap cleanup")}
	for _,pn:=range []protocol.PacketNumber{12,11} {
		if err:=h.Remove(pn);err!=nil {t.Fatal(err)}
	}
	if h.Len()!=0 || h.HasOutstandingPackets(){t.Fatal("history did not drain")}
}
