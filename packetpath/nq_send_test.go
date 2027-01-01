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
