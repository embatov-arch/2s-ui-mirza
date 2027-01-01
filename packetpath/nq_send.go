package ackhandler

import "github.com/sagernet/quic-go/internal/monotime"

// The connection goroutine is the sole owner. Cache at most one GSO
// burst and never hold frames, callbacks or payloads after an ACK.
const nqRecordLimit = 64

func (h *sentPacketHandler) nqAcquirePacket() *packet {
	if n:=len(h.nqFree);n>0 && !h.nq.at.IsZero() {
		p:=h.nqFree[n-1]
		h.nqFree[n-1]=nil
		h.nqFree=h.nqFree[:n-1]
		return p
	}
	return getPacket()
}

func (h *sentPacketHandler) nqRecyclePacket(p *packet) {
	if !p.r1Datagram || len(h.nqFree)>=nqRecordLimit {
		putPacket(p)
		return
	}
	*p=packet{}
	if h.nqFree==nil {h.nqFree=make([]*packet,0,nqRecordLimit)}
	h.nqFree=append(h.nqFree,p)
}

// Only the connection loop touches this state. Per-packet flight accounting,
// packet numbers, ECN and congestion-window checks stay in the normal path.
type nqSendWindow struct {
	at monotime.Time
	bytes, packets uint64
	armLoss bool
}

func (h *sentPacketHandler) NQBeginBurst(now monotime.Time) bool {
	if now.IsZero() || !h.handshakeConfirmed || !h.peerAddressValidated ||
		!h.peerCompletedAddressValidation || h.qlogger!=nil ||
		h.getInjectedCongestionControl()!=nil {
		return false
	}
	h.nq=nqSendWindow{at:now}
	h.congestion.NQBeginBurst(now)
	return true
}

// Commit before the next timer read, ACK, incoming packet or return to the
// event loop, including exits due to an error, pacing or a full send queue.
func (h *sentPacketHandler) NQEndBurst() {
	b:=h.nq
	if b.at.IsZero() {return}
	h.nq=nqSendWindow{}
	h.congestion.NQEndBurst()
	if b.packets!=0 {
		h.connStats.BytesSent.Add(b.bytes)
		h.connStats.PacketsSent.Add(b.packets)
	}
	if b.armLoss {h.setLossDetectionTimer(b.at)}
}
