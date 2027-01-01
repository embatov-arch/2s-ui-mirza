package ackhandler

import (
	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
)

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
