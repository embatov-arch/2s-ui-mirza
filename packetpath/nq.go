package quic

import "github.com/sagernet/quic-go/internal/monotime"

// NQEngineName identifies this transport while retaining the upstream Go API.
const NQEngineName = "NQ"

// Enter only after the handshake, path selection and MTU probe checks.
// A send turn can end at any point, including a full socket queue or error.
func (c *Conn) nqSend(now monotime.Time) error {
    // Only the ordinary post-handshake SendAny turn may request data.
    // Yield to socket reads, ACK processing and timers after four batches.
    if c.config.EnableDatagrams && c.handshakeConfirmed {
        q:=&c.datagramQueue.r1TX
        q.pullEnabled=true
        q.pullLeft=nqReadyBatches
    }
    if c.config.EnableDatagrams && c.sentPacketHandler.NQBeginBurst(now) {
		defer c.sentPacketHandler.NQEndBurst()
	}
	if caps:=c.conn.capabilities(); caps.GSO {
		return c.sendPacketsWithGSO(now,caps.R1GSOOverhead)
	}
	return c.sendPacketsWithoutGSO(now)
}

// Only consume an RX notification immediately before an unconditional
// receive pass. That pass handles registration/cancellation even with no
// packets and re-signals the queue if it reaches its fairness limit.
func nqTakeWake(ch <-chan struct{}) bool {
    select {
    case <-ch:
        return true
    default:
        return false
    }
}

// For established DATAGRAM connections, process ready RX and TX together.
// A ready turn still performs the normal timeout and congestion checks.
// Defer arming the timer until we actually need to wait for an event.
func (c *Conn) nqReadyTurn(canWrite bool) bool {
    return canWrite && c.handshakeConfirmed && c.config.EnableDatagrams &&
        len(c.undecryptablePacketsToProcess)==0
}
