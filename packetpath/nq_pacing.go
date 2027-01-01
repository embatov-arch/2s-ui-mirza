package congestion

import (
	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
)

// One connection-loop send turn has one timestamp. No ACK, MTU update or
// migration is processed inside it. Snapshot Reno's existing token budget
// and charge only the bytes the packet builder actually accepted.
type nqPacingWindow struct {
	at monotime.Time
	credit, used protocol.ByteCount
}

func (c *renoSender) NQBeginBurst(now monotime.Time) {
	c.nq=nqPacingWindow{at:now, credit:c.pacer.Budget(now,c.pacingRate())}
}

func (c *renoSender) NQEndBurst() {
	if c.nq.used>0 {
		c.pacer.nqDebit(c.nq.at,c.nq.used,c.nq.credit)
	}
	c.nq=nqPacingWindow{}
}
