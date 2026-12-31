package r1stats

import (
	"fmt"
	"sync/atomic"
)

// Process totals. Count received QUIC DATAGRAM frames before session
// demultiplexing. Session drops count reassembled messages, not fragments.
type Counters struct {
	Reads, Frames, SessionDrops atomic.Uint64
}

var HY2, TUIC Counters

func (c *Counters) Received(n int) {
	c.Reads.Add(1)
	c.Frames.Add(uint64(n))
}

func Summary(queueDrops uint64) string {
	return fmt.Sprintf("R1_QUIC_RX hy2_reads=%d hy2_frames=%d hy2_session_drops=%d tuic_reads=%d tuic_frames=%d tuic_session_drops=%d queue_drops=%d",
		HY2.Reads.Load(),HY2.Frames.Load(),HY2.SessionDrops.Load(),
		TUIC.Reads.Load(),TUIC.Frames.Load(),TUIC.SessionDrops.Load(),queueDrops)
}
