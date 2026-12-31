package r1stats

import (
	"fmt"
	"sync/atomic"
)

// Process totals. Count received QUIC DATAGRAM frames before session
// demultiplexing. Session drops count reassembled messages, not fragments.
type Counters struct {
	Reads, Frames, SessionDrops, Peak, Over16 atomic.Uint64
}

var HY2, TUIC Counters

func (c *Counters) Received(n int) {
	c.Reads.Add(1)
	c.Frames.Add(uint64(n))
	if n>16 { c.Over16.Add(1) } // Diagnostic only, former read width.
	for peak:=c.Peak.Load();uint64(n)>peak;peak=c.Peak.Load(){
		if c.Peak.CompareAndSwap(peak,uint64(n)) {break}
	}
}

func Summary(queueDrops uint64) string {
	return fmt.Sprintf("R1_QUIC_RX hy2_reads=%d hy2_frames=%d hy2_session_drops=%d tuic_reads=%d tuic_frames=%d tuic_session_drops=%d queue_drops=%d hy2_peak=%d tuic_peak=%d hy2_over16=%d tuic_over16=%d",
		HY2.Reads.Load(),HY2.Frames.Load(),HY2.SessionDrops.Load(),
		TUIC.Reads.Load(),TUIC.Frames.Load(),TUIC.SessionDrops.Load(),queueDrops,HY2.Peak.Load(),TUIC.Peak.Load(),HY2.Over16.Load(),TUIC.Over16.Load())
}
