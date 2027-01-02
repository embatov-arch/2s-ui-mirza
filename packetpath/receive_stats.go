package r1stats

import (
	"fmt"
	"sync/atomic"
)

// Process totals. Count received QUIC DATAGRAM frames before session
// demultiplexing. Session drops count reassembled messages, not fragments.
type Counters struct {
	Reads, Frames, SessionDrops, Peak, Over16 atomic.Uint64
	Submitted, Fragmented, QueuedFrames, LoopSent atomic.Uint64
}

var HY2, TUIC Counters

// Count successful admissions only. Never count an MTU retry twice.
func (c *Counters) Sent(messages, frames int) {
	c.Submitted.Add(uint64(messages))
	c.QueuedFrames.Add(uint64(frames))
	// The packer groups messages by fragment count.
	if frames > messages { c.Fragmented.Add(uint64(messages)) }
}

func (c *Counters) Received(n int) {
	c.Reads.Add(1)
	c.Frames.Add(uint64(n))
	if n>16 { c.Over16.Add(1) } // Diagnostic only, former read width.
	for peak:=c.Peak.Load();uint64(n)>peak;peak=c.Peak.Load(){
		if c.Peak.CompareAndSwap(peak,uint64(n)) {break}
	}
}

func Summary(queueDrops uint64) string {
	return fmt.Sprintf("R1_QUIC_RX hy2_reads=%d hy2_frames=%d hy2_session_drops=%d tuic_reads=%d tuic_frames=%d tuic_session_drops=%d queue_drops=%d hy2_peak=%d tuic_peak=%d hy2_over16=%d tuic_over16=%d hy2_submitted=%d hy2_fragmented=%d hy2_queued_frames=%d tuic_submitted=%d tuic_fragmented=%d tuic_queued_frames=%d hy2_loop_sent=%d tuic_loop_sent=%d",
		HY2.Reads.Load(),HY2.Frames.Load(),HY2.SessionDrops.Load(),
		TUIC.Reads.Load(),TUIC.Frames.Load(),TUIC.SessionDrops.Load(),queueDrops,HY2.Peak.Load(),TUIC.Peak.Load(),HY2.Over16.Load(),TUIC.Over16.Load(),
		HY2.Submitted.Load(),HY2.Fragmented.Load(),HY2.QueuedFrames.Load(),
		TUIC.Submitted.Load(),TUIC.Fragmented.Load(),TUIC.QueuedFrames.Load(),HY2.LoopSent.Load(),TUIC.LoopSent.Load())
}
