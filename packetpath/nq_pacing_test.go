package congestion

import (
	"testing"
	"time"

	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/utils"
)

// Compare the batched calculation with scalar Reno after each admission.
// The scalar sender uses the same public methods with no active burst.
func TestR1NQPacingParity(t *testing.T) {
	for _,rtt:=range []time.Duration{80*time.Microsecond,65*time.Millisecond} {
		stats:=new(utils.RTTStats)
		stats.UpdateRTT(rtt,0)
		one:=NewRenoSender(stats,1232,nil)
		burst:=NewRenoSender(stats,1232,nil)
		now:=monotime.Now()
		pn:=protocol.PacketNumber(0)
		for turn:=0;turn<8;turn++ {
			if turn==4 {
				one.SetMaxDatagramSize(1400)
				burst.SetMaxDatagramSize(1400)
			}
			burst.NQBeginBurst(now)
			for i:=0;i<64;i++ {
				ok:=one.HasPacingBudget(now)
				if ok!=burst.HasPacingBudget(now) {t.Fatalf("budget mismatch at turn %d packet %d",turn,i)}
				if !ok {
					if one.TimeUntilSend()!=burst.TimeUntilSend() {t.Fatal("pacing deadline before flush")}
					break
				}
				size:=protocol.ByteCount(1091+i%90)
				elicits:=i%7!=0
				one.OnPacketSent(now,pn,size,elicits)
				burst.OnPacketSent(now,pn,size,elicits)
				pn++
			}
			burst.NQEndBurst()
			if *one.pacer!=*burst.pacer || one.TimeUntilSend()!=burst.TimeUntilSend() ||
				one.largestSentPacketNumber!=burst.largestSentPacketNumber {t.Fatal("different state after burst",turn)}
			now=now.Add(time.Duration(turn+1)*time.Millisecond)
		}
	}
}

func TestR1NQEmptyPacingBurst(t *testing.T) {
	c:=NewRenoSender(new(utils.RTTStats),1252,nil)
	now:=monotime.Now()
	before:=*c.pacer
	c.NQBeginBurst(now)
	c.NQEndBurst()
	c.NQBeginBurst(now)
	c.OnPacketSent(now,1,80,false)
	c.NQEndBurst()
	if *c.pacer!=before {t.Fatal("empty or ACK-only send consumed budget")}
}
