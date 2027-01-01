package ackhandler

import (
	"testing"
	"github.com/sagernet/quic-go/internal/wire"
)

type r1LossCounter struct {lost int}
func (*r1LossCounter) OnAcked(wire.Frame) {}
func (c *r1LossCounter) OnLost(wire.Frame) {c.lost++}

func TestR1DatagramHistory(t *testing.T) {
	h:=new(sentPacketHandler)
	p:=getPacket()
	d:=&wire.DatagramFrame{Data:[]byte{1,2,3}}
	frames:=[]Frame{{Frame:d},{Frame:d}}
	p.r1RecordFrames(frames)
	if !p.IsAckEliciting() || !p.Outstanding() || p.Frames!=nil {
		t.Fatal("DATAGRAM history lost flight accounting or retained a vector")
	}
	// The packer is free to reuse the frame slots before the loss report.
	counter:=new(r1LossCounter)
	frames[0]=Frame{Frame:&wire.PingFrame{},Handler:counter}
	h.queueFramesForRetransmission(p)
	if p.Outstanding() || p.IsAckEliciting() || counter.lost!=0 {
		t.Fatal("replayed DATAGRAM or referenced reused storage")
	}
	p.r1RecordFrames(nil)
	if p.IsAckEliciting(){t.Fatal("ACK-only packet inherited DATAGRAM state")}
	putPacket(p)
}

func TestR1MixedFrameHistory(t *testing.T) {
	counter:=new(r1LossCounter)
	p:=getPacket()
	defer putPacket(p)
	ping:=&wire.PingFrame{}
	d:=&wire.DatagramFrame{}
	frames:=[]Frame{{Frame:ping,Handler:counter},{Frame:d},{Frame:d}}
	p.r1RecordFrames(frames)
	if len(p.Frames)!=1 || p.Frames[0].Frame!=ping || frames[1].Frame!=nil || frames[2].Frame!=nil {
		t.Fatal("lost control frame or retained DATAGRAM suffix")
	}
	h:=new(sentPacketHandler)
	h.queueFramesForRetransmission(p)
	if counter.lost!=1 || p.Outstanding(){t.Fatal("control loss delivery",counter.lost)}
	p.r1RecordFrames([]Frame{{Frame:d,Handler:counter}})
	h.queueFramesForRetransmission(p)
	if counter.lost!=2 {t.Fatal("discarded explicit frame handler")}
}
