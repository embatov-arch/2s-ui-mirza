package ackhandler

import "github.com/sagernet/quic-go/internal/wire"

// The packer places DATAGRAMs after all controls. The connection has already
// serialized and logged them. Keep their ACK-eliciting effect in the history
// without keeping the send vector or bytes until an ACK or a loss arrives.
// Frames with callbacks must survive, even if a future sender attaches a
// callback to a DATAGRAM.
func (p *packet) r1RecordFrames(frames []Frame) {
	n:=len(frames)
	for n>0 {
		f:=frames[n-1]
		if _,ok:=f.Frame.(*wire.DatagramFrame); !ok || f.Handler!=nil {break}
		n--
	}
	p.r1Datagram=n<len(frames)
	if p.r1Datagram {clear(frames[n:])}
	if n==0 {
		p.Frames=nil
		return
	}
	p.Frames=frames[:n:n]
}
