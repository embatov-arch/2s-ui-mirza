package quic

import (
	"context"
	"errors"

	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/wire"
)

// Match SendDatagram's peer and current path limits, including the frame length.
func (c *Conn) R1DatagramLimit() int {
	size := c.peerMaxDatagramFrameSize(c.peerParams.Load())
	if size <= 1 { return 0 }
	f := wire.DatagramFrame{DataLenPresent:true}
	return int(min(f.MaxDataLen(size,c.version), protocol.ByteCount(c.maxPayloadSizeEstimate.Load())))
}

// Ownership of each independently serialized frame is transferred to QUIC.
// A failure can follow a committed prefix. The caller must not replay it.
func (c *Conn) R1QueueDatagrams(ctx context.Context, data [][]byte) error {
	limit := c.R1DatagramLimit()
	if limit <= 0 { return errors.New("datagram support disabled") }
	for _, b := range data {
		if len(b) > limit { return &DatagramTooLargeError{MaxDatagramPayloadSize:int64(limit)} }
	}
	return c.datagramQueue.addR1(ctx,data)
}

func (h *datagramQueue) addR1(ctx context.Context, data [][]byte) error {
	for len(data) > 0 {
		if err := ctx.Err(); err != nil { return err }
		h.sendMx.Lock()
		select {
		case <-h.closed:
			h.sendMx.Unlock()
			return h.closeErr
		default:
		}
		n := min(len(data), maxDatagramSendQueueLen-int(h.sendQueue.Len()))
		if n > 0 {
			for _, b := range data[:n] {
				h.sendQueue.PushBack(&wire.DatagramFrame{DataLenPresent:true, Data:b})
			}
			h.sendMx.Unlock()
			h.hasData()
			data = data[n:]
			continue
		}
		// Pop holds sendMx when it signals. Clear stale signals only while full.
		select { case <-h.sent: default: }
		h.sendMx.Unlock()
		select {
		case <-ctx.Done(): return ctx.Err()
		case <-h.closed: return h.closeErr
		case <-h.sent:
		}
	}
	return nil
}
