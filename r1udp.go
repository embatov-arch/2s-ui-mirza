package zeptun

import (
	"io"
	"net"
	"os"
	"unsafe"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// The router builds the cache in wire order. Only consume it after outbound
// selection, successful handshake and the decision to use the R1 relay.
func replaySniffed(head N.PacketConn, remote net.PacketConn) error {
	for {
		cached, ok := head.(*bufio.CachedPacketConn)
		if !ok {
			return nil
		}
		head = cached.PacketConn
		packet := cached.ReadCachedPacket()
		if packet == nil {
			continue
		}
		var addr net.Addr = packet.Destination
		if packet.Destination.IsIP() {
			addr = packet.Destination.UDPAddr()
		}
		size := packet.Buffer.Len()
		n, err := remote.WriteTo(packet.Buffer.Bytes(), addr)
		packet.Buffer.Release()
		N.PutPacketBuffer(packet)
		if err != nil {
			return err
		}
		if n != size {
			return io.ErrShortWrite
		}
	}
}

// A synchronous loan. Neither the vector nor any of its capped, read-only
// payloads may be kept after return. A failed batch is never replayed here.
type borrowedWriter interface {
	R1WriteBatch([][]byte, M.Socksaddr) error
}

type protocolSender struct {
	loan borrowedWriter
	owned N.PacketBatchWriter
	options N.ReadWaitOptions
	views [burst][]byte
}

func newProtocolSender(remote net.PacketConn) *protocolSender {
	w := new(protocolSender)
	if loan, ok := remote.(borrowedWriter); ok {
		w.loan = loan
		return w
	}
	// Only use methods explicitly advertised by the outside of a wrapper.
	// In particular never extract its socket or strip address translators.
	if creator, ok := remote.(N.PacketBatchWriteCreator); ok {
		if writer, enabled := creator.CreatePacketBatchWriter(); enabled {
			w.owned = writer
		}
	} else {
		w.owned, _ = remote.(N.PacketBatchWriter)
	}
	if w.owned != nil {
		w.options = N.ReadWaitOptions{FrontHeadroom: N.CalculateFrontHeadroom(remote), RearHeadroom: N.CalculateRearHeadroom(remote)}
	}
	return w
}

func (w *protocolSender) enabled() bool { return w.loan != nil || w.owned != nil }

func (w *protocolSender) flush(p *packets, n int) error {
	if n == 0 { return nil }
	payloads := w.views[:n:n]
	var err error
	if w.loan != nil {
		err = w.loan.R1WriteBatch(payloads, p.dst)
	} else {
		// sing writers own their buffers and may keep them asynchronously.
		buffers := make([]*buf.Buffer, n)
		targets := make([]M.Socksaddr, n)
		for i, data := range payloads {
			b := w.options.NewBufferSize(len(data))
			copy(b.Extend(len(data)), data)
			w.options.PostReturn(b)
			buffers[i], targets[i] = b, p.dst
			p.x.copied.Add(uint64(len(data)))
		}
		err = w.owned.WritePacketBatch(buffers, targets)
	}
	clear(payloads)
	if err == nil {
		p.x.protocolWrites.Add(1)
		p.x.protocolSent.Add(uint64(n))
		p.x.views.Add(uint64(n))
	}
	return err
}

func (w *protocolSender) write(p *packets, frames []span) error {
	n := 0
	for _, frame := range frames {
		data := frame.bytes()
		for {
			size := len(data)
			if frame.segment > 0 { size = min(size, int(frame.segment)) }
			w.views[n] = data[:size:size]
			n++
			if n == len(w.views) {
				if err := w.flush(p, n); err != nil { return err }
				n = 0
			}
			if size == len(data) { break }
			data = data[size:]
		}
	}
	return w.flush(p, n)
}

func packetReader(remote net.PacketConn) (N.PacketBatchReadWaiter, bool) {
	if c, ok := remote.(N.PacketBatchReadWaitCreator); ok {
		return c.CreatePacketBatchReadWaiter()
	}
	r, ok := remote.(N.PacketBatchReadWaiter)
	return r, ok
}

func (p *packets) readProtocol(r N.PacketBatchReadWaiter) error {
	r.InitializeReadWaiter(N.ReadWaitOptions{BatchSize: readWidth})
	// Only reuse descriptor storage when the reader explicitly supports it.
	reader, reusable := r.(interface {
		R1ReadBatchInto([]*buf.Buffer, []M.Socksaddr) ([]*buf.Buffer, []M.Socksaddr, error)
	})
	var slots []*buf.Buffer
	var addresses []M.Socksaddr
	if reusable {
		slots=make([]*buf.Buffer,0,readWidth)
		addresses=make([]M.Socksaddr,0,readWidth)
	}
	for {
		var buffers []*buf.Buffer
		var from []M.Socksaddr
		var err error
		if reusable {
			buffers,from,err=reader.R1ReadBatchInto(slots,addresses)
		} else {
			buffers,from,err=r.WaitReadPackets()
		}
		if err != nil {
			buf.ReleaseMulti(buffers)
			return err
		}
		if len(buffers) == 0 { return io.ErrNoProgress }
		if err = p.WritePacketBatch(buffers, from); err != nil { return err }
		if reusable {
			clear(buffers)
			clear(from)
			slots,addresses=buffers[:0],from[:0]
		}
	}
}

// sing's ownership API is also used by the normal CopyPacket path when a
// tracker has to stay in the chain. Reserve reply slots after data arrives.
func (p *packets) WritePacketBatch(buffers []*buf.Buffer, from []M.Socksaddr) error {
	defer buf.ReleaseMulti(buffers)
	if len(buffers) != len(from) { return os.ErrInvalid }
	var slots [readWidth]span
	for offset := 0; offset < len(buffers); {
		limit, err := p.reserve(slots[:min(readWidth, len(buffers)-offset)])
		if err != nil { return err }
		used := 0
		for i := 0; i < limit; i++ {
			j := offset+i
			if from[j].Unwrap() != p.dst.Unwrap() { continue }
			b := buffers[j]
			if b.Len() > 65535 || uint32(b.Len()) > slots[used].size {
				p.x.release(slots[:limit])
				return io.ErrShortBuffer
			}
			slots[used].size = uint32(copy(slots[used].bytes(), b.Bytes()))
			slots[used].segment = 0
			p.x.copied.Add(uint64(b.Len()))
			used++
		}
		p.x.release(slots[used:limit])
		if used > 0 {
			if _, err := p.send(slots[:used]); err != nil { return err }
			p.x.protocolReads.Add(1)
			p.x.protocolReceived.Add(uint64(used))
			p.x.udpDown.Add(uint64(used))
		}
		offset += limit
	}
	return nil
}

type relayWaiter struct {
	p *packets
	options N.ReadWaitOptions
}

func (p *packets) CreatePacketBatchReadWaiter() (N.PacketBatchReadWaiter, bool) {
	return &relayWaiter{p: p}, true
}

func (r *relayWaiter) InitializeReadWaiter(o N.ReadWaitOptions) bool {
	o.BatchSize = min(burst, max(1, o.BatchSize))
	r.options = o
	return false
}

// A wrapper may retain buffers. Copy only on this ownership path. Leave any
// suffix of a segmented span at the head so it can't be overtaken.
func (r *relayWaiter) WaitReadPackets() ([]*buf.Buffer, []M.Socksaddr, error) {
	p := r.p
	if err := p.readLock(); err != nil { return nil, nil, err }
	var finished [burst]span
	n := 0
	buffers := make([]*buf.Buffer, 0, r.options.BatchSize)
	targets := make([]M.Socksaddr, 0, r.options.BatchSize)
	for p.in.count > 0 && len(buffers) < r.options.BatchSize {
		s := &p.in.slots[p.in.head]
		size := int(s.size)
		if s.segment > 0 { size = min(size, int(s.segment)) }
		b := r.options.NewBufferSize(size)
		copy(b.Extend(size), s.bytes()[:size])
		r.options.PostReturn(b)
		buffers = append(buffers, b)
		targets = append(targets, p.dst)
		p.x.copied.Add(uint64(size))
		if size == int(s.size) {
			finished[n] = *s
			n++
			p.in.head = (p.in.head+1)%len(p.in.slots)
			p.in.count--
		} else {
			s.data = unsafe.Add(s.data, size)
			s.size -= uint32(size)
		}
	}
	p.creditReady()
	p.mu.Unlock()
	p.x.release(finished[:n])
	return buffers, targets, nil
}
