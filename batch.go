package zeptun

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"
	"unsafe"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/sys/unix"
)

type packets struct{ *link }

var _ N.PacketConn = (*packets)(nil)

func (p *packets) LocalAddr() net.Addr { return net.UDPAddrFromAddrPort(p.src.AddrPort()) }
func (p *packets) ReadPacket(b *buf.Buffer) (M.Socksaddr, error) {
	n, err := p.readInto(b.FreeBytes())
	if err != nil {
		return M.Socksaddr{}, err
	}
	b.Extend(n)
	return p.dst, nil
}
func (p *packets) WritePacket(b *buf.Buffer, from M.Socksaddr) error {
	defer b.Release()
	if from.Unwrap() != p.dst.Unwrap() {
		return nil
	}
	if b.Len() > 65535 {
		return io.ErrShortBuffer
	}
	var v [1]span
	if _, err := p.reserve(v[:]); err != nil {
		return err
	}
	v[0].size = uint32(copy(v[0].bytes(), b.Bytes()))
	p.x.copied.Add(uint64(b.Len()))
	_, err := p.send(v[:])
	return err
}

// Only the already selected, unmodified direct UDP socket may use offload.
// Every other outbound keeps its own framing, encryption and address mapping.
func (p *packets) R1Relay(ctx context.Context, remote net.PacketConn, raw *net.UDPConn, timeout time.Duration, onClose N.CloseHandlerFunc, original ...N.PacketConn) {
	batch := openBatch(raw, p.dst.AddrPort())
	p.setIdle(timeout)
	var once sync.Once
	end := func(err error) {
		once.Do(func() {
			if len(original) > 0 {
				original[0].Close()
			} else {
				p.Close()
			}
			remote.Close()
			if onClose != nil {
				onClose(err)
			}
		})
	}
	go func() {
		select {
		case <-ctx.Done():
			end(ctx.Err())
		case <-p.done:
			end(net.ErrClosed)
		}
	}()
	go func() {
		if len(original) > 0 {
			if err := replaySniffed(original[0], remote); err != nil {
				end(err)
				return
			}
		}
		end(p.upload(remote, batch))
	}()
	go func() { end(p.download(remote, batch)) }()
}

// Deliver the policy deadline once on the ordinary eventfd. R1 observes
// traffic in both directions already, including when Go is blocked on I/O.
func (l *link) setIdle(timeout time.Duration) {
	if timeout <= 0 {
		return
	}
	ms := uint64((timeout-1)/time.Millisecond) + 1
	l.mu.Lock()
	if !l.closed && !l.detached {
		l.idleMS = uint32(min(ms, uint64(^uint32(0))))
		l.wake()
	}
	l.mu.Unlock()
}

func segmentControl(dst []byte, size uint16) []byte {
	out := dst[:unix.CmsgSpace(2)]
	h := (*unix.Cmsghdr)(unsafe.Pointer(&out[0]))
	h.Level = unix.IPPROTO_UDP
	h.Type = unix.UDP_SEGMENT
	h.SetLen(unix.CmsgLen(2))
	binary.NativeEndian.PutUint16(out[unix.CmsgLen(0):], size)
	return out
}
func groSize(oob []byte) (uint16, error) {
	for len(oob) >= unix.CmsgLen(0) {
		h, data, next, err := unix.ParseOneSocketControlMessage(oob)
		if err != nil {
			return 0, err
		}
		if h.Level == unix.IPPROTO_UDP && h.Type == unix.UDP_GRO {
			if len(data) < 2 {
				return 0, io.ErrUnexpectedEOF
			}
			return binary.NativeEndian.Uint16(data), nil
		}
		oob = next
	}
	return 0, nil
}

// A protocol without a segmented-datagram API receives slices of the same
// frame only here, at its final WriteTo. Empty packets are not EOF.
func (p *packets) writeViews(c net.PacketConn, addr net.Addr, s span) error {
	data := s.bytes()
	for {
		n := len(data)
		if s.segment != 0 {
			n = min(n, int(s.segment))
		}
		written, err := c.WriteTo(data[:n:n], addr)
		if err != nil {
			return err
		}
		if written != n {
			return io.ErrShortWrite
		}
		p.x.views.Add(1)
		if n == len(data) {
			return nil
		}
		data = data[n:]
	}
}

type sender struct {
	p      *packets
	dst    net.Addr
	remote net.PacketConn
	batch  *batchSocket
	tx     *batchWriter
	noGSO  bool
	protocol *protocolSender
}
type batchWriter struct {
	batchIO
	msgs    [burst]mmsg
	entries [burst]batchEntry
}

// Partial sends commit only their prefix. If GSO is rejected, expand just
// the remaining frames into iovecs and keep using sendmmsg.
func (w *sender) send(v []span) error {
	if w.batch == nil {
		if w.protocol == nil {
			w.protocol = newProtocolSender(w.remote)
		}
		if w.protocol.enabled() {
			return w.protocol.write(w.p, v)
		}
		for _, s := range v {
			if err := w.p.writeViews(w.remote, w.dst, s); err != nil {
				return err
			}
		}
		return nil
	}
	if w.tx == nil {
		w.tx = new(batchWriter)
	}
	for len(v) > 0 {
		if w.noGSO {
			return w.plain(v)
		}
		for i, s := range v {
			m, e := &w.tx.msgs[i], &w.tx.entries[i]
			e.bind(m, s, &w.batch.peer, w.batch.length)
			if s.segment > 0 && uint32(s.segment) < s.size {
				control := segmentControl(e.control[:], s.segment)
				m.hdr.Control = &control[0]
				m.hdr.SetControllen(len(control))
			}
		}
		n, err := w.flush(w.tx.msgs[:len(v)])
		if err != nil {
			if n < len(v) && w.tx.msgs[n].hdr.Control != nil && (errors.Is(err, unix.EIO) || errors.Is(err, unix.EMSGSIZE) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOPROTOOPT)) {
				w.noGSO = true
				v = v[n:]
				continue
			}
			return err
		}
		return nil
	}
	return nil
}
func (w *sender) flush(msgs []mmsg) (int, error) {
	i := 0
	for i < len(msgs) {
		n, err := w.tx.run(w.batch, msgs[i:], false, nil)
		if err != nil {
			return i, err
		}
		if n == 0 {
			return i, io.ErrNoProgress
		}
		if n > 1 {
			w.p.x.txBatches.Add(1)
		}
		var grouped uint64
		for j := i; j < i+n; j++ {
			if msgs[j].hdr.Control != nil {
				grouped++
			}
		}
		if grouped != 0 {
			w.p.x.gso.Add(grouped)
		}
		i += n
	}
	return i, nil
}
func (w *sender) plain(v []span) error {
	n := 0
	for _, s := range v {
		for {
			part := s
			if s.segment > 0 {
				part.size = min(s.size, uint32(s.segment))
			}
			w.tx.entries[n].bind(&w.tx.msgs[n], part, &w.batch.peer, w.batch.length)
			n++
			if n == burst {
				if _, err := w.flush(w.tx.msgs[:n]); err != nil {
					return err
				}
				n = 0
			}
			if s.size == part.size {
				break
			}
			s.data = unsafe.Add(s.data, part.size)
			s.size -= part.size
		}
	}
	_, err := w.flush(w.tx.msgs[:n])
	return err
}
// The UDP relay is the sole reader after routing. Keep a second descriptor
// vector posted even while the first one is in WriteTo/sendmmsg. push fills
// the posted vector first; the ring holds only its FIFO overflow.
func (p *packets) nextUpload(current, spare []span) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for {
		if p.closed || p.detached {
			return 0, net.ErrClosed
		}
		d := p.rd
		if !d.IsZero() && !time.Now().Before(d) {
			return 0, os.ErrDeadlineExceeded
		}
		n := p.offered
		if n != 0 || p.in.count != 0 {
			// Older descriptors must never be overtaken by a fresh offer.
			if n < len(current) && p.in.count != 0 {
				n += p.in.get(current[n:])
			}
			p.offer, p.offered = nil, 0
			if p.in.count == 0 {
				p.offer = spare
			}
			return n, nil
		}
		if p.readEOF {
			return 0, io.EOF
		}
		p.offer = current
		// No data under mu. Consume any old notification before parking.
		select {
		case <-p.ready:
		default:
		}
		p.mu.Unlock()
		err := p.wait(p.ready, d)
		p.mu.Lock()
		if err != nil {
			return 0, err
		}
	}
}

// Close drains the ring, but only the reader owns a posted vector. Detach
// under mu before releasing outstanding native loans on every exit path.
func (p *packets) retireUpload() {
	p.mu.Lock()
	pending := p.offer[:p.offered]
	p.offer, p.offered = nil, 0
	p.mu.Unlock()
	p.x.release(pending)
}

func (p *packets) upload(remote net.PacketConn, batch *batchSocket) error {
	w := sender{p: p, remote: remote, batch: batch, dst: p.dst.UDPAddr()}
	var vectors [2][burst]span
	current, spare := vectors[0][:], vectors[1][:]
	defer p.retireUpload()
	for {
		n, err := p.nextUpload(current, spare)
		if err != nil {
			return err
		}
		err = w.send(current[:n])
		p.x.release(current[:n])
		if err != nil {
			return err
		}
		p.x.udpUp.Add(uint64(n))
		current, spare = spare, current
	}
}

// The return ring already defines the available descriptor space. This
// is a capacity, never a request to wait for the ring to fill.
const readWidth = len(queue{}.slots)

type batchReader struct {
	batchIO
	msgs    [readWidth]mmsg
	entries [readWidth]batchEntry
	names   [readWidth]unix.RawSockaddrInet6
}

func (r *batchReader) read(p *packets, b *batchSocket, v []span) (int, int, error) {
	limit := len(v)
	for i, s := range v {
		m, e := &r.msgs[i], &r.entries[i]
		e.bind(m, s, &r.names[i], unix.SizeofSockaddrInet6)
		m.hdr.Control = &e.control[0]
		m.hdr.SetControllen(len(e.control))
	}
	n, err := r.run(b, r.msgs[:limit], true, func() {
		// Don't pin the entire receive window while parked on the netpoller.
		p.x.release(v[1:limit])
		limit = 1
	})
	p.x.release(v[n:limit])
	if err != nil {
		return 0, 1, err
	}
	if n == 0 {
		return 0, 1, io.ErrNoProgress
	}
	if n > 1 {
		p.x.rxBatches.Add(1)
	}
	want := n
	if n == limit && !r.single {
		want = min(readWidth, n*2)
	}
	used := 0
	for i := 0; i < n; i++ {
		m, s := &r.msgs[i], v[i]
		h := &m.hdr
		if h.Flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || m.size > min(s.size, 65535) || !b.accepts(&r.names[i], h.Namelen) || h.Controllen > 64 {
			p.x.release(v[i : i+1])
			continue
		}
		seg, e := groSize(r.entries[i].control[:h.Controllen])
		if e != nil {
			p.x.release(v[i : i+1])
			continue
		}
		s.size, s.segment = m.size, seg
		if seg != 0 {
			p.x.gro.Add(1)
		}
		v[used] = s
		used++
	}
	return used, want, nil
}

func (p *packets) download(remote net.PacketConn, batch *batchSocket) error {
	var v [readWidth]span
	if batch == nil {
		if r, ok := packetReader(remote); ok {
			return p.readProtocol(r)
		}
	}
	var rx *batchReader
	if batch != nil {
		rx = new(batchReader)
	}
	want := 1
	for {
		limit, err := p.reserve(v[:want])
		if err != nil {
			return err
		}
		n := 0
		if batch == nil {
			size, addr, err := remote.ReadFrom(v[0].bytes())
			if err != nil {
				p.x.release(v[:1])
				return err
			}
			if addr == nil || size < 0 || size > 65535 || M.SocksaddrFromNet(addr).Unwrap() != p.dst.Unwrap() {
				p.x.release(v[:1])
				continue
			}
			v[0].size = uint32(size)
			n = 1
		} else {
			n, want, err = rx.read(p, batch, v[:limit])
			if err != nil {
				return err
			}
		}
		if n > 0 {
			if _, err = p.send(v[:n]); err != nil {
				return err
			}
			p.x.udpDown.Add(uint64(n))
		}
	}
}
