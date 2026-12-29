package zeptun

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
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
type batchedUDP interface {
	WriteBatch([]ipv4.Message, int) (int, error)
	ReadBatch([]ipv4.Message, int) (int, error)
}

func (p *packets) R1Relay(ctx context.Context, remote net.PacketConn, raw *net.UDPConn, timeout time.Duration, onClose N.CloseHandlerFunc) {
	var batch batchedUDP
	if raw != nil {
		if p.dst.Addr.Is4() {
			batch = ipv4.NewPacketConn(raw)
		} else {
			batch = ipv6.NewPacketConn(raw)
		}
		if sc, err := raw.SyscallConn(); err == nil {
			_ = sc.Control(func(fd uintptr) { _ = unix.SetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO, 1) })
		}
	}
	var once sync.Once
	var last atomic.Int64
	start := time.Now()
	touch := func() {
		if timeout > 0 {
			last.Store(int64(time.Since(start)))
		}
	}
	end := func(err error) {
		once.Do(func() {
			p.Close()
			remote.Close()
			if onClose != nil {
				onClose(err)
			}
		})
	}
	go func() {
		var timer *time.Timer
		var tick <-chan time.Time
		if timeout > 0 {
			timer = time.NewTimer(timeout)
			defer timer.Stop()
			tick = timer.C
		}
		for {
			select {
			case <-ctx.Done():
				end(ctx.Err())
				return
			case <-p.done:
				end(net.ErrClosed)
				return
			case <-tick:
				left := timeout - time.Since(start) + time.Duration(last.Load())
				if left <= 0 {
					end(context.DeadlineExceeded)
					return
				}
				timer.Reset(left)
			}
		}
	}()
	go func() { end(p.upload(remote, batch, touch)) }()
	go func() { end(p.download(remote, batch, touch)) }()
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
	p       *packets
	dst     net.Addr
	remote  net.PacketConn
	batch   batchedUDP
	msgs    [burst]ipv4.Message
	parts   [burst][1][]byte
	control [burst][32]byte
	noGSO   bool
}

func (w *sender) send(v []span) error {
	if w.batch == nil || w.noGSO {
		for _, s := range v {
			if err := w.p.writeViews(w.remote, w.dst, s); err != nil {
				return err
			}
		}
		return nil
	}
	for i, s := range v {
		w.parts[i][0] = s.bytes()
		m := &w.msgs[i]
		*m = ipv4.Message{Buffers: w.parts[i][:], Addr: w.dst}
		if s.segment > 0 && uint32(s.segment) < s.size {
			m.OOB = segmentControl(w.control[i][:], s.segment)
		}
	}
	for i := 0; i < len(v); {
		n, err := w.batch.WriteBatch(w.msgs[i:len(v)], 0)
		// sendmmsg can report -1 on failure. Retry only the unsent suffix.
		if n < 0 {
			n = 0
		}
		for _, m := range w.msgs[i : i+n] {
			if len(m.OOB) > 0 {
				w.p.x.gso.Add(1)
			}
		}
		i += n
		if err != nil {
			if i < len(v) && len(w.msgs[i].OOB) > 0 && (errors.Is(err, unix.EIO) || errors.Is(err, unix.EMSGSIZE) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP)) {
				w.noGSO = true
				return w.send(v[i:])
			}
			return err
		}
		if n == 0 {
			return io.ErrNoProgress
		}
	}
	return nil
}
func (p *packets) upload(remote net.PacketConn, batch batchedUDP, touch func()) error {
	w := sender{p: p, remote: remote, batch: batch, dst: p.dst.UDPAddr()}
	var spans [burst]span
	for {
		n, err := p.take(spans[:])
		if err != nil {
			return err
		}
		err = w.send(spans[:n])
		p.x.release(spans[:n])
		if err != nil {
			return err
		}
		p.x.udpUp.Add(uint64(n))
		touch()
	}
}
func (p *packets) download(remote net.PacketConn, batch batchedUDP, touch func()) error {
	const width = 16
	var v [width]span
	var msgs [width]ipv4.Message
	var parts [width][1][]byte
	var control [width][128]byte
	// Idle sessions keep one slot. Grow only when there is actual traffic.
	want := 1
	for {
		limit, err := p.reserve(v[:want])
		if err != nil {
			return err
		}
		var n int
		if batch == nil {
			m := &msgs[0]
			*m = ipv4.Message{}
			m.N, m.Addr, err = remote.ReadFrom(v[0].bytes())
			if err == nil {
				n = 1
			}
		} else {
			for i, s := range v[:limit] {
				parts[i][0] = s.bytes()
				msgs[i] = ipv4.Message{Buffers: parts[i][:], OOB: control[i][:]}
			}
			n, err = batch.ReadBatch(msgs[:limit], 0)
			if n == limit {
				want = min(width, limit*2)
			} else {
				want = max(1, n)
			}
		}
		if err != nil {
			p.x.release(v[:limit])
			return err
		}
		p.x.release(v[n:limit])
		used := 0
		for i, m := range msgs[:n] {
			s := v[i]
			if m.Flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || m.N > 65535 || m.N < 0 || m.Addr == nil || M.SocksaddrFromNet(m.Addr).Unwrap() != p.dst.Unwrap() {
				p.x.release(v[i : i+1])
				continue
			}
			segment, err := groSize(m.OOB[:m.NN])
			if err != nil {
				p.x.release(v[i : i+1])
				continue
			}
			s.size = uint32(m.N)
			s.segment = segment
			if segment > 0 {
				p.x.gro.Add(1)
			}
			v[used] = s
			used++
		}
		if used > 0 {
			if _, err = p.send(v[:used]); err != nil {
				return err
			}
			p.x.udpDown.Add(uint64(used))
			touch()
		}
	}
}
