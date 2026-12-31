package zeptun

/*
#include <stdint.h>
typedef struct { void *token; void *data; uint32_t size; uint16_t segment; uint16_t reserved; } R1Span;
void *r1_new_pool(uint32_t);
uint32_t r1_acquire(void*,R1Span*,uint32_t);
void r1_release(R1Span*,uint32_t);
uint32_t r1_delete_pool(void*);
*/
import "C"

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/sys/unix"
)

// Only descriptors cross this boundary. The data and token are native
// addresses. No Go pointer is stored by Zeptun.
type span struct {
	token, data       unsafe.Pointer
	size              uint32
	segment, reserved uint16
}

var _ [unsafe.Sizeof(span{})]byte = [C.sizeof_R1Span]byte{}

func (s span) bytes() []byte { return unsafe.Slice((*byte)(s.data), int(s.size)) }
func abi(v []span) *C.R1Span { return (*C.R1Span)(unsafe.Pointer(unsafe.SliceData(v))) }

type exchange struct {
	protocolWrites, protocolReads, protocolSent, protocolReceived atomic.Uint64
	links                                                                            sync.Map
	pool                                                                             unsafe.Pointer
	gate                                                                             sync.Mutex
	stopping                                                                         bool
	loans                                                                            sync.WaitGroup
	held, high                                                                       atomic.Int64
	pushed, frames, grouped, returned, full, gso, gro, views, copied, tcpUp, tcpDown atomic.Uint64
	udpUp, udpDown, txBatches, rxBatches                                             atomic.Uint64
}

func (x *exchange) initPool(n int) bool {
	x.pool = C.r1_new_pool(C.uint32_t(n))
	return x.pool != nil
}
func (x *exchange) freePool() {
	if n := C.r1_delete_pool(x.pool); n != 0 {
		fmt.Fprintln(os.Stderr, "R1 unreclaimed reply slots:", n)
	}
	x.pool = nil
}
func (x *exchange) own(n int) {
	x.loans.Add(n)
	v := x.held.Add(int64(n))
	for h := x.high.Load(); v > h; h = x.high.Load() {
		if x.high.CompareAndSwap(h, v) {
			break
		}
	}
}
func (x *exchange) relinquish(n int) { x.held.Add(-int64(n)); x.loans.Add(-n) }
func (x *exchange) release(v []span) {
	if len(v) == 0 {
		return
	}
	C.r1_release(abi(v), C.uint32_t(len(v)))
	x.relinquish(len(v))
}
func (x *exchange) acquire(v []span) int {
	x.gate.Lock()
	defer x.gate.Unlock()
	if x.stopping {
		return 0
	}
	n := int(C.r1_acquire(x.pool, abi(v), C.uint32_t(len(v))))
	x.own(n)
	return n
}
func (x *exchange) report() {
	fmt.Fprintf(os.Stderr, "R1_PROTOCOL writes=%d sent=%d reads=%d received=%d\n", x.protocolWrites.Load(), x.protocolSent.Load(), x.protocolReads.Load(), x.protocolReceived.Load())
	fmt.Fprintf(os.Stderr, "SHARED pushes=%d spans=%d grouped=%d replies=%d full=%d gso=%d gro=%d views=%d copied_bytes=%d tcp_up=%d tcp_down=%d udp_up=%d udp_down=%d send_multi=%d recv_multi=%d held=%d peak=%d\n", x.pushed.Load(), x.frames.Load(), x.grouped.Load(), x.returned.Load(), x.full.Load(), x.gso.Load(), x.gro.Load(), x.views.Load(), x.copied.Load(), x.tcpUp.Load(), x.tcpDown.Load(), x.udpUp.Load(), x.udpDown.Load(), x.txBatches.Load(), x.rxBatches.Load(), x.held.Load(), x.high.Load())
}

// Called only after joining workers and pending dial callbacks. Close peers
// before waiting, so blocked socket reads release their outstanding loans.
func (x *exchange) shutdown() {
	x.gate.Lock()
	x.stopping = true
	x.gate.Unlock()
	x.links.Range(func(k, v any) bool { x.detach(k.(int)); return true })
	x.loans.Wait()
}

const burst = 64

type queue struct {
	slots       [128]span
	head, count int
}

func (q *queue) put(v []span) int {
	tail := (q.head + q.count) % len(q.slots)
	n := min(len(v), len(q.slots)-q.count)
	k := copy(q.slots[tail:], v[:n])
	copy(q.slots[:], v[k:n])
	q.count += n
	return n
}
func (q *queue) get(v []span) int {
	n := min(q.count, len(v))
	k := copy(v[:n], q.slots[q.head:])
	copy(v[k:n], q.slots[:n-k])
	q.head = (q.head + n) % len(q.slots)
	q.count -= n
	return n
}
func (q *queue) clear(x *exchange) {
	var tmp [burst]span
	for q.count != 0 {
		x.release(tmp[:q.get(tmp[:])])
	}
}

// Single producer and consumer in each direction. Locks never cover network
// I/O. Notifications coalesce until the consumer removes the first descriptor.
type link struct {
	route  decision
	idleMS uint32
	// Only the single batch reader can offer storage. Both sides transfer
	// ownership under mu. A scalar reader always uses the ring.
	offer                                              []span
	offered                                            int
	x                                                  *exchange
	fd                                                 int
	src, dst                                           M.Socksaddr
	tcp                                                bool
	cancel                                             context.CancelFunc
	mu                                                 sync.Mutex
	in, out                                            queue
	ready, space                                       chan struct{}
	done                                               chan struct{}
	closed, detached, readEOF, writeEOF, woken, credit bool
	rd, wd                                             time.Time
	writeMu                                            sync.Mutex
}

func (x *exchange) newLink(fd int, src, dst M.Socksaddr, tcp bool) *link {
	return &link{x: x, fd: fd, src: src, dst: dst, tcp: tcp, ready: make(chan struct{}, 1), space: make(chan struct{}, 1), done: make(chan struct{})}
}
func pulse(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}
func notify(fd int) {
	var word [8]byte
	binary.NativeEndian.PutUint64(word[:], 1)
	for {
		_, err := unix.Write(fd, word[:])
		if err != unix.EINTR {
			return
		}
	}
}
func (l *link) wake() {
	if !l.woken && !l.detached {
		l.woken = true
		notify(l.fd)
	}
}
func (l *link) Close() error {
	l.mu.Lock()
	if !l.closed {
		l.closed = true
		close(l.done)
		l.in.clear(l.x)
		l.wake()
	}
	l.mu.Unlock()
	return nil
}
func (x *exchange) detach(fd int) {
	v, ok := x.links.LoadAndDelete(fd)
	if !ok {
		return
	}
	l := v.(*link)
	l.mu.Lock()
	l.detached = true
	l.out.clear(x)
	l.mu.Unlock()
	l.Close()
	if l.cancel != nil {
		l.cancel()
	}
}
func lookup(fd C.int) *link {
	z := active.Load()
	if z == nil {
		return nil
	}
	v, _ := z.links.Load(int(fd))
	l, _ := v.(*link)
	return l
}

//export boxDetach
func boxDetach(fd C.int) {
	if z := active.Load(); z != nil {
		z.detach(int(fd))
	}
}

//export boxPush
func boxPush(fd C.int, entries *C.R1Span, count C.uint32_t) C.int {
	l := lookup(fd)
	if l == nil || count > burst {
		return -1
	}
	return C.int(l.push(unsafe.Slice((*span)(unsafe.Pointer(entries)), int(count))))
}
func (l *link) push(v []span) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.detached {
		l.wake()
		return -1
	}
	if len(v) == 0 {
		l.readEOF = true
		pulse(l.ready)
		return 0
	}
	n := copy(l.offer[l.offered:], v)
	l.offered += n
	if n < len(v) {
		n += l.in.put(v[n:])
	}
	if n < len(v) {
		if l.tcp {
			l.credit = true
		} else {
			l.x.full.Add(uint64(len(v) - n))
		}
	}
	if n != 0 {
		l.x.own(n)
		l.x.pushed.Add(1)
		l.x.frames.Add(uint64(n))
		for _, s := range v[:n] {
			if s.segment != 0 && s.size > uint32(s.segment) {
				l.x.grouped.Add(1)
			}
		}
		pulse(l.ready)
	}
	return n
}

//export boxPull
func boxPull(fd C.int, entries *C.R1Span, count, budget C.uint32_t, idle *C.uint32_t) C.int {
	l := lookup(fd)
	if l == nil || count > burst {
		return -2
	}
	return C.int(l.pull(unsafe.Slice((*span)(unsafe.Pointer(entries)), int(count)), uint32(budget), (*uint32)(unsafe.Pointer(idle))))
}
func (l *link) pull(v []span, budget uint32, idle *uint32) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.woken = false
	if idle != nil {
		*idle = l.idleMS
		l.idleMS = 0
	}
	if l.detached {
		return -2
	}
	// With both windows full, only another upload credit can make
	// progress. The consumer wakes us when it takes the next batch.
	if l.tcp && budget == 0 && l.credit && !l.closed {
		return 0
	}
	if l.out.count == 0 {
		if l.writeEOF || l.closed {
			return -1
		}
		return 0
	}
	n := min(l.out.count, len(v))
	if l.tcp {
		// At most one read can take the queue past the advertised window.
		var used uint32
		i := 0
		for i < n && used < budget {
			used += l.out.slots[(l.out.head+i)%len(l.out.slots)].size
			i++
		}
		n = i
	}
	if n > 0 {
		l.out.get(v[:n])
		l.x.returned.Add(uint64(n))
		l.x.relinquish(n) // the native worker now owns these buffers
		pulse(l.space)
	}
	if l.out.count != 0 || l.writeEOF || l.closed {
		l.wake()
	}
	return n
}
func (l *link) SetDeadline(t time.Time) error {
	l.mu.Lock()
	l.rd = t
	l.wd = t
	l.mu.Unlock()
	pulse(l.ready)
	pulse(l.space)
	return nil
}
func (l *link) SetReadDeadline(t time.Time) error {
	l.mu.Lock()
	l.rd = t
	l.mu.Unlock()
	pulse(l.ready)
	return nil
}
func (l *link) SetWriteDeadline(t time.Time) error {
	l.mu.Lock()
	l.wd = t
	l.mu.Unlock()
	pulse(l.space)
	return nil
}

func (l *link) wait(ch chan struct{}, d time.Time) error {
	var deadline <-chan time.Time
	if !d.IsZero() {
		if !time.Now().Before(d) {
			return os.ErrDeadlineExceeded
		}
		t := time.NewTimer(time.Until(d))
		defer t.Stop()
		deadline = t.C
	}
	select {
	case <-ch:
		return nil
	case <-l.done:
		return net.ErrClosed
	case <-deadline:
		return os.ErrDeadlineExceeded
	}
}
func (l *link) creditReady() {
	if l.credit {
		l.credit = false
		l.wake()
	}
	if l.in.count > 0 || l.readEOF {
		pulse(l.ready)
	}
}

// On success, returns with mu held. The caller only takes descriptors or
// fills the exact destination buffer supplied by a scalar reader.
func (l *link) readLock() error {
	for {
		l.mu.Lock()
		d := l.rd
		if l.closed {
			l.mu.Unlock()
			return net.ErrClosed
		}
		if !d.IsZero() && !time.Now().Before(d) {
			l.mu.Unlock()
			return os.ErrDeadlineExceeded
		}
		if l.in.count != 0 {
			return nil
		}
		if l.readEOF {
			l.mu.Unlock()
			return io.EOF
		}
		l.mu.Unlock()
		if err := l.wait(l.ready, d); err != nil {
			return err
		}
	}
}
func (l *link) take(v []span) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for {
		if l.closed {
			return 0, net.ErrClosed
		}
		d := l.rd
		if !d.IsZero() && !time.Now().Before(d) {
			return 0, os.ErrDeadlineExceeded
		}
		if l.in.count != 0 {
			n := l.in.get(v)
			l.creditReady()
			return n, nil
		}
		if l.readEOF {
			return 0, io.EOF
		}
		// The next push can fill the consumer vector directly. Spill only the
		// excess to the bounded ring, preserving FIFO across consecutive pushes.
		l.offer = v
		l.mu.Unlock()
		err := l.wait(l.ready, d)
		l.mu.Lock()
		n := l.offered
		l.offer, l.offered = nil, 0
		if n != 0 {
			// A concurrent close cannot discard a loan already handed to us.
			if l.closed {
				l.x.release(v[:n])
				return 0, net.ErrClosed
			}
			l.creditReady()
			return n, nil
		}
		if err != nil {
			return 0, err
		}
	}
}

// The general net.Conn and single-packet APIs supply their own destination.
// Keep any unread suffix in its original slot, including a short GSO tail.
func (l *link) readInto(dst []byte) (int, error) {
	if err := l.readLock(); err != nil {
		return 0, err
	}
	s := &l.in.slots[l.in.head]
	n := int(s.size)
	if l.tcp {
		n = min(n, len(dst))
	} else if s.segment != 0 {
		n = min(n, int(s.segment))
	}
	if n > len(dst) {
		l.mu.Unlock()
		return 0, io.ErrShortBuffer
	}
	copy(dst, s.bytes()[:n])
	l.x.copied.Add(uint64(n))
	var finished span
	if n == int(s.size) {
		finished = *s
		l.in.head = (l.in.head + 1) % len(l.in.slots)
		l.in.count--
	} else {
		s.data = unsafe.Add(s.data, n)
		s.size -= uint32(n)
	}
	l.creditReady()
	l.mu.Unlock()
	// Pass only the native descriptor to cgo, never storage embedded in link.
	if finished.token != nil {
		l.x.release([]span{finished})
	}
	return n, nil
}
func (l *link) reserve(v []span) (int, error) {
	for {
		select {
		case <-l.done:
			return 0, net.ErrClosed
		default:
		}
		if n := l.x.acquire(v); n != 0 {
			return n, nil
		}
		select {
		case <-l.done:
			return 0, net.ErrClosed
		case <-time.After(time.Millisecond):
		}
	}
}

// Always consumes all v, including on failure. Writers never overwrite
// outstanding TCP data; they wait for credits from the worker.
func (l *link) send(v []span) (int, error) {
	l.writeMu.Lock()
	defer l.writeMu.Unlock()
	return l.sendLocked(v)
}
func (l *link) sendLocked(v []span) (int, error) {
	sent := 0
	for len(v) > 0 {
		l.mu.Lock()
		d := l.wd
		if l.closed || l.writeEOF || l.detached {
			l.mu.Unlock()
			l.x.release(v)
			return sent, net.ErrClosed
		}
		if !d.IsZero() && !time.Now().Before(d) {
			l.mu.Unlock()
			l.x.release(v)
			return sent, os.ErrDeadlineExceeded
		}
		n := l.out.put(v)
		if n > 0 {
			l.wake()
		}
		l.mu.Unlock()
		sent += n
		v = v[n:]
		if len(v) > 0 {
			if err := l.wait(l.space, d); err != nil {
				l.x.release(v)
				return sent, err
			}
		}
	}
	return sent, nil
}
