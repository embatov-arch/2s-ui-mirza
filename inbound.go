// Linux, one Zeptun instance and one sing-box router per process.
package zeptun

/*
#cgo LDFLAGS: -L${SRCDIR} -lzeptun
#include <stdlib.h>
#include "zeptun.h"
void bind_box(void);
void r1_join(Zeptun *);
*/
import "C"

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/sys/unix"
)

// R1 exposes process-wide C callbacks. An active instance owns them until
// zeptun_destroy has joined the workers and all pending dials have returned.
var active atomic.Pointer[Inbound]

type Options struct {
	Device string `json:"zeptun_config"`
	simple bool
}

func (o *Options) SetRoutePolicy(raw []byte) { o.simple = plainPolicy(raw) }

type Inbound struct {
	exchange
	router                                                adapter.Router
	tag                                                   string
	cfg                                                   []byte
	simpleRoutes                                          bool
	root                                                  context.Context
	wg                                                    sync.WaitGroup
	mu                                                    sync.Mutex
	jobs                                                  map[int]*pending
	tcp, udp, failures, directCount, routedTCP, routedUDP atomic.Int64
}

func RegisterInbound(registry *inbound.Registry) {
	inbound.Register(registry, "tun", NewInbound)
}

func NewInbound(_ context.Context, router adapter.Router, _ log.ContextLogger, tag string, opts Options) (adapter.Inbound, error) {
	if opts.Device == "" {
		return nil, fmt.Errorf("tun requires zeptun_config")
	}
	cfg, err := os.ReadFile(opts.Device)
	if err != nil {
		return nil, err
	}
	if err = validateDevice(cfg); err != nil {
		return nil, err
	}
	return &Inbound{router: router, tag: tag, cfg: cfg, simpleRoutes: opts.simple, jobs: make(map[int]*pending)}, nil
}
func (z *Inbound) Tag() string  { return z.tag }
func (z *Inbound) Type() string { return "tun" }

func (z *Inbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStarted {
		return nil
	}
	z.root = scope.Context()
	if !active.CompareAndSwap(nil, z) {
		return fmt.Errorf("only one Zeptun inbound can run per process")
	}
	scope.Add(func() error { active.Store(nil); return nil })
	text := C.CString(string(z.cfg))
	defer C.free(unsafe.Pointer(text))
	var engine *C.Zeptun
	if !z.initPool(2048) {
		return fmt.Errorf("cannot allocate R1 reply pool")
	}
	scope.Add(func() error { z.freePool(); return nil })
	// Benchmark only. Each mode starts in a fresh process and isolated netns.
	if os.Getenv("R1_LAB") != "native" {
		C.bind_box()
	}
	if err := check(C.zeptun_create_from_json(text, C.size_t(len(z.cfg)), &engine)); err != nil {
		return err
	}
	scope.Add(func() error {
		C.r1_join(engine)
		z.wg.Wait()
		z.shutdown()
		C.zeptun_destroy(engine)
		z.report()
		z.mu.Lock()
		defer z.mu.Unlock()
		for _, j := range z.jobs {
			if j.fd >= 0 {
				unix.Close(j.fd)
			}
		}
		fmt.Fprintf(os.Stderr, "ROUTER direct=%d routed_tcp=%d routed_udp=%d\n", z.directCount.Load(), z.routedTCP.Load(), z.routedUDP.Load())
		fmt.Fprintf(os.Stderr, "BRIDGE tcp=%d udp=%d errors=%d pending=%d\n", z.tcp.Load(), z.udp.Load(), z.failures.Load(), len(z.jobs))
		return nil
	})
	if err := check(C.zeptun_start(engine)); err != nil {
		return err
	}
	scope.Add(func() error {
		var stats C.ZeptunStats
		if C.zeptun_stats(engine, &stats) == 0 {
			fmt.Fprintf(os.Stderr, "R1 rx_dropped=%d tx_dropped=%d udp_dropped=%d pool_exhausted=%d dns_hijacked=%d\n", stats.rx_dropped, stats.tx_dropped, stats.udp_dropped, stats.pool_exhausted, stats.dns_hijacked)
		}
		return check(C.zeptun_stop(engine))
	})
	return nil
}

type pending struct {
	cancel context.CancelFunc
	fd     int
}

func (z *Inbound) fail(err any) int {
	if z.failures.Add(1) <= 5 {
		fmt.Fprintln(os.Stderr, "BRIDGE ERROR", err)
	}
	return -1
}

// Transfer one duplicate to Zig. Close the Go wrapper so it no longer polls this socket.
func (z *Inbound) transfer(c io.Closer) int {
	defer c.Close()
	sc, ok := c.(syscall.Conn)
	if !ok {
		return z.fail(fmt.Sprintf("no raw fd on %T", c))
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return z.fail(err)
	}
	fd := -1
	var dupErr error
	err = raw.Control(func(n uintptr) { fd, dupErr = unix.FcntlInt(n, unix.F_DUPFD_CLOEXEC, 3) })
	if err != nil || dupErr != nil {
		if fd >= 0 {
			unix.Close(fd)
		}
		return z.fail(fmt.Sprint(err, dupErr))
	}
	if err = unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return z.fail(err)
	}
	return fd
}

// A raw descriptor is valid only for a native direct socket with unchanged destination.
// Everything else, including DNS, sniffing and rejections, uses the full router.
func (z *Inbound) open(ctx context.Context, meta adapter.InboundContext, shared *C.uint8_t) int {
	var out adapter.Outbound
	mode := os.Getenv("R1_LAB")
	if z.simpleRoutes && mode != "bridge" && mode != "router" {
		d := z.router.PreMatch(meta, nil)
		if d.Action == adapter.PreMatchContinue && d.Outbound != nil && d.Outbound.Type() == "direct" {
			out = d.Outbound
		}
	}
	if out == nil {
		fd := z.handoff(meta)
		if fd >= 0 && meta.Network == "udp" {
			*shared = 1
			z.udp.Add(1)
		}
		return fd
	}
	z.directCount.Add(1)
	ctx = adapter.WithContext(ctx, &meta)
	if meta.Network == "udp" {
		c, err := out.ListenPacket(ctx, meta.Destination)
		if err != nil {
			return z.fail(err)
		}
		fd := z.transfer(c)
		if fd >= 0 {
			z.udp.Add(1)
		}
		return fd
	}
	c, err := out.DialContext(ctx, "tcp", meta.Destination)
	if err != nil {
		return z.fail(err)
	}
	return z.transfer(c)
}

//export boxOpen
func boxOpen(proto, family C.uint8_t, src *C.uint8_t, sport C.uint16_t, dst *C.uint8_t, dport C.uint16_t, shared *C.uint8_t) C.int {
	z := active.Load()
	if z == nil || z.root.Err() != nil {
		return -1
	}
	if (family != 4 && family != 6) || (proto != 6 && proto != 17) {
		return -1
	}
	*shared = 0
	// Copy addresses before returning across the C ABI.
	addr := func(p *C.uint8_t) netip.Addr {
		if family == 4 {
			return netip.AddrFrom4(*(*[4]byte)(unsafe.Pointer(p)))
		}
		return netip.AddrFrom16(*(*[16]byte)(unsafe.Pointer(p)))
	}
	from, to := addr(src), addr(dst)
	m := adapter.InboundContext{Inbound: z.tag, InboundType: z.Type(), IPVersion: uint8(family), Source: M.SocksaddrFrom(from, uint16(sport)), Destination: M.SocksaddrFrom(to, uint16(dport))}
	if proto == 17 {
		m.Network = "udp"
		return C.int(z.open(z.root, m, shared))
	}
	m.Network = "tcp"
	// A readiness counter carries no stream bytes. The worker alone closes
	// it, after boxTake has removed the job under the same lock.
	signal, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err != nil {
		return C.int(z.fail(err))
	}
	ctx, cancel := context.WithTimeout(z.root, 6*time.Second)
	j := &pending{cancel: cancel, fd: -1}
	z.mu.Lock()
	z.jobs[signal] = j
	z.mu.Unlock()
	z.wg.Add(1)
	go func() {
		defer z.wg.Done()
		defer cancel()
		fd := z.open(ctx, m, nil)
		z.mu.Lock()
		defer z.mu.Unlock()
		if z.jobs[signal] != j {
			if fd >= 0 {
				z.detach(fd)
				unix.Close(fd)
			}
			return
		}
		j.fd = fd
		notify(signal)
	}()
	return C.int(signal)
}

//export boxTake
func boxTake(signalFD, accept C.int, shared *C.uint8_t) C.int {
	z := active.Load()
	if z == nil {
		return -1
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	k := int(signalFD)
	j := z.jobs[k]
	if j == nil {
		return -1
	}
	delete(z.jobs, k)
	j.cancel()
	if accept == 0 || j.fd < 0 {
		if j.fd >= 0 {
			z.detach(j.fd)
			unix.Close(j.fd)
		}
		return -1
	}
	if _, ok := z.links.Load(j.fd); ok {
		*shared = 1
	}
	z.tcp.Add(1)
	return C.int(j.fd)
}

func check(r C.int) error {
	if r == 0 {
		return nil
	}
	return fmt.Errorf("zeptun %d %s", int(r), C.GoString(C.zeptun_strerror(r)))
}
