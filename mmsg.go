package zeptun

import (
	"encoding/binary"
	"net"
	"net/netip"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Linux and Android arm64 use the same mmsghdr layout. Build iovecs
// over native loans directly. No net.Addr or []byte list per datagram.
type mmsg struct {
	hdr  unix.Msghdr
	size uint32
}

type batchSocket struct {
	raw    syscall.RawConn
	peer   unix.RawSockaddrInet6 // also large enough for sockaddr_in
	length uint32
}

func openBatch(c *net.UDPConn, dst netip.AddrPort) *batchSocket {
	if c == nil || !dst.IsValid() || dst.Addr().Zone() != "" {
		return nil
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return nil
	}
	b := &batchSocket{raw: raw}
	err = raw.Control(func(fd uintptr) {
		family, e := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_DOMAIN)
		if e != nil {
			return
		}
		switch family {
		case unix.AF_INET:
			if !dst.Addr().Unmap().Is4() {
				return
			}
			sa := (*unix.RawSockaddrInet4)(unsafe.Pointer(&b.peer))
			sa.Family = unix.AF_INET
			sa.Addr = dst.Addr().As4()
			b.length = unix.SizeofSockaddrInet4
		case unix.AF_INET6:
			b.peer.Family = unix.AF_INET6
			b.peer.Addr = dst.Addr().As16()
			b.length = unix.SizeofSockaddrInet6
		default:
			return
		}
		binary.BigEndian.PutUint16((*[2]byte)(unsafe.Pointer(&b.peer.Port))[:], dst.Port())
		// Probe the outer UDP socket independently of TUN capabilities.
		// The native UDP stack splits GRO spans for packet-only TUNs.
		// On rejection this fresh socket still receives ordinary datagrams.
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO, 1)
	})
	if err != nil || b.length == 0 {
		return nil
	}
	return b
}

func (b *batchSocket) accepts(sa *unix.RawSockaddrInet6, n uint32) bool {
	if n != b.length || sa.Family != b.peer.Family || sa.Port != b.peer.Port {
		return false
	}
	if sa.Family == unix.AF_INET {
		return (*unix.RawSockaddrInet4)(unsafe.Pointer(sa)).Addr == (*unix.RawSockaddrInet4)(unsafe.Pointer(&b.peer)).Addr
	}
	return sa.Addr == b.peer.Addr && sa.Scope_id == b.peer.Scope_id
}

// Keep one poller per direction. Go owns blocking, deadlines and close.
// Kernels that decline mmsg can still use the same buffers with msg.
type batchIO struct {
	single bool
}

func (io *batchIO) run(b *batchSocket, msgs []mmsg, receive bool, idle func()) (int, error) {
	var count uintptr
	var errno unix.Errno
	poll := b.raw.Write
	many, one := uintptr(unix.SYS_SENDMMSG), uintptr(unix.SYS_SENDMSG)
	flags := uintptr(unix.MSG_DONTWAIT | unix.MSG_NOSIGNAL)
	if receive {
		poll = b.raw.Read
		many, one = unix.SYS_RECVMMSG, unix.SYS_RECVMSG
		flags = unix.MSG_DONTWAIT
	}
	err := poll(func(fd uintptr) bool {
		for {
			if io.single {
				count, _, errno = unix.Syscall(one, fd, uintptr(unsafe.Pointer(&msgs[0].hdr)), flags)
				if errno == 0 {
					msgs[0].size = uint32(count)
					count = 1
				}
			} else {
				count, _, errno = unix.Syscall6(many, fd, uintptr(unsafe.Pointer(&msgs[0])), uintptr(len(msgs)), flags, 0, 0)
				if errno == unix.ENOSYS || errno == unix.EPERM {
					io.single = true
					continue
				}
			}
			if errno == unix.EINTR {
				continue
			}
			if errno == unix.EAGAIN {
				if receive && len(msgs) > 1 {
					idle()
					msgs = msgs[:1]
				}
				return false
			}
			return true
		}
	})
	runtime.KeepAlive(msgs)
	if err != nil {
		return 0, err
	}
	if errno != 0 {
		return 0, errno
	}
	return int(count), nil
}

type batchEntry struct {
	iov     unix.Iovec
	control [64]byte
}

func (e *batchEntry) bind(m *mmsg, s span, sa *unix.RawSockaddrInet6, length uint32) {
	e.iov.Base = (*byte)(s.data)
	e.iov.SetLen(int(s.size))
	*m = mmsg{hdr: unix.Msghdr{Name: (*byte)(unsafe.Pointer(sa)), Namelen: length, Iov: &e.iov, Iovlen: 1}}
}
