package zeptun

import (
	"io"
	"net"
)

type stream struct{ *link }

func (s *stream) LocalAddr() net.Addr  { return net.TCPAddrFromAddrPort(s.dst.AddrPort()) }
func (s *stream) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(s.src.AddrPort()) }
func (s *stream) Read(dst []byte) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	return s.readInto(dst)
}
func (s *stream) Write(src []byte) (int, error) {
	// Caller retains src after Write. Only this compatibility path copies.
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	n := 0
	var one [1]span
	for n < len(src) {
		if _, err := s.reserve(one[:]); err != nil {
			return n, err
		}
		used := copy(one[0].bytes(), src[n:])
		one[0].size = uint32(used)
		s.x.copied.Add(uint64(used))
		if _, err := s.sendLocked(one[:]); err != nil {
			return n, err
		}
		n += used
	}
	return n, nil
}
func (s *stream) CloseWrite() error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return net.ErrClosed
	}
	s.writeEOF = true
	s.wake()
	return nil
}

// net.Buffers uses writev when the destination supports it. Write must
// consume its input synchronously; the remote cannot retain borrowed memory.
func (s *stream) R1Upload(dst net.Conn) error {
	var v [burst]span
	var slices [burst][]byte
	for {
		n, err := s.take(v[:])
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		var size int64
		for i, b := range v[:n] {
			slices[i] = b.bytes()
			size += int64(b.size)
		}
		vec := net.Buffers(slices[:n])
		wrote, err := vec.WriteTo(dst)
		s.x.release(v[:n])
		s.x.tcpUp.Add(uint64(wrote))
		if err != nil {
			return err
		}
		if wrote != size {
			return io.ErrShortWrite
		}
	}
}
func (s *stream) R1Download(src net.Conn) error {
	// The upload may still be blocked in Write after a remote half-close.
	// Keep the interrupt active for the whole connection.
	go func() {
		<-s.done
		src.Close()
	}()
	var v [1]span
	for {
		if _, err := s.reserve(v[:]); err != nil {
			return err
		}
		n, err := src.Read(v[0].bytes())
		if n > 0 {
			v[0].size = uint32(n)
			if _, e := s.send(v[:]); e != nil {
				return e
			}
			s.x.tcpDown.Add(uint64(n))
		} else {
			s.x.release(v[:])
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
