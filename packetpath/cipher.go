package r1packet

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

// Only the connected socket created by DefaultDialer is eligible, never
// an arbitrary Upstream() (which could be another proxy or a meter).
var CipherGSO, CipherGRO atomic.Uint64

type Native interface { R1NativeUDP() *net.UDPConn }

func Cipher(conn net.Conn, open func(net.Conn) N.NetPacketConn) net.PacketConn {
	n,ok:=conn.(Native)
	if !ok { return open(conn) }
	raw:=n.R1NativeUDP()
	if raw==nil || raw.RemoteAddr()==nil { return open(conn) }
	wire:=&cipherWire{Conn:conn,raw:raw, batch:ipv4.NewPacketConn(raw)}
	return &cipherPackets{NetPacketConn:open(wire),wire:wire}
}

type cipherPackets struct {
	N.NetPacketConn
	wire *cipherWire
	tx,rx sync.Mutex
	width int
	options N.ReadWaitOptions
}

type cipherWire struct {
	net.Conn
	raw *net.UDPConn
	batch interface {
		ReadBatch([]ipv4.Message,int)(int,error)
		WriteBatch([]ipv4.Message,int)(int,error)
	}
	collect bool
	encoded []*buf.Buffer
	noGSO,scalar bool
	probed,gro,readSingle bool
	rx *cipherWindow
	tail []byte
	stride int
}

func (w *cipherWire) WriteBuffer(b *buf.Buffer) error {
	if !w.collect {
		defer b.Release()
		n,err:=w.Conn.Write(b.Bytes())
		if err==nil && n!=b.Len(){return io.ErrShortWrite}
		return err
	}
	b.IncRef()
	w.encoded=append(w.encoded,b)
	return nil
}
func (w *cipherWire) Write(b []byte)(int,error){
	if !w.collect {return w.Conn.Write(b)}
	owned:=buf.NewSize(len(b))
	copy(owned.Extend(len(b)),b)
	return len(b),w.WriteBuffer(owned)
}
func (c *cipherPackets) WriteTo(b []byte,a net.Addr)(int,error){
	c.tx.Lock();defer c.tx.Unlock()
	return c.NetPacketConn.WriteTo(b,a)
}
func (c *cipherPackets) WritePacket(b *buf.Buffer,a M.Socksaddr)error{
	c.tx.Lock();defer c.tx.Unlock()
	return c.NetPacketConn.WritePacket(b,a)
}

// Keep all cipher, salt, nonce and address handling in sing-shadowsocks2.
// The collector only sees complete encrypted datagrams.
func (c *cipherPackets) R1WriteBatch(data [][]byte,dst M.Socksaddr)error{
	c.tx.Lock();defer c.tx.Unlock()
	w:=c.wire
	addr:=address(dst)
	w.collect=true
	defer func(){
		w.collect=false
		for _,b:=range w.encoded { b.DecRef(); b.Release() }
		clear(w.encoded)
		w.encoded=w.encoded[:0]
	}()
	for _,p:=range data {
		n,err:=c.NetPacketConn.WriteTo(p,addr)
		if err!=nil {return err}
		if n!=len(p){return io.ErrShortWrite}
	}
	return w.send(w.encoded)
}

func cmsg(oob []byte,size int) []byte {
	oob=oob[:unix.CmsgSpace(2)]
	h:=(*unix.Cmsghdr)(unsafe.Pointer(&oob[0]))
	h.Level=unix.IPPROTO_UDP
	h.Type=unix.UDP_SEGMENT
	h.SetLen(unix.CmsgLen(2))
	binary.NativeEndian.PutUint16(oob[unix.CmsgLen(0):],uint16(size))
	return oob
}

func offloadError(err error)bool{
	return errors.Is(err,unix.EIO)||errors.Is(err,unix.EINVAL)||errors.Is(err,unix.EMSGSIZE)||
		errors.Is(err,unix.ENOPROTOOPT)||errors.Is(err,unix.EOPNOTSUPP)||errors.Is(err,unix.EPERM)||errors.Is(err,unix.ENOSYS)
}

// A run of equal-length ciphertexts can have a single shorter tail.
func runEnd(v []*buf.Buffer, start int) int {
	end:=start+1
	size:=v[start].Len()
	total:=size
	for size>0 && end<len(v) && end-start<64 {
		n:=v[end].Len()
		if n==0 || n>size || total+n>65507 {break}
		end++
		total+=n
		if n<size {break}
	}
	return end
}

type cipherVector struct {
	views [64][]byte
	msgs [64]ipv4.Message
	ends [64]int
	control [64][32]byte
}
var vectors=sync.Pool{New:func()any{return new(cipherVector)}}
func (w *cipherWire) send(v []*buf.Buffer) error {
	var vec *cipherVector
	plainLeft:=0
	for len(v)>0 {
		if w.scalar || len(v)==1 {
			n,err:=w.Conn.Write(v[0].Bytes())
			if err!=nil{return err}
			if n!=v[0].Len(){return io.ErrShortWrite}
			v=v[1:]
			continue
		}
		n:=min(64,len(v))
		if plainLeft>0 { n=min(n,plainLeft) }
		if vec==nil {
			vec=vectors.Get().(*cipherVector)
			defer func(){clear(vec.views[:]);clear(vec.msgs[:]);vectors.Put(vec)}()
		}
		views:=vec.views[:n]
		for i:=range views {views[i]=v[i].Bytes()}
		msgs:=vec.msgs[:0]
		ends,control:=&vec.ends,&vec.control
		for i:=0;i<n;{
			end:=i+1
			if !w.noGSO && plainLeft==0 { end=runEnd(v[:n],i) }
			m:=ipv4.Message{Buffers:views[i:end:end]}
			if end>i+1 { m.OOB=cmsg(control[len(msgs)][:],len(views[i])) }
			ends[len(msgs)]=end
			msgs=append(msgs,m)
			i=end
		}
		sent,err:=w.batch.WriteBatch(msgs,0)
		committed:=0
		if sent>0 {
			for _,m:=range msgs[:sent] { if len(m.OOB)>0 {CipherGSO.Add(1)} }
			committed=ends[sent-1]
			v=v[committed:]
			plainLeft=max(0,plainLeft-committed)
		}
		if err!=nil {
			if !offloadError(err) || sent>=len(msgs) {return err}
			i:=max(0,sent)
			if errors.Is(err,unix.EMSGSIZE) {
				// Only the rejected aggregate is suspect. A single oversized
				// ciphertext can't be split without breaking its authentication.
				if len(msgs[i].OOB)==0 {return err}
				plainLeft=ends[i]-committed
			} else if len(msgs[i].OOB)>0 {w.noGSO=true} else {w.scalar=true}
			continue
		}
		if sent<=0 {return io.ErrNoProgress}
	}
	return nil
}

// Small elastic read window. Idle sessions start with one packet. Extra
// slots appear only after data, and an underfilled read reduces the window.
type cipherWindow struct {
	msgs [4]ipv4.Message
	vec [4][1][]byte
	ctrl [4][128]byte
	at, count, width int
}

func (w *cipherWire) pending() bool {
	return len(w.tail)>0 || (w.rx!=nil && w.rx.at<w.rx.count)
}

func (w *cipherWire) receive(dst []byte, control []byte)(int,int,int,error) {
	if w.rx==nil { w.rx=&cipherWindow{width:1} }
	r:=w.rx
	if r.at==r.count && !w.readSingle {
		for i:=0;i<r.width;i++ {
			if i==0 { r.vec[i][0]=dst } else if r.vec[i][0]==nil {r.vec[i][0]=make([]byte,65535)}
			r.msgs[i]=ipv4.Message{Buffers:r.vec[i][:],OOB:r.ctrl[i][:]}
		}
		n,err:=w.batch.ReadBatch(r.msgs[:r.width],0)
		r.vec[0][0]=nil
		if err!=nil {
			if !offloadError(err) {return 0,0,0,err}
			w.readSingle=true
		} else {
			if n<=0{return 0,0,0,io.ErrNoProgress}
			r.at,r.count=0,n
			if n==r.width { r.width=min(4,2*n) } else {r.width=max(1,n)}
			for i:=r.width;i<len(r.vec);i++ {r.vec[i][0]=nil}
		}
	}
	if w.readSingle {
		n,k,flags,_,err:=w.raw.ReadMsgUDP(dst,control)
		return n,k,flags,err
	}
	i:=r.at
	r.at++
	m:=r.msgs[i]
	if m.N>len(dst) || m.NN>len(control) {return 0,0,0,io.ErrShortBuffer}
	if i>0 {copy(dst,r.vec[i][0][:m.N])}
	copy(control,r.ctrl[i][:m.NN])
	return m.N,m.NN,m.Flags,nil
}

// GRO belongs to this one socket. Split before authenticating each datagram.
// A short last segment is legal. Never feed an aggregate to a scalar decoder.
func (w *cipherWire) Read(p []byte)(int,error){
	if len(w.tail)>0 {
		n:=min(w.stride,len(w.tail))
		if n>len(p){return 0,io.ErrShortBuffer}
		copy(p,w.tail[:n])
		w.tail=w.tail[n:]
		if len(w.tail)==0 { w.tail=nil }
		return n,nil
	}
	if !w.probed { return w.Conn.Read(p) }
	var oob [128]byte
	var storage *buf.Buffer
	dst:=p
	if len(p)<65535 && !w.pending() {
		storage=buf.NewSize(65535)
		defer storage.Release()
		dst=storage.FreeBytes()
	}
	n,k,flags,err:=w.receive(dst,oob[:])
	if err!=nil{return 0,err}
	if flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC)!=0{return 0,io.ErrShortBuffer}
	for data:=oob[:k];len(data)>0;{
		h,body,rest,e:=unix.ParseOneSocketControlMessage(data)
		if e!=nil{return 0,e}
		if h.Level==unix.IPPROTO_UDP && h.Type==unix.UDP_GRO {
			if len(body)!=4 {return 0,os.ErrInvalid}
			step:=int(binary.NativeEndian.Uint32(body))
			if step<=0 || step>65535{return 0,os.ErrInvalid}
			if step<n {
				w.tail=append([]byte(nil),dst[step:n]...)
				w.stride=step
				CipherGRO.Add(1)
				n=step
			}
			break
		}
		data=rest
	}
	if n>len(p){return 0,io.ErrShortBuffer}
	if storage!=nil{copy(p,dst[:n])}
	return n,nil
}

func (c *cipherPackets) ReadFrom(p []byte)(int,net.Addr,error){
	c.rx.Lock();defer c.rx.Unlock()
	return c.NetPacketConn.ReadFrom(p)
}
func (c *cipherPackets) ReadPacket(b *buf.Buffer)(M.Socksaddr,error){
	c.rx.Lock();defer c.rx.Unlock()
	return c.NetPacketConn.ReadPacket(b)
}
func (c *cipherPackets) InitializeReadWaiter(o N.ReadWaitOptions)bool{
	c.width=min(64,max(1,o.BatchSize))
	c.options=o
	return false
}
func (c *cipherPackets) WaitReadPackets()([]*buf.Buffer,[]M.Socksaddr,error){
	c.rx.Lock();defer c.rx.Unlock()
	w:=c.wire
	if !w.probed {
		w.probed=true
		if fd,err:=w.raw.SyscallConn();err==nil{
			_ = fd.Control(func(s uintptr){
				w.gro=unix.SetsockoptInt(int(s),unix.IPPROTO_UDP,unix.UDP_GRO,1)==nil
			})
		}
	}
	var buffers []*buf.Buffer
	var sources []M.Socksaddr
	for {
		capacity:=65535
		if len(w.tail)>0 {capacity=min(w.stride,len(w.tail))}
		if len(w.tail)==0 && w.pending() {capacity=max(1,w.rx.msgs[w.rx.at].N)}
		b:=buf.NewSize(capacity)
		addr,err:=c.NetPacketConn.ReadPacket(b)
		if err!=nil {b.Release();buf.ReleaseMulti(buffers);return nil,nil,err}
		buffers=append(buffers,c.options.Copy(b))
		sources=append(sources,addr)
		if !w.pending() || len(buffers)>=c.width {return buffers,sources,nil}
	}
}
