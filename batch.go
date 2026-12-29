//go:build linux

package zeptun

import (
 "encoding/binary"
 "fmt"
 "io"
 "os"
 "runtime"
 "sync"
 "sync/atomic"
 "unsafe"

 "github.com/sagernet/sing/common/buf"
 M "github.com/sagernet/sing/common/metadata"
 N "github.com/sagernet/sing/common/network"
 "golang.org/x/sys/unix"
)

var _ N.PacketBatchReadWaiter = (*packets)(nil)
var _ N.PacketBatchWriter = (*packets)(nil)

// Linux mmsghdr has the same trailing alignment as msghdr.
type multiMsg struct {
 hdr unix.Msghdr
 size uint32
}

const readSlots = 8
type rxBlock struct {
 frames [readSlots][65537]byte
 vec [readSlots]unix.Iovec
 msg [readSlots]multiMsg
 next,count int
}
var blocks = sync.Pool{New:func() any{return new(rxBlock)}}
type batchState struct {
 options N.ReadWaitOptions
 block *rxBlock
 terminal error
}
var rxCalls,rxFrames,rxPackets,txCalls,txPackets atomic.Uint64

func batchReport(){
 fmt.Fprintf(os.Stderr,"BATCH recv_calls=%d frames=%d datagrams=%d send_calls=%d replies=%d\n",rxCalls.Load(),rxFrames.Load(),rxPackets.Load(),txCalls.Load(),txPackets.Load())
}
func (p *packets) InitializeReadWaiter(o N.ReadWaitOptions) bool {
 p.mu.Lock()
 defer p.mu.Unlock()
 if o.BatchSize<1 || o.BatchSize>64 { o.BatchSize=64 }
 p.options=o
 return false
}

// Never retain a scratch block while waiting on an idle file descriptor.
func (p *packets) receiveFrames() error {
 raw,err:=p.c.SyscallConn()
 if err!=nil{return err}
 var failure error
 err=raw.Read(func(fd uintptr) bool {
  b:=blocks.Get().(*rxBlock)
  for i:=range b.msg {
   b.vec[i].Base=&b.frames[i][0]
   b.vec[i].SetLen(len(b.frames[i]))
   b.msg[i]=multiMsg{hdr:unix.Msghdr{Iov:&b.vec[i],Iovlen:1}}
  }
  for {
   n,_,e:=unix.Syscall6(unix.SYS_RECVMMSG,fd,uintptr(unsafe.Pointer(&b.msg[0])),readSlots,unix.MSG_DONTWAIT,0,0)
   runtime.KeepAlive(b)
   if e==unix.EINTR {continue}
   if e!=0 || n==0 {
    blocks.Put(b)
    if e==unix.EAGAIN{return false}
    if e!=0 {failure=e} else {failure=io.EOF}
    return true
   }
   b.next,b.count=0,int(n)
   p.block=b
   rxCalls.Add(1)
   return true
  }
 })
 if err!=nil{return err}
 return failure
}
func (p *packets) releaseBlock(){
 if p.block!=nil {
  b:=p.block
  p.block=nil
  p.rest=nil
  blocks.Put(b)
 }
}
func (p *packets) nextFrame() error {
 if p.terminal!=nil{return p.terminal}
 if p.block==nil {
  if err:=p.receiveFrames();err!=nil{return err}
 }
 b:=p.block
 i:=b.next
 b.next++
 msg:=&b.msg[i]
 if msg.size<2 || msg.hdr.Flags&unix.MSG_TRUNC!=0 {
  p.terminal=io.ErrUnexpectedEOF
  if msg.size==0 {p.terminal=io.EOF}
  p.releaseBlock()
  return p.terminal
 }
 frame:=b.frames[i][:msg.size]
 p.segment=int(binary.BigEndian.Uint16(frame))
 p.rest=frame[2:]
 rxFrames.Add(1)
 return nil
}

// Consume one logical datagram. An empty frame still yields one datagram.
// The last segment may be shorter. Never return pool-backed slices to a writer.
func (p *packets) take(b *buf.Buffer) error {
 n:=len(p.rest)
 if p.segment>0 && n>p.segment {n=p.segment}
 if n>b.FreeLen(){return io.ErrShortBuffer}
 if n>0 {copy(b.Extend(n),p.rest[:n])}
 p.rest=p.rest[n:]
 if len(p.rest)==0 {
  p.rest=nil
  if p.block!=nil && p.block.next==p.block.count {p.releaseBlock()}
 }
 return nil
}
func (p *packets) ReadPacket(b *buf.Buffer)(M.Socksaddr,error){
 p.mu.Lock()
 defer p.mu.Unlock()
 if p.rest==nil {
  if err:=p.nextFrame();err!=nil{return M.Socksaddr{},err}
 }
 if err:=p.take(b);err!=nil{return M.Socksaddr{},err}
 return p.dst,nil
}
func (p *packets) WaitReadPackets()([]*buf.Buffer,[]M.Socksaddr,error){
 p.mu.Lock()
 defer p.mu.Unlock()
 o:=p.options
 limit:=o.BatchSize
 if limit<1 {limit=64}
 var buffers []*buf.Buffer
 var dst []M.Socksaddr
 for len(buffers)<limit {
  if p.rest==nil {
   if p.block==nil && len(buffers)>0 {break}
   if err:=p.nextFrame();err!=nil {
    if len(buffers)>0 {break}
    return nil,nil,err
   }
  }
  n:=len(p.rest)
  if p.segment>0 && n>p.segment {n=p.segment}
  b:=o.NewBufferSize(max(1,n))
  if err:=p.take(b);err!=nil{
   b.Release()
   for _,v:=range buffers {v.Release()}
   return nil,nil,err
  }
  o.PostReturn(b)
  buffers=append(buffers,b)
  dst=append(dst,p.dst)
 }
 rxPackets.Add(uint64(len(buffers)))
 return buffers,dst,nil
}

// One seqpacket per reply, submitted together. Resume after short sends
// without replaying messages. RawConn.Write delegates EAGAIN to netpoll.
func (p *packets) WritePacketBatch(bs []*buf.Buffer,dst []M.Socksaddr) error {
 defer func(){for _,b:=range bs {b.Release()}}()
 if len(bs)!=len(dst){return io.ErrShortBuffer}
 raw,err:=p.c.SyscallConn()
 if err!=nil{return err}
 var header=[1]byte{1}
 var vec [64][2]unix.Iovec
 var msgs [64]multiMsg
 for base:=0;base<len(bs);base+=64 {
  count:=0
  for i:=base;i<min(base+64,len(bs));i++ {
   if dst[i]!=p.dst {continue}
   v:=&vec[count]
   v[0].Base=&header[0]
   v[0].SetLen(1)
   m:=&msgs[count]
   *m=multiMsg{hdr:unix.Msghdr{Iov:&v[0],Iovlen:1}}
   if data:=bs[i].Bytes();len(data)>0 {
    v[1].Base=&data[0]
    v[1].SetLen(len(data))
    m.hdr.Iovlen=2
   }
   count++
  }
  sent:=0
  var failure error
  err=raw.Write(func(fd uintptr) bool{
   for sent<count {
    n,_,e:=unix.Syscall6(unix.SYS_SENDMMSG,fd,uintptr(unsafe.Pointer(&msgs[sent])),uintptr(count-sent),unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL,0,0)
    if e==unix.EINTR{continue}
    if e==unix.EAGAIN{return false}
    if e!=0{failure=e;return true}
    if n==0{failure=io.ErrShortWrite;return true}
    sent+=int(n)
    txCalls.Add(1)
    txPackets.Add(uint64(n))
   }
   return true
  })
  runtime.KeepAlive(bs)
  runtime.KeepAlive(msgs[:])
  if err!=nil{return err}
  if failure!=nil{return failure}
 }
 return nil
}
