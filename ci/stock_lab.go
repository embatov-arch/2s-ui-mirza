// Linux namespace experiment only. Installed in the disposable sing-box checkout.
package route

import (
 "context"
 "fmt"
 "net"
 "os"
 "sync"
 "sync/atomic"
 "time"

 "github.com/sagernet/sing-box/common/iponly"
 "github.com/sagernet/sing/common"
 "github.com/sagernet/sing/common/buf"
 "github.com/sagernet/sing/common/bufio"
 M "github.com/sagernet/sing/common/metadata"
 N "github.com/sagernet/sing/common/network"
 "golang.org/x/net/ipv4"
 "golang.org/x/sys/unix"
)

const labCap = 1024
var stockMetrics struct{ tx, rx, calls, reads, batches, full, peak, busy, blocked, lost, age, batchReaders atomic.Uint64 }
func StockReport(){
 fmt.Fprintf(os.Stderr,"STOCK_DIM tx=%d rx=%d send_calls=%d recv_calls=%d batches=%d full=%d peak=%d busy=%d blocked_ns=%d unsent=%d age_ns=%d batch_readers=%d\n",stockMetrics.tx.Load(),stockMetrics.rx.Load(),stockMetrics.calls.Load(),stockMetrics.reads.Load(),stockMetrics.batches.Load(),stockMetrics.full.Load(),stockMetrics.peak.Load(),stockMetrics.busy.Load(),stockMetrics.blocked.Load(),stockMetrics.lost.Load(),stockMetrics.age.Load(),stockMetrics.batchReaders.Load())
}
func labDelay(n int) time.Duration {
 switch {
 case n>=labCap:return 0
 case n>=768:return 1280*time.Microsecond
 case n>=512:return 1536*time.Microsecond
 default:return 2048*time.Microsecond
 }
}
// Keep the receive-side pacing identical to the previous run.
func labReadDelay(n int) time.Duration {
 switch {
 case n>=1024:return 0
 case n>=512:return 128*time.Microsecond
 default:return 256*time.Microsecond
 }
}
type labBatch struct{
 packets [labCap]*buf.Buffer
 n int
 first time.Time
}
func (b *labBatch) release(){
 for i,p:=range b.packets[:b.n]{p.Release(); b.packets[i]=nil}
 b.n=0
}
type stockInput interface {
 InitializeReadWaiter(N.ReadWaitOptions) bool
 WaitReadPackets() ([]*buf.Buffer,[]M.Socksaddr,error)
}

func stockRelay(ctx context.Context, c N.PacketConn, remote net.PacketConn, dst M.Socksaddr, closeFn N.CloseHandlerFunc) {
 base:=remote
 if x,ok:=base.(*iponly.PacketConn);ok {base=x.NetPacketConn}
 if x,ok:=base.(*trackedPacketConn);ok {base=x.NetPacketConn}
 if x,ok:=base.(*bufio.ExtendedUDPConn);ok {base=x.UDPConn}
 raw,ok:=common.Cast[*net.UDPConn](base)
 if !ok {panic(fmt.Sprintf("lab: no UDP socket in %T",base))}
 fd,err:=raw.SyscallConn(); if err!=nil{panic(err)}
 if err=fd.Control(func(f uintptr){
  for _,opt:=range []int{unix.UDP_GRO,unix.UDP_SEGMENT}{
   if e:=unix.SetsockoptInt(int(f),unix.IPPROTO_UDP,opt,0);e!=nil{panic(e)}
  }
 });err!=nil{panic(err)}
 sock:=ipv4.NewPacketConn(raw)
 addr:=dst.UDPAddr()
 var mu sync.Mutex
 space:=sync.NewCond(&mu)
 cur,spare:=new(labBatch),new(labBatch)
 wake:=make(chan struct{},1)
 done:=make(chan struct{})
 closed:=false
 finish:=func(e error){
  mu.Lock()
  if closed {mu.Unlock();return}
  closed=true;close(done);space.Broadcast();cur.release();mu.Unlock()
  remote.Close();c.Close()
  if closeFn!=nil {closeFn(e)}
 }
 go func(){select{case <-ctx.Done():finish(ctx.Err());case <-done:}}()
 go func(){
  reader,batch:=c.(stockInput)
  if batch {reader.InitializeReadWaiter(N.ReadWaitOptions{BatchSize:labCap});stockMetrics.batchReaders.Add(1)}
  for {
   var v []*buf.Buffer
   if batch {
    group,_,e:=reader.WaitReadPackets(); if e!=nil{finish(e);return};v=group
   }else{
    b:=buf.NewSize(2048)
    if _,e:=c.ReadPacket(b);e!=nil{b.Release();finish(e);return}
    v=[]*buf.Buffer{b}
   }
   for len(v)>0 {
    mu.Lock()
    for !closed && cur.n==labCap {space.Wait()}
    if closed {mu.Unlock();for _,p:=range v{p.Release()};return}
    old:=cur.n
    if old==0 {cur.first=time.Now()}
    n:=copy(cur.packets[old:],v); cur.n+=n;v=v[n:]
    if old==0 || labDelay(cur.n)!=labDelay(old){select{case wake<-struct{}{}:default:}}
    mu.Unlock()
   }
  }
 }()
 go func(){
  msgs:=make([]ipv4.Message,labCap)
  for i:=range msgs {msgs[i].Buffers=make([][]byte,1);msgs[i].Addr=addr}
  timer:=time.NewTimer(time.Hour);timer.Stop();defer timer.Stop()
  for {
   mu.Lock()
   if closed{mu.Unlock();return}
   if cur.n==0 {mu.Unlock();select{case <-done:return;case <-wake:};continue}
   deadline:=cur.first.Add(labDelay(cur.n))
   if left:=time.Until(deadline);left>0{
    mu.Unlock();timer.Reset(left)
    select{case <-done:return;case <-wake:timer.Stop();case <-timer.C:}
    continue
   }
   b:=cur;cur,spare=spare,b
   space.Broadcast();mu.Unlock()
   stockMetrics.age.Add(uint64(time.Since(b.first)))
   stockMetrics.batches.Add(1)
   if b.n==labCap {stockMetrics.full.Add(1)}
   if uint64(b.n)>stockMetrics.peak.Load(){stockMetrics.peak.Store(uint64(b.n))}
   for i,p:=range b.packets[:b.n]{msgs[i].Buffers[0]=p.Bytes()}
   sent:=0
   for sent<b.n{
    stockMetrics.calls.Add(1)
    n,e:=sock.WriteBatch(msgs[sent:b.n],0)
    if n>0 {sent+=n}
    if e!=nil || n<=0{break}
   }
   stockMetrics.tx.Add(uint64(sent));stockMetrics.lost.Add(uint64(b.n-sent))
   ended:=time.Now()
   b.release()
   mu.Lock()
   if cur.n>0 {
    if late:=ended.Sub(cur.first.Add(labDelay(cur.n)));late>0{stockMetrics.busy.Add(1);stockMetrics.blocked.Add(uint64(late))}
   }
   mu.Unlock()
  }
 }()
 go func(){
  msgs:=make([]ipv4.Message,labCap)
  var writer N.PacketBatchWriter
  if x,ok:=c.(interface{CreatePacketBatchWriter()(N.PacketBatchWriter,bool)});ok{writer,_=x.CreatePacketBatchWriter()}
  addrs:=make([]M.Socksaddr,labCap)
  for i:=range msgs{msgs[i].Buffers=make([][]byte,1);addrs[i]=dst}
  width:=64
  for {
   v:=make([]*buf.Buffer,width)
   for i:=range v {
    b:=buf.NewSize(2048);b.Resize(128,0);v[i]=b
    msgs[i].Buffers[0]=b.FreeBytes()
   }
   stockMetrics.reads.Add(1)
   n,e:=sock.ReadBatch(msgs[:width],0)
   if n<0{n=0}
   for _,b:=range v[n:]{b.Release()}
   if e!=nil{for _,b:=range v[:n]{b.Release()};finish(e);return}
   stockMetrics.rx.Add(uint64(n))
   start:=time.Now()
   for i,b:=range v[:n]{b.Extend(msgs[i].N)}
   if writer!=nil && n>0{
    if err:=writer.WritePacketBatch(v[:n],addrs[:n]);err!=nil{finish(err);return}
   }else{for i,b:=range v[:n] {
    if err:=c.WritePacket(b,dst);err!=nil{for _,other:=range v[i+1:n]{other.Release()};finish(err);return}
   }}
   width=min(labCap,max(8,n*2))
   if left:=labReadDelay(n)-time.Since(start);left>0{ts:=unix.NsecToTimespec(left.Nanoseconds());_ = unix.Nanosleep(&ts,nil)}
  }
 }()
}
