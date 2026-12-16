"""One ready notification and one Linux poll; reuse RX descriptors.
No new payload storage, worker, rate cap, group delay or retransmission rule.
Apply only to the pinned, prepared standalone source tree.
"""
from pathlib import Path
import sys, subprocess as sp
root=Path(sys.argv[1]).resolve()
tun=root/'trace-deps/sing-tun'
netbatch=root/'modules/mirzaquic-purego/netbatch'
files={}
def get(p):return files[p] if p in files else p.read_text()
def sub(p,a,b):
 s=get(p);assert s.count(a)==1,(str(p),a,s.count(a));files[p]=s.replace(a,b,1)

# The existing lifetime lock covers both publish and consume. Clearing a
# pending bit before/after an unlocked read can lose a concurrent wake.
p=tun/'stack_go_poller_linux.go'
sub(p,'"encoding/binary"','"encoding/binary"\n "fmt"\n "os"\n "sync/atomic"')
sub(p,'type goPoller struct {','''type goPoller struct {
 wakePending bool // protected by access, exactly like closed
 mqWakeWrites, mqWakeMerged, mqWaitCalls, mqEmptyWaits atomic.Uint64
''')
sub(p,'func (p *goPoller) wait(timeout time.Duration, events []goSocketEvent) (uint8, int, error) {','''func (p *goPoller) wait(timeout time.Duration, events []goSocketEvent) (uint8, int, error) {
 if mqPollReport{p.mqWaitCalls.Add(1)}''')
sub(p,'var deviceReady uint8','if mqPollReport && eventCount==0{p.mqEmptyWaits.Add(1)}\n var deviceReady uint8')
sub(p,'var value [8]byte\n\t\t\t_, _ = unix.Read(p.eventDescriptor, value[:])','p.mqDrainWake()')
start='func (p *goPoller) wake() {'
end='func (p *goPoller) close() error {'
s=get(p);assert s.count(start)==s.count(end)==1
files[p]=s[:s.index(start)]+'''// The eventfd is nonblocking. Publishers make their work visible before
// calling wake; an already pending wake is sufficient for all that work.
var mqPollReport=os.Getenv("MQ_GRANT_SUMMARY")=="1"

func(p *goPoller) wake(){
 p.access.Lock()
 defer p.access.Unlock()
 if p.closed{return}
 if p.wakePending{if mqPollReport{p.mqWakeMerged.Add(1)};return}
 var value [8]byte
 binary.NativeEndian.PutUint64(value[:],1)
 for{
  if mqPollReport{p.mqWakeWrites.Add(1)}
  _,e:=unix.Write(p.eventDescriptor,value[:])
  if e==unix.EINTR{continue}
  // EAGAIN means the eventfd already contains an unread signal.
  if e==nil||e==unix.EAGAIN{p.wakePending=true}
  return
 }
}
func(p *goPoller) mqDrainWake(){
 p.access.Lock()
 defer p.access.Unlock()
 if p.closed{return}
 var value [8]byte
 for{
  _,e:=unix.Read(p.eventDescriptor,value[:])
  if e==unix.EINTR{continue}
  p.wakePending=false
  return
 }
}

'''+s[s.index(end):]
sub(p,'p.closed = true\n\treturn E.Errors(unix.Close(p.epollDescriptor), unix.Close(p.eventDescriptor))','''p.closed = true
 if mqPollReport{fmt.Fprintf(os.Stderr,"MQTUN_POLL waits=%d empty_waits=%d wake_writes=%d merged_wakes=%d\\n",p.mqWaitCalls.Load(),p.mqEmptyWaits.Load(),p.mqWakeWrites.Load(),p.mqWakeMerged.Load())}
 return E.Errors(unix.Close(p.epollDescriptor), unix.Close(p.eventDescriptor))''')

# Linux takeTransmitWritable is a no-op; Darwin has a real userspace
# transmit completion queue. Preserve the existing two-stage path for it.
p=tun/'stack_go_io_linux.go'
s=get(p)
assert s.count('func (o *goLinuxIO) takeTransmitWritable(writable []*goBlockedWriters) []*goBlockedWriters {\n\treturn writable\n}')==1,p
files[p]=s+'\n// Linux can wait once: the kernel readiness queue is authoritative.\nfunc (*goLinuxIO) mqSinglePoll() bool { return true }\n'
p=tun/'stack_go_engine.go'
sub(p,'''tunReadable, eventCount, err := e.platformIO.wait(0, e.socketEvents)
\te.transmitWritable = e.platformIO.takeTransmitWritable(e.transmitWritable)
\tif timeout != 0 && !tunReadable && eventCount == 0 && len(e.transmitWritable) == 0 && err == nil && e.controlStack.head.Load() == nil && len(e.mqLoan) == 0 {
\t\ttunReadable, eventCount, err = e.platformIO.wait(e.idleTimeout(timeout), e.socketEvents)
\t}''','''var tunReadable bool
 var eventCount int
 var err error
 if single,ok:=e.platformIO.(interface{mqSinglePoll()bool});ok&&single.mqSinglePoll(){
  e.transmitWritable=e.platformIO.takeTransmitWritable(e.transmitWritable)
  if len(e.transmitWritable)!=0||e.controlStack.head.Load()!=nil||len(e.mqLoan)>0{timeout=0}
  if timeout!=0{timeout=e.idleTimeout(timeout)}
  // The producer sees goEngineParked and signals eventfd if it races
  // with this check. No nonblocking epoll probe before the real wait.
  if e.controlStack.head.Load()!=nil||len(e.mqLoan)>0{timeout=0}
  tunReadable,eventCount,err=e.platformIO.wait(timeout,e.socketEvents)
 }else{
  tunReadable,eventCount,err=e.platformIO.wait(0,e.socketEvents)
  e.transmitWritable=e.platformIO.takeTransmitWritable(e.transmitWritable)
  if timeout!=0&&!tunReadable&&eventCount==0&&len(e.transmitWritable)==0&&err==nil&&e.controlStack.head.Load()==nil&&len(e.mqLoan)==0{
   tunReadable,eventCount,err=e.platformIO.wait(e.idleTimeout(timeout),e.socketEvents)
  }
 }''')

# Reuse immutable RX iovec pointers and descriptor suffixes. The kernel
# writes the returned prefix, plus potentially the first uncompleted entry.
# Full reinitialization remains the conservative error path; no change to
# the recv vector size, socket, ownership, GRO parsing or packet order.
p=netbatch/'batch_linux.go'
sub(p,'type Batch struct {','type Batch struct {\n mqRXReset int // zero means reset all descriptors')
sub(p,'''for i := range b.rx {
\t\tb.rxiov[i] = syscall.Iovec{Base: &b.rxbuf[i*65536], Len: 65536}
\t\tb.rx[i] = message{Header: syscall.Msghdr{Name: &b.rxaddr[i][0], Namelen: 28, Iov: &b.rxiov[i], Iovlen: 1, Control: &b.rxctrl[i][0], Controllen: 64}}
\t}
\te := b.raw.Control(b.rxCall)''','''reset:=b.mqRXReset
 if reset<=0||reset>len(b.rx){reset=len(b.rx)}
 for i:=range b.rx[:reset]{
  b.rxiov[i]=syscall.Iovec{Base:&b.rxbuf[i*65536],Len:65536}
  b.rx[i]=message{Header:syscall.Msghdr{Name:&b.rxaddr[i][0],Namelen:28,Iov:&b.rxiov[i],Iovlen:1,Control:&b.rxctrl[i][0],Controllen:64}}
 }
 b.mqRXReset=0 // reset everything after unexpected failure
 e:=b.raw.Control(b.rxCall)''')
sub(p,'''got, errno := b.rxResult, b.rxErrno
\tif errno != 0 {
\t\treturn 0, errno
\t}
\truntime.KeepAlive(b)''','''got,errno:=b.rxResult,b.rxErrno
 if errno!=0{
  // EAGAIN on the first receive cannot advance the vector.
  if errno==syscall.EAGAIN{b.mqRXReset=1}
  return 0,errno
 }
 if got>uintptr(len(b.rx)){return 0,errors.New("invalid recvmmsg count")}
 b.mqRXReset=min(len(b.rx),int(got)+1)
 runtime.KeepAlive(b)''')

# Real Linux eventfd/epoll regression, including consume then new publication.
p=tun/'mq_ready_poll_test.go'
assert not p.exists(),p
files[p]='''//go:build linux

package tun
import("encoding/binary";"sync";"testing";"time";"golang.org/x/sys/unix")
func TestMQReadyPollCoalescing(t *testing.T){
 p:=new(goPoller);if e:=p.open(-1);e!=nil{t.Fatal(e)};defer p.close()
 for round:=0;round<40;round++{
  var wg sync.WaitGroup
  for i:=0;i<16;i++{wg.Add(1);go func(){defer wg.Done();p.wake()}()};wg.Wait()
  var b [8]byte;n,e:=unix.Read(p.eventDescriptor,b[:]);if e!=nil||n!=8||binary.NativeEndian.Uint64(b[:])!=1{t.Fatal(round,n,e,b)}
  p.mqDrainWake() // EAGAIN after the explicit inspection still clears pending
  p.wake()
  _,_,e=p.wait(time.Second,nil);if e!=nil{t.Fatal(e)}
  if p.wakePending{t.Fatal("wake did not drain",round)}
 }
}
'''
# Verify every anchor before writing the prepared source tree.
for p,s in files.items():p.write_text(s)
sp.check_call(['gofmt','-w',*map(str,sorted(files))])
print('MIRZA_TUN_SINGLE_POLL=APPLIED',flush=True)
print('MIRZA_TUN_WAKE_COALESCING=APPLIED',flush=True)
print('MIRZA_NETBATCH_RX_DESCRIPTOR_REUSE=APPLIED',flush=True)
