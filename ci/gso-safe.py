"""Keep the existing offload policy, retry a failed aggregate without GSO.
No extra queue, pacing, worker, background probe or payload allocation.
"""
from pathlib import Path
import re, subprocess as sp, sys
root=Path(sys.argv[1]).resolve()
nb=root/'modules/mirzaquic-purego/netbatch'
tun=root/'trace-deps/sing-tun'
files={}
def get(p):return files.get(p,p.read_text())
def sub(p,a,b):
 s=get(p);assert s.count(a)==1,(p,a,s.count(a));files[p]=s.replace(a,b,1)
def regex(p,a,b):
 s,n=re.subn(a,lambda m:b(m),get(p),flags=re.M);assert n==1,(p,a,n);files[p]=s
p=nb/'batch_linux.go'
# The fully prepared Gecko/XPlus/Salamander path delegates here. Only the
# owner uses Batch; temporary change of the existing planner flag is safe.
regex(p,r'(func \(b \*Batch\) trySendWirePrefix\(p \[\]Packet, obfuscate bool\) \(n, planned int, err error\) \{)',lambda m:m[1]+'''
 // Restore GSO after ambiguous or path/group-specific errors.
 // Only explicit unsupported-operation errors disable it for this socket.
 restoreGSO := false
 defer func(){if restoreGSO{b.gso=true}}()
''')
regex(p,r'if b\.gso && \(errno == syscall\.EINVAL \|\| errno == syscall\.EIO \|\| errno == syscall\.ENOPROTOOPT \|\| errno == syscall\.EOPNOTSUPP\) \{\s*b\.gso = false\s*b\.stats\.GSOFallbacks\+\+\s*continue\s*\}',lambda m:'''if b.gso && planned>m && (errno==syscall.EINVAL||errno==syscall.EIO||errno==syscall.ENOPROTOOPT||errno==syscall.EOPNOTSUPP||errno==syscall.EMSGSIZE){
 // This syscall accepted no messages. Replan this prefix once using
 // ordinary sendmmsg, retaining the exact accepted-prefix contract.
 restoreGSO=errno!=syscall.ENOPROTOOPT&&errno!=syscall.EOPNOTSUPP
 b.gso=false
 b.stats.GSOFallbacks++
 continue
 }''')
# Preserve the prepared TUN loop, all counters, header restoration and error
# accounting. A failed aggregate is retried as individual TUN frames only
# until the end of that aggregate; the next compatible run can use USO again.
p=tun/'stack_go_io_linux.go'
sub(p,'var segments [goGSOMaxSegments + 1][]byte','var segments [goGSOMaxSegments + 1][]byte\n scalarUntil:=0')
sub(p,'if o.device.vnetHeader && !o.device.udpTransmitDisabled.Load() {','if index>=scalarUntil && o.device.vnetHeader && !o.device.udpTransmitDisabled.Load() {')
regex(p,r'case unix\.EINVAL, unix\.EIO, unix\.EOPNOTSUPP:\s*if o\.device\.udpTransmitDisabled\.CompareAndSwap\(false, true\) \{',lambda m:'''case unix.EINVAL, unix.EIO, unix.EOPNOTSUPP, unix.EMSGSIZE:
 scalarUntil=end
 // Only an explicit unsupported TUN operation disables it for this FD.
 if errno==unix.EOPNOTSUPP && o.device.udpTransmitDisabled.CompareAndSwap(false,true){''')
# Existing GRO setup is retained. It is unsafe to enable UDP_GRO on a socket
# whose receive API cannot parse the control message and split datagrams.
p=nb/'gso_safe_test.go';assert not p.exists(),p
files[p]='''//go:build linux && (amd64 || arm64)

package netbatch

import("net";"syscall";"testing")

// Exercise the real planner and retry path. Inject only the send syscall
// result, so CI does not depend on a particular failing NIC or route.
func TestBatchGSOSafeFallback(t *testing.T){
 for _,code:=range []syscall.Errno{syscall.EINVAL,syscall.EIO,syscall.EMSGSIZE,syscall.EOPNOTSUPP,syscall.ENOPROTOOPT}{
  t.Run(code.Error(),func(t *testing.T){
   s,e:=net.ListenUDP("udp4",&net.UDPAddr{IP:net.IPv4(127,0,0,1)});if e!=nil{t.Fatal(e)};defer s.Close()
   c,e:=net.DialUDP("udp4",nil,s.LocalAddr().(*net.UDPAddr));if e!=nil{t.Fatal(e)};defer c.Close()
   b,_,e:=New(c,true,false);if e!=nil{t.Fatal(e)}
   packets:=[]Packet{{Data:make([]byte,1100)},{Data:make([]byte,1100)}}
   calls:=0
   b.txCall=func(uintptr){
    calls++
    b.txErrno=0;b.txResult=0
    switch calls{
    case 1:if b.txCount!=1{t.Fatalf("initial plan=%d",b.txCount)};b.txErrno=code
    case 2:if b.txCount!=2{t.Fatalf("scalar mmsg plan=%d",b.txCount)};b.txResult=2
    default:b.txResult=uintptr(b.txCount)
    }
   }
   n,e:=b.TrySendLogical(packets);if e!=nil||n!=2||calls!=2{t.Fatal(n,e,calls)}
   if b.gso!=(code!=syscall.ENOPROTOOPT&&code!=syscall.EOPNOTSUPP){t.Fatal("wrong GSO state",b.gso)}
   n,e=b.TrySendLogical(packets);if e!=nil||n!=2||calls!=3{t.Fatal(n,e,calls)}
   want:=1;if code==syscall.ENOPROTOOPT||code==syscall.EOPNOTSUPP{want=2};if b.txCount!=want{t.Fatal("next plan",b.txCount,want)}
   if b.stats.GSOFallbacks!=1{t.Fatal(b.stats)}
   // A non-aggregate failure must not trigger a useless GSO retry.
   b.txCall=func(uintptr){calls++;b.txResult=0;b.txErrno=syscall.EINVAL}
   n,e=b.TrySendLogical(packets[:1]);if n!=0||e!=syscall.EINVAL||calls!=4{t.Fatal(n,e,calls)}
  })
 }
}
'''
for p,s in files.items():p.write_text(s)
sp.check_call(['gofmt','-w',*map(str,sorted(files))])
print('MIRZA_GSO_SAFE_FALLBACK=APPLIED',flush=True)
