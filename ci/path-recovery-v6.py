#!/usr/bin/env python3
"""Recover on the existing QUIC owner; keep GSO and DPLPMTUD enabled.
RFC 9000 section 14, RFC 8899, Linux udp(7)/sendmmsg(2).
No new queue, worker, limiter or unprotected socket. No change to TLS/identity.
"""
from pathlib import Path
import subprocess as sp
import sys
root=Path(sys.argv[1]).resolve(); M=root/'modules/mirzaquic-purego'; B=M/'netbatch'; T=M/'transport'
F={}
def get(p): return F[p] if p in F else p.read_text()
def replace(p,a,b):
 s=get(p); assert s.count(a)==1,(str(p),a,s.count(a)); F[p]=s.replace(a,b,1)
def new(p,s):
 assert not p.exists(),p; F[p]=s
# Linux reports asynchronous UDP errors on later send/receive calls (udp(7)).
# A recvmmsg EMSGSIZE is not a truncated inbound datagram; truncation has
# separate MSG_TRUNC handling. It cannot authenticate a specific QUIC path.
# Consume only that advisory error, letting normal ACK/loss/probe logic decide.
p=B/'batch_linux.go'
replace(p,'got, errno := b.rxResult, b.rxErrno\n\tif errno != 0 {', '''got, errno := b.rxResult, b.rxErrno
 if errno == syscall.EMSGSIZE { return 0,nil }
 if errno != 0 {''')
# GSO aggregate fallback already exists in V5. A subsequent scalar EMSGSIZE
# may be a pending error for an earlier datagram. Retry the identical unsent
# prefix once. Linux sendmmsg reports accepted messages as a count, not errno;
# never retry an accepted prefix or suppress a persistent physical error.
replace(p,'restoreGSO := false','restoreGSO := false\n retriedSizeError := false')
replace(p,'return 0, planned, errno','''if errno==syscall.EMSGSIZE && !retriedSizeError {
 retriedSizeError=true
 continue
 }
 if errno==syscall.EMSGSIZE {
  return 0,planned,fmt.Errorf("UDP sendmmsg: payload=%d bytes, messages=%d, logical=%d: %w",len(p[0].Data),m,planned,errno)
 }
 return 0, planned, errno''')
if '"fmt"' not in get(p): replace(p,'import (\n','import (\n "fmt"\n')
# Do not permanently pin an established path to 1200 after a single failure.
# Keep a bounded search below the failed size; a normal authenticated ACK
# re-arms existing discovery. No extra timer or probe traffic while idle.
p=T/'pmtu_linux.go'
replace(p,'''// Conservative black-hole fallback for this connection. Do not enter a
\t// repeated large-probe/fallback cycle on a broken path.
\ts.pmtu.limit = basePayload''','''// Re-enter BASE, then search below the failed size after confirmation.
 // Do not turn a single path error into a permanent BASE-only ceiling.
 s.pmtu.limit=max(basePayload,min(s.pmtu.limit,s.mtu-1))
 s.pmtu.narrow=true
 s.pmtu.failedSize,s.pmtu.failures=0,0
 s.pmtu.raiseArmed=false''')
# RFC 8899 section 5.1.1: allow a new search round on an active path
# after the raise interval. Use ordinary acknowledged traffic as the clock;
# idle connections get no timer, wakeup, PING or extra worker.
replace(p,'type pathMTU struct {','''type pathMTU struct {
 ceiling int
 raiseAt time.Duration
 raiseArmed bool''')
replace(p,'p.ready = true','''if p.ceiling>p.limit && p.candidate(current)==0 && !p.inFlight && p.proposed==0 {
    if !p.raiseArmed {p.raiseArmed=true;p.raiseAt=packet.Sent+600*time.Second
    }else if packet.Sent>=p.raiseAt {
     p.limit=p.ceiling;p.narrow=false;p.failedSize,p.failures=0,0;p.raiseArmed=false
    }
   }else{p.raiseArmed=false}
   p.ready = true''')
# The negotiated receive maximum is the original search ceiling.
p=T/'session_linux.go'
replace(p,'s.pmtu.limit = limit','s.pmtu.limit = limit\n s.pmtu.ceiling = limit')
# The pre-confirmation path bypassed the common reliable-send error handler.
# Use the same handler for handshake/PTO/STREAM; respect the 1200-byte floor.
p=T/'establish_linux.go'
replace(p,'\tafter, _ := h.s.e.NextNumber(recovery.Handshake)','\tout,err=h.s.handlePathSendError(out,err)\n\tafter, _ := h.s.e.NextNumber(recovery.Handshake)')
# Preserve actual authenticated peer close information. %q keeps control
# characters in peer-controlled reason text from forging log lines.
p=T/'session_linux.go'
replace(p,'case f.Type == wire.FrameConnectionClose || f.Type == wire.FrameApplicationClose:\n\t\treturn ErrSessionClosed','''case f.Type == wire.FrameConnectionClose || f.Type == wire.FrameApplicationClose:
  return fmt.Errorf("%w: peer frame=%#x code=%#x trigger=%#x reason=%q",ErrSessionClosed,f.Type,f.ErrorCode,f.Trigger,f.Data)''')
# Regressions use the real netbatch planner and actual sockets. Only the exact
# kernel error is injected in these focused tests; a veth E2E is separate.
new(B/'path_recovery_v6_test.go','''//go:build linux && (amd64 || arm64)

package netbatch
import("errors";"net";"syscall";"testing";"time")
func TestMirzaV6AsyncReceiveEMSGSIZE(t *testing.T){
 s,e:=net.ListenUDP("udp4",&net.UDPAddr{IP:net.IPv4(127,0,0,1)});if e!=nil{t.Fatal(e)};defer s.Close()
 c,e:=net.DialUDP("udp4",nil,s.LocalAddr().(*net.UDPAddr));if e!=nil{t.Fatal(e)};defer c.Close()
 b,_,e:=New(s,true,false);if e!=nil{t.Fatal(e)}
 original:=b.rxCall
 b.rxCall=func(uintptr){b.rxResult=^uintptr(0);b.rxErrno=syscall.EMSGSIZE}
 n,e:=b.TryReceive(func(Packet){t.Fatal("phantom receive")});if n!=0||e!=nil{t.Fatal(n,e)}
 b.rxCall=original
 if _,e=c.Write([]byte("alive"));e!=nil{t.Fatal(e)}
 for end:=time.Now().Add(time.Second);time.Now().Before(end);{
  received:=false
  n,e=b.TryReceive(func(p Packet){if string(p.Data)!="alive"{t.Fatal("wrong data")};received=true})
  if e!=nil&&!errors.Is(e,syscall.EAGAIN){t.Fatal(e)}
  if n==1&&received{return};time.Sleep(time.Millisecond)
 };t.Fatal("receive did not recover")
}
func TestMirzaV6ScalarSendEMSGSIZE(t *testing.T){
 s,e:=net.ListenUDP("udp4",&net.UDPAddr{IP:net.IPv4(127,0,0,1)});if e!=nil{t.Fatal(e)};defer s.Close()
 c,e:=net.DialUDP("udp4",nil,s.LocalAddr().(*net.UDPAddr));if e!=nil{t.Fatal(e)};defer c.Close()
 b,_,e:=New(c,true,false);if e!=nil{t.Fatal(e)}
 p:=[]Packet{{Data:make([]byte,1200)}};calls:=0
 b.txCall=func(uintptr){calls++;b.txErrno=0;b.txResult=1;if calls==1{b.txErrno=syscall.EMSGSIZE;b.txResult=^uintptr(0)}}
 n,e:=b.TrySendLogical(p);if n!=1||e!=nil||calls!=2||!b.gso{t.Fatal(n,e,calls,b.gso)}
 b.txCall=func(uintptr){calls++;b.txErrno=syscall.EMSGSIZE;b.txResult=^uintptr(0)}
 n,e=b.TrySendLogical(p);if n!=0||!errors.Is(e,syscall.EMSGSIZE)||calls!=4||!b.gso{t.Fatal(n,e,calls,b.gso)}
}
''')
new(T/'path_recovery_v6_test.go','''//go:build linux && (amd64 || arm64)

package transport
import("errors";"strings";"syscall";"testing";"time";"mirzaquic/purego/recovery";"mirzaquic/purego/wire")
func TestMirzaV6PathSearchAfterError(t *testing.T){
 c,_,_:=makeSessionPair(t,SessionCallbacks{},SessionCallbacks{},1000)
 s:=c.s
 // Exercise the state transition without transmitting a fabricated packet.
 s.pmtu=pathMTU{enabled:true,confirmed:true,limit:1452,ready:true,inFlight:true,proposed:1452}
 s.setPathMTU(1452)
 out,e:=s.handlePathSendError(SendResult{},syscall.EMSGSIZE)
 if e!=nil||out.Blocked!=BatchQuantum||s.mtu!=basePayload||s.pmtu.limit!=1451||s.pmtu.inFlight||s.pmtu.proposed!=0||s.pmtu.ready{t.Fatal(out,e,s.mtu,s.pmtu)}
 s.pmtu.event(s.mtu,recovery.Event{Kind:recovery.Acked,Space:recovery.Application,Packet:recovery.Packet{AckEliciting:true}})
 if !s.pmtu.canProbe(s.mtu)||s.pmtu.candidate(s.mtu)<=basePayload{t.Fatal("discovery stayed pinned to BASE",s.pmtu)}
 // A persistent failure at the minimum is not disguised as success.
 _,e=s.handlePathSendError(SendResult{},syscall.EMSGSIZE);if !errors.Is(e,syscall.EMSGSIZE){t.Fatal(e)}
}
func TestMirzaV6ActivePathRaise(t *testing.T){
 p:=pathMTU{enabled:true,confirmed:true,limit:1252,ceiling:1452,narrow:true}
 ack:=recovery.Event{Kind:recovery.Acked,Space:recovery.Application,Packet:recovery.Packet{AckEliciting:true,Sent:time.Second}}
 p.event(1252,ack)
 if !p.raiseArmed||p.limit!=1252||p.canProbe(1252){t.Fatal(p)}
 ack.Packet.Sent=600*time.Second;p.event(1252,ack)
 if p.limit!=1252{t.Fatal("raise too early",p)}
 ack.Packet.Sent=601*time.Second;p.event(1252,ack)
 if p.limit!=1452||!p.canProbe(1252)||p.raiseArmed{t.Fatal("search not reopened on active path",p)}
}
func TestMirzaV6PeerCloseReason(t *testing.T){
 c,_,_:=makeSessionPair(t,SessionCallbacks{},SessionCallbacks{},1000)
 e:=c.q.Handle(recovery.Application,wire.Frame{Type:wire.FrameApplicationClose,ErrorCode:0x123,Data:[]byte("test reason")})
 if !errors.Is(e,ErrSessionClosed)||!strings.Contains(e.Error(),"code=0x123")||!strings.Contains(e.Error(),"test reason"){t.Fatal(e)}
}
''')
for p,s in F.items():p.write_text(s)
sp.check_call(['gofmt','-w',*map(str,F)])
print('MIRZA_V6_PATH_RECOVERY=APPLIED',flush=True)
