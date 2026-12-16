#!/usr/bin/env python3
"""Repair the existing Mirza owner and common pool after all V6 overlays.
No extra production socket, queue, worker, interface or congestion controller.
"""
from pathlib import Path
import re, subprocess as sp, sys
root=Path(sys.argv[1]).resolve(); M=root/'modules/mirzaquic-purego'; B=M/'netbatch'; T=M/'transport'; C=root/'sing-box'; MQ=C/'common/mirzaquic'; H=MQ/'h3'; F={}
def get(p):return F[p] if p in F else p.read_text()
def rep(p,a,b,n=1):
 s=get(p);assert s.count(a)==n,(str(p),a,s.count(a),n);F[p]=s.replace(a,b)
def rx(p,a,b,n=1):
 s,k=re.subn(a,lambda m:b(m) if callable(b) else b,get(p),flags=re.M);assert k==n,(str(p),a,k,n);F[p]=s
def section(p,start,end,edit):
 s=get(p);a=s.index(start);z=s.index(end,a+len(start));F[p]=s[:a]+edit(s[a:z])+s[z:]
def sub(s,a,b,n=1):
 assert s.count(a)==n,(a,s.count(a),n);return s.replace(a,b)
def add(p,s):
 assert not p.exists(),p;F[p]=s
def imp(p,s):
 if '"'+s+'"' not in get(p):rep(p,'import (\n','import (\n "'+s+'"\n')
p=B/'batch_linux.go'
# A single unauthenticated malformed/truncated datagram cannot take down a
# shared server socket. Skip just that message; process the valid suffix.
rep(p,'if errno == syscall.EMSGSIZE {\n\t\treturn 0, nil\n\t}', 'if errno == syscall.EMSGSIZE || errno == syscall.ENOBUFS || errno == syscall.ECONNREFUSED {\n  return 0,nil\n }')
rep(p,'for i := 0; i < int(got); i++ {\n\t\th := &b.rx[i].Header','receiveMessage:\n for i := 0; i < int(got); i++ {\n h := &b.rx[i].Header')
for msg in ('truncated UDP packet','UDP source differs from connected peer','invalid UDP control','short GRO control','invalid GRO size'):
 rep(p,'return total, errors.New("'+msg+'")','continue receiveMessage')
# decode() errors are input metadata failures, not an error on the fd itself.
rep(p,'peer, e := decode(&b.rxaddr[i], h.Namelen)\n\t\tif e != nil {\n\t\t\treturn total, e\n\t\t}', 'peer, e := decode(&b.rxaddr[i], h.Namelen)\n if e != nil {continue receiveMessage}')
# Recover reliable unaccepted data at the real transport boundary. At the
# QUIC floor, do not claim a successful syscall or spin on EPOLLOUT. Use the
# existing owner's deadline, paced by current recovery PTO; idle/handshake
# deadlines still apply. No new timer, goroutine or packet ledger.
p=T/'send_linux.go';rep(p,'type Sender struct {','type Sender struct {\n retrySendAt time.Duration')
p=T/'pmtu_linux.go'
F[p]=get(p)+'''
// A successful prefix is already committed by Engine. Its unaccepted suffix
// remains in the reliable sender. Local UDP errors are not peer protocol errors.
func(s *Sender) handleReliableSend(now time.Duration,out SendResult,err error)(SendResult,error){
 out,err=s.handlePathSendError(out,err)
 if errors.Is(err,syscall.EMSGSIZE)||errors.Is(err,syscall.ENOBUFS)||errors.Is(err,syscall.ECONNREFUSED){
  delay:=max(time.Millisecond,s.e.rec.RTT.PTO(s.e.rec.MaxAckDelay))
  s.retrySendAt=addTime(now,delay)
  out.Blocked=PacingDeadline
  return out,nil
 }
 return out,err
}
'''
p=T/'session_linux.go'
rep(p,'\tif e := q.s.e.rec.RetireExpired(recovery.Application, now, q.s.Notify); e != nil {',''' if q.s.retrySendAt>now{return SendResult{Blocked:PacingDeadline},nil}
 q.s.retrySendAt=0
\tif e := q.s.e.rec.RetireExpired(recovery.Application, now, q.s.Notify); e != nil {''')
rep(p,'q.s.handlePathSendError(out, e)','q.s.handleReliableSend(now,out,e)',2)
section(p,'func (q *Session) Deadline(', '// Close is local resource disposal', lambda s:sub(s,'at := q.idleDeadline()','at := q.idleDeadline()\n if q.s.retrySendAt>now{return min(at,q.s.retrySendAt)}'))
p=T/'establish_linux.go'
section(p,'func (h *establishing) flush(', 'func (h *establishing) deadline(',lambda s:sub(sub(s,'tm := h.timer()','if h.s.retrySendAt>now{return SendResult{Blocked:PacingDeadline},nil};h.s.retrySendAt=0\n tm := h.timer()'),'h.s.handlePathSendError(out, err)','h.s.handleReliableSend(now,out,err)'))
rep(p,'func (h *establishing) deadline(now, limit time.Duration, block Blocked) time.Duration {','func (h *establishing) deadline(now, limit time.Duration, block Blocked) time.Duration {\n if h.s!=nil&&h.s.retrySendAt>now{return min(limit,h.s.retrySendAt)}')
p=T/'shared_loop_linux.go'
rep(p,'if !m.blocked && h.Datagrams != nil {','if !m.blocked && h.Datagrams != nil && q.s.retrySendAt<=l.now() {')
# Native HY2 and TUIC already share the same owner-local fragmentation plan.
# If zero fragments of the current application packet have been committed,
# re-plan at the newly validated size rather than discarding it. A partially
# accepted unreliable packet must not be replayed (fragment ID collision).
p=M/'tuicbridge/owned_linux.go'
rep(p,'out, err := scratch.Send(q, now, r.view[:n], &c)','beforeMTU:=q.PathPayload()\n out, err := scratch.Send(q, now, r.view[:n], &c)')
rep(p,'complete := c.Completed()','''if errors.Is(err,syscall.EMSGSIZE)&&c.fragment==0&&q.PathPayload()<beforeMTU{
  err=nil;out.Blocked=transport.PacingDeadline
 }
 complete := c.Completed()''')
# The raw writer should not make a local datagram send failure fatal to QUIC.
# Preserve the actual error for its caller; never mark rejected data as sent.
p=M/'tuicbridge/writer_linux.go'
# Both borrowed and owned sends use the same local error classification.
rep(p,'errors.Is(e, syscall.EMSGSIZE)', 'localDatagramError(e)')
rep(p,'errors.Is(err, syscall.EMSGSIZE)', 'localDatagramError(err)')
F[p]+='''
func localDatagramError(err error) bool {
 return errors.Is(err,syscall.EMSGSIZE) || errors.Is(err,syscall.ENOBUFS) || errors.Is(err,syscall.ECONNREFUSED)
}
'''
p=M/'tuicbridge/owned_linux.go'
rep(p,'errors.Is(err, syscall.EMSGSIZE)', 'localDatagramError(err)')
# Real prepared V6 already has KeepSessionFromContext in HY2. The remaining
# bug is the imported shared pool: connectSingle derives its shared dial from
# the first request. For native QUIC, retain context values, but let existing
# pool Reset/Close and protocol handshake deadline own cancellation.
p=C/'common/connpool/pool.go'
rep(p,'type ConnPoolOptions[T comparable] struct {','type ConnPoolOptions[T comparable] struct {\n IndependentSharedDial bool')
section(p,'func (p *ConnPool[T]) acquireShared(', 'func (p *ConnPool[T]) connectSingle(',lambda s:sub(s,'for {\n\t\tp.access.Lock()','for {\n if e:=ctx.Err();e!=nil{return zero,nil,false,e}\n p.access.Lock()'))
section(p,'func (p *ConnPool[T]) connectSingle(', 'func (p *ConnPool[T]) collectShared(',lambda s:sub(s,'dialCtx, dialCancel := context.WithCancelCause(ctx)','if p.options.IndependentSharedDial{ctx=context.WithoutCancel(ctx)}\n dialCtx, dialCancel := context.WithCancelCause(ctx)'))
for p in (C/'protocol/hysteria2/mirza_native_linux.go', C/'protocol/naive/mirza_naive_outbound_linux.go', C/'common/httpclient/native_http3_linux.go', C/'transport/http/native_tunnel_linux.go', C/'transport/v2rayquic/native_linux.go', C/'dns/transport/quic/native_dns_linux.go'):
 # These native QUIC dial functions all own an explicit handshake timeout.
 # Non-QUIC and ordered DNS keep their original cancellation semantics.
 rx(p,r'((?:connpool|dnsTransport)\.ConnPoolOptions\[\*[^\]]+\]\{)\s*Mode:',lambda m:m[1]+'IndependentSharedDial:true, Mode:')
# Receive capability and outgoing path size are distinct QUIC parameters.
# Keep the existing transport receive capacity, do not advertise a smaller
# receive limit merely because a sender uses a fixed/obfuscated path.
p=T/'application_settings_linux.go'
rep(p,'if o.DisablePMTU {\n\t\tmtu = 1200\n\t}', '''if o.InitialPacketSize!=0&&(o.InitialPacketSize<basePayload||o.InitialPacketSize>mtu){return EstablishSettings{},errors.New("invalid native QUIC initial packet size")}
 if o.DisablePMTU{mtu=max(basePayload,o.InitialPacketSize)}''')
rep(p,'cfg := EstablishSettings{','cfg := EstablishSettings{DisablePathMTUDiscovery:o.DisablePMTU,')
rep(p,'{handshake.MaxUDPPayloadSize, uint64(mtu)}','{handshake.MaxUDPPayloadSize, 1472}')
p=C/'protocol/tuic/mirza_quic_options_linux.go'
rep(p,'\t\tif e := set(handshake.MaxUDPPayloadSize, uint64(fixed)); e != nil {\n\t\t\treturn e\n\t\t}\n','')
p=C/'protocol/tuic/mirza_quic_options_test.go'
rx(p,r'handshake\.MaxUDPPayloadSize:\s*1280','handshake.MaxUDPPayloadSize: 1452')
rep(p,'cfg.Parameters = append(cfg.Parameters, original)','receive,_:=handshake.UintParameter(handshake.MaxUDPPayloadSize,1452)\n cfg.Parameters = append(cfg.Parameters, original,receive)')
# Preserve a useful local/peer HTTP/3 close reason on the existing shared
# handle. No second close operation, packet queue or thread. Generic normal
# Close() retains its original code and empty reason.
p=T/'shared_loop_linux.go'
rep(p,'type loopMember struct {','type loopMember struct {\n appCloseCode uint64\n appCloseReason string')
rep(p,'m.q.sendGracefulClose(l.now())','m.q.sendGracefulClose(l.now(),m.appCloseCode,m.appCloseReason)')
# These fields are published under the same life lock as retire, read after
# closeMember takes the lock and marks the member closed.
rep(p,'m.closed = true\n\t\tif m.shared {','m.closed = true\n if m.appCloseCode!=0{reason=fmt.Errorf("HTTP/3 local close code=%#x reason=%q",m.appCloseCode,m.appCloseReason)}\n\t\tif m.shared {')
imp(p,'fmt')
p=T/'shared_socket_linux.go'
rep(p,'func (h *SharedSession) Close() error {','''func(h *SharedSession) Close()error{return h.CloseApplication(0,"")}
func (h *SharedSession) CloseApplication(code uint64, reason string) error {''')
section(p,'func (h *SharedSession) CloseApplication(', '// Attach transfers',lambda s:sub(s,'m.retire.Store(true)','if len(reason)>256{reason=reason[:256]}\n m.appCloseCode,m.appCloseReason=code,reason\n m.retire.Store(true)'))
p=T/'session_linux.go'
rep(p,'func (q *Session) sendGracefulClose(now time.Duration) {','func (q *Session) sendGracefulClose(now time.Duration, code uint64, reason string) {')
section(p,'func (q *Session) sendGracefulClose(', '\n}',lambda s:sub(s,'wire.Frame{Type: wire.FrameApplicationClose}','wire.Frame{Type:wire.FrameApplicationClose,ErrorCode:code,Data:[]byte(reason)}'))
p=MQ/'native_peer_linux.go'
assert not re.search(r'(?m)^func\s*\([^)]*\*NativePeer\)\s*CloseApplication\(', get(p)), 'duplicate NativePeer.CloseApplication'
F[p]=get(p)+'''
func(p *NativePeer) CloseApplication(code uint64,reason string)error{
 if p.Context.Err()!=nil{return nil}
 return p.handle.CloseApplication(code,reason)
}
'''
# H3 shared control stream. Retain the already parsed SETTINGS (including
# MASQUE) and QPACK handling; only add protocol-specific error codes/reasons.
p=H/'h3_linux.go'
start='func (c *Control) readUni(';end='func (c *Control) Wait('
def h3close(s):
 s=sub(s,'_ = c.Peer.Close()\n\t\treturn','_ = c.Peer.CloseApplication(0x103,"cannot read unidirectional stream type")\n return',1) if s.count('_ = c.Peer.Close()\n\t\treturn')==1 else s
 # Two initial close sites: read type and duplicate control stream.
 if s.count('_ = c.Peer.Close()\n\t\treturn')==2:
  s=s.replace('_ = c.Peer.Close()\n\t\treturn','_ = c.Peer.CloseApplication(0x103,"cannot read unidirectional stream type")\n return',1)
  s=s.replace('_ = c.Peer.Close()\n\t\treturn','_ = c.Peer.CloseApplication(0x103,"duplicate HTTP/3 critical stream")\n return',1)
 assert s.count('_ = c.Peer.Close()')==1, s.count('_ = c.Peer.Close()')
 s=sub(s,'_ = c.Peer.Close()','_ = c.Peer.CloseApplication(closeCode,closeReason)')
 s=sub(s,'defer func() {','closeCode:=uint64(0x104);closeReason:="HTTP/3 critical stream closed"\n defer func() {')
 s=sub(s,'if t != 2 || b[0] != 0x20 {\n\t\t\t\treturn','if t != 2 || b[0] != 0x20 {\n closeCode=0x201;if t==3{closeCode=0x202};closeReason="invalid static QPACK instruction"\n return')
 s=sub(s,'if e != nil || typ != SettingsFrame {\n\t\treturn','if e != nil || typ != SettingsFrame {\n closeCode=0x10a;closeReason="missing initial HTTP/3 SETTINGS"\n return')
 s=sub(s,'if e != nil || n > maxFieldSection {\n\t\treturn','if e != nil || n > maxFieldSection {\n closeCode=0x106;closeReason="invalid HTTP/3 SETTINGS length"\n return')
 s=sub(s,'case SettingsFrame, DataFrame, HeadersFrame, 3, 0xd:\n\t\t\treturn','case SettingsFrame, DataFrame, HeadersFrame, 3, 0xd:\n closeCode=0x105;closeReason="unexpected HTTP/3 control frame"\n return')
 s=sub(s,'case 7:\n\t\t\treturn','case 7:\n closeCode=0x100;closeReason="peer HTTP/3 GOAWAY"\n return')
 return s
section(p,start,end,h3close)
# Focused real-planner/owner and pool regression tests.
# 1-RTT STREAM may share a datagram with the final handshake packet or
# arrive before HANDSHAKE_DONE. Never expose data before session acceptance.
p=T/'establish_linux.go'
rep(p,'type establishing struct {','''type establishing struct {
 pendingStreams []wire.Frame
 pendingBytes int''')
rep(p,'''// The first standalone version expects the peer not to send application
	// frames before HANDSHAKE_DONE. Full early application delivery is pending.''','''if sp==recovery.Application && f.IsStream() && h.s.driver.Done() {
  return h.deferStream(f)
 }''')
rep(p,'fatal = h.receivePacket(p, now)','''fatal = h.receivePacket(p, now)
 if fatal==nil && h.q!=nil {fatal=h.deliverStreams()}''')
F[p]+='''
// Copy only authenticated 1-RTT data that outlives the borrowed receive
// buffer. Bound both payload and metadata until confirmation. No 0-RTT.
func (h *establishing) deferStream(f wire.Frame) error {
 if len(h.pendingStreams)>=128 || len(f.Data)>(64<<10)-h.pendingBytes {return ErrProtocol}
 f.Data=bytes.Clone(f.Data)
 h.pendingBytes+=len(f.Data)
 h.pendingStreams=append(h.pendingStreams,f)
 return nil
}
func (h *establishing) deliverStreams() error {
 frames:=h.pendingStreams
 h.pendingStreams=nil
 h.pendingBytes=0
 for _,f:=range frames {
  if err:=h.q.Handle(recovery.Application,f); err!=nil {return err}
 }
 return nil
}
'''
p=T/'server_linux.go'
rep(p,'''return connected(h.info(), &SharedSession{l: l, m: m})
		}
		return nil''','''if err:=connected(h.info(), &SharedSession{l:l,m:m});err!=nil{return err}
 }
 return h.deliverStreams()''')
rep(p,'m.q.cb = cb\n\treturn nil','m.q.cb = cb\n return h.deliverStreams()')
add(T/'pending_stream_test.go','''//go:build linux && (amd64 || arm64)

package transport

import ("testing";"mirzaquic/purego/wire")
func TestMirzaPendingStream(t *testing.T) {
 var received string
 _,s,_:=makeSessionPair(t,SessionCallbacks{},SessionCallbacks{Data:func(_ uint64,b []byte){received+=string(b)}},0)
 h:=establishing{}
 b:=[]byte("h3")
 if err:=h.deferStream(wire.Frame{Type:10,StreamID:2,Data:b});err!=nil{t.Fatal(err)}
 b[0]=0
 if received!=""{t.Fatal("data before acceptance")}
 h.q=s.q
 for i:=0;i<2;i++ {if err:=h.deliverStreams();err!=nil{t.Fatal(err)}}
 if received!="h3" || h.pendingStreams!=nil || h.pendingBytes!=0 {t.Fatal(received)}
 if h.deferStream(wire.Frame{Type:10,Data:make([]byte,65537)})==nil{t.Fatal("payload cap")}
 for i:=0;i<128;i++ {if err:=h.deferStream(wire.Frame{Type:8});err!=nil{t.Fatal(err)}}
 if h.deferStream(wire.Frame{Type:8})==nil{t.Fatal("descriptor cap")}
}
''')
# HTTP/3 servers may stop the request direction as soon as they have the
# full request. The response direction remains independently readable.
p=H/'roundtrip_linux.go'
imp(p,'mirzaquic/purego/stream')
rep(p,'s.CloseWrite()', 'finishRequestWrite(s)',2)
F[p]+='''
// Only FIN after a complete upload can race a peer STOP_SENDING.
// Keep header/body write failures and all response errors visible.
func finishRequestWrite(s *mirzaquic.StreamConn) error {
 err:=s.CloseWrite()
 if errors.Is(err,stream.ErrClosed) {return nil}
 return err
}
'''
# The certificate reload callback can return the original TCP config without ALPN.
p=C/'protocol/tuic/mirza_native_server.go'
rep(p,'''tc = tc.Clone()
	tc.MinVersion = tls.VersionTLS13
	if len(tc.NextProtos) == 0 {
		tc.NextProtos = []string{"h3"}
	}''','tc = mirzaServerTLS(tc)')
F[p]+='''
func mirzaServerTLS(tc *tls.Config) *tls.Config {
 alpn:=tc.NextProtos
 if len(alpn)==0 {alpn=[]string{"h3"}}
 return transport.ApplicationTLS(tc,alpn)
}
'''
add(C/'protocol/tuic/mirza_server_tls_test.go','''//go:build with_mirzaquic_purego && linux && (amd64 || arm64)

package tuic

import ("crypto/tls";"testing")

func TestMirzaTUICServerALPN(t *testing.T) {
 for _,configured:=range []string{"","custom"} {
  base:=&tls.Config{}
  if configured!="" {base.NextProtos=[]string{configured}}
  current:=&tls.Config{ServerName:"reloaded.example"}
  base.GetConfigForClient=func(*tls.ClientHelloInfo)(*tls.Config,error){return current,nil}
  cfg:=mirzaServerTLS(base)
  selected,err:=cfg.GetConfigForClient(&tls.ClientHelloInfo{})
  if err!=nil {t.Fatal(err)}
  want:=configured
  if want=="" {want="h3"}
  if selected.ServerName!=current.ServerName || selected.MinVersion!=tls.VersionTLS13 || len(selected.NextProtos)!=1 || selected.NextProtos[0]!=want || current.NextProtos!=nil {t.Fatal("ALPN or certificate selection lost",want)}
 }
}
''')
add(B/'common_recovery_v7_test.go','''//go:build linux && (amd64 || arm64)
package netbatch
import("net";"syscall";"testing")
func TestMirzaV7MalformedReceiveSuffix(t *testing.T){
 s,e:=net.ListenUDP("udp4",&net.UDPAddr{IP:net.IPv4(127,0,0,1)});if e!=nil{t.Fatal(e)};defer s.Close()
 c,e:=net.DialUDP("udp4",nil,s.LocalAddr().(*net.UDPAddr));if e!=nil{t.Fatal(e)};defer c.Close()
 b,_,e:=New(c,true,false);if e!=nil{t.Fatal(e)}
 b.rxCall=func(uintptr){b.rxResult=2;b.rxErrno=0;b.rx[0].Header.Flags=syscall.MSG_TRUNC;b.rx[0].Length=1;b.rx[1].Header.Namelen=0;b.rx[1].Header.Controllen=0;b.rx[1].Length=4;copy(b.rxbuf[65536:],[]byte("live"))}
 n,e:=b.TryReceive(func(p Packet){if string(p.Data)!="live"{t.Fatal("wrong receive suffix")}})
 if n!=1||e!=nil{t.Fatal(n,e)}
}
''')
add(T/'common_recovery_v7_test.go','''//go:build linux && (amd64 || arm64)
package transport
import("crypto/tls";"errors";"syscall";"testing";"mirzaquic/purego/congestion";"mirzaquic/purego/handshake")
func TestMirzaV7ReliableTransientSend(t *testing.T){
 c,_,now:=makeSessionPair(t,SessionCallbacks{},SessionCallbacks{},1000)
 s:=c.s;s.setPathMTU(basePayload)
 for _,code:=range []error{syscall.EMSGSIZE,syscall.ENOBUFS,syscall.ECONNREFUSED}{
  at:=now();out,e:=s.handleReliableSend(at,SendResult{Accepted:1},code)
  if e!=nil||out.Accepted!=1||out.Blocked!=PacingDeadline||s.retrySendAt<=at{t.Fatal(out,e,s.retrySendAt)}
  out,e=c.q.Flush(at);if e!=nil||out.Accepted!=0||out.Blocked!=PacingDeadline{t.Fatal(out,e)}
 }
 bad:=errors.New("not a transient error");_,e:=s.handleReliableSend(now(),SendResult{},bad);if !errors.Is(e,bad){t.Fatal(e)}
}
func TestMirzaV7ReceiveLimitIndependent(t *testing.T){
 cfg,e:=NewApplicationSettings(ApplicationOptions{TLS:&tls.Config{},ALPN:[]string{"h3"},Algorithm:congestion.BBRAlgorithm,DisablePMTU:true,InitialPacketSize:1280})
 if e!=nil{t.Fatal(e)}
 receive,e:=cfg.Parameters.Numeric(handshake.MaxUDPPayloadSize)
 if e!=nil||cfg.MTU!=1280||receive!=1472{t.Fatal(cfg.MTU,receive,e)}
}
''')
add(C/'common/connpool/common_recovery_v7_test.go','''package connpool
import("context";"errors";"sync/atomic";"testing";"time")
func TestMirzaV7SharedDialSurvivesFirstCaller(t *testing.T){
 var calls atomic.Int32
 p:=NewConnPool(ConnPoolOptions[int]{Mode:ConnPoolSingle,IndependentSharedDial:true,IsAlive:func(v int)bool{return v==1},Close:func(int,error){}});defer p.Close()
 started,finish:=make(chan struct{}),make(chan struct{})
 dial:=func(ctx context.Context)(int,error){calls.Add(1);close(started);select{case<-ctx.Done():return 0,ctx.Err();case<-finish:return 1,nil}}
 ctx,cancel:=context.WithCancel(context.Background());first:=make(chan error,1)
 go func(){_,_,e:=p.Acquire(ctx,dial);first<-e}()
 select{case<-started:case<-time.After(time.Second):t.Fatal("dial did not start")};cancel()
 if e:=<-first;!errors.Is(e,context.Canceled){t.Fatal(e)}
 close(finish)
 wait,stop:=context.WithTimeout(context.Background(),time.Second);defer stop()
 v,_,e:=p.Acquire(wait,dial);if e!=nil||v!=1||calls.Load()!=1{t.Fatal(v,e,calls.Load())};p.Release(v,true)
}
func TestMirzaV7SharedDialReset(t *testing.T){
 p:=NewConnPool(ConnPoolOptions[int]{Mode:ConnPoolSingle,IndependentSharedDial:true,IsAlive:func(int)bool{return true},Close:func(int,error){}});defer p.Close()
 started,stopped:=make(chan struct{}),make(chan struct{});ctx,cancel:=context.WithCancel(context.Background());defer cancel()
 go func(){_,_,_=p.Acquire(ctx,func(d context.Context)(int,error){close(started);<-d.Done();close(stopped);return 0,d.Err()})}()
 select{case<-started:case<-time.After(time.Second):t.Fatal("dial not started")};cancel();p.Reset()
 select{case<-stopped:case<-time.After(time.Second):t.Fatal("pool Reset did not cancel its dial")}
}
''')
for p,s in F.items():p.write_text(s)
sp.check_call(['gofmt','-w',*map(str,F)])
print('MIRZA_COMMON_RECOVERY_V7=APPLIED',len(F),flush=True)
