#!/usr/bin/env python3
"""One owner and one batch across local UDP source port changes."""
from pathlib import Path
import sys, subprocess as sp
root=Path(sys.argv[1]).resolve(); T=root/'modules/mirzaquic-purego/transport'; B=T.parent/'netbatch'; MQ=root/'sing-box/common/mirzaquic'; HY=root/'sing-box/protocol/hysteria2'; ci=Path(__file__).resolve().parent
F={}
def get(p):return F[p] if p in F else p.read_text()
def replace(p,a,b,n=1):
 s=get(p);assert s.count(a)==n,(str(p),a,s.count(a),n);F[p]=s.replace(a,b)
def imp(p,name):
 if '"'+name+'"' not in get(p):replace(p,'import (\n','import (\n "'+name+'"\n')
for p,src in [(T/'hop_socket_linux.go','hop-socket.go.src'),(B/'hop_binding_linux.go','hop-batch.go.src')]:
 assert not p.exists(),p;F[p]=(ci/src).read_text()
p=B/'batch_linux.go';imp(p,'net/netip')
replace(p,'type Batch struct {','type Batch struct {\n hopRoute func(netip.AddrPort)(HopBinding,bool)')
# Route once at the normal batch boundary, without touching GSO, packetization,
# codec, tx/rx scratch, congestion or introducing another queue.
a='func (b *Batch) trySendPrefix(p []Packet) (n, planned int, err error) {'
replace(p,a,a+'''
 if b.hopRoute!=nil&&len(p)>0{
  v,ok:=b.hopRoute(p[0].Peer);if !ok{return 0,1,syscall.EINVAL}
  for i:=1;i<len(p);i++{if p[i].Peer!=p[0].Peer{p=p[:i];break}}
  old:=b.HopBinding();b.useHopBinding(v);defer b.useHopBinding(old)
 }
''')
F[p]=get(p)+'''\nfunc(b *Batch) SetHopRoute(f func(netip.AddrPort)(HopBinding,bool)){b.hopRoute=f}\n'''
p=T/'shared_socket_linux.go'
replace(p,'type sharedSocket struct {','type sharedSocket struct {\n hop *localSocketHop')
p=T/'client_linux.go';imp(p,'context');imp(p,'io')
replace(p,'type ClientSettings struct {','''type ClientSettings struct {
 OpenHopSocket func(context.Context,netip.AddrPort)(HopSocket,error)
 InitialHopOwner io.Closer
 HopContext context.Context''')
replace(p,'\tl.shared.client = &c','\tl.shared.client = &c\n if e=l.initLocalHop(c);e!=nil{_ = l.Close();return nil,e}')
# The shared owner registers the candidate fd, reads it into the original
# batch, and uses the existing deadline heap and epoll write readiness.
p=T/'shared_loop_linux.go'
replace(p,'\tq, h := m.q, m.h',''' q, h := m.q, m.h
 if m.shared&&l.shared.hop!=nil&&q.portHop.settings!=nil&&q.portHop.socket==nil{q.portHop.socket=l.shared.hop}
''')
replace(p,'\t\tfor _, m := range takePending() {\n\t\t\tcloseMember(m, err)\n\t\t}', '\t\tfor _, m := range takePending() {\n\t\t\tcloseMember(m, err)\n\t\t}\n if shared!=nil&&shared.hop!=nil{shared.hop.close()}')
replace(p,'if e := l.setWritable(len(blocked) > 0); e != nil {','''var writeErr error
 if shared.hop!=nil{writeErr=shared.hop.setWritable(len(blocked)>0)}else{writeErr=l.setWritable(len(blocked)>0)}
 if e:=writeErr;e!=nil{''')
replace(p,'if shared != nil && fd == l.fd {','''if shared!=nil&&((shared.hop==nil&&fd==l.fd)||(shared.hop!=nil&&shared.hop.find(fd)!=nil)){''')
replace(p,'if ev.Events&syscall.EPOLLHUP != 0 {\n\t\t\t\t\treturn errors.New("shared UDP socket hung up")','''if ev.Events&syscall.EPOLLHUP != 0 {
 if shared.hop!=nil&&shared.hop.current.fd!=fd{continue}
 return errors.New("shared UDP socket hung up")''')
replace(p,'\t\t\t\t\t_, e := shared.batch.TryReceive(func(p netbatch.Packet) {','''receive:=shared.batch.TryReceive
 var localPath *localHopPath
 if shared.hop!=nil{
  localPath=shared.hop.find(fd)
  receive=func(consume func(netbatch.Packet))(int,error){return shared.batch.TryReceiveHop(localPath.binding,consume)}
 }
 _,e:=receive(func(p netbatch.Packet){
  if localPath!=nil&&localPath.peer.IsValid()&&p.Peer!=localPath.peer{return}''')
# Do not terminate an established session on an ICMP error from a candidate
# or grace socket; ordinary active-socket failures retain existing behavior.
replace(p,'\t\t\t\t\tif e != nil && !wouldBlock(e) {\n\t\t\t\t\t\treturn e\n\t\t\t\t\t}', '''if e!=nil&&!wouldBlock(e){
 if shared.hop==nil||shared.hop.current.fd==fd{return e}
 }''')
p=T/'auto_port_hop_linux.go'
replace(p,'type automaticPortHop struct {','type automaticPortHop struct {\n socket *localSocketHop\n remaining []uint16')
# use a shuffled per-session cycle so four configured ports really are used,
# while retaining random ordering and configured random intervals.
replace(p,'q.portHop = automaticPortHop{h, addTime(now, h.interval())}','q.portHop = automaticPortHop{settings:h,next:addTime(now,h.interval())}')
replace(p,'peer := netip.AddrPortFrom(q.s.peer.Addr(), h.settings.nextPort(q.s.peer.Port()))','''if len(h.remaining)==0{
  for _,port:=range h.settings.ports{if port!=q.s.peer.Port(){h.remaining=append(h.remaining,port)}}
  rand.Shuffle(len(h.remaining),func(i,j int){h.remaining[i],h.remaining[j]=h.remaining[j],h.remaining[i]})
 }
 port:=h.remaining[len(h.remaining)-1];h.remaining=h.remaining[:len(h.remaining)-1]
 if port==q.s.peer.Port(){h.next=addTime(now,h.settings.interval());return nil}
 peer:=netip.AddrPortFrom(q.s.peer.Addr(),port)
 if h.socket!=nil{if e:=h.socket.prepare(q,peer);e!=nil{q.reschedulePortHop(now);return nil}}''')
replace(p,'if e := q.BeginPortPath(peer, now); e != nil {','if e := q.BeginPortPath(peer, now); e != nil {\n if h.socket!=nil{h.socket.finish(q)}')
p=T/'port_path_linux.go'
replace(p,'\tq.reschedulePortHop(now)','\tif q.portHop.socket!=nil{q.portHop.socket.finish(q)}\n\tq.reschedulePortHop(now)')
p=T/'session_linux.go'
replace(p,'q.portPath.previous = netip.AddrPort{}','if q.portHop.socket!=nil{q.portHop.socket.dropPrevious(q)}\n q.portPath.previous = netip.AddrPort{}')
replace(p,'\tat := q.idleDeadline()','\tat := q.idleDeadline()\n if q.portHop.socket!=nil&&q.portPath.previous.IsValid(){at=min(at,q.portPath.previousUntil)}')
# The H2 adapter provides the original tracked socket and opens each new one
# using the same configured dialer, never a direct net.ListenUDP bypass.
p=T/'establish_linux.go';imp(p,'context')
replace(p,'type EstablishSettings struct {','type EstablishSettings struct {\n OpenHopSocket func(context.Context,netip.AddrPort)(HopSocket,error)')
p=MQ/'native_peer_linux.go'
# Build client settings with the callback and original RealmSocket owner.
replace(p,'transport.ClientSettings{','transport.ClientSettings{OpenHopSocket:cfg.OpenHopSocket,InitialHopOwner:raw,HopContext:life,')
F[p]=get(p)+'''\n// NativeHopSocket preserves the existing tracking wrapper and byte counters.
func NativeHopSocket(raw net.PacketConn,peer netip.AddrPort)(transport.HopSocket,error){
 adopted,e:=AdoptRealmSocket(raw,peer);if e!=nil{return transport.HopSocket{},e}
 r:=adopted.(*RealmSocket)
 combine:=func(counters []N.CountFunc)func(int64){if len(counters)==0{return nil};return func(n int64){for _,c:=range counters{c(n)}}}
 return transport.HopSocket{Socket:r.UDPConn,Owner:r,ReadBytes:combine(r.readCounts),WriteBytes:combine(r.writeCounts)},nil
}\n'''
p=HY/'mirza_native_linux.go'
replace(p,'\tcfg.PortHopping = c.hop',''' cfg.PortHopping = c.hop
 if c.hop!=nil{cfg.OpenHopSocket=func(ctx context.Context,peer netip.AddrPort)(transport.HopSocket,error){
  raw,e:=c.opts.Dialer.ListenPacket(ctx,M.Socksaddr{Addr:peer.Addr(),Port:peer.Port()});if e!=nil{return transport.HopSocket{},e}
  return mirzaquic.NativeHopSocket(raw,peer)
 }}''')
for p,s in F.items():p.write_text(s)
sp.check_call(['gofmt','-w',*map(str,F)])
print('MIRZA_LOCAL_HOP=APPLIED',len(F),flush=True)
