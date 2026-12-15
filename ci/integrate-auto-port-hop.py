#!/usr/bin/env python3
"""Opt-in destination-port hopping, one existing UDP owner and one session."""
from pathlib import Path
import sys, subprocess as sp
root=Path(sys.argv[1]).resolve(); T=root/'modules/mirzaquic-purego/transport'; HY=root/'sing-box/protocol/hysteria2'; ci=Path(__file__).resolve().parent
F={}
def get(p):return F[p] if p in F else p.read_text()
def replace(p,a,b,n=1):
 s=get(p);assert s.count(a)==n,(str(p),a,s.count(a),n);F[p]=s.replace(a,b)
def imp(p,name):
 if '"'+name+'"' not in get(p):replace(p,'import (\n','import (\n "'+name+'"\n')
p=T/'auto_port_hop_linux.go';assert not p.exists();F[p]=(ci/'auto-port-hop.go.src').read_text()
p=T/'establish_linux.go'
replace(p,'type EstablishSettings struct {','type EstablishSettings struct {\n PortHopping *PortHopSettings\n AllowPeerPortRebind bool')
replace(p,'func (c EstablishSettings) validate(server bool) error {','func (c EstablishSettings) validate(server bool) error {\n if server && c.PortHopping!=nil||!server&&c.AllowPeerPortRebind{return wire.ErrInvalid}')
replace(p,'\th.q = q','\tq.serverPortRebind=h.server&&h.cfg.AllowPeerPortRebind\n\tq.startPortHopping(h.cfg.PortHopping,now)\n\th.q = q')
p=T/'client_linux.go'
replace(p,'\tif fixed := sh.batch.ConnectedPeer(); fixed.IsValid() {',''' if cfg.PortHopping!=nil && (sh.batch.ConnectedPeer().IsValid() || !cfg.PortHopping.has(peer.Port())) {return nil,recovery.ErrState}
 \tif fixed := sh.batch.ConnectedPeer(); fixed.IsValid() {''')
p=T/'port_path_linux.go'
replace(p,'func (q *Session) clearPortCandidate() {','func (q *Session) clearPortCandidate(now time.Duration) {\n q.reschedulePortHop(now)')
replace(p,'q.clearPortCandidate()','q.clearPortCandidate(now)',2)
p=T/'session_linux.go'
replace(p,'type Session struct {','type Session struct {\n portHop automaticPortHop\n serverPortRebind bool')
# Expire candidate even when the owner is waiting for socket writability.
s=get(p);a=s.index('func (q *Session) Flush(now time.Duration) (SendResult, error) {');z=s.index('\tif e := q.check(now);',a)
old=s[a:z];assert 'q.clearPortCandidate()' in old and 'previousUntil' in old,old
F[p]=s[:a]+'func (q *Session) Flush(now time.Duration) (SendResult, error) {\n'+s[z:]
replace(p,'\tif e := q.s.e.rec.RetireExpired(recovery.Application, now, q.s.Notify); e != nil {',''' if e:=q.advancePortHopping(now);e!=nil{return SendResult{},e}
 \tif e := q.s.e.rec.RetireExpired(recovery.Application, now, q.s.Notify); e != nil {''')
# Only expire path state after ordinary session time validation, not before it.
s=get(p);a=s.index('func (q *Session) check(now time.Duration) error {');z=s.index('\nfunc (q *Session) Receive(',a);t=s[a:z];assert t.count('\treturn nil\n}')==1
F[p]=s[:a]+t.replace('\treturn nil\n}', ''' if q.portPath.candidate.IsValid()&&now>=q.portPath.expires{q.clearPortCandidate(now)}
 if q.portPath.previous.IsValid()&&now>=q.portPath.previousUntil{q.portPath.previous=netip.AddrPort{}}
 return nil
}''')+s[z:]
replace(p,'\tat := q.idleDeadline()',''' at:=q.idleDeadline()
 if q.portHop.settings!=nil && !q.portPath.candidate.IsValid() && blocked!=SocketBackpressure {at=min(at,q.portHop.next)}''')
# Reuse the resolver/dialer-selected, tracked unconnected UDP socket (the
# already tested Realm socket adoption path), without a fresh socket per hop.
p=HY/'mirza_native_linux.go';imp(p,'net/netip')
replace(p,'if len(o.ServerPorts) > 0 || o.ChromeParrot {','if o.ChromeParrot {')
replace(p,'native Hysteria2 candidate: port hopping and Chrome parrot are not supported yet','native Hysteria2 candidate: Chrome parrot is not supported yet')
replace(p,'type NativeClient struct {','type NativeClient struct {\n hop *transport.PortHopSettings')
# Existing Realm constructor still enforces the mutual exclusion.
replace(p,'rd, e := hy2.NewRealmDialer(o)','''var hop *transport.PortHopSettings
 if len(o.ServerPorts)>0{
  ports,e:=hy.ParsePorts(o.ServerPorts);if e!=nil{return nil,e}
  hop,e=transport.NewPortHopSettings(ports,o.HopInterval,o.HopIntervalMax);if e!=nil{return nil,e}
 }
 rd, e := hy2.NewRealmDialer(o)''')
# Match the existing constructor independent of gofmt alignment.
s=get(p);import re
s,n=re.subn(r'&NativeClient\{opts: o, realmDialer: rd\}', '&NativeClient{opts:o,realmDialer:rd,hop:hop}',s);assert n==1,n;F[p]=s
replace(p,'\tvar raw net.Conn','\tcfg.PortHopping=c.hop\n\tvar raw net.Conn')
replace(p,'raw, e = o.Dialer.DialContext(ctx, "udp", o.ServerAddress)','''if c.hop!=nil {raw,e=c.openPortHopSocket(ctx)}else{raw,e=o.Dialer.DialContext(ctx,"udp",o.ServerAddress)}''')
F[p]=get(p)+'''
// Preserve configured DNS resolution, route, interface, counters, and close
// ownership. A detour without an actual UDP descriptor fails explicitly.
func(c *NativeClient) openPortHopSocket(ctx context.Context)(net.Conn,error){
 dst:=c.opts.ServerAddress;dst.Port=c.hop.InitialPort()
 var raw net.PacketConn;var e error
 if dst.IsDomain(){
  resolver,ok:=c.opts.Dialer.(interface{ListenPacketWithDestination(context.Context,M.Socksaddr)(net.PacketConn,netip.Addr,error)})
  if !ok{return nil,errors.New("native port hopping requires the configured dialer's address resolver")}
  var addr netip.Addr
  raw,addr,e=resolver.ListenPacketWithDestination(ctx,dst)
  if e!=nil{return nil,e};dst=M.Socksaddr{Addr:addr,Port:dst.Port}
 }else{raw,e=c.opts.Dialer.ListenPacket(ctx,dst);if e!=nil{return nil,e}}
 if !dst.Addr.IsValid(){_ = raw.Close();return nil,errors.New("native port hopping has no resolved IP")}
 return mirzaquic.AdoptRealmSocket(raw,netip.AddrPortFrom(dst.Addr.Unmap(),dst.Port))
}
'''
replace(p,'\tvar punch *realm.PunchPacketConn','\tcfg.AllowPeerPortRebind=s.realmServer==nil\n\tvar punch *realm.PunchPacketConn')
for p,s in F.items():p.write_text(s)
sp.check_call(['gofmt','-w',*map(str,F)])
print('MIRZA_AUTO_PORT_HOP=APPLIED',len(F),flush=True)
