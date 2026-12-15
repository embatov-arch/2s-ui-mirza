#!/usr/bin/env python3
"""Native Hysteria2 Realm. Reuse the pinned wire/control code and J3 owner."""
from pathlib import Path
import re, subprocess as sp, sys
panel=Path.cwd().resolve(); root=Path(sys.argv[1]).resolve(); core=root/'sing-box'
mod=root/'modules/mirzaquic-purego'; quic=root/'trace-deps/sing-quic'
T=mod/'transport'; B=mod/'netbatch'; H=core/'common/mirzaquic/h3'; MQ=core/'common/mirzaquic'; HY=core/'protocol/hysteria2'; Q=quic/'hysteria2'; R=Q/'realm'
F={}
def get(p): return F[p] if p in F else p.read_text()
def replace(p,a,b,n=1):
 s=get(p); assert s.count(a)==n,(str(p),a,s.count(a),n); F[p]=s.replace(a,b)
def regex(p,a,b,n=1,flags=re.M):
 s,k=re.subn(a,b,get(p),flags=flags); assert k==n,(str(p),a,k,n); F[p]=s
def new(p,s):
 assert not p.exists(),p; F[p]=s
def imp(p,line):
 if line not in get(p): replace(p,'import (\n','import (\n '+line+'\n')

# Realm receives non-QUIC STUN/punch packets before Salamander decode.
p=B/'batch_linux.go'
replace(p,'type Batch struct {','''type Batch struct {
 packetInterceptor func([]byte,netip.AddrPort,[]byte)bool
 interceptControl [][128]byte''')
replace(p,'\t\tvar ecn uint8','\t\tvar ecn uint8\n var packetInfo []byte')
replace(p,'\t\tctrl := b.rxctrl[i][:int(h.Controllen)]','''ctrl:=b.rxctrl[i][:0]
  if b.packetInterceptor!=nil{ctrl=b.interceptControl[i][:int(h.Controllen)]}else{ctrl=b.rxctrl[i][:int(h.Controllen)]}''')
replace(p,'\t\t\tctrl = ctrl[step:]','''if b.packetInterceptor!=nil && ((ch.Level==syscall.IPPROTO_IP&&ch.Type==syscall.IP_PKTINFO&&peer.Addr().Is4())||(ch.Level==syscall.IPPROTO_IPV6&&ch.Type==syscall.IPV6_PKTINFO&&!peer.Addr().Is4())){packetInfo=ctrl[:step]}
   ctrl = ctrl[step:]''')
# Enable ancillary space only for sockets using Realm, not on J3/TUIC.
regex(p,r'(\tb\.rx\[i\] = message\{Header: syscall\.Msghdr\{[^\n]+\}\}\n)',r'\1  if b.packetInterceptor!=nil{b.rx[i].Header.Control=&b.interceptControl[i][0];b.rx[i].Header.Controllen=128}\n')
replace(p,'packet := data[off:end:end]','''packet := data[off:end:end]
   // STUN and punch messages are outside QUIC and must be demultiplexed
   // before Salamander decoding. No other reader owns this socket.
   if b.packetInterceptor!=nil && b.packetInterceptor(packet,peer,packetInfo){continue}''')
new(B/'realm_interceptor_linux.go','''//go:build linux && (amd64 || arm64)
package netbatch
import("net/netip";"syscall")
func(b *Batch) SetPacketInterceptor(f func([]byte,netip.AddrPort,[]byte)bool)error{
 if f==nil{return nil}
 var err error
 e:=b.raw.Control(func(fd uintptr){
  domain,x:=syscall.GetsockoptInt(int(fd),syscall.SOL_SOCKET,syscall.SO_DOMAIN);if x!=nil{err=x;return}
  if domain==syscall.AF_INET6{
   err=syscall.SetsockoptInt(int(fd),syscall.IPPROTO_IPV6,syscall.IPV6_RECVPKTINFO,1);if err!=nil{return}
   only,x:=syscall.GetsockoptInt(int(fd),syscall.IPPROTO_IPV6,syscall.IPV6_V6ONLY);if x!=nil{err=x;return};if only!=0{return}
  }else if domain!=syscall.AF_INET{err=syscall.EAFNOSUPPORT;return}
  err=syscall.SetsockoptInt(int(fd),syscall.IPPROTO_IP,syscall.IP_PKTINFO,1)
 })
 if e!=nil{return e};if err!=nil{return err}
 b.interceptControl=make([][128]byte,BatchSize);b.packetInterceptor=f;return nil
}
''')
p=T/'server_linux.go'
replace(p,'type ServerSettings struct {','type ServerSettings struct {\n PacketInterceptor func([]byte,netip.AddrPort,[]byte)bool')
replace(p,'\tl.shared.listener = &c','''if e=l.shared.batch.SetPacketInterceptor(c.PacketInterceptor);e!=nil{_ = l.Close();return nil,e}
 l.shared.listener = &c''')

# Realm: reuse the existing control protocol, STUN, port mapper and punch
# state machine. Export only the completed path from the existing client.
p=Q/'client.go';s=get(p)
a=s.index('func (c *Client) offerNewRealm('); b=s.index('func (c *Client) authenticateAndWrap(',a)
part=s[a:b]; i=part.index('\tpacketConn := winner.conn'); j=part.index('func (c *Client) realmOpenFamilies(')
head=part[:i].replace('func (c *Client) offerNewRealm(ctx context.Context) (*clientQUICConnection, error) {','func (c *RealmDialer) Open(ctx context.Context) (*RealmPath,error) {',1)
head+=''' path:=&RealmPath{Conn:winner.conn,Peer:result.PeerAddr}
 if portMapper!=nil && winner==mappedFamily{mapperAdopted=true;path.PortMapper=portMapper}
 return path,nil
}

'''
helpers=part[j:].replace('(c *Client)','(c *RealmDialer)')
wrapper='''// RealmPath is the original punched socket. The caller adopts it without
// redial, and owns the optional NAT mapping until connection retirement.
type RealmPath struct{Conn net.PacketConn;Peer netip.AddrPort;PortMapper *realm.PortMapper}
type RealmDialer struct{realmOptions *realm.Options;controlClient *realm.ControlClient;dialer N.Dialer;logger logger.Logger}
func NewRealmDialer(o ClientOptions)(*RealmDialer,error){
 r:=o.RealmOptions
 if r==nil{return nil,nil}
 if len(o.ServerPorts)>0{return nil,E.New("realm and port hopping are mutually exclusive")}
 if r.IPVersion!=0&&r.IPVersion!=4&&r.IPVersion!=6{return nil,E.New("invalid realm IP version")}
 if r.IPVersion==6&&r.PortMapping!=nil{return nil,E.New("port mapping requires IPv4")}
 cc,e:=realm.NewControlClient(r.ServerURL,r.Token,r.HTTPClient);if e!=nil{return nil,e}
 return &RealmDialer{realmOptions:r,controlClient:cc,dialer:o.Dialer,logger:o.Logger},nil
}
func(c *Client) offerNewRealm(ctx context.Context)(*clientQUICConnection,error){
 d:=&RealmDialer{realmOptions:c.realmOptions,controlClient:c.controlClient,dialer:c.dialer,logger:c.logger}
 path,e:=d.Open(ctx);if e!=nil{return nil,e}
 codec:=c.packetCodec()
 conn,e:=c.authenticateAndWrap(ctx,path.Conn,func(quicConnPtr **quic.Conn)(http.RoundTripper,error){
  return qtls.CreatePacketTransport(path.Conn,net.UDPAddrFromAddrPort(path.Peer),quicConnPtr,c.tlsConfig,c.quicConfig,codec)
 })
 if e!=nil{if path.PortMapper!=nil{_ = path.PortMapper.Close()};return nil,e}
 if path.PortMapper!=nil{go path.PortMapper.KeepAlive(conn.connDone)}
 return conn,nil
}

'''
F[p]=s[:a]+wrapper+head+helpers+s[b:]

# Server packet-info is borrowed in the Mirza owner and copied ONLY on an
# accepted punch event. Keep the original quic-go callback for A/B tests.
p=R/'punch_conn.go'
replace(p,'type PunchPacketEvent struct {','type PunchPacketEvent struct {\n NativeOOB []byte')
replace(p,'func (c *PunchPacketConn) InterceptPacket(b []byte, addr net.Addr, info quic.PacketInfo) bool {','''func (c *PunchPacketConn) InterceptPacket(b []byte,addr net.Addr,info quic.PacketInfo)bool{
 return c.intercept(b,M.SocksaddrFromNet(addr).Unwrap().AddrPort(),info,nil)
}
func(c *PunchPacketConn) InterceptNative(b []byte,peer netip.AddrPort,oob []byte)bool{
 return c.intercept(b,peer,quic.PacketInfo{},oob)
}
func(c *PunchPacketConn) intercept(b []byte,from netip.AddrPort,info quic.PacketInfo,oob []byte)bool{''')
replace(p,'address := M.SocksaddrFromNet(addr).Unwrap().AddrPort()','address := from')
replace(p,'\tfrom := M.SocksaddrFromNet(addr).Unwrap().AddrPort()\n','')
replace(p,'PacketInfo: info, Type: packetType','PacketInfo: info, NativeOOB: append([]byte(nil),oob...), Type: packetType')
F[p]=get(p)+'''
func(c *PunchPacketConn) WriteEventPacket(b []byte,event PunchPacketEvent)(int,error){
 addr:=net.UDPAddrFromAddrPort(event.From)
 if c.transport!=nil{return c.WritePacket(b,addr,event.PacketInfo)}
 if len(event.NativeOOB)==0{return c.PacketConn.WriteTo(b,addr)}
 return writeNativePunch(c.PacketConn,b,addr,event.NativeOOB)
}
'''
# Platform-specific ancillary handling, so old non-Linux builds remain valid.
new(R/'native_punch_linux.go','''//go:build linux
package realm
import("net";"syscall";"errors")
func writeNativePunch(c net.PacketConn,b []byte,addr *net.UDPAddr,oob []byte)(int,error){
 u,ok:=c.(*net.UDPConn);if !ok{return 0,errors.New("realm native socket is not UDP")}
 msgs,e:=syscall.ParseSocketControlMessage(oob);if e!=nil{return 0,e}
 if len(msgs)!=1{return 0,errors.New("realm invalid packet info")}
 m:=msgs[0]
 if m.Header.Level==syscall.IPPROTO_IP && m.Header.Type==syscall.IP_PKTINFO && len(m.Data)>=12{
  // ipi_addr is the received destination; use it as the outgoing source.
  copy(m.Data[4:8],m.Data[8:12]);clear(m.Data[8:12])
 }
 n,_,e:=u.WriteMsgUDP(b,oob,addr);return n,e
}
''')
new(R/'native_punch_other.go','''//go:build !linux
package realm
import "net"
func writeNativePunch(c net.PacketConn,b []byte,addr *net.UDPAddr,_ []byte)(int,error){return c.WriteTo(b,addr)}
''')
p=R/'punch_engine.go';replace(p,'p.conn.WritePacket(packet, net.UDPAddrFromAddrPort(event.From), event.PacketInfo)','p.conn.WriteEventPacket(packet,event)')
p=R/'server.go';replace(p,'\tpunchConn.transport = transport\n\ts.punchConn = punchConn','''punchConn.transport = transport
 s.StartNative(ctx,punchConn)
}
func(s *Server) StartNative(ctx context.Context,punchConn *PunchPacketConn){
 s.punchConn = punchConn''')

# Adopt an explicit unconnected socket and selected Realm peer. No extra
# dial, fd duplication or reconnect; ordinary connected path is unchanged.
p=MQ/'native_peer_linux.go';imp(p,'"net/netip"')
replace(p,'func ConnectedUDPSocket(raw net.Conn) (*net.UDPConn, error) {','''type RealmSocket struct{*net.UDPConn; owner net.PacketConn;peer *net.UDPAddr;readCounts,writeCounts []N.CountFunc;once sync.Once;closeErr error}
func(r *RealmSocket) RemoteAddr()net.Addr{return r.peer}
func(r *RealmSocket) Close()error{r.once.Do(func(){r.closeErr=r.owner.Close()});return r.closeErr}
func AdoptRealmSocket(raw net.PacketConn,peer netip.AddrPort)(net.Conn,error){
 // Keep the original tracking wrapper as the lifetime owner. Counter hooks
 // are transferred to the existing native syscall boundary, not discarded.
 var v any=raw
 var rc,wc []N.CountFunc
 for i:=0;i<32&&v!=nil;i++{
  if socket,ok:=v.(*net.UDPConn);ok{
   if socket.RemoteAddr()==nil&&peer.IsValid()&&peer.Port()!=0{return &RealmSocket{UDPConn:socket,owner:raw,peer:net.UDPAddrFromAddrPort(peer),readCounts:rc,writeCounts:wc},nil};break
  }
  if c,ok:=v.(N.PacketReadCounter);ok{_,counts:=c.UnwrapPacketReader();rc=append(rc,counts...)}
  if c,ok:=v.(N.PacketWriteCounter);ok{_,counts:=c.UnwrapPacketWriter();wc=append(wc,counts...)}
  u,ok:=v.(interface{Upstream()any});if !ok{break};v=u.Upstream()
 }
 _=raw.Close();return nil,errors.New("native Realm requires the original unconnected UDP socket")
}
func ConnectedUDPSocket(raw net.Conn) (*net.UDPConn, error) {
 if realm,ok:=raw.(*RealmSocket);ok{return realm.UDPConn,nil}''')
replace(p,'remote, ok := socket.RemoteAddr().(*net.UDPAddr)','''remoteAddr:=socket.RemoteAddr()
 if realm,ok:=raw.(*RealmSocket);ok{remoteAddr=realm.RemoteAddr()}
 remote,ok:=remoteAddr.(*net.UDPAddr)''')
# Find the unique ClientSettings literal without depending on gofmt spacing.
replace(p,'combine := func(counters []N.CountFunc) func(int64) {','if realm,ok:=raw.(*RealmSocket);ok{rc=realm.readCounts;wc=realm.writeCounts}\n combine := func(counters []N.CountFunc) func(int64) {')

# Hysteria2 native constructors: one H3 engine, same Realm path, same codec.
p=HY/'mirza_native_linux.go';imp(p,'"github.com/sagernet/sing-quic/hysteria2/realm"')
replace(p,'if o.GeckoPassword != "" || o.RealmOptions != nil || o.MasqueradeHandler != nil {','if o.GeckoPassword != "" || o.MasqueradeHandler != nil {')
replace(p,'native Hysteria2 candidate: Gecko, Realm and custom masquerade are not supported yet','native Hysteria2 candidate: Gecko and custom masquerade are not supported yet')
replace(p,'if o.GeckoPassword != "" || o.RealmOptions != nil || len(o.ServerPorts) > 0 || o.ChromeParrot {','if o.GeckoPassword != "" || len(o.ServerPorts) > 0 || o.ChromeParrot {')
replace(p,'native Hysteria2 candidate: Gecko, Realm, port hopping and Chrome parrot are not supported yet','native Hysteria2 candidate: Gecko, port hopping and Chrome parrot are not supported yet')
replace(p,'type NativeService[U comparable] struct {','type NativeService[U comparable] struct {\n realmServer *realm.Server')
replace(p,'type NativeClient struct {','type NativeClient struct {\n realmDialer *hy2.RealmDialer')
replace(p,'return &NativeService[U]{opts: o, users: make(map[string]U), active: make(map[*mirzaquic.NativePeer]nativeIdentity[U])}, nil','''var rs *realm.Server
 if o.RealmOptions!=nil{var e error;rs,e=realm.NewServer(*o.RealmOptions);if e!=nil{return nil,e}}
 return &NativeService[U]{realmServer:rs,opts:o,users:make(map[string]U),active:make(map[*mirzaquic.NativePeer]nativeIdentity[U])},nil''')
replace(p,'func (s *NativeService[U]) Reset() {} // native candidate has no Realm.','func(s *NativeService[U]) Reset(){if s.realmServer!=nil{s.realmServer.Reset()}}')
# Existing shared options builder is retained; choose wire overhead from actual codec.
replace(p,'\ts.local = socket.LocalAddr()','''var punch *realm.PunchPacketConn
 settings:=transport.ServerSettings{Establish:cfg,MaxConnections:transport.ApplicationServerConnections,Accepted:s.accept,SalamanderKey:[]byte(s.opts.SalamanderPassword)}
 if s.realmServer!=nil{punch=realm.NewPunchPacketConn(socket);settings.PacketInterceptor=punch.InterceptNative}
 s.local = socket.LocalAddr()''')
# Replace the current listener literal, not the shared listener implementation.
s=get(p);a=s.index('mirzaquic.ListenNative(s.opts.Context, socket, transport.ServerSettings{');b=s.index('}, func(e error)',a)+1
F[p]=s[:a]+'mirzaquic.ListenNative(s.opts.Context, socket, settings'+s[b:]
replace(p,'\ts.listener = listener','\ts.listener = listener\n if punch!=nil{s.realmServer.StartNative(s.opts.Context,punch)}')
replace(p,'''func (s *NativeService[U]) Close() error {
\tif s.listener == nil {
\t\treturn nil
\t}
\treturn s.listener.Close()
}''','''func(s *NativeService[U]) Close()error{
 var e error
 if s.realmServer!=nil{e=s.realmServer.Close()}
 if s.listener!=nil{return errors.Join(e,s.listener.Close())};return e
}''')
replace(p,'c := &NativeClient{opts: o}','''rd,e:=hy2.NewRealmDialer(o);if e!=nil{return nil,e}
 c := &NativeClient{opts:o,realmDialer:rd}''')
# Native Realm discovery is bounded by the original offer context, not the
# shorter TLS handshake timeout. The timer begins only after the punched path.
replace(p,'\tctx, cancel := context.WithTimeout(ctx, timeout)\n\tdefer cancel()','''var path *hy2.RealmPath
 if c.realmDialer!=nil{var e error;path,e=c.realmDialer.Open(ctx);if e!=nil{return nil,e}}
 adopted,pathOwned:=false,false
 if path!=nil{defer func(){if !pathOwned{_ = path.Conn.Close()};if !adopted&&path.PortMapper!=nil{_ = path.PortMapper.Close()}}()}
 ctx,cancel:=context.WithTimeout(ctx,timeout);defer cancel()''')
replace(p,'''raw, e := o.Dialer.DialContext(ctx, "udp", o.ServerAddress)''','''var raw net.Conn
 if path!=nil{raw,e=mirzaquic.AdoptRealmSocket(path.Conn,path.Peer);pathOwned=true}else{raw,e=o.Dialer.DialContext(ctx,"udp",o.ServerAddress)}''')
replace(p,'\tsuccess = true\n\treturn s, nil','''success = true
 adopted=true
 if path!=nil&&path.PortMapper!=nil{go path.PortMapper.KeepAlive(p.Context.Done())}
 return s,nil''')

for p,s in F.items():p.parent.mkdir(parents=True,exist_ok=True);p.write_text(s)
sp.check_call(['gofmt','-w',*map(str,F)])
print('MIRZA_REALM_CANDIDATE=APPLIED',len(F),flush=True)
