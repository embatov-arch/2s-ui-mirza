#!/usr/bin/env python3
"""Migrate raw V2Ray QUIC to the shared Mirza transport. Keep independent A/B peers."""
from pathlib import Path
import re, subprocess as sp, sys
panel=Path.cwd().resolve();root=Path(sys.argv[1]).resolve();core=root/'sing-box'
F={}
def get(p):return F[p] if p in F else p.read_text()
def replace(p,a,b,n=1):
 s=get(p);assert s.count(a)==n,(str(p),a,s.count(a),n);F[p]=s.replace(a,b)
def regex(p,a,b,n=1):
 s,k=re.subn(a,b,get(p),flags=re.M);assert k==n,(str(p),a,k,n);F[p]=s
def new(p,s):
 assert not p.exists(),p;F[p]=s
def drop(p,path,name):
 s=get(p)
 if not re.search(r'\b'+re.escape(name)+r'\.',s):
  F[p]=re.sub(r'^\s*(?:\w+ )?"'+re.escape(path)+r'"\n','\n',s,flags=re.M)
MQ=core/'common/mirzaquic';H=MQ/'h3';V=core/'transport/v2rayquic';HY=core/'protocol/hysteria2'
# Restore the original J3 trace scope erased by the previous parameter-builder
# replacement. Do not remove the diagnostic call to conceal the compile error.
p=core/'protocol/tuic/mirza_session.go'
assert 'phaseDone()' in get(p) and 'phaseDone := mqtrace.Phase(' not in get(p),p
replace(p,'\tconn, e := mq.DialConnected(ctx, sessionCtx, sock, cfg, c.uuid, c.password)','\tphaseDone := mqtrace.Phase("mirza.quic_tls_tuic_auth")\n\tconn, e := mq.DialConnected(ctx, sessionCtx, sock, cfg, c.uuid, c.password)')
# ALPN is application-selected, not hardcoded to H3/DoQ in the QUIC dialer.
p=MQ/'native_peer_linux.go'
replace(p,'"net"','"net"\n "slices"')
replace(p,'''expectedALPN := "h3"
\tif len(cfg.TLS.NextProtos) == 1 && cfg.TLS.NextProtos[0] == "doq" {
\t\texpectedALPN = "doq"
\t}''','''expectedALPN := cfg.TLS.NextProtos''')
replace(p,'if info.TLS.NegotiatedProtocol != expectedALPN {','if info.TLS.NegotiatedProtocol==""||!slices.Contains(expectedALPN,info.TLS.NegotiatedProtocol) {')
# Do not allocate a DATAGRAM writer/ring on a STREAM-only connection.
replace(p,'local, remote net.Addr) (*NativePeer, error) {','local, remote net.Addr, datagrams bool) (*NativePeer, error) {')
replace(p,'''w := mq.NewBatchWriter()
\tif e := w.Bind(h.Wake); e != nil {
\t\tcancel(e)
\t\treturn nil, e
\t}''','''var w *mq.BatchWriter
 if datagrams{w=mq.NewBatchWriter();if e:=w.Bind(h.Wake);e!=nil{cancel(e);return nil,e}}''')
replace(p,'p.maxDatagram.Store(int64(q.MaxDatagramSize()))','if p.writer!=nil{p.maxDatagram.Store(int64(q.MaxDatagramSize()))}')
replace(p,'p.writer.Closed(e)','if p.writer!=nil{p.writer.Closed(e)}')
replace(p,'return transport.LoopHooks{Work: p.work, Datagrams: p.writer.Datagrams, Closed: func(e error) { p.shutdown(e, onClosed) }}','''h:=transport.LoopHooks{Work:p.work,Closed:func(e error){p.shutdown(e,onClosed)}}
 if p.writer!=nil{h.Datagrams=p.writer.Datagrams};return h''')
replace(p,'func (p *NativePeer) SendDatagram(data []byte) error {','func (p *NativePeer) SendDatagram(data []byte) error {\n if p.writer==nil{return errors.New("native QUIC DATAGRAM disabled")}')
replace(p,'func (p *NativePeer) SendDatagramParts(headers, payloads [][]byte) error {','func (p *NativePeer) SendDatagramParts(headers, payloads [][]byte) error {\n if p.writer==nil{return errors.New("native QUIC DATAGRAM disabled")}')
replace(p,'h, e := l.Dial(remote.AddrPort(), cfg, hooks,','if datagram==nil{hooks.Datagrams=nil}\n h, e := l.Dial(remote.AddrPort(), cfg, hooks,')
replace(p,'NewNativePeer(life, h, socket.LocalAddr(), remote)','NewNativePeer(life, h, socket.LocalAddr(), remote, datagram!=nil)')
# One shared listener lifecycle for raw QUIC, HTTP/3 and Hysteria2. Application
# callbacks remain in their original protocol implementation.
new(MQ/'native_listener_linux.go',(panel/'ci/native-listener.go.src').read_text())
p=H/'native_server_linux.go'
s=get(p);a=s.index('type Server struct {');b=s.index('func Serve(',a);F[p]=s[:a]+'type Server = mirzaquic.NativeListener\n\n'+s[b:]
replace(p,'''s := &Server{done: make(chan struct{})}
\torigin := time.Now()
\tl, e := transport.NewServerLoop(socket,''','return mirzaquic.ListenNative(ctx, socket,')
replace(p,'mirzaquic.NewNativePeer(ctx, h, socket.LocalAddr(), net.UDPAddrFromAddrPort(info.Peer))','mirzaquic.NewNativePeer(ctx, h, socket.LocalAddr(), net.UDPAddrFromAddrPort(info.Peer), false)')
s=get(p);a=s.index('}}, func() time.Duration { return time.Since(origin) })');b=s.index('\ntype requestBody struct',a);F[p]=s[:a]+'}}, onError)\n}\n'+s[b:]
drop(p,'time','time')
p=HY/'mirza_native_linux.go'
regex(p,r'^\s*loop\s+\*transport\.Loop\n\s*done\s+chan struct\{\}\n','\n listener *mirzaquic.NativeListener\n')
replace(p,'mirzaquic.NewNativePeer(s.opts.Context, h, s.local, net.UDPAddrFromAddrPort(info.Peer))','mirzaquic.NewNativePeer(s.opts.Context, h, s.local, net.UDPAddrFromAddrPort(info.Peer), !s.opts.UDPDisabled)')
s=get(p);a=s.index('\torigin := time.Now()',s.index('func (s *NativeService[U]) Start('));b=s.index('\ntype nativeServerSession[',a)
F[p]=s[:a]+''' listener,e:=mirzaquic.ListenNative(s.opts.Context,socket,transport.ServerSettings{Establish:cfg,MaxConnections:transport.ApplicationServerConnections,Accepted:s.accept,SalamanderKey:[]byte(s.opts.SalamanderPassword)},func(e error){s.opts.Logger.Error(e)})
 if e!=nil{return e};s.listener=listener;s.opts.Logger.Info("MIRZA_HYSTERIA2_NATIVE_INBOUND");return nil
}
func(s *NativeService[U]) Close()error{if s.listener==nil{return nil};return s.listener.Close()}
'''+s[b:]
# Raw V2Ray keeps the existing registration and original implementation only
# as the explicit independent interop reference. Native selection is fail
# closed: no implicit fallback after a native error.
p=V/'client.go';replace(p,'"net"','"net"\n "os"');replace(p,'func NewClient(ctx context.Context, dialer N.Dialer, serverAddr M.Socksaddr, options option.V2RayQUICOptions, tlsConfig tls.Config) (adapter.V2RayClientTransport, error) {','''func NewClient(ctx context.Context, dialer N.Dialer, serverAddr M.Socksaddr, options option.V2RayQUICOptions, tlsConfig tls.Config) (adapter.V2RayClientTransport, error) {
 if os.Getenv("MQ_V2RAY_NATIVE_CLIENT")=="1"{return newNativeClient(ctx,dialer,serverAddr,tlsConfig)}''')
p=V/'server.go';replace(p,'func NewServer(ctx context.Context, logger logger.ContextLogger, options option.V2RayQUICOptions, tlsConfig tls.ServerConfig, handler adapter.V2RayServerTransportHandler) (adapter.V2RayServerTransport, error) {','''func NewServer(ctx context.Context, logger logger.ContextLogger, options option.V2RayQUICOptions, tlsConfig tls.ServerConfig, handler adapter.V2RayServerTransportHandler) (adapter.V2RayServerTransport, error) {
 if os.Getenv("MQ_V2RAY_NATIVE_SERVER")=="1"{return newNativeServer(ctx,logger,tlsConfig,handler)}''')
new(V/'native_linux.go',(panel/'ci/native-v2ray.go.src').read_text())
new(V/'native_test.go',(panel/'ci/native-v2ray-test.go.src').read_text())
for p,s in F.items():p.parent.mkdir(parents=True,exist_ok=True);p.write_text(s)
sp.check_call(['gofmt','-w',*map(str,F)])
print('MIRZA_V2RAY_RAW_NATIVE_CANDIDATE=APPLIED',len(F),flush=True)
