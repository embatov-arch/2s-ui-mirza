#!/usr/bin/env python3
"""Extend the existing native H3 control/stream layer; keep MASQUE wire handlers above it."""
from pathlib import Path
import hashlib, sys, subprocess as sp
root=Path(sys.argv[1]).resolve(); panel=Path.cwd(); core=root/'sing-box'
H=core/'common/mirzaquic/h3'; HTTP=core/'transport/http'
F={}
def get(p): return F[p] if p in F else p.read_text()
def replace(p,a,b):
 s=get(p); assert s.count(a)==1,(p,a,s.count(a)); F[p]=s.replace(a,b,1)
def new(p,src):
 assert not p.exists(),p; F[p]=(panel/'ci'/src).read_text()
# This overlay only touches H3 application framing and HTTP transport, not
# Mirza's congestion, flow control, stream ownership, packetizer or TUIC.
p=H/'h3_linux.go'
replace(p,'func ReadRequest(ctx context.Context, r io.Reader, first uint64) (*http.Request, error) {','''func ReadRequest(ctx context.Context, r io.Reader, first uint64) (*http.Request, error) {
 return readRequest(ctx,r,first,false)
}
func readRequest(ctx context.Context, r io.Reader, first uint64, extended bool) (*http.Request, error) {''')
replace(p,'case ":method", ":scheme", ":authority", ":path":','case ":method", ":scheme", ":authority", ":path", ":protocol":')
replace(p,'\tvar u *url.URL\n\tif p[":method"] == http.MethodConnect {',''' protocol,hasProtocol:=p[":protocol"]
 if hasProtocol && (!extended || p[":method"]!=http.MethodConnect || !validConnectProtocol(protocol) || !strings.HasPrefix(p[":path"],"/")) {return nil,errors.New("invalid or disabled extended CONNECT")}
 var u *url.URL
 if p[":method"] == http.MethodConnect && !hasProtocol {''')
replace(p,'if req.Method == http.MethodConnect {\n\t\treq.RequestURI = req.Host\n\t}', '''if req.Method == http.MethodConnect && !hasProtocol {req.RequestURI=req.Host}
 if hasProtocol{req.Proto=protocol}''')
# Preserve default (ordinary H3) SETTINGS. Extended CONNECT is only advertised
# by the server; both sides advertise datagrams when the transport enables them.
replace(p,'ready chan struct{}\n}', '''ready chan struct{}
 tunnelServer, tunnelDatagrams bool
 peerExtended, peerDatagrams bool // published before ready is closed
 tunnels map[uint64]*Tunnel
}''')
replace(p,'payload, e := appendVarints(nil, 1, 0, 7, 0, 6, maxFieldSection)','payload, e := controlSettings(c.tunnelServer,c.tunnelDatagrams)')
replace(p,'''if _, e = ReadVarint(r); e != nil {
			return
		}
	}
	close(c.ready)''','''v,e:=ReadVarint(r);if e!=nil{return}
  switch k {
  case settingExtendedConnect:
   if v>1{return}; c.peerExtended=v==1
  case settingH3Datagram:
   if v>1{return}; c.peerDatagrams=v==1
  }
 }
 close(c.ready)''')
# Same handshake, same Control.Start/Wait, same owner. No parallel dial path.
replace(p,'''var peer *mirzaquic.NativePeer
	var control *Control
	p, e := mirzaquic.DialNativePeer''','''control,e:=dialH3Control(setup,life,raw,cfg,salamander,init,datagram,closed,false)
 if e!=nil{return nil,e};return control.Peer,nil
}
func DialTunnelClient(setup,life context.Context,raw net.Conn,cfg transport.EstablishSettings)(*Control,error){
 return dialH3Control(setup,life,raw,cfg,nil,nil,nil,nil,true)
}
func dialH3Control(setup,life context.Context,raw net.Conn,cfg transport.EstablishSettings,salamander []byte,init func(*mirzaquic.NativePeer),datagram func([]byte),closed func(error),tunnels bool)(*Control,error){
 var peer *mirzaquic.NativePeer
 var control *Control
 if tunnels{datagram=func(b []byte){control.incomingDatagram(b)}}
 p, e := mirzaquic.DialNativePeer''')
replace(p,'control = NewControl(p)\n\t\tif init != nil', 'control = NewControl(p)\n  if tunnels{control.enableTunnels(false)}\n\t\tif init != nil')
replace(p,'\treturn p, nil\n}', '\treturn control, nil\n}')
# Keep old Serve entry point for Naive and HTTP clients. Only MASQUE uses
# extended CONNECT + DATAGRAM settings, with the original listener lifecycle.
p=H/'native_server_linux.go'
replace(p,'''func Serve(ctx context.Context, socket *net.UDPConn, cfg transport.EstablishSettings, handler http.Handler, onError func(error)) (*Server, error) {''','''func Serve(ctx context.Context,socket *net.UDPConn,cfg transport.EstablishSettings,handler http.Handler,onError func(error))(*Server,error){
 return serve(ctx,socket,cfg,handler,onError,false)
}
func ServeTunnels(ctx context.Context,socket *net.UDPConn,cfg transport.EstablishSettings,handler http.Handler,onError func(error))(*Server,error){
 return serve(ctx,socket,cfg,handler,onError,true)
}
func serve(ctx context.Context, socket *net.UDPConn, cfg transport.EstablishSettings, handler http.Handler, onError func(error),tunnels bool) (*Server, error) {''')
replace(p,'socket.LocalAddr(), net.UDPAddrFromAddrPort(info.Peer), false)', 'socket.LocalAddr(), net.UDPAddrFromAddrPort(info.Peer), tunnels)')
replace(p,'c := NewControl(p)','c := NewControl(p)\n  if tunnels{c.enableTunnels(true)}')
replace(p,'req, e := ReadRequest(p.Context, str, first)','req, e := readRequest(p.Context, str, first,tunnels)')
replace(p,'''req.Body = &requestBody{BodyReader: BodyReader{R: str}, stream: str}
					w := &responseWriter{stream: str, header: make(http.Header)}''','''body:=&requestBody{BodyReader:BodyReader{R:str},stream:str}
     req.Body=body
     req=req.WithContext(context.WithValue(req.Context(),http.LocalAddrContextKey,p.LocalAddr()))
     w:=&responseWriter{stream:str,header:make(http.Header)}
     if tunnels && req.Method==http.MethodConnect && req.Proto!="HTTP/3.0" {
      t,e:=c.registerTunnel(id,str,&body.BodyReader,w,nil,true);if e!=nil{return}
      w.tunnel=t
      defer t.Close()
     }''')
replace(p,'return cb, p.Hooks(nil), nil','if tunnels{cb.Datagram=c.incomingDatagram}\n  return cb, p.Hooks(nil), nil')
replace(p,'wrote, closed bool\n\terr           error','wrote, closed bool\n\terr           error\n tunnel *Tunnel')
# Reuse original handlers, auth, UDP/IP capsules and routing. A native hook
# exists only on supported builds, so stock builds keep their original code.
p=HTTP/'client_h3.go'
replace(p,'func init() {','var mirzaTunnelClient func(ClientOptions,string,*atomic.Bool)(http3Client,error)\n\nfunc init() {')
replace(p,'func newHTTP3Client(options ClientOptions, authorization string, closeIdle *atomic.Bool) (http3Client, error) {','''func newHTTP3Client(options ClientOptions, authorization string, closeIdle *atomic.Bool) (http3Client, error) {
 if os.Getenv("MQ_HTTP_TUNNEL_NATIVE_CLIENT")=="1"{if mirzaTunnelClient==nil{return nil,E.New("native HTTP/3 tunnel client not built")};return mirzaTunnelClient(options,authorization,closeIdle)}''')
replace(p,'"net/url"','"net/url"\n "os"')
p=HTTP/'server_h3.go'
replace(p,'func init() {','''var mirzaTunnelListener func(context.Context,logger.Logger,*listener.Listener,http.Handler,tls.ServerConfig,option.QUICOptions)(io.Closer,error)
var mirzaTunnelStream func(http.ResponseWriter)(DatagramStream,bool)
func init() {''')
replace(p,'err := qtls.ConfigureHTTP3(tlsConfig)','if os.Getenv("MQ_HTTP_TUNNEL_NATIVE_SERVER")=="1"{if mirzaTunnelListener==nil{return nil,E.New("native HTTP/3 tunnel server not built")};return mirzaTunnelListener(ctx,logger,listener,handler,tlsConfig,options)}\n  err := qtls.ConfigureHTTP3(tlsConfig)')
replace(p,'streamer, isStreamer := writer.(http3.HTTPStreamer)','if mirzaTunnelStream!=nil{if stream,ok:=mirzaTunnelStream(writer);ok{return stream,true}}\n  streamer, isStreamer := writer.(http3.HTTPStreamer)')
replace(p,'"net/http"','"net/http"\n "os"')
# The native callback has already copied once from borrowed decrypt storage.
# Retain the original capsule adapter, but avoid copying the same payload
# again when the stream explicitly guarantees ownership of its returned bytes.
p=HTTP/'capsule.go'
replace(p,'''buffer := buf.NewSize(len(datagram) - contextLength)
		buffer.Write(datagram[contextLength:])''','''var buffer *buf.Buffer
  if owned,ok:=c.stream.(interface{OwnedDatagrams()bool});ok&&owned.OwnedDatagrams(){
   buffer=buf.As(datagram[contextLength:])
  }else{
   buffer=buf.NewSize(len(datagram)-contextLength);buffer.Write(datagram[contextLength:])
  }''')
new(H/'tunnel_linux.go','mirza-h3-tunnel.go.src')
new(H/'tunnel_test.go','mirza-h3-tunnel-test.go.src')
new(HTTP/'native_tunnel_linux.go','native-http-tunnel.go.src')
new(HTTP/'native_tunnel_test.go','native-http-tunnel-test.go.src')
# All edit anchors must validate before any generated file is written.
for p,s in F.items(): p.write_text(s)
sp.check_call(['gofmt','-w',*map(str,F)])
print('MIRZA_HTTP_TUNNEL_CANDIDATE=APPLIED',len(F),flush=True)
