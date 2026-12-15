#!/usr/bin/env python3
"""Reuse native H3 and the UDP owner's syscall boundary for networkquality."""
from pathlib import Path
import sys, subprocess as sp
root=Path(sys.argv[1]).resolve();panel=Path.cwd();core=root/'sing-box';mod=root/'modules/mirzaquic-purego'
F={}
def get(p):return F[p] if p in F else p.read_text()
def replace(p,a,b):
 s=get(p);assert s.count(a)==1,(p,a,s.count(a));F[p]=s.replace(a,b,1)
def new(p,name):
 assert not p.exists(),p;F[p]=(panel/'ci'/name).read_text()
# Count kernel-reported UDP payload bytes, before decoding and after successful
# sendmmsg. One optional callback per syscall, never per packet or retransmit.
# GSO/GRO message lengths already contain the sum of their segments.
p=mod/'netbatch/batch_linux.go'
replace(p,'type Batch struct {','type Batch struct {\n onReadBytes,onWriteBytes func(int64)')
replace(p,'func (b *Batch) Stats() Counters { return b.stats }','''func (b *Batch) Stats() Counters { return b.stats }
// SetByteCounters is called before the owner starts. Callbacks must be fast,
// nonblocking, and must not re-enter the owner (same contract as CountFunc).
func(b *Batch) SetByteCounters(read,write func(int64)){b.onReadBytes=read;b.onWriteBytes=write}
// Preserve quic-go's measurement socket buffer setup (8MiB desired minimum,
// never a cap). OS limits/permissions remain authoritative. Before Run only.
func(b *Batch) RaiseMeasurementSocketBuffers(){
 const desired=8<<20
 _=b.raw.Control(func(fd uintptr){
  for _,opt:=range [][2]int{{syscall.SO_RCVBUF,syscall.SO_RCVBUFFORCE},{syscall.SO_SNDBUF,syscall.SO_SNDBUFFORCE}}{
   n,e:=syscall.GetsockoptInt(int(fd),syscall.SOL_SOCKET,opt[0]);if e!=nil||n>=desired{continue}
   _=syscall.SetsockoptInt(int(fd),syscall.SOL_SOCKET,opt[0],desired)
   n,e=syscall.GetsockoptInt(int(fd),syscall.SOL_SOCKET,opt[0]);if e==nil&&n<desired{_=syscall.SetsockoptInt(int(fd),syscall.SOL_SOCKET,opt[1],desired)}
  }
 })
}''')
replace(p,'\t\tn = b.ends[sent-1]','''  if b.onWriteBytes!=nil{
   var bytes int64;for i:=0;i<int(sent);i++{bytes+=int64(b.tx[i].Length)}
   if bytes>0{b.onWriteBytes(bytes)}
  }
\t\tn = b.ends[sent-1]''')
replace(p,'\truntime.KeepAlive(b)\n\ttotal := 0',''' if b.onReadBytes!=nil{
  var bytes int64;for i:=0;i<int(got);i++{bytes+=int64(b.rx[i].Length)}
  if bytes>0{b.onReadBytes(bytes)}
 }
\truntime.KeepAlive(b)
\ttotal := 0''')
p=mod/'transport/client_linux.go'
replace(p,'type ClientSettings struct {','type ClientSettings struct {\n ReadBytes,WriteBytes func(int64)')
replace(p,'\tl.shared.client = &c','\tl.shared.batch.SetByteCounters(c.ReadBytes,c.WriteBytes)\n if c.ReadBytes!=nil||c.WriteBytes!=nil{l.shared.batch.RaiseMeasurementSocketBuffers()}\n\tl.shared.client = &c')
# Preserve counter wrappers on the native connected socket. Reuse the same
# sing network unwrap helpers as qtls, not the application-level byte count.
p=core/'common/mirzaquic/native_peer_linux.go'
replace(p,'"context"','"context"\n "crypto/tls"\n "net/http/httptrace"\n N "github.com/sagernet/sing/common/network"')
replace(p,'type NativePeer struct {','type NativePeer struct {\n tlsState tls.ConnectionState')
# install at the existing owner construction point, not at a second socket.
replace(p,'\torigin := time.Now()',''' read,rc:=N.UnwrapCountReader(raw,nil);write,wc:=N.UnwrapCountWriter(raw,nil)
 if len(rc)>0||len(wc)>0{
  r,rok:=read.(net.Conn);w,wok:=write.(net.Conn)
  if !rok||!wok{_ = raw.Close();return nil,errors.New("native QUIC counter wrapper does not expose a connection")}
  rs,re:=ConnectedUDPSocket(r);ws,we:=ConnectedUDPSocket(w)
  if re!=nil||we!=nil||rs!=socket||ws!=socket{_ = raw.Close();return nil,errors.New("native QUIC counter wrapper changes the UDP path")}
 }
 combine:=func(counters []N.CountFunc)func(int64){if len(counters)==0{return nil};return func(n int64){for _,c:=range counters{c(n)}}}
 origin := time.Now()''')
replace(p,'transport.ClientSettings{MaxConnections: 1,','transport.ClientSettings{ReadBytes:combine(rc),WriteBytes:combine(wc),MaxConnections: 1,')
replace(p,'\t\tclose(ready)','\t\tp.tlsState=info.TLS\n\t\tclose(ready)')
# This hook is invoked at actual handshake start and completion, before H3
# SETTINGS. No fabricated TLS version or timing from application data.
replace(p,'\tinit(p)\n\tgo func() {',''' init(p)
 trace:=httptrace.ContextClientTrace(setup)
 if trace!=nil&&trace.TLSHandshakeStart!=nil{trace.TLSHandshakeStart()}
 handshakeDone:=func(e error){if trace!=nil&&trace.TLSHandshakeDone!=nil{trace.TLSHandshakeDone(p.tlsState,e)}}
 go func() {''')
replace(p,'\t\tcase <-done:\n\t\t\treturn nil, reason\n\t\tdefault:\n\t\t}\n\t\treturn p, nil\n\tcase <-done:\n\t\treturn nil, reason','''  case <-done:
   handshakeDone(reason);return nil,reason
  default:
  }
  handshakeDone(nil);return p,nil
 case <-done:
  handshakeDone(reason);return nil,reason''')
replace(p,'\t\t<-done\n\t\treturn nil, setup.Err()','\t\t<-done\n\t\thandshakeDone(setup.Err())\n\t\treturn nil, setup.Err()')
F[p]=get(p)+'''\n// TLSConnectionState is immutable after a successful client dial.\nfunc(p *NativePeer) TLSConnectionState()tls.ConnectionState{return p.tlsState}\n'''
# Use the existing HTTP3 transport/pool; override only physical endpoint dial.
p=core/'common/httpclient/native_http3_linux.go'
replace(p,'"net/http"','"net/http"\n "net/http/httptrace"')
replace(p,'type nativeHTTP3Transport struct {','type nativeHTTP3Transport struct {\n measurementDial func(context.Context,string)(net.Conn,error)')
replace(p,'\traw, e := t.dialer.DialContext(setup, N.NetworkUDP, address)',''' var raw net.Conn
 if t.measurementDial!=nil{raw,e=t.measurementDial(setup,address.String())}else{raw,e=t.dialer.DialContext(setup,N.NetworkUDP,address)}''')
replace(p,'\tpool, e := t.pool(address.String(), opt.OnlyCachedConn)',''' trace:=httptrace.ContextClientTrace(r.Context())
 if trace!=nil&&trace.GetConn!=nil{trace.GetConn(address.String())}
 pool, e := t.pool(address.String(), opt.OnlyCachedConn)''')
replace(p,'\tvar p *mirzaquic.NativePeer\n\tif opt.OnlyCachedConn','\tvar p *mirzaquic.NativePeer\n\tvar created bool\n\tif opt.OnlyCachedConn')
replace(p,'p, _, e = pool.Acquire(r.Context(),','p, created, e = pool.Acquire(r.Context(),')
replace(p,'\tresp, err = h3.RoundTripOnPeer',''' if trace!=nil&&trace.GotConn!=nil{trace.GotConn(httptrace.GotConnInfo{Conn:&nativeTraceConn{peer:p},Reused:!created})}
 resp, err = h3.RoundTripOnPeer''')
F[p]=get(p)+'''
// The socket callback preserves the measurement endpoint override without
// changing the URL authority, SNI or certificate validation.
func NewNativeHTTP3MeasurementTransport(dial func(context.Context,string)(net.Conn,error))http.RoundTripper{
 t:=newNativeHTTP3Transport(nil,nil,option.QUICOptions{});t.measurementDial=dial;return t
}
// Like quic-go's trace fakeConn, this is address metadata, not an IO path.
type nativeTraceConn struct{peer *mirzaquic.NativePeer}
func(c *nativeTraceConn)LocalAddr()net.Addr{return c.peer.LocalAddr()}
func(c *nativeTraceConn)RemoteAddr()net.Addr{return c.peer.RemoteAddr()}
func(c *nativeTraceConn)Read([]byte)(int,error){return 0,net.ErrClosed}
func(c *nativeTraceConn)Write([]byte)(int,error){return 0,net.ErrClosed}
func(c *nativeTraceConn)Close()error{return net.ErrClosed}
func(c *nativeTraceConn)SetDeadline(time.Time)error{return net.ErrClosed}
func(c *nativeTraceConn)SetReadDeadline(time.Time)error{return net.ErrClosed}
func(c *nativeTraceConn)SetWriteDeadline(time.Time)error{return net.ErrClosed}
'''
# HTTP request trace at the actual shared H3 framing boundary. No separate
# networkquality-specific HTTP parser or request implementation.
p=core/'common/mirzaquic/h3/roundtrip_linux.go'
replace(p,'"net/http"','"net/http"\n "net/http/httptrace"')
replace(p,'\tbody := r.Body',''' trace:=httptrace.ContextClientTrace(r.Context())
 wrote:=func(e error){if trace!=nil&&trace.WroteRequest!=nil{trace.WroteRequest(httptrace.WroteRequestInfo{Err:e})}}
 body := r.Body''')
replace(p,'if e = WriteRequest(s, method, authority, path, headers); e != nil {\n\t\treturn nil, e','if e = WriteRequest(s, method, authority, path, headers); e != nil {\n\t\twrote(e);return nil, e')
replace(p,'\t\tif e = s.CloseWrite(); e != nil {\n\t\t\treturn nil, e\n\t\t}\n\t} else {','\t\tif e = s.CloseWrite(); e != nil {\n\t\t\twrote(e);return nil, e\n\t\t}\n\t\twrote(nil)\n\t} else {')
replace(p,'\t\t\tif e != nil {\n\t\t\t\t_ = s.SetDeadline(time.Now())','\t\t\twrote(e)\n\t\t\tif e != nil {\n\t\t\t\t_ = s.SetDeadline(time.Now())')
replace(p,'\tvar rh http.Header\n\tfor {\n\t\tstatus, rh, e = ReadResponse(s)',''' var rh http.Header
 var reader io.Reader=s
 if trace!=nil&&trace.GotFirstResponseByte!=nil{reader=&firstResponseReader{Reader:s,first:trace.GotFirstResponseByte}}
 for {
  status,rh,e=ReadResponse(reader)''')
replace(p,'\treturn &http.Response{Status:','\tstate:=p.TLSConnectionState()\n\treturn &http.Response{TLS:&state,Status:')
F[p]=get(p)+'''
type firstResponseReader struct{io.Reader;first func()}
func(r *firstResponseReader)Read(b []byte)(int,error){n,e:=r.Reader.Read(b);if n>0&&r.first!=nil{f:=r.first;r.first=nil;f()};return n,e}
'''
# Keep old reference path until independent end-to-end verification is green.
p=core/'common/networkquality/http3.go'
replace(p,'"net/http"','"net/http"\n "os"\n "errors"')
replace(p,'func NewHTTP3MeasurementClientFactory(dialer N.Dialer) (MeasurementClientFactory, error) {','''var nativeMeasurementFactory func(N.Dialer)(MeasurementClientFactory,error)
func NewHTTP3MeasurementClientFactory(dialer N.Dialer) (MeasurementClientFactory, error) {
 if os.Getenv("MQ_NETWORKQUALITY_NATIVE")=="1"{if nativeMeasurementFactory==nil{return nil,errors.New("native networkquality HTTP3 not built")};return nativeMeasurementFactory(dialer)}''')
new(core/'common/networkquality/native_http3_linux.go','native-networkquality.go.src')
new(core/'common/networkquality/native_http3_test.go','native-networkquality-test.go.src')
new(mod/'netbatch/byte_counters_test.go','native-byte-counters-test.go.src')
for p,s in F.items():p.write_text(s)
sp.check_call(['gofmt','-w',*map(str,F)])
print('MIRZA_NETWORKQUALITY_CANDIDATE=APPLIED',len(F),flush=True)
