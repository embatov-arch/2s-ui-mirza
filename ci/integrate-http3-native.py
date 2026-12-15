#!/usr/bin/env python3
"""Native Naive HTTP/3 server and shared HTTP/3 client candidate. Pinned J3."""
from pathlib import Path
import subprocess as sp
import sys
panel=Path.cwd().resolve()
core=Path(sys.argv[1]).resolve()/'sing-box'
files={}
def get(p):return files[p] if p in files else p.read_text()
def replace(p,a,b,n=1):
 s=get(p);assert s.count(a)==n,(str(p),a,s.count(a),n);files[p]=s.replace(a,b)
def new(p,s):
 assert not p.exists(),p;files[p]=s
h3=core/'common/mirzaquic/h3'
p=h3/'h3_linux.go'
replace(p,'''if p[":method"] == "" || p[":scheme"] != "https" || p[":authority"] == "" || p[":path"] == "" {
		return nil, errors.New("incomplete HTTP/3 request")
	}
	u, e := url.ParseRequestURI(p[":path"])
	if e != nil {
		return nil, e
	}
	u.Scheme = "https"
	u.Host = p[":authority"]''','''if p[":method"]==""||p[":authority"]=="" {return nil,errors.New("incomplete HTTP/3 request")}
 var u *url.URL
 if p[":method"]==http.MethodConnect {
  // RFC 9114 4.4: ordinary CONNECT has :authority, no :scheme or :path.
  if _,ok:=p[":scheme"];ok{return nil,errors.New("CONNECT with scheme")}
  if _,ok:=p[":path"];ok{return nil,errors.New("CONNECT with path")}
  u=&url.URL{Host:p[":authority"]}
 }else{
  if p[":scheme"]!="https"||p[":path"]==""{return nil,errors.New("incomplete HTTP/3 request")}
  u,e=url.ParseRequestURI(p[":path"]);if e!=nil{return nil,e};u.Scheme="https";u.Host=p[":authority"]
 }''')
replace(p,'if value := h.Get("Content-Length"); value != "" {','if req.Method==http.MethodConnect{req.RequestURI=req.Host}\n if value := h.Get("Content-Length"); value != "" {')
new(h3/'native_settings_linux.go',(panel/'ci/native-h3-settings.go.src').read_text())
new(h3/'native_server_linux.go',(panel/'ci/native-h3-server.go.src').read_text())
# Share the exact existing connection pool implementation, without copying its
# state machine. Old DNS imports are type aliases and retain the same API.
p=core/'dns/transport/conn_pool.go'
s=get(p);assert s.startswith('package transport\n'),p
new(core/'common/connpool/pool.go',s.replace('package transport\n','package connpool\n',1)+'''
// AcquireCached never starts a dial, matching HTTP/3 fallback policy.
func(p *ConnPool[T]) AcquireCached()(T,bool){
 p.access.Lock();defer p.access.Unlock();var zero T
 if p.closed||p.options.Mode!=ConnPoolSingle{return zero,false}
 state:=p.state;if !state.hasShared||!p.options.IsAlive(state.shared){return zero,false}
 state.sharedClaimed=true;state.all[state.shared].users++;return state.shared,true
}
''')
files[p]='''package transport
import "github.com/sagernet/sing-box/common/connpool"
type ConnPoolMode = connpool.ConnPoolMode
const(ConnPoolSingle=connpool.ConnPoolSingle;ConnPoolOrdered=connpool.ConnPoolOrdered)
type ConnPoolOptions[T comparable] = connpool.ConnPoolOptions[T]
type ConnPool[T comparable] = connpool.ConnPool[T]
func NewConnPool[T comparable](options ConnPoolOptions[T])*ConnPool[T]{return connpool.NewConnPool(options)}
'''
# Preserve both Naive handlers and the panel's forwarded-address security.
# The upstream init hook is also used by the panel copy of Naive.
p=core/'protocol/naive/quic/inbound_init.go'
replace(p,'"net/http"','"net/http"\n "os"')
replace(p,'err := qtls.ConfigureHTTP3(tlsConfig)','if os.Getenv("MQ_NAIVE_NATIVE")=="1"{return serveMirzaNaive(ctx,logger,listener,handler,tlsConfig,options)}\n err := qtls.ConfigureHTTP3(tlsConfig)')
new(core/'protocol/naive/quic/native_linux.go',(panel/'ci/native-naive.go.src').read_text())
# Keep the existing HTTP/3 fallback / retry policy. This interface is only
# the existing RoundTripper lifecycle and cached-request operation, not a
# quic-go connection or packet emulation API.
p=core/'common/httpclient/http3_transport.go'
replace(p,'"net/http"','"net/http"\n "os"')
replace(p,'type http3Transport struct {','''type h3RoundTripper interface {
 RoundTrip(*http.Request)(*http.Response,error)
 RoundTripOpt(*http.Request,http3.RoundTripOpt)(*http.Response,error)
 CloseIdleConnections()
 Close()error
}
type http3Transport struct {''')
replace(p,'h3Transport *http3.Transport','h3Transport h3RoundTripper')
replace(p,'h3Transport   *http3.Transport','h3Transport   h3RoundTripper')
replace(p,') *http3.Transport {\n\tvar handshakeTimeout',') h3RoundTripper {\n if os.Getenv("MQ_HTTP3_NATIVE")=="1"{return newNativeHTTP3Transport(rawDialer,baseTLSConfig,options)}\n var handshakeTimeout')
replace(p,'func roundTripHTTP3(transport *http3.Transport,','func roundTripHTTP3(transport h3RoundTripper,')
new(core/'common/httpclient/native_http3_linux.go',(panel/'ci/native-httpclient.go.src').read_text())
new(core/'common/httpclient/native_http3_test.go',(panel/'ci/native-httpclient-test.go.src').read_text())
for p,s in files.items():p.parent.mkdir(parents=True,exist_ok=True);p.write_text(s)
sp.check_call(['gofmt','-w',*map(str,files)])
print('MIRZA_NAIVE_HTTP3_NATIVE_CANDIDATE=APPLIED',flush=True)
