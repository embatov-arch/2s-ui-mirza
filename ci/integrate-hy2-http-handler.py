#!/usr/bin/env python3
# Reuse the existing HTTP/3 request/response path in native Hysteria2.
from pathlib import Path
import subprocess as sp
import sys
root=Path(sys.argv[1]).resolve()/'sing-box'
H=root/'common/mirzaquic/h3/native_server_linux.go'
P=root/'protocol/hysteria2/mirza_native_linux.go'
h=H.read_text(); s=P.read_text()
def replace(src,a,b,n=1):
 assert src.count(a)==n,(a,src.count(a),n)
 return src.replace(a,b)
# Existing HTTP/3 stream writer and body reader; no separate server or owner.
h=replace(h,'import (\n','import (\n "crypto/tls"\n')
h+='''
// ServeRequestOnStream adapts one already parsed request to the existing
// HTTP/3 writer. It does not own the QUIC connection or its control streams.
func ServeRequestOnStream(stream *mirzaquic.StreamConn, req *http.Request, state tls.ConnectionState, remote string, handler http.Handler) {
 ctx,cancel:=context.WithCancel(req.Context());defer cancel()
 req=req.WithContext(ctx)
 req.TLS=&state
 req.RemoteAddr=remote
 req.Body=&requestBody{BodyReader:BodyReader{R:stream},stream:stream}
 w:=&responseWriter{stream:stream,header:make(http.Header)}
 defer func(){if recover()!=nil{_ = stream.Close();return};w.finish()}()
 handler.ServeHTTP(w,req)
}
'''
s=replace(s,'if o.MasqueradeHandler != nil {\n\t\treturn nil, errors.New("native Hysteria2 candidate: custom masquerade are not supported yet")\n\t}', '')
s=replace(s,'type nativeServerSession[U comparable] struct {','type nativeServerSession[U comparable] struct {\n tlsState tls.ConnectionState')
s=replace(s,'&nativeServerSession[U]{service: s,','&nativeServerSession[U]{tlsState:info.TLS,service: s,')
# Only the parsed HTTP branch is changed. Raw authenticated TCP and UDP are untouched.
a=s.index('func (n *nativeServerSession[U]) handle(');z=s.index('func (n *nativeServerSession[U]) receive(',a)
t=s[a:z]
t=replace(t,'n.authMu.Lock()\n\tdefer n.authMu.Unlock()','n.authMu.Lock()\n locked:=true\n defer func(){if locked{n.authMu.Unlock()}}()\n serveRejected:=func(){n.authMu.Unlock();locked=false;n.serveHTTP(c,req)}')
t=replace(t,'_ = h3.WriteResponse(c, http.StatusNotFound, nil)\n\t\t_ = c.CloseWrite()','n.serveHTTP(c,req)')
t=replace(t,'_ = h3.WriteResponse(c, http.StatusNotFound, nil)\n\t\t\t_ = c.CloseWrite()','serveRejected()',2)
assert 'http.StatusNotFound' not in t
s=s[:a]+t+'''func (n *nativeServerSession[U]) serveHTTP(c *mirzaquic.StreamConn,req *http.Request){
 handler:=n.service.opts.MasqueradeHandler
 if handler==nil{handler=http.NotFoundHandler()}
 // The auth deadline is not a deadline for the configured HTTP handler.
 _ = c.SetDeadline(time.Time{})
 h3.ServeRequestOnStream(c,req,n.tlsState,n.p.RemoteAddr().String(),handler)
}
'''+s[z:]
H.write_text(h);P.write_text(s)
sp.check_call(['gofmt','-w',str(H),str(P)])
print('MIRZA_HY2_HTTP_HANDLER=APPLIED',flush=True)
