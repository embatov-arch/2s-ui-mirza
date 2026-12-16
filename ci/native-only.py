#!/usr/bin/env python3
from pathlib import Path
import subprocess as sp
import shutil
import json
import re
import sys

panel = Path.cwd().resolve()
root = Path(sys.argv[1]).resolve()
core = root / "sing-box"
sq = root / "trace-deps/sing-quic"
changed = set()

def write(p, s):
    p.write_text(s)
    changed.add(p)
    print("NATIVE_ONLY", p, flush=True)

def replace(s, a, b):
    assert s.count(a) == 1, (a, s.count(a))
    return s.replace(a, b, 1)

def cut(s, a, b, value=""):
    start = s.index(a)
    end = s.index(b, start)
    return s[:start] + value + s[end:]

def drop(s, *paths):
    for path in paths:
        s = re.sub(
            r'^[ \t]*(?:\w+[ \t]+)?"'
            + re.escape(path)
            + r'"[ \t]*\n',
            "",
            s,
            flags=re.M
        )
    return s

def remove(p):
    assert p.exists(), p
    if p.is_dir():
        shutil.rmtree(p)
    else:
        p.unlink()
    print("REMOVED_LEGACY", p, flush=True)

Q = "github.com/sagernet/quic-go"
S = "github.com/sagernet/sing-quic"

# V2Ray: remove the old client, server and stream wrapper.
v = core / "transport/v2rayquic"

write(v / "client.go", '''//go:build with_quic

package v2rayquic

import (
 "context"
 "github.com/sagernet/sing-box/adapter"
 "github.com/sagernet/sing-box/common/tls"
 "github.com/sagernet/sing-box/option"
 M "github.com/sagernet/sing/common/metadata"
 N "github.com/sagernet/sing/common/network"
)

func NewClient(ctx context.Context, dialer N.Dialer, serverAddr M.Socksaddr, options option.V2RayQUICOptions, tlsConfig tls.Config) (adapter.V2RayClientTransport,error) {
 return newNativeClient(ctx,dialer,serverAddr,tlsConfig)
}
''')

write(v / "server.go", '''//go:build with_quic

package v2rayquic

import (
 "context"
 "github.com/sagernet/sing-box/adapter"
 "github.com/sagernet/sing-box/common/tls"
 "github.com/sagernet/sing-box/option"
 "github.com/sagernet/sing/common/logger"
)

func NewServer(ctx context.Context, logger logger.ContextLogger, options option.V2RayQUICOptions, tlsConfig tls.ServerConfig, handler adapter.V2RayServerTransportHandler) (adapter.V2RayServerTransport,error) {
 return newNativeServer(ctx,logger,tlsConfig,handler)
}
''')

remove(v / "stream.go")

# Naive: only Mirza owns QUIC and congestion control.
write(core / "protocol/naive/quic/inbound_init.go", '''package quic

import "github.com/sagernet/sing-box/protocol/naive"

func init() {
 naive.ConfigureHTTP3ListenerFunc = serveMirzaNaive
 naive.WrapError = func(err error) error { return err }
}
''')

# NetworkQuality: no alternate HTTP/3 measurement engine.
write(core / "common/networkquality/http3.go", '''//go:build with_quic

package networkquality

import (
 N "github.com/sagernet/sing/common/network"
)

var nativeMeasurementFactory func(N.Dialer)(MeasurementClientFactory,error)

func NewHTTP3MeasurementClientFactory(dialer N.Dialer)(MeasurementClientFactory,error) {
 return newNativeMeasurementFactory(dialer)
}
''')

# MASQUE and HTTP CONNECT: native transport only.
h = core / "transport/http"

write(h / "client_h3.go", '''//go:build with_quic

package http

import "sync/atomic"

var mirzaTunnelClient func(ClientOptions,string,*atomic.Bool)(http3Client,error)

func init() {
 NewHTTP3Client = newMirzaTunnelClient
}
''')

write(h / "server_h3.go", '''//go:build with_quic

package http

import (
 "context"
 "io"
 "net/http"
 "github.com/sagernet/sing-box/common/listener"
 "github.com/sagernet/sing-box/common/tls"
 "github.com/sagernet/sing-box/option"
 "github.com/sagernet/sing/common/logger"
)

var mirzaTunnelListener func(context.Context,logger.Logger,*listener.Listener,http.Handler,tls.ServerConfig,option.QUICOptions)(io.Closer,error)

var mirzaTunnelStream func(http.ResponseWriter)(DatagramStream,bool)

func init() {
 ConfigureHTTP3ListenerFunc = serveMirzaTunnels
 HTTP3StreamFunc = func(ctx context.Context,w http.ResponseWriter)(DatagramStream,bool) {
  return mirzaTunnelForWriter(w)
 }
}
''')

# DNS: preserve resolver, TLS, routing and address construction.
# Delete the alternate QUIC connections and retry implementations.
d = core / "dns/transport/quic"

p = d / "quic.go"
s = p.read_text()

s,n = re.subn(
    r'^[ \t]*connection[ \t]+\*transport\.ConnPool\[\*quic\.Conn\]\n',
    "",
    s,
    flags=re.M
)
assert n == 1, n

a = s.index('if os.Getenv("MQ_DNS_NATIVE")')
s = s[:a] + '''t.native = newNativeDNS(ctx,transportDialer,serverAddr,tlsConfig,"doq")
 return t,nil
}

func (t *Transport) Start(stage adapter.StartStage,scope *adapter.Scope) error {
 if stage != adapter.StartStateStart {return nil}
 scope.Add(t.native.pool.Close)
 return dialer.InitializeDetour(t.dialer)
}

func (t *Transport) Reset() {
 t.native.pool.Reset()
}

func (t *Transport) Exchange(ctx context.Context,message *mDNS.Msg)(*mDNS.Msg,error) {
 return t.native.exchange(ctx,message,nil,nil)
}

func (t *Transport) ExchangeAsync(ctx context.Context,message *mDNS.Msg,callback func(*mDNS.Msg,error)) {
 go func(){callback(t.Exchange(ctx,message))}()
}
'''

s = drop(
    s,Q,S,"errors","os","time",
    "github.com/sagernet/sing-box/dns/transport"
)
write(p,s)

p = d / "http3.go"
s = p.read_text()

s,n = re.subn(
    r'^[ \t]*(?:transportAccess[ \t]+sync\.Mutex|transport[ \t]+\*http3\.Transport)\n',
    "",
    s,
    flags=re.M
)
assert n == 2, n

s = s.replace('http3.NextProtoH3','"h3"')

a = s.index('if os.Getenv("MQ_DNS_NATIVE")')
s = s[:a] + '''t.native = newNativeDNS(ctx,transportDialer,serverAddr,tlsConfig,"h3")
 return t,nil
}

func (t *HTTP3Transport) Start(stage adapter.StartStage,scope *adapter.Scope) error {
 if stage != adapter.StartStateStart {return nil}
 scope.Add(t.native.pool.Close)
 return dialer.InitializeDetour(t.dialer)
}

func (t *HTTP3Transport) Reset() {
 t.native.pool.Reset()
}

func (t *HTTP3Transport) Exchange(ctx context.Context,message *mDNS.Msg)(*mDNS.Msg,error) {
 return t.native.exchange(ctx,message,t.destination,t.headers)
}

func (t *HTTP3Transport) ExchangeAsync(ctx context.Context,message *mDNS.Msg,callback func(*mDNS.Msg,error)) {
 go func(){callback(t.Exchange(ctx,message))}()
}
'''

s = drop(
    s,Q,Q+"/http3",S,
    "bytes","io","sync","os",
    "github.com/sagernet/sing/common/buf",
    "github.com/sagernet/sing-box/dns/transport"
)
write(p,s)

# Shared HTTP/3 client: use native options/errors instead
# of importing the old implementation for three API types.
hc = core / "common/httpclient"

p = hc / "http3_transport.go"
s = p.read_text()

a = s.index('func newHTTP3RoundTripper(')
b = s.index('func newHTTP3Transport(',a)

s = s[:a] + '''func newHTTP3RoundTripper(
 rawDialer N.Dialer,
 baseTLSConfig tls.Config,
 options option.QUICOptions,
) h3RoundTripper {
 return newNativeHTTP3Transport(rawDialer,baseTLSConfig,options)
}

''' + s[b:]

s = s.replace(
    "http3.RoundTripOpt",
    "h3RoundTripOpt"
).replace(
    "http3.ErrNoCachedConn",
    "errH3NoCachedConn"
).replace(
    "http3.ErrNoMoreStreams",
    "errH3NoMoreStreams"
)

s = replace(
    s,
    "type h3RoundTripper interface {",
    '''type h3RoundTripOpt struct {
 OnlyCachedConn bool
}

var errH3NoCachedConn = errors.New("HTTP/3: no cached connection")
var errH3NoMoreStreams = errors.New("HTTP/3: no more streams")

type h3RoundTripper interface {'''
)

s = drop(
    s,Q+"/http3",S,
    "crypto/tls","os",
    "github.com/sagernet/sing/common/metadata"
)

# Remove the old QUIC config factory if no production caller remains.
users = []

for base in (core,panel/"core"):
    for f in base.rglob("*.go"):
        if f == p or f.name.endswith("_test.go"):
            continue
        if re.search(r"\bNewQUICConfig\s*\(",f.read_text()):
            users.append(str(f))

if not users:
    a = s.index("func NewQUICConfig(")
    s = s[:a]
    s = drop(s,Q)
    print("REMOVED_LEGACY_QUIC_CONFIG")
else:
    print("QUIC_CONFIG_REMAINING_USERS",users)

write(p,s)

p = hc / "native_http3_linux.go"
s = p.read_text()
s = s.replace(
    "oldh3.RoundTripOpt","h3RoundTripOpt"
).replace(
    "oldh3.ErrNoCachedConn","errH3NoCachedConn"
).replace(
    "oldh3.ErrNoMoreStreams","errH3NoMoreStreams"
)
s = drop(s,Q+"/http3")
write(p,s)

# Hysteria2: forbid selecting the old client or server.
p = core / "protocol/hysteria2/mirza_native_linux.go"
s = p.read_text()

s = cut(
    s,
    "func NewMirzaService[",
    "func checkNativeOptions(",
    '''func NewMirzaService[U comparable](o hy2.ServiceOptions)(MirzaService[U],error) {
 return NewNativeService[U](o)
}

func NewMirzaClient(o hy2.ClientOptions)(MirzaClient,error) {
 return NewNativeClient(o)
}

'''
)

if not re.search(r"\bos\.",s):
    s = drop(s,"os")

write(p,s)

# Preserve only Hysteria2 application option types and
# Realm setup functions from the old client/server files.
def retain_declarations(p, wanted):
    s = p.read_text()

    decls = list(re.finditer(
        r"^(?:type|func|const|var) [^\n]+",
        s,
        re.M
    ))

    parts = []

    for i,m in enumerate(decls):
        header = m.group(0)
        if wanted(header):
            end = decls[i+1].start() if i+1 < len(decls) else len(s)
            parts.append(s[m.start():end].rstrip())

    assert parts,p
    body = "\n\n".join(parts)
    body = body.replace("qtls.QUICOptions","quiccommon.QUICOptions")

    block = re.search(r"^import \(\n(.*?)^\)",s,re.M|re.S)
    assert block,p

    imports = []
    code = re.sub(r"//[^\n]*","",body)

    for line in block.group(1).splitlines():
        m = re.fullmatch(r'\s*(?:(\w+)\s+)?"([^"]+)"\s*',line)
        if not m:
            continue

        alias,path = m.groups()
        name = alias or path.rsplit("/",1)[-1]

        if not alias:
            name = {"quic-go":"quic","sing-quic":"qtls"}.get(name,name)

        if re.search(r"\b"+re.escape(name)+r"\.",code):
            imports.append(line.strip())

    if "quiccommon." in body and not any(
        '"'+S+'/quiccommon"' in line for line in imports
    ):
        imports.append('"'+S+'/quiccommon"')

    write(
        p,
        "package hysteria2\n\nimport (\n"
        + "\n".join(imports)
        + "\n)\n\n"
        + body
        + "\n"
    )

hy = sq / "hysteria2"

retain_declarations(
    hy/"client.go",
    lambda h: h.startswith((
        "const defaultHandshakeTimeout",
        "type ClientOptions ",
        "type RealmPath ",
        "type RealmDialer ",
        "type realmFamilyConn ",
        "func NewRealmDialer(",
        "func (c *RealmDialer) "
    ))
)

retain_declarations(
    hy/"service.go",
    lambda h: h.startswith((
        "type ServiceOptions ",
        "type ServerHandler "
    ))
)

for f in (
    hy/"client_packet.go",
    hy/"service_packet.go",
    hy/"internal/legacyhop",
    hy/"internal/legacycongestion"
):
    remove(f)

# Hysteria2 UDP: native parts path only.
p = hy/"packet.go"
s = p.read_text()

s = cut(
    s,
    "func (c *udpPacketConn) WritePacket(",
    "func (c *udpPacketConn) inputPacket(",
    '''func (c *udpPacketConn) WritePacket(buffer *buf.Buffer,destination M.Socksaddr) error {
 defer buffer.Release()
 if c.ctx.Err()!=nil{return net.ErrClosed}
 if buffer.Len()>protocol.MaxUDPSize {
  return &quic.DatagramTooLargeError{MaxDatagramPayloadSize:protocol.MaxUDPSize}
 }
 if !destination.IsIP() && len(destination.Fqdn)>255{return E.New("fqdn too long")}
 packetId:=uint16(c.packetId.Add(1)%math.MaxUint16)
 return c.writeNativeParts(packetId,destination.String(),buffer.Bytes())
}

func (c *udpPacketConn) WriteTo(p []byte,addr net.Addr)(int,error) {
 if c.ctx.Err()!=nil{return 0,net.ErrClosed}
 if len(p)>protocol.MaxUDPSize {
  return 0,&quic.DatagramTooLargeError{MaxDatagramPayloadSize:protocol.MaxUDPSize}
 }
 destination:=M.SocksaddrFromNet(addr)
 if !destination.IsIP() && len(destination.Fqdn)>255{return 0,E.New("fqdn too long")}
 packetId:=uint16(c.packetId.Add(1)%math.MaxUint16)
 if err:=c.writeNativeParts(packetId,destination.String(),p);err!=nil{return 0,err}
 return len(p),nil
}

'''
)

if not re.search(r"\berrors\.",s):
    s = drop(s,"errors")

write(p,s)

# Cloudflared: delete the alternate constructor.
p = root/"trace-deps/sing-cloudflared/internal/transport/connection_quic.go"
s = p.read_text()

a = s.index('if os.Getenv("MQ_CLOUDFLARED_NATIVE") != "0" {')
b = s.index("\n\treturn &QUICConnection{",a)
part = s[a:b]

assert "\n\t} else {" in part
native = part.split("\n\t} else {",1)[0]
native = native[native.index("\n")+1:]

s = s[:a] + native + "\n" + s[b:]

if not re.search(r"\bos\.",s):
    s = drop(s,"os")

write(p,s)

# Gin: remove its unused embedded QUIC server.
# Keep the entire ordinary HTTP router unchanged.
mod = json.loads(sp.check_output([
    "go","mod","download","-json","github.com/gin-gonic/gin"
],text=True,cwd=panel))

if mod.get("Error") or not mod.get("Dir"):
    raise RuntimeError(f"Gin source download failed: {mod}")

src = Path(mod["Dir"])
print("MIRZA_GIN_SOURCE_READY", src, flush=True)
dst = root/"trace-deps/gin-native"

assert src.is_dir()
assert not dst.exists()

shutil.copytree(src,dst)

for f in [dst,*dst.rglob("*")]:
    f.chmod(f.stat().st_mode | 0o200)

p = dst/"gin.go"
s = p.read_text()

a = s.index("func (engine *Engine) RunQUIC(")
m = re.search(r"^}",s[a:],re.M)
assert m

s = s[:a] + s[a+m.end():]
s = drop(s,"github.com/quic-go/quic-go/http3")
write(p,s)

sp.check_call([
    "go","mod","edit",
    "-droprequire=github.com/quic-go/quic-go"
],cwd=dst)

sp.check_call([
    "go","mod","edit",
    "-replace=github.com/gin-gonic/gin="+str(dst)
],cwd=panel)

sp.check_call([
    "gofmt","-w",
    *map(str,sorted(changed))
])

print("MIRZA_NATIVE_ONLY_SOURCE=APPLIED")
