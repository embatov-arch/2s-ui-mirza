#!/usr/bin/env python3
from pathlib import Path
import subprocess as sp
import re
import sys

root = Path(sys.argv[1]).resolve()
core = root / "sing-box"
cf = root / "trace-deps/sing-cloudflared/internal/transport"

changed = []

def write(p, s):
    p.write_text(s)
    changed.append(p)
    print("UPDATED", p)

def cut(s, a, b, value=""):
    start = s.index(a)
    end = s.index(b, start)
    return s[:start] + value + s[end:]

def replace(s, a, b):
    assert s.count(a) == 1, (a, s.count(a))
    return s.replace(a, b, 1)

def drop(s, path):
    return re.sub(
        r'^[ \t]*(?:\w+[ \t]+)?"'
        + re.escape(path)
        + r'"[ \t]*\n',
        "",
        s,
        flags=re.M
    )

def imp(s, line):
    if line not in s:
        s = replace(
            s,
            "import (\n",
            "import (\n" + line + "\n"
        )
    return s

# Cloudflared: delete legacy constructor, wrapper and socket adapter.
p = cf / "connection_quic.go"
s = p.read_text()

s = cut(
    s,
    "var DialQUIC",
    "func QuicInitialPacketSize("
)

s = cut(
    s,
    "type closeableQUICConn struct",
    "func NewQUICConnection("
)

s = cut(
    s,
    "func createPacketConnForConnIndex(",
    "func (q *QUICConnection) Serve("
)

# Reuse native application settings directly.
s = cut(
    s,
    "quicConfig := &quic.Config{",
    "\n\tvar conn quicConn",
    '''quicConfig := mq.ApplicationOptions{
 TLS:tlsConfig,
 ALPN:tlsConfig.NextProtos,
 Algorithm:congestion.BBRAlgorithm,
 Timeout:quicHandshakeIdleTimeout,
 Idle:quicMaxIdleTimeout,
 KeepAlive:quicKeepAlivePeriod,
 IncomingBidi:1<<60,
 IncomingUni:1<<60,
 Datagram:true,
 InitialPacketSize:int(QuicInitialPacketSize(edgeAddr.IPVersion)),
}
'''
)

s,n = re.subn(
    r'if nativeDialQUIC == nil \{\s*'
    r'cancel\(\)\s*'
    r'return nil, E.New\("native Cloudflared transport not built"\)\s*'
    r'\}',
    "",
    s
)
assert n == 1, n

s = replace(
    s,
    "nativeDialQUIC(ctx, raw, tlsConfig, quicConfig)",
    "dialMirzaCloudflared(ctx, raw, quicConfig)"
)

s = s.replace("quic.StreamErrorCode", "uint64")
s = s.replace("quic.ApplicationErrorCode", "uint64")

s = drop(s, "github.com/sagernet/quic-go")
s = drop(s, "github.com/sagernet/sing/common/bufio")

if not re.search(r"\btls\.", s):
    s = drop(s, "crypto/tls")

s = imp(s, 'mq "mirzaquic/purego/transport"')
s = imp(s, '"mirzaquic/purego/congestion"')

assert not re.search(r"\bquic\.[A-Z]\w*", s)

write(p, s)

# Native Cloudflared: no conversion from quic-go.Config.
p = cf / "mirza_native_linux.go"
s = p.read_text()

s = cut(
    s,
    "func init()",
    "type mirzaCloudflaredConn"
)

s = cut(
    s,
    "func dialMirzaCloudflared(",
    "\n\tif e != nil {",
    '''func dialMirzaCloudflared(
 ctx context.Context,
 raw net.Conn,
 qc mq.ApplicationOptions,
)(quicConn,error) {
 cfg,e:=mq.NewApplicationSettings(qc)
'''
)

s = s.replace(
    "qc.HandshakeIdleTimeout",
    "qc.Timeout"
)

s = s.replace("quic.StreamErrorCode", "uint64")
s = s.replace("quic.ApplicationErrorCode", "uint64")

s = drop(s, "github.com/sagernet/quic-go")
s = drop(s, "crypto/tls")
s = drop(s, "mirzaquic/purego/congestion")

assert not re.search(r"\bquic\.[A-Z]\w*", s)

write(p, s)

# Recognize errors from the actual Mirza transport.
p = cf / "protocol_selector.go"
s = p.read_text()

a = s.index("func IsQUICBroken(")

s = s[:a] + '''func IsQUICBroken(err error)bool {
 return errors.Is(err,mq.ErrIdle) ||
        errors.Is(err,syscall.EPERM)
}
'''

s = drop(s, "github.com/sagernet/quic-go")
s = drop(s, "strings")
s = imp(s, '"syscall"')
s = imp(s, 'mq "mirzaquic/purego/transport"')

write(p, s)

# CLI HTTP/3 uses the same native transport and connection pool.
p = core / "common/httpclient/native_http3_linux.go"
s = p.read_text()

assert "func NewNativeHTTP3ClientTransport(" not in s

s += '''
func NewNativeHTTP3ClientTransport(d N.Dialer) http.RoundTripper {
 return newNativeHTTP3Transport(d,nil,option.QUICOptions{})
}
'''

write(p, s)

p = core / "cmd/sing-box/cmd_tools_fetch_http3.go"

write(p, '''//go:build with_quic

package main

import (
 "net/http"
 box "github.com/sagernet/sing-box"
 "github.com/sagernet/sing-box/common/httpclient"
)

func initializeHTTP3Client(instance *box.Box) error {
 dialer,err:=createDialer(instance,commandToolsFlagOutbound)
 if err!=nil{return err}

 http3Client=&http.Client{
  Transport:httpclient.NewNativeHTTP3ClientTransport(dialer),
 }

 return nil
}
''')

# Verify all production Cloudflared source, not only
# the three files found in the previous dependency report.
for p in cf.parent.parent.rglob("*.go"):
    if p.name.endswith("_test.go"):
        continue

    s = p.read_text()

    assert '"github.com/sagernet/quic-go"' not in s, p
    assert '"github.com/sagernet/quic-go/' not in s, p
    assert '"github.com/quic-go/quic-go' not in s, p
    assert '"github.com/sagernet/sing-quic' not in s, p

sp.check_call([
    "gofmt", "-w",
    *map(str, changed)
])

print("MIRZA_CLOUDFLARED_LEGACY_IMPORTS=ABSENT")
print("MIRZA_CLI_HTTP3_NATIVE=PASS")
