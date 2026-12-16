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
deps = root / "trace-deps"
sq = deps / "sing-quic"

S = "github.com/sagernet/sing-quic"
Q = "github.com/sagernet/quic-go"
U = "github.com/quic-go/quic-go"
B = "github.com/sagernet/sing-box"

retired = {S,Q,U}
changed = set()

def write(p,s):
    p.write_text(s)
    changed.add(p)
    print("UPDATED",p,flush=True)

def replace(s,a,b,n=1):
    assert s.count(a)==n,(a,s.count(a),n)
    return s.replace(a,b)

def cut(s,a,b,value=""):
    start=s.index(a)
    end=s.index(b,start)
    return s[:start]+value+s[end:]

def drop(s,path):
    return re.sub(
        r'^[ \t]*(?:\w+[ \t]+)?"'
        +re.escape(path)+r'"[ \t]*\n',
        "",s,flags=re.M
    )

def imp(s,line):
    if line not in s:
        s=replace(s,"import (\n","import (\n"+line+"\n")
    return s

# Preserve context-aware ECH configuration retrieval.
# Remove all old QUIC-specific TLS methods.

p=core/"common/tls/ech_quic.go"

write(p,'''//go:build go1.24 && with_quic

package tls

import "context"

func (s *ECHClientConfig) STDConfigForQUIC(ctx context.Context)(*STDConfig,error) {
 config,err:=s.handshakeConfig(ctx)
 if err!=nil{return nil,err}
 return config.STDConfig()
}
''')

p=core/"common/tls/quic_config.go"
assert not p.exists()

write(p,'''package tls

import (
 "context"
 "errors"
)

func STDConfigForQUIC(ctx context.Context,c Config)(*STDConfig,error) {
 if c==nil{return nil,errors.New("missing QUIC TLS configuration")}

 if native,ok:=c.(interface{
  STDConfigForQUIC(context.Context)(*STDConfig,error)
 });ok{
  return native.STDConfigForQUIC(ctx)
 }

 return c.STDConfig()
}
''')

# Use the common TLS preparation boundary in all native clients.

for name,old,new in (
    (
        "common/httpclient/native_http3_linux.go",
        "c.STDConfig()",
        "tls.STDConfigForQUIC(ctx,c)"
    ),
    (
        "dns/transport/quic/native_dns_linux.go",
        "n.tlsConfig.STDConfig()",
        "tls.STDConfigForQUIC(ctx,n.tlsConfig)"
    ),
    (
        "transport/v2rayquic/native_linux.go",
        "c.tlsConfig.STDConfig()",
        "tls.STDConfigForQUIC(ctx,c.tlsConfig)"
    ),
):
    p=core/name
    write(p,replace(p.read_text(),old,new))

p=core/"protocol/hysteria2/mirza_native_linux.go"
s=p.read_text()

s=imp(s,'sbtls "'+B+'/common/tls"')
s=replace(
    s,
    "o.TLSConfig.STDConfig()",
    "sbtls.STDConfigForQUIC(ctx,o.TLSConfig)"
)
write(p,s)

p=core/"transport/http/native_tunnel_linux.go"
s=p.read_text()

s=replace(
    s,
    "func mirzaTunnelSettings(tc tls.Config,",
    "func mirzaTunnelSettings(ctx context.Context,tc tls.Config,"
)
s=replace(
    s,
    "tc.STDConfig()",
    "tls.STDConfigForQUIC(ctx,tc)"
)
s=replace(
    s,
    "mirzaTunnelSettings(c.options.TLSConfig,",
    "mirzaTunnelSettings(ctx,c.options.TLSConfig,"
)
s=replace(
    s,
    "mirzaTunnelSettings(tc, o, true)",
    "mirzaTunnelSettings(ctx,tc,o,true)"
)
write(p,s)

print("MIRZA_TLS_LEGACY_TRANSPORT=REMOVED")

# Transfer the remaining protocol-only packages into sing-box.
# No old congestion controller or transport implementation is copied.

common=core/"common/quiccommon"
hy=core/"common/hysteria2wire"

for src,dst in (
    (sq/"quiccommon",common),
    (sq/"hysteria2",hy),
):
    assert src.is_dir(),src
    assert not dst.exists(),dst

    shutil.copytree(
        src,dst,
        ignore=shutil.ignore_patterns("*_test.go")
    )

    for license in sq.glob("LICENSE*"):
        if license.is_file():
            shutil.copy2(license,dst/license.name)

    print("MOVED_PROTOCOL_PACKAGE",src,dst)

# Keep native-only unit tests.
# Independent old-wire comparison tests remain in the earlier CI phase.

for src,dst in (
    (
        sq/"quiccommon/options_test.go",
        common/"options_test.go"
    ),
    (
        sq/"hysteria2/mirza_native_lifetime_test.go",
        hy/"mirza_native_lifetime_test.go"
    ),
):
    assert src.is_file(),src
    shutil.copy2(src,dst)

# Realm: retain STUN, punch protocol, NAT mapping and native socket.
# Delete the old quic-go socket ownership and packet-info path.

p=hy/"realm/punch_conn.go"
s=p.read_text()

s=cut(
    s,
    "func (c *PunchPacketConn) WriteTo(",
    "func (c *PunchPacketConn) InterceptNative("
)

s=replace(
    s,
    "return c.intercept(b, peer, quic.PacketInfo{}, oob)",
    "return c.intercept(b,peer,oob)"
)

s=replace(s,"info quic.PacketInfo, ","")
s=replace(s,"PacketInfo: info, ","")

s,n=re.subn(
    r"^[ \t]*PacketInfo[ \t]+quic\.PacketInfo[ \t]*\n",
    "",s,flags=re.M
)
assert n==1,n

s,n=re.subn(
    r"^[ \t]*transport[ \t]+\*quic\.Transport[ \t]*\n",
    "",s,flags=re.M
)
assert n==1,n

s,n=re.subn(
    r"if c\.transport != nil \{\s*"
    r"return c\.WritePacket\(b, addr, event\.PacketInfo\)\s*"
    r"\}",
    "",s
)
assert n==1,n

s=drop(s,Q)

if not re.search(r"\bM\.",s):
    s=drop(s,"github.com/sagernet/sing/common/metadata")

assert not re.search(r"\bquic\.",s)
assert "c.transport" not in s

write(p,s)

p=hy/"realm/server.go"
s=p.read_text()

s=cut(
    s,
    "func (s *Server) Start(",
    "func (s *Server) StartNative("
)

s=drop(s,Q)
assert not re.search(r"\bquic\.",s)

write(p,s)

print("MIRZA_REALM_LEGACY_TRANSPORT=REMOVED")

# Retire the duplicate UDP send/fragmentation implementation.
# Native packet admission and payload size remain authoritative.

p=hy/"packet.go"
s=p.read_text()

s=cut(
    s,
    "func fragUDPMessage(",
    "type NativeDatagramSender"
)

s=cut(
    s,
    "func (c *udpPacketConn) writePackets(",
    "func (c *udpPacketConn) Close("
)

s=replace(
    s,
    "&quic.DatagramTooLargeError{MaxDatagramPayloadSize: protocol.MaxUDPSize}",
    "syscall.EMSGSIZE",
    2
)

s=imp(s,'"syscall"')

s=cut(
    s,
    "func (c *udpPacketConn) nativePayloadLimit(",
    "func NewNativeUDPPacketConn(",
    '''func (c *udpPacketConn) nativePayloadLimit()(int,error) {
 if c.nativeMTU==nil {
  return 0,E.New("missing Mirza datagram payload controller")
 }
 return c.nativeMTU()
}

'''
)

s,n=re.subn(
    r"^[ \t]*udpMTU[ \t]+int[ \t]*\n",
    "",s,flags=re.M
)
assert n==1,n

s,n=re.subn(
    r"^[ \t]*udpMTU:[^\n]+\n",
    "",s,flags=re.M
)
assert n==1,n

s=drop(s,Q)

assert "c.udpMTU" not in s
assert not re.search(r"\bquic\.",s)

write(p,s)

# Salamander and Gecko remain protocol codecs.
# They no longer implement an interface from quic-go.

for name in ("gecko.go","salamander.go"):
    p=hy/name
    s=p.read_text()

    s,n=re.subn(
        r"^var _ quic\.PacketCodec = [^\n]+\n",
        "",s,flags=re.M
    )
    assert n==1,(p,n)

    s=drop(s,Q)
    assert not re.search(r"\bquic\.",s)

    write(p,s)

# Move import paths without duplicating protocol logic.

mapping={
    S+"/hysteria2":B+"/common/hysteria2wire",
    S+"/quiccommon":B+"/common/quiccommon",
}

for directory in (core,panel/"core"):

    for p in directory.rglob("*.go"):

        if p.name.endswith("_test.go"):
            if not (
                hy in p.parents or common in p.parents
                or p == core/"protocol/hysteria2/mirza_native_default_test.go"
            ):
                continue

        s=p.read_text()
        old=s

        for source,target in mapping.items():
            s=s.replace('"'+source+'"','"'+target+'"')
            s=s.replace('"'+source+'/','"'+target+'/')

        if s!=old:
            write(p,s)

# Remove the complete old engine source trees.
# Earlier CI steps have already used the reference implementations.

for p in (
    deps/"sing-quic",
    deps/"quic-go",
):
    assert p.is_dir(),p
    shutil.rmtree(p)

    print("REMOVED_OLD_ENGINE",p,flush=True)

# Remove direct module requirements, local replacements and stale sums.
# Do not remove qpack: it is HTTP/3 header compression, not a QUIC engine.

modfiles={
    panel/"go.mod",
    core/"go.mod",
}

modfiles.update(deps.glob("*/go.mod"))
modfiles.update((root/"modules").glob("*/go.mod"))

for modfile in sorted(modfiles):

    if not modfile.is_file():
        continue

    cwd=modfile.parent

    data=json.loads(sp.check_output(
        ["go","mod","edit","-json"],
        cwd=cwd,text=True
    ))

    args=["go","mod","edit"]

    for req in data.get("Require") or []:
        if req["Path"] in retired:
            args.append("-droprequire="+req["Path"])

    for rep in data.get("Replace") or []:
        old=rep["Old"]

        if old["Path"] in retired:
            name=old["Path"]

            if old.get("Version"):
                name+="@"+old["Version"]

            args.append("-dropreplace="+name)

    if len(args)>3:
        sp.check_call(args,cwd=cwd)
        print("REMOVED_MODULE_REQUIREMENTS",modfile)

    sums=cwd/"go.sum"

    if sums.is_file():
        lines=sums.read_text().splitlines(True)

        sums.write_text("".join(
            line for line in lines
            if line.split() and line.split()[0] not in retired
        ))

sp.check_call([
    "gofmt","-w",
    *map(str,sorted(changed))
])

# Reject residual imports in the migrated protocol packages.

pattern=re.compile(
    r'"(?:github\.com/sagernet/(?:quic-go|sing-quic)'
    r'|github\.com/quic-go/quic-go)(?:/[^"]*)?"'
)

for directory in (hy,common):

    for p in directory.rglob("*.go"):
        assert not pattern.search(p.read_text()),p

print("MIRZA_OLD_QUIC_SOURCE_TREES=REMOVED")
print("MIRZA_PROTOCOL_EXTRACTION=PASS")
