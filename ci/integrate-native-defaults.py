#!/usr/bin/env python3
"""Make verified native transports the default in the prepared J3 build.
Keep explicit legacy selection solely for independent interop until the old
protocol packages can be separated; retire the redundant panel close wrapper.
"""
from pathlib import Path
import re, shutil, subprocess as sp, sys
root=Path(sys.argv[1]).resolve()
panel=Path.cwd().resolve()
core=root/'sing-box'
F={}
def get(p): return F[p] if p in F else p.read_text()
def replace(p,a,b):
 s=get(p);assert s.count(a)==1,(str(p),a,s.count(a));F[p]=s.replace(a,b,1)
# All previously implemented native constructor switches. Deliberately do not
# change Hysteria1 outbound, TUIC, core scheduling, TLS, or packetizer internals.
flags={
 'protocol/hysteria2/mirza_native_linux.go':['MQ_HYSTERIA2_SERVER','MQ_HYSTERIA2_CLIENT'],
 'protocol/naive/quic/inbound_init.go':['MQ_NAIVE_NATIVE'],
 'common/httpclient/http3_transport.go':['MQ_HTTP3_NATIVE'],
 'dns/transport/quic/quic.go':['MQ_DNS_NATIVE'],
 'dns/transport/quic/http3.go':['MQ_DNS_NATIVE'],
 'transport/v2rayquic/client.go':['MQ_V2RAY_NATIVE_CLIENT'],
 'transport/v2rayquic/server.go':['MQ_V2RAY_NATIVE_SERVER'],
 'transport/http/client_h3.go':['MQ_HTTP_TUNNEL_NATIVE_CLIENT'],
 'transport/http/server_h3.go':['MQ_HTTP_TUNNEL_NATIVE_SERVER'],
 'common/networkquality/http3.go':['MQ_NETWORKQUALITY_NATIVE'],
}
paths={core/p:v for p,v in flags.items()}
paths[root/'trace-deps/sing-cloudflared/internal/transport/connection_quic.go']=['MQ_CLOUDFLARED_NATIVE']
for p,names in paths.items():
 for name in names:
  old=rf'os\.Getenv\("{name}"\)\s*==\s*"1"'
  s,n=re.subn(old, f'os.Getenv("{name}") != "0"',get(p));assert n==1,(str(p),name,n)
  F[p]=s
  print('MIRZA_NATIVE_DEFAULT=ON',name,str(p.relative_to(root)),flush=True)
# Native services already send authenticated CONNECTION_CLOSE before freeing
# their sockets. The old panel TLS wrapper is no longer needed by production.
# Retain the real close integration test (including both obfuscations).
p=panel/'core/protocol/hysteria2/inbound.go'
replace(p,'gracefulTLS(tlsConfig, salamanderPassword != "" || geckoPassword != "", realmOptions != nil)','tlsConfig')
p=panel/'core/protocol/hysteria2/users.go'
replace(p,'"github.com/shenaba/2s-ui/core/quicgrace"','')
replace(p,'"github.com/sagernet/sing-box/common/tls"','')
s=get(p);a=s.index('// gracefulTLS hands');b=s.index('// KickUser cuts',a)
assert s[a:b].count('func gracefulTLS(')==1
F[p]=s[:a]+s[b:]
# Remove only the obsolete test of the deleted wrapper. The independent real
# connection-close regression remains and is run in this CI step.
oldtest=panel/'core/protocol/hysteria2/users_test.go'
assert 'func TestGracefulTLSLeavesRealmInboundsUnwrapped(' in oldtest.read_text()
assert len(re.findall(r'^func Test\w+\(',oldtest.read_text(),re.M))==1
oldpkg=panel/'core/quicgrace'
assert {p.name for p in oldpkg.iterdir()}=={'quicgrace.go','quicgrace_test.go'}
# Before deletion, verify no other production source still imports quicgrace.
for p in (panel/'core').rglob('*.go'):
 if oldpkg in p.parents or p.name.endswith('_test.go'):continue
 assert '"github.com/shenaba/2s-ui/core/quicgrace"' not in get(p),p
# Direct constructor tests: empty/unset flags must reach native validation,
# not the upstream implementation. These constructors require no sockets.
p=core/'protocol/hysteria2/mirza_native_default_test.go'
assert not p.exists()
F[p]='''//go:build with_mirzaquic_purego && linux && (amd64 || arm64)

package hysteria2

import (
 "os"
 "testing"
 hy2 "github.com/sagernet/sing-quic/hysteria2"
)
func TestMirzaHysteria2DefaultConstructors(t *testing.T){
 for _,name:=range []string{"MQ_HYSTERIA2_CLIENT","MQ_HYSTERIA2_SERVER"}{
  t.Setenv(name,"");if e:=os.Unsetenv(name);e!=nil{t.Fatal(e)}
 }
 if _,e:=NewMirzaClient(hy2.ClientOptions{});e==nil||e.Error()!="native Hysteria2 needs TLS and dialer"{t.Fatal("wrong default client",e)}
 if _,e:=NewMirzaService[int](hy2.ServiceOptions{});e==nil||e.Error()!="native Hysteria2 needs TLS and handler"{t.Fatal("wrong default server",e)}
 t.Log("MIRZA_HY2_DEFAULT_CONSTRUCTORS=PASS")
}
'''
# No kernel modifications. Changes apply only to the assembled CI candidate.
for p,s in F.items():p.write_text(s)
sp.check_call(['gofmt','-w',*map(str,F)])
oldtest.unlink()
shutil.rmtree(oldpkg)
print('MIRZA_QUICGRACE=REMOVED_FROM_PREPARED_BUILD',flush=True)
print('MIRZA_NATIVE_DEFAULTS=APPLIED',sum(map(len,paths.values())),flush=True)
