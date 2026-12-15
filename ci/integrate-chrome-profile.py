#!/usr/bin/env python3
"""Client-only Chrome transport parameters, CID routing and Initial sizes.
The Hysteria2 option remains disabled until Initial frame layout also matches.
"""
from pathlib import Path
import subprocess as sp
import sys
root=Path(sys.argv[1]).resolve(); T=root/'modules/mirzaquic-purego/transport'; ci=Path(__file__).resolve().parent
F={}
def get(p):return F[p] if p in F else p.read_text()
def replace(p,a,b,n=1):
    s=get(p);assert s.count(a)==n,(str(p),a,s.count(a),n);F[p]=s.replace(a,b)
# Preserve upstream attribution. No quic-go runtime import.
p=T/'chrome_profile_linux.go';assert not p.exists(),p
license=(ci/'chrome-parrot-LICENSE').read_text()
# Keep the Go build directive first, then append the source license after package.
s=(ci/'chrome-profile.go.src').read_text()
a='package transport\n';assert s.count(a)==1
F[p]=s.replace(a,a+'\n/*\n'+license+'\n*/\n')
p=T/'chrome_profile_test.go';assert not p.exists(),p
F[p]=(ci/'chrome-profile-test.go.src').read_text()
# The explicit client flag follows the existing settings, not a second owner.
p=T/'establish_linux.go'
replace(p,'type EstablishSettings struct {','type EstablishSettings struct {\n ChromeParrot bool // candidate client-only profile; not enabled by protocol configuration yet')
replace(p,'func (c EstablishSettings) validate(server bool) error {','''func (c EstablishSettings) validate(server bool) error {
 if server&&c.ChromeParrot{return wire.ErrInvalid}''')
replace(p,'\tcc := h.cfg.Congestion',''' if h.cfg.ChromeParrot {shuffleChromeParameters(h.params)}
\tcc := h.cfg.Congestion''')
replace(p,'\td, err := handshake.NewDriver(h.cfg.TLS, h.server, h.params, ids, h.cfg.CryptoWindow, s.EmitCrypto)',''' var d *handshake.Driver
 if h.cfg.ChromeParrot {
  d,err=handshake.NewChromeDriver(h.cfg.TLS,h.params,ids,h.cfg.CryptoWindow,s.EmitCrypto)
 }else{
  d,err=handshake.NewDriver(h.cfg.TLS,h.server,h.params,ids,h.cfg.CryptoWindow,s.EmitCrypto)
 }''')
# Standalone establishment and shared client dialing use identical profile rules.
replace(p,'\tserver := !peer.IsValid()\n\tif err = c.validate(server); err != nil {','''\tserver := !peer.IsValid()
 if c.ChromeParrot {
  c,err=c.withChromeProfile(peer);if err!=nil{return nil,info,err}
 }
\tif err = c.validate(server); err != nil {''')
replace(p,'''\t\tlocal, e := randomCID()
\t\tif e != nil {
\t\t\treturn nil, info, e
\t\t}
\t\toriginal, e := randomCID()
\t\tif e != nil {
\t\t\treturn nil, info, e
\t\t}''','''  var local,original []byte
  if c.ChromeParrot {
   local,original,e=chromeClientIDs()
  }else{
   local,e=randomCID()
   if e==nil{original,e=randomCID()}
  }
  if e!=nil{return nil,info,e}''')
p=T/'client_linux.go'
replace(p,'type ClientSettings struct {','type ClientSettings struct {\n ChromeParrot bool // zero-length client CID; exactly one connection per socket')
replace(p,'\tl, _, e := newSharedLoop(socket, 12, c.GSO, c.GRO, c.PMTU, now)',''' cidLen:=12
 if c.ChromeParrot {
  if c.MaxConnections!=1{return nil,recovery.ErrState}
  cidLen=0
 }
 l,_,e:=newSharedLoop(socket,cidLen,c.GSO,c.GRO,c.PMTU,now)''')
replace(p,'''\tif e := cfg.validate(false); e != nil {
\t\treturn nil, e
\t}
\tlocal, e := randomCID()
\tif e != nil {
\t\treturn nil, e
\t}
\toriginal, e := randomCID()
\tif e != nil {
\t\treturn nil, e
\t}''',''' var e error
 if cfg.ChromeParrot {
  cfg,e=cfg.withChromeProfile(peer);if e!=nil{return nil,e}
 }
 if e:=cfg.validate(false);e!=nil{return nil,e}
 var local,original []byte
 if cfg.ChromeParrot {
  local,original,e=chromeClientIDs()
 }else{
  local,e=randomCID();if e==nil{original,e=randomCID()}
 }
 if e!=nil{return nil,e}''')
replace(p,'\tif sh == nil || sh.client == nil || (cfg.MTU > basePayload && !sh.client.PMTU) {','\tif sh == nil || sh.client == nil || sh.client.ChromeParrot!=cfg.ChromeParrot || (cfg.MTU > basePayload && !sh.client.PMTU) {')
# Zero is only admitted by the private client factory, never by the generic
# shared owner or server. Existing source-peer and AEAD checks are unchanged.
p=T/'shared_socket_linux.go'
replace(p,'// All active short-header CIDs on this socket have the same nonzero length.','// All active short-header CIDs on this socket have the same length.\n// Zero is restricted to the single-connection Chrome client factory.')
replace(p,'if n < 1 || n > len(key) || len(b) < 1 || b[0]&0x40 == 0 {','if n < 0 || n > len(key) || len(b) < 1 || b[0]&0x40 == 0 {')
replace(p,'func NewSharedLoop(socket *net.UDPConn, cidLen int, gso, gro, pmtu bool, now func() time.Duration) (*Loop, *netbatch.Batch, error) {\n\tif socket == nil || socket.RemoteAddr() != nil {','''func NewSharedLoop(socket *net.UDPConn, cidLen int, gso, gro, pmtu bool, now func() time.Duration) (*Loop, *netbatch.Batch, error) {
 if socket==nil||socket.RemoteAddr()!=nil||cidLen<1{''')
replace(p,'if socket == nil || now == nil || cidLen < 1 || cidLen > 20 {','if socket == nil || now == nil || cidLen < 0 || cidLen > 20 {')
for p,s in F.items():p.write_text(s)
sp.check_call(['gofmt','-w',*map(str,F)])
print('MIRZA_CHROME_TRANSPORT_PROFILE=APPLIED',len(F),flush=True)
