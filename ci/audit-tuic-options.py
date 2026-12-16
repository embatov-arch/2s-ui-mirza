#!/usr/bin/env python3
"""Wire supported TUIC QUIC settings into the existing Mirza owner.
Executed after the pinned overlays, before building the real panel.
Preserve default transport policies, user/session handling and TLS verification.
"""
from pathlib import Path
import re, subprocess, sys
root=Path(sys.argv[1]).resolve(); panel=Path.cwd().resolve()
proto=root/'sing-box/protocol/tuic'
transport=root/'modules/mirzaquic-purego/transport'
F={}
def get(p): return F[p] if p in F else p.read_text()
def replace(p,a,b):
 s=get(p); assert s.count(a)==1,(str(p),a,s.count(a)); F[p]=s.replace(a,b,1)
def regex(p,a,b):
 s,n=re.subn(a,b,get(p),flags=re.M); assert n==1,(str(p),a,n); F[p]=s
def imp(p,path):
 if '"'+path+'"' not in get(p): replace(p,'import (\n','import (\n "'+path+'"\n')
# Disable active discovery in the actual native sender, independently of
# the configured Initial size and maximum UDP payload.
p=transport/'establish_linux.go'
replace(p,'type EstablishSettings struct {','type EstablishSettings struct {\n DisablePathMTUDiscovery bool')
replace(p,'s.pmtu.enabled = h.cfg.MTU > basePayload','s.pmtu.enabled = !h.cfg.DisablePathMTUDiscovery && h.cfg.MTU > basePayload')
# Typed options are passed through to the native client, replacing the old
# blanket rejection of every nondefault QUIC transport setting.
p=proto/'mirza_outbound.go'
a=get(p).index('// Do not silently discard configured QUIC overrides.')
b=get(p).index('cc := mq.BBRAlgorithm',a)
F[p]=get(p)[:a]+'''if e = validateMirzaQUICOptions(options.QUICOptions); e != nil {return nil,e}
 '''+get(p)[b:]
regex(p,r'(?m)^(\s*client := newMirzaClient\([^\n]+\))$',r'\1\n client.quicOptions=options.QUICOptions')
# The original TLS, zero-RTT and UDP-relay guards stay intact. They protect
# capabilities not implemented by this patch; no fake compatibility.
p=proto/'mirza_session.go'
imp(p,'github.com/sagernet/sing-box/option')
replace(p,'type mirzaClient struct {','type mirzaClient struct {\n quicOptions option.QUICOptions')
# The helper updates the actual advertised QUIC transport parameters, not a
# local UI shadow or a second window/queue. Keep the existing default values.
regex(p,r'(?m)^([ \t]*conn, e := mq\.DialConnected\()',r' if e=applyMirzaQUICOptions(&cfg,c.quicOptions);e!=nil{return nil,e}\n\1')
# Inbound service in the real panel and standalone sing-box both use the same
# native generic service; forward the options in both call sites.
p=proto/'mirza_native_server.go'
imp(p,'github.com/sagernet/sing-box/option')
replace(p,'type MirzaNativeService[U comparable] struct {','type MirzaNativeService[U comparable] struct {\n quicOptions option.QUICOptions')
regex(p,r'(func NewMirzaNativeService\[U comparable\]\([^{}]+?early bool)(\) \(\*MirzaNativeService\[U\], error\)\s*\{)',r'\1, q option.QUICOptions\2\n if e:=validateMirzaQUICOptions(q);e!=nil{return nil,e}')
replace(p,'&MirzaNativeService[U]{','&MirzaNativeService[U]{quicOptions:q,')
regex(p,r'(?m)^([ \t]*origin := time\.Now\(\))',r' if e=applyMirzaQUICOptions(&cfg,s.quicOptions);e!=nil{return e}\n\1')
# Both call sites use the same exact argument tail after integrate-j3.py.
for p in (proto/'inbound.go',panel/'core/protocol/tuic/inbound.go'):
 regex(p,r'(NewMirzaNativeService\[(?:int|string)\]\([^;]+?options\.ZeroRTTHandshake)\)',r'\1, options.QUICOptions)')
# Reuse existing native controls introduced by integrate-cloudflared-wire.py.
p=proto/'mirza_quic_options_linux.go'; assert not p.exists(),p
F[p]='''//go:build with_mirzaquic_purego && linux && (amd64 || arm64)

package tuic

import (
 "fmt"
 "time"
 "github.com/sagernet/sing-box/option"
 "mirzaquic/purego/handshake"
 "mirzaquic/purego/transport"
)

func validateMirzaQUICOptions(o option.QUICOptions) error {
 if time.Duration(o.IdleTimeout)<0 || time.Duration(o.KeepAlivePeriod)<0 || o.MaxConcurrentStreams<0 || uint64(o.MaxConcurrentStreams)>1<<60 {return fmt.Errorf("mirzaquic: invalid QUIC duration or stream limit")}
 mtu:=1452
 if o.InitialPacketSize!=0 && (o.InitialPacketSize<1200 || o.InitialPacketSize>mtu){return fmt.Errorf("mirzaquic: initial_packet_size must be between 1200 and %d",mtu)}
 // The QUIC variable-length integer limit is a wire requirement.
 if o.StreamReceiveWindow.Value()>1<<62-1 || o.ConnectionReceiveWindow.Value()>1<<62-1{return fmt.Errorf("mirzaquic: invalid receive window")}
 return nil
}

func applyMirzaQUICOptions(cfg *transport.EstablishSettings,o option.QUICOptions) error {
 if e:=validateMirzaQUICOptions(o);e!=nil{return e}
 cfg.KeepAlive=time.Duration(o.KeepAlivePeriod)
 cfg.InitialPacketSize=o.InitialPacketSize
 set:=func(id,v uint64)error{
  param,e:=handshake.UintParameter(id,v);if e!=nil{return e}
  for i:=range cfg.Parameters{if cfg.Parameters[i].ID==id{cfg.Parameters[i]=param;return nil}}
  cfg.Parameters=append(cfg.Parameters,param);return nil
 }
 if o.DisablePathMTUDiscovery{
  cfg.DisablePathMTUDiscovery=true
  fixed:=max(1200,o.InitialPacketSize)
  cfg.MTU=fixed;cfg.Congestion.Payload=uint64(fixed)
  if e:=set(handshake.MaxUDPPayloadSize,uint64(fixed));e!=nil{return e}
 }
 if d:=time.Duration(o.IdleTimeout);d>0{if e:=set(handshake.MaxIdleTimeout,uint64(max(time.Millisecond,d)/time.Millisecond));e!=nil{return e}}
 if n:=o.StreamReceiveWindow.Value();n>0{
  if e:=set(handshake.InitialMaxStreamDataBidiLocal,n);e!=nil{return e}
  if e:=set(handshake.InitialMaxStreamDataBidiRemote,n);e!=nil{return e}
 }
 if n:=o.ConnectionReceiveWindow.Value();n>0{if e:=set(handshake.InitialMaxData,n);e!=nil{return e}}
 if n:=o.MaxConcurrentStreams;n>0{if e:=set(handshake.InitialMaxStreamsBidi,uint64(n));e!=nil{return e}}
 return nil
}
'''
p=proto/'mirza_quic_options_test.go'; assert not p.exists(),p
F[p]='''//go:build with_mirzaquic_purego && linux && (amd64 || arm64)

package tuic

import (
 "encoding/json"
 "testing"
 "time"
 "github.com/sagernet/sing-box/option"
 "mirzaquic/purego/handshake"
 "mirzaquic/purego/transport"
)
func TestMirzaTUICQUICOptions(t *testing.T){
 var o option.QUICOptions
 if e:=json.Unmarshal([]byte(`{"idle_timeout":"7s","keep_alive_period":"300ms","initial_packet_size":1280,"disable_path_mtu_discovery":true,"max_concurrent_streams":19,"stream_receive_window":2097152,"connection_receive_window":8388608}`),&o);e!=nil{t.Fatal(e)}
 cfg:=transport.EstablishSettings{MTU:1452}
 original,e:=handshake.UintParameter(handshake.MaxIdleTimeout,60000);if e!=nil{t.Fatal(e)}
 cfg.Parameters=append(cfg.Parameters,original)
 if e=applyMirzaQUICOptions(&cfg,o);e!=nil{t.Fatal(e)}
 if cfg.KeepAlive!=300*time.Millisecond||cfg.InitialPacketSize!=1280||cfg.MTU!=1280||cfg.Congestion.Payload!=1280||!cfg.DisablePathMTUDiscovery{t.Fatal("native transport setting lost",cfg.KeepAlive,cfg.InitialPacketSize,cfg.MTU)}
 for id,want:=range map[uint64]uint64{handshake.MaxIdleTimeout:7000,handshake.InitialMaxStreamsBidi:19,handshake.MaxUDPPayloadSize:1280,handshake.InitialMaxStreamDataBidiLocal:2097152,handshake.InitialMaxStreamDataBidiRemote:2097152,handshake.InitialMaxData:8388608}{
  got,e:=cfg.Parameters.Numeric(id);if e!=nil||got!=want{t.Fatal(id,got,want,e)}
  n:=0;for _,p:=range cfg.Parameters{if p.ID==id{n++}};if n!=1{t.Fatal("duplicate parameter",id,n)}
 }
 for _,size:=range []int{-1,1199,1453}{o.InitialPacketSize=size;if e=validateMirzaQUICOptions(o);e==nil{t.Fatal("invalid packet size accepted",size)}}
 o.InitialPacketSize=0
 cfg=transport.EstablishSettings{MTU:1452}
 if e=applyMirzaQUICOptions(&cfg,o);e!=nil||cfg.MTU!=1200||!cfg.DisablePathMTUDiscovery{t.Fatal("default fixed path",cfg.MTU,e)}
 o.InitialPacketSize=1300;o.DisablePathMTUDiscovery=false
 cfg=transport.EstablishSettings{MTU:1452}
 if e=applyMirzaQUICOptions(&cfg,o);e!=nil||cfg.MTU!=1452||cfg.InitialPacketSize!=1300||cfg.DisablePathMTUDiscovery{t.Fatal("dynamic path",cfg.MTU,e)}
}
'''
# Validate all edit anchors before writing a generated source file.
for p,s in F.items():p.write_text(s)
subprocess.run(['gofmt','-w',*map(str,F)],check=True)
print('MIRZA_TUIC_NATIVE_OPTIONS=WIRED',flush=True)
