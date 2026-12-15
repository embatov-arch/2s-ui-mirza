#!/usr/bin/env python3
"""Native Gecko: preserve upstream wire codec and the existing J3 UDP owner."""
from pathlib import Path
import subprocess as sp
import sys
root=Path(sys.argv[1]).resolve();core=root/'sing-box'
mod=root/'modules/mirzaquic-purego';T=mod/'transport';B=mod/'netbatch'
Q=root/'trace-deps/sing-quic/hysteria2';MQ=core/'common/mirzaquic';HY=core/'protocol/hysteria2'
F={}
def get(p):return F[p] if p in F else p.read_text()
def replace(p,a,b,n=1):
 s=get(p);assert s.count(a)==n,(str(p),a,s.count(a),n);F[p]=s.replace(a,b)
def new(p,s):
 assert not p.exists(),p;F[p]=s

def imp(p,line):
 if line not in get(p):replace(p,'import (\n','import (\n '+line+'\n')

# Expose the original reassembler after the native owner's Salamander decode.
# The legacy Decode continues using its own input storage. No new wire format.
p=Q/'gecko.go'
imp(p,'"fmt"')
replace(p,'\tif data[0]&geckoFragmentFlag == 0 {',''' return g.DecodePlain(data,b,addr)
}
func(g *GeckoCodec) DecodePlain(data,storage []byte,addr net.Addr)([]byte,bool){
 if len(data)==0{return nil,false}
 if data[0]&geckoFragmentFlag == 0 {''')
replace(p,'if packetLen > cap(b) {','if packetLen > cap(storage) {')
replace(p,'packet := b[:0]','packet := storage[:0]')
F[p]=get(p)+'''
func NativeGeckoSizes(minSize,maxSize int)(int,int,error){
 if minSize==0{minSize=geckoDefaultMinPacketSize}
 if maxSize==0{maxSize=geckoDefaultMaxPacketSize}
 if minSize<=0||minSize>maxSize||maxSize>geckoMaxOnWireSize{return 0,0,fmt.Errorf("gecko: invalid packet size range")}
 return minSize,maxSize,nil
}
'''

# Short-header packets retain the existing batched Salamander path. A long
# header is encoded with the original Gecko codec; the fragments share one
# native physical send. Scratch is required only because upstream Encode
# releases its borrowed buffer after the callback returns.
p=B/'batch_linux.go'
replace(p,'type Batch struct {','''type Batch struct {
 fragmentCodec FragmentCodec
 fragmentRX,fragmentTX []byte
 fragmentPackets []Packet''')
replace(p,'func (b *Batch) trySendPrefix(p []Packet) (n, planned int, err error) {','''func (b *Batch) trySendPrefix(p []Packet) (n,planned int,err error){
 if b.fragmentCodec!=nil && len(p)>0 {
  if len(p[0].Data)>0 && p[0].Data[0]&0x80!=0{return b.trySendFragmented(p[0])}
  for i:=1;i<len(p);i++{if len(p[i].Data)>0&&p[i].Data[0]&0x80!=0{p=p[:i];break}}
 }
 return b.trySendWirePrefix(p,true)
}
func (b *Batch) trySendWirePrefix(p []Packet,obfuscate bool) (n, planned int, err error) {''')
s=get(p);a=s.index('func (b *Batch) trySendWirePrefix(');z=s.index('func (b *Batch) TryReceive(',a)
t=s[a:z];assert t.count('if len(b.xplusKey) != 0 {')==1
F[p]=s[:a]+t.replace('if len(b.xplusKey) != 0 {','if obfuscate && len(b.xplusKey) != 0 {',1)+s[z:]
replace(p,'consume(Packet{Data: packet, Peer: peer, ECN: ecn})','''if b.fragmentCodec!=nil && len(packet)>0 && packet[0]&0x80!=0{
    if b.fragmentRX==nil{b.fragmentRX=make([]byte,maxPayload)}
    var ok bool
    packet,ok=b.fragmentCodec.DecodePlain(packet,b.fragmentRX,net.UDPAddrFromAddrPort(peer))
    if !ok{continue}
   }
   consume(Packet{Data: packet, Peer: peer, ECN: ecn})''')
new(B/'fragment_codec_linux.go','''//go:build linux && (amd64 || arm64)
package netbatch
import("net";"errors";"syscall")
// FragmentCodec is optional wire framing. It owns neither a socket nor a
// scheduler. All calls belong to the same Batch owner.
type FragmentCodec interface{
 Encode([]byte,func([]byte)error)error
 DecodePlain([]byte,[]byte,net.Addr)([]byte,bool)
}
func(b *Batch) SetFragmentCodec(c FragmentCodec){b.fragmentCodec=c}
func(b *Batch) trySendFragmented(p Packet)(int,int,error){
 b.fragmentTX=b.fragmentTX[:0]
 b.fragmentPackets=b.fragmentPackets[:0]
 defer func(){clear(b.fragmentPackets);b.fragmentPackets=b.fragmentPackets[:0]}()
 // Allocate lazily. The protocol, not the owner, determines fragment count.
 e:=b.fragmentCodec.Encode(p.Data,func(data []byte)error{
  if len(data)==0||len(data)>maxPayload{return errors.New("invalid Gecko fragment length")}
  start:=len(b.fragmentTX);b.fragmentTX=append(b.fragmentTX,data...)
  v:=p;v.Data=b.fragmentTX[start:len(b.fragmentTX):len(b.fragmentTX)]
  b.fragmentPackets=append(b.fragmentPackets,v);return nil
 })
 if e!=nil{return 0,1,e}
 if len(b.fragmentPackets)==0{return 0,1,errors.New("empty Gecko encoding")}
 n,_,e:=b.trySendWirePrefix(b.fragmentPackets,false)
 // A partially emitted logical packet is a lost QUIC datagram, not an
 // unsent one. The existing QUIC recovery handles it; never replay an
 // accepted physical prefix or retain a separate fragment-send queue.
 if n>0{
  if errors.Is(e,syscall.EAGAIN)||errors.Is(e,syscall.EWOULDBLOCK){e=nil}
  return 1,1,e
 }
 return 0,1,e
}
''')
p=T/'establish_linux.go'
replace(p,'type EstablishSettings struct {','type EstablishSettings struct {\n FragmentCodec netbatch.FragmentCodec')
p=T/'client_linux.go';imp(p,'"mirzaquic/purego/netbatch"')
replace(p,'type ClientSettings struct {','type ClientSettings struct {\n FragmentCodec netbatch.FragmentCodec')
replace(p,'\tl.shared.client = &c','\tl.shared.batch.SetFragmentCodec(c.FragmentCodec)\n\tl.shared.client = &c')
p=T/'server_linux.go'
replace(p,'\tl.shared.listener = &c','\tl.shared.batch.SetFragmentCodec(c.Establish.FragmentCodec)\n\tl.shared.listener = &c')
p=MQ/'native_peer_linux.go'
replace(p,'transport.ClientSettings{','transport.ClientSettings{FragmentCodec:cfg.FragmentCodec,')

# Preserve Realm socket ownership, control flow, authentication, and H3.
# Choose the same effective obfuscation key as upstream (Gecko precedes
# Salamander). Each client offer has its own codec; the server has one codec
# for the existing UDP socket owner, just like the original implementation.
p=HY/'mirza_native_linux.go'
replace(p,'if o.GeckoPassword != "" || o.MasqueradeHandler != nil {','if o.MasqueradeHandler != nil {')
replace(p,'native Hysteria2 candidate: Gecko and custom masquerade are not supported yet','native Hysteria2 candidate: custom masquerade is not supported yet')
replace(p,'if o.GeckoPassword != "" || len(o.ServerPorts) > 0 || o.ChromeParrot {','if len(o.ServerPorts) > 0 || o.ChromeParrot {')
replace(p,'native Hysteria2 candidate: Gecko, port hopping and Chrome parrot are not supported yet','native Hysteria2 candidate: port hopping and Chrome parrot are not supported yet')
# Validate the identical defaults/range in both constructors, before dialing.
anchor='\tif e := checkNativeOptions(o.QUICOptions, o.BBRProfile); e != nil {'
replace(p,anchor,''' if o.GeckoPassword!=""{
  lo,hi,e:=hy2.NativeGeckoSizes(o.GeckoMinPacketSize,o.GeckoMaxPacketSize);if e!=nil{return nil,e}
  o.GeckoMinPacketSize,o.GeckoMaxPacketSize=lo,hi
 }
'''+anchor,2)
replace(p,'s.opts.SalamanderPassword != "", s.opts.UDPDisabled)','s.opts.SalamanderPassword != "" || s.opts.GeckoPassword != "", s.opts.UDPDisabled)')
replace(p,'o.SalamanderPassword != "", o.UDPDisabled)','o.SalamanderPassword != "" || o.GeckoPassword != "", o.UDPDisabled)')
replace(p,'\tvar punch *realm.PunchPacketConn',''' key:=[]byte(s.opts.SalamanderPassword)
 if s.opts.GeckoPassword!=""{key=[]byte(s.opts.GeckoPassword);cfg.FragmentCodec=hy2.NewGeckoCodec(key,s.opts.GeckoMinPacketSize,s.opts.GeckoMaxPacketSize)}
 var punch *realm.PunchPacketConn''')
replace(p,'SalamanderKey: []byte(s.opts.SalamanderPassword)','SalamanderKey: key')
replace(p,'\tvar raw net.Conn',''' key:=[]byte(o.SalamanderPassword)
 if o.GeckoPassword!=""{key=[]byte(o.GeckoPassword);cfg.FragmentCodec=hy2.NewGeckoCodec(key,o.GeckoMinPacketSize,o.GeckoMaxPacketSize)}
 var raw net.Conn''')
replace(p,'h3.DialClient(ctx, o.Context, raw, cfg, []byte(o.SalamanderPassword),','h3.DialClient(ctx, o.Context, raw, cfg, key,')
for p,s in F.items():p.write_text(s)
sp.check_call(['gofmt','-w',*map(str,F)])
print('MIRZA_GECKO_CANDIDATE=APPLIED',len(F),flush=True)
