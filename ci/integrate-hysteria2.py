#!/usr/bin/env python3
"""Apply native HTTP/3 and bidirectional Hysteria2 candidate to pinned J3.
The legacy constructors remain the default until candidate interop passes.
No external QUIC compatibility layer; existing transport owner is used directly.
"""
from pathlib import Path
import re
import subprocess as sp
import sys
panel=Path.cwd().resolve()
root=Path(sys.argv[1]).resolve()
core=root/'sing-box'
mod=root/'modules/mirzaquic-purego'
quic=root/'trace-deps/sing-quic'
files={}
def get(p): return files[p] if p in files else p.read_text()
def replace(p,a,b,count=1):
    s=get(p);assert s.count(a)==count,(str(p),a,s.count(a),count);files[p]=s.replace(a,b)
def regex(p,a,b,count=1):
    s,n=re.subn(a,b,get(p),flags=re.M);assert n==count,(str(p),a,n,count);files[p]=s
def new(p,s):
    assert not p.exists(),p;files[p]=s

# Same one-to-one native socket codec and reusable physical scratch as XPlus.
# Salamander changes only salt length and key hash, not QUIC packet admission.
p=mod/'netbatch/batch_linux.go'
replace(p,'type Batch struct {','type Batch struct {\n salamander bool')
p=mod/'netbatch/xplus_linux.go'
replace(p,'"errors"','"errors"\n "golang.org/x/crypto/blake2b"')
replace(p,'func (b *Batch) SetXPlus(key []byte) {','func (b *Batch) SetXPlus(key []byte) {\n b.salamander=false')
replace(p,'func (b *Batch) xplusMask(salt []byte) [sha256.Size]byte {','''func (b *Batch) SetSalamander(key []byte) {
 b.salamander=true
 if len(key)==0 {b.xplusKey=nil;return}
 b.xplusKey=make([]byte,len(key)+8);copy(b.xplusKey,key)
}
func (b *Batch) obfsSaltSize() int {if b.salamander{return 8};return xplusSaltSize}
func (b *Batch) xplusMask(salt []byte) [sha256.Size]byte {''')
replace(p,'copy(b.xplusKey[len(b.xplusKey)-xplusSaltSize:], salt)','copy(b.xplusKey[len(b.xplusKey)-b.obfsSaltSize():], salt)\n if b.salamander{return blake2b.Sum256(b.xplusKey)}')
s=get(p);a=s.index('func (b *Batch) encodeXPlus(');prefix=s[:a];tail=s[a:].replace('xplusSaltSize','saltSize');tail=tail.replace('func (b *Batch) encodeXPlus(p []Packet) ([]Packet, error) {','func (b *Batch) encodeXPlus(p []Packet) ([]Packet, error) {\n saltSize:=b.obfsSaltSize()').replace('func (b *Batch) decodeXPlus(data []byte) ([]byte, bool) {','func (b *Batch) decodeXPlus(data []byte) ([]byte, bool) {\n saltSize:=b.obfsSaltSize()');files[p]=prefix+tail
p=mod/'transport/server_linux.go'
replace(p,'type ServerSettings struct {','type ServerSettings struct {\n SalamanderKey []byte')
replace(p,'l.shared.batch.SetXPlus(c.XPlusKey)','l.shared.batch.SetXPlus(c.XPlusKey)\n if len(c.SalamanderKey)>0{l.shared.batch.SetSalamander(c.SalamanderKey)}')
p=mod/'transport/client_linux.go'
replace(p,'type ClientSettings struct {','type ClientSettings struct {\n SalamanderKey []byte')
replace(p,'l.shared.client = &c','if len(c.SalamanderKey)>0{l.shared.batch.SetSalamander(c.SalamanderKey)}\n l.shared.client = &c')

# Keep the original Hysteria2 authentication, TCP and UDP wire code. Only
# export the protocol functions needed by the native path and accept the native
# datagram sender at the existing application packet boundary.
p=quic/'hysteria2/packet.go'
replace(p,'type udpPacketConn struct {','''type NativeDatagramSender interface {
 SendDatagram([]byte) error
 LocalAddr() net.Addr
}
type NativeUDPPacketConn = udpPacketConn
type NativeUDPMessage = udpMessage

type udpPacketConn struct {
 nativeMTU func()(int,error)
 nativeMu sync.Mutex''')
regex(p,r'^(\s*quicConn\s+)\*quic\.Conn$',r'\1NativeDatagramSender')
replace(p,'func newUDPPacketConn(ctx context.Context, quicConn *quic.Conn,','func newUDPPacketConn(ctx context.Context, quicConn NativeDatagramSender,')
replace(p,'if c.udpMTU > message.headerSize() && buffer.Len() > c.udpMTU-message.headerSize() {\n\t\terr = c.writePackets(fragUDPMessage(message, c.udpMTU))','''mtu,sizeErr:=c.nativePayloadLimit();if sizeErr!=nil{return sizeErr};if mtu<=message.headerSize(){return E.New("Hysteria2 header exceeds native payload limit")}
 if buffer.Len()>mtu-message.headerSize(){err=c.writePackets(fragUDPMessage(message,mtu))''')
replace(p,'if c.udpMTU > message.headerSize() && len(p) > c.udpMTU-message.headerSize() {\n\t\terr = c.writePackets(fragUDPMessage(message, c.udpMTU))','''mtu,sizeErr:=c.nativePayloadLimit();if sizeErr!=nil{return 0,sizeErr};if mtu<=message.headerSize(){return 0,E.New("Hysteria2 header exceeds native payload limit")}
 if len(p)>mtu-message.headerSize(){err=c.writePackets(fragUDPMessage(message,mtu))''')
replace(p,'c.closeWithError(os.ErrClosed)\n\t\tc.onDestroy()','''if c.nativeMTU!=nil{
 c.nativeMu.Lock();c.closeWithError(os.ErrClosed)
 for draining:=true;draining;{select{case m:=<-c.data:if m!=nil{m.releaseMessage()};default:draining=false}}
 c.nativeMu.Unlock()
 }else{c.closeWithError(os.ErrClosed)}
 c.onDestroy()''')
files[p]=get(p)+'''
func(c *udpPacketConn) nativePayloadLimit()(int,error){if c.nativeMTU!=nil{return c.nativeMTU()};return c.udpMTU,nil}
func NewNativeUDPPacketConn(ctx context.Context,sender NativeDatagramSender,id uint32,maxDatagram func()(int,error),onDestroy func())*NativeUDPPacketConn{
 c:=newUDPPacketConn(ctx,sender,onDestroy);c.sessionID=id;c.nativeMTU=maxDatagram;return c
}
func DecodeNativeUDP(data []byte)(*NativeUDPMessage,error){
 // The native RX slab is borrowed. The original UDP queue/defragger may
 // retain a datagram, so transfer owned bytes exactly at this boundary.
 if len(data)<9{return nil,E.New("short Hysteria2 datagram")}
 m:=allocMessage();if e:=decodeUDPMessage(m,append([]byte(nil),data...));e!=nil{m.release();return nil,e}
 if m.fragmentTotal==0||m.fragmentID>=m.fragmentTotal||m.data.Len()>protocol.MaxUDPSize||!M.ParseSocksaddr(m.destination).Unwrap().IsValid(){m.releaseMessage();return nil,E.New("invalid Hysteria2 datagram")}
 return m,nil
}
func(m *udpMessage) NativeSessionID()uint32{return m.sessionID}
func(m *udpMessage) NativeDestination()M.Socksaddr{return M.ParseSocksaddr(m.destination).Unwrap()}
func(m *udpMessage) ReleaseNative(){m.releaseMessage()}
func(c *udpPacketConn) NativeDone()bool{return c.ctx.Err()!=nil}
func(c *udpPacketConn) InputNativeUDP(m *NativeUDPMessage){c.nativeMu.Lock();defer c.nativeMu.Unlock();if c.ctx.Err()!=nil{m.releaseMessage();return};c.inputPacket(m)}
'''
new(quic/'hysteria2/mirza_native_wire.go','''package hysteria2

import (
 "io"
 "net/http"
 "github.com/sagernet/sing-quic/hysteria2/internal/protocol"
 "github.com/sagernet/sing/common/buf"
)
const NativeFrameTCPRequest = protocol.FrameTypeTCPRequest
const NativeURLHost = protocol.URLHost
const NativeURLPath = protocol.URLPath
const NativeStatusAuthOK = protocol.StatusAuthOK
type NativeAuthRequest = protocol.AuthRequest
type NativeAuthResponse = protocol.AuthResponse
func NativeAuthRequestFromHeader(h http.Header)NativeAuthRequest{return protocol.AuthRequestFromHeader(h)}
func NativeAuthRequestToHeader(h http.Header,r NativeAuthRequest){protocol.AuthRequestToHeader(h,r)}
func NativeAuthResponseFromHeader(h http.Header)NativeAuthResponse{return protocol.AuthResponseFromHeader(h)}
func NativeAuthResponseToHeader(h http.Header,r NativeAuthResponse){protocol.AuthResponseToHeader(h,r)}
func NativeReadTCPRequest(r io.Reader)(string,error){return protocol.ReadTCPRequest(r)}
func NativeWriteTCPRequest(addr string,payload []byte)*buf.Buffer{return protocol.WriteTCPRequest(addr,payload)}
func NativeReadTCPResponse(r io.Reader)(bool,string,error){return protocol.ReadTCPResponse(r)}
func NativeWriteTCPResponse(ok bool,msg string,payload []byte)*buf.Buffer{return protocol.WriteTCPResponse(ok,msg,payload)}
''')

new(core/'common/mirzaquic/native_peer_linux.go',(panel/'ci/mirza-h3-peer.go.src').read_text())
new(core/'common/mirzaquic/h3/h3_linux.go',(panel/'ci/mirza-h3.go.src').read_text())
new(core/'common/mirzaquic/h3/h3_test.go',(panel/'ci/mirza-h3-test.go.src').read_text())
new(core/'protocol/hysteria2/mirza_native_linux.go',(panel/'ci/native-hysteria2.go.src').read_text())
# Test-mode constructor switch is explicit and has no fallback once native is
# selected. This is not a new QUIC API; production default is unchanged.
p=core/'protocol/hysteria2/inbound.go'
replace(p,'*hysteria2.Service[int]','MirzaService[int]')
replace(p,'hysteria2.NewService[int](', 'NewMirzaService[int](')
p=core/'protocol/hysteria2/outbound.go'
replace(p,'*hysteria2.Client','MirzaClient')
replace(p,'hysteria2.NewClient(', 'NewMirzaClient(')
p=panel/'core/protocol/hysteria2/inbound.go'
replace(p,'"github.com/sagernet/sing-quic/hysteria2"','sbhysteria2 "github.com/sagernet/sing-box/protocol/hysteria2"\n "github.com/sagernet/sing-quic/hysteria2"')
replace(p,'*hysteria2.Service[string]','sbhysteria2.MirzaService[string]')
replace(p,'hysteria2.NewService[string](', 'sbhysteria2.NewMirzaService[string](')
p=panel/'core/protocol/hysteria2/users.go'
replace(p,'h.service.UpdateUsers(userList, userPasswordList)\n\treturn h.sessions().CloseUsers','h.service.UpdateUsers(userList, userPasswordList)\n if _,ok:=h.service.(interface{KickUser(string)int});ok{return nil}\n return h.sessions().CloseUsers')
replace(p,'return h.sessions().KickUserSessions(user)','if native,ok:=h.service.(interface{KickUser(string)int});ok{return usersession.Result{Cut:native.KickUser(user)}}\n return h.sessions().KickUserSessions(user)')

# Same physical wire bytes as the pinned upstream Salamander implementation.
p=mod/'netbatch/xplus_test.go'
replace(p,'"crypto/sha256"','"crypto/sha256"\n "golang.org/x/crypto/blake2b"')
files[p]=get(p)+'''
func TestMirzaHysteria2Salamander(t *testing.T){
 var b Batch;key:=[]byte("interop-salamander");b.SetSalamander(key)
 payload:=bytes.Repeat([]byte{0x41},1350);out,e:=b.encodeXPlus([]Packet{{Data:payload}});if e!=nil||len(out)!=1{t.Fatal(e)}
 wire:=out[0].Data;if len(wire)!=len(payload)+8{t.Fatal("wrong wire length")}
 hash:=blake2b.Sum256(append(append([]byte(nil),key...),wire[:8]...))
 for i,v:=range payload{if wire[i+8]!=v^hash[i%32]{t.Fatal("Salamander wire mismatch")}}
 plain,ok:=b.decodeXPlus(wire);if !ok||!bytes.Equal(plain,payload){t.Fatal("Salamander roundtrip mismatch")}
 if _,ok:=b.decodeXPlus(make([]byte,8));ok{t.Fatal("short datagram accepted")}
}
'''
for p,s in files.items():p.parent.mkdir(parents=True,exist_ok=True);p.write_text(s)
sp.check_call(['gofmt','-w',*map(str,files)])
print('MIRZA_HYSTERIA2_BIDIRECTIONAL_CANDIDATE=APPLIED',flush=True)
