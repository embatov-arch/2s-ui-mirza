#!/usr/bin/env python3
"""Direct native Hysteria inbound candidate atop the verified J3 integration."""
from pathlib import Path
import re
import subprocess as sp
import sys

panel = Path.cwd().resolve()
root = Path(sys.argv[1]).resolve()
core = root / 'sing-box'
module = root / 'modules/mirzaquic-purego'
quic = root / 'trace-deps/sing-quic'
files = {}

def get(p): return files[p] if p in files else p.read_text()
def replace(p, a, b, count=1):
    s = get(p)
    assert s.count(a) == count, (str(p), a, s.count(a), count)
    files[p] = s.replace(a,b)
def regex(p, a, b, count=1):
    s,n = re.subn(a,b,get(p),flags=re.M)
    assert n == count, (str(p), a,n,count)
    files[p] = s
def new(p,s):
    assert not p.exists(),p
    files[p] = s

# Switch only the controller, after Hysteria's rate negotiation. The packet
# ledger, sampler, socket and the existing pacer remain in place.
p=module/'recovery/controller.go'
files[p]=get(p)+'''
// UseBrutal replaces the handshake controller, preserving all recovery state.
// This must be called by the existing connection owner after authentication.
func (r *Recovery) UseBrutal(target uint64) error {
    c, err := congestion.NewController(congestion.Settings{
        Algorithm: congestion.BrutalAlgorithm,
        Payload: r.MaxUDPPayload, Target: target,
    }, &r.Rate)
    if err != nil { return err }
    c.OnFeedback(congestion.Feedback{SmoothedRTT:r.pacingRTT(), Flight:r.Flight})
    r.controller = c
    r.congestionLost = 0
    r.lossConfirmed = false
    return nil
}
'''
p=module/'transport/stream_port_linux.go'
files[p]=get(p)+'''
// UseBrutal changes the controller on the same connection owner. No queue or
// independent sender is installed by the Hysteria service.
func (c *StreamPort) UseBrutal(ctx context.Context, target uint64) error {
    return c.call(ctx, func(q *Session) error { return q.s.e.rec.UseBrutal(target) })
}
'''
# XPlus: encode before the existing physical batch planner and decode each GRO
# segment before CID dispatch. A single reusable socket scratch holds encoded
# datagrams; accepted-prefix accounting and all scheduling stay unchanged.
p=module/'netbatch/batch_linux.go'
replace(p,'type Batch struct {','''type Batch struct {
    xplusKey []byte
    xplusTX []byte
    xplusPackets []Packet
    xplusSalts []byte''')
replace(p,'b.ensureTX(len(p))','''if len(b.xplusKey) != 0 {
        var e error
        p, e = b.encodeXPlus(p)
        if e != nil { return 0,0,e }
    }
    b.ensureTX(len(p))''')
replace(p,'consume(Packet{Data: data[off:end:end], Peer: peer, ECN: ecn})','''packet := data[off:end:end]
            if len(b.xplusKey)!=0 {
                var ok bool
                packet,ok=b.decodeXPlus(packet)
                if !ok { continue }
            }
            consume(Packet{Data: packet, Peer: peer, ECN: ecn})''')
new(module/'netbatch/xplus_linux.go','''//go:build linux && (amd64 || arm64)

package netbatch

import (
    "crypto/rand"
    "crypto/sha256"
    "crypto/subtle"
    "errors"
)

const xplusSaltSize = 16

// SetXPlus is configured once, before the native socket owner starts. XPlus
// adds exactly 16 wire bytes; no other UDP socket or scheduler is created.
func (b *Batch) SetXPlus(key []byte) {
    if len(key)==0 { b.xplusKey=nil; return }
    b.xplusKey=make([]byte,len(key)+xplusSaltSize)
    copy(b.xplusKey,key)
}
func (b *Batch) xplusMask(salt []byte) [sha256.Size]byte {
    copy(b.xplusKey[len(b.xplusKey)-xplusSaltSize:],salt)
    return sha256.Sum256(b.xplusKey)
}
func xplusApply(dst,src []byte,key *[sha256.Size]byte) {
    for len(src)>0 { n:=subtle.XORBytes(dst,src,key[:]);dst=dst[n:];src=src[n:] }
}
func (b *Batch) encodeXPlus(p []Packet) ([]Packet,error) {
    total:=0
    for _,v:=range p {
        if len(v.Data)>65507-xplusSaltSize { return nil,errors.New("XPlus datagram too large") }
        total+=len(v.Data)+xplusSaltSize
    }
    if cap(b.xplusTX)<total { b.xplusTX=make([]byte,total) } else { b.xplusTX=b.xplusTX[:total] }
    salts:=len(p)*xplusSaltSize
    if cap(b.xplusSalts)<salts { b.xplusSalts=make([]byte,salts) } else { b.xplusSalts=b.xplusSalts[:salts] }
    if cap(b.xplusPackets)<len(p) { b.xplusPackets=make([]Packet,len(p)) } else { b.xplusPackets=b.xplusPackets[:len(p)] }
    if _,e:=rand.Read(b.xplusSalts);e!=nil{return nil,e}
    off:=0
    for i,v:=range p {
        size:=len(v.Data)+xplusSaltSize
        out:=b.xplusTX[off:off+size:off+size];off+=size
        copy(out,b.xplusSalts[i*xplusSaltSize:(i+1)*xplusSaltSize])
        key:=b.xplusMask(out[:xplusSaltSize]);xplusApply(out[xplusSaltSize:],v.Data,&key)
        v.Data=out;b.xplusPackets[i]=v
    }
    return b.xplusPackets,nil
}
func (b *Batch) decodeXPlus(data []byte) ([]byte,bool) {
    if len(data)<=xplusSaltSize {return nil,false}
    key:=b.xplusMask(data[:xplusSaltSize]);data=data[xplusSaltSize:];xplusApply(data,data,&key)
    return data,true
}
''')
p=module/'transport/server_linux.go'
replace(p,'type ServerSettings struct {','type ServerSettings struct {\n XPlusKey []byte')
replace(p,'l.shared.listener = &c','l.shared.batch.SetXPlus(c.XPlusKey)\n l.shared.listener = &c')
# The raw DATAGRAM path is shared with TUIC. A change in the live payload limit
# rejects the individual datagram, not the entire authenticated connection.
p=module/'tuicbridge/writer_linux.go'
replace(p,'if w.raw != nil {\n','''if w.raw != nil {
        if len(w.raw)>q.MaxDatagramSize() {
            w.finishLocked(syscall.EMSGSIZE)
            return false, transport.SendResult{}, nil
        }
''')
replace(p,'w.finishLocked(e)\n\t\t\treturn false, out, e\n\t\t}\n\t\treturn true, out, e','''w.finishLocked(e)
            if errors.Is(e,syscall.EMSGSIZE) {return false,out,nil}
            return false, out, e
        }
        return true, out, e''')
# Keep Hysteria's existing protocol framing and UDP fragmentation code instead
# of writing another copy. Its UDP send operation accepts the native sender
# as well as the legacy client, which will be migrated in a later patch.
p=quic/'hysteria/protocol.go'
replace(p,'\t"github.com/sagernet/quic-go"\n','')
replace(p,'func WriteServerResponse(stream *quic.Stream,','func WriteServerResponse(stream io.Writer,')
p=quic/'hysteria/packet.go'
replace(p,'type udpPacketConn struct {','''// DatagramSender only sends protocol datagrams. It neither owns QUIC nor
// manages packet admission; native implementations call the existing owner.
type DatagramSender interface {
    SendDatagram([]byte) error
    LocalAddr() net.Addr
}
type NativeUDPPacketConn = udpPacketConn

type udpPacketConn struct {
    nativeMTU func()(int,error)''')
regex(p,r'^(\s*quicConn\s+)\*quic\.Conn$',r'\1DatagramSender')
replace(p,'func newUDPPacketConn(ctx context.Context, quicConn *quic.Conn,','func newUDPPacketConn(ctx context.Context, quicConn DatagramSender,')
# Choose the native payload limit from the owner on every application write.
# Retain the old client's fallback behaviour for its existing quic-go route.
replace(p,'if c.udpMTU > message.headerSize() && buffer.Len() > c.udpMTU-message.headerSize() {\n\t\terr = c.writePackets(fragUDPMessage(message, c.udpMTU))','''mtu, sizeErr := c.payloadLimit()
    if sizeErr != nil {return sizeErr}
    if mtu <= message.headerSize(){return E.New("Hysteria datagram header exceeds payload limit")}
    if buffer.Len() > mtu-message.headerSize() {
        err = c.writePackets(fragUDPMessage(message, mtu))''')
replace(p,'if c.udpMTU > message.headerSize() && len(p) > c.udpMTU-message.headerSize() {\n\t\terr = c.writePackets(fragUDPMessage(message, c.udpMTU))','''mtu, sizeErr := c.payloadLimit()
    if sizeErr != nil {return 0,sizeErr}
    if mtu <= message.headerSize(){return 0,E.New("Hysteria datagram header exceeds payload limit")}
    if len(p) > mtu-message.headerSize() {
        err = c.writePackets(fragUDPMessage(message, mtu))''')
files[p]=get(p)+'''
func (c *udpPacketConn) payloadLimit() (int,error) {
    if c.nativeMTU!=nil {return c.nativeMTU()}
    return c.udpMTU,nil
}
func NewNativeUDPPacketConn(ctx context.Context, sender DatagramSender, id uint32,
    maxDatagram func()(int,error), onDestroy func()) *NativeUDPPacketConn {
    c:=newUDPPacketConn(ctx,sender,onDestroy);c.sessionID=id;c.nativeMTU=maxDatagram
    return c
}
func (c *udpPacketConn) InputNativePacket(data []byte) error {
    if c.ctx.Err()!=nil {return c.ctx.Err()}
    m:=allocMessage()
    // Native RX is borrowed until this callback returns. The routed datagram
    // must own its bytes until the existing reassembler/router consumes it.
    if err:=decodeUDPMessage(m,append([]byte(nil),data...));err!=nil {m.release();return err}
    c.inputPacket(m)
    return nil
}
'''
# Both standalone and panel inbounds use the one native Hysteria service.
p=core/'protocol/hysteria/mirza_native.go'
new(p,(panel/'ci/native-hysteria.go.src').read_text())
p=core/'protocol/hysteria/inbound.go'
replace(p,'*hysteria.Service[int]','*NativeService[int]')
replace(p,'hysteria.NewService[int](', 'NewNativeService[int](')
p=panel/'core/protocol/hysteria/inbound.go'
replace(p,'"github.com/sagernet/sing-quic/hysteria"','sbhysteria "github.com/sagernet/sing-box/protocol/hysteria"\n "github.com/sagernet/sing-quic/hysteria"')
replace(p,'*hysteria.Service[string]','*sbhysteria.NativeService[string]')
replace(p,'hysteria.NewService[string](','sbhysteria.NewNativeService[string](')
replace(p,'TLSConfig:     gracefulTLS(tlsConfig),','TLSConfig:     tlsConfig,')
s=get(p);files[p]='// Panel Hysteria uses the shared native sing-box service.\n'+s[s.index('package hysteria'):]
p=panel/'core/protocol/hysteria/users.go'
replace(p,'return h.sessions().CloseUsers(usersession.KeepSet(userList)).RestartRequired()','return nil')
replace(p,'return h.sessions().KickUserSessions(user)','return usersession.Result{Cut:h.service.KickUser(user)}')
replace(p,'\t"github.com/shenaba/2s-ui/core/quicgrace"\n','')
replace(p,'\t"github.com/sagernet/sing-box/common/tls"\n','')
s=get(p);a=s.index('// gracefulTLS hands');b=s.index('// KickUser cuts',a);files[p]=s[:a]+s[b:]
# Focused engine tests are run in addition to the complete panel regressions.
new(module/'netbatch/xplus_test.go', r'''//go:build linux && (amd64 || arm64)

package netbatch

import (
    "bytes"
    "crypto/sha256"
    "testing"
)

func TestMirzaHysteriaXPlus(t *testing.T) {
    var b Batch
    key:=[]byte("interop-key")
    b.SetXPlus(key)
    payload:=bytes.Repeat([]byte{0x71},1350)
    packets:=[]Packet{{Data:payload},{Data:[]byte("short")}}
    out,e:=b.encodeXPlus(packets)
    if e!=nil||len(out)!=2 {t.Fatal(e)}
    for i,p:=range out {
        if len(p.Data)!=len(packets[i].Data)+16 {t.Fatal("wrong wire length")}
        want:=sha256.Sum256(append(append([]byte(nil),key...),p.Data[:16]...))
        for j,v:=range packets[i].Data {if p.Data[16+j]!=v^want[j%32]{t.Fatal("wire mismatch")}}
        plain,ok:=b.decodeXPlus(p.Data)
        if !ok||!bytes.Equal(plain,packets[i].Data){t.Fatal("roundtrip mismatch")}
    }
    if !bytes.Equal(payload,bytes.Repeat([]byte{0x71},1350)){t.Fatal("caller payload mutated")}
    if _,ok:=b.decodeXPlus(make([]byte,16));ok{t.Fatal("accepted empty obfuscated packet")}
}
''')
p=module/'recovery/controller_test.go'
files[p]=get(p)+r'''
func TestMirzaHysteriaControllerSwitch(t *testing.T) {
    prng:=congestion.NewPCG32(9)
    r,e:=NewControlled(ms(100),0,congestion.Settings{Algorithm:congestion.BBRAlgorithm,Payload:1200,RTT:ms(100),Random:prng.Bounded})
    if e!=nil{t.Fatal(e)}
    sent(t,r,Application,0,ms(1),false)
    if _,e=r.Ack(Application,ackOne(0),ms(101),0,true,true,nil);e!=nil{t.Fatal(e)}
    sent(t,r,Application,1,ms(102),false)
    flight,delivered:=r.Flight,r.Rate.Delivered
    if e=r.UseBrutal(10000000);e!=nil{t.Fatal(e)}
    if r.Controller().Algorithm()!=congestion.BrutalAlgorithm||r.Flight!=flight||r.Rate.Delivered!=delivered{t.Fatal("recovery ledger changed")}
    if n,ok:=r.NextNumber(Application);!ok||n!=2{t.Fatal("packet numbers reset",n,ok)}
    if _,e=r.Ack(Application,ackOne(1),ms(202),0,true,true,nil);e!=nil||r.Flight!=0||r.Rate.Delivered!=delivered+1200{t.Fatal("outstanding packet lost during switch",e)}
}
'''
# All anchor checks complete before any write.
for p,s in files.items(): p.write_text(s)
sp.check_call(['gofmt','-w',*map(str,files)])
print('MIRZA_HYSTERIA_NATIVE_INBOUND_PATCH=OK',flush=True)
