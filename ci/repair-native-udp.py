#!/usr/bin/env python3
"""Preserve original Hysteria wire handling; repair native RX lifetime only."""
from pathlib import Path
import subprocess as sp
import sys

panel=Path.cwd().resolve()
root=Path(sys.argv[1]).resolve()/'trace-deps/sing-quic'
F={}
def get(p): return F[p] if p in F else p.read_text()
def replace(p,a,b,n=1):
    s=get(p);assert s.count(a)==n,(str(p),a,s.count(a),n);F[p]=s.replace(a,b)

# Hysteria 1: the earlier port changed the legacy MTU fallback condition.
# Limit the new check to native connections, exactly preserving legacy behavior.
p=root/'hysteria/packet.go'
replace(p,'if mtu <= message.headerSize() {','if c.nativeMTU != nil && mtu <= message.headerSize() {',2)
replace(p,'if buffer.Len() > mtu-message.headerSize() {','if mtu > message.headerSize() && buffer.Len() > mtu-message.headerSize() {')
replace(p,'if len(p) > mtu-message.headerSize() {','if mtu > message.headerSize() && len(p) > mtu-message.headerSize() {')
replace(p,'type udpPacketConn struct {','type udpPacketConn struct {\n nativeMu sync.Mutex')
# Guard close/receive against concurrent retirement. The existing packet cache
# and queue are drained; no additional queue or lifetime worker is added.
replace(p,'c.cancel(err)\n\t\tc.onDestroy()', '''if c.nativeMTU!=nil{
 c.nativeMu.Lock();c.cancel(err)
 for draining:=true;draining;{select{case m:=<-c.data:if m!=nil{m.releaseMessage()};default:draining=false}}
 c.defragger.packetMap.Clear();c.nativeMu.Unlock()
 }else{c.cancel(err)}
 c.onDestroy()''')
s=get(p);a=s.index('func (c *udpPacketConn) InputNativePacket(');assert not s[s.index('\n}',a)+2:].strip(),p
F[p]=s[:a]+'''func(c *udpPacketConn) InputNativePacket(data []byte)error{
 c.nativeMu.Lock();defer c.nativeMu.Unlock()
 if c.ctx.Err()!=nil{return c.ctx.Err()}
 m:=allocMessage()
 if e:=decodeUDPMessage(m,data);e!=nil{m.release();return e}
 if m.fragmentTotal==0||m.fragmentID>=m.fragmentTotal||m.data.Len()>65535||!M.ParseSocksaddrHostPort(m.host,m.port).Unwrap().IsValid(){m.releaseMessage();return E.New("invalid native Hysteria datagram")}
 // The receive slab is borrowed. Keep only the routed payload, in the
 // original buffer pool, exactly once. Existing read waiter owns it next.
 owned:=buf.NewSize(m.data.Len());_,_=owned.Write(m.data.Bytes());m.data.Release();m.data=owned
 c.inputPacket(m);return nil
}
'''
# Hysteria 2: original close drained the channel but left incomplete fragments.
p=root/'hysteria2/packet.go'
replace(p,'\t\t\tc.nativeMu.Unlock()\n\t\t} else {','\t\t\tc.defragger.packetMap.Clear()\n\t\t\tc.nativeMu.Unlock()\n\t\t} else {')
# Both protocols already use the same style of cache, queue and packet
# ownership. Bound native reassembly to the actual protocol message size,
# not to a newly invented packet count. Legacy packet processing is unchanged.
for sub,limit in [('hysteria','65535'),('hysteria2','protocol.MaxUDPSize')]:
    p=root/sub/'packet.go'
    replace(p,'c.nativeMTU = maxDatagram','c.nativeMTU = maxDatagram\n c.defragger.native=true')
    replace(p,'type udpDefragger struct {','type udpDefragger struct {\n native bool')
    replace(p,'type packetItem struct {','type packetItem struct {\n size int')
    replace(p,'item.count = 1\n\t\titem.messages[m.fragmentID] = m','item.count = 1\n\t\tif d.native{item.size=m.data.Len()}\n\t\titem.messages[m.fragmentID] = m')
    replace(p,'item.messages[m.fragmentID] = m\n\titem.count++',f'''if d.native {{
 if m.data.Len()>int({limit})-item.size{{releaseMessages(item.messages);m.releaseMessage();item.messages=nil;item.count=0;item.size=0;return nil}}
 item.size+=m.data.Len()
 }}
 item.messages[m.fragmentID] = m
 item.count++''')
    test=root/sub/'mirza_native_lifetime_test.go'
    assert not test.exists(),test
    F[test]=(panel/'ci/native-udp-lifetime-test.go.src').read_text().replace('package PACKAGENAME','package '+sub).replace('MAXPACKET',limit).replace('"PROTOCOLIMPORT"', '"github.com/sagernet/sing-quic/hysteria2/internal/protocol"' if sub=='hysteria2' else '').replace('DESTINATIONFIELDS', 'host:"127.0.0.1",port:53,' if sub=='hysteria' else 'destination:"127.0.0.1:53",').replace('INPUTNATIVE', 'if e:=c.InputNativePacket(wire.Bytes());e!=nil{t.Fatal(e)}' if sub=='hysteria' else 'decoded,e:=DecodeNativeUDP(wire.Bytes());if e!=nil{t.Fatal(e)};c.InputNativeUDP(decoded)')
for p,s in F.items():p.write_text(s)
sp.check_call(['gofmt','-w',*map(str,F)])
print('MIRZA_NATIVE_UDP_LIFETIME_REPAIRS=APPLIED',flush=True)
