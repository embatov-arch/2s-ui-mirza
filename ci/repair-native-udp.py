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

# Hysteria 2: original close drained the channel but left incomplete fragments.
p=root/'hysteria2/packet.go'
replace(p,'\t\t\tc.nativeMu.Unlock()\n\t\t} else {','\t\t\tc.defragger.packetMap.Clear()\n\t\t\tc.nativeMu.Unlock()\n\t\t} else {')
# Both protocols already use the same style of cache, queue and packet
# ownership. Bound native reassembly to the actual protocol message size,
# not to a newly invented packet count. Legacy packet processing is unchanged.
for sub,limit in [('hysteria2','protocol.MaxUDPSize')]:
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
