#!/usr/bin/env python3
"""Candidate: remove inherited 4 KiB HY2 ceiling, retain legal IPv4 UDP bound.
Run after extraction of hysteria2wire and before compiling the panel.
"""
import pathlib, re, subprocess, sys
root=pathlib.Path(sys.argv[1]).resolve()
wire=root/'sing-box/common/hysteria2wire'
assert wire.is_dir(), wire
pat=re.compile(r'(?m)^([ \t]*MaxUDPSize\s*=\s*)4096\b')
found=[]
for p in wire.rglob('*.go'):
    if p.name.endswith('_test.go'):continue
    s=p.read_text(); new,n=pat.subn(r'\g<1>65507',s)
    if n:found.append((p,new,n))
assert len(found)==1 and found[0][2]==1, ('Expected precisely one inherited MaxUDPSize = 4096',[(str(p),n) for p,_,n in found])
p,new,_=found[0]
packet=wire/'packet.go'; s=packet.read_text()
assert 'submitNativePackets' in s, 'Shared native writer is not installed'
assert 'protocol.MaxUDPSize' in s, 'Expected protocol size bound is not used'
assert 'item.size' in s, 'Expected bounded native fragment reassembly is missing'
assert 'func (c *udpPacketConn) ReaderMTU() int' in s and 'func (c *udpPacketConn) WriterMTU() int' in s, 'Unexpected MTU accessor implementation'
print('HY2 SIZE REFERENCES:')
for f in sorted(wire.rglob('*.go')):
    for i,line in enumerate(f.read_text().splitlines(),1):
        if 'MaxUDPSize' in line:print(f.relative_to(wire),i,line.strip())
p.write_text(new)
subprocess.run(['gofmt','-w',str(p)],check=True)
print('MIRZA_HY2_UDP_LIMIT_CANDIDATE=65507',p)
