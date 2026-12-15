#!/usr/bin/env python3
"""Connect the verified Chrome client profile to the existing native Hysteria2 path."""
from pathlib import Path
import subprocess as sp
import sys
root=Path(sys.argv[1]).resolve();HY=root/'sing-box/protocol/hysteria2';MQ=root/'sing-box/common/mirzaquic'
F={}
def get(p):return F[p] if p in F else p.read_text()
def replace(p,a,b):
 s=get(p);assert s.count(a)==1,(str(p),a,s.count(a));F[p]=s.replace(a,b,1)
p=HY/'mirza_native_linux.go'
replace(p,'\tif o.ChromeParrot {\n\t\treturn nil, errors.New("native Hysteria2 candidate: Chrome parrot is not supported yet")\n\t}\n','')
# The upstream Chrome profile pins the Initial size. Keep the existing path
# MTU validation; the profile itself selects the exact address-family size.
# Neither server options nor other clients are changed.
replace(p,'\tcfg.PortHopping = c.hop','\tcfg.ChromeParrot = o.ChromeParrot\n\tcfg.PortHopping = c.hop')
p=MQ/'native_peer_linux.go'
replace(p,'transport.ClientSettings{','transport.ClientSettings{ChromeParrot: cfg.ChromeParrot, ')
for p,s in F.items():p.write_text(s)
sp.check_call(['gofmt','-w',*map(str,F)])
print('MIRZA_HY2_CHROME_ACTIVATION=APPLIED',flush=True)
