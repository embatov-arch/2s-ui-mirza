"""Summarize measured group overhead separately from socket and queue waits."""
import re
import sys
from pathlib import Path

cpu, rate, stages, meters = {}, {}, {}, {}
for line in Path(sys.argv[1]).read_text().splitlines():
    f=line.split()
    if not f:
        continue
    if f[0]=='ENGINE':
        engine=f[1]
    elif len(f)>7 and f[1]=='udp' and f[3]=='TX':
        rate[engine,f[2]]=float(f[6])
    elif len(f)>3 and f[0] in ('go','vaes','boring','ngtcp2') and f[2] in ('tx','rx'):
        key=tuple(f[:3])
        fields=dict(re.findall(r'(\w+)=([\d.]+)',line))
        if f[3].startswith('process_cpu_ns_per_datagram='):
            cpu[key]=float(fields['process_cpu_ns_per_datagram'])
        elif f[3]=='STAGE':
            stages[key,f[4]]=float(fields['ns_per_unit'])
        elif f[3]=='METER':
            meters[key,f[4]]=float(fields['mean_ns'])

for d in ['UP','DN']:
    a,b=rate['go',d],rate['boring',d]
    v=rate['vaes',d]
    print(f'{d} CGO_ENABLED=0 VAES={v:.3f} Gbps vs Go={100*(v/a-1):+.1f}% vs BoringSSL={100*(v/b-1):+.1f}%')
    print(f'{d} delivered Gbps Go={a:.3f} BoringSSL={b:.3f} change={100*(b/a-1):+.1f}% ngtcp2={rate["ngtcp2",d]:.3f}')
    for role,op in [('tx','seal'),('rx','open')]:
        g,n=('go',d,role),('boring',d,role)
        x=('vaes',d,role)
        print(f'{d} {role} VAES CPU ns/datagram={cpu[x]:.1f} saved vs Go={cpu[g]-cpu[x]:+.1f} {op} ns/packet={meters[x,op]:.1f}')
        inner=stages[n,op+'_C']
        outer=stages[n,op+'_cgo']
        print(f'{d} {role} CPU ns/datagram Go={cpu[g]:.1f} BoringSSL={cpu[n]:.1f} saved={cpu[g]-cpu[n]:+.1f}')
        print(f'  {op} ns/packet Go sampled={meters[g,op]:.1f} C loop={inner:.1f} with cgo={outer:.1f} boundary incl clocks={outer-inner:.1f}')
print('The BoringSSL C loop is averaged per packet over groups. Go and VAES use individual sampled AEAD calls.')
