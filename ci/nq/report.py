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
    elif len(f)>3 and f[0] in ('go','boring','ngtcp2') and f[2] in ('tx','rx'):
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
    print(f'{d} delivered Gbps Go={a:.3f} BoringSSL={b:.3f} change={100*(b/a-1):+.1f}% ngtcp2={rate["ngtcp2",d]:.3f}')
    for role,op in [('tx','seal'),('rx','open')]:
        g,n=('go',d,role),('boring',d,role)
        inner=stages[n,op+'_C']
        outer=stages[n,op+'_cgo']
        print(f'{d} {role} CPU ns/datagram Go={cpu[g]:.1f} BoringSSL={cpu[n]:.1f} saved={cpu[g]-cpu[n]:+.1f}')
        print(f'  {op} ns/packet Go sampled={meters[g,op]:.1f} C loop={inner:.1f} with cgo={outer:.1f} boundary incl clocks={outer-inner:.1f}')
        for name in (['pack_inclusive','tx_flush','enqueue_batch','udp_write','queue_full_wait'] if role=='tx' else ['rx_dequeue','rx_prepare','handle_packet','udp_read_wait']):
            print(f'  {name} ns/unit Go={stages.get((g,name),"-")} BoringSSL={stages.get((n,name),"-")}')
print('Elapsed stages overlap. Go pack/handle include AEAD; BoringSSL moves it to flush/prepare. Wait time is not CPU time.')
