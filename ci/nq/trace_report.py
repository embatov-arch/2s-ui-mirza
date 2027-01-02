"""Summarize measured process CPU separately from inclusive elapsed stages."""
import bisect
from collections import Counter
from pathlib import Path
import subprocess

out = Path('out')
speed, loss, usage, delivered, cpu, suites = {}, {}, {}, {}, {}, set()
socket_counts={}
submitted={}
for line in (out/'results.txt').read_text().splitlines():
    f = line.split()
    if not f:
        continue
    if f[0]=='ENGINE':
        label=f[1]
    elif len(f)>9 and f[0] in ('quic','ngtcp2') and f[1]=='udp' and f[3]=='TX':
        speed[label,f[2]]=float(f[6])
        loss[label,f[2]]=f[9]
    elif len(f)>3 and f[2].startswith('submitted=') and f[3].startswith('received='):
        submitted[label,f[1]]=int(f[2].split('=')[1])
        delivered[label,f[1]]=int(f[3].split('=')[1])
    elif len(f)>3 and f[3].startswith('process_cpu_ns_per_datagram='):
        cpu[label,f[1],f[2]]=float(f[3].split('=')[1])
    elif len(f)>4 and f[3]=='SOCKET':
        socket_counts[f[1],f[2]]=dict((k,int(v)) for k,v in (item.split('=') for item in f[4:]))
    elif len(f)>4 and f[3]=='USAGE':
        usage[label,f[1],f[2]]=dict((k,int(v)) for k,v in (item.split('=') for item in f[4:]))
    elif len(f)>4 and f[3]=='CIPHER':
        suites.add(f[4])
if suites!={'0x1301'}:
    raise RuntimeError(f'Unexpected cipher suites {suites}')

engines=('NQ','ngtcp2')
print('CPU comparisons use unique delivered payloads for both endpoints. TX raw uses submissions.')
for d in ('UP','DN'):
    a,b=(speed[k,d] for k in engines)
    print(f'{d} delivered Gbps NQ={a:.3f} ngtcp2={b:.3f} gap={b-a:+.3f} loss NQ={loss["NQ",d]} ngtcp2={loss["ngtcp2",d]}')
    for role in ('rx','tx'):
        counts=socket_counts[d,role]
        turns,packets=counts['turns'],counts['loop_packets']
        print(f'{d} {role} connection-loop packets={packets} packets/turn={packets/max(1,turns):.1f} redirects={counts["redirects"]}')
        if role=='rx' and packets==0:
            raise RuntimeError(f'{d}: no packets processed in the dedicated socket loop')
    rx=socket_counts[d,'rx']
    print(f'{d} RX same_path_cid_batches={rx["cid_batches"]} backlog_handoffs={rx["backlog_handoffs"]} extra_buffered_passes={rx["extra_rx"]} ingress_drops={rx["ingress_drops"]} socket_turns/1000_delivered={1000*rx["turns"]/delivered["NQ",d]:.3f}')
    tx=socket_counts[d,'tx']
    batches,lists=tx['batches'],tx['lists']
    if tx['loop_tx']!=submitted['NQ',d] or tx['loop_tx']!=batches*32 or tx['waits']!=0:
        raise RuntimeError(f'{d}: incomplete TX loop or blocked producer {tx}')
    print(f'{d} TX connection-loop submitted={tx["loop_tx"]} budget_yields={tx["tx_yields"]} queue_waits={tx["waits"]}')
    if not 0<lists<=batches<=4*lists:
        raise RuntimeError(f'{d}: invalid TX handoffs {lists=} {batches=}')
    print(f'{d} TX batches/handoff={batches/lists:.2f} queue_waits={tx["waits"]} waits/100_batches={100*tx["waits"]/batches:.2f} inline_gso={tx["inline_gso"]} socket_turns={tx["turns"]}')
    direct=tx['separate_src']
    if direct==0:
        raise RuntimeError(f'{d}: no owned DATAGRAMs sealed directly')
    print(f'{d} TX sealed_from_source={direct} source_per_100_packed={100*direct/(32*batches):.2f} held_wakes={tx["held_wakes"]} rearmed={tx["rearmed"]}')
    totals=Counter()
    for side in ('tx','rx'):
        costs={}
        for k in engines:
            u=usage[k,d,side]
            n=delivered[k,d]
            user,system=(u[key]*1000/n for key in ('user_us','system_us'))
            costs[k]=user+system
            totals[k]+=costs[k]
            switches=(u['voluntary']+u['involuntary'])*1000/n
            print(f'{d} {side} {k} CPU ns/delivered={user+system:.1f} user={user:.1f} system={system:.1f} context_switches/1000={switches:.2f} raw_ns={cpu[k,d,side]:.1f}')
        x,y=(costs[k] for k in engines)
        print(f'{d} {side} NQ/ngtcp2 CPU={x/y:.2f}x delta={x-y:+.1f} ns/delivered')
    x,y=(totals[k] for k in engines)
    print(f'{d} both endpoints CPU ns/delivered NQ={x:.1f} ngtcp2={y:.1f} ratio={x/y:.2f}x')

symbols=[]
for line in subprocess.check_output(['nm','-n','-S','--defined-only',out/'native-probe'],text=True).splitlines():
    parts=line.split(maxsplit=3)
    if len(parts)==4 and parts[2] in ('T','t','W','w'):
        addr,size,_,name=parts
        symbols.append((int(addr,16),int(size,16),name))
symbols.sort()
addresses=[s[0] for s in symbols]
for direction in ('UP','DN'):
    for endpoint in ('client','server'):
        path=out/f'ngtcp2-{direction}-{endpoint}.pc'
        counts=Counter()
        for line in path.read_text().splitlines():
            raw,name=line.split(maxsplit=1)
            pc=int(raw,16)
            i=bisect.bisect_right(addresses,pc)-1
            if i>=0:
                start,size,sym=symbols[i]
                if pc<start+size:
                    name=sym
            counts[name]+=1
        total=sum(counts.values())
        print(f'CPU {path} samples={total} flat user-space PCs at SIGPROF delivery')
        for name,n in counts.most_common(15):
            print(f'{100*n/total:5.1f}% {n:4} {name}')
