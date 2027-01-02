#!/usr/bin/env python3
"""Compare only the direct NQ and native ngtcp2 QUIC DATAGRAM endpoints."""
import argparse, csv, os, re, selectors, shlex, subprocess as sp, tempfile, time
from pathlib import Path

p=argparse.ArgumentParser()
p.add_argument('--rates',default='5,10,50,100,300,500,1000,10000')
p.add_argument('--seconds',type=int,default=5,choices=range(1,21),metavar='1..20')
p.add_argument('--family',choices=('4','6','both'),default='both')
p.add_argument('--direction',choices=('UP','DN','both'),default='both')
p.add_argument('--nq-crypto',choices=('auto','go','vaes'),default='auto')
a=p.parse_args()
rates=[int(x) for x in a.rates.split(',')]
if not rates or any(n<1 or n>100000 for n in rates): p.error('invalid rates (Mbps)')
if os.geteuid()!=0: p.error('run as root or sudo')
root=Path(__file__).resolve().parent
os.chdir(root)
logs=root/'logs'
logs.mkdir(exist_ok=True)
flags=set(re.search(r'^flags\s*:\s*(.*)$',Path('/proc/cpuinfo').read_text(),re.M).group(1).split())
supported={'avx2','aes','pclmulqdq','vaes','vpclmulqdq'}<=flags
if a.nq_crypto=='vaes' and not supported: p.error('CPU does not expose VAES/VPCLMULQDQ + AVX2')
crypto=('vaes' if supported else 'go') if a.nq_crypto=='auto' else a.nq_crypto
print((root/'VERSION').read_text().strip(),flush=True)
print('CPU:',re.search(r'^model name\s*:\s*(.*)$',Path('/proc/cpuinfo').read_text(),re.M).group(1),
      'allowed logical CPUs:',len(os.sched_getaffinity(0)),flush=True)
print(f'NQ crypto={crypto}; ngtcp2=BoringSSL; Reno both; payload=1100 B; {a.seconds}s traffic + 150ms drain. CPU is process user+sys, not machine-wide.',flush=True)
print('No profiling; GSO/GRO enabled. Small flows may legitimately have no aggregated group.',flush=True)

key=str(os.getpid())
ns=['nqc'+key,'nqs'+key]
v=['nvc'+key,'nvs'+key]
created=[]
fields=['family','target_mbps','direction','engine','crypto','cipher_tx','cipher_rx','tx_mbps','rx_mbps',
        'loss_pct','tx_cpu_pct','rx_cpu_pct','tx_cpu_ms_per_MB','rx_cpu_ms_per_MB','total_cpu_ms_per_MB',
        'gso_groups','gro_groups','duplicates','target_status']
def call(*args):
    sp.run(args,check=True)
def ip(*args):
    call('ip',*args)
def parse(output):
    m=re.search(r'^RESULT (\d+) ([\d.]+) (\d+)$',output,re.M)
    g=re.search(r'^GROUPS (\d+) (\d+) (\d+) (\d+)$',output,re.M)
    c=re.search(r'^CIPHER\s+(0x[0-9a-fA-F]+)',output,re.M)
    u=re.search(r'^UNIQUE (\d+) DUPLICATES (\d+) DELIVERIES (\d+)$',output,re.M)
    if not (m and g and c): raise RuntimeError('missing RESULT/GROUPS/CIPHER: '+output[-500:])
    return int(m[1]),float(m[2]),tuple(map(int,g.groups())),c[1],(tuple(map(int,u.groups())) if u else None)

def bench(engine,family,rate,direction,tmp):
    # NQ's start argument uses wall time; ngtcp2 uses CLOCK_MONOTONIC.
    tick=time.monotonic_ns if engine=='ngtcp2' else time.time_ns
    start=tick()+1_500_000_000
    mode='quic' if engine=='NQ' else 'ngtcp2'
    binary=str(root/('nq-probe' if engine=='NQ' else 'native-probe'))
    env=dict(os.environ,NQ_ENGINE=crypto,NQ_LAB_SECONDS=str(a.seconds),NQ_LAB_MBPS=str(rate),NQ_LAB_FAMILY=family)
    prefix=f'ipv{family}-{rate}-{direction}-{engine}'
    procs={}
    try:
        for i in [1,0]:
            proc=sp.Popen(['ip','netns','exec',ns[i],binary,mode,['client','server'][i],
                           'udp',direction,str(start),str(tmp/'cert'),str(tmp/'key')],
                          env=env,stdout=sp.PIPE,stderr=open(logs/(prefix+f'-{i}.err'),'w'),text=True)
            procs[i]=proc
            if i:
                with selectors.DefaultSelector() as sel:
                    sel.register(proc.stdout,selectors.EVENT_READ)
                    if not sel.select(3) or proc.stdout.readline().strip()!='READY':
                        raise RuntimeError('server did not start; see '+prefix+'-1.err')
        result={}
        for i,proc in procs.items():
            output=proc.communicate(timeout=a.seconds+10)[0]
            (logs/(prefix+f'-{i}.txt')).write_text(output)
            if proc.returncode: raise RuntimeError(f'{prefix} endpoint {i} exit {proc.returncode}; see logs/')
            result[i]=parse(output)
        tx,rx=(result[0],result[1]) if direction=='UP' else (result[1],result[0])
        sent,sc,sg,st,_=tx
        got,rc,rg,rt,unique=rx
        if not sent or not got or not unique or unique[0]*1100!=got or got>sent:
            raise RuntimeError('invalid delivery count; see '+prefix)
        dup=unique[1]
        loss=100*(sent-got)/sent
        tx_rate=sent*8/1e6/a.seconds
        rx_rate=got*8/1e6/a.seconds
        mb=got/1e6
        row=dict(family='IPv'+family,target_mbps=rate,direction=direction,engine=engine,
                 crypto=crypto if engine=='NQ' else 'BoringSSL',cipher_tx=st,cipher_rx=rt,
                 tx_mbps=round(tx_rate,3),rx_mbps=round(rx_rate,3),loss_pct=round(loss,4),
                 tx_cpu_pct=round(sc/(a.seconds+.15)*100,3),rx_cpu_pct=round(rc/(a.seconds+.15)*100,3),
                 tx_cpu_ms_per_MB=round(sc*1000/mb,4),rx_cpu_ms_per_MB=round(rc*1000/mb,4),
                 total_cpu_ms_per_MB=round((sc+rc)*1000/mb,4),
                 gso_groups=sg[0],gro_groups=rg[1],duplicates=dup,
                 target_status='OK' if rx_rate>=rate*.99 and dup==0 else 'LOW_RX_OR_DUP')
        return row
    finally:
        for proc in procs.values():
            if proc.poll() is None: proc.kill()
            proc.wait()

families=['4','6'] if a.family=='both' else [a.family]
directions=['UP','DN'] if a.direction=='both' else [a.direction]
errors=0
try:
    for name in ns:
        ip('netns','add',name); created.append(name)
    ip('link','add',v[0],'netns',ns[0],'type','veth','peer','name',v[1],'netns',ns[1])
    for i,name in enumerate(ns):
        ip('-n',name,'link','set','lo','up')
        ip('-n',name,'link','set',v[i],'mtu','1500','up')
        if '4' in families:
            ip('-n',name,'addr','add',f'10.202.0.{i+1}/24','dev',v[i])
        if '6' in families:
            call('ip','netns','exec',name,'sysctl','-qw','net.ipv6.conf.all.disable_ipv6=0',f'net.ipv6.conf.{v[i]}.disable_ipv6=0')
            ip('-n',name,'-6','addr','add',f'fd00:202::{i+1}/64','dev',v[i],'nodad')
        call('ip','netns','exec',name,'ethtool','-K',v[i],'gro','on','gso','on','tx-udp-segmentation','on')
    with tempfile.TemporaryDirectory() as td, open(root/'results.csv','w',newline='') as csvfile:
        tmp=Path(td)
        call('openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes',
             '-days','1','-subj','/CN=lab.test','-addext','subjectAltName=DNS:lab.test',
             '-keyout',str(tmp/'key'),'-out',str(tmp/'cert'))
        writer=csv.DictWriter(csvfile,fieldnames=fields); writer.writeheader()
        print(f"{'IP':4} {'LOAD':>6} {'DIR':3} {'ENGINE':7} {'TX Mb/s':>10} {'RX Mb/s':>10} {'LOSS%':>8} {'CPU TX%':>8} {'CPU RX%':>8} {'TX ms/MB':>10} {'RX ms/MB':>10} {'SUM ms/MB':>10} {'GSO':>8} {'GRO':>8} STATUS",flush=True)
        for family in families:
            for rate in rates:
                for direction in directions:
                    rows=[]
                    for engine in ('NQ','ngtcp2'):
                        try:
                            r=bench(engine,family,rate,direction,tmp)
                            rows.append(r);writer.writerow(r);csvfile.flush()
                            print(f"{r['family']:4} {rate:6} {direction:3} {engine:7} {r['tx_mbps']:10.3f} {r['rx_mbps']:10.3f} {r['loss_pct']:8.3f} {r['tx_cpu_pct']:8.2f} {r['rx_cpu_pct']:8.2f} {r['tx_cpu_ms_per_MB']:10.3f} {r['rx_cpu_ms_per_MB']:10.3f} {r['total_cpu_ms_per_MB']:10.3f} {r['gso_groups']:8} {r['gro_groups']:8} {r['target_status']}",flush=True)
                        except Exception as exc:
                            print('FAIL',family,rate,direction,engine,exc,flush=True);errors+=1
                    if len(rows)==2:
                        if rows[0]['cipher_tx']!=rows[1]['cipher_tx'] or rows[0]['cipher_rx']!=rows[1]['cipher_rx']:
                            print('WARNING: negotiated cipher differs',flush=True)
                        if all(r['target_status']=='OK' for r in rows):
                            delta=100*(rows[0]['total_cpu_ms_per_MB']/max(rows[1]['total_cpu_ms_per_MB'],1e-12)-1)
                            print(f'  NQ total CPU/MB vs ngtcp2: {delta:+.1f}%',flush=True)
                        else:
                            print('  Target not reached by both engines: headroom result, not a matched-delivery CPU comparison.',flush=True)
finally:
    for name in reversed(created):sp.run(['ip','netns','del',name])
print(f'CSV: {root/"results.csv"}; raw: {logs}',flush=True)
raise SystemExit(bool(errors))
