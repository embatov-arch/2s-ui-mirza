import json,os,signal,subprocess as sp,sys,time,re
from pathlib import Path
C,S='rc'+str(os.getpid()),'rs'+str(os.getpid())
I=sys.argv[1]
server='10.88.0.1'
def run(*a):
    return sp.check_output(a,text=True,timeout=10).strip()
def ip(ns,*a): return run('ip','-n',ns,*a)
def proc(ns,logfile,*a):
    with open(logfile,'w') as f:
        return sp.Popen(['ip','netns','exec',ns,*a],stdout=f,stderr=sp.STDOUT)
def stop(p):
    if p is None: return
    if p.poll() is None: p.terminate()
    try: return p.wait(timeout=5)
    except sp.TimeoutExpired:
        p.kill()
        return p.wait()
def link(d):
    x=json.loads(ip(C,'-j','-s','link','show','tun0'))[0]
    return (x.get('stats64') or x['stats'])[d]['bytes']
def ticks(p):
    fields=Path('/proc',str(p.pid),'stat').read_text().rsplit(')',1)[1].split()
    return int(fields[11])+int(fields[12])
def test(engine,peer,tag,kind,down,parallel=1,rate=0,seconds=3):
    direction='DN' if down else 'UP'
    name=f'{tag}-{kind}-P{parallel}-{rate}M-{seconds}s-{direction}'
    args=['-p','5202' if tag=='vless' else '5201','-P',str(parallel)]
    if down: args+=['-R']
    if kind!='TCP':
        args+=['-u','-b',f'{rate}M' if rate else '0','-l','1350','--pacing-timer','100']
        if kind=='GSRO':args+=['--gsro']
    cmd=['ip','netns','exec',C]
    if tag!='raw':cmd+=['setpriv','--reuid=65534','--regid=65534','--clear-groups']
    cmd+=[I,'-c',server,'-t',str(seconds),'-J',*args]
    d='rx' if down else 'tx'
    b=link(d)
    base=ticks(engine),ticks(peer)
    start=time.monotonic()
    res=sp.run(cmd,capture_output=True,timeout=seconds+12)
    elapsed=time.monotonic()-start
    cpu=[(ticks(p)-n)*100/os.sysconf('SC_CLK_TCK')/elapsed for p,n in zip((engine,peer),base)]
    Path(name+'.json').write_bytes(res.stdout)
    if res.stderr:print(res.stderr.decode(errors='replace')[-350:])
    doc=json.loads(res.stdout)
    if res.returncode or doc.get('error'):raise RuntimeError(name+': '+doc.get('error','iperf failed'))
    e=doc['end']
    r=e.get('sum_received') or e['sum']
    tx=e['sum_sent']
    delta=link(d)-b
    if not r['bytes'] or (tag!='raw' and delta<.9*r['bytes']) or (tag=='raw' and delta>65536):
        raise RuntimeError('TUN counter mismatch '+name)
    if kind=='TCP':metric=tx['retransmits']
    else:
        metric=r.get('lost_percent',e.get('sum',{}).get('lost_percent'))
        if metric is None or metric<0: raise RuntimeError('No UDP loss metric')
    row=dict(route=tag,mode=kind,direction=direction,streams=parallel,mbps=rate,seconds=seconds,
             rx=r['bits_per_second']/1e9,tx=tx['bits_per_second']/1e9,client_cpu=cpu[0],
             peer_cpu=cpu[1],metric=metric,tun_bytes=delta)
    print(name,'RX %.3f TX %.3f CPU %.1f + %.1f metric %.5f'%(row['rx'],row['tx'],*cpu,metric),flush=True)
    with open('rows.jsonl','a') as f:print(json.dumps(row),file=f)
    return row

def sweep(engine,peer,tag,kind,down):
    # Establish uncapped RX first, then bracket the useful one-stream rate.
    rows=[test(engine,peer,tag,kind,down,seconds=2)]
    peak=rows[0]
    if peak['metric']<=0.1:
        repeat=test(engine,peer,tag,kind,down,seconds=5)
        rows.append(repeat)
        if repeat['metric']<=0.1:return rows
    lo,hi=0,max(1,round(peak['tx']*1000))
    target=max(1,min(hi,round(peak['rx']*900)))
    for _ in range(5):
        row=test(engine,peer,tag,kind,down,rate=target,seconds=2)
        rows.append(row)
        if row['metric']<=0.1 and row['rx']*1000>=target*.97:
            lo=target
        else:
            hi=target
        if hi-lo<=max(1,lo*.05):break
        target=(lo+hi)//2
    if lo:rows.append(test(engine,peer,tag,kind,down,rate=lo,seconds=5))
    return rows

def report(rows,counts,bridge,stats):
    with open('summary','w') as f:
        print('PASS direct, VLESS, GSO tail, DNS A/AAAA over UDP and TCP, reject',file=f)
        print(counts,bridge,stats,sep='\n',file=f)
        print('RX Gbit/s. UDP confirmed = 5 s with <=0.1% loss. Dash means unconfirmed.',file=f)
        print('Route   Mode  Dir   Peak   Confirmed   Peak TX   Retr/loss%  CPU client/peer at peak',file=f)
        for tag in ('raw','direct','vless'):
            for mode in ('TCP','UDP','GSRO'):
                for direction in ('UP','DN'):
                    group=[r for r in rows if (r['route'],r['mode'],r['direction'])==(tag,mode,direction)]
                    peak=max(group,key=lambda r:r['rx'])
                    confirmed=[r['rx'] for r in group if r['seconds']==5 and r['metric']<=0.1]
                    value=f'{max(confirmed):.3f}' if confirmed else '-'
                    print(f"{tag:7} {mode:5} {direction} {peak['rx']:8.3f} {value:>10} {peak['tx']:10.3f} {peak['metric']:11.4f} {peak['client_cpu']:7.1f}/{peak['peer_cpu']:.1f}",file=f)
        print('TCP RX Gbit/s by parallel streams (4 s)',file=f)
        for r in rows:
            if r['mode']=='TCP':
                print(f"{r['route']:7} {r['direction']} P{r['streams']} {r['rx']:8.3f} Retr {r['metric']}",file=f)

def bench():
    created=[]
    children=[]
    rows=[]
    for sig in (signal.SIGTERM,signal.SIGHUP):
        signal.signal(sig,lambda *args:sys.exit(130))
    def spawn(ns,name,*cmd):
        p=proc(ns,name+'.log',*cmd)
        children.append((p,name))
        return p
    try:
        for ns in [C,S]:
            run('ip','netns','add',ns)
            created.append(ns)
        ip(C,'link','add','eth0','type','veth','peer','name','other','netns',S)
        ip(S,'link','set','other','name','eth0')
        for ns,addr in [(C,'10.88.0.2'),(S,server)]:
            ip(ns,'link','set','lo','up')
            ip(ns,'addr','add',addr+'/24','dev','eth0')
            ip(ns,'link','set','eth0','up')
        ip(C,'route','add','default','via',server)
        ip(C,'rule','add','pref','100','uidrange','65534-65534','lookup','200')
        peer=spawn(S,'peer','./sing-box','run','-c','peer.json')
        spawn(S,'echo','python3','-u','probe.py','server')
        for port in ['5201','5202']:
            spawn(S,'iperf'+port,I,'-s','-B',server,'-p',port)
        p=spawn(C,'engine','./sing-box','run','-c','box.json')
        time.sleep(1)
        for child,name in children:
            if child.poll()!=None:raise RuntimeError('startup: '+name)
        ip(C,'route','replace',server+'/32','dev','tun0','src','172.19.0.1','table','200')
        for uid,dev in [('65534','tun0'),('0','eth0')]:
            if 'dev '+dev not in ip(C,'route','get',server,'uid',uid):
                raise RuntimeError('incorrect route')
        before=link('tx')
        sp.run(['ip','netns','exec',C,'setpriv','--reuid=65534','--regid=65534','--clear-groups','python3','-I','-u','-c',Path('probe.py').read_text(),'client'],check=True,timeout=12)
        if link('tx')<=before:raise RuntimeError('no TUN traffic')
        if ' 19203 ' in Path('echo.log').read_text():raise RuntimeError('reject reached server')
        for tag in ('raw','direct','vless'):
            for down in (False,True):
                for streams in (1,4):
                    rows.append(test(p,peer,tag,'TCP',down,parallel=streams,seconds=4))
                for kind in ('UDP','GSRO'):
                    rows.extend(sweep(p,peer,tag,kind,down))
    finally:
        for child,name in reversed(children):
            status=stop(child)
            if name in ('engine','peer','echo'):
                print(name,status,Path(name+'.log').read_text(errors='replace')[-1600:])
            if name=='engine':rc=status
        for ns in reversed(created):sp.run(['ip','netns','del',ns],check=False)
    output=Path('engine.log').read_text(errors='replace')
    m=re.search(r'BRIDGE tcp=(\d+) udp=(\d+) errors=(\d+) pending=(\d+)',output)
    counts=re.search(r'ROUTER direct=(\d+) routed_tcp=(\d+) routed_udp=(\d+)',output)
    if rc or not m or int(m[3]) or int(m[4]) or not counts or min(map(int,counts.groups()))<1:
        raise RuntimeError('router counters or shutdown failed')
    if ' 19203 ' in Path('echo.log').read_text():raise RuntimeError('reject reached server')
    stats=re.search(r'R1 rx_dropped=.*dns_hijacked=([0-9]+)',output)
    if not stats or int(stats[1]):raise RuntimeError('unexpected Zeptun DNS handling')
    report(rows,counts[0],m[0],stats[0])

if __name__=='__main__':bench()
