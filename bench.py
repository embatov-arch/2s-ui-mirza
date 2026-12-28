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
def test(p,tag,num,kind,down):
    name=kind+('-DN' if down else '-UP')
    args=['-R'] if down else []
    if kind!='TCP':
        args+=['-u','-b','8G' if kind=='GSRO8' else '1G','-l','1350','--pacing-timer','100']
        if kind.startswith('GSRO'): args+=['--gsro']
    d='rx' if down else 'tx'
    b=link(d)
    base=ticks(p)
    start=time.monotonic()
    res=sp.run(['ip','netns','exec',C,'setpriv','--reuid=65534','--regid=65534','--clear-groups',I,'-c',server,'-t','2','-J',*args],capture_output=True,timeout=6)
    elapsed=time.monotonic()-start
    cpu=(ticks(p)-base)*100/os.sysconf('SC_CLK_TCK')/elapsed
    Path(f'{num}-{name}.json').write_bytes(res.stdout)
    if res.stderr:print(res.stderr.decode(errors='replace')[-350:])
    doc=json.loads(res.stdout)
    if res.returncode or doc.get('error'):raise RuntimeError(doc.get('error','iperf failed'))
    e=doc['end']
    r=e.get('sum_received') or e['sum']
    tx=e['sum_sent']
    if not r['bytes'] or link(d)-b<.9*r['bytes']: raise RuntimeError('TUN counter mismatch '+name)
    if kind=='TCP': metric=tx['retransmits']
    else:
        metric=r.get('lost_percent',e.get('sum',{}).get('lost_percent'))
        if metric is None or metric<0: raise RuntimeError('No UDP loss metric')
    row=(tag,name,r['bits_per_second']/1e9,cpu,metric,tx['bits_per_second']/1e9)
    print('%s %-9s RX %.3f CPU %.1f metric %.5f TX %.3f'%row,flush=True)
    with open('rows.jsonl','a') as f: print(json.dumps(row),file=f)
    return row
def summary(rows):
    print('R1 -> BOX   RX Gbit/s   process CPU%   TCP Retr / UDP loss%')
    for m in dict.fromkeys(r[1] for r in rows):
        a,b=[r for r in rows if r[1]==m]
        if (a[0],b[0])!=('R1','BOX'):raise RuntimeError('missing result')
        loss=not m.startswith('TCP') and max(a[4],b[4])>0
        print('%-9s'%m,*[f'{a[k]:.{n}f}->{b[k]:.{n}f}' for k,n in [(2,3),(3,1),(4,5)]],'LOSS' if loss else '')
def bench():
    created=[]
    srv=None
    rows=[]
    for sig in (signal.SIGTERM,signal.SIGHUP):
        signal.signal(sig,lambda *args:sys.exit(130))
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
        srv=proc(S,'server.log',I,'-s','-B',server)
        for j,tag in enumerate(['R1','BOX'],1):
            log=f'engine-{j}.log'
            args=['./reference','run','-c','lab.json'] if tag=='R1' else ['./integrated']
            p=proc(C,log,*args)
            try:
                time.sleep(1)
                if p.poll()!=None or srv.poll()!=None: raise RuntimeError('startup, see '+log+' or server.log')
                ip(C,'route','replace',server+'/32','dev','tun0','src','172.19.0.1','table','200')
                for uid,dev in [('65534','tun0'),('0','eth0')]:
                    if 'dev '+dev not in ip(C,'route','get',server,'uid',uid):
                        raise RuntimeError('incorrect route')
                for mode in ('TCP','UDP1','GSRO8'):
                    for down in (False,True):rows.append(test(p,tag,j,mode,down))
            finally:
                rc=stop(p)
                output=Path(log).read_text(errors='replace')
                print(output[-1100:],flush=True)
            if rc:raise RuntimeError(f'{tag} exit {rc}')
            if tag=='BOX':
                m=re.search(r'BRIDGE tcp=(\d+) udp=(\d+) errors=(\d+) pending=(\d+)',output)
                if not m or int(m[1])<8 or int(m[2])<4 or int(m[3]) or int(m[4]):
                    raise RuntimeError('direct bridge counters failed')
        with open('summary','w') as f:
            from contextlib import redirect_stdout
            with redirect_stdout(f):summary(rows)
    finally:
        stop(srv)
        for ns in reversed(created):sp.run(['ip','netns','del',ns],check=False)
if __name__=='__main__':bench()
