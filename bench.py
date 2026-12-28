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
    args=['-p','5201' if tag=='direct' else '5202']+(['-R'] if down else [])
    if kind!='TCP':
        args+=['-u','-b','8G' if kind=='GSRO8' else ('100M' if tag=='vless' else '1G'),'-l','1350','--pacing-timer','100']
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
        spawn(S,'peer','./integrated','-server','-config','peer.json')
        spawn(S,'echo','python3','-u','probe.py','server')
        for port in ['5201','5202']:
            spawn(S,'iperf'+port,I,'-s','-B',server,'-p',port)
        p=spawn(C,'engine','./integrated')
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
        for tag,modes in [('direct',('TCP','UDP1','GSRO8')),('vless',('TCP','UDP100M'))]:
            for mode in modes:
                for down in (False,True):rows.append(test(p,tag,tag,mode,down))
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
    with open('summary','w') as f:
        print('PASS direct, VLESS, GSO tail, DNS and reject',file=f)
        print(counts[0],m[0],file=f)
        print('Route   Test       RX Gbit/s  CPU %   TCP Retr / UDP loss %',file=f)
        for tag,name,rx,cpu,metric,tx in rows:
            print(f'{tag:7} {name:11} {rx:8.3f} {cpu:6.1f} {metric:12.5f}',file=f)
if __name__=='__main__':bench()
