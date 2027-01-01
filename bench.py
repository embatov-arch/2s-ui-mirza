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
def link(d,ns=C,dev='tun0'):
    x=json.loads(ip(ns,'-j','-s','link','show',dev))[0]
    return (x.get('stats64') or x['stats'])[d]['bytes']
def ticks(p):
    fields=Path('/proc',str(p.pid),'stat').read_text().rsplit(')',1)[1].split()
    return int(fields[11])+int(fields[12])
# The two-route invocation is the workflow performance entry point.
cpu_run = sys.argv[2:] == ['bridge','router']
profile = cpu_run or sys.argv[2:] == ['throughput']
variants={'ss':'shadowsocks','hy2':'hysteria2','tuic':'tuic','trojan':'trojan','gecko':'gecko'}
tuic_ab = Path('tuic-ab.txt').is_file()
if tuic_ab and cpu_run:
    variants['ngtcp2']='tuic'
tunnels = ('vless',*variants)
proxy = None
def counters(tag, down):
    d = 'rx' if down else 'tx'
    values = dict(tun=link(d), client_eth=link(d,C,'eth0'),
                  server_eth=link('tx' if down else 'rx',S,'eth0'))
    if tag in tunnels:
        values['server_lo'] = link('rx',S,'lo')
    return values

def configs(tag):
    client=json.loads(Path('box.json').read_text())
    remote=json.loads(Path('peer.json').read_text())
    if cpu_run:
        for cfg in (client,remote):
            cfg['experimental']={'debug':{'listen':'127.0.0.1:16060'}}
    if tag=='policy' or tag in variants:
        import secrets, uuid
        run('openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1',
            '-nodes','-days','1','-subj','/CN=r1.test','-addext','subjectAltName=DNS:r1.test',
            '-keyout','lab.key','-out','lab.crt')
        # Reuse the same protocol settings as the two-session integrity check.
        selected=variants.values() if tag=='policy' else [variants[tag]]
        for index, variant in enumerate(selected):
            proto = 'hysteria2' if variant=='gecko' else variant
            port = 19194 + index
            name = 'batch-' + variant
            password = secrets.token_urlsafe(24)
            out = dict(type=proto, tag=name, server=server, server_port=port, password=password)
            inc = dict(type=proto, tag=name+'-in', listen=server, listen_port=port)
            if proto == 'shadowsocks':
                out['method']='aes-128-gcm'
                inc.update(method=out['method'],password=password)
            else:
                user=dict(name='test', password=password)
                if proto=='tuic':
                    user['uuid']=out['uuid']=str(uuid.uuid4())
                if proto=='hysteria2':
                    inc['obfs']=out['obfs']=dict(type='gecko' if variant=='gecko' else 'salamander',password=secrets.token_urlsafe(24))
                inc.update(users=[user], tls=dict(enabled=True,certificate_path='lab.crt',key_path='lab.key'))
                out['tls']=dict(enabled=True,server_name='r1.test',certificate_path='lab.crt')
            if tuic_ab and proto=='tuic':
                inc['tls']['alpn']=out['tls']['alpn']=['h3']
                inc['congestion_control']=out['congestion_control']='bbr'
                out['udp_relay_mode']='native'
            client['outbounds'].append(out)
            remote['inbounds'].append(inc)
            port=19204+index if tag=='policy' else 5201
            client['route']['rules'].insert(0,dict(port=port,action='route',outbound=name))
    if tag=='vless':
        client['route']['rules'].insert(0,dict(port=5201,action='route',outbound='peer'))
    for cfg,path in [(client,'client-run.json'),(remote,'server-run.json')]:
        Path(path).write_text(json.dumps(cfg))
        run('./sing-box','check','-c',path)

def start_profiles(name):
    jobs=[]
    for ns,side in [(C,'client')]+([(S,'server')] if proxy else []):
        path=Path(name+'-'+side+'.pprof')
        job=sp.Popen(['ip','netns','exec',ns,'curl','--noproxy','*','-fsS','--max-time','7',
                      'http://127.0.0.1:16060/debug/pprof/profile?seconds=3','-o',str(path)])
        jobs.append((job,path))
    return jobs

profiles=[]

def collect_profiles(jobs):
    # Save the gzip payload under the workflow's artifact glob before analysis.
    for job,path in jobs:
        if job.wait()!=0 or not path.is_file():
            failed.append(str(path))
            continue
        profiles.append(path.rename(str(path)+'.gz.log'))

def analyze_profiles():
    import shutil
    tools=sorted(Path('/opt/hostedtoolcache/go').glob('*/x64/pkg/tool/linux_amd64/pprof'))
    tool=[str(tools[-1])] if tools else [shutil.which('go') or '/usr/local/go/bin/go','tool','pprof']
    for path in profiles:
        name=path.name.removesuffix('.gz.log')
        with Path(name+'.txt.log').open('w') as log:
            for order in ['-flat','-cum']:
                try:
                    result=sp.run([*tool,'-top',order,'-nodecount=30','./sing-box',str(path)],
                                  text=True,capture_output=True,timeout=60)
                    log.write(result.stdout+result.stderr)
                    result.check_returncode()
                except (sp.SubprocessError,OSError) as exc:
                    failed.append((name,order))
                    with open('summary','a') as out:
                        print('PROFILE ERROR',name,order,str(exc),file=out)
                    continue
                with open('summary','a') as out:
                    print(name,order,file=out)
                    print(*result.stdout.splitlines()[:12],sep='\\n',file=out)

def test(engine,peer,tag,kind,down,parallel=1,rate=0,seconds=3):
    direction='DN' if down else 'UP'
    name=f'{tag}-{kind}-P{parallel}-{rate}M-{seconds}s-{direction}'
    args=['-p','5201','-P',str(parallel)]
    if down: args+=['-R']
    if kind!='TCP':
        args+=['-u','-b',f'{rate}M' if rate else '0','-l','1350']
        if rate:args+=['--pacing-timer','100']
        if kind=='GSRO':args+=['--gsro']
    cmd=['ip','netns','exec',C]
    if tag!='raw':cmd+=['setpriv','--reuid=65534','--regid=65534','--clear-groups']
    cmd+=[I,'-c',server,'-t',str(seconds),'-J',*args]
    d='rx' if down else 'tx'
    before=counters(tag,down)
    workers=[engine,peer]+([proxy] if proxy else [])
    base=list(map(ticks,workers))
    jobs=start_profiles(name) if cpu_run else []
    start=time.monotonic()
    try:
        res=sp.run(cmd,capture_output=True,timeout=seconds+12)
    finally:
        elapsed=time.monotonic()-start
        final_ticks=list(map(ticks,workers))
        after=counters(tag,down)
        collect_profiles(jobs)
    cpu=[(t-n)*100/os.sysconf('SC_CLK_TCK')/elapsed for t,n in zip(final_ticks,base)]
    Path(name+'.json').write_bytes(res.stdout)
    if res.stderr:print(res.stderr.decode(errors='replace')[-350:])
    doc=json.loads(res.stdout)
    if res.returncode or doc.get('error'):raise RuntimeError(name+': '+doc.get('error','iperf failed'))
    e=doc['end']
    r=e.get('sum_received') or e['sum']
    tx=e['sum_sent']
    delta=after['tun']-before['tun']
    rates={k:(after[k]-v)*8/elapsed/1e9 for k,v in before.items()}
    if tag in tunnels and (after['server_lo']-before['server_lo'] < .85*r['bytes'] or rates['server_eth']<=0):
        raise RuntimeError('missing tunnel traffic '+name)
    if not r['bytes'] or (tag!='raw' and delta<.9*r['bytes']) or (tag=='raw' and delta>65536):
        raise RuntimeError('TUN counter mismatch '+name)
    if kind=='TCP':metric=tx['retransmits']
    else:
        metric=r.get('lost_percent',e.get('sum',{}).get('lost_percent'))
        if metric is None or metric<0: raise RuntimeError('No UDP loss metric')
    row=dict(route=tag,mode=kind,direction=direction,streams=parallel,mbps=rate,seconds=seconds,
             rx=r['bits_per_second']/1e9,tx=tx['bits_per_second']/1e9,client_cpu=cpu[0],
             peer_cpu=cpu[1],iperf_server_cpu=cpu[1],proxy_cpu=cpu[2] if proxy else 0,interfaces_gbps=rates,elapsed=elapsed,metric=metric,tun_bytes=delta)
    if kind!='TCP':
        # iperf's receiver packet sequence counter can include gaps.
        # Payload bytes give delivered datagrams for this fixed-length run.
        row.update(sent_datagrams=tx['packets'],received_datagrams=r['bytes']//1350,
                   receiver_bytes=r['bytes'],iperf_lost=r['lost_packets'],jitter_ms=r['jitter_ms'])
    print(name,'RX %.3f TX %.3f CPU %.1f + %.1f metric %.5f'%(row['rx'],row['tx'],*cpu[:2],metric),flush=True)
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

def report_native(label,log,case):
    # A client may redial. Sum all sessions and retain maxima for peak widths.
    stats={}
    for key,value in re.findall(r'^([A-Z][A-Z_0-9]+)=(\d+)$',log,re.M):
        n=int(value)
        stats[key]=max(stats.get(key,0),n) if key.endswith('_PEAK') else stats.get(key,0)+n
    if 'MIRZAQUIC_NATIVE_SESSION=OK' not in log or not stats.get('IO_AGGREGATE'):
        raise RuntimeError('missing ngtcp2 session or native aggregation')
    with open('summary','a') as f:
        for key in ('VTX','VRX'):
            n=stats.get(key+'_FRAMES',0)
            batches=stats.get(key+'_BATCHES',0)
            print(label,'client',key,'frames',n,'batches',batches,
                  'mean',round(n/batches,3) if batches else '-','peak',stats.get(key+'_PEAK'),
                  'attempts',stats.get(key+'_CALLS'),file=f)
        print(label,'native',*(f'{k}={v}' for k,v in sorted(stats.items()) if not k.startswith(('VTX_','VRX_'))),
              'VTX_PARTIAL='+str(stats.get('VTX_PARTIAL')),file=f)
    if not stats.get('TX_PACKETS') or not stats.get('RX_PACKETS'):
        raise RuntimeError('missing native socket counters')
    for key in (('VTX','VRX') if case is None else (('VRX',) if case[1] else ('VTX',))):
        if not stats.get(key+'_FRAMES'):
            raise RuntimeError('missing native '+key+' frames')
    if case is None:
        if stats['VTX_PEAK']<=1:raise RuntimeError('no multi-frame admission')
        if stats.get('NATIVE_RX_DROPS') or stats.get('MIRZAQUIC_UDP_DEMUX_DROPS'):
            raise RuntimeError('dropped echo datagrams')

def bench(tag,case=None):
    global proxy
    proxy=None
    label=tag if case is None else tag+'-'+case[0]+('-DN' if case[1] else '-UP')
    native_client=tuic_ab and tag in ('ngtcp2','policy')
    os.environ['R1_LAB']='ngtcp2' if native_client else ('native' if tag=='raw' else tag)
    if native_client:
        os.environ.update(MQ_IO='batch',MQ_IO_REPORT='1')
    created=[]
    children=[]
    rows=[]
    for sig in (signal.SIGTERM,signal.SIGHUP):
        signal.signal(sig,lambda *args:sys.exit(130))
    def spawn(ns,name,*cmd):
        p=proc(ns,label+'-'+name+'.log',*cmd)
        children.append((p,name))
        return p
    try:
        configs(tag)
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
        peer=None if tag=='policy' else spawn(S,'iperf',I,'-s','-B',server,'-p','5201')
        if tag in tunnels:
            proxy=spawn(S,'peer','env','R1_LAB=peer','./sing-box','run','-c','server-run.json')
        if tag=='policy' or (tag=='router' and not profile):
            spawn(S,'peer','./sing-box','run','-c','server-run.json')
            spawn(S,'echo','python3','-B','-u','probe.py','server')
        p=spawn(C,'engine','./sing-box','run','-c','client-run.json')
        time.sleep(1)
        for child,name in children:
            if child.poll()!=None:raise RuntimeError('startup: '+name)
        ip(C,'route','replace',server+'/32','dev','tun0','src','172.19.0.1','table','200')
        for uid,dev in [('65534','tun0'),('0','eth0')]:
            if 'dev '+dev not in ip(C,'route','get',server,'uid',uid):
                raise RuntimeError('incorrect route')
        for down in (() if tag=='policy' else (False,True)):
            if profile:
                for kind in (('UDP','GSRO') if cpu_run else ('TCP','UDP','GSRO')):
                    try:
                        if case is not None and (kind,down)!=case:continue
                        row=test(p,peer,tag,kind,down,seconds=4 if cpu_run else 3,rate=0)
                        rows.append(row)
                        record(row)
                    except (sp.TimeoutExpired,RuntimeError,ValueError,KeyError) as err:
                        failed.append((tag,kind,down))
                        with open('summary','a') as f: print('FAILED',tag,kind,down,str(err)[:160],file=f)
                continue
            for streams in (1,4):
                rows.append(test(p,peer,tag,'TCP',down,parallel=streams,seconds=4))
            for kind in ('UDP','GSRO'):
                try:
                    rows.extend(sweep(p,peer,tag,kind,down))
                except (sp.TimeoutExpired,RuntimeError,ValueError) as err:
                    print('INCOMPLETE',tag,kind,down,err,flush=True)
                    with open('summary','a') as f:print('INCOMPLETE',tag,kind,down,err,file=f)
                    failed.append(tag+'-'+kind+'-'+str(down))
        # A short functional check only. Keep protocol traffic out of iperf timings.
        if tag=='policy' or (tag=='router' and not profile):
            try:
                sp.run(['ip','netns','exec',C,'setpriv','--reuid=65534','--regid=65534','--clear-groups',
                        'python3','-I','-u','-c',Path('probe.py').read_text(),'client',tag],check=True,timeout=15)
            except sp.SubprocessError as err:
                failed.append('router-probe')
                with open('summary','a') as f:print('FAILED router probe',type(err).__name__,file=f)
    finally:
        for path in ('client-run.json','server-run.json','lab.key','lab.crt'):
            Path(path).unlink(missing_ok=True)
        for child,name in reversed(children):
            status=stop(child)
            if name=='engine':
                print(name,status,Path(label+'-'+name+'.log').read_text(errors='replace')[-1600:])
            if name=='engine':rc=status
        for ns in reversed(created):sp.run(['ip','netns','del',ns],check=False)
    output=Path(label+'-engine.log').read_text(errors='replace')
    if native_client:
        report_native(label,output,case)
    elif tuic_ab and 'MIRZAQUIC_NATIVE_SESSION=OK' in output:
        raise RuntimeError('unexpected native session in control group')
    if case is not None:
        peer_output=Path(label+'-peer.log').read_text(errors='replace')
        if tuic_ab:
            handoff=re.search(r'R1_PROTOCOL writes=(\d+) sent=(\d+) reads=(\d+) received=(\d+)',output)
            if not handoff:raise RuntimeError('missing R1 handoff counters')
            writes,sent,reads,received=map(int,handoff.groups())
            ops,packets=(reads,received) if case[1] else (writes,sent)
            if not ops or packets<=ops:
                failed.append((label,'no multi-datagram R1 handoff'))
            with open('summary','a') as f:
                print(label,'R1 datagrams',packets,'R1 batches',ops,
                      'datagrams per batch',round(packets/ops,3) if ops else '-',file=f)
        if tag in ('hy2','tuic','ngtcp2','gecko'):
            family='tuic' if tag in ('tuic','ngtcp2') else 'hy2'
            with open('summary','a') as f:
                # UP is received by the server, DN by the R1 client.
                for side,log in [('client',output),('server',peer_output)]:
                    if native_client and side=='client':continue
                    peak=re.search(r'R1_QUIC_RX [^\n]+',log)
                    socket=re.search(r'R1_TRANSPORT [^\n]+',log)
                    if socket and side=='server':print(label,side,socket[0],file=f)
                    if not peak:
                        failed.append((label,side,'no receive counters'))
                        print(label,side,'missing receive counters',file=f)
                        continue
                    totals={k:int(v) for k,v in re.findall(r'(\w+)=(\d+)',peak[0])}
                    reads=totals[family+'_reads']
                    frames=totals[family+'_frames']
                    if side==('client' if case[1] else 'server') and not frames:
                        failed.append((label,side,'no DATAGRAM frames'))
                    print(label,side,'frames',frames,'reads',reads,'mean',round(frames/reads,3) if reads else '-',
                          'peak',totals[family+'_peak'],'batches_gt16',totals[family+'_over16'],
                          'queue_drops',totals['queue_drops'],'session_drops',totals[family+'_session_drops'],
                          'submitted',totals.get(family+'_submitted','-'),'fragmented',totals.get(family+'_fragmented','-'),
                          'queued_frames',totals.get(family+'_queued_frames','-'),file=f)
    m=re.search(r'BRIDGE tcp=(\d+) udp=(\d+) errors=(\d+) pending=(\d+)',output)
    counts=re.search(r'ROUTER direct=(\d+) routed_tcp=(\d+) routed_udp=(\d+)',output)
    if rc or not m or int(m[3]) or int(m[4]) or not counts:
        raise RuntimeError('invalid bridge counters or shutdown')
    direct,tcp,udp=map(int,counts.groups())
    if tag in ('native','raw'):
        if any((direct,tcp,udp,int(m[1]),int(m[2]))):raise RuntimeError('unexpected Go traffic')
    elif tag=='policy':
        if not (direct and tcp and udp):raise RuntimeError('policy path mismatch')
        proto = re.search(r'R1_PROTOCOL writes=(\d+) sent=(\d+) reads=(\d+) received=(\d+)', output)
        if not proto or int(proto[2]) <= int(proto[1]) or not int(proto[4]):
            raise RuntimeError('missing real multi-datagram handoff or reply')
        rx=re.search(r'R1_QUIC_RX [^\n]+',output)
        if not rx:raise RuntimeError('missing QUIC receive counters')
        totals={k:int(v) for k,v in re.findall(r'(\w+)=(\d+)',rx[0])}
        for family in (('hy2',) if native_client else ('hy2','tuic')):
            if not 0 < totals[family+'_reads'] <= totals[family+'_frames']:
                raise RuntimeError('missing '+family+' receive path')
        if any(totals[k] for k in ('hy2_session_drops','tuic_session_drops','queue_drops')):
            raise RuntimeError('unexpected QUIC queue drops: '+rx[0])
        for kind in ['shadowsocks','hysteria2','tuic','trojan','gecko']:
            if 'batch-'+kind not in output:raise RuntimeError('missing '+kind)
        if '19203 (' in Path('policy-echo.log').read_text():raise RuntimeError('reject reached echo')
    elif tag in tunnels:
        if direct or not tcp or not udp:raise RuntimeError('proxy handoff mismatch')
        expected='vless[peer]' if tag=='vless' else 'batch-'+variants[tag]
        if expected not in re.sub(r'\x1b\[[0-9;]*m','',output):raise RuntimeError('missing outbound '+expected)
    elif tag=='fast':
        if not direct or tcp or udp:raise RuntimeError('fast path mismatch')
    else:
        if direct or not tcp or not udp:raise RuntimeError('handoff mismatch')
        for kind in ('Connection','PacketConnection'):
            if 'LAB '+tag+' '+kind not in output:raise RuntimeError('missing '+tag+' '+kind)
    shared=re.search(r'SHARED [^\n]+',output)
    if not shared: raise RuntimeError('missing shared buffer counters')
    stats={k:int(v) for k,v in re.findall(r'(\w+)=(\d+)',shared[0])}
    with open('summary','a') as f:
        print(tag,shared[0],file=f)
        for line in output.splitlines():
            if 'R1_TRANSPORT ' in line or 'R1_PROTOCOL ' in line or 'R1_QUIC_RX ' in line: print(label,line,file=f)
        print(label,counts[0],m[0],file=f)
        for down in (() if profile else ('UP','DN')):
            for mode in ('TCP','UDP','GSRO'):
                group=[r for r in rows if r['direction']==down and r['mode']==mode]
                if not group:continue
                peak=max(group,key=lambda r:r['rx'])
                ok=[r['rx'] for r in group if r['seconds']==5 and r['metric']<=.1]
                stable=f'{max(ok):.3f}' if ok else '-'
                print(f"{tag:7} {mode:5} {down} {peak['rx']:8.3f} {stable:>9} {peak['metric']:10.4f} {peak['client_cpu']:6.1f}",file=f)
    if stats['held'] or 'unreclaimed reply slots' in output:
        raise RuntimeError('buffers still held after shutdown')
    if tag in ('bridge','router'):
        missing=[key for key in ('spans','replies','tcp_up','tcp_down','udp_up','udp_down') if not (cpu_run and key.startswith('tcp_')) and not stats[key]]
        if missing:raise RuntimeError('shared path inactive: '+','.join(missing))
        if tag=='bridge' and stats['copied_bytes']:
            raise RuntimeError('scalar copy in bridge benchmark')
paths=['raw','native','fast','bridge','router','vless','ss']
def record(r):
    net=r['interfaces_gbps']
    with open('summary','a') as f:
        print(f"{r['route']:7} {r['mode']:4} {r['direction']} {r['tx']:7.3f} {r['rx']:7.3f} {r['metric']:9.3f} "
              f"{r['client_cpu']:6.1f} {r['proxy_cpu']:6.1f} {r['iperf_server_cpu']:6.1f} "
              f"{net['tun']:7.3f} {net['client_eth']:7.3f} {net['server_eth']:7.3f} {net.get('server_lo',0):7.3f}",file=f)

def compare():
    data=[json.loads(line) for line in Path('rows.jsonl').read_text().splitlines()]
    by={(r['route'],r['mode'],r['direction']):r for r in data}
    with open('summary','a') as f:
        print('\\nReceiver Gbit/s by path. Delta = 100*(new RX / previous RX - 1). Negative = slower.',file=f)
        print('mode dir    raw  native   fast bridge router  vless     ss | native/raw bridge/native router/bridge vless/router ss/vless ss/raw',file=f)
        for mode in ('TCP','UDP','GSRO'):
            for d in ('UP','DN'):
                rows=[by.get((tag,mode,d)) for tag in paths]
                rx=[r['rx'] if r else None for r in rows]
                def change(i,j):
                    return f'{100*(rx[i]/rx[j]-1):+.1f}%' if rx[i] and rx[j] else '-'
                print(f'{mode:4} {d}',*(f'{v:6.3f}' if v else '     -' for v in rx),'|',
                      *(change(i,j) for i,j in [(1,0),(3,1),(4,3),(5,4),(6,5),(6,0)]),file=f)
        print('UDP is uncapped load, not loss-free capacity. GSRO = iperf --gsro, not proof of offload at every hop.',file=f)
        print('Interface rates include headers and setup time. Proxy CPU = server sing-box. VLESS vs SS includes framing differences.',file=f)

if __name__=='__main__':
    Path('rows.jsonl').write_text('')
    Path('summary').write_text('Gbit/s: path mode dir peak_RX confirmed_5s_loss<=0.1% peak_retr_or_loss% engine_CPU%\n')
    if profile:
        Path('summary').write_text('Linux netns / 1 stream / uncapped 3 s / Shadowsocks AES-128-GCM / VLESS without TLS\\n'
            'raw=Linux native=R1 fast=prepared Direct bridge=shared+conn manager router=full Direct vless/ss=two endpoints\\n'
            'Gbit/s, metric=TCP retransmits or UDP loss %, CPU %=one core per 100, interfaces in client-to-server order (reverse for DN)\\n'
            'path    mode    TX      RX      metric   CPUc   CPUs  iperfS     TUN    cEth    sEth     sLo\\n')
    if cpu_run:
        paths=['tuic','ngtcp2'] if tuic_ab else ['bridge','router',*variants]
        Path('summary').write_text('Linux netns / iperf3 -u -b 0 / 1350 bytes / 4 s per case / 1 stream / both directions\n'
            'GSRO is an iperf endpoint option. Socket group counters are separate. RX is delivered payload under overload.\n'
            'path mode dir TX_Gbps RX_Gbps loss_pct clientCPU proxyCPU iperfCPU TUN clientEth serverEth serverLo\n')
    if tuic_ab and cpu_run:
        with open('summary','a') as out:
            print('TUIC v5 / BBR / h3 / native DATAGRAM / server quic-go for both clients',file=out)
            print('tuic=R1 quic-go client, ngtcp2=MirzaQUIC client',Path('tuic-ab.txt').read_text().strip(),file=out)
    failed=[]
    for tag in (paths if profile else sys.argv[2:] or paths[:5]):
        if tag not in paths+['policy']: sys.exit('invalid mode')
        # One process pair per protocol/mode/direction keeps queue and
        # socket counts attributable to exactly one uncapped iperf run.
        cases=[(kind,down) for down in (False,True) for kind in ('UDP','GSRO')] if cpu_run and tag in variants else [None]
        for case in cases:
            try:bench(tag,case)
            except Exception as e:
                import traceback
                traceback.print_exc()
                failed.append((tag,case))
                with open('summary','a') as f:print(tag,case,'FAILED',str(e)[:160],file=f)
    if cpu_run:
        with open('summary','a') as out:
            print('path mode dir sent received iperf_lost loss_pct TX_Gbps RX_Gbps clientCPU proxyCPU clientCPU_sec_per_Gbit',file=out)
            for line in Path('rows.jsonl').read_text().splitlines():
                r=json.loads(line)
                print(r['route'],r['mode'],r['direction'],r['sent_datagrams'],r['received_datagrams'],r['iperf_lost'],
                      *(round(r[k],4) for k in ('metric','tx','rx','client_cpu','proxy_cpu')),
                      round(r['client_cpu']/100/r['rx'],3) if r['rx'] else '-',file=out)
            if tuic_ab:
                results=[json.loads(line) for line in Path('rows.jsonl').read_text().splitlines()]
                by={(r['route'],r['mode'],r['direction']):r for r in results}
                print('mode dir RX_quicgo RX_ngtcp2 delta_RX_pct loss_quicgo loss_ngtcp2 client_CPU_s/Gbit_quicgo client_CPU_s/Gbit_ngtcp2',file=out)
                for mode in ('UDP','GSRO'):
                    for direction in ('UP','DN'):
                        pair=[by.get((tag,mode,direction)) for tag in ('tuic','ngtcp2')]
                        if not all(pair):
                            failed.append(('incomplete TUIC comparison',mode,direction))
                            continue
                        q,n=pair
                        print(mode,direction,*(round(v,4) for v in (q['rx'],n['rx'],100*(n['rx']/q['rx']-1),
                              q['metric'],n['metric'],q['client_cpu']/100/q['rx'],n['client_cpu']/100/n['rx'])),file=out)
        analyze_profiles()
    elif profile:compare()
    print(Path('summary').read_text())
    if failed:sys.exit('Incomplete: '+str(failed))
