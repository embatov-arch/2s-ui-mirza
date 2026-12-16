#!/usr/bin/env python3
"""One existing binary, isolated local TUN/veth path; no production traffic."""
import argparse, csv, json, os, pathlib, signal, subprocess as sp, time
P=argparse.ArgumentParser()
P.add_argument('--binary',type=pathlib.Path,required=True)
P.add_argument('--out',type=pathlib.Path,required=True)
P.add_argument('--self-test',action='store_true')
a=P.parse_args(); BIN=a.binary.resolve(); OUT=a.out.resolve()
PROXIES=('direct','shadowsocks','anytls','tuic','hysteria2')
RATES=(5,10,50,100); SECONDS=4
A,B,C=(f'mqt{os.getpid()}{x}' for x in 'abc')
SERVER='198.18.11.2'; TARGET='198.19.11.2'; MARK=4242
ENV={k:v for k,v in os.environ.items() if not k.startswith('MQ_') and k!='GOMAXPROCS'}
HZ=os.sysconf('SC_CLK_TCK'); namespaces=[]; children=[]

def configs(proxy,cert,key):
    pw='mirza-local-test-only'; uid='11223344-5566-4788-99aa-bbccddeeff01'
    tls={'enabled':True,'certificate_path':str(cert)}
    st={**tls,'key_path':str(key)}; ct={**tls,'server_name':'mirzaquic-test'}
    if proxy in ('tuic','hysteria2'): st['alpn']=ct['alpn']=['h3']
    i={'type':proxy,'tag':'server','listen':SERVER,'listen_port':5443}
    o={'type':proxy,'tag':'out','server':SERVER,'server_port':5443}
    if proxy=='direct':
        i=None; o={'type':'direct','tag':'out','routing_mark':MARK}
    elif proxy=='shadowsocks':
        i.update(method='aes-128-gcm',password=pw,network='tcp')
        o.update(method='aes-128-gcm',password=pw,network='tcp')
    elif proxy=='anytls':
        i.update(users=[{'name':'bench','password':pw}],tls=st)
        o.update(password=pw,tls=ct)
    elif proxy=='tuic':
        i.update(users=[{'name':'bench','uuid':uid,'password':pw}],congestion_control='bbr',auth_timeout='10s',zero_rtt_handshake=False,tls=st)
        o.update(uuid=uid,password=pw,congestion_control='bbr',udp_relay_mode='native',tls=ct)
    elif proxy=='hysteria2':
        i.update(users=[{'name':'bench','password':pw}],up_mbps=0,down_mbps=0,tls=st)
        o.update(password=pw,up_mbps=0,down_mbps=0,tls=ct)
    else: raise ValueError(proxy)
    sc=None if i is None else {'log':{'level':'warn'},'inbounds':[i],'outbounds':[{'type':'direct','tag':'direct'}],'route':{'final':'direct'}}
    cc={'log':{'level':'warn'},'inbounds':[{'type':'tun','tag':'tun','interface_name':'mqa0','address':['172.30.0.1/30'],'mtu':1500,'auto_route':False,'auto_redirect':False,'dns_mode':'disabled'}],'outbounds':[o],'route':{'final':'out'}}
    return sc,cc

# TCP on all five paths. Small UDP retest on the same host, including missing 5 Mbps.
# Profiles are separate, at two rates, only upload, for a short diagnostic run.
# 24 UDP points + 6 TCP regression points; separate short profiles.
BASE=[(p,'udp',r,d,False) for r in RATES for d in ('up','down') for p in ('direct','tuic','hysteria2')]
BASE += [(p,'tcp',100,d,False) for d in ('up','down') for p in ('direct','tuic','hysteria2')]
PROF=[(p,'udp',100,'up',True) for p in ('direct','tuic','hysteria2')]
if a.self_test:
    assert len(BASE)==30 and len(PROF)==3 and len(set(BASE+PROF))==33
    for p in PROXIES:
        sc,cc=configs(p,pathlib.Path('/tmp/cert.pem'),pathlib.Path('/tmp/key.pem'))
        assert cc['outbounds'][0]['type']==p
        assert (sc is None)==(p=='direct')
        json.dumps((sc,cc))
    print('TCP_AUDIT_MATRIX_SELFTEST=PASS');raise SystemExit

def cmd(*args,ns=None,check=True):
    argv=(['ip','netns','exec',ns] if ns else [])+list(map(str,args))
    r=sp.run(argv,text=True,stdout=sp.PIPE,stderr=sp.PIPE,env=ENV,timeout=20)
    if check and r.returncode:raise RuntimeError(f'{argv!r}: {r.stderr} {r.stdout}')
    return r

def ip(ns,*args,check=True):return cmd('ip','-n',ns,*args,check=check)

def launch(ns,args,path,profile=False):
    env=ENV.copy()
    if profile:
        env['MQ_CPU_PROFILE']=str(path.with_suffix('.cpu'))
        env['MQ_GRANT_SUMMARY']='1'
    with path.open('w') as f:
        p=sp.Popen(['ip','netns','exec',ns]+list(map(str,args)),stdout=f,stderr=sp.STDOUT,env=env)
    children.append(p);return p

def stop(p):
    if p.poll() is None:
        p.send_signal(signal.SIGTERM)
        try:p.wait(5)
        except sp.TimeoutExpired:p.kill();p.wait()

def wait_for(p,predicate,label):
    for _ in range(80):
        if p.poll() is not None:raise RuntimeError(f'{label} exited {p.returncode}')
        if predicate():return
        time.sleep(.1)
    raise RuntimeError(f'{label} not ready')

def snapshot(p):
    base=pathlib.Path(f'/proc/{p.pid}')
    s=(base/'stat').read_text().rsplit(')',1)[1].split()
    status=dict(line.split(':',1) for line in (base/'status').read_text().splitlines() if ':' in line)
    io=dict(line.split(':',1) for line in (base/'io').read_text().splitlines() if ':' in line)
    return {'user':int(s[11])/HZ,'system':int(s[12])/HZ,'rss_mib':int(status['VmRSS'].split()[0])/1024,'hwm_mib':int(status['VmHWM'].split()[0])/1024,'threads':int(status['Threads']),'read_write_calls':int(io['syscr'])+int(io['syscw'])}

def metrics(f,l,wall,bytes_):
    u=l['user']-f['user'];s=l['system']-f['system'];cpu=u+s
    return {'cpu_pct':round(100*cpu/wall,3),'user_pct':round(100*u/wall,3),'system_pct':round(100*s/wall,3),'cpu_s_per_gbit':round(cpu/(bytes_*8/1e9),5) if bytes_ else None,'rss_mib':l['rss_mib'],'hwm_mib':l['hwm_mib'],'threads':l['threads'],'read_write_calls':l['read_write_calls']-f['read_write_calls']}

def host():return list(map(int,pathlib.Path('/proc/stat').read_text().splitlines()[0].split()[1:9]))

def one(p,proto,rate,direction,profile,cert,key):
    folder=OUT/('profile' if profile else 'baseline')/f'{p}-{proto}-{rate}-{direction}'
    folder.mkdir(parents=True,exist_ok=False);ps=[];roles={}
    sc,cc=configs(p,cert,key)
    try:
        # Only direct-TUN requires forwarding in the isolated router.
        cmd('sysctl','-qw',f'net.ipv4.ip_forward={int(p=="direct")}',ns=B)
        # All checks run before timing. No silent protocol or direct fallback.
        if sc is not None:
            path=folder/'server.json';path.write_text(json.dumps(sc))
            cmd(BIN,'check','-c',path,ns=B)
            server=launch(B,[BIN,'run','-c',path],folder/'server.log',profile);ps.append(server);roles['server']=server
            sock='-lun' if p in ('tuic','hysteria2') else '-ltn'
            wait_for(server,lambda:':5443' in cmd('ss','-H',sock,ns=B).stdout,'proxy server')
        path=folder/'client.json';path.write_text(json.dumps(cc));cmd(BIN,'check','-c',path,ns=A)
        client=launch(A,[BIN,'run','-c',path],folder/'client.log',profile);ps.append(client);roles['client']=client
        wait_for(client,lambda:ip(A,'link','show','dev','mqa0',check=False).returncode==0,'TUN client')
        ip(A,'route','replace',TARGET+'/32','dev','mqa0')
        endpoint=launch(C,['iperf3','-s','-1','-J','-B',TARGET],folder/'iperf-server.json');ps.append(endpoint)
        wait_for(endpoint,lambda:':5201' in cmd('ss','-H','-ltn',ns=C).stdout,'iperf server')
        time.sleep(.2)
        before={k:snapshot(v) for k,v in roles.items()};h0=host();start=time.monotonic()
        args=['iperf3','-c',TARGET,'-J','-t',str(SECONDS),'-P','1','-b',f'{rate}M','--connect-timeout','5000']
        if proto=='udp':args+=['-u','-l','1100']
        if direction=='down':args+=['-R']
        app=launch(A,args,folder/'iperf-client.json');ps.append(app)
        app.wait(timeout=SECONDS+15);wall=time.monotonic()-start
        after={k:snapshot(v) for k,v in roles.items()};h1=host()
        assert app.returncode==0,(str(folder),app.returncode)
        endpoint.wait(timeout=10);assert endpoint.returncode==0
        j=json.loads((folder/'iperf-client.json').read_text());assert 'error' not in j,j.get('error')
        sent=j['end']['sum_sent'];rx=j['end']['sum_received'];n=int(rx['bytes']);received=rx['bits_per_second']/1e6
        loss=None
        if proto=='udp':
            loss=rx.get('lost_percent',j['end'].get('sum',{}).get('lost_percent'))
            if loss is None:raise RuntimeError('missing UDP receiver loss counters')
        if p=='tuic':
            assert 'MIRZAQUIC_PUREGO_SESSION=OK' in (folder/'client.log').read_text(),'missing native TUIC client proof'
            assert 'MIRZAQUIC_NATIVE_AUTH=OK' in (folder/'server.log').read_text(),'missing native TUIC server proof'
        d=[y-x for x,y in zip(h0,h1)];total=sum(d)
        row={'proxy':p,'traffic':proto,'target_mbps':rate,'direction':direction,'profile':profile,'received_mbps':round(received,4),'sent_mbps':round(sent['bits_per_second']/1e6,4),'loss_pct':loss,'tcp_retransmits':sent.get('retransmits') if proto=='tcp' else None,'receiver_target_reached':received>=rate*.98,'wall_s':round(wall,4),'host_busy_pct':round(100*(total-d[3]-d[4])/total,3) if total else None,**{k:metrics(before[k],after[k],wall,n) for k in roles}}
        row['process_cpu_pct']=round(sum(row[k]['cpu_pct'] for k in roles),3)
        (folder/'metrics.json').write_text(json.dumps(row,indent=2));print('TCP_AUDIT '+json.dumps(row),flush=True)
        return row
    finally:
        for p_ in reversed(ps):stop(p_)
        for f in folder.glob('*.json'):
            if f.name in ('client.json','server.json'):f.unlink()

def main():
    OUT.mkdir(parents=True,exist_ok=False)
    for ns in (A,B,C):cmd('ip','netns','add',ns);namespaces.append(ns);ip(ns,'link','set','lo','up')
    ip(A,'link','add','veth0','type','veth','peer','name','veth1','netns',B);ip(B,'link','add','veth2','type','veth','peer','name','veth3','netns',C)
    for ns,dev,addr in [(A,'veth0','198.18.11.1/30'),(B,'veth1','198.18.11.2/30'),(B,'veth2','198.19.11.1/30'),(C,'veth3','198.19.11.2/30')]:
        ip(ns,'addr','add',addr,'dev',dev);ip(ns,'link','set','dev',dev,'mtu','1500','up')
    ip(A,'route','add','default','via',SERVER);ip(C,'route','add','default','via','198.19.11.1')
    # Only the disposable router namespace forwards. The direct TUN outbound
    # uses a marked routing table to avoid recursively entering its own TUN.
    cmd('sysctl','-qw','net.ipv4.ip_forward=0',ns=B)
    ip(A,'route','add','default','via',SERVER,'dev','veth0','table','100')
    ip(A,'rule','add','fwmark',str(MARK),'lookup','100')
    cert=OUT/'cert.pem';key=OUT/'key.pem'
    cmd('openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-sha256','-nodes','-days','2','-subj','/CN=mirzaquic-test','-addext','subjectAltName=DNS:mirzaquic-test','-keyout',key,'-out',cert)
    (OUT/'metadata.json').write_text(json.dumps({'binary':cmd(BIN,'version').stdout,'iperf':cmd('iperf3','--version').stdout,'host':cmd('uname','-a').stdout,'rates':RATES,'seconds':SECONDS,'notes':'one repeat, 100% = one logical CPU; read_write_calls is proc io syscr+syscw, not total syscalls; direct has no proxy server; host kernel cost not attributed to process; profile runs separate'},indent=2))
    rows=[];errors=[]
    for case in BASE+PROF:
        try:rows.append(one(*case,cert,key))
        except Exception as e:
            error={'case':case,'error':str(e)};errors.append(error);print('TCP_AUDIT_ERROR '+json.dumps(error),flush=True)
        (OUT/'all.json').write_text(json.dumps(rows,indent=2));(OUT/'errors.json').write_text(json.dumps(errors,indent=2))
    cert.unlink();key.unlink()
    flat=[]
    for r in rows:
        if r['profile']:continue
        flat.append({**{k:v for k,v in r.items() if not isinstance(v,dict)},**{f'{k}_{f}':v for k in ('client','server') for f,v in r.get(k,{}).items()}})
    if flat:
        with (OUT/'baseline.csv').open('w') as f:
            w=csv.DictWriter(f,fieldnames=list(dict.fromkeys(k for r in flat for k in r)));w.writeheader();w.writerows(flat)
    misses=[r for r in rows if not r['receiver_target_reached']]
    print('MIRZA_TCP_AUDIT_COUNTS '+json.dumps({'baseline':len(flat),'profile':sum(r['profile'] for r in rows),'below_target':len(misses),'errors':len(errors)}),flush=True)
    assert not errors and len(rows)==len(BASE)+len(PROF),'incomplete measurements'
    assert not misses,'receiver target not reached'
    assert all(r['loss_pct'] is None or r['loss_pct']<=0.1 for r in rows),'UDP loss exceeds 0.1%'

try:main()
finally:
    for p in reversed(children):stop(p)
    for ns in reversed(namespaces):cmd('ip','netns','del',ns,check=False)
