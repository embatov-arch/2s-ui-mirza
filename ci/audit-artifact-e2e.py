#!/usr/bin/env python3
"""Exercise the packaged S-UI executable, not an independently built test core."""
import argparse, concurrent.futures, contextlib, http.server, json, os, pathlib, shutil, socket, sqlite3, struct, subprocess, tempfile, threading, time

ap=argparse.ArgumentParser()
ap.add_argument('binary', type=pathlib.Path)
ap.add_argument('--transport-options',action='store_true',help='also exercise explicit TUIC QUIC settings')
ap.add_argument('--internet', action='store_true', help='also require external HTTPS through each proxy')
ap.add_argument('--logs', type=pathlib.Path, default=pathlib.Path('mirza-e2e-logs'))
ap.add_argument('--client-netns',default='')
ap.add_argument('--server-address',default='127.0.0.1')
ap.add_argument('--client-address',default='127.0.0.1')
ap.add_argument('--reference',type=pathlib.Path)
ap.add_argument('--reference-side',choices=['client','server'])
a=ap.parse_args(); assert bool(a.reference)==bool(a.reference_side); binary=a.binary.resolve(); logs=a.logs.resolve(); logs.mkdir(parents=True,exist_ok=True)
assert binary.is_file(), binary
uid='b831381d-6324-4d53-ad4f-8cda48b30811'; payload=os.urandom(1024*1024)
reserved=set(); failures=[]
def port(kind=socket.SOCK_STREAM):
    while True:
        with socket.socket(socket.AF_INET,kind) as s:
            s.bind(('127.0.0.1',0)); p=s.getsockname()[1]
        if p not in reserved: reserved.add(p); return p

def put(c,k,v):
    cur=c.execute('update settings set value=? where key=?',(str(v),k))
    if cur.rowcount!=1: raise RuntimeError('missing setting '+k)

def blob(x): return json.dumps(x).encode()

def prepare(p):
    p.mkdir(); shutil.copy2(binary,p/'sui')
    lib=binary.parent/'libcronet.so'
    if lib.exists(): shutil.copy2(lib,p/lib.name)
    if os.getuid()==0:
        import pwd
        u=pwd.getpwnam('nobody'); os.chown(p,u.pw_uid,u.pw_gid)
        for f in p.iterdir(): os.chown(f,u.pw_uid,u.pw_gid)

def env(p): return {'PATH':os.environ.get('PATH','/usr/bin:/bin'),'HOME':str(p),'container':'mirza-e2e','LD_LIBRARY_PATH':str(p)}

@contextlib.contextmanager
def running(p,name):
    path=logs/(name+'.log')
    cmd=[str(a.reference.resolve()),'run','-c',str(p/'reference.json')] if (p/'reference.json').exists() else [str(p/'sui')]
    if os.getuid()==0:
        cmd=['setpriv','--reuid=nobody','--regid=nogroup','--clear-groups','--no-new-privs',*cmd]
    if a.client_netns and name.endswith('-client'):
        assert os.getuid()==0,'network namespace requires root'
        cmd=['ip','netns','exec',a.client_netns,*cmd]
    with path.open('w') as f:
        pr=subprocess.Popen(cmd,cwd=p,env=env(p),stdout=f,stderr=subprocess.STDOUT)
        try: yield pr,path
        finally:
            if pr.poll() is None: pr.terminate()
            try: pr.wait(timeout=5)
            except subprocess.TimeoutExpired: pr.kill(); pr.wait()

def wait_log(pr,path,needle,limit=15):
    end=time.monotonic()+limit
    while time.monotonic()<end:
        s=path.read_text(errors='replace')
        if needle in s: return
        if pr.poll() is not None or 'start sing-box err:' in s: break
        time.sleep(.1)
    raise RuntimeError(f'{path.name}: missing {needle!r}\n{path.read_text(errors="replace")}')

def exact(s,n):
    b=bytearray()
    while len(b)<n:
        v=s.recv(n-len(b))
        if not v: raise EOFError('SOCKS closed')
        b.extend(v)
    return bytes(b)

def udp_probe(proxy,target):
    with socket.create_connection((a.client_address,proxy),timeout=10) as c, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as u:
        c.sendall(b'\x05\x01\x00'); assert exact(c,2)==b'\x05\x00'
        c.sendall(b'\x05\x03\x00\x01'+b'\x00'*6)
        h=exact(c,4); assert h[:3]==b'\x05\x00\x00',h
        if h[3]==1: host=socket.inet_ntoa(exact(c,4))
        elif h[3]==3: host=exact(c,exact(c,1)[0]).decode()
        elif h[3]==4: host=socket.inet_ntop(socket.AF_INET6,exact(c,16))
        else: raise RuntimeError(h)
        if host in ('0.0.0.0','::'): host=a.client_address
        relay=(host,struct.unpack('!H',exact(c,2))[0]); u.settimeout(3)
        header=b'\x00\x00\x00\x01'+socket.inet_aton('127.0.0.1')+struct.pack('!H',target)
        for n in (64,1200,4096,4097,8192,9000):
            v=os.urandom(n);u.sendto(header+v,relay)
            try:
                got,_=u.recvfrom(65535)
                assert got==header+v,(n,len(got),got[:10])
                print('UDP PASS',label,n,flush=True)
            except (TimeoutError,AssertionError) as e:
                failures.append((label,n,type(e).__name__));print('UDP FAIL',label,n,type(e).__name__,flush=True)

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200);self.send_header('Content-Length',str(len(payload)));self.end_headers();self.wfile.write(payload)
    def log_message(self,*args): pass

with tempfile.TemporaryDirectory(prefix='mirza-e2e-') as tmp:
    root=pathlib.Path(tmp);root.chmod(0o755)
    cert=root/'cert.pem';key=root/'key.pem'
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(key),'-out',str(cert),'-days','1','-subj','/CN=t.example.com','-addext','subjectAltName=DNS:t.example.com'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    cert.chmod(0o644)
    if os.getuid()==0:
        import pwd
        u=pwd.getpwnam('nobody');os.chown(key,u.pw_uid,u.pw_gid)
    # Initialize separate seed database and immediately stop; never touch production.
    seed=root/'seed';prepare(seed)
    cmd=[str(seed/'sui'),'setting','-port',str(port()),'-subPort',str(port())]
    if os.getuid()==0:cmd=['setpriv','--reuid=nobody','--regid=nogroup','--clear-groups','--no-new-privs',*cmd]
    subprocess.run(cmd,cwd=seed,env=env(seed),check=True,stdout=subprocess.DEVNULL,timeout=20)
    http=http.server.ThreadingHTTPServer(('127.0.0.1',port()),Handler)
    threading.Thread(target=http.serve_forever,daemon=True).start()
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
        udp.bind(('127.0.0.1',0)); udp_port=udp.getsockname()[1]
        def echo():
            try:
                while True:
                    b,addr=udp.recvfrom(65535);udp.sendto(b,addr)
            except OSError: pass
        threading.Thread(target=echo,daemon=True).start()
        cases=[('tuic',False,False,'bbr',False),('hysteria2',False,False,'bbr',False),('hysteria2',True,False,'bbr',False),('tuic',False,False,'cubic',False),('tuic',False,False,'new_reno',False),('tuic',False,False,'bbr',True)]
        if a.transport_options:cases.append(('tuic',False,True,'bbr',False))
        cases.extend([('naive',False,False,'bbr',False),('naive',False,False,'bbr',True)])
        if a.reference: cases=[('tuic',False,False,'bbr',False),('hysteria2',False,False,'bbr',False),('hysteria2',True,False,'bbr',False),('naive',False,False,'bbr',False)]
        for mode,obfs,explicit,cc,uot in cases:
            label=mode+('-salamander' if obfs else '')+('-options' if explicit else '')+('-'+cc if cc!='bbr' else '')+('-uot' if uot else ''); print('TEST',label,flush=True)
            # For Naive only, uot selects TCP rather than QUIC; both use UoT.
            naive_tcp=mode=='naive' and uot
            if mode=='naive': label='naive-tcp' if naive_tcp else 'naive-quic'
            qp=port(socket.SOCK_STREAM if naive_tcp else socket.SOCK_DGRAM); sp=port(); dirs=[]
            for server in (True,False):
                p=root/(label+('-server' if server else '-client'));prepare(p);dirs.append(p)
                (p/'db').mkdir()
                with sqlite3.connect(seed/'db/s-ui.db') as c,sqlite3.connect(p/'db/s-ui.db') as d: c.backup(d)
                with sqlite3.connect(p/'db/s-ui.db') as c:
                    for table in ('inbounds','outbounds','clients'):c.execute('delete from '+table)
                    for k,v in [('webPort',port()),('subPort',port()),('webListen','127.0.0.1'),('subListen','127.0.0.1')]:put(c,k,v)
                    put(c,'config',json.dumps({'log':{'level':'debug'},'route':{'final':'direct' if server else 'proxy'}}))
                    tls={'enabled':True,'alpn':['h3'],'certificate_path':str(cert)}
                    user={'name':'test','password':'test'}
                    if mode=='tuic': user['uuid']=uid
                    if mode=='naive': user={'username':'test','password':'test'}
                    if server:
                        typ=mode;opts={'listen':a.server_address,'listen_port':qp,'tls':{**tls,'key_path':str(key)}}
                        if mode=='tuic':opts['congestion_control']=cc
                        if mode=='naive':
                            opts['network']='tcp' if naive_tcp else 'udp'
                            if naive_tcp: opts['tls']['alpn']=['h2','http/1.1']
                        if explicit:opts.update(idle_timeout='5s',keep_alive_period='300ms',initial_packet_size=1280,disable_path_mtu_discovery=True,max_concurrent_streams=19)
                        if obfs:opts['obfs']={'type':'salamander','password':'audit-test'}
                        c.execute('insert into outbounds(type,tag,options) values(?,?,?)',('direct','direct',b'{}'))
                    else:
                        typ='mixed';opts={'listen':a.client_address,'listen_port':sp}
                        o={'server':a.server_address,'server_port':qp,'password':'test','tls':{**tls,'server_name':'t.example.com'}}
                        if mode=='naive':
                            del o['tls']['alpn']
                            o.update(username='test',quic=not naive_tcp,udp_over_tcp={'enabled':True})
                        if mode=='tuic':
                            o.update(uuid=uid,congestion_control=cc)
                            if uot:o['udp_over_stream']=True
                            else:o['udp_relay_mode']='native'
                        if explicit:o.update(idle_timeout='5s',keep_alive_period='300ms',initial_packet_size=1280,disable_path_mtu_discovery=True,max_concurrent_streams=19)
                        if obfs:o['obfs']={'type':'salamander','password':'audit-test'}
                        c.execute('insert into outbounds(type,tag,options) values(?,?,?)',(mode,'proxy',blob(o)))
                    cur=c.execute('insert into inbounds(type,tag,enable,options,addrs,out_json) values(?,?,?,?,?,?)',(typ,'probe-in',1,blob(opts),b'[]',b'{}'))
                    if server:c.execute('insert into clients(enable,name,config,inbounds,links,volume,expiry,up,down) values(?,?,?,?,?,?,?,?,?)',(1,'test',blob({mode:user}),blob([cur.lastrowid]),b'[]',0,0,0,0))
                if a.reference_side==('server' if server else 'client'):
                    inbound={'type':typ,'tag':'probe-in',**opts}
                    if server: inbound['users']=[user]
                    outbound={'type':'direct','tag':'direct'} if server else {'type':mode,'tag':'proxy',**o}
                    cfg={'log':{'level':'debug'},'inbounds':[inbound],'outbounds':[outbound],'route':{'final':'direct' if server else 'proxy'}}
                    (p/'reference.json').write_text(json.dumps(cfg))
                if os.getuid()==0:
                    import pwd
                    u=pwd.getpwnam('nobody')
                    for f in [p/'db',*(p/'db').iterdir()]:os.chown(f,u.pw_uid,u.pw_gid)
            try:
                with running(dirs[0],label+'-server') as (srv,sl),running(dirs[1],label+'-client') as (cli,cl):
                    wait_log(srv,sl,'sing-box started');wait_log(cli,cl,'sing-box started')
                    if mode!='naive' and a.reference_side!='server':wait_log(srv,sl,'MIRZAQUIC_NATIVE_SERVER=OK' if mode=='tuic' else 'MIRZA_HYSTERIA2_NATIVE_INBOUND')
                    if mode=='naive' and a.reference_side!='client':
                        wait_log(cli,cl,'NaiveProxy started' if naive_tcp else 'MIRZA_NAIVE_QUIC_OUTBOUND=OK')
                        if not naive_tcp: assert 'NaiveProxy started' not in cl.read_text(errors='replace')
                    curl=['curl','-fsS','--noproxy','','--socks5',f'{a.client_address}:{sp}','--max-time','20']
                    got=subprocess.check_output([*curl,f'http://127.0.0.1:{http.server_port}/'],env=env(dirs[1]));assert got==payload,(label,len(got))
                    print('TCP HTTP PASS',len(got),flush=True)
                    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
                        jobs=[executor.submit(subprocess.check_output,[*curl,f'http://127.0.0.1:{http.server_port}/'],env=env(dirs[1])) for _ in range(3)]
                        udp_probe(sp,udp_port)
                        for job in jobs: assert job.result()==payload,(label,'concurrent TCP')
                    print('TCP/UDP CONCURRENT PASS',label,flush=True)
                    if a.internet:
                        # --socks5 resolves the hostname on the runner; the HTTPS/TLS connection itself is relayed.
                        try:
                            result=subprocess.check_output([*curl,'https://example.com/'],env=env(dirs[1]));assert b'Example Domain' in result
                            print('EXTERNAL HTTPS PASS',len(result),flush=True)
                        except (subprocess.CalledProcessError,AssertionError) as e:
                            failures.append((label,'internet',type(e).__name__));print('EXTERNAL HTTPS FAIL',label,flush=True)
                    if mode=='tuic' and a.reference_side!='client':wait_log(cli,cl,'MIRZAQUIC_PUREGO_SESSION=OK')
                    assert f'outbound/{mode}[proxy]' in cl.read_text(errors='replace')
            except (RuntimeError, OSError, subprocess.SubprocessError, AssertionError, EOFError) as e:
                failures.append((label,'startup-or-transfer',type(e).__name__))
                print('CASE FAIL',label,str(e),flush=True)
            print('ARTIFACT '+('FAIL' if any(f[0]==label for f in failures) else 'PASS'),label,flush=True)
    http.shutdown();http.server_close()
if failures: raise SystemExit('MIRZA_ARTIFACT_E2E_FAIL '+repr(failures))
print('MIRZA_ARTIFACT_E2E_PASS',flush=True)
