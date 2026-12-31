"""Run in isolated client/server network namespaces only."""
import os,selectors,socket,struct,sys
host="10.88.0.1"
def serve():
    sel=selectors.DefaultSelector()
    for port in range(19201,19208):
        for kind in (socket.SOCK_STREAM,socket.SOCK_DGRAM):
            s=socket.socket(socket.AF_INET,kind)
            s.bind((host,port))
            if kind==socket.SOCK_STREAM:s.listen()
            sel.register(s,selectors.EVENT_READ)
    print("echo ready",flush=True)
    while True:
        for k,_ in sel.select():
            s=k.fileobj
            if s.type==socket.SOCK_STREAM:
                c,peer=s.accept()
                with c:
                    c.settimeout(1)
                    try:
                        data=c.recv(24,socket.MSG_WAITALL)
                        print("TCP",s.getsockname()[1],peer,flush=True)
                        c.sendall(socket.inet_aton(peer[0])+data)
                    except OSError:pass
            else:
                data,peer=s.recvfrom(65535)
                print("UDP",s.getsockname()[1],peer,flush=True)
                s.sendto(socket.inet_aton(peer[0])+data,peer)
def dns_query(ident,kind):
    return struct.pack('!6H',ident,0x100,1,0,0,0)+b'\x02r1\x04test\0'+struct.pack('!HH',kind,1)

def dns_answer(answer,pending):
    ident,flags,qd,an,_,_=struct.unpack_from('!6H',answer)
    kind=pending.pop(ident)
    assert flags&0x8000 and not flags&0x020f and qd==an==1
    question=dns_query(ident,kind)[12:]
    assert answer[12:12+len(question)]==question
    pos=12+len(question)
    if answer[pos:pos+2]==b'\xc0\x0c':
        pos+=2
    else:
        assert answer[pos:pos+len(question)-4]==question[:-4]
        pos+=len(question)-4
    typ,cls,_,size=struct.unpack_from('!HHIH',answer,pos)
    expected=socket.inet_pton(socket.AF_INET,'192.0.2.77') if kind==1 else socket.inet_pton(socket.AF_INET6,'2001:db8::77')
    assert (typ,cls,size)==(kind,1,len(expected)) and answer[pos+10:pos+10+size]==expected

def exact(s,n):
    data=b''
    while len(data)<n:
        chunk=s.recv(n-len(data))
        if not chunk:raise EOFError("short DNS response")
        data+=chunk
    return data

def dns_checks():
    for transport in (socket.SOCK_DGRAM,socket.SOCK_STREAM):
        stream=transport==socket.SOCK_STREAM
        with socket.socket(socket.AF_INET,transport) as s:
            s.settimeout(2)
            s.connect((host,53))
            for base in (100,200):
                pending={base+i:1 if i%2 else 28 for i in range(8)}
                for ident,kind in pending.items():
                    q=dns_query(ident,kind)
                    s.sendall(struct.pack('!H',len(q))+q if stream else q)
                while pending:
                    raw=exact(s,struct.unpack('!H',exact(s,2))[0]) if stream else s.recv(4096)
                    dns_answer(raw,pending)
        print("PASS DNS A/AAAA, 16 pipelined queries",transport.name,flush=True)

def check():
    for port,source in ((19201,"10.88.0.2"),(19202,"10.88.0.1")):
        for kind in (socket.SOCK_STREAM,socket.SOCK_DGRAM):
            with socket.socket(socket.AF_INET,kind) as s:
                s.settimeout(2)
                s.connect((host,port))
                data=os.urandom(24)
                s.sendall(data)
                answer=b''
                while len(answer)<28:
                    part=s.recv(28-len(answer))
                    if not part:break
                    answer+=part
                    if kind==socket.SOCK_DGRAM:break
                assert answer==socket.inet_aton(source)+data,(port,kind,answer[:4],len(answer))
                print("PASS",port,kind.name,"source",source,flush=True)
    # A single GSO write must survive the packet bridge as distinct datagrams.
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
        s.settimeout(2)
        chunks=[os.urandom(n) for n in (256,256,89)]
        s.sendmsg([b''.join(chunks)],[(socket.IPPROTO_UDP,103,struct.pack("=H",256))],0,(host,19202))
        got=[s.recv(2048) for _ in chunks]
        assert sorted(got)==sorted(socket.inet_aton(host)+b for b in chunks)
        print("PASS UDP GSO, three distinct datagrams including short tail",flush=True)
    if sys.argv[2:]==['policy']:
        for port,proto in enumerate(('shadowsocks','hysteria2','tuic','trojan'),19204):
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
                s.settimeout(3)
                s.connect((host,port))
                # Warm the session, then send a single GSO train, including
                # an incomplete tail. Each reply must come from the proxy.
                warm=os.urandom(48)
                s.send(warm)
                assert s.recv(2048)==socket.inet_aton(host)+warm,proto
                chunks=[os.urandom(n) for n in (900,900,900,111)]
                s.sendmsg([b''.join(chunks)],[(socket.IPPROTO_UDP,103,struct.pack("=H",900))])
                got=[s.recv(2048) for _ in chunks]
                assert sorted(got)==sorted(socket.inet_aton(host)+b for b in chunks),proto
                if proto in ('tuic','hysteria2'):
                    large=os.urandom(1350)
                    s.send(large)
                    assert s.recv(2048)==socket.inet_aton(host)+large,proto
                print('PASS R1 UDP round trip',proto,flush=True)
    dns_checks()
    for kind in (socket.SOCK_STREAM,socket.SOCK_DGRAM):
        with socket.socket(socket.AF_INET,kind) as s:
            s.settimeout(.35)
            try:
                s.connect((host,19203))
                s.sendall(os.urandom(24))
                if s.recv(64):raise AssertionError("reject bypass")
            except (TimeoutError,ConnectionError):pass
    print("PASS reject client checks",flush=True)
if __name__=="__main__":
    if sys.argv[1]=="server":serve()
    else:check()
