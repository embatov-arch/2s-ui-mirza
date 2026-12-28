"""Run in isolated client/server network namespaces only."""
import os,selectors,socket,struct,sys
host="10.88.0.1"
def serve():
    sel=selectors.DefaultSelector()
    for port in (19201,19202,19203):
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
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
        s.settimeout(2)
        q=b'\x42\x12\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x02r1\x04test\x00\x00\x01\x00\x01'
        s.sendto(q,(host,53))
        answer,peer=s.recvfrom(2048)
        assert peer==(host,53) and answer[:2]==q[:2] and answer[2]&128 and (answer[3]&15)==0 and socket.inet_aton("192.0.2.77") in answer
        print("PASS DNS hijack r1.test",flush=True)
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
