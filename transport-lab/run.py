import subprocess as sp, tempfile, time, os, sys, pathlib, selectors, re
os.chdir(pathlib.Path(__file__).resolve().parent)
def call(*args):
    sp.run(args,check=True)
def ip(*args):
    call("ip",*args)
datagrams_only = "--datagrams-only" in sys.argv
if datagrams_only:
    sys.argv.remove("--datagrams-only")
if "--15g" in sys.argv:
    sys.argv.remove("--15g")
    os.environ["R1_LAB_GBPS"]="15"
    print("Sender payload cap 15 Gbit/s, three-second average",flush=True)
key=str(os.getpid())
ns=["qc"+key,"qs"+key]
v=["vc"+key,"vs"+key]
def bench(mode,kind,direction,tmp):
    procs=[]
    try:
        start=(time.monotonic_ns() if mode=="ngtcp2" else time.time_ns())+900000000
        for i in [1,0]:
            args=["ip","netns","exec",ns[i],("./native-probe" if mode=="ngtcp2" else "./probe"),mode,["client","server"][i],kind,direction,str(start),tmp+"/cert",tmp+"/key"]
            p=sp.Popen(args,stdout=sp.PIPE,text=True)
            procs.append(p)
            if i:
                with selectors.DefaultSelector() as sel:
                    sel.register(p.stdout,selectors.EVENT_READ)
                    assert sel.select(3) and p.stdout.readline().strip()=="READY","server setup failed"
                time.sleep(.05)
        results=[]
        for p in procs:
            out=p.communicate(timeout=9)[0]
            m=re.search(r"RESULT (\d+) ([\d.]+) (\d+)",out)
            if p.returncode or not m: raise RuntimeError(out)
            if os.environ.get("NQ_METER")=="1":
                rx=(p is procs[0]) == (direction=="UP")
                role="rx" if rx else "tx"
                engine="NQ" if mode=="quic" else mode
                prefix=f"{engine} {direction} {role}"
                if not int(m[1]): raise RuntimeError("no measured data")
                print(f"{prefix} process_cpu_ns_per_datagram={float(m[2])*1e9*1100/int(m[1]):.1f}",flush=True)
                ops=set()
                for line in out.splitlines():
                    if line.startswith(("CIPHER ","METER ")):
                        print(prefix,line,flush=True)
                        ops.add(line.split()[1] if line.startswith("METER ") else "suite")
                needed={"suite","timer","hp_mask","open" if rx else "seal"}
                if needed-ops: raise RuntimeError(f"{prefix} missing {needed-ops}")
                if "DUPLICATES " in out and "DUPLICATES 0 " not in out:
                    raise RuntimeError("duplicate deliveries")
            delivery=re.search(r"UNIQUE (\d+) DUPLICATES (\d+) DELIVERIES (\d+)",out)
            if delivery:
                unique,duplicates,calls=map(int,delivery.groups())
                if not calls or unique*1100!=int(m[1]): raise RuntimeError("invalid delivery count")
                print(f"{mode} {direction} unique={unique} duplicates={duplicates} batches={calls} "
                      f"unique_per_batch={unique/calls:.2f}",flush=True)
            drops=re.search(r"DROPS (\d+)",out)
            if drops and ((p is procs[0]) == (direction=="UP")):
                print(f"{mode} {direction} QUIC_rx_queue_drops={drops[1]}", flush=True)
            details=re.search(r"INGRESS (\d+) MALLOCS (\d+)",out)
            if details:
                rx=(p is procs[0]) == (direction=="UP")
                role="rx" if rx else "tx"
                objs=int(details[2])*1100/max(1,int(m[1]))
                print(f"{mode} {direction} {role}_allocations_per_datagram={objs:.2f} {role}_ingress_drops={details[1]}",flush=True)
            counts=re.search(r"GROUPS (\d+) (\d+) (\d+) (\d+)",out)
            results.append((*map(float,m.groups()),*map(int,counts.groups())))
        if direction=="UP":results.reverse()
        (sent,sc,sa,gs,_,outgoing,_),(got,rc,ra,_,gr,_,incoming)=results
        if not gs or not gr or not outgoing or not incoming: raise RuntimeError(f"GSRO unconfirmed GSO={gs}/{outgoing} GRO={gr}/{incoming}")
        if not sent or not got:raise RuntimeError("no payload")
        if datagrams_only and mode=="quic" and got>sent:
            raise RuntimeError("more unique bytes received than submitted")
        if datagrams_only and mode in ("ngtcp2","quic"):
            # Both direct probes queue one 1100-byte payload per DATAGRAM.
            if mode=="quic":
                print(f"alloc_B_per_datagram tx={sa*1100/sent:.1f} rx={ra*1100/got:.1f}", flush=True)
            # GROUPS counts aggregate socket messages, including control traffic.
            print(f"{mode} {direction} submitted={int(sent)//1100} received={int(got)//1100} "
                  f"submitted_per_socket_message={sent/1100/outgoing:.2f} "
                  f"received_per_socket_message={got/1100/incoming:.2f}", flush=True)
        loss=f"{100*(sent-got)/sent:.2f}%" if kind=="udp" else "-"
        print(f"{mode:6} {kind:6} {direction} TX {sent*8/3e9:6.3f} RX {got*8/3e9:6.3f} Gbps loss {loss:>7} CPU tx/rx {sc/3*100:.1f}/{rc/3*100:.1f}% GSO={gs}/{outgoing} GRO={gr}/{incoming}",flush=True)
    finally:
        for p in procs:
            if p.poll() is None:p.kill()
            p.wait()
created=[]
failed=0
try:
    for name in ns:
        ip("netns","add",name)
        created.append(name)
    ip("link","add",v[0],"netns",ns[0],"type","veth","peer","name",v[1],"netns",ns[1])
    for i,name in enumerate(ns):
        ip("-n",name,"link","set","lo","up")
        ip("-n",name,"addr","add",f"10.202.0.{i+1}/24","dev",v[i])
        ip("-n",name,"link","set",v[i],"mtu","1500","up")
        ip("netns","exec",name,"ethtool","-K",v[i],"gro","on","gso","on","tx-udp-segmentation","on")
    with tempfile.TemporaryDirectory() as tmp:
        call("openssl","req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:P-256","-nodes","-days","1","-subj","/CN=lab.test","-addext","subjectAltName=DNS:lab.test","-keyout",tmp+"/key","-out",tmp+"/cert")
        retry = sys.argv[1:] == ["--retry-udp"]
        modes = ["hy2","sal","gecko","tuic"] if retry else sys.argv[1:]
        for mode in modes or ["udp","quic","hy2","sal","gecko","tuic"]:
            if mode not in ("ngtcp2","udp","quic","hy2","sal","gecko","tuic"):raise ValueError(mode)
            for kind in (["udp"] if datagrams_only or retry or mode=="udp" else ["udp","stream"]):
                for direction in ["UP","DN"]:
                    try:bench(mode,kind,direction,tmp)
                    except Exception as e:
                        print("FAIL",mode,kind,direction,e,flush=True)
                        failed+=1
finally:
    for name in created:sp.run(["ip","netns","del",name])
sys.exit(bool(failed))
