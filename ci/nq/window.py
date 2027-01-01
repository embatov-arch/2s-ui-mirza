"""Use identical crypto, packet packing, probes and socket code in both runs."""
from pathlib import Path
import re
import subprocess
import sys


def compare(root,q,build):
    probe=root/'out/meter-main.go'
    text=probe.read_text()
    report='q.LabFinish(c.ConnectionState().TLS.CipherSuite)'
    assert text.count(report)==1
    probe.write_text(text.replace(report,report+r'''
    if tx {
        waits,ns,groups:=q.LabWindow()
        fmt.Fprintf(os.Stderr,"WINDOW %s waits=%d wait_ns=%d handoffs=%d submitted=%d\n",os.Args[4],waits,ns,groups,count/size)
    }'''))
    p=q/'r1_queue.go'
    original=p.read_text()
    try:
        for label,revision in [('baseline','HEAD^'),('handoff','HEAD')]:
            code=subprocess.check_output(['git','show',revision+':packetpath/queue.go'],cwd=root,text=True)
            assert code.count('// Commit signals under sendMx.')==1
            assert code.count('case <-h.sent: waited=true')==1
            code=code.replace('import (','import (\n "time"',1)
            code=code.replace('// Commit signals under sendMx.', 'waitStart:=time.Now()\n // Commit signals under sendMx.')
            code=code.replace('case <-h.sent: waited=true','''case <-h.sent:
                labNS.Add(uint64(time.Since(waitStart)))
                labWaits.Add(1)
                waited=true''')
            if label=='handoff':
                assert code.count('q.active,q.ready=q.ready,nil')==1
                code=code.replace('q.active,q.ready=q.ready,nil','q.active,q.ready=q.ready,nil\n labGroups.Add(1)')
            code+='''
var labNS,labWaits,labGroups atomic.Uint64
func LabWindow()(uint64,uint64,uint64){return labWaits.Load(),labNS.Load(),labGroups.Load()}
'''
            p.write_text(code)
            build(label)
    finally:
        p.write_text(original)


def summarize(path):
    speed,wait,cpu={}, {}, {}
    for line in Path(path).read_text().splitlines():
        f=line.split()
        if not f: continue
        if f[0]=='ENGINE': label=f[1]
        elif f[0]=='WINDOW':
            w,t,g,n=map(int,re.findall(r'=(\d+)',line))
            if label=='handoff' and not g: raise RuntimeError('handoff path not exercised')
            wait[label,f[1]]=1000*w/n
            print(f'{label} {f[1]} waits/1000={1000*w/n:.2f} mean_wait_us={t/max(w,1)/1000:.2f} handoffs={g}')
        elif len(f)>7 and f[:2]==['quic','udp'] and f[3]=='TX':
            speed[label,f[2]]=float(f[6])
        elif len(f)>3 and f[3].startswith('process_cpu_ns_per_datagram='):
            cpu[label,f[1],f[2]]=float(f[3].split('=')[1])
    for d in ['UP','DN']:
        a,b=speed['baseline',d],speed['handoff',d]
        print(f'{d} delivered Gbps {a:.3f} -> {b:.3f} ({100*(b/a-1):+.1f}%)')
        for side in ['tx','rx']:
            x,y=cpu['baseline',d,side],cpu['handoff',d,side]
            print(f'{d} {side} CPU ns/datagram {x:.1f} -> {y:.1f} ({100*(y/x-1):+.1f}%)')


if __name__=='__main__':
    summarize(sys.argv[1])
