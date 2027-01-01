"""Compare packet assembly with identical queue, crypto and sockets."""
from pathlib import Path
import re
import sys


def compare(root,q,build):
    probe=root/'out/meter-main.go'
    text=probe.read_text()
    report='q.LabFinish(c.ConnectionState().TLS.CipherSuite)'
    assert text.count(report)==1
    probe.write_text(text.replace(report,report+r'''
    if tx {
        waits,ns,groups:=q.LabWindow()
        fmt.Fprintf(os.Stderr,"WINDOW %s waits=%d wait_ns=%d packed=%d submitted=%d\n",os.Args[4],waits,ns,groups,count/size)
    }'''))
    conn=q/'connection.go'
    original=conn.read_text()
    start=original.index('// NQ aggregate begin')
    end=original.index('// NQ aggregate end')+len('// NQ aggregate end')
    counter=q/'r1_queue.go'
    saved=counter.read_text()
    try:
        # Keep the same queue and crypto for both runs. Count once per
        # aggregate, outside the per-packet loop.
        code=saved.replace('import (','import (\n "time"',1)
        code=code.replace('// Commit signals under sendMx.', 'waitStart:=time.Now()\n // Commit signals under sendMx.')
        code=code.replace('case <-h.sent: waited = true','case <-h.sent:\n waited = true')
        assert code.count('waited = true')==1
        code=code.replace('waited = true','labNS.Add(uint64(time.Since(waitStart))); labWaits.Add(1); waited=true')
        code+="""
var labNS,labWaits,labPacked atomic.Uint64
func LabWindow()(uint64,uint64,uint64){return labWaits.Load(),labNS.Load(),labPacked.Load()}
"""
        counter.write_text(code)
        conn.write_text(original[:start]+'continue'+original[end:])
        build('baseline')
        chunk=original[start:end]
        call='nextECN, dontSendMore, err = c.nqFill(buf, &series, maxSize, extra, ecn, now)'
        assert chunk.count(call)==1
        chunk=chunk.replace(call,'countBefore:=series.count\n'+call+
            '\n if series.count>countBefore {labPacked.Add(uint64(series.count-countBefore))}')
        conn.write_text(original[:start]+chunk+original[end:])
        build('aggregate')
    finally:
        conn.write_text(original)
        counter.write_text(saved)


def summarize(path):
    speed,wait,cpu={}, {}, {}
    for line in Path(path).read_text().splitlines():
        f=line.split()
        if not f: continue
        if f[0]=='ENGINE': label=f[1]
        elif f[0]=='WINDOW':
            w,t,g,n=map(int,re.findall(r'=(\d+)',line))
            if label=='aggregate' and not g: raise RuntimeError('aggregate path not exercised')
            wait[label,f[1]]=1000*w/n
            print(f'{label} {f[1]} waits/1000={1000*w/n:.2f} mean_wait_us={t/max(w,1)/1000:.2f} fast_packets={g} share={100*g/n:.1f}%')
        elif len(f)>7 and f[:2]==['quic','udp'] and f[3]=='TX':
            speed[label,f[2]]=float(f[6])
        elif len(f)>3 and f[3].startswith('process_cpu_ns_per_datagram='):
            cpu[label,f[1],f[2]]=float(f[3].split('=')[1])
    for d in ['UP','DN']:
        a,b=speed['baseline',d],speed['aggregate',d]
        print(f'{d} delivered Gbps {a:.3f} -> {b:.3f} ({100*(b/a-1):+.1f}%)')
        for side in ['tx','rx']:
            x,y=cpu['baseline',d,side],cpu['aggregate',d,side]
            print(f'{d} {side} CPU ns/datagram {x:.1f} -> {y:.1f} ({100*(y/x-1):+.1f}%)')


if __name__=='__main__':
    summarize(sys.argv[1])
