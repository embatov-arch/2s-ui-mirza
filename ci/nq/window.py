"""Compare connection scheduling with identical NQ assembly, crypto and sockets."""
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
        waits,ns,groups,turns:=q.LabWindow()
        fmt.Fprintf(os.Stderr,"WINDOW %s waits=%d wait_ns=%d packed=%d submitted=%d immediate=%d\n",os.Args[4],waits,ns,groups,count/size,turns)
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
var labNS,labWaits,labPacked,labImmediate atomic.Uint64
func LabWindow()(uint64,uint64,uint64,uint64){return labWaits.Load(),labNS.Load(),labPacked.Load(),labImmediate.Load()}
"""
        counter.write_text(code)
        chunk=original[start:end]
        call='nextECN, dontSendMore, err = c.nqFill(buf, &series, maxSize, extra, ecn, now)'
        assert chunk.count(call)==1
        chunk=chunk.replace(call,'countBefore:=series.count\n'+call+
            '\n if series.count>countBefore {labPacked.Add(uint64(series.count-countBefore))}')
        instrumented=original[:start]+chunk+original[end:]
        switch='nqTurn := c.nqReadyTurn(sendQueueAvailable == nil)'
        assert instrumented.count(switch)==1
        conn.write_text(instrumented.replace(switch,'nqTurn := false'))
        build('baseline')
        marker='if !shouldProceedImmediately {'
        instrumented=instrumented.replace(marker,
            'if nqTurn && shouldProceedImmediately {labImmediate.Add(1)}\n'+marker,1)
        conn.write_text(instrumented)
        build('ready')
    finally:
        conn.write_text(original)
        counter.write_text(saved)


def summarize(path):
    speed,cpu,suites,loss={}, {},set(),{}
    for line in Path(path).read_text().splitlines():
        f=line.split()
        if not f: continue
        if f[0]=='ENGINE': label=f[1]
        elif f[0]=='WINDOW':
            w,t,g,n,turns=map(int,re.findall(r'=(\d+)',line))
            if not g: raise RuntimeError('aggregate path not exercised')
            print(f'{label} {f[1]} waits/1000={1000*w/n:.2f} mean_wait_us={t/max(w,1)/1000:.2f} fast_packets={100*g/n:.1f}% immediate_turns={turns}')
        elif len(f)>9 and f[0] in ('quic','ngtcp2') and f[1]=='udp' and f[3]=='TX':
            speed[label,f[2]]=float(f[6])
            loss[label,f[2]]=f[9]
        elif len(f)>3 and f[3].startswith('process_cpu_ns_per_datagram='):
            cpu[label,f[1],f[2]]=float(f[3].split('=')[1])
        elif len(f)>4 and f[3]=='CIPHER':
            suites.add(f[4])
    if suites!={'0x1301'}:
        print(f'WARNING negotiated suites: {suites}')
    for d in ['UP','DN']:
        a,b,r=(speed[k,d] for k in ('baseline','ready','ngtcp2'))
        print(f'{d} delivered Gbps NQ {a:.3f} -> {b:.3f} ({100*(b/a-1):+.1f}%) ngtcp2={r:.3f} NQ/reference={100*b/r:.1f}% gap={r-b:+.3f}')
        print(d,'loss',*(f'{k}={loss[k,d]}' for k in ('baseline','ready','ngtcp2')))
        for side in ['tx','rx']:
            x,y,z=(cpu[k,d,side] for k in ('baseline','ready','ngtcp2'))
            print(f'{d} {side} CPU ns/datagram NQ {x:.1f} -> {y:.1f} ({100*(y/x-1):+.1f}%) ngtcp2={z:.1f}')


if __name__=='__main__':
    summarize(sys.argv[1])
