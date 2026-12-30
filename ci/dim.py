"""Instrument the disposable CI checkout only, before linking the lab binary."""
from pathlib import Path

def edit(path, old, new):
    p=Path(path)
    s=p.read_text()
    assert s.count(old)==1, (path,old)
    p.write_text(s.replace(old,new))

p='exchange.go'
edit(p,'type link struct {','type link struct {\n\tupDIM, downDIM moderation')
edit(p,'l.x.grouped.Add(1)\n\t\t\t}\n\t\t}\n\t\tpulse(l.ready)',
     'l.x.grouped.Add(1)\n\t\t\t}\n\t\t}\n\t\tl.upDIM.add(l, false, v[:n])')
edit(p,'n := l.out.put(v)\n\t\tif n > 0 {\n\t\t\tl.wake()',
     'n := l.out.put(v)\n\t\tif n > 0 {\n\t\t\tl.downDIM.add(l, true, v[:n])')
edit(p,'l.closed = true','l.closed = true\n\t\tl.upDIM.stop(); l.downDIM.stop()')
edit(p,'l.woken = false','l.downDIM.stop()\n\tl.woken = false')
edit(p,'func (l *link) creditReady() {','func (l *link) creditReady() {\n\tl.upDIM.stop()')
edit('batch.go','n := p.offered','p.upDIM.stop()\n\t\tn := p.offered')
edit('stream.go','wrote, err := vec.WriteTo(dst)','dimVec.Add(1)\n\t\twrote, err := vec.WriteTo(dst)')
edit('mmsg.go','if io.single {','if receive { dimRecv.Add(1) } else { dimSend.Add(1) }\n\t\t\tif io.single {')
edit(p,'notify(l.fd)','dimNotify.Add(1)\n\t\tnotify(l.fd)')
edit(p,'func (x *exchange) report() {','func (x *exchange) report() {\n\tdimReport()')
with open(p,'a') as f:
    f.write(r"""
// Experimental notification moderation at the Go bridge. No payload buffering.
// All moderation fields are protected by link.mu. Timers never own spans.
var dimVec, dimSend, dimRecv, dimNotify atomic.Uint64
var dimDelay = [...]time.Duration{1,8,64,128,256}
type dimCounters struct {
    levels [5]atomic.Uint64
    wait [10]atomic.Uint64
    expired, threshold, immediate, cancelled atomic.Uint64
}
var dimTotals [2]dimCounters
type moderation struct {
    start, first time.Time
    timer *time.Timer
    stats *dimCounters
    signals, bytes, frames, events, pending, level, step int
    prev [3]float64
}
func (d *moderation) stop() {
    if d.pending!=0 {
        d.pending=0
        d.stats.cancelled.Add(1)
        if d.timer!=nil {d.timer.Stop()}
    }
}
func (d *moderation) fire(l *link, down bool, now time.Time) {
    if d.pending!=0 {
        us:=now.Sub(d.first).Microseconds()
        i:=0
        for i<9 && us>int64(8<<i) { i++ }
        d.stats.wait[i].Add(1)
        d.pending=0
    }
    d.signals++
    if down {l.wake()} else {pulse(l.ready)}
}
func (d *moderation) add(l *link, down bool, v []span) {
    now:=time.Now()
    if d.stats==nil {
        d.stats=&dimTotals[0]
        if down {d.stats=&dimTotals[1]}
        d.start=now
        d.level=2
        d.step=1
    }
    n:=0
    for _,s:=range v {
        d.bytes+=int(s.size)
        if s.segment>0 && s.size>0 {n+=(int(s.size)-1)/int(s.segment)+1} else {n++}
    }
    d.frames+=n
    d.events++
    // Compare successive 64-arrival windows by bytes/s, frames/s, then
    // fewer notifications/s. Adapt only between batches. Not kernel DIM.
    if d.events>=64 && d.pending==0 {
        dt:=now.Sub(d.start).Seconds()
        if dt>0 {
            cur:=[3]float64{float64(d.bytes)/dt,float64(d.frames)/dt,-float64(d.signals)/dt}
            if d.prev[0]>0 {
                for i,x:=range cur {
                    tolerance:=d.prev[i]*0.1
                    if tolerance<0 {tolerance = -tolerance}
                    if x<d.prev[i]-tolerance {d.step = -d.step; break}
                    if x>d.prev[i]+tolerance {break}
                }
                if d.level+d.step<0 || d.level+d.step>=len(dimDelay) {d.step = -d.step}
                d.level+=d.step
            }
            d.prev=cur
            d.start=now
            d.bytes,d.frames,d.events,d.signals=0,0,0,0
        }
    }
    if down && l.woken {return}
    if !down && l.offer==nil {
        // Preserve the original scalar-reader and overflow notification.
        d.stats.immediate.Add(1)
        d.fire(l,down,now)
        return
    }
    if d.pending==0 {
        if n>=burst || d.prev[0]==0 {
            d.stats.immediate.Add(1)
            d.fire(l,down,now)
            return
        }
        d.first=now
        d.stats.levels[d.level].Add(1)
        delay:=dimDelay[d.level]*time.Microsecond
        if d.timer==nil {
            d.timer=time.AfterFunc(delay,func(){
                l.mu.Lock()
                defer l.mu.Unlock()
                if d.pending==0 || l.closed || l.detached {return}
                t:=time.Now()
                if t.Sub(d.first)<dimDelay[d.level]*time.Microsecond {return}
                d.stats.expired.Add(1)
                d.fire(l,down,t)
            })
        } else {d.timer.Reset(delay)}
    }
    d.pending+=n
    if d.pending>=burst || (!down && l.offered==len(l.offer)) || (down && l.out.count>=burst) || now.Sub(d.first)>=dimDelay[d.level]*time.Microsecond {
        d.timer.Stop()
        d.stats.threshold.Add(1)
        d.fire(l,down,now)
    }
}
func dimReport(){
    fmt.Fprintf(os.Stderr,"DIM tcp_vectors=%d sendmsg_attempts=%d recvmsg_attempts=%d eventfd=%d\n",dimVec.Load(),dimSend.Load(),dimRecv.Load(),dimNotify.Load())
    for i:=range dimTotals {
        d:=&dimTotals[i]
        var levels [5]uint64
        var waits [10]uint64
        for k:=range levels {levels[k]=d.levels[k].Load()}
        for k:=range waits {waits[k]=d.wait[k].Load()}
        fmt.Fprintf(os.Stderr,"DIM dir=%d arms=%v wait_us_hist=%v timer=%d flush=%d immediate=%d cancelled=%d\n",i,levels,waits,d.expired.Load(),d.threshold.Load(),d.immediate.Load(),d.cancelled.Load())
    }
}
""")

p='bench.py'
edit(p,"profile = cpu_run or sys.argv[2:] == ['throughput']","profile = True")
edit(p,"for down in (() if tag=='policy' else (False,True)):","for down in [reverse]:")
edit(p,"for kind in (('UDP','GSRO') if cpu_run else ('TCP','UDP','GSRO')):","for kind in [mode_name]:")
edit(p,"seconds=4 if cpu_run else 3,rate=500 if cpu_run else 0","seconds=3 if kind=='TCP' else 4,rate=0 if kind=='TCP' else 500")
edit(p,"if direct or not tcp or not udp:raise RuntimeError('handoff mismatch')","if direct or not tcp or (mode_name!='TCP' and not udp):raise RuntimeError('handoff mismatch')")
edit(p,"for kind in ('Connection','PacketConnection'):","for kind in (['Connection'] if mode_name=='TCP' else ['Connection','PacketConnection']):")
edit(p,"print(tag,shared[0],file=f)",r"""print(tag,shared[0],file=f)
        info=[x for x in output.splitlines() if x.startswith('DIM ')]
        if len(info)!=3:raise RuntimeError('no DIM counters')
        print(*info,sep='\n',file=f)
        if not any(int(n) for n in re.findall(r'arms=\[([0-9 ]+)\]',info[1+int(reverse)])[0].split()):
            raise RuntimeError('moderation inactive for measured direction')""")
b=Path(p)
s=b.read_text()
s=s[:s.index('        missing=[key for key')] + """        key=('tcp_' if mode_name=='TCP' else 'udp_')+('down' if reverse else 'up')
        if not stats[key]:raise RuntimeError('missing '+key)

""" + s[s.index('def record('):s.index('def compare():')]
b.write_text(s+r"""
if __name__=='__main__':
    failed=[]
    Path('rows.jsonl').write_text('')
    Path('summary').write_text('DIM lab only / TCP uncapped 3s / UDP and GSRO 500 Mbps 4s / single stream\n'
        'dir 0=UP 1=DN; arms us [1 8 64 128 256]; delayed signal age histogram us <=8 16 32 64 128 256 512 1024 2048 >2048\n'
        'socket attempts include retries; TCP uses stream writes; eventfd counts notifications\n'
        'path mode dir TX RX Gbit/s retr-or-loss% CPUclient CPUproxy CPUiperf TUN cEth sEth sLo\n')
    for mode_name in ('UDP','GSRO','TCP'):
        for reverse in (False,True):
            label=mode_name+('-DN' if reverse else '-UP')
            try:
                bench('router')
            except Exception as exc:
                import traceback
                traceback.print_exc()
                failed.append(label)
                with open('summary','a') as f:print('FAILED',label,str(exc)[:200],file=f)
            finally:
                for log in Path('.').glob('router-*.log'):
                    log.rename(label+'-'+log.name)
    print(Path('summary').read_text())
    if failed:sys.exit(str(failed))
""")
