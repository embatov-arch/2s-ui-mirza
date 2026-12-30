"""Disposable Linux-only native UDP experiment. Do not package for users."""
import sys,json
from pathlib import Path

def edit(path,old,new):
    p=Path(path)
    src=p.read_text()
    assert src.count(old)==1,old
    p.write_text(src.replace(old,new))

if sys.argv[1]=='native':
    p='src/handler/handler.zig'
    edit('src/handler/direct.zig','return sys.setsockoptInt(fd, linux.IPPROTO.UDP, linux.UDP.GRO, 1) == 0;', '_ = sys.setsockoptInt(fd, linux.IPPROTO.UDP, linux.UDP.GRO, 0);')
    edit(p,'udp_gso: bool = true,',r'''udp_gso: bool = false,
        lab_deadline: u64 = 0,
        lab_send: u64 = 0,
        lab_recv: u64 = 0,
        lab_rx: u64 = 0,
        lab_tx: u64 = 0,
        lab_held: u64 = 0,
        lab_age: u64 = 0,
        lab_max: u64 = 0,''')
    edit(p,'tx_queued: bool = false,',r'''tx_queued: bool = false,
        lab_first: u64 = 0,
        lab_prev: u64 = 0,
        lab_gap: u64 = 0,
        lab_rx_width: u32 = 16,''')
    edit(p,'pub fn deinit(h: *Self) void {',r'''pub fn deinit(h: *Self) void {
            log.warn("NATIVE_DIM send_calls={d} recv_calls={d} tx={d} rx={d} held={d} age_ns_sum={d} age_ns_max={d}", .{h.lab_send,h.lab_recv,h.lab_tx,h.lab_rx,h.lab_held,h.lab_age,h.lab_max});''')
    edit(p,'s.tx_count += 1;',r'''if (s.tx_count == 0) s.lab_first = sys.monotonicNs();
            s.tx_count += 1;''')
    edit(p,'var list = h.tx_head;',r'''h.lab_deadline = 0;
            var list = h.tx_head;''')
    edit(p,'list = s.tx_next;\n                s.tx_next = null;',r'''list = s.tx_next;
                if (s.tx_count > 0 and !s.closing) {
                    const now_ns = sys.monotonicNs();
                    // Update arrival spacing once per newly observed burst.
                    if (s.lab_prev != s.lab_first) {
                        const gap = (s.lab_first -| s.lab_prev) / @as(u64, s.tx_count);
                        if (s.lab_prev == 0 or gap > 500000) {
                            s.lab_gap = 0;
                        } else {
                            s.lab_gap = if (s.lab_gap == 0) gap else (7*s.lab_gap + gap)/8;
                        }
                        s.lab_prev = s.lab_first;
                    }
                    const delay: u64 = if (s.lab_gap == 0 or s.lab_gap > 64000) 0 else @min(128000, @max(8000, 8*s.lab_gap));
                    const deadline = s.lab_first + delay;
                    if (s.tx_count < tx_batch and now_ns < deadline) {
                        s.tx_next = h.tx_head;
                        h.tx_head = s;
                        h.lab_held += 1;
                        if (h.lab_deadline == 0 or deadline < h.lab_deadline) h.lab_deadline = deadline;
                        continue;
                    }
                }
                s.tx_next = null;''')
    edit(p,'const n: usize = s.tx_count;',r'''const n: usize = s.tx_count;
            if (n != 0) {
                const age = sys.monotonicNs() -| s.lab_first;
                h.lab_age += age;
                h.lab_max = @max(h.lab_max, age);
            }''')
    edit(p,'const recv_batch = 16;','const recv_batch = 64;')
    edit(p,'const want = @min(budget, recv_batch);','const want = @min(budget, s.lab_rx_width);')
    edit(p,'const r = sys.linuxResult(linux.recvmmsg(','''h.lab_recv += 1;
                const r = sys.linuxResult(linux.recvmmsg(''')
    edit(p,'h.deliverBatch(w, s, &rb, got);',r'''h.lab_rx += got;
                if (got == count) {
                    s.lab_rx_width = @min(recv_batch, s.lab_rx_width * 2);
                } else if (got * 4 < count) {
                    s.lab_rx_width = @max(4, s.lab_rx_width / 2);
                }
                h.deliverBatch(w, s, &rb, got);''')
    edit(p,'const r = sys.linuxResult(linux.sendmmsg(','''h.lab_send += 1;
                const r = sys.linuxResult(linux.sendmmsg(''')
    edit(p,'h.sendPlan(w, s, &plan, items);','h.lab_tx += n;\n            h.sendPlan(w, s, &plan, items);')
    edit('src/engine.zig','w.loop.run(wait_ms * std.time.ns_per_ms)',r'''const limit_ns = wait_ms * std.time.ns_per_ms;
            const wait_ns = if (w.handler.lab_deadline == 0) limit_ns else @min(limit_ns, w.handler.lab_deadline -| sys.monotonicNs());
            w.loop.run(wait_ns)''')
else:
    lab=json.loads(Path('lab.json').read_text())
    lab['tun']['offload']=False
    Path('lab.json').write_text(json.dumps(lab))
    p='bench.py'
    edit(p,"ip(ns,'link','set','eth0','up')", """ip(ns,'link','set','eth0','up')
            run('ip','netns','exec',ns,'ethtool','-K','eth0','gro','off','gso','off')""")
    edit(p,"profile = cpu_run or sys.argv[2:] == ['throughput']","profile = True")
    edit(p,"for kind in (('UDP','GSRO') if cpu_run else ('TCP','UDP','GSRO')):","for kind in ('UDP',):")
    edit(p,"if not direct or tcp or udp:raise RuntimeError('fast path mismatch')",r'''if not direct or tcp or udp:raise RuntimeError('fast path mismatch')
        lines=[l for l in output.splitlines() if 'NATIVE_DIM ' in l]
        with open('summary','a') as f:
            for line in lines:print(line,file=f)
        if not lines: raise RuntimeError('native counters missing')
        for field in ('send_calls','recv_calls','tx','rx'):
            if not sum(map(int,re.findall(field+r'=(\d+)', ' '.join(lines)))):raise RuntimeError('inactive '+field)''')
    b=Path(p)
    s=b.read_text().split("if __name__=='__main__':")[0]
    b.write_text(s+r"""
if __name__=='__main__':
    failed=[]
    Path('rows.jsonl').write_text('')
    Path('summary').write_text('Native DIM only: UDP -b 0, 1350 bytes, 3s/direction, no TUN offload, UDP GRO or GSO\npath mode dir TX RX Gbit/s loss% clientCPU proxyCPU iperfCPU tun cEth sEth sLo\n')
    bench('fast')
    print(Path('summary').read_text())
    if failed:sys.exit(str(failed))
""")
