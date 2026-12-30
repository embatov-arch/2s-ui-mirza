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
        lab_rx_head: ?*U = null,
        lab_send: u64 = 0,
        lab_recv: u64 = 0,
        lab_rx: u64 = 0,
        lab_tx: u64 = 0,
        lab_held: u64 = 0,
        lab_hot: u64 = 0,
        lab_age: u64 = 0,
        lab_max: u64 = 0,
        lab_batches: u64 = 0,
        lab_full: u64 = 0,
        lab_rx_waits: u64 = 0,
        lab_late: u64 = 0,
        lab_peak: usize = 0,
        lab_rx_peak: usize = 0,''')
    edit(p,'const tx_batch = 64;',r'''const tx_batch = 64;
// Experiment: a tumbling 128-us arrival window per flow and direction.
// Keep the previous window briefly to avoid oscillation at boundaries.
const LabRate = struct {
    start: u64 = 0,
    count: u64 = 0,
    previous: u64 = 0,

    fn observe(rate: *LabRate, t: u64, n: usize) u64 {
        const window: u64 = 128000;
        const age = t -| rate.start;
        if (age >= window) {
            rate.previous = if (age < 2 * window) rate.count else 0;
            rate.start = t;
            rate.count = 0;
        }
        rate.count += n;
        const recent = @max(rate.count,rate.previous);
        if (recent >= tx_batch) return 0;
        if (recent >= tx_batch/2) return 8000;
        if (recent >= tx_batch/4) return 32000;
        if (recent >= tx_batch/8) return 64000;
        return window;
    }
};''')
    edit(p,'tx_queued: bool = false,',r'''tx_queued: bool = false,
        lab_first: u64 = 0,
        lab_due: u64 = 0,
        lab_seen: usize = 0,
        lab_tx_rate: LabRate = .{},
        lab_rx_rate: LabRate = .{},
        lab_rx_next: ?*Self = null,
        lab_rx_due: u64 = 0,''')
    edit(p,'pub fn deinit(h: *Self) void {',r'''pub fn deinit(h: *Self) void {
            var lab_buf: [768]u8 = undefined;
            const line = std.mem.print(&lab_buf, "NATIVE_DIM send_calls={d} recv_calls={d} tx={d} rx={d} held={d} age_ns_sum={d} age_ns_max={d} batches={d} full={d} rx_waits={d} over_128us={d} tx_peak={d} rx_peak={d} hot_flush={d}\n", .{h.lab_send,h.lab_recv,h.lab_tx,h.lab_rx,h.lab_held,h.lab_age,h.lab_max,h.lab_batches,h.lab_full,h.lab_rx_waits,h.lab_late,h.lab_peak,h.lab_rx_peak,h.lab_hot}) catch unreachable;
            _ = sys.write(2,line);''')
    edit(p,'s.tx_count += 1;',r'''if (s.tx_count == 0) {
                s.lab_first = sys.monotonicNs();
                s.lab_due = s.lab_first + 128000;
                s.lab_seen = 0;
            }
            s.tx_count += 1;
            if (s.tx_count == tx_batch) {
                h.flushTx(w, s);
                return true;
            }''')
    edit(p,'var list = h.tx_head;',r'''h.lab_deadline = 0;
            var rx_list = h.lab_rx_head;
            h.lab_rx_head = null;
            while (rx_list) |rs| {
                rx_list = rs.lab_rx_next;
                rs.lab_rx_next = null;
                if (rs.lab_rx_due <= sys.monotonicNs()) {
                    rs.lab_rx_due = 0;
                    h.armRecv(w,rs);
                } else {
                    rs.lab_rx_next = h.lab_rx_head;
                    h.lab_rx_head = rs;
                    if (h.lab_deadline == 0 or rs.lab_rx_due < h.lab_deadline) h.lab_deadline = rs.lab_rx_due;
                }
            }
            var list = h.tx_head;''')
    edit(p,'list = s.tx_next;\n                s.tx_next = null;',r'''list = s.tx_next;
                if (s.tx_count > 0 and !s.closing) {
                    const stamp = sys.monotonicNs();
                    if (s.tx_count > s.lab_seen) {
                        const delay = s.lab_tx_rate.observe(stamp, s.tx_count - s.lab_seen);
                        if (delay == 0) h.lab_hot += 1;
                        s.lab_seen = s.tx_count;
                        s.lab_due = @min(s.lab_due, s.lab_first + delay);
                    }
                    if (s.tx_count < tx_batch and stamp < s.lab_due) {
                        s.tx_next = h.tx_head;
                        h.tx_head = s;
                        h.lab_held += 1;
                        if (h.lab_deadline == 0 or s.lab_due < h.lab_deadline) h.lab_deadline = s.lab_due;
                        continue;
                    }
                }
                s.tx_next = null;''')
    edit(p,'const n: usize = s.tx_count;',r'''const n: usize = s.tx_count;
            if (n != 0) {
                const stamp = sys.monotonicNs();
                if (n > s.lab_seen) _ = s.lab_tx_rate.observe(stamp,n-s.lab_seen);
                const age = stamp -| s.lab_first;
                h.lab_batches += 1;
                h.lab_peak = @max(h.lab_peak,n);
                if (n == tx_batch) h.lab_full += 1;
                if (age > 128000) h.lab_late += 1;
                h.lab_age += age;
                h.lab_max = @max(h.lab_max, age);
            }''')
    edit(p,'const recv_batch = 16;','const recv_batch = 64;')
    edit(p,'const r = sys.linuxResult(linux.recvmmsg(','''h.lab_recv += 1;
                const r = sys.linuxResult(linux.recvmmsg(''')
    edit(p,'h.deliverBatch(w, s, &rb, got);',r'''h.lab_rx += got;
                h.lab_rx_peak = @max(h.lab_rx_peak,got);
                h.deliverBatch(w, s, &rb, got);''')
    edit(p,'if (!h.recvBatches(w, s)) {',r'''const rx_before = h.lab_rx;
                if (!h.recvBatches(w, s)) {''')
    edit(p,'h.armRecv(w, s);\n                return .disarm;\n            }\n            var budget: u32 = 64;',r'''const delta = h.lab_rx - rx_before;
                const stamp = sys.monotonicNs();
                const delay = s.lab_rx_rate.observe(stamp,@intCast(delta));
                if (delta > 0 and delay > 0 and !s.closing and !s.migrating) {
                    s.lab_rx_due = stamp + delay;
                    s.lab_rx_next = h.lab_rx_head;
                    h.lab_rx_head = s;
                    h.lab_rx_waits += 1;
                } else {
                    h.armRecv(w, s);
                }
                return .disarm;
            }
            var budget: u32 = 64;''')
    edit(p,'fn unlinkTx(h: *Self, s: *U) void {',r'''fn labCancelRx(h: *Self, s: *U) void {
            if (s.lab_rx_due == 0) return;
            var cursor = &h.lab_rx_head;
            while (cursor.*) |item| : (cursor = &item.lab_rx_next) {
                if (item == s) {
                    cursor.* = s.lab_rx_next;
                    break;
                }
            }
            s.lab_rx_next = null;
            s.lab_rx_due = 0;
        }

        fn unlinkTx(h: *Self, s: *U) void {''')
    edit(p,'h.dropTx(w, s);','h.labCancelRx(s);\n            h.dropTx(w, s);')
    edit(p,'_ = h;\n            s.migrating = true;', 'h.labCancelRx(s);\n            s.migrating = true;')
    edit(p,'pub fn udpFinalize(h: *Self, w: *W, s: *U) void {\n            _ = h;', 'pub fn udpFinalize(h: *Self, w: *W, s: *U) void {\n            h.labCancelRx(s);')
    # Linux amd64 only. Keep the existing wait for whole milliseconds.
    edit('src/io/epoll.zig','const rc = linux.epoll_wait(loop.epfd, loop.events.ptr, @intCast(loop.events.len), timeout_ms);',r'''const rc = if (timeout_ms > 0 and timeout_ns < std.time.ns_per_ms) block: {
                const ts = [2]u64{0,timeout_ns};
                const res = linux.syscall6(.epoll_pwait2,@intCast(loop.epfd),@intFromPtr(loop.events.ptr),loop.events.len,@intFromPtr(&ts),0,8);
                if (linux.errno(res) == .NOSYS or linux.errno(res) == .PERM)
                    break :block linux.epoll_wait(loop.epfd, loop.events.ptr, @intCast(loop.events.len), timeout_ms);
                break :block res;
            } else linux.epoll_wait(loop.epfd, loop.events.ptr, @intCast(loop.events.len), timeout_ms);''')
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
            def total(key):
                return sum(int(x) for x in re.findall(r'\b'+key+r'=(\d+)', ' '.join(lines)))
            if total('batches'):
                print('TX mean batch %.2f mean age %.2f us, RX packets/attempt %.2f' %
                      (total('tx')/total('batches'),total('age_ns_sum')/total('batches')/1000,
                       total('rx')/max(1,total('recv_calls'))),file=f)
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
