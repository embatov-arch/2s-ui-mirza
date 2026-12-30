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
        lab_busy: u64 = 0,
        lab_overlap: u64 = 0,
        lab_thread: ?std.Thread = null,
        lab_state: std.atomic.Value(u32) = .init(0),
        lab_job: ?*TxQueue = null,
        lab_fd: sys.fd_t = sys.invalid_fd,
        lab_n: usize = 0,
        lab_sent: usize = 0,
        lab_calls: u64 = 0,
        lab_partial: u64 = 0,
        lab_lost: u64 = 0,
        lab_rb: RecvBatch = undefined,
        lab_names: [1024]sys.Sockaddr = undefined,
        lab_iov: [1024]sys.iovec_const = undefined,
        lab_msgs: [1024]std.os.linux.mmsghdr = undefined,
        lab_age: u64 = 0,
        lab_max: u64 = 0,
        lab_batches: u64 = 0,
        lab_full: u64 = 0,
        lab_bins: [4]u64 = .{0,0,0,0},
        lab_rx_waits: u64 = 0,
        lab_late: u64 = 0,
        lab_peak: usize = 0,
        lab_rx_peak: usize = 0,''')
    edit(p,'const tx_batch = 64;',r'''const tx_batch = 64;
const lab_cap = 1024;
const lab_max_ns: u64 = 256000;
fn labDelay(n: usize) u64 {
    if (n >= lab_cap) return 0;
    if (n >= 512) return lab_max_ns / 2;
    return lab_max_ns;
}
''')
    edit(p,'tx_queued: bool = false,',r'''tx_queued: bool = false,
        lab_first: u64 = 0,
        lab_due: u64 = 0,
        lab_seen: usize = 0,
        lab_width: u32 = 64,
        lab_rx_next: ?*Self = null,
        lab_rx_due: u64 = 0,''')
    edit(p,'pub fn deinit(h: *Self) void {',r'''pub fn deinit(h: *Self) void {
            var lab_buf: [768]u8 = undefined;
            const line = std.mem.print(&lab_buf, "NATIVE_DIM send_calls={d} recv_calls={d} tx={d} rx={d} held={d} age_ns_sum={d} age_ns_max={d} batches={d} full={d} rx_waits={d} over_256us={d} tx_peak={d} rx_peak={d} overlap={d} sender_busy={d} partial={d} unsent={d} tx_1_127={d} tx_128_255={d} tx_256_511={d} tx_512_1023={d}\n", .{h.lab_calls,h.lab_recv,h.lab_tx,h.lab_rx,h.lab_held,h.lab_age,h.lab_max,h.lab_batches,h.lab_full,h.lab_rx_waits,h.lab_late,h.lab_peak,h.lab_rx_peak,h.lab_overlap,h.lab_busy,h.lab_partial,h.lab_lost,h.lab_bins[0],h.lab_bins[1],h.lab_bins[2],h.lab_bins[3]}) catch unreachable;
            _ = sys.write(2,line);''')
    edit(p,'s.tx_count += 1;',r'''if (s.tx_count == 0) {
                if (h.lab_state.load(.acquire) == 1) h.lab_overlap += 1;
                s.lab_first = sys.monotonicNs();
                s.lab_due = s.lab_first + lab_max_ns;
                s.lab_seen = 0;
            }
            s.tx_count += 1;
            if (s.tx_count >= lab_limit or w.pool.available() <= w.pool.reserve + 1) {
                h.flushTx(w, s);
                return true;
            }''')
    edit(p,'var list = h.tx_head;',r'''h.lab_deadline = 0;
            if (h.lab_state.load(.acquire) == 2) h.labReap(w);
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
                        const delay = labDelay(s.tx_count);
                        s.lab_seen = s.tx_count;
                        s.lab_due = @min(s.lab_due, s.lab_first + delay);
                    }
                    if (s.tx_count < lab_cap and stamp < s.lab_due) {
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
                const age = stamp -| s.lab_first;
                h.lab_batches += 1;
                h.lab_peak = @max(h.lab_peak,n);
                if (n == lab_cap) {
                    h.lab_full += 1;
                } else {
                    const bucket: usize = if (n < 128) 0 else if (n < 256) 1 else if (n < 512) 2 else 3;
                    h.lab_bins[bucket] += 1;
                }
                if (age > lab_max_ns) h.lab_late += 1;
                h.lab_age += age;
                h.lab_max = @max(h.lab_max, age);
            }''')
    # Retain the original 64-entry ABI for Go and the SOCKS fallback.
    edit(p,'items: [tx_batch]TxItem,','items: [lab_cap]TxItem,')
    edit(p,'tx_count: u8 = 0,','tx_count: u16 = 0,')
    edit(p,'if (s.tx_count == tx_batch) h.flushTx(w, s);',r'''const lab_limit: u16 = if (s.box_peer == null and h.kind != .socks5) lab_cap else tx_batch;
            if (s.tx_count >= lab_limit) h.flushTx(w, s);''')
    edit(p,'pub fn flushTx(h: *Self, w: *W, s: *U) void {',r'''// One producer and one sender per worker. Only the producer recycles
        // buffers. 0 = idle, 1 = occupied, 2 = complete, 3 = stop.
        fn labSignal(h: *Self, state: u32) void {
            h.lab_state.store(state,.release);
            _ = std.os.linux.syscall6(.futex,@intFromPtr(&h.lab_state.raw),129,1,0,0,0);
        }
        fn labWait(h: *Self, state: u32) void {
            _ = std.os.linux.syscall6(.futex,@intFromPtr(&h.lab_state.raw),128,state,0,0,0);
        }
        fn labSender(h: *Self) void {
            const linux = std.os.linux;
            while (true) {
                const state = h.lab_state.load(.acquire);
                if (state == 3) return;
                if (state != 1) {
                    h.labWait(state);
                    continue;
                }
                const items = h.lab_job.?.items[0..h.lab_n];
                for (items,0..) |it,i| {
                    h.lab_iov[i] = .{.base=it.buf.ptr+it.off,.len=it.len};
                    h.lab_names[i] = sys.Sockaddr.fromEndpoint(it.dst);
                    h.lab_msgs[i] = .{.hdr=.{
                        .name=@ptrCast(@alignCast(h.lab_names[i].mutPtr())),
                        .namelen=h.lab_names[i].len,
                        .iov=@ptrCast(@constCast(&h.lab_iov[i])),.iovlen=1,
                        .control=null,.controllen=0,.flags=0,
                    },.len=0};
                }
                var pos: usize = 0;
                var stalled: usize = 0;
                while (pos < items.len) {
                    h.lab_calls += 1;
                    const rc = sys.linuxResult(linux.sendmmsg(h.lab_fd,h.lab_msgs[pos..].ptr,@intCast(items.len-pos),linux.MSG.DONTWAIT|linux.MSG.NOSIGNAL));
                    if (rc > 0) {
                        pos += @intCast(rc);
                        if (pos < items.len) h.lab_partial += 1;
                        stalled = 0;
                        continue;
                    }
                    if (rc == 0) break;
                    const reason = sys.toErrno(rc);
                    if (reason == .intr) continue;
                    if ((reason == .again or reason == .nobufs) and stalled < 2) {
                        stalled += 1;
                        var pollfd = [2]i32{h.lab_fd,4};
                        _ = linux.syscall6(.poll,@intFromPtr(&pollfd),1,1,0,0,0);
                        continue;
                    }
                    break;
                }
                h.lab_sent = pos;
                h.labSignal(2);
            }
        }
        fn labReap(h: *Self,w: *W) void {
            const q = h.lab_job orelse return;
            if (h.lab_state.load(.acquire) == 1) {
                h.lab_busy += 1;
                while (h.lab_state.load(.acquire) == 1) h.labWait(1);
            }
            const items = q.items[0..h.lab_n];
            for (items[0..h.lab_sent]) |it| w.counters.add(.upstream_tx_bytes,it.len);
            const lost = items.len-h.lab_sent;
            h.lab_lost += lost;
            w.counters.add(.udp_dropped,lost);
            for (items) |it| w.pool.put(it.buf);
            h.tx_queues.put(q);
            h.lab_job = null;
        }
        pub fn labJoin(h: *Self,w: *W) void {
            h.labReap(w);
            if (h.lab_thread) |thread| {
                h.labSignal(3);
                thread.join();
                h.lab_thread = null;
            }
        }
        pub fn flushTx(h: *Self, w: *W, s: *U) void {''')
    edit(p,'defer h.tx_queues.put(q);',r'''if (s.box_peer == null and h.kind != .socks5 and n > 0) {
                h.labReap(w);
                if (!s.closing and s.fd != sys.invalid_fd) {
                    if (h.lab_thread == null) {
                        h.lab_thread = std.Thread.spawn(.{},Self.labSender,.{h}) catch @panic("native lab sender unavailable");
                    }
                    h.lab_job = q;
                    h.lab_fd = s.fd;
                    h.lab_n = n;
                    h.lab_tx += n;
                    h.labSignal(1);
                } else {
                    w.counters.add(.udp_dropped,n);
                    for (q.items[0..n]) |it| w.pool.put(it.buf);
                    h.tx_queues.put(q);
                }
                return;
            }
            defer h.tx_queues.put(q);''')
    edit(p,'pub fn udpClose(h: *Self, w: *W, s: *U) void {','pub fn udpClose(h: *Self, w: *W, s: *U) void {\n            if (s.fd == h.lab_fd) h.labReap(w);')
    edit('src/engine.zig','w.drainInbox();\n            switch (w.device)', 'w.handler.labJoin(w);\n            w.drainInbox();\n            switch (w.device)')
    edit(p,'const recv_batch = 16;','const recv_batch = 1024;')
    edit(p,'var rb: RecvBatch = undefined;\n            var budget: u32 = 64;', 'const rb = &h.lab_rb;\n            var budget: u32 = recv_batch;')
    edit(p,'const want = @min(budget, recv_batch);','const want = @min(budget, s.lab_width, @max(1, (w.pool.available() -| w.pool.reserve) / 2));')
    edit(p,'const r = sys.linuxResult(linux.recvmmsg(','''h.lab_recv += 1;
                const r = sys.linuxResult(linux.recvmmsg(''')
    edit(p,'h.deliverBatch(w, s, &rb, got);',r'''h.lab_rx += got;
                h.lab_rx_peak = @max(h.lab_rx_peak,got);
                s.lab_width = @intCast(@min(recv_batch,@max(8,got*2)));
                h.deliverBatch(w, s, rb, got);''')
    edit(p,'if (!h.recvBatches(w, s)) {',r'''const rx_before = h.lab_rx;
                if (!h.recvBatches(w, s)) {''')
    edit(p,'h.armRecv(w, s);\n                return .disarm;\n            }\n            var budget: u32 = 64;',r'''const delta = h.lab_rx - rx_before;
                const stamp = sys.monotonicNs();
                const delay = labDelay(@intCast(delta));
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
    # Sample outside the iperf timing window. Kernel counters can overlap.
    edit(p,'def counters(tag, down):',r'''def loss_snapshot():
    out={}
    for ns,side in [(C,'client'),(S,'server')]:
        for dev in json.loads(ip(ns,'-j','-s','link','show')):
            if dev['ifname'] not in ('eth0','tun0'):continue
            stats=dev.get('stats64') or dev['stats']
            for d in ('tx','rx'):
                for k in ('packets','dropped','errors'):
                    out[f"{side}.{dev['ifname']}.{d}.{k}"]=stats[d].get(k,0)
        lines=[l.split()[1:] for l in run('ip','netns','exec',ns,'cat','/proc/net/snmp').splitlines() if l.startswith('Udp:')]
        if len(lines)==2:
            for k,v in zip(*lines):
                out[side+'.udp.'+k]=int(v)
    return out

def counters(tag, down):''')
    edit(p,'    before=counters(tag,down)','    initial=loss_snapshot()\n    before=counters(tag,down)')
    edit(p,'        after=counters(tag,down)',r'''        after=counters(tag,down)
        diff={k:v-initial.get(k,0) for k,v in loss_snapshot().items()}
        with open('summary','a') as f:
            print('Kernel deltas',direction,json.dumps(diff,sort_keys=True),file=f)''')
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
    Path('summary').write_text('Double buffer 1024, 256 us below 512, 128 us at 512, immediate at 1024: UDP -b 0, 1350 bytes, 3s/direction, no TUN offload, UDP GRO or GSO\npath mode dir TX RX Gbit/s loss% clientCPU proxyCPU iperfCPU tun cEth sEth sLo\n')
    bench('fast')
    print(Path('summary').read_text())
    if failed:sys.exit(str(failed))
""")
