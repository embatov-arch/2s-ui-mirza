from pathlib import Path
def edit(path, old, new):
    p=Path(path)
    src=p.read_text()
    if src.count(old)!=1: raise RuntimeError(f'{path}: wrong source for {old[:80]}')
    p.write_text(src.replace(old,new))
h='src/handler/handler.zig'
edit(h, 'pub const early_iov = 8;', '''pub const early_iov = 8;

// Single-engine lab ABI. Installed before the workers are started.
// open(6) returns a readiness socket, open(17) returns a UDP socket or a framed session.
// take() consumes a pending TCP dial exactly once, including cancellations.
pub const OpenFn = *const fn (u8, u8, [*]const u8, u16, [*]const u8, u16, *u8) callconv(.c) c_int;
pub const TakeFn = *const fn (c_int, c_int) callconv(.c) c_int;
pub var sb_open: ?OpenFn = null;
pub var sb_take: ?TakeFn = null;

fn sbOpen(proto: u8, src: addr.Endpoint, dst: addr.Endpoint, framed: *u8) c_int {
    const f = sb_open orelse return -1;
    if (src.addr.family != dst.addr.family) return -1;
    return f(proto, @backingInt(src.addr.family), &src.addr.bytes, src.port, &dst.addr.bytes, dst.port, framed);
}''')
edit(h,'        phase: Phase = .idle,','''        phase: Phase = .idle,
        sb_source: addr.Endpoint = .{},
        sb_pending: bool = false,''')
edit('src/stack/tcp.zig','            c.up.dial.bypass = bypass;', '''            c.up.dial.bypass = bypass;
            c.up.dial.sb_source = .{ .addr = addr.Address.fromSlice(c.remote[0..al]), .port = c.remote_port };''')
edit(h,'            const e = h.openFresh(w, d);\n            if (e != .success) return h.finish(w, d, e);','''            if (owner == .tcp and sb_open != null) {
                var framed: u8 = 0;
                const signal = sbOpen(6, d.sb_source, d.target, &framed);
                if (signal < 0) return h.finish(w, d, .hostunreach);
                w.loop.register(signal) catch {
                    _ = sb_take.?(signal, 0);
                    sys.close(signal);
                    return h.finish(w, d, .badf);
                };
                d.fd = signal;
                d.sb_pending = true;
                d.phase = .connecting;
                b.c.op = .{ .recv = .{ .fd = signal, .buf = b.rbuf[0..1] } };
                w.loop.submit(&b.c);
                w.wheel.schedule(&b.timer, w.now() + h.connect_timeout_ms);
                return;
            }
            const e = h.openFresh(w, d);
            if (e != .success) return h.finish(w, d, e);''')
edit(h,'''            const h = &w.handler;
            if (d.aborted) {''','''            const h = &w.handler;
            if (d.sb_pending) {
                if (result < 0 and !d.aborted and !d.timed_out) {
                    const err_no = sys.toErrno(result);
                    if (err_no == .again or err_no == .intr) return .rearm;
                }
                d.sb_pending = false;
                const signal = d.fd;
                const ok = result == 1 and !d.aborted and !d.timed_out;
                const upstream = sb_take.?(signal, @intFromBool(ok));
                w.loop.unregister(signal);
                sys.close(signal);
                d.fd = sys.invalid_fd;
                if (upstream < 0) {
                    h.finish(w, d, if (d.aborted) .canceled else if (d.timed_out) .timedout else .hostunreach);
                    return .disarm;
                }
                w.loop.register(upstream) catch {
                    sys.close(upstream);
                    h.finish(w, d, .badf);
                    return .disarm;
                };
                d.fd = upstream;
                direct.tuneTcp(upstream);
                h.finish(w, d, .success);
                return .disarm;
            }
            if (d.aborted) {''')
edit('src/stack/udp.zig','if (v6) .v6 else .v4, pkt.ip.tos, bypass)) {','''if (v6) .v6 else .v4, pkt.ip.tos, bypass, s.client, .{ .addr = addr.Address.fromSlice(pkt.ip.dst(data)), .port = uh.dst_port })) {''')
edit(h,'pub fn udpOpen(h: *Self, w: *W, s: *U, family: addr.Family, tos: u8, bypass: bool) bool {',
     'pub fn udpOpen(h: *Self, w: *W, s: *U, family: addr.Family, tos: u8, bypass: bool, sb_src: addr.Endpoint, sb_dst: addr.Endpoint) bool {')
edit(h,'''            const fd = sys.socket(family, .udp) catch return false;
            h.protect.apply(fd, family) catch {
                sys.close(fd);
                return false;
            };''','''            var framed: u8 = 0;
            const fd = if (sb_open != null) sbOpen(17, sb_src, sb_dst, &framed) else native: {
                const sock = sys.socket(family, .udp) catch return false;
                h.protect.apply(sock, family) catch {
                    sys.close(sock);
                    return false;
                };
                break :native sock;
            };
            if (fd < 0) return false;
            if (framed != 0) s.box_peer = sb_dst;''')
with open('src/ffi/ffi.zig','a') as f:
    f.write("""
export fn zeptun_install_box(open_cb: zeptun.handler.OpenFn, take_cb: zeptun.handler.TakeFn) callconv(.c) void {
    zeptun.handler.sb_open = open_cb;
    zeptun.handler.sb_take = take_cb;
}
""")
edit('build.zig','    b.installArtifact(main.static_lib);','''    b.installArtifact(main.static_lib);
    const lab = b.step("boxlib", "Linux sing-box router bridge");
    lab.dependOn(&b.addInstallArtifact(main.shared_lib.?, .{}).step);''')
edit(h, '        fake_dst: ?addr.Endpoint = null,','''        fake_dst: ?addr.Endpoint = null,
        box_peer: ?addr.Endpoint = null,''')
edit(h,'''            direct.setDscp(fd, family, s.tos);
            s.gro = direct.tuneUdp(fd);
            s.err_queue = direct.recvErrors(fd, family);''','''            if (s.box_peer == null) {
                direct.setDscp(fd, family, s.tos);
                s.gro = direct.tuneUdp(fd);
                s.err_queue = direct.recvErrors(fd, family);
            }''')
edit(h, '            if (sys.is_linux and (gso == 0 or len <= gso) and h.queueTx(w, s, dst, b, off, len)) return;', '''            if (s.box_peer) |peer| {
                if (!peer.eql(dst) or len > 65535) {
                    w.counters.inc(.udp_dropped);
                    return;
                }
                var header: [2]u8 = undefined;
                std.mem.writeInt(u16, &header, gso, .big);
                const vec = [2]sys.iovec_const{
                    .{ .base = &header, .len = header.len },
                    .{ .base = b.ptr + off, .len = len },
                };
                const sent = sys.sendvNow(s.fd, &vec);
                if (sent < 0 or @as(u32, @intCast(sent)) != len + 2) {
                    w.counters.inc(.udp_dropped);
                } else w.counters.add(.upstream_tx_bytes, len);
                return;
            }
            if (sys.is_linux and (gso == 0 or len <= gso) and h.queueTx(w, s, dst, b, off, len)) return;''')
edit(h,'                h.deliverBatch(w, s, &rb, got);','''                if (s.box_peer != null) {
                    // A zero-size seqpacket is EOF. Deliver buffered replies first.
                    for (rb.msgs[0..got], 0..) |msg, n| {
                        if (msg.len == 0) {
                            for (rb.bufs[n..got]) |unused| w.pool.put(unused);
                            if (n != 0) h.deliverBatch(w, s, &rb, n);
                            return false;
                        }
                    }
                }
                h.deliverBatch(w, s, &rb, got);''')
edit(h, '                const gro: u16 = if (s.gro and m.hdr.controllen > 0) direct.readUdpGro(rb.controls[i][0..@min(m.hdr.controllen, rb.controls[i].len)]) else 0;', '''                if (s.box_peer) |peer| {
                    if (b.len == 0 or b.ptr[b.off] != 1 or (m.hdr.flags & std.os.linux.MSG.TRUNC) != 0) {
                        w.counters.inc(.udp_dropped);
                        w.pool.put(b);
                        continue;
                    }
                    b.trimFront(1);
                    w.counters.add(.upstream_rx_bytes, b.len);
                    run.add(w, s, peer, b, coalesce);
                    continue;
                }
                const gro: u16 = if (s.gro and m.hdr.controllen > 0) direct.readUdpGro(rb.controls[i][0..@min(m.hdr.controllen, rb.controls[i].len)]) else 0;''')
