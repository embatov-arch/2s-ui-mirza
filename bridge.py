from pathlib import Path
def edit(path, old, new):
    p=Path(path)
    src=p.read_text()
    if src.count(old)!=1: raise RuntimeError(f'{path}: wrong source for {old[:80]}')
    p.write_text(src.replace(old,new))
h='src/handler/handler.zig'
edit(h, 'pub const early_iov = 8;', '''pub const early_iov = 8;

// Single-engine lab ABI. Installed before the workers are started.
// open(6) returns a readiness socket, open(17) returns a native UDP fd.
// take() consumes a pending TCP dial exactly once, including cancellations.
pub const OpenFn = *const fn (u8, u8, [*]const u8, u16, [*]const u8, u16) callconv(.c) c_int;
pub const TakeFn = *const fn (c_int, c_int) callconv(.c) c_int;
pub var sb_open: ?OpenFn = null;
pub var sb_take: ?TakeFn = null;

fn sbOpen(proto: u8, src: addr.Endpoint, dst: addr.Endpoint) c_int {
    const f = sb_open orelse return -1;
    if (src.addr.family != dst.addr.family) return -1;
    return f(proto, @backingInt(src.addr.family), &src.addr.bytes, src.port, &dst.addr.bytes, dst.port);
}''')
edit(h,'        phase: Phase = .idle,','''        phase: Phase = .idle,
        sb_source: addr.Endpoint = .{},
        sb_pending: bool = false,''')
edit('src/stack/tcp.zig','            c.up.dial.bypass = bypass;', '''            c.up.dial.bypass = bypass;
            c.up.dial.sb_source = .{ .addr = addr.Address.fromSlice(c.remote[0..al]), .port = c.remote_port };''')
edit(h,'            const e = h.openFresh(w, d);\n            if (e != .success) return h.finish(w, d, e);','''            if (owner == .tcp) {
                const signal = sbOpen(6, d.sb_source, d.target);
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
            };''','''            const fd = sbOpen(17, sb_src, sb_dst);
            if (fd < 0) return false;''')
with open('src/ffi/ffi.zig','a') as f:
    f.write("""
export fn zeptun_install_box(open_cb: zeptun.handler.OpenFn, take_cb: zeptun.handler.TakeFn) callconv(.c) void {
    zeptun.handler.sb_open = open_cb;
    zeptun.handler.sb_take = take_cb;
}
""")
edit('build.zig','    b.installArtifact(main.static_lib);','''    b.installArtifact(main.static_lib);
    const lab = b.step("boxlib", "Linux direct bridge only");
    lab.dependOn(&b.addInstallArtifact(main.shared_lib.?, .{}).step);''')
