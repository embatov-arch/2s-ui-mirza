#!/usr/bin/env python3
# Run only on GitHub Actions after the pinned J3 source preparation.
from pathlib import Path
import json
import re
import subprocess as sp
import sys

panel = Path.cwd().resolve()
root = Path(sys.argv[1]).resolve()
core = root / 'sing-box'
proto = core / 'protocol/tuic'
transport = root / 'modules/mirzaquic-purego/transport'
changed = []

def edit(s, old, new):
    n = s.count(old)
    assert n == 1, (old, n)
    return s.replace(old, new, 1)

def rx(s, pattern, replacement):
    s, n = re.subn(pattern, replacement, s, flags=re.M)
    assert n == 1, (pattern, n)
    return s

def save(p, s):
    p.write_text(s)
    changed.append(p)

# One TUIC service in sing-box, using the existing J3 transport directly.
# Generic identity preserves the standalone core's int and the panel's string.
# Do not change the panel's DB, naming, router, accounting, or node controller.
p = proto / 'mirza_native_server.go'
s = p.read_text()
s = edit(s, 'type mirzaNativeUser struct', 'type mirzaNativeUser[U comparable] struct')
s = rx(s, r'^(\s*index\s+)int$', r'\1U')
s = edit(s, 'type mirzaNativeService struct', 'type MirzaNativeService[U comparable] struct')
s = rx(s, r'^\s*inbound\s+\*Inbound$', '''
    inbound mirzaInboundHandler
    tlsConfig sbtls.ServerConfig
    localAddr func() net.Addr
    userMu sync.Mutex
    active map[*transport.SharedSession]mirzaActiveUser[U]
''')
s = rx(s, r'^(\s*users\s+map\[\[16\]byte\])mirzaNativeUser$', r'\1mirzaNativeUser[U]')
a = s.index('func newMirzaNativeService(')
b = s.index('{', a)
s = s[:a] + '''type mirzaInboundHandler interface {
    NewConnectionEx(context.Context, net.Conn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc)
    NewPacketConnectionEx(context.Context, N.PacketConn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc)
}

type mirzaActiveUser[U comparable] struct {
    id [16]byte
    user mirzaNativeUser[U]
}

func NewMirzaNativeService[U comparable](ctx context.Context, tlsConfig sbtls.ServerConfig,
    localAddr func() net.Addr, handler mirzaInboundHandler, cc string,
    timeout time.Duration, early bool) (*MirzaNativeService[U], error) ''' + s[b:]
s = edit(s, '&mirzaNativeService{', '&MirzaNativeService[U]{')
s = edit(s, 'inbound: h,', 'inbound: handler, tlsConfig: tlsConfig, localAddr: localAddr,')
s = s.replace('*mirzaNativeService)', '*MirzaNativeService[U])')
a = s.index('func (s *MirzaNativeService[U]) UpdateUsers(')
b = s.index('func (s *MirzaNativeService[U]) Start(', a)
s = s[:a] + '''// Replace the table atomically and retire only affected sessions.
func (s *MirzaNativeService[U]) UpdateUsers(indices []U, ids [][16]byte, passwords []string) {
    next := make(map[[16]byte]mirzaNativeUser[U], len(ids))
    for i, id := range ids {
        next[id] = mirzaNativeUser[U]{indices[i], passwords[i]}
    }
    s.userMu.Lock()
    s.users = next
    var retire []*transport.SharedSession
    for h, a := range s.active {
        if u, ok := next[a.id]; !ok || u != a.user {
            retire = append(retire, h)
            delete(s.active, h)
        }
    }
    s.userMu.Unlock()
    for _, h := range retire { _ = h.Close() }
}

func (s *MirzaNativeService[U]) KickUser(user U) int {
    s.userMu.Lock()
    var retire []*transport.SharedSession
    for h, a := range s.active {
        if a.user.index == user {
            retire = append(retire, h)
            delete(s.active, h)
        }
    }
    s.userMu.Unlock()
    n := 0
    for _, h := range retire {
        if h.Close() == nil { n++ }
    }
    return n
}

''' + s[b:]
s = edit(s, 's.inbound.tlsConfig.STDConfig()', 's.tlsConfig.STDConfig()')
s = edit(s, 's.inbound.listener.UDPAddr()', 's.localAddr()')
a = s.index('func (s *MirzaNativeService[U]) authenticate(')
b = s.index('func (s *MirzaNativeService[U]) accept(', a)
part = s[a:b]
part = edit(part, 'b []byte) (int, error)', 'b []byte, h *transport.SharedSession) (U, error)')
part = edit(part, '(U, error) {', '''(U, error) {
    var zero U
    s.userMu.Lock()
    defer s.userMu.Unlock()
''')
part = part.replace('return 0,', 'return zero,')
part = edit(part, 'return u.index, nil', '''if s.active == nil {
        s.active = make(map[*transport.SharedSession]mirzaActiveUser[U])
    }
    s.active[h] = mirzaActiveUser[U]{id: id, user: u}
    return u.index, nil''')
s = s[:a] + part + s[b:]
s = edit(s, 's.authenticate(&info, b)', 's.authenticate(&info, b, h)')
s = edit(s, 'var user int', 'var user U')
s = edit(s, 'user int, peer M.Socksaddr', 'user U, peer M.Socksaddr')
s = rx(s, r'(\bClosed:\s*func\(e error\) \{)', r'''\1
            s.userMu.Lock()
            delete(s.active, h)
            s.userMu.Unlock()
''')
imports = []
for imp in ['"sync"', 'sbtls "github.com/sagernet/sing-box/common/tls"', 'N "github.com/sagernet/sing/common/network"']:
    if imp.split()[-1] not in s:
        imports.append(imp)
if imports:
    s = edit(s, 'import (\n', 'import (\n' + '\n'.join(imports) + '\n')
assert 'mirzaNativeService' not in s
save(p, s)

# Keep the original standalone sing-box TUIC inbound using the same service.
p = proto / 'inbound.go'
s = p.read_text()
s = edit(s, '*mirzaNativeService', '*MirzaNativeService[int]')
s = rx(s, r'newMirzaNativeService\(ctx,\s*inbound,',
       'NewMirzaNativeService[int](ctx, tlsConfig, func() net.Addr { return inbound.listener.UDPAddr() }, inbound,')
if '"net"' not in s:
    s = edit(s, 'import (\n', 'import (\n"net"\n')
save(p, s)

# Panel TUIC inbound now uses that native service, not sing-quic TUIC.
p = panel / 'core/protocol/tuic/inbound.go'
s = p.read_text()
s = edit(s, '\tqtls "github.com/sagernet/sing-quic"\n', '')
s = edit(s, '"github.com/sagernet/sing-quic/tuic"', 'sbtuic "github.com/sagernet/sing-box/protocol/tuic"')
s = edit(s, '*tuic.Service[string]', '*sbtuic.MirzaNativeService[string]')
a = s.index('\tvar udpTimeout time.Duration')
b = s.index('\tvar userList []string', a)
s = s[:a] + '''    service, err := sbtuic.NewMirzaNativeService[string](ctx, tlsConfig,
        func() net.Addr { return inbound.listener.UDPAddr() }, inbound,
        options.CongestionControl, time.Duration(options.AuthTimeout), options.ZeroRTTHandshake)
    if err != nil { return nil, err }
''' + s[b:]
# Old header describes the original copy, not this native integration.
a = s.index('package tuic')
s = '// Panel TUIC inbound: direct use of the shared native sing-box service.\n' + s[a:]
save(p, s)

p = panel / 'core/protocol/tuic/users.go'
s = p.read_text()
s = edit(s, 'return h.sessions().CloseUsers(usersession.KeepSet(userList)).RestartRequired()', 'return nil')
s = edit(s, 'return h.sessions().KickUserSessions(user)', 'return usersession.Result{Cut: h.server.KickUser(user)}')
a = s.index('// gracefulTLS hands')
b = s.index('// KickUser cuts', a)
s = s[:a] + s[b:]
s = edit(s, '\t"github.com/shenaba/2s-ui/core/quicgrace"\n', '')
s = edit(s, '\t"github.com/sagernet/sing-box/common/tls"\n', '')
a = s.index('// The second half')
b = s.index('func (h *Inbound) UpdateUsers', a)
s = s[:a] + '// The native service retires affected authenticated QUIC sessions directly.\n' + s[b:]
save(p, s)

# Send an authenticated application CONNECTION_CLOSE for established server
# sessions before the event-loop owner disposes of the session/socket.
# No new packetizer, transport, timer, queue, or congestion controller.
p = transport / 'send_linux.go'
s = p.read_text()
a = s.index('func framePlainLen(')
b = s.index('\nfunc ', a+1)
part = s[a:b]
part = edit(part, 'case f.Type == wire.FrameCrypto:', '''case f.Type == wire.FrameApplicationClose:
        n += wire.VarintLen(f.ErrorCode) + wire.VarintLen(uint64(len(f.Data))) + len(f.Data)
    case f.Type == wire.FrameCrypto:''')
save(p, s[:a] + part + s[b:])

p = transport / 'session_linux.go'
s = p.read_text()
s += '''
// sendGracefulClose is owner-only and best effort. A peer may be gone, or
// the socket may be blocked. Never re-enter the loop or wait on a remote peer.
func (q *Session) sendGracefulClose(now time.Duration) {
    if q.closed != nil { return }
    if q.ensureKeys(now) != nil { return }
    pn, ok := q.s.e.NextNumber(recovery.Application)
    if !ok { return }
    d, err := q.s.packet(recovery.Application, pn, q.s.slab[:q.s.mtu:q.s.mtu],
        wire.Frame{Type: wire.FrameApplicationClose}, nil)
    if err == nil { _, _ = q.s.e.Send(now, []Datagram{d}) }
}
'''
save(p, s)
p = transport / 'shared_loop_linux.go'
s = p.read_text()
s = edit(s, 'm.q.Close(reason)', '''if m.shared && (m.retire.Load() || l.stopping.Load()) {
                m.q.sendGracefulClose(l.now())
            }
            m.q.Close(reason)''')
save(p, s)

# Pin the same versions as the J3 core, then apply its actual local replaces.
# Go does not inherit replacements from a dependency's go.mod.
mod = json.loads(sp.check_output(['go', 'mod', 'edit', '-json'], cwd=core))
args = ['go', 'mod', 'edit', '-replace=github.com/sagernet/sing-box='+str(core)]
for dep in mod.get('Require', []):
    name, version = dep['Path'], dep['Version']
    if name.startswith('github.com/sagernet/'):
        args.append(f'-replace={name}={name}@{version}')
sp.check_call(args, cwd=panel)
for replacement in mod.get('Replace') or []:
    old, new = replacement['Old'], replacement['New']
    lhs = old['Path'] + ('@'+old['Version'] if old.get('Version') else '')
    rhs = new['Path'] + '@' + new['Version'] if new.get('Version') else str((core/new['Path']).resolve())
    sp.check_call(['go','mod','edit','-replace='+lhs+'='+rhs], cwd=panel)
    print('J3_REPLACE', lhs, rhs, flush=True)
sp.check_call(['gofmt','-w',*map(str,changed)])
print('J3_NATIVE_TUIC_INTEGRATED=OK', flush=True)
