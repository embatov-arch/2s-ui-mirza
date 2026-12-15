#!/usr/bin/env python3
"""Compare against the actual pinned, prepared J3 panel integration, not git HEAD."""
from pathlib import Path
import difflib, hashlib, json, shutil, sys

mode, root_arg, baseline_arg, report_arg = sys.argv[1:]
panel = Path.cwd().resolve()
root = Path(root_arg).resolve()
baseline = Path(baseline_arg).resolve()
report = Path(report_arg).resolve()
roots = {
    'tuic/core': root/'sing-box/protocol/tuic',
    'tuic/panel': panel/'core/protocol/tuic',
    'shared/core': root/'sing-box/common/mirzaquic',
    'engine': root/'modules/mirzaquic-purego',
    'panel/config-tests': panel/'core/testdata',
}
# Only the already-reviewed extension points needed for other wire protocols.
# Changes to BBR, pacing, ACK/loss, stream storage, direct grants, the TUIC
# owned ring, TUIC packetization, and existing StreamConn are NOT allowed.
engine_changes = {
    'engine/handshake/tls.go': 'optional TLS event adapter for upstream Chrome QUIC ClientHello; existing default Go TLS',
    'engine/go.mod': 'pin upstream Chrome TLS library only',
    'engine/transport/establish_linux.go': 'optional initial size, keepalive, port migration and client-only Chrome TLS/transport settings',
    'engine/transport/session_linux.go': 'optional keepalive and port validation/hopping/rebinding on the existing owner deadline',
    'engine/transport/control_linux.go': 'single-use PATH_RESPONSE in existing control queue',
    'engine/transport/receive_linux.go': 'authenticated candidate path frame gate and server same-IP rebind observation',
    'engine/transport/shared_loop_linux.go': 'explicit candidate/previous port routing, rebind wakeup and same-owner UDP descriptor selection',
    'engine/transport/shared_socket_linux.go': 'optional owner-local socket hopping metadata; zero CID restricted to one client connection',
    'engine/transport/session_test.go': 'append-only explicit keepalive regression',
    'engine/transport/send_linux.go': 'explicit Chrome Initial two-range packet framing and ACK/retry dispatch; normal data path and keepalive retained',
    'engine/recovery/recovery.go': 'Chrome client initial PN starts at one, reject ACK of unsent zero, choose Initial header width; no congestion feedback change',
    'engine/recovery/controller.go': 'append-only negotiated Brutal selection',
    'engine/recovery/controller_test.go': 'append-only controller-switch test',
    'engine/transport/stream_port_linux.go': 'append-only owner command for Brutal',
    'engine/transport/server_linux.go': 'optional socket obfuscation setup',
    'engine/transport/client_linux.go': 'optional socket obfuscation, owner byte counters, port-hop registration and explicit single-client Chrome CID routing',
    'engine/netbatch/batch_linux.go': 'optional XPlus/Salamander codec, syscall byte accounting and one-batch socket selection',
    'engine/tuicbridge/writer_linux.go': 'raw borrowed DATAGRAM parts extension',
}
new_files = {
    'engine/handshake/chrome_client_hello.go',
    'engine/handshake/tls_conn_utls.go',
    'engine/handshake/chrome_tls_test.go',
    'engine/transport/chrome_initial_linux.go',
    'engine/transport/chrome_initial_test.go',
    'engine/transport/chrome_profile_linux.go',
    'engine/transport/chrome_profile_test.go',
    'engine/transport/auto_port_hop_linux.go',
    'engine/transport/hop_socket_linux.go',
    'engine/netbatch/hop_binding_linux.go',
    'engine/transport/port_path_linux.go',
    'engine/transport/port_path_test.go',
    'engine/netbatch/fragment_codec_linux.go',
    'engine/netbatch/realm_interceptor_linux.go',
    'engine/netbatch/xplus_linux.go', 'engine/netbatch/xplus_test.go',
    'engine/netbatch/byte_counters_test.go',
    'engine/transport/application_settings_linux.go',
    'engine/transport/application_settings_test.go',
    'engine/tuicbridge/raw_parts_test.go',
    'shared/core/native_peer_linux.go', 'shared/core/native_listener_linux.go',
    'shared/core/h3/h3_linux.go', 'shared/core/h3/h3_test.go',
    'shared/core/h3/native_settings_linux.go', 'shared/core/h3/native_server_linux.go',
    'shared/core/h3/roundtrip_linux.go',
    'shared/core/h3/tunnel_linux.go', 'shared/core/h3/tunnel_test.go',
}
def scan():
    out = {}
    for key, path in roots.items():
        if not path.is_dir():
            raise SystemExit(f'Expected J3 source directory missing: {path}')
        for p in path.rglob('*'):
            if p.is_file() and (p.suffix in {'.go','.s','.S','.c','.h','.syso'} or p.name in {'go.mod','go.sum'} or key == 'panel/config-tests'):
                out[f'{key}/{p.relative_to(path).as_posix()}'] = p.read_bytes()
    return out

def digest(data): return hashlib.sha256(data).hexdigest()

current = scan()
if mode == 'snapshot':
    if baseline.exists(): shutil.rmtree(baseline)
    baseline.mkdir(parents=True)
    for name, data in current.items():
        dest = baseline/name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
    (baseline/'manifest.json').write_text(json.dumps({k:digest(v) for k,v in sorted(current.items())},indent=2)+'\n')
    print(f'J3_ARCHITECTURE_BASELINE={len(current)} files',flush=True)
    sys.exit(0)
if mode != 'check': raise SystemExit('expected snapshot or check')
manifest = json.loads((baseline/'manifest.json').read_text())
old = {k:(baseline/k).read_bytes() for k in manifest}
errors = []
lines = ['J3 source comparison after all protocol overlays.',
         'Baseline: pinned J3 immediately after its successful panel adaptation.',
         'All TUIC protocol source, original StreamConn, core congestion, pacing,',
         'stream ownership, direct grants and test fixtures must remain unchanged.', '']
for name in sorted(set(old) | set(current)):
    a,b=old.get(name),current.get(name)
    if a==b: continue
    if a is None and name in new_files:
        lines.append('ADDED '+name)
        continue
    if a is not None and b is not None and name in engine_changes:
        reason=engine_changes[name]
        if reason.startswith('append-only') and not b.startswith(a):
            errors.append(name+': existing function text changed, expected append-only')
        lines.extend(['', 'REVIEWED EXTENSION: '+name+' — '+reason,
                      'before '+digest(a), 'after  '+digest(b)])
        lines.extend(difflib.unified_diff(a.decode().splitlines(), b.decode().splitlines(),
                                         fromfile='J3/'+name,tofile='candidate/'+name,lineterm=''))
        continue
    errors.append(name+': unauthorized addition/removal/change')
    lines.append('UNAUTHORIZED '+name)
lines.extend(['', 'Protected TUIC source files: '+str(sum(k.startswith('tuic/') for k in old)),
              'J3_ARCHITECTURE_GUARD='+('FAIL' if errors else 'PASS')])
lines.extend(errors)
report.parent.mkdir(parents=True,exist_ok=True)
report.write_text('\n'.join(lines)+'\n')
print('\n'.join(lines[-(len(errors)+3):]),flush=True)
if errors: raise SystemExit(1)
