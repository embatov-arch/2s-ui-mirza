#!/usr/bin/env python3
"""Remove six historical A/B switches from the prepared production source."""
from pathlib import Path
import re, subprocess, sys
mode, path = sys.argv[1:]
assert mode == 'finalize', mode
root=Path(path).resolve()
flags='MQ_DIRECT_PATH MQ_TX_RING MQ_UNIFIED_GRANT MQ_ALL_GRANTS MQ_GRANT_OVERLAP MQ_TUN_QUANTUM'.split()
flag=r'os\.Getenv\(\s*"(?:'+'|'.join(flags)+r')"\s*\)'
wrapped=re.compile(r'mqAndroidDefault\(\s*'+flag+r'\s*\)')
raw=re.compile(flag)
# Lexically ignore comments and strings when deciding if the os import is
# still needed. Do not remove os if used for any other option or operation.
noncode=re.compile(r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|`[^`]*`')
files={}; helpers=[]; all_go=[]; counts=dict.fromkeys(flags,0)
for base in (root/'sing-box',root/'trace-deps',root/'modules/mirzaquic-purego'):
    assert base.is_dir(),base
    all_go.extend(p for p in base.rglob('*.go') if not p.is_symlink())
for p in all_go:
    s=p.read_text()
    if p.name=='mq_android_defaults.go':
        assert re.search(r'func\s+mqAndroidDefault\s*\(',s),p
        # This file was generated exclusively for the historical A/B flags.
        assert len(re.findall(r'(?m)^func\s+',s))==1,p
        helpers.append(p);continue
    if p.name.endswith('_test.go'):continue
    if not raw.search(s):continue
    for f in flags: counts[f]+=s.count('"'+f+'"')
    t=raw.sub('"1"',wrapped.sub('"1"',s))
    t=re.sub(r'"1"\s*==\s*"1"','true',t)
    t=re.sub(r'"1"\s*!=\s*"1"','false',t)
    t=re.sub(r'(?m)^[ \t]*if false\s*\{\s*return false,\s*nil\s*\}[ \t]*\n','',t)
    if not re.search(r'\bos\s*\.',noncode.sub('',t)):
        t=re.sub(r'(?m)^import[ \t]+"os"[ \t]*\n','',t)
        t=re.sub(r'(?m)^[ \t]+"os"[ \t]*\n','',t)
    files[p]=t
# Most flags were package variables for A/B only. Specialize known variables
# into constants when no other assignment or address-taking exists anywhere.
# ControllerGroups is deliberately left mutable: existing focused tests
# exercise both accounting paths by setting that variable directly.
known={'mqOwnedTX','mqDirectAdmission','unifiedGrant','grantOverlap','tunQuantum'}
for p,t in list(files.items()):
    for name in known:
        decl=re.compile(r'(?m)^var[ \t]+'+name+r'[ \t]*=[ \t]*true[ \t]*$')
        if not decl.search(t):continue
        # Search only this package (these identifiers are unexported), including
        # tests. Conservative: keep var if any potential write/address exists.
        rest='\n'.join(noncode.sub('',files.get(q,q.read_text())) for q in p.parent.glob('*.go') if q not in helpers)
        rest=decl.sub('',rest)
        if re.search(r'\b'+name+r'\s*(?:=(?!=)|,|\+\+|--)|&\s*'+name+r'\b',rest):continue
        t=decl.sub('const '+name+' = true',t)
    files[p]=t
# Validate the actual generated source, not a byte-for-byte helper hash.
assert helpers and all(counts[f] for f in flags[:-1]),counts
for p in all_go:
    if p in helpers:continue
    t=files.get(p,p.read_text())
    assert 'mqAndroidDefault(' not in t,('unexpected remaining helper use',str(p))
    if not p.name.endswith('_test.go'):assert not raw.search(t),str(p)
writer=root/'modules/mirzaquic-purego/tuicbridge/writer_linux.go'
peer=root/'sing-box/common/mirzaquic/native_peer_linux.go'
assert not re.search(r'\b(?:rawParts|rawIndex|WriteRawParts)\b',writer.read_text()),writer
assert not re.search(r'func\s*\([^)]*\*NativePeer\)\s*SendDatagramParts\(',peer.read_text()),peer
# The J3 benchmark injects calls into the engine, but production provides
# only empty hooks. Remove those exact calls and their two trace-only blocks
# so the standalone module no longer needs the patched sing dependency.
engine=root/'modules/mirzaquic-purego'
for rel, expected in [('transport/send_linux.go',7), ('transport/session_linux.go',1),
                      ('tuicbridge/owned_linux.go',1)]:
    p=engine/rel
    t=files.get(p,p.read_text())
    t,n=re.subn(r'(?m)^\s*mqtrace\.(?:Tuic|Mark)\(mqtrace\.\w+, [^\n]+\)\n','',t)
    assert n==expected,(p,n)
    t=t.replace('\t"github.com/sagernet/sing/common/mqtrace"\n','')
    if rel=='transport/send_linux.go':
        empty='\t\tif parts != nil {\n\t\t} else {\n\t\t}\n'
        loop='\tfor i := 0; i < out.Accepted; i++ {\n'+empty+'\t}\n'
        assert t.count(loop)==1 and t.count(empty)==2,p
        t=t.replace(loop,'').replace(empty,'')
    assert 'mqtrace' not in t,p
    files[p]=t
for p,t in files.items():p.write_text(t)
if files:subprocess.check_call(['gofmt','-w',*map(str,sorted(files))])
for p in helpers:p.unlink()
print('MIRZA_SINGLE_DATA_PATH=PASS',counts,'removed_helpers=',len(helpers),flush=True)
