#!/usr/bin/env python3
"""One shared J3 production data path; guard the original congestion/stream code.
Runs only during source preparation, not in the live data path.
"""
from pathlib import Path
import hashlib, json, re, subprocess, sys
mode, path = sys.argv[1:]
root = Path(path).resolve()
module = root / 'modules/mirzaquic-purego'
manifest = root / '.mirza-j3-protected.json'
flags = ('MQ_DIRECT_PATH','MQ_TX_RING','MQ_UNIFIED_GRANT','MQ_ALL_GRANTS','MQ_GRANT_OVERLAP','MQ_TUN_QUANTUM')

def protected():
    out = {}
    for folder in ('congestion', 'stream'):
        base = module / folder
        if not base.is_dir(): raise RuntimeError(f'missing J3 directory {base}')
        files = [p for p in base.rglob('*') if p.is_file() and p.suffix in ('.go','.s','.S','.c','.h')]
        if not files: raise RuntimeError(f'empty J3 directory {base}')
        for p in files:
            out[str(p.relative_to(module))] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out

if mode == 'snapshot':
    manifest.write_text(json.dumps(protected(),sort_keys=True,indent=2)+'\n')
    print('MIRZA_J3_PROTECTED_SNAPSHOT=PASS',flush=True)
    sys.exit(0)
if mode != 'finalize': raise SystemExit('expected snapshot or finalize')
old = json.loads(manifest.read_text())
new = protected()
changed = [x for x in sorted(set(old)|set(new)) if old.get(x)!=new.get(x)]
if changed: raise RuntimeError('J3 congestion/stream changed unexpectedly: '+', '.join(changed))
print('MIRZA_J3_PROTECTED_CORE=PASS',len(old),flush=True)

# The old J3 preparation generated mqAndroidDefault helpers for these six
# data-path switches. Its runtime.GOOS condition made the Linux production
# binary use the old path unless the service exported benchmark variables.
# Keep explicit diagnostic overrides, but default to the exact same fast
# path on BOTH platforms. No new per-packet state or limiter is introduced.
pat = re.compile(r'os\.Getenv\("('+'|'.join(flags)+r')"\)')
files = {}
helpers = {}
counts = dict.fromkeys(flags,0)
for base in (root/'sing-box',root/'trace-deps',module):
    if not base.is_dir(): raise RuntimeError(f'missing prepared source {base}')
    for p in base.rglob('*.go'):
        if p.is_symlink() or p.name.endswith('_test.go'): continue
        s = p.read_text()
        if p.name=='mq_android_defaults.go':
            package = re.search(r'(?m)^package\s+(\w+)\s*$',s)
            if not package or 'func mqAndroidDefault(' not in s or 'runtime.GOOS == "android"' not in s:
                raise RuntimeError(f'unexpected generated default helper {p}')
            previous = helpers.get(p.parent)
            if previous and (previous[0].name != 'mq_native_defaults.go' or previous[1] != package.group(1)):
                raise RuntimeError(f'duplicate helper in {p.parent}')
            helpers[p.parent] = (p,package.group(1))
            continue
        hits = pat.findall(s)
        if not hits: continue
        for flag in hits: counts[flag]+=1
        # All existing wrappers are renamed; later overlays may have introduced
        # unwrapped switches. Wrap those as well, but never nest a wrapper.
        s = s.replace('mqAndroidDefault(', 'mqNativeDefault(')
        s = re.sub(r'(?<!mqNativeDefault\()'+pat.pattern,lambda m:'mqNativeDefault('+m[0]+')',s)
        files[p] = s
        if p.parent not in helpers:
            package = re.search(r'(?m)^package\s+(\w+)\s*$',s)
            if not package: raise RuntimeError(f'missing package {p}')
            helpers.setdefault(p.parent,(p.parent/'mq_native_defaults.go',package.group(1)))
# Some J3 builds deliberately remove the diagnostic TUN-quantum switch.
# The other five are essential to the measured direct/owned/grant path.
if any(counts[f]==0 for f in flags[:-1]):
    raise RuntimeError(f'missing J3 data-path switches: {counts}')
# A generated helper can be found after its callers in traversal order.
# Resolve actual helper files before deciding where to write, never duplicate.
for directory, (p, package) in list(helpers.items()):
    old_helper = directory/'mq_android_defaults.go'
    if old_helper.exists():
        t = old_helper.read_text()
        if 'func mqAndroidDefault(' not in t or 'runtime.GOOS == "android"' not in t:
            raise RuntimeError(f'unexpected helper {old_helper}')
        p = old_helper
    files[p] = f'''package {package}

// The measured J3 path is the native production default on Linux and Android.
// Explicit values remain available for focused diagnostic A/B comparisons.
func mqNativeDefault(value string) string {{
    if value == "" {{ return "1" }}
    return value
}}
'''
# Any tests that directly name the existing helper must keep compiling. Their
# explicit environment setups and independent reference paths are untouched.
for directory in helpers:
    for p in directory.glob('*_test.go'):
        s=p.read_text()
        if 'mqAndroidDefault(' in s: files[p]=s.replace('mqAndroidDefault(', 'mqNativeDefault(')
# Do not leave a caller of the former helper or any unwrapped production switch.
for p,s in files.items():
    if 'mqAndroidDefault(' in s: raise RuntimeError(f'old helper call {p}')
    if not p.name.endswith('_test.go') and re.search(r'(?<!mqNativeDefault\()'+pat.pattern,s):
        raise RuntimeError(f'unwrapped data-path flag {p}')
# All validation precedes writing. Format only files actually changed.
for p,s in files.items(): p.write_text(s)
subprocess.check_call(['gofmt','-w',*map(str,sorted(files))])
for f,n in counts.items(): print(f'MIRZA_DATA_PATH_DEFAULT {f}=1 sites={n}',flush=True)
print('MIRZA_NATIVE_DEFAULTS_LINUX_ANDROID=PASS',flush=True)
