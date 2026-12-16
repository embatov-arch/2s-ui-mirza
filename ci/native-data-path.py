#!/usr/bin/env python3
"""Use the existing J3 data path on both platforms; no extra runtime helper."""
from pathlib import Path
import hashlib, json, re, subprocess, sys
mode, path = sys.argv[1:]
root = Path(path).resolve()
module = root / 'modules/mirzaquic-purego'
manifest = root / '.mirza-j3-protected.json'
flags = 'MQ_DIRECT_PATH MQ_TX_RING MQ_UNIFIED_GRANT MQ_ALL_GRANTS MQ_GRANT_OVERLAP MQ_TUN_QUANTUM'.split()
def protected():
    result = {}
    for folder in ('congestion', 'stream'):
        base = module / folder
        assert base.is_dir(), base
        for p in base.rglob('*'):
            if not p.is_file() or p.name == 'mq_android_defaults.go': continue
            if p.suffix not in ('.go','.s','.S','.c','.h'): continue
            # Formatting differences are not changes to the controller.
            data = subprocess.check_output(['gofmt',str(p)]) if p.suffix == '.go' else p.read_bytes()
            result[str(p.relative_to(module))] = hashlib.sha256(data).hexdigest()
    return result
if mode == 'snapshot':
    manifest.write_text(json.dumps(protected(),sort_keys=True))
    sys.exit(0)
assert mode == 'finalize', mode
before, after = json.loads(manifest.read_text()), protected()
assert before == after, [p for p in sorted(before.keys()|after.keys()) if before.get(p)!=after.get(p)]
flag = r'os\.Getenv\("(?:'+'|'.join(flags)+r')"\)'
raw = re.compile(r'(?<!mqAndroidDefault\()'+flag)
files, helpers, counts = {}, set(), dict.fromkeys(flags,0)
for base in (root/'sing-box', root/'trace-deps', module):
    assert base.is_dir(), base
    for p in base.rglob('*.go'):
        if p.is_symlink() or p.name.endswith('_test.go'): continue
        s = p.read_text()
        if p.name == 'mq_android_defaults.go':
            s,n = re.subn(r'if\s+value\s*==\s*""\s*&&\s*runtime\.GOOS\s*==\s*"android"','if value == ""',s)
            assert n == 1 and s.count('import "runtime"') == 1, p
            files[p] = s.replace('import "runtime"','')
            helpers.add(p.parent)
            continue
        for f in flags: counts[f] += s.count('os.Getenv("'+f+'")')
        if raw.search(s):
            # Late overlays can introduce raw flags. Reuse an existing helper
            # if present; never generate another helper or a new runtime layer.
            if (p.parent/'mq_android_defaults.go').is_file():
                files[p] = raw.sub(lambda m:'mqAndroidDefault('+m[0]+')',s)
            else:
                # Production flags are boolean (0/1). A missing value enables
                # the measured path; an explicit 0 remains usable for A/B.
                s = re.sub('('+flag+r')\s*==\s*"1"',r'\1 != "0"',s)
                s = re.sub('('+flag+r')\s*!=\s*"1"',r'\1 == "0"',s)
                rest = re.sub('('+flag+r')\s*(?:==|!=)\s*"0"','',s)
                assert not raw.search(rest), ('unhandled late flag',str(p))
                files[p] = s
assert helpers and all(counts[f] for f in flags[:-1]), counts
for p,s in files.items(): p.write_text(s)
subprocess.check_call(['gofmt','-w',*map(str,sorted(files))])
print('MIRZA_NATIVE_DEFAULTS_LINUX_ANDROID=PASS',counts,flush=True)
