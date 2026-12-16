from pathlib import Path
import re, subprocess as sp, sys
panel=Path.cwd()
root=Path(sys.argv[1]).resolve();core=root/'sing-box';mod=root/'modules/mirzaquic-purego'
changed=set()
def edit(p,a,b):
 s=p.read_text();assert s.count(a)==1,(str(p),a,s.count(a))
 p.write_text(s.replace(a,b,1));changed.add(p)
def guard(v):
 return f'({v}.InsecureSkipVerify && {v}.VerifyPeerCertificate == nil && {v}.VerifyConnection == nil)'
for name,v in (
 ('dns/transport/quic/native_dns_linux.go','tc'),
 ('common/httpclient/native_http3_linux.go','tc'),
 ('transport/http/native_tunnel_linux.go','conf'),
 ('protocol/hysteria2/mirza_native_linux.go','tc'),
):
 p=core/name
 edit(p,f'{v}.InsecureSkipVerify {{',guard(v)+' {')
edit(mod/'transport/establish_linux.go','c.TLS.InsecureSkipVerify || ',guard('c.TLS')+' || ')
# The pinned handshake implementation already disables TLS ticket resumption;
# keep that invariant for custom VerifyPeerCertificate callbacks.
p=mod/'handshake/tls.go';s=p.read_text()
assert 'SessionTicketsDisabled = true' in s and 'ClientSessionCache = nil' in s
# prepare-android-j.py already wraps these switches in mqAndroidDefault.
# Retain a single helper per package and explicit 0 for A/B.
flags=('MQ_DIRECT_PATH','MQ_TX_RING','MQ_UNIFIED_GRANT','MQ_ALL_GRANTS','MQ_GRANT_OVERLAP','MQ_TUN_QUANTUM')
pattern=re.compile(r'mqAndroidDefault\(os\.Getenv\("('+'|'.join(flags)+r')"\)\)')
counts={k:0 for k in flags}
helpers=set()
for tree in (core,mod,root/'trace-deps'):
 for p in tree.rglob('*.go'):
  if p.name.endswith('_test.go') or p.is_symlink():continue
  matches=pattern.findall(p.read_text())
  if not matches:continue
  for name in matches:counts[name]+=1
  helpers.add(p.parent/'mq_android_defaults.go')
for p in sorted(helpers):
 s=p.read_text()
 assert 'func mqAndroidDefault(' in s,p
 s,n=re.subn(r'value\s*==\s*""\s*&&\s*runtime\.GOOS\s*==\s*"android"','value == ""',s)
 assert n==1,(p,n)
 s,n=re.subn(r'^import "runtime"\n','',s,flags=re.M)
 assert n==1 and 'runtime.' not in s,p
 p.write_text(s);changed.add(p)
# The upstream preparer explicitly allows removal of TUN_QUANTUM diagnostics.
assert all(counts[k]>0 for k in flags[:-1]),counts
assert helpers,counts
for k,v in counts.items():print('MIRZA_OPTIMIZATION_DEFAULT',k,v,flush=True)
print('MIRZA_DEFAULT_HELPERS',len(helpers),flush=True)
for src,dst in (
 ('audit-pin-test.go.src',mod/'transport/audit_pin_test.go'),
 ('audit-hy2-batch-test.go.src',core/'common/hysteria2wire/audit_batch_test.go'),
):
 assert not dst.exists(),dst
 dst.write_text((panel/'ci'/src).read_text());changed.add(dst)
sp.check_call(['gofmt','-w',*map(str,sorted(changed))])
print('MIRZA_AUDIT_CORE_FIX=APPLIED',flush=True)
