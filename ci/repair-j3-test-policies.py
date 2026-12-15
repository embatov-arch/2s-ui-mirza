#!/usr/bin/env python3
"""Correct only stale test fixtures; exercise both policies without changing J3."""
from pathlib import Path
import difflib
import hashlib
import subprocess
import sys

root = Path(sys.argv[1]).resolve() / 'modules/mirzaquic-purego'
report = Path(sys.argv[2]).resolve()
allowed = {
    'congestion/bbr_test.go', 'congestion/congestion_test.go',
    'transport/admission_test.go', 'tuicbridge/owned_test.go',
    'tuicbridge/writer_test.go',
}

def manifest():
    return {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in root.rglob('*') if p.is_file() and p.relative_to(root).parts[0] != '.git'}

before = manifest()
original = {name: (root / name).read_text() for name in allowed}
updated = original.copy()

def edit(name, a, b):
    s = updated[name]
    assert s.count(a) == 1, (name, a, s.count(a))
    updated[name] = s.replace(a, b, 1)

def function(name, old, signature, wrapper):
    edit(name, old, wrapper + '\n' + signature)

# Keep the original 64-KiB arithmetic assertions, and run exactly the same
# BBR/pacer checks with the controller-group quantum. Expected adaptive numbers
# are independent integer calculations: 1ms*1024 / interval (not the function
# under test), using the observed, unchanged pacing intervals.
name = 'congestion/bbr_test.go'
function(name, 'func TestBBRBDPAndPacing(t *testing.T) {',
         'func checkBBRBDPAndPacing(t *testing.T, wantQuantum uint64) {', '''func TestBBRBDPAndPacing(t *testing.T) {
 for _, tc := range []struct{name string; groups bool; quantum uint64}{
  {"legacy",false,65536}, {"controller_groups",true,99004},
 } {
  t.Run(tc.name,func(t *testing.T){
   old:=ControllerGroups;ControllerGroups=tc.groups
   t.Cleanup(func(){ControllerGroups=old})
   checkBBRBDPAndPacing(t,tc.quantum)
  })
 }
}''')
edit(name, 'b.Pacing.Interval != 10343 || b.Pacing.Quantum != 65536', 'b.Pacing.Interval != 10343 || b.Pacing.Quantum != wantQuantum')
edit(name, 'v != 3*65536', 'v != 3*wantQuantum')
name = 'congestion/congestion_test.go'
function(name, 'func TestPacing(t *testing.T) {',
         'func checkPacing(t *testing.T, wantQuantum uint64) {', '''func TestPacing(t *testing.T) {
 for _,tc:=range []struct{name string; groups bool; quantum uint64}{
  {"legacy",false,65536}, {"controller_groups",true,342818},
 } {
  t.Run(tc.name,func(t *testing.T){
   old:=ControllerGroups;ControllerGroups=tc.groups
   t.Cleanup(func(){ControllerGroups=old})
   checkPacing(t,tc.quantum)
  })
 }
}''')
edit(name, 'p.Interval != 2987 || p.Quantum != 65536', 'p.Interval != 2987 || p.Quantum != wantQuantum')
# Preserve the old 1ms admission fixture, and exercise the real dispatch for
# J3 overlap (one current quantum plus at most one available quantum).
name = 'transport/admission_test.go'
edit(name, 'import "testing"', 'import ("testing"; "mirzaquic/purego/congestion")')
function(name, 'func TestDatagramAdmissionGrant(t *testing.T) {',
         'func checkDatagramAdmissionGrant(t *testing.T, high, mid, low, extreme int) {', '''func TestDatagramAdmissionGrant(t *testing.T) {
 for _,tc:=range []struct{name string; groups, overlap bool; high,mid,low,extreme int}{
  {"legacy",false,false,1250305,165536,12500,DatagramPrefetchSafety},
  {"groups_without_overlap",true,false,1250305,165536,12500,DatagramPrefetchSafety},
  {"controller_overlap",true,true,131072,131072,25000,131072},
 } {
  t.Run(tc.name,func(t *testing.T){
   oldGroups,oldOverlap:=congestion.ControllerGroups,grantOverlap
   congestion.ControllerGroups,grantOverlap=tc.groups,tc.overlap
   t.Cleanup(func(){congestion.ControllerGroups,grantOverlap=oldGroups,oldOverlap})
   checkDatagramAdmissionGrant(t,tc.high,tc.mid,tc.low,tc.extreme)
   if tc.groups && tc.overlap {
    if n:=datagramPrefetch(1,1<<20,1<<20);n!=DatagramPrefetchSafety{t.Fatal("overlap ceiling",n)}
    if n:=datagramPrefetch(1,^uint64(0),^uint64(0));n!=DatagramPrefetchSafety{t.Fatal("overlap overflow",n)}
   }
  })
 }
}''')
for a,b in [('n != 1250305','n != high'),('n != 165536','n != mid'),('n != 12500','n != low'),('n != DatagramPrefetchSafety','n != extreme')]:
    edit(name,a,b)
# The two old ring tests intentionally model the STATIC queue and do not
# create a QUIC owner. Scope their old assertions to that mode. New adaptive
# tests model the actual owner's grant explicitly; no unbounded wait.
name = 'tuicbridge/owned_test.go'
edit(name, '"context"', '"context"\n "mirzaquic/purego/congestion"\n "mirzaquic/purego/transport"')
for fn in ['TestOwnedTXAdmission','TestOwnedTXByteCredit']:
    edit(name, f'func {fn}(t *testing.T) {{\n\tw := NewBatchWriter()', f'''func {fn}(t *testing.T) {{
 // This is the original fixed-ring ownership regression fixture.
 oldGrant,oldGroups:=unifiedGrant,congestion.ControllerGroups
 unifiedGrant,congestion.ControllerGroups=false,false
 t.Cleanup(func(){{unifiedGrant,congestion.ControllerGroups=oldGrant,oldGroups}})
 w:=NewBatchWriter()
 t.Cleanup(func(){{w.Closed(nil)}})''')
edit(name, 'if n, e := w.SubmitOwned(context.Background(), packets[:ownedSlots]);', '''initialCtx, stopInitial := context.WithTimeout(context.Background(), 2*time.Second)
 defer stopInitial()
 if n, e := w.SubmitOwned(initialCtx, packets[:ownedSlots]);''')
updated[name] += r'''

// No independent queue or artificial production grant: this fixture delivers
// a synthetic owner snapshot to the existing ring, just like the other
// unified-grant unit tests. Verify wait/cancel, partial acceptance and exactly
// once ownership retirement under the actual J3 controller-group policy.
func TestOwnedTXAdaptiveAdmissionLifecycle(t *testing.T) {
 oldGrant,oldGroups:=unifiedGrant,congestion.ControllerGroups
 unifiedGrant,congestion.ControllerGroups=true,true
 t.Cleanup(func(){unifiedGrant,congestion.ControllerGroups=oldGrant,oldGroups})
 w:=NewBatchWriter()
 t.Cleanup(func(){w.Closed(nil)})
 var wakes atomic.Int32
 if e:=w.Bind(func()error{wakes.Add(1);return nil});e!=nil{t.Fatal(e)}
 var payloads [3]ownedTestPayload
 var packets [3]OwnedPacket
 for i:=range packets{payloads[i].data=make([]byte,1100);packets[i]=ownedTestPacket(&payloads[i])}
 ctx,cancel:=context.WithTimeout(context.Background(),50*time.Millisecond)
 n,e:=w.SubmitOwned(ctx,packets[:1]);cancel()
 if n!=0||!errors.Is(e,context.DeadlineExceeded)||wakes.Load()!=1{t.Fatal("missing owner grant",n,e,wakes.Load())}
 if payloads[0].released.Load()!=0{t.Fatal("unaccepted payload released")}
 // With two conservative wire charges worth of credit, only two payloads fit.
 w.owned.publishGrant(transport.DatagramGrant{PrefetchBytes:2400,MTU:1200})
 ctx,cancel=context.WithTimeout(context.Background(),2*time.Second)
 n,e=w.SubmitOwned(ctx,packets[:2]);cancel()
 if n!=2||e!=nil{t.Fatal("owner grant admission",n,e)}
 ctx,cancel=context.WithTimeout(context.Background(),50*time.Millisecond)
 n,e=w.SubmitOwned(ctx,packets[2:]);cancel()
 if n!=0||!errors.Is(e,context.DeadlineExceeded){t.Fatal("credit backpressure",n,e)}
 for i:=range payloads{if payloads[i].released.Load()!=0{t.Fatal("premature release",i)}}
 w.Closed(nil)
 for i:=range payloads{want:=int32(0);if i<2{want=1};if payloads[i].released.Load()!=want{t.Fatal("ownership",i,payloads[i].released.Load())}}
}
'''
# Metadata-only cancellation fixture has no QUIC session.
edit('tuicbridge/writer_test.go',
     'w.Datagrams(nil, 0)',
     'w.borrowedDatagrams(nil, 0)')

# Validate all anchors before touching any file. The report proves the only
# changes from the pinned prepared J3 are these five test files.
for name, data in updated.items():
    assert name.endswith('_test.go') and name in allowed
    (root/name).write_text(data)
subprocess.check_call(['gofmt','-w',*[str(root/name) for name in sorted(allowed)]])
after = manifest()
changes = {k for k in before.keys() | after.keys() if before.get(k) != after.get(k)}
assert changes == allowed, (changes,allowed)
lines=['Pinned J3: test-only changes; production files byte-for-byte unchanged.', 'All original assertions preserved under the policy they describe; adaptive assertions added.']
for name in sorted(changes):
    lines.extend(difflib.unified_diff(original[name].splitlines(),(root/name).read_text().splitlines(),fromfile='J3/'+name,tofile='tests/'+name,lineterm=''))
lines.append('J3_TEST_ONLY_GUARD=PASS')
report.parent.mkdir(parents=True,exist_ok=True)
report.write_text('\n'.join(lines)+'\n')
print('J3_TEST_ONLY_GUARD=PASS changed=5 production_changed=0',flush=True)
