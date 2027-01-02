#!/usr/bin/env bash
# The lab builder archives pristine box HEAD and applies both packet paths.
set -euo pipefail
mkdir -p out
if [[ $(git log -1 --format=%s) == *'[nq-low]'* ]]; then
  exec bash ci/quic-low.sh
fi
if [[ $(git log -1 --format=%s) == *'[nq-window]'* ]]; then
  exec bash ci/quic-window.sh
fi
if [[ $(git log -1 --format=%s) == *'[nq-crypto]'* ]]; then
  exec bash ci/quic-crypto.sh
fi
# Compare against the last working source if the immediate parent could not build.
NQ_BASE=$(git rev-parse HEAD^)
case "$NQ_BASE" in
  dffa8baaf21c214c753503eb53533219510ea472) NQ_BASE=$(git rev-parse HEAD~2);;
  aa33a901f483ace52d8863d79d138285c94e631c|d4848c45e7b4eefd67d19bea5173e2ce1c3abbe5|0240fbc363718f398793e03bb401777614bb0e16) NQ_BASE=e061244ce36019c9400f2f96f2988e31a54c8b94;;
esac
export NQ_BASE
python3 - <<'PY'
from pathlib import Path
src = Path('transport-lab/direct/main.go').read_text()
builder = Path('transport-lab/direct/build.sh').read_text()

def edit(text,old,new):
    if text.count(old)!=1:
        raise ValueError(f'Unexpected direct lab revision: {old!r}')
    return text.replace(old,new)

# Both endpoints use the same validated borrowed receiver and sequence
# checks. The report and builder use the same baseline revision.
builder=edit(builder,'git archive HEAD^ packetpath','git archive "$NQ_BASE" packetpath')
src=edit(src,'var total,duplicates,deliveries atomic.Int64',
    'var total,duplicates,deliveries,borrowed atomic.Int64')
src=edit(src,'check(c.R1ConsumeDatagrams(ctx,func(frames [][]byte) error {',
    '''check(c.R1ConsumeBorrowed(ctx,func(v q.R1ReceivedBatch) error {
        frames:=v.Frames
        var views int64''')
src=edit(src,'for _,d:=range frames {','''for i,d:=range frames {
        if v.Borrowed(i) {views++}''')
src=edit(src,'deliveries.Add(1)','borrowed.Add(views); deliveries.Add(1)')
src=edit(src,'gs,gr,out,in:=q.LabCounts()',r'''if !tx {
        fmt.Fprintf(os.Stderr,"RECEIVE in_place=%d unique=%d duplicates=%d\n",borrowed.Load(),count/size,duplicates.Load())
    }
    gs,gr,out,in:=q.LabCounts()''')
src=edit(src,'g0,r0,o0,i0 := q.LabCounts()','g0,r0,o0,i0 := q.LabCounts()\n    direct0:=q.LabDirectCounts()')
src=edit(src,'fmt.Printf("DROPS %d\\n",q.R1QueueDrops()-d0)',r'''fmt.Printf("DROPS %d\n",q.R1QueueDrops()-d0)
    if tx {fmt.Fprintf(os.Stderr,"NQ_DIRECT direction=%s groups=%d\n",os.Args[4],q.LabDirectCounts()-direct0)}''')
# Sample upload senders during the existing test only. Leave download
# unprofiled for a throughput comparison without CPU profiling.
src=edit(src,'"runtime"','"runtime"\n    "runtime/pprof"')
src=edit(src,'time.Sleep(time.Until(start))','''var profile *os.File
    if tx && os.Args[4]=="UP" {
        profile,err=os.Create("nq-cpu.pprof")
        check(err)
        check(pprof.StartCPUProfile(profile))
    }
    time.Sleep(time.Until(start))''')
src=edit(src,'cpuEnd,allocEnd,objectsEnd:=usage()', '''cpuEnd,allocEnd,objectsEnd:=usage()
    if profile!=nil {
        pprof.StopCPUProfile()
        check(profile.Close())
    }''')
Path('out/rx-main.go').write_text(src)
builder=edit(builder,'"$root/transport-lab/direct/main.go"','"$root/out/rx-main.go"')
Path('out/rx-build.sh').write_text(builder)
PY
bash out/rx-build.sh
command -v ethtool || (sudo apt-get update -qq && sudo apt-get install -y ethtool)
echo "Baseline $(git rev-parse --short "$NQ_BASE") vs NQ $(git rev-parse --short HEAD). UP samples Go sender CPU. DN has no profiler." | tee out/results.txt
for variant in before after; do
  cp "out/$variant" out/probe
  if [[ $variant == after ]]; then label=NQ; else label=baseline; fi
  echo "$variant, 3s per direction, CPUs $(nproc), 1100-byte DATAGRAMs, uncapped" | tee -a out/results.txt
  sudo timeout -k 5s 45s python3 -u out/run.py --datagrams-only quic 2>&1 | sed -u "s/^quic /$label /" | tee -a out/results.txt
  mv out/nq-cpu.pprof "out/$variant.pprof"
  echo "$label UP sender CPU" | tee -a out/results.txt
  go tool pprof -top -nodecount=15 "out/$variant" "out/$variant.pprof" | tee -a out/results.txt
done
test "$(grep -cE '^RECEIVE in_place=[1-9][0-9]* ' out/results.txt || true)" -eq 4
# Confirm both directions actually exercised the new direct native writer.
test "$(grep -cE '^NQ_DIRECT direction=(UP|DN) groups=[1-9][0-9]*$' out/results.txt || true)" -eq 2
# Require a unique delivery report with no replay in all four measurements.
for label in baseline NQ; do
  for direction in UP DN; do
    grep -Eq "^$label $direction unique=[1-9][0-9]* duplicates=0 batches=" out/results.txt
  done
done
