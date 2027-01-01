#!/usr/bin/env bash
# The lab builder archives pristine box HEAD and applies both packet paths.
set -euo pipefail
mkdir -p out
python3 - <<'PY'
from pathlib import Path
src = Path('transport-lab/direct/main.go').read_text()
builder = Path('transport-lab/direct/build.sh').read_text()

def edit(text,old,new):
    if text.count(old)!=1:
        raise ValueError(f'Unexpected direct lab revision: {old!r}')
    return text.replace(old,new)

# Keep the last pre-borrowing packet path as the baseline across the fix.
# Both probes include the same recvmmsg drain and GSO fallback.
baseline='d4b9e53019aa82ca7d419ae0f152a5ee6a3cd458'
builder=edit(builder,'git archive HEAD^ packetpath',f'git archive {baseline} packetpath')
# Preserve sequence checks and the original measurement on both sides.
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
Path('out/rx-main.go').write_text(src)
builder=edit(builder,'"$root/transport-lab/direct/main.go"','"$probe"')
builder=edit(builder,'    CGO_ENABLED=0 go build', '''    probe="$root/transport-lab/direct/main.go"
    if [[ $variant == after ]]; then probe="$root/out/rx-main.go"; fi
    CGO_ENABLED=0 go build''')
Path('out/rx-build.sh').write_text(builder)
PY
bash out/rx-build.sh
command -v ethtool || (sudo apt-get update -qq && sudo apt-get install -y ethtool)
echo "before=d4b9e53 after=$(git rev-parse --short HEAD)" | tee out/results.txt
for variant in before after; do
  cp "out/$variant" out/probe
  echo "$variant, 3s per direction, CPUs $(nproc), 1100-byte DATAGRAMs, uncapped" | tee -a out/results.txt
  sudo timeout -k 5s 45s python3 -u out/run.py --datagrams-only quic 2>&1 | tee -a out/results.txt
done
test "$(grep -cE '^RECEIVE in_place=[1-9][0-9]* ' out/results.txt || true)" -eq 2
# Require a unique delivery report with no replay in all four measurements.
test "$(grep -cE '^quic (UP|DN) unique=[1-9][0-9]* duplicates=0 batches=' out/results.txt || true)" -eq 4
