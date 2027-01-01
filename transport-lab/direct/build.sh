#!/usr/bin/env bash
set -euo pipefail
root=$PWD
mkdir -p out before after
git archive HEAD^ packetpath | tar -x -C before
cp -r packetpath after/
for variant in before after; do
  mkdir -p "$variant/box"
  git -C box archive HEAD | tar -x -C "$variant/box"
  (
    cd "$variant/box"
    git apply "$root/core.patch" "$root/dns.patch" "$root/relay.patch"
    mkdir -p protocol/zeptun
    cp "$root"/{exchange,batch,r1udp}.go protocol/zeptun/
    python3 ../packetpath/install.py
    # Instrument the two disposable copies identically. Count socket messages,
    # including ACKs, separately from successful offloaded groups.
    python3 - <<'PY'
from pathlib import Path
q=Path('.r1-deps/quic-go')
p=q/'internal/udp/conn_oob.go'
s=p.read_text()
for old,insert in [
    ('type oobConn struct {','var LabOut, LabIn atomic.Uint64'),
    ('msg := c.messages[c.readPos]','LabIn.Add(1)'),
    ('if c.onWrite != nil && n > 0 {','if err==nil && n==len(b) { LabOut.Add(1) }'),
]:
    assert s.count(old)==1,old
    s=s.replace(old,insert+'\n'+old)
p.write_text(s)
with (q/'r1_codec.go').open('a') as f:
    f.write("""
func LabCounts()(uint64,uint64,uint64,uint64) {
    g,r:=R1Offloads()
    return g,r,udp.LabOut.Load(),udp.LabIn.Load()
}
""")
PY
    CGO_ENABLED=0 go build -mod=mod -ldflags '-checklinkname=0' -o "$root/out/$variant" "$root/transport-lab/direct/main.go"
  )
done
cp transport-lab/run.py out/
