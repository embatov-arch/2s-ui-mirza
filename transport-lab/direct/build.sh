#!/usr/bin/env bash
set -euo pipefail
root=$PWD
mkdir -p out before after
variants=(after)
if [[ ${NQ_METER:-0} != 1 ]]; then
  git archive HEAD^ packetpath | tar -x -C before
  variants=(before after)
fi
cp -r packetpath after/
for variant in "${variants[@]}"; do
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
# Older revisions used a fresh backing slice in the producer. Keep the
# previous allocation policy behind the same driver API for the baseline.
if 'R1Storage(' not in (q/'r1_queue.go').read_text():
    with (q/'r1_queue.go').open('a') as f:
        f.write('\nfunc (b *R1DatagramBatch) R1Storage(n int) []byte { return make([]byte,n) }\n')
if not (q/'r1_ingress.go').exists():
    p=q/'connection.go'
    old='if !c.receivedPackets.Push(p, source) {'
    s=p.read_text()
    assert s.count(old)==1
    p.write_text(s.replace(old,old+'\n r1IngressDrops.Add(1)'))
    with (q/'r1_queue.go').open('a') as f:
        f.write('\nvar r1IngressDrops atomic.Uint64\nfunc R1IngressDrops() uint64 {return r1IngressDrops.Load()}\n')
# Keep the old reader on the parent. Both versions use the identical
# application callback and payload checks, without a proxy or a rate cap.
if not (q/'r1_delivery.go').exists():
    with (q/'r1_queue.go').open('a') as f:
        f.write("""
func (c *Conn) R1ConsumeDatagrams(ctx context.Context, consume func([][]byte)error) error {
    var reuse [][]byte
    for {
        group,err:=c.R1ReceiveDatagrams(ctx,reuse)
        if err!=nil {return err}
        if err=consume(group); err!=nil {return err}
        reuse=group
    }
}
""")
with (q/'r1_codec.go').open('a') as f:
    direct='NQDirectWrites()' if 'func NQDirectWrites()' in (q/'r1_ready.go').read_text() else '0'
    f.write('\nfunc LabDirectCounts() uint64 { return '+direct+' }\n')
    f.write("""
func LabCounts()(uint64,uint64,uint64,uint64) {
    g,r:=R1Offloads()
    return g,r,udp.LabOut.Load(),udp.LabIn.Load()
}
""")
PY
    if [[ ${NQ_METER:-0} == 1 ]]; then
      python3 "$root/transport-lab/crypto/instrument.py"
      CGO_ENABLED=0 go build -mod=mod -ldflags '-checklinkname=0' -o "$root/out/probe" "$root/out/meter-main.go"
      exit 0
    fi
    CGO_ENABLED=0 go build -mod=mod -ldflags '-checklinkname=0' -o "$root/out/$variant" "$root/transport-lab/direct/main.go"
  )
done
cp transport-lab/run.py out/
