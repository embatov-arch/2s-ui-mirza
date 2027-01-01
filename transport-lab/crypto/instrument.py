"""Instrument only disposable, pinned lab sources. Run from after/box."""
from pathlib import Path
import shutil

here = Path(__file__).resolve().parent
root = here.parents[1]
out = root / 'out'
quic = Path('.r1-deps/quic-go')
hs = quic / 'internal/handshake'
native = root / 'native/modules/mirzaquic/transport'


def edit(path, old, new):
    text = path.read_text()
    if text.count(old) != 1:
        raise RuntimeError(f'unexpected {path} near {old!r}')
    path.write_text(text.replace(old, new))


shutil.copyfile(here/'meter.go.in', hs/'lab_meter.go')
(quic/'lab_meter.go').write_text('''package quic
import "github.com/sagernet/quic-go/internal/handshake"
func LabStart() { handshake.LabStart() }
func LabFinish(s uint16) { handshake.LabFinish(s) }
''')

# Time the negotiated AEAD operation after nonce construction. Do not mix
# short ACKs into data timings. Open input includes the authentication tag.
suite = hs/'cipher_suite.go'
hp = hs/'header_protector.go'
for file in (suite, hp):
    edit(file, 'import (', 'import (\n "time"')
for op, call, src in [
    (0, 'result := f.aead.Seal(out, f.nonceMask[:], plaintext, additionalData)', 'plaintext'),
    (1, 'result, err := f.aead.Open(out, f.nonceMask[:], ciphertext, additionalData)', 'ciphertext'),
]:
    edit(suite, call, f'''var start time.Time
    take := labSample()
    if take {{ start = time.Now() }}
    {call}
    if take {{
        op := {op}
        if len({src}) < 1000 {{ op += 2 }}
        labRecord(op, len({src}), start)
    }}''')

# As with ngtcp2's hp_mask callback, time mask generation only, in both directions.
begin = '''var start time.Time
    take := labSample()
    if take { start = time.Now() }
    '''
end = '\n    if take { labRecord(4,16,start) }'
aes = 'p.block.Encrypt(p.mask[:], sample)'
edit(hp, aes, begin+aes+end)
edit(hp, 'for i := range 5 {', begin+'for i := range 5 {')
chacha = 'cipher.XORKeyStream(p.mask[:], p.mask[:])'
edit(hp, chacha, chacha+end)

main = out/'meter-main.go'
shutil.copyfile(here.parent/'direct/main.go', main)
edit(main, 'c.R1ConsumeDatagrams(ctx,func(frames [][]byte) error {',
     'c.R1ConsumeBorrowed(ctx,func(v q.R1ReceivedBatch) error {\n frames:=v.Frames')
edit(main, 'cpu,alloc,objects:=usage()', 'cpu,alloc,objects:=usage()\n q.LabStart()')
edit(main, 'cpuEnd,allocEnd,objectsEnd:=usage()',
     'cpuEnd,allocEnd,objectsEnd:=usage()\n q.LabFinish(c.ConnectionState().TLS.CipherSuite)')

shutil.copyfile(here/'meter.h', native/'lab_meter.h')
edit(native/'engine.c', 'mq_engine *mq_new(', '#include "lab_meter.h"\nmq_engine *mq_new(')
for name in ['encrypt', 'decrypt', 'hp_mask']:
    edit(native/'init.inc', 'ngtcp2_crypto_'+name+'_cb;', 'lab_'+name+';')
peer = out/'meter-peer.c'
shutil.copyfile(here.parent/'peer.c', peer)
edit(peer, 'double cpu=cpu_time();', 'double cpu=cpu_time(); lab_enabled=1;')
edit(peer, 'cpu=cpu_time()-cpu;', 'cpu=cpu_time()-cpu; lab_finish(p->ssl);')
