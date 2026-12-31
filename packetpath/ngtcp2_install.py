"""Install the pinned MirzaQUIC client into just the Linux TUIC comparison."""
from pathlib import Path
import shutil
import subprocess
import sys

here = Path(__file__).resolve().parent
modules = Path(sys.argv[1]) / 'modules'
native = modules / 'mirzaquic' / 'transport'
tuic = Path('protocol/tuic')

def replace(text, old, new):
    if text.count(old) != 1:
        raise RuntimeError(f'unexpected MirzaQUIC or sing-box revision near {old!r}')
    return text.replace(old, new)

def cut(text, left, right, insert):
    start = text.index(left)
    end = text.index(right, start)
    return text[:start] + insert + text[end:]

def template(name):
    return (here / ('ngtcp2_' + name)).read_text()

# Both TUIC clients use the same outbound adapter and the same server binary.
out = tuic/'outbound.go'
s = replace(out.read_text(), 'client    *tuic.Client', 'client    tuicOutboundClient')
anchor = 'options option.TUICOutboundOptions) (adapter.Outbound, error) {'
out.write_text(replace(s, anchor, anchor + '''
    if os.Getenv("R1_LAB") == "ngtcp2" {
        return NewMirzaOutbound(ctx, router, logger, tag, options)
    }'''))
for src in (modules/'mirzaquic-overlay').glob('*.go'):
    if not src.name.endswith('_test.go'):
        shutil.copyfile(src, tuic/src.name)

packet = tuic/'mirza_packet.go'
s = replace(packet.read_text(), 'type mirzaPacketConn struct {', 'type mirzaPacketConn struct {\n    r1MirzaIO')
s = cut(s, 'func (p *mirzaPacketConn) WriteTo(', 'func (p *mirzaPacketConn) closeLocal()', '')
# ReceiveDatagrams already copied each native frame to an independent Go slice.
# Transfer that allocation to the association, including a nonnil empty fragment.
s = replace(s, 'bytes.Clone(data)', 'data')
s = replace(s, 'part := make([]byte, size)\n\tcopy(part, data)', 'part := data')
packet.write_text(s)

session = tuic/'mirza_session.go'
s = session.read_text()
s = cut(s, 'buf := make([]byte, 65536)', 'func (s *mirzaSession) reserveUDP', '''var frames [][]byte
    for {
        batch,err:=s.conn.ReceiveDatagrams(s.ctx,frames)
        if err!=nil {return}
        s.mu.Lock()
        for _,b:=range batch {
            if len(b)<10 || b[0]!=5 || b[1]!=2 {continue}
            if p:=s.packets[binary.BigEndian.Uint16(b[2:4])]; p!=nil {p.input(b)}
        }
        s.mu.Unlock()
        clear(batch)
        frames=batch[:0]
    }
}
''')
session.write_text(s)

# Export the original native list layout to cgo, with one definition.
engine, header = native/'engine.c', native/'engine.h'
c, h = engine.read_text(), header.read_text()
record = c[c.index('typedef struct mq_datagram {'):c.index('struct mq_dslab {')]
packet_size = next(line for line in c.splitlines() if line.startswith('#define MQ_PACKET '))
c = replace(replace(c, record, ''), packet_size, '')
h = replace(h, '#endif', packet_size + '\n' + record + template('batch.h') + '#endif')
header.write_text(h)
c = replace(c, '    uint8_t input[65536];', '''    uint64_t vtx_calls,vtx_batches,vtx_frames,vtx_peak,vtx_partial;
    uint64_t vrx_calls,vrx_batches,vrx_frames,vrx_peak;
    uint64_t rx_messages,rx_nonempty,rx_mmsg_peak;
    struct mmsghdr rx_msg[MQ_BATCH];
    struct iovec rx_iov[MQ_BATCH];
    union { size_t align; unsigned char data[CMSG_SPACE(sizeof(int))]; } rx_ctrl[MQ_BATCH];
    uint8_t input[MQ_BATCH][MQ_AGG_CAP];''')
start = c.index('int mq_step(')
c = c[:start] + cut(c[start:], '    for(unsigned i=0;i<64;i++) {', '        if(!n)continue;', template('receive.inc'))
c = replace(c, 'p->input+off,len,mq_now()', 'p->input[i]+off,len,mq_now()')
c = replace(c, 'void mq_free(mq_engine *p) {', template('batch.inc') + '\nvoid mq_free(mq_engine *p) {')
c = replace(c, 'if(getenv("MQ_IO_REPORT")) {', 'if(getenv("MQ_IO_REPORT")) {\n        mq_report_vectors(p);')
engine.write_text(c)

for src, dst in [('vector.go.in',native/'r1_vector.go'), ('tuic.go.in',tuic/'r1_vector.go'),
                 ('tuic_test.go.in',tuic/'r1_vector_test.go')]:
    dst.write_text(template(src))
subprocess.run(['gofmt','-w',out,packet,session,tuic/'r1_vector.go',tuic/'r1_vector_test.go',
                native/'r1_vector.go'],check=True)
