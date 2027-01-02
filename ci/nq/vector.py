"""Generate two leaf entry points from the pinned, already adapted VAES kernels."""
import re
from pathlib import Path
import shutil

src=Path(__file__).resolve().parent


def kernels(asm,dst):
    shutil.copyfile(src/'vector.go.in',dst/'vector_amd64.go')
    shutil.copyfile(src/'vector_test.go.in',dst/'vector_amd64_test.go')
    # ABI0: R11 owns the current job, R13 the remaining count. The pinned
    # bodies and macros use neither. Emit a loop, never CALL a scalar kernel.
    if re.search(r'\b(?:R11|R13|CALL)\b', '\n'.join(l.split('//')[0] for l in asm.splitlines())):
        raise ValueError('kernel register contract changed')
    extra='\n#include "go_asm.h"\n'
    for mode in ('seal','open'):
        start=asm.index('TEXT ·'+mode+'Packet(SB)')
        a=asm.index('\tVMOVDQU bswapMask<>(SB), Y15',start)
        b=asm.index('\n\tVZEROUPPER',a)
        body=asm[a:b]
        if body.count('ok+56(FP)')!=(2 if mode=='open' else 0):
            raise ValueError('unexpected tag handling')
        body=body.replace('ok+56(FP)','batchJob_valid(R11)')
        if '(FP)' in body or 'RET' in body:
            raise ValueError('unexpected scalar arguments/return')
        extra+=f'''
TEXT ·{mode}Vector(SB), NOSPLIT, $0-24
    MOVQ jobs+8(FP), R11
    MOVQ count+16(FP), R13
    TESTQ R13, R13
    JLE vectorDone
vectorNext:
    MOVQ rk+0(FP), AX
    MOVQ batchJob_table(R11), BX
    MOVQ batchJob_dst(R11), DI
    MOVQ batchJob_src(R11), SI
    MOVQ batchJob_blocks(R11), CX
    LEAQ batchJob_state(R11), DX
    MOVQ batchJob_flags(R11), R8
{body}
    ADDQ $batchJob__size, R11
    DECQ R13
    JNZ vectorNext
vectorDone:
    VZEROUPPER
    RET
'''
    return asm+extra


def install(q,change):
    hs=q/'internal/handshake'
    shutil.copyfile(src/'vector_quic.go.in',hs/'lab_vector.go')
    glue=(src/'prepare.go.in').read_text()
    glue=change(glue,'    "github.com/sagernet/quic-go/internal/labstage"\n','')
    glue=change(glue,'!labstage.Native || !c.handshakeConfirmed','!c.config.EnableDatagrams || !c.handshakeConfirmed',2)
    (q/'lab_prepare.go').write_text(glue)

    a=hs/'updatable_aead.go'
    code=change(a.read_text(),'type updatableAEAD struct {','''type updatableAEAD struct {
        labWriter *LabTX
        labReader *LabRX
        labCurrent *labResult''')
    # Both scalar and group paths update the original key-use counters.
    a0=code.index('func (a *updatableAEAD) Seal(')
    a1=code.index('\n',a0)
    a2=code.index('binary.BigEndian.PutUint64(a.nonceBuf[:]',a1)
    code=code[:a0]+'func (a *updatableAEAD) labSent(pn protocol.PacketNumber) {'+code[a1:a2]+'}\n'+code[a0:a1]+'\n a.labSent(pn)\n '+code[a2:]
    code=change(code,'dec, err := a.rcvAEAD.Open(dst, a.nonceBuf[:], src, ad)',
                'dec, err := a.labOpen(dst,src,pn,ad)')
    a.write_text(code)
    pack=q/'packet_packer.go'
    call='_ = sealer.Seal(raw[payloadOffset:payloadOffset], raw[payloadOffset:], pn, raw[:payloadOffset])'
    pack.write_text(change(pack.read_text(),call,'''if handshake.LabQueue(sealer,raw,pn,int(payloadOffset),int(pnLen)) {
        return raw[:len(raw)+sealer.Overhead()]
    }
    '''+call))
    u=q/'packet_unpacker.go'
    code=change(u.read_text(),'l, pn, pnLen, kp, parseErr := u.unpackShortHeader(opener, data)',
                'l, pn, pnLen, kp, parseErr := u.labHeader(opener, data)')
    u.write_text(code+'''
func (u *packetUnpacker) labHeader(o handshake.ShortHeaderOpener, b []byte) (int, protocol.PacketNumber, protocol.PacketNumberLen, protocol.KeyPhaseBit,error) {
    if handshake.LabRestoreHeader(o,b) {return wire.ParseShortHeader(b,u.shortHdrConnIDLen)}
    return u.unpackShortHeader(o,b)
}
''')

    c=q/'connection.go'
    code=change(c.read_text(),'var series r1Series','''var series r1Series
        writer:=c.labStartTX()
        defer writer.Stop()
        writer.Start(buf.Data)''')
    nextbuf='ecn = nextECN\n\t\tbuf = udp.R1SendBuffer(c.config.EnableDatagrams)'
    code=change(code,nextbuf,nextbuf+'\n writer.Start(buf.Data)')
    send=code.index('c.sendQueue.sendR1Entry(',code.index('// NQ aggregate end'))
    code=code[:send]+'writer.Finish(len(buf.Data))\n'+code[send:]
    code=change(code,'var items [maxPacketsToProcess]r1Input','''var items [maxPacketsToProcess]r1Input
        var reader *handshake.LabRX
        defer func(){reader.Reset()}()''')
    begin='tickTake:=labstage.Start(15)'
    code=change(code,begin,'reader.Reset()\nreader=nil\n'+begin)
    taken='labstage.End(labstage.Take,tickTake,count)'
    code=change(code,taken,taken+'''
        if count>1 {
            prep:=labstage.Start(15)
            reader=c.labPrepare(items[:count])
            labstage.End(labstage.PrepareRX,prep,count)
        }''')
    handle='processed, err := c.handleOnePacket(p, datagramPayloadChecksum, path)'
    code=change(code,handle,'if reader!=nil {reader.Select(next-1)}\n'+handle)
    c.write_text(code)
    runner=Path('out/run.py')
    code=change(runner.read_text(),'if needed-ops:', '''if mode=="quic":
                    op="open" if rx else "seal"
                    match=re.search(r"VECTOR "+op+r" calls=([0-9]+) packets=([0-9]+) used=([0-9]+)",out)
                    if not match:
                        raise RuntimeError(f"{prefix} missing {op} vector")
                    calls,packets,used=map(int,match.groups())
                    total=int(m[1])//1100
                    print(prefix,match.group(0),f"packets_per_call={packets/calls:.2f} used_per_100_delivered_or_submitted={100*used/total:.2f}",flush=True)
                    if not calls or packets<2*calls or used<total*0.8:
                        raise RuntimeError(f"{prefix} insufficient vector coverage")
                    needed.discard(op)
                if needed-ops:''')
    runner.write_text(code)
