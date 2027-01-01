"""Install both benchmark modes into the disposable, already metered NQ copy."""
from pathlib import Path
import shutil

src = Path(__file__).resolve().parent
q = Path('after/box/.r1-deps/quic-go')
hs = q/'internal/handshake'
stage = q/'internal/labstage'
stage.mkdir()
for name, dest in [('stage',stage),('native',hs),('prepare',q),('native_test',hs)]:
    shutil.copyfile(src/(name+'.go.in'),dest/('lab_'+name+'.go'))


def edit(file, before, after):
    s = file.read_text()
    if s.count(before)!=1:
        raise RuntimeError(f'{file}: expected one occurrence of {before!r}, found {s.count(before)}')
    file.write_text(s.replace(before,after))


def stages(file):
    edit(file, 'import (','import (\n "github.com/sagernet/quic-go/internal/labstage"')


def around(file, stmt, name, units='1', mask=15):
    edit(file,stmt, f'tick{name}:=labstage.Start({mask})\n{stmt}\nlabstage.End(labstage.{name},tick{name},{units})')


suite = hs/'cipher_suite.go'
edit(suite,'type xorNonceAEAD struct {','type xorNonceAEAD struct {\n native *labKey')
edit(suite,'aead, err := cipher.NewGCM(aes)','deferKey:=newLabKey(key)\n aead, err := cipher.NewGCM(aes)')
s=suite.read_text()
i=s.index('ret := &xorNonceAEAD{aead: aead}',s.index('deferKey:='))
suite.write_text(s[:i]+s[i:].replace('ret := &xorNonceAEAD{aead: aead}','ret := &xorNonceAEAD{aead: aead, native:deferKey}',1))

a = hs/'updatable_aead.go'
edit(a,'type updatableAEAD struct {','''type updatableAEAD struct {
    labWriter *LabTX
    labReader *LabRX
    labCurrent *labResult''')
seal='return a.sendAEAD.Seal(dst, a.nonceBuf[:], src, ad)'
edit(a,seal,'''if w:=a.labWriter; w!=nil && w.buf!=nil {
    return w.enqueue(dst,src,ad,pn)
}
'''+seal)
header='a.headerEncrypter.EncryptHeader(sample, firstByte, hdrBytes)'
edit(a,header,'''if w:=a.labWriter; w!=nil && w.buf!=nil {
    w.header(firstByte,hdrBytes)
    return
}
'''+header)
edit(a,'dec, err := a.rcvAEAD.Open(dst, a.nonceBuf[:], src, ad)',
     'dec, err := a.labOpen(dst,src,pn,ad)')
u=q/'packet_unpacker.go'
edit(u,'l, pn, pnLen, kp, parseErr := u.unpackShortHeader(opener, data)',
     'l, pn, pnLen, kp, parseErr := u.labHeader(opener, data)')
with u.open('a') as f:
    f.write('''
func (u *packetUnpacker) labHeader(o handshake.ShortHeaderOpener, b []byte) (int, protocol.PacketNumber, protocol.PacketNumberLen, protocol.KeyPhaseBit,error) {
    if handshake.LabRestoreHeader(o,b) {return wire.ParseShortHeader(b,u.shortHdrConnIDLen)}
    return u.unpackShortHeader(o,b)
}
''')
c=q/'connection.go'
stages(c)
edit(c,'var series r1Series','''var series r1Series
    writer:=c.labStartTX()
    defer writer.Stop()
    writer.Start(buf.Data)''')
edit(c,'ecn = nextECN\n\t\tbuf = udp.R1SendBuffer(c.config.EnableDatagrams)',
     'ecn = nextECN\n\t\tbuf = udp.R1SendBuffer(c.config.EnableDatagrams)\n writer.Start(buf.Data)')
around(c,'size, err := c.appendOneShortHeaderPacket(buf, maxSize, ecn, now)','Pack',mask=127)
submit='c.sendQueue.sendR1Entry(queueEntry{'
edit(c,submit,'''if writer!=nil {
    t:=labstage.Start(15)
    writer.Finish(len(buf.Data))
    labstage.End(labstage.Flush,t,series.count)
}
'''+submit)
edit(c,'var items [maxPacketsToProcess]r1Input','''var items [maxPacketsToProcess]r1Input
    var reader *handshake.LabRX
    defer func(){reader.Reset()}()''')
take='count = c.receivedPackets.r1Take(items[:width])'
edit(c,take,'''reader.Reset()
    reader=nil
    '''+take+'''
    if count>0 && labstage.Native {
        prep:=labstage.Start(15)
        reader=c.labPrepare(items[:count])
        labstage.End(labstage.Prepare,prep,count)
    }''')
around(c,take,'Dequeue','count')
handle='processed, err := c.handleOnePacket(p, datagramPayloadChecksum, path)'
edit(c,handle,'if reader!=nil {reader.Select(next-1)}\n'+handle)
around(c,handle,'Handle',mask=127)

queue=q/'r1_queue.go'
stages(queue)
ret='return c.datagramQueue.addR1(ctx, batch, c.R1DatagramLimit)'
edit(queue,ret,'''tick:=labstage.Start(15)
    smaller,err:=c.datagramQueue.addR1(ctx,batch,c.R1DatagramLimit)
    labstage.End(labstage.Submit,tick,len(batch.frames))
    return smaller,err''')
wait='// Commit signals under sendMx.'
edit(queue,wait,'waitTick:=labstage.Start(15)\n'+wait)
edit(queue,'waited = true','waited = true\n labstage.End(labstage.Backpressure,waitTick,1)')
sock=q/'internal/udp/conn_oob.go'
stages(sock)
around(sock,'n, err := c.batchConn.ReadBatch(c.messages, 0)','Read','n')
edit(sock,'var sendErr error\n\t\tif direct {','var sendErr error\n tickWrite:=labstage.Start(15)\n if direct {')
# Scope includes both immediate and netpoll-backed writes.
s=sock.read_text()
s=s.replace('tickWrite:=labstage.Start(15)','''tickWrite:=labstage.Start(15)
    if !tickWrite.IsZero() {
        segments:=1
        if segmentSize>0 {segments=(len(b)+segmentSize-1)/segmentSize}
        defer labstage.End(labstage.Send,tickWrite,segments)
    }''')
sock.write_text(s)

meter=hs/'lab_meter.go'
stages(meter)
edit(meter,'labEnabled.Store(true)','labEnabled.Store(true);labstage.Enabled.Store(true)')
edit(meter,'labEnabled.Store(false)','labEnabled.Store(false);labstage.Report()')
runner=Path('out/run.py')
edit(runner,'engine="NQ" if mode=="quic" else mode','engine=os.environ["NQ_ENGINE"] if mode=="quic" else mode')
edit(runner,'if line.startswith(("CIPHER ","METER ")):','''if line.startswith(("STAGE ","BATCH ")):
                        print(prefix,line,flush=True)
                    if line.startswith(("CIPHER ","METER ")):''')
edit(runner,'if needed-ops:',r'''if engine=="boring":
                    needed={"suite","timer","hp_mask"}
                    group=re.search(r"BATCH tx_groups=(\d+) tx_packets=(\d+) rx_groups=(\d+) rx_packets=(\d+) authenticated_hits=(\d+)",out)
                    if not group: raise RuntimeError("no batch statistics")
                    tg,tp,rg,rp,hits=map(int,group.groups())
                    calls,packets=(rg,hits) if rx else (tg,tp)
                    if not calls or packets<=calls or packets<0.8*int(m[1])/1100:
                        raise RuntimeError(f"{prefix} insufficient batch coverage: {group[0]}")
                    print(f"{prefix} verified_packets_per_call={packets/calls:.2f}",flush=True)
                if needed-ops:''')
