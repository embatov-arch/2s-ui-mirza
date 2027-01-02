"""Apply the shared Android/Linux packet path to a disposable sing-box tree."""
from pathlib import Path
import json
import os
import shutil
import subprocess as sp

src = Path(__file__).resolve().parent
env = dict(os.environ, GOFLAGS='', GOWORK='off')
edits = set()


def save(path, text):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    edits.add(path)


def replace(path, before, after, count=1):
    text = Path(path).read_text()
    if text.count(before) != count:
        raise ValueError(f'Unexpected upstream revision: {path} {before!r}')
    save(path, text.replace(before, after))


def module(name, revisions):
    # Work on verified copies only. Never edit the runner's shared module cache.
    path = 'github.com/sagernet/' + name
    data = json.loads(sp.check_output(['go','mod','download','-json',path], env=env))
    if not data['Version'].endswith(tuple(revisions)) or not data.get('Sum'):
        raise ValueError(f'Unknown revision for {path}')
    target = Path('.r1-deps')/name
    shutil.copytree(data['Dir'],target)
    for p in [target, *target.rglob('*')]:
        p.chmod(p.stat().st_mode | 0o200)
    sp.run(['go','mod','edit',f'-replace={path}=./{target}'],check=True,env=env)
    return target


def owned(directory, package, typename):
    text = (src/'owned.go.in').read_text()
    save(directory/('r1_'+typename+'.go'),text.replace('@TYPE@',typename).replace('@PACKAGE@',package))


def path_import(file):
    replace(file, 'import (','import (\n\t"github.com/sagernet/sing-box/common/r1packet"')


# NQ preserves the upstream module identity for sing-box and sing-quic.
q = module('quic-go',['65dfae751cb1'])
save(q/'nq.go',(src/'nq.go').read_text())
save(q/'nq_producer.go',(src/'nq_producer.go').read_text())
save(q/'nq_socket.go',(src/'nq_socket.go').read_text())
save(q/'nq_aggregate.go',(src/'nq_aggregate.go').read_text())
sq = module('sing-quic',['8f876198ea59','2c66a5f5ee95'])
udp = q/'internal/udp'
save(q/'r1_queue.go',(src/'queue.go').read_text())
save(q/'r1_delivery.go',(src/'delivery.go').read_text())
save(q/'r1_borrow.go',(src/'borrow.go').read_text())
save(q/'r1_codec.go',(src/'codec.go').read_text())
save(udp/'r1_gro.go',(src/'gro.go').read_text())
save(udp/'r1_txbatch_linux.go',(src/'txbatch_linux.go').read_text())

# Only the socket reader created by quic-go itself is eligible for GRO.
pool = udp/'buffer_pool.go'
replace(pool,'\t"sync"\n','\t"sync"\n\t"sync/atomic"\n')
replace(pool,'type PacketBuffer struct {','type PacketBuffer struct {\n\tr1Owner *r1GROBlock\n\tr1Pins atomic.Int32')
replace(pool,'func (b *PacketBuffer) putBack() {','''func (b *PacketBuffer) putBack() {
    if b.r1Pins.Load()!=0 { b.R1Release(); return }
    b.r1Recycle()
}
func (b *PacketBuffer) r1Recycle() {
    if b.r1Owner != nil {
        block := b.r1Owner
        *b = PacketBuffer{}
        block.release()
        return
    }''')
transport = q/'transport.go'
replace(transport,'conn = &codecConn{Conn: rawConn, codec: t.PacketCodec, interceptor: t.PacketInterceptor}',
        '''_, inPlace := t.PacketCodec.(interface{ R1InPlaceDecode() })
        if t.PacketInterceptor != nil || !inPlace {
            if reader,ok:=rawConn.(interface{ R1RequireExpansion() }); ok {reader.R1RequireExpansion()}
        }
        conn = &codecConn{Conn: rawConn, codec: t.PacketCodec, interceptor: t.PacketInterceptor}''')
oob = udp/'conn_oob.go'
replace(oob,'type oobConn struct {','type oobConn struct {\n\tr1 *groInput\n\tr1ReadErr error\n\tr1BatchDisabled atomic.Bool')
text = oob.read_text()
a,b,c = text.split('return oobConn, nil')
save(oob, a+'''if _, custom := pc.(batchConn); !custom {
        oobConn.enableR1GRO()
        if oobConn.r1!=nil {
            oobConn.batchConn=ipv4.NewPacketConn(&udpCompatConn{PacketConn:pc,sysConn:sysConn})
        }
    }
    return oobConn, nil'''+b+'''if _, custom := c.(batchConn); !custom {
        oobConn.enableR1GRO()
        if oobConn.r1!=nil {oobConn.batchConn=ipv4.NewPacketConn(packetConn)}
    }
    return oobConn, nil'''+c)
replace(oob,'func (c *oobConn) ReadPacket() (Packet, error) {',
        'func (c *oobConn) r1ReadOne(nowait bool) (Packet, error) {')
replace(oob,'n, err := c.batchConn.ReadBatch(c.messages, 0)','n, err := c.nqReadBatch(nowait)')
save(oob,oob.read_text()+'''
// x/net forwards MSG_DONTWAIT to recvmmsg and returns immediately on
// EAGAIN. The ordinary blocking reader still waits through Go netpoll.
func (c *oobConn) nqReadBatch(nowait bool) (int,error) {
    if nowait {return c.batchConn.ReadBatch(c.messages,unix.MSG_DONTWAIT)}
    n,err:=c.batchConn.ReadBatch(c.messages,0)
    return n,err
}
''')
# The dispatcher may consume buffered messages, but must never refill the socket.
replace(oob,'msg := c.messages[c.readPos]', '''return c.r1ReadBuffered()
}
func (c *oobConn) r1ReadBuffered() (Packet, error) {
    stride:=0
    msg := c.messages[c.readPos]''')
replace(oob,'msg.Buffers[0][:msg.N]', 'msg.Buffers[0][:min(msg.N,len(msg.Buffers[0]))]')
# ParseOneSocketControlMessage reads a native cmsghdr before checking its
# length. Validate the slice and every remaining control record first.
replace(oob,'data := msg.OOB[:msg.NN]', '''if uint(msg.NN)>uint(len(msg.OOB)) {
        return r1RejectControl(buffer,unix.EINVAL)
    }
    data := msg.OOB[:msg.NN]''')
replace(oob,'''hdr, body, remainder, err := unix.ParseOneSocketControlMessage(data)
		if err != nil {
			return Packet{}, err
		}''','''if len(data)<unix.CmsgLen(0) {
            return r1RejectControl(buffer,unix.EINVAL)
        }
        hdr, body, remainder, err := unix.ParseOneSocketControlMessage(data)
        if err!=nil {return r1RejectControl(buffer,err)}''')
for reason in ('invalid IPTOS size','invalid IPV6_TCLASS size'):
    replace(oob,f'return Packet{{}}, errors.New("{reason}")',
            f'return r1RejectControl(buffer,errors.New("{reason}"))')
replace(oob,'if hdr.Level == unix.IPPROTO_IP {','''if hdr.Level==unix.IPPROTO_UDP && hdr.Type==unix.UDP_GRO {
            if len(body)!=4 || stride!=0 {return r1RejectControl(buffer,errSkipR1)}
            stride=int(binary.NativeEndian.Uint32(body))
            if stride<=0 {return r1RejectControl(buffer,errSkipR1)}
        }
        if hdr.Level == unix.IPPROTO_IP {''')
replace(oob,'return p, nil','if c.r1!=nil {return c.r1Split(p,msg,stride)}\n\treturn p,nil')
replace(oob,'if c.onWrite != nil && n > 0 {',
        'if err==nil && n==len(b) && segmentSize>0 && c.segmentWriter==nil {R1GSOGroups.Add(1)}\n\tif c.onWrite != nil && n > 0 {')
replace(oob,'func (c *oobConn) WritePacket(b []byte, addr net.Addr, packetInfoOOB []byte, gsoSize uint16, ecn protocol.ECN) (int, error) {','''func (c *oobConn) WritePacket(b []byte, addr net.Addr, packetInfoOOB []byte, gsoSize uint16, ecn protocol.ECN) (int,error) {
    return c.r1WritePacket(b,addr,packetInfoOOB,gsoSize,ecn,false)
}
func (c *oobConn) r1WritePacket(b []byte, addr net.Addr, packetInfoOOB []byte, gsoSize uint16, ecn protocol.ECN, direct bool) (int,error) {''')
replace(oob,'err = c.sysConn.Write(func(fd uintptr) bool {','''if direct {
            err=c.sysConn.Control(func(fd uintptr) {
                for {
                    n,sendErr=unix.SendmsgN(int(fd),b,oob,sockaddr,unix.MSG_DONTWAIT)
                    if sendErr!=unix.EINTR {break}
                }
            })
        } else {
            err = c.sysConn.Write(func(fd uintptr) bool {''')
replace(oob,'return sendErr != unix.EAGAIN\n\t\t\t}\n\t\t})','return sendErr != unix.EAGAIN\n\t\t\t}\n\t\t})\n        }')
save(udp/'r1_direct_linux.go',(src/'direct_linux.go').read_text())
save(q/'r1_ready.go',(src/'ready.go').read_text())
sender=q/'send_conn.go'
replace(sender,'gotGSOError bool','gotGSOError atomic.Bool')
replace(sender,'!c.gotGSOError','!c.gotGSOError.Load()')
text=sender.read_text()
start=text.index('err := c.writePacket(p, ai.addr, ai.oob, gsoSize, ecn)')
end=text.index('\n\treturn err\n}',start)
save(sender,text[:start]+'''grouped:=gsoSize>0 && len(p)>int(gsoSize)
    if grouped && c.gotGSOError.Load() {return c.writeR1Segments(p,ai,int(gsoSize),ecn)}
    err := c.writePacket(p, ai.addr, ai.oob, gsoSize, ecn)
    if err!=nil && grouped && (udp.IsGSOError(err) || udp.IsSendMsgSizeErr(err)) {
        if !udp.IsSendMsgSizeErr(err) {
            c.gotGSOError.Store(true)
            if c.logger.Debug() {c.logger.Debugf("GSO failed when sending to %s",ai.addr)}
        }
        return c.writeR1Segments(p,ai,int(gsoSize),ecn)
    }'''+text[end:])
# Preserve the pinned version's nonfatal error handling for every write.
sendq=q/'send_queue.go'
replace(sendq,'type sender interface {','type sender interface {\n\tsendR1Entry(queueEntry)')
replace(sendq,'import (','import (\n\t"sync/atomic"')
replace(sendq,'type sendQueue struct {','type sendQueue struct {\n\tr1Pending atomic.Int64')
replace(sendq,'type queueEntry struct {','type queueEntry struct {\n\tr1Tail uint16\n\tnqDirect bool')
replace(sendq,'''select {
	case h.queue <- queueEntry{buf: p, gsoSize: gsoSize, ecn: ecn}:''',
        '''h.sendR1Entry(queueEntry{buf:p, gsoSize:gsoSize, ecn:ecn})
}
func (h *sendQueue) sendR1Entry(entry queueEntry) {
    if h.nqTryDirect(entry) {return}
    h.r1Pending.Add(1)
    select {
    case h.queue <- entry:''')
replace(sendq,'case <-h.runStopped:\n\tdefault:\n\t\tpanic("sendQueue.Send would have blocked")','''case <-h.runStopped:
        h.r1Pending.Add(-1)
        entry.buf.Release()
    default:
        h.r1Pending.Add(-1)
        panic("sendQueue.Send would have blocked")''')
text=sendq.read_text()
start=text.index('if err := h.conn.Write(e.buf.Data, e.gsoSize, e.ecn);')
end=text.index('e.buf.Release()',start)
save(sendq,text[:start]+'''if err:=h.writeR1Ready(e);err!=nil {return err}'''+
    text[end+len('e.buf.Release()'):]+'\nfunc (h *sendQueue) writeR1Part(data []byte, step uint16, ecn protocol.ECN) error {\n'+
    text[start:end].replace('e.buf.Data, e.gsoSize, e.ecn','data,step,ecn')+'return nil\n}\n')

# Feed the existing pacer and packet number accounting one packet at a time.
# Only the encrypted buffer and the socket write are shared across packets.
conn = q/'connection.go'
text = conn.read_text()
start = text.index('func (c *Conn) sendPacketsWithGSO(')
end = text.index('\n}',start)
group = text[start:end]
assert group.count('udp.GetLargePacketBuffer()') == 2
group = group.replace('udp.GetLargePacketBuffer()', 'udp.R1SendBuffer(c.config.EnableDatagrams)')
group = group.replace('sendPacketsWithGSO(now monotime.Time)', 'sendPacketsWithGSO(now monotime.Time, extra protocol.ByteCount)')
group = group.replace('maxSize := c.maxPacketSize()', '''maxSize := c.maxPacketSize()
    var series r1Series
    nqGroupStart:=c.datagramQueue.r1TX.next''')
a = group.index('// Append another packet if')
b = group.index('if dontSendMore {',a)
group = group[:a]+'''same := series.record(size)
        // Reserve room for a full next packet, including codec expansion.
        if same && !dontSendMore && nextECN == ecn &&
            (size == maxSize || c.config.EnableDatagrams) &&
            buf.Len()+maxSize+protocol.ByteCount(series.count+1)*extra <= buf.Cap() {
            // NQ aggregate begin
            nextECN,dontSendMore,err=c.nqFill(buf,&series,maxSize,extra,ecn,now)
            if err!=nil {buf.Release();return err}
            if !dontSendMore && nextECN==ecn && series.count<r1MaxSegments &&
                buf.Len()+maxSize+protocol.ByteCount(series.count+1)*extra<=buf.Cap() {
                continue
            }
            // NQ aggregate end
        }
        c.sendQueue.sendR1Entry(queueEntry{buf:buf, gsoSize:series.step, ecn:ecn, r1Tail:series.tail,
            nqDirect:c.handshakeConfirmed && c.config.EnableDatagrams &&
                (c.datagramQueue.r1TX.next!=nqGroupStart || series.count==1)})
        series = r1Series{}
        nqGroupStart=c.datagramQueue.r1TX.next
        '''+group[b:]
save(conn,text[:start]+group+text[end:])
replace(conn,'''c.registerPackedShortHeaderPacket(p, ecn, now)
	c.sendQueue.Send(buf, 0, ecn)
	return nil''','''c.registerPackedShortHeaderPacket(p, ecn, now)
    c.sendQueue.sendR1Entry(queueEntry{buf:buf,ecn:ecn,nqDirect:c.config.EnableDatagrams})
    return nil''')
replace(udp/'conn.go','type Capabilities struct {','type Capabilities struct {\n\tR1GSOOverhead protocol.ByteCount')
replace(udp/'conn_linux.go','return serr.Err == unix.EIO || serr.Err == unix.EINVAL',
        '''return serr.Err == unix.EIO || serr.Err == unix.EINVAL ||
            serr.Err==unix.EOPNOTSUPP || serr.Err==unix.ENOPROTOOPT || serr.Err==unix.EPERM || serr.Err==unix.ENOSYS''')
replace(q/'packet_codec.go','capabilities.GSO = false','''sc, fixed := c.codec.(shortCodec)
        capabilities.GSO = capabilities.GSO && fixed
        if fixed { capabilities.R1GSOOverhead=protocol.ByteCount(max(0,sc.R1ShortOverhead())) }''')
replace(q/'packet_codec.go','err := c.codec.Encode(b, func(datagram []byte) error {',
        '''if gsoSize>0 && len(b)>int(gsoSize) {return c.writeR1Group(b,addr,packetInfoOOB,gsoSize,ecn)}
        err := c.codec.Encode(b, func(datagram []byte) error {''')

save(sq/'r1stats/stats.go',(src/'receive_stats.go').read_text())
# One lookup per contiguous short-header run across ready UDP messages.
# Keep the existing codec and packet processing for each element.
save(q/'r1_ingress.go',(src/'ingress.go').read_text())
codec=q/'packet_codec.go'
s=codec.read_text()
a=s.index('if c.interceptor != nil && c.interceptor(')
b=s.index('\n}',a)
decode=s[a:b].replace('continue','return udp.Packet{},false').replace('return p, nil','return p,true')
save(codec,s[:a]+'''if d,ok:=c.r1Decode(p); ok {return d,nil}
    }
}
func (c *codecConn) r1Decode(p udp.Packet) (udp.Packet,bool) {
    '''+decode.rstrip()[:-1]+s[b:])

# Only Dial's private transport is single-peer by construction. A listener
# can be single-use and still serve many clients. Keep those sockets shared.
replace(transport,'type Transport struct {','''type Transport struct {
    // NQDedicated enables connection-owned reads on a socket reserved for
    // one peer. Set before first use. Never set on a shared server socket.
    NQDedicated bool''')
replace(transport,'t.listen(conn)','t.listen(conn,allowZeroLengthConnIDs || t.NQDedicated)')
replace(transport,'func (t *Transport) listen(conn udp.Conn) {','''func (t *Transport) listen(conn udp.Conn,dedicated bool) {
    turn:=t.nqNewSocketTurn(conn,dedicated)
    reader,_:=conn.(r1ReadyReader)
    groReader,_:=conn.(nqGROReader)
    var group [64]udp.Packet''')
s=transport.read_text()
a=s.index('t.handlePacket(receivedPacket{')
b=s.index('\n\t\t})',a)+len('\n\t\t})')
save(transport,s[:a]+'''if turn!=nil && turn.reader.NQBurst(maxPacketsToProcess) && turn.offer(p) {continue}
    if groReader!=nil && t.nqDispatchGRO(groReader,p) {continue}
    if reader!=nil {
        if n:=reader.R1DrainReady(group[1:]); n>0 {
            group[0]=p
            t.r1DispatchReady(group[:n+1])
            clear(group[:n+1])
            continue
        }
    }
    t.handlePacket(r1Incoming(p))'''+s[b:])

incoming=q/'received_packet_queue.go'
replace(incoming,'import (','import (\n "github.com/sagernet/quic-go/internal/udp"')
replace(incoming,'type receivedPacketQueue struct {','type receivedPacketQueue struct {\n nqGRO udp.NQGRO\n nqEnabled bool\n nqSocket *nqSocketTurn')
replace(incoming,'q.main.Len() >= protocol.MaxConnUnprocessedPackets',
        'q.main.Len()+q.nqGRO.Len() >= protocol.MaxConnUnprocessedPackets')
replace(incoming,'return q.main.Empty() && q.side.Empty()', 'return q.nqEmptyLocked()')
replace(incoming,'''for !q.main.Empty() {
		q.side.PushBack''','''for q.nqGRO.Len()>0 {
        q.side.PushBack(sidePacket{receivedPacket:r1Incoming(q.nqGRO.Pop()),source:prev})
    }
    for !q.main.Empty() {
		q.side.PushBack''')
replace(incoming,'''for !q.main.Empty() {
		p := q.main.PopFront()''','''q.nqStopLocked()
    for q.nqGRO.Len()>0 {
        q.nqGRO.Pop().Buffer.Release()
    }
    for !q.main.Empty() {
		p := q.main.PopFront()''')
replace(incoming,'q.active = active\n\treturn prev','''q.nqSwitchLocked(prev)
    q.active = active
    return prev''')
replace(incoming,'if source == q.active {','''return q.r1PushLocked(p,source)
}
func (q *receivedPacketQueue) r1PushLocked(p receivedPacket,source *pathReceiver) bool {
    if source == q.active {''')
replace(incoming,'''func (q *receivedPacketQueue) Pop() (_ receivedPacket, path pathID, ok bool) {
	q.mx.Lock()
	defer q.mx.Unlock()''','''func (q *receivedPacketQueue) r1PopLocked() (_ receivedPacket,path pathID,ok bool) {''')
s=conn.read_text()
a=s.index('if c.qlogger != nil {',s.index('if !c.receivedPackets.Push(p, source) {'))
b=s.index('\n\t\treturn',a)
save(conn,s[:a]+'c.r1DropIncoming(p)'+s[b:]+'''
func (c *Conn) r1DropIncoming(p receivedPacket) {
    r1IngressDrops.Add(1)
    '''+s[a:b]+'''
    p.buffer.Decrement()
    p.buffer.MaybeRelease()
}
''')

replace(conn,'c.handshakeConfirmed = true','''c.handshakeConfirmed = true
    if c.config.EnableDatagrams {c.receivedPackets.nqEnable()}''')
replace(conn,'closeErr := c.closeErr.Load()','''c.receivedPackets.mx.Lock()
    c.receivedPackets.nqStopLocked()
    c.receivedPackets.mx.Unlock()
    closeErr := c.closeErr.Load()''')
# Keep the handshake and backpressured socket on their original wait path.
# Only collapse notifications when both packet processing and the timer
# checks below will still run before the next sleep.
replace(conn,'''if c.pacingDeadline != deadlineSendImmediately {
			c.maybeResetTimer()
		}''','''nqTurn := c.nqReadyTurn(sendQueueAvailable == nil)
        if nqTurn {
            nqTakeWake(c.notifyReceivedPacket)
        } else if c.pacingDeadline != deadlineSendImmediately {
            c.maybeResetTimer()
        }''')
replace(conn,'if !shouldProceedImmediately {','''if nqTurn {
            // Read the pending TX hint even on a busy RX turn. New arrivals
            // after this read will still signal the following turn.
            if nqTakeWake(c.sendingScheduled) {
                shouldProceedImmediately = true
            }
            if !shouldProceedImmediately {c.maybeResetTimer()}
        }
        if !shouldProceedImmediately {
            if c.handshakeConfirmed && c.config.EnableDatagrams {c.receivedPackets.nqPark()}''')

# Keep each receive vector at 32 entries. Only a dedicated reader with
# buffered DATAGRAM traffic can drain more vectors before the write turn.
replace(conn,'''for range maxPacketsToProcess {
		p, path, ok := c.receivedPackets.Pop()
		if !ok {
			return wasProcessed, nil
		}''','''var items [maxPacketsToProcess]r1Input
    var next,count int
    if c.config.EnableDatagrams { c.datagramQueue.r1BeginReceive() }
    if c.handshakeComplete && c.config.EnableDatagrams {
        c.datagramQueue.r1RX.collect=true
        c.datagramQueue.r1RX.fullVector=false
        defer c.datagramQueue.r1EndReceive()
        defer c.frameParser.R1EndDatagrams()
    }
    budget:=maxPacketsToProcess
    for i:=0; ; i++ {
        if i==budget {
            if !c.nqContinueRX(budget) {break}
            budget+=maxPacketsToProcess
        }
        if next==count {
            width:=budget-i
            if !c.handshakeComplete {width=1}
            count=c.receivedPackets.r1Take(items[:width])
            if count==0 {return wasProcessed,nil}
            c.frameParser.R1Burst=c.datagramQueue.r1RX.collect && count>1
            next=0
        }
        p,path:=items[next].packet,items[next].path
        next++''')
replace(conn,'''processed, err := c.handleOnePacket(p, datagramPayloadChecksum, path)
		if err != nil {''','''processed, err := c.handleOnePacket(p, datagramPayloadChecksum, path)
        if err != nil {
            r1DiscardInputs(items[next:count])''')
replace(conn,'if err := c.triggerSending(now); err != nil {','''c.datagramQueue.r1TX.packing=true
        sendErr:=c.triggerSending(now)
        c.datagramQueue.r1EndSend()
        if err:=sendErr; err!=nil {''')

# Querying application-limited state must never invoke the producer.
replace(conn,'c.framer.HasUnblockedStreamData() || c.datagramQueue.Peek() != nil',
        'c.framer.HasUnblockedStreamData() || c.datagramQueue.r1TX.source.Load()!=nil || c.datagramQueue.Peek() != nil')

# Borrow only in-place 1-RTT plaintext after authentication and duplicate checks.
unpacked='isNonProbing, pathChallenge, err := c.handleUnpackedShortHeaderPacket(destConnID, pn, data, p.ecn, p.rcvTime, log)'
replace(conn,unpacked,'''rx:=&c.datagramQueue.r1RX
    if rx.collect && !isCoalesced {
        header:=int(wire.ShortHeaderLen(destConnID,pnLen))
        if d:=rx.reader.Load(); d!=nil && d.active && d.borrow &&
            p.buffer.R1Contains(p.data) && len(data)>0 && header<len(p.data) &&
            len(data)<=len(p.data)-header && &p.data[header]==&data[0] {
            rx.source=p.buffer
            c.frameParser.R1Borrow=true
        }
    }
    '''+unpacked+'''
    c.frameParser.R1Borrow=false
    rx.source=nil''')

# Reuse one parser descriptor during a burst, like the existing ACK scratch.
# Each exported payload is independently bounded and may outlive the next
# cycle. Old byte slabs are GC-owned; never recycle data still held by a relay.
parser = q/'internal/wire/frame_parser.go'
df = q/'internal/wire/datagram_frame.go'
replace(parser,'type FrameParser struct {','''type FrameParser struct {
    R1Burst bool
    R1Borrow bool
    r1Datagram DatagramFrame
    r1Free []byte''')
replace(parser,'f, l, err := parseDatagramFrame(data, frameType, v)',
        'f, l, err := p.parseDatagramFrame(data,frameType,v)')
replace(df,'func parseDatagramFrame(b []byte, typ FrameType, _ protocol.Version)',
        'func (p *FrameParser) parseDatagramFrame(b []byte, typ FrameType, _ protocol.Version)')
replace(df,'f := &DatagramFrame{}','''var f *DatagramFrame
    if p.R1Burst || p.R1Borrow { f=&p.r1Datagram } else { f=&DatagramFrame{} }''')
replace(df,'f.Data = make([]byte, length)','''if p.R1Borrow {
        f.Data=b[:length:length]
        return f,startLen-len(b)+int(length),nil
    }
    if p.R1Burst && length>=256 && length<=2048 {
        if uint64(len(p.r1Free))<length {p.r1Free=make([]byte,16<<10)}
        f.Data=p.r1Free[:length:length]
        p.r1Free=p.r1Free[length:]
    } else {
        f.Data=make([]byte,length)
    }''')
save(parser,parser.read_text()+'''
func (p *FrameParser) R1EndDatagrams() {
    p.R1Burst=false
    p.R1Borrow=false
    p.r1Datagram=DatagramFrame{}
}
''')

# NQ batches only the regular 1-RTT send loop. PMTU, path probes and
# handshakes return above this point. Read the socket capabilities once.
replace(conn,'''if c.conn.capabilities().GSO {
		return c.sendPacketsWithGSO(now)
	}
	return c.sendPacketsWithoutGSO(now)''','return c.nqSend(now)')

# Like the native write_dgram handoff, retire accepted descriptors as soon as
# packet construction is complete. Packet numbers, ACKs and loss accounting
# still belong to the existing sent-packet handler.
ack=q/'internal/ackhandler'
save(ack/'r1_sent.go',(src/'sent.go').read_text())
history=ack/'packet.go'
replace(history,'isPathProbePacket       bool','isPathProbePacket       bool\n\tr1Datagram bool')
replace(history,'return len(p.StreamFrames) > 0 || len(p.Frames) > 0',
        'return p.r1Datagram || len(p.StreamFrames) > 0 || len(p.Frames) > 0')
replace(history,'p.isPathProbePacket = false','p.isPathProbePacket = false\n\tp.r1Datagram=false')
sent=ack/'sent_packet_handler.go'
replace(sent,'p.Frames = frames','p.r1RecordFrames(frames)')
replace(sent,'if len(p.Frames) == 0 && len(p.StreamFrames) == 0 {','if !p.IsAckEliciting() {')
replace(sent,'p.StreamFrames = nil\n\tp.Frames = nil',
        'p.StreamFrames = nil\n\tp.Frames = nil\n\tp.r1Datagram=false')

# Use the sending allowance for the entire burst. The existing pacer
# computes credit and the next deadline, including its rounding rules.
cc=q/'internal/congestion'
save(cc/'nq_pacing.go',(src/'nq_pacing.go').read_text())
save(ack/'nq_send.go',(src/'nq_send.go').read_text())
replace(cc/'interface.go','type SendAlgorithm interface {','''type SendAlgorithm interface {
    NQBeginBurst(monotime.Time)
    NQEndBurst()''')
replace(ack/'interfaces.go','type SentPacketHandler interface {','''type SentPacketHandler interface {
    NQBeginBurst(monotime.Time) bool
    NQEndBurst()''')
pacer=cc/'pacer.go'
replace(pacer,'budget := p.Budget(sendTime, rate)','''p.nqDebit(sendTime,size,p.Budget(sendTime,rate))
}
func (p *pacer) nqDebit(sendTime monotime.Time, size,budget protocol.ByteCount) {''')
reno=cc/'reno_sender.go'
replace(reno,'type renoSender struct {','type renoSender struct {\n\tnq nqPacingWindow')
replace(reno,'return c.pacer.Budget(now, c.pacingRate()) >= c.maxDatagramSize',
        '''if !c.nq.at.IsZero() {
        if now==c.nq.at {return c.nq.credit-c.nq.used>=c.maxDatagramSize}
        c.NQEndBurst()
    }
    return c.pacer.Budget(now, c.pacingRate()) >= c.maxDatagramSize''')
replace(reno,'c.pacer.SentPacket(sentTime, bytes, c.pacingRate())',
        '''if !c.nq.at.IsZero() && sentTime==c.nq.at {
        c.nq.used+=bytes
    } else {
        if !c.nq.at.IsZero() {c.NQEndBurst()}
        c.pacer.SentPacket(sentTime, bytes, c.pacingRate())
    }''')
replace(reno,'return c.pacer.TimeUntilSend(c.pacingRate())',
        '''if !c.nq.at.IsZero() {c.NQEndBurst()}
    return c.pacer.TimeUntilSend(c.pacingRate())''')

# Preserve immediate byte accounting for anti-amplification and congestion
# control. Only the public counters and the alarm are published at turn end.
replace(sent,'type sentPacketHandler struct {','type sentPacketHandler struct {\n\tnq nqSendWindow\n nqFree []*packet')
replace(sent,'p := getPacket()', 'p := h.nqAcquirePacket()')
replace(sent,'putPacket(p.packet)', 'h.nqRecyclePacket(p.packet)')
hist=ack/'sent_packet_history.go'
# Remove and DeclareLost keep slot zero live whenever the slice isn't empty.
# Removing any other slot cannot empty the prefix, even with ACK gaps.
s=hist.read_text()
a=s.index('// clean up all skipped packets directly before this packet number')
b=s.index('if len(h.packets) > 0 && h.packets[0] == nil',a)
save(hist,s[:a]+'''if idx==0 {h.cleanupStart()}
    '''+s[b:])
replace(hist,'''if len(h.packets) > 0 {
		h.packets = append(h.packets, make([]*packet, pn-h.highestPacketNumber-1)...)''',
        '''if len(h.packets)>0 && pn>h.highestPacketNumber+1 {
        h.packets=append(h.packets,make([]*packet,pn-h.highestPacketNumber-1)...)''')
replace(sent,'''h.bytesSent += size
	h.connStats.BytesSent.Add(uint64(size))
	h.connStats.PacketsSent.Add(1)

	h.injectedCongestionMutex.RLock()
	h.largestSentPacketNumber = pn
	cc := h.injectedCongestion
	h.injectedCongestionMutex.RUnlock()''','''h.injectedCongestionMutex.RLock()
    h.largestSentPacketNumber = pn
    cc := h.injectedCongestion
    h.injectedCongestionMutex.RUnlock()

    if !h.nq.at.IsZero() && (cc!=nil || t!=h.nq.at || encLevel!=protocol.Encryption1RTT || isPathProbePacket || isPathMTUProbePacket) {
        h.NQEndBurst()
    }
    h.bytesSent+=size
    if !h.nq.at.IsZero() {
        h.nq.bytes+=uint64(size)
        h.nq.packets++
    } else {
        h.connStats.BytesSent.Add(uint64(size))
        h.connStats.PacketsSent.Add(1)
    }''')
replace(sent,'''if h.qlogger != nil {
		h.qlogMetricsUpdated()
	}
	h.setLossDetectionTimer(t)''','''if !h.nq.at.IsZero() {
        h.nq.armLoss=true
        return
    }
    if h.qlogger != nil {
        h.qlogMetricsUpdated()
    }
    h.setLossDetectionTimer(t)''')

# Only a pure DATAGRAM vector can use scratch. Control and stream callbacks
# may outlive the packer. A second DATAGRAM grows the vector normally.
packer=q/'packet_packer.go'
# Share the standard per-packet Seal and header protection sequence between
# in-place packets and separate, immutable DATAGRAM plaintext.
replace(packer,'_ = sealer.Seal(raw[payloadOffset:payloadOffset], raw[payloadOffset:], pn, raw[:payloadOffset])',
        '''return p.encryptPacketFrom(raw,raw[payloadOffset:],sealer,pn,payloadOffset,pnLen)
}
func (p *packetPacker) encryptPacketFrom(raw, plain []byte, sealer sealer, pn protocol.PacketNumber, payloadOffset, pnLen protocol.ByteCount) []byte {
    _ = sealer.Seal(raw[payloadOffset:payloadOffset], plain, pn, raw[:payloadOffset])''')
replace(packer,'type packetPacker struct {','type packetPacker struct {\n\tr1Single [1]ackhandler.Frame')
replace(packer,'pl.frames = append(pl.frames, ackhandler.Frame{Frame: f})',
        '''if !hasData && len(pl.frames)==0 && p.datagramQueue.r1TX.packing {
                    pl.frames=p.r1Single[:0]
                }
                pl.frames = append(pl.frames, ackhandler.Frame{Frame: f})''')
# DATAGRAMs always form the suffix and never have a retransmission handler.
replace(packer,'for i := range pl.frames {','for i := range pl.frames[:len(pl.frames)-pl.numDatagramFrames] {')
replace(packer,'\t\tcase *wire.DatagramFrame:\n\t\t\t// DATAGRAM frames are never retransmitted.\n','')
# Account for the final length field once, keeping the peer and MTU checks.
replace(packer,'var lastDatagram *wire.DatagramFrame',
        'var lastDatagram *wire.DatagramFrame\n\tvar lastSize protocol.ByteCount')
replace(packer,'lastDatagram = f\n','lastDatagram = f\n\t\t\t\tlastSize = size\n')
replace(packer,'''if lastDatagram != nil && len(pl.streamFrames) == 0 {
		pl.length -= lastDatagram.Length(v)
		lastDatagram.DataLenPresent = false
		pl.length += lastDatagram.Length(v)
	}''','''if lastDatagram!=nil && lastDatagram.DataLenPresent && len(pl.streamFrames)==0 {
        lastDatagram.DataLenPresent=false
        pl.length+=lastDatagram.Length(v)-lastSize
    }''')

# One bounded ring for scalar and vector writers. Keep qlog loss events
# and scalar readers, including multiple readers sleeping on the same inbox.
dq=q/'datagram_queue.go'
for dep in ('internal/utils/ringbuffer','internal/wire'):
    replace(dq,'\t"github.com/sagernet/quic-go/'+dep+'"\n','')
replace(dq,'sendQueue ringbuffer.RingBuffer[*wire.DatagramFrame]','r1TX r1SendWindow\n\tr1RX r1ReceiveWindow')
s=dq.read_text()
a=s.index('// Add queues a new DATAGRAM')
b=s.index('func (h *datagramQueue) CloseWithError(',a)
log=s[s.index('if h.logger.Debug()',a):s.index('\n\t}\n}',s.index('if !queued {',a))]
log=log.replace('len(f.Data)','len(data)').replace('if h.logger.Debug()', 'if h.logger!=nil && h.logger.Debug()')
save(dq,s[:a]+'func (h *datagramQueue) r1LogDrop(data []byte) {\n'+log+'\n}\n\n'+s[b:])
replace(dq,'\t"context"\n','')


# Attach the retained view to the managed Buffer lifetime. Use a disposable
# copy of the exact sing dependency, never edit the shared module cache.
sing=module('sing',['36ef201ba833'])
buffer=sing/'common/buf/buffer.go'
replace(buffer,'type Buffer struct {','''type Buffer struct {
    r1Owner interface{ R1Release() }''')
replace(buffer,'common.Must(Put(b.data))','''if b.r1Owner!=nil {
        owner:=b.r1Owner
        *b=Buffer{}
        owner.R1Release()
        return
    }
    common.Must(Put(b.data))''')
save(buffer,buffer.read_text()+'''
// R1Bind attaches one already-retained receive reference to an As view.
func (b *Buffer) R1Bind(owner interface{ R1Release() }) {
    if b.managed || owner==nil {panic("invalid borrowed packet buffer")}
    b.r1Owner=owner
    b.managed=true
}
''')


def receive_loop(directory, client, hy):
    # Leave the authentication gate and all stream handlers in place.
    path = directory/('client_packet.go' if client else 'service_packet.go')
    s = path.read_text()
    owner, ctx = ('conn', 'c.ctx') if client else ('s', 's.ctx')
    lookup = owner+'.r1Session'
    if not client and not hy:
        lookup = 'func(m *udpMessage) *udpPacketConn { return s.r1Session(m, false) }'
    start = s.index('\tfor {\n\t\tmessage, err := '+owner+'.quicConn.ReceiveDatagram('+ctx+')')
    end = s.index('\n}', s.index(' handleMessage(', start))
    s = s[:start]+f'''    if err := r1Receive({ctx}, {owner}.quicConn, {lookup}); err != nil {{
        {owner}.closeWithError(E.Cause(err,"UDP"))
    }}'''+s[end:]
    if client:
        start = s.index('func (c *clientQUICConnection) handleUDPMessage(')
        s = s[:start]+'''func (c *clientQUICConnection) r1Session(m *udpMessage) *udpPacketConn {
            c.access.RLock()
            conn := c.udpConnMap[m.sessionID]
            c.access.RUnlock()
            if conn != nil && conn.ctx.Err() != nil { return nil }
            return conn
        }
'''
    save(path,s)
    if not client:
        args = 'message *udpMessage' + ('' if hy else ', udpStream bool')
        replace(path,' handleUDPMessage('+args+') {',' r1Session('+args+') *udpPacketConn {')
        replace(path,'udpConn.inputPacket(message)','return udpConn')
    if not hy:
        if client:
            replace(path,'conn.handleUDPMessage(message)','conn.r1Session(message).inputStream(message)')
        else:
            replace(directory/'service.go','s.handleUDPMessage(message, true)',
                    's.r1Session(message, true).inputStream(message)')


def session_template(directory, template, output, **fields):
    s = (src/(template+'.go.in')).read_text().replace('@PACKAGE@',directory.name)
    for key,value in fields.items():
        s = s.replace('@'+key+'@',value)
    save(directory/output,s)


for proto in ('tuic','hysteria2'):
    directory = sq/proto
    hy = proto=='hysteria2'
    owned(directory,proto,'udpPacketConn')
    # Publish a fully initialized session before the batch reader can see it.
    replace(directory/'client.go',
            'conn.udpConnMap[sessionID] = clientPacketConn\n\tconn.access.Unlock()\n\tclientPacketConn.sessionID = sessionID',
            'clientPacketConn.sessionID = sessionID\n\tconn.udpConnMap[sessionID] = clientPacketConn\n\tconn.access.Unlock()')
    receive_loop(directory,True,hy)
    receive_loop(directory,False,hy)

    # Replace the old per-packet queue, scalar packers, split/retry helpers
    # and cached 1197-byte ceiling. Keep lifecycle, reassembly and TUIC streams.
    packet = directory/'packet.go'
    s = packet.read_text()
    a = s.index('func (m *udpMessage) pack()')
    s = s[:a]+s[s.index('type udpPacketConn struct' if hy else 'var (',a):]
    a = s.index('func (c *udpPacketConn) ReadPacket(')
    s = s[:a]+s[s.index('func (c *udpPacketConn) Close()',a):]
    s = s[:s.index('func decodeUDPMessage(')]+(src/(proto+'.go.in')).read_text()
    save(packet,s)
    for name in ['errors','math']+(['github.com/sagernet/sing/common'] if hy else []):
        replace(packet,'\t"'+name+'"\n','')
    if hy:
        replace(packet,'destination   string','destination M.Socksaddr')
        replace(directory/'service_packet.go','M.ParseSocksaddr(message.destination).Unwrap()','message.destination')
    replace(packet,'data            chan *udpMessage','rx r1Inbox')
    replace(packet,'data:         make(chan *udpMessage, 64),','rx: r1Inbox{ready:make(chan struct{},1)},')
    replace(packet,'udpMTU          int','lastHeader atomic.Pointer[r1Header]')
    replace(packet,'\t\tudpMTU:       1200 - 3,\n','')
    replace(packet,'c.cancel(err)','c.cancel(err)\n\tc.rx.discard()')
    session_template(directory,'session','r1_session.go',
        STATS='HY2' if hy else 'TUIC',
        IMPORT='"github.com/sagernet/sing-quic/hysteria2/internal/protocol"' if hy else '',
        MAX='protocol.MaxUDPSize' if hy else '0xffff',
        FIELDS='frame[6], frame[7] = byte(part), byte(count)' if hy else
               'frame[6], frame[7] = byte(count), byte(part)\n\tbinary.BigEndian.PutUint16(frame[8:10],uint16(len(payload)))',
        STREAM='' if hy else 'if c.udpStream { return c.writeStreamBatch(data, dst) }')
    session_template(directory,'receive','packet_wait.go')
    if Path('protocol/zeptun/r1udp_test.go').exists():
        session_template(directory,'session_test','r1_session_test.go',
            FLAGS='' if hy else 'false,false,',
            ID='uint32' if hy else 'uint16', OFFSET='0' if hy else '2', HY2='true' if hy else 'false')

save(sq/'hysteria2/r1_codec.go','''package hysteria2
// Gecko maps short headers through Salamander. The long-header fragment
// path is explicitly excluded in writeR1Group.
func (*SalamanderCodec) R1InPlaceDecode() {}
func (*SalamanderCodec) R1ShortOverhead() int {return salamanderSaltLen}
func (*GeckoCodec) R1ShortOverhead() int {return salamanderSaltLen}
''')

pkg=Path('common/r1packet')
for name in ['stream','cipher']:
    save(pkg/(name+'.go'),(src/(name+'.go')).read_text())
    owned(pkg,'r1packet',name+'Packets')

route=Path('route/conn.go')
path_import(route)
replace(route,'if metadata.UDPConnect {','''if _,ok:=r1UnderCache(conn).(interface{R1Decision()(adapter.Rule,bool)});(ok || metadata.InboundType==C.TypeTun) && !metadata.UDPConnect {
        ctx=r1packet.WithRelay(ctx)
    }
    if metadata.UDPConnect {''')
save(route,route.read_text()+'''
func (c *trackedConn) R1NativeUDP() *net.UDPConn {
    if inner,ok:=c.Conn.(r1packet.Native);ok {return inner.R1NativeUDP()}
    return nil
}
''')
save('common/dialer/r1_socket.go','''package dialer
import "net"
func (c *udpConn) R1NativeUDP() *net.UDPConn {
    conn, _ := c.Conn.(*net.UDPConn)
    return conn
}
''')

ss='protocol/shadowsocks/outbound.go'
path_import(ss)
replace(ss,'return h.method.DialPacketConn(outConn), nil','''if r1packet.Enabled(ctx) {
        return r1packet.Cipher(outConn, func(c net.Conn) N.NetPacketConn {return h.method.DialPacketConn(c)}),nil
    }
    return h.method.DialPacketConn(outConn),nil''')

trojan='protocol/trojan/outbound.go'
path_import(trojan)
replace(trojan,'return bufio.NewBindPacketConn(trojan.NewClientPacketConn(conn, h.key), destination), nil',
        '''if r1packet.Enabled(ctx) {
            return r1packet.Bound(conn,destination,func(c net.Conn)net.PacketConn{return trojan.NewClientPacketConn(c,h.key)}),nil
        }
        return bufio.NewBindPacketConn(trojan.NewClientPacketConn(conn, h.key), destination), nil''')

vless=Path('protocol/vless/outbound.go')
path_import(vless)
replace(vless,'type Outbound struct {','type Outbound struct {\n\tr1Plain bool')
replace(vless,'outbound := &Outbound{','outbound := &Outbound{\n\t\tr1Plain: options.Flow=="",')
s=vless.read_text()
index=s.index('\n\tif h.xudp {',s.index('func (h *vlessDialer) ListenPacket('))
save(vless,s[:index]+'''
    if h.r1Plain && r1packet.Enabled(ctx) {
        return r1packet.Stream(conn,func(inner net.Conn)(net.PacketConn,error){
            return h.r1Open(inner,destination)
        })
    }
    return h.r1Open(conn,destination)
}
func (h *vlessDialer) r1Open(conn net.Conn, destination M.Socksaddr)(net.PacketConn,error){'''+s[index:])

report=Path('protocol/zeptun/exchange.go')
path_import(report)
replace(report,'import (','import (\n\t"github.com/sagernet/quic-go"\n\t"github.com/sagernet/sing-quic/r1stats"')
replace(report,'func (x *exchange) report() {','''func (x *exchange) report() {
    gso,gro:=quic.R1Offloads()
    fmt.Fprintln(os.Stderr,r1stats.Summary(quic.R1QueueDrops()))
    fmt.Fprintln(os.Stderr,"R1_QUIC engine="+quic.NQEngineName)
    mmsgs,mmsgPackets:=quic.R1BatchWrites()
    fmt.Fprintf(os.Stderr,"R1_TRANSPORT process_quic_gso=%d process_quic_gro=%d process_ss_gso=%d process_ss_gro=%d process_quic_mmsg_groups=%d process_quic_mmsg_packets=%d\\n",gso,gro,r1packet.CipherGSO.Load(),r1packet.CipherGRO.Load(),mmsgs,mmsgPackets)''')
if Path('protocol/zeptun/mobile.go').exists():
    replace(report, 'gso,gro:=quic.R1Offloads()', '''gso,gro:=quic.R1Offloads()
    if z:=active.Load();z!=nil {
        z.logger.Info("QUIC engine: ",quic.NQEngineName)
        z.logger.Info(r1stats.Summary(quic.R1QueueDrops()))
        z.logger.Info("R1 UDP relay batches sent/received: ",x.protocolWrites.Load(),"/",x.protocolReads.Load(),
            ", datagrams: ",x.protocolSent.Load(),"/",x.protocolReceived.Load(),
            ", process QUIC GSO/GRO groups: ",gso,"/",gro,
            ", process SS GSO/GRO groups: ",r1packet.CipherGSO.Load(),"/",r1packet.CipherGRO.Load())
    }''')
if Path('protocol/zeptun/r1udp_test.go').exists():
    for source,dest in [('codec_test.go',q),('cipher_test.go',pkg),('queue_test.go',q),('nq_producer_test.go',q),('sent_test.go',ack),('nq_send_test.go',ack),('nq_pacing_test.go',cc),('packer_test.go',q),('ingress_test.go',q),('nq_socket_test.go',q),('delivery_test.go',q),('borrow_test.go',q),('gro_test.go',udp),('txbatch_linux_test.go',udp),('direct_linux_test.go',udp)]:
        save(dest/('r1_'+source),(src/source).read_text())
sp.run(['gofmt','-w',*sorted(edits),'protocol/zeptun/r1udp.go','protocol/zeptun/batch.go'],check=True)
