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


q = module('quic-go',['65dfae751cb1'])
sq = module('sing-quic',['8f876198ea59','2c66a5f5ee95'])
udp = q/'internal/udp'
save(q/'r1_queue.go',(src/'queue.go').read_text())
save(q/'r1_codec.go',(src/'codec.go').read_text())
save(udp/'r1_gro.go',(src/'gro.go').read_text())
save(udp/'r1_txbatch_linux.go',(src/'txbatch_linux.go').read_text())

# Only the socket reader created by quic-go itself is eligible for GRO.
oob = udp/'conn_oob.go'
replace(oob,'type oobConn struct {','type oobConn struct {\n\tr1 *groInput\n\tr1BatchDisabled atomic.Bool')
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
        'func (c *oobConn) r1ReadOne() (Packet, error) {\n\tstride:=0')
replace(oob,'msg.Buffers[0][:msg.N]', 'msg.Buffers[0][:min(msg.N,len(msg.Buffers[0]))]')
replace(oob,'if hdr.Level == unix.IPPROTO_IP {','''if hdr.Level==unix.IPPROTO_UDP && hdr.Type==unix.UDP_GRO {
            if len(body)!=4 || stride!=0 {p.Buffer.Release(); return Packet{},errSkipR1}
            stride=int(binary.NativeEndian.Uint32(body))
            if stride<=0 {p.Buffer.Release();return Packet{},errSkipR1}
        }
        if hdr.Level == unix.IPPROTO_IP {''')
replace(oob,'return p, nil','if c.r1!=nil {return c.r1Split(p,msg,stride)}\n\treturn p,nil')
replace(oob,'if c.onWrite != nil && n > 0 {',
        'if err==nil && n==len(b) && segmentSize>0 && c.segmentWriter==nil {R1GSOGroups.Add(1)}\n\tif c.onWrite != nil && n > 0 {')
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
text=sendq.read_text()
start=text.index('if err := h.conn.Write(e.buf.Data, e.gsoSize, e.ecn);')
end=text.index('e.buf.Release()',start)
save(sendq,text[:start]+'''if err:=h.writeR1Ready(e);err!=nil {return err}'''+
    text[end+len('e.buf.Release()'):]+'\nfunc (h *sendQueue) writeR1One(e queueEntry) error {\n'+
    text[start:end]+'return nil\n}\n')
replace(udp/'conn_linux.go','return serr.Err == unix.EIO || serr.Err == unix.EINVAL',
        '''return serr.Err == unix.EIO || serr.Err == unix.EINVAL ||
            serr.Err==unix.EOPNOTSUPP || serr.Err==unix.ENOPROTOOPT || serr.Err==unix.EPERM || serr.Err==unix.ENOSYS''')
replace(q/'packet_codec.go','capabilities.GSO = false','_, fixed := c.codec.(shortCodec)\n\t\tcapabilities.GSO = capabilities.GSO && fixed')
replace(q/'packet_codec.go','err := c.codec.Encode(b, func(datagram []byte) error {',
        '''if gsoSize>0 && len(b)>int(gsoSize) {return c.writeR1Group(b,addr,packetInfoOOB,gsoSize,ecn)}
        err := c.codec.Encode(b, func(datagram []byte) error {''')

save(sq/'r1stats/stats.go',(src/'receive_stats.go').read_text())
replace(q/'datagram_queue.go','if !queued {','if !queued {\n\t\tr1QueueDrops.Add(1)')
# The pinned wire parser already allocates and copies each DATAGRAM payload.
# The connection logs metadata before handoff; qlog retains only its length.
# Transfer that owned slice to the receive queue instead of copying it again.
replace(q/'datagram_queue.go',
        '// HandleDatagramFrame handles a received DATAGRAM frame.\nfunc (h *datagramQueue) HandleDatagramFrame(f *wire.DatagramFrame) {\n\tdata := make([]byte, len(f.Data))\n\tcopy(data, f.Data)',
        '''// HandleDatagramFrame takes ownership of the independently allocated payload
// from ParseDatagramFrame. The caller must not modify the bytes after handoff.
func (h *datagramQueue) HandleDatagramFrame(f *wire.DatagramFrame) {
    data := f.Data''')



def receive_loop(path, client):
    # Keep TUIC's authentication gate, heartbeat handling, per-session
    # lookup and both protocols' reassembly. Only replace the receive loop.
    text = path.read_text()
    owner, ctx, handler = ('conn','c.ctx','c.handleMessage(conn, message)') if client else ('s','s.ctx','s.handleMessage(message)')
    start = text.index('\tfor {\n\t\tmessage, err := '+owner+'.quicConn.ReceiveDatagram('+ctx+')')
    end = text.index('\n}', start)
    if handler not in text[start:end] or text.count('ReceiveDatagram(')!=1:
        raise ValueError(f'Unexpected DATAGRAM loop in {path}')
    save(path,text[:start]+f'''
    var messages [][]byte
    var err error
    for {{
        messages, err = {owner}.quicConn.R1ReceiveDatagrams({ctx},messages)
        if err != nil {{
            {owner}.closeWithError(E.Cause(err,"receive message"))
            return
        }}
        r1Datagrams.Received(len(messages))
        for _,message := range messages {{
            if err := {handler}; err != nil {{
                {owner}.closeWithError(E.Cause(err,"handle message"))
                return
            }}
        }}
    }}'''+text[end:])


for proto in ('tuic','hysteria2'):
    directory = sq/proto
    hy = proto=='hysteria2'
    owned(directory,proto,'udpPacketConn')
    # Share the existing wire serializer with the batch path.
    packet=directory/'packet.go'
    receive_loop(directory/'client_packet.go',True)
    receive_loop(directory/'service_packet.go',False)
    for name in ('message','newMessage'):
        tail = 'default:\n' + ('\t'* (3 if name=='message' else 4)) + name+'.releaseMessage()'
        replace(packet,tail,tail.replace('default:','default:\n r1Datagrams.SessionDrops.Add(1)'))
    replace(packet,'buffer := buf.NewSize(m.headerSize() + m.data.Len())',
        '''buffer := buf.NewSize(m.headerSize() + m.data.Len())
        m.r1PackInto(buffer)
        return buffer
        }
        func (m *udpMessage) r1PackInto(buffer *buf.Buffer) {''')
    replace(packet,'\treturn buffer\n}\n\nfunc (m *udpMessage) headerSize()', '}\n\nfunc (m *udpMessage) headerSize()')
    s=(src/'session.go.in').read_text()
    for key,value in {
        'PACKAGE':proto,
        'STATS':'HY2' if hy else 'TUIC',
        'IMPORT':'"github.com/sagernet/sing-quic/hysteria2/internal/protocol"' if hy else '',
        'TARGET':'dst.String()' if hy else 'dst',
        'MAX':'protocol.MaxUDPSize' if hy else '0xffff',
        'CACHE':'var last string; var parsed M.Socksaddr' if hy else '',
        'FROM':'''if len(buffers)==1 || last!=pkt.destination {
                last=pkt.destination
                parsed=M.ParseSocksaddr(last).Unwrap()
            }
            from:=parsed''' if hy else 'from:=pkt.destination',
        'STREAM':'' if hy else '''if c.udpStream {
            for _,b:=range data {
                if _,err:=c.WriteTo(b,dst);err!=nil{return err}
            }
            return nil
        }'''
    }.items():
        s=s.replace('@'+key+'@',value)
    save(directory/'r1_session.go',s)
    if Path('protocol/zeptun/r1udp_test.go').exists():
        test=(src/'session_test.go.in').read_text()
        test=test.replace('@FLAGS@','' if hy else 'false,false,').replace('@ADDR@','dst.String()' if hy else 'dst')
        save(directory/'r1_session_test.go',test.replace('@PACKAGE@',proto).replace('@OFFSET@','0' if hy else '2'))

save(sq/'hysteria2/r1_codec.go','''package hysteria2
// Gecko maps short headers through Salamander. The long-header fragment
// path is explicitly excluded in writeR1Group.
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
    mmsgs,mmsgPackets:=quic.R1BatchWrites()
    fmt.Fprintf(os.Stderr,"R1_TRANSPORT process_quic_gso=%d process_quic_gro=%d process_ss_gso=%d process_ss_gro=%d process_quic_mmsg_groups=%d process_quic_mmsg_packets=%d\\n",gso,gro,r1packet.CipherGSO.Load(),r1packet.CipherGRO.Load(),mmsgs,mmsgPackets)''')
if Path('protocol/zeptun/mobile.go').exists():
    replace(report, 'gso,gro:=quic.R1Offloads()', '''gso,gro:=quic.R1Offloads()
    if z:=active.Load();z!=nil {
        z.logger.Info(r1stats.Summary(quic.R1QueueDrops()))
        z.logger.Info("R1 UDP relay batches sent/received: ",x.protocolWrites.Load(),"/",x.protocolReads.Load(),
            ", datagrams: ",x.protocolSent.Load(),"/",x.protocolReceived.Load(),
            ", process QUIC GSO/GRO groups: ",gso,"/",gro,
            ", process SS GSO/GRO groups: ",r1packet.CipherGSO.Load(),"/",r1packet.CipherGRO.Load())
    }''')
if Path('protocol/zeptun/r1udp_test.go').exists():
    for source,dest in [('codec_test.go',q),('cipher_test.go',pkg),('queue_test.go',q),('gro_test.go',udp),('txbatch_linux_test.go',udp)]:
        save(dest/('r1_'+source),(src/source).read_text())
sp.run(['gofmt','-w',*sorted(edits),'protocol/zeptun/r1udp.go','protocol/zeptun/batch.go'],check=True)
