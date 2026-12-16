"""Reuse TUIC's existing asynchronous owned ring for HY2, without a new queue."""
from pathlib import Path
import re, subprocess as sp, sys
panel=Path.cwd();root=Path(sys.argv[1]).resolve();core=root/'sing-box';bridge=root/'modules/mirzaquic-purego/tuicbridge'
changed=set()
def put(p,s):p.write_text(s);changed.add(p)
def sub(s,a,b,n=1):
 assert s.count(a)==n,(a,s.count(a),n)
 return s.replace(a,b)
def regex(s,a,b,n=1):
 s,k=re.subn(a,b,s,flags=re.M)
 assert k==n,(a,k,n)
 return s
def fn(s,anchor,body):
 assert s.count(anchor)==1,anchor
 a=s.index(anchor);b=s.index('\n}',a)+2
 return s[:a]+body.strip()+s[b:]
for src,dst in (('shared-datagram-codec.go.src','shared_datagram_codec_linux.go'),('shared-datagram-codec-test.go.src','shared_datagram_codec_test.go')):
 p=bridge/dst;assert not p.exists(),p;put(p,(panel/'ci'/src).read_text())
# The existing ring keeps exactly the same ownership and admission logic.
# Expand only the inline metadata descriptor and reusable header scratch.
p=bridge/'owned_linux.go';s=p.read_text()
s=regex(s,r'\[tuicwire\.MaxAddress\]byte','[MaxDatagramAddress]byte')
put(p,s)
p=bridge/'batch_linux.go';s=p.read_text()
s=regex(s,r'\[tuicwire\.MaxPacketHeader\]byte','[maxDatagramHeader]byte')
s=sub(s,'tuicwire.FragmentPlan(len(pkt.Payload), limit, len(pkt.Address), 1)','packetFragmentPlan(pkt, limit)')
s=regex(s,r'address := pkt\.Address\n\s*if c\.fragment != 0 \{\n\s*address = \[\]byte\{0xff\}\n\s*\}','address := packetFragmentAddress(pkt.Address,c.fragment)')
s=regex(s,r'tuicwire\.FixedPacketHeader\s*\+\s*len\(address\)\s*\+\s*end\s*-\s*off','packetHeaderLen(address)+end-off',2)
s=sub(s,'tuicwire.Header(b.headers[n][:0], pkt.Association, pkt.Sequence, c.total, c.fragment, address, end-off)','packetHeader(b.headers[n][:0],pkt,c.total,c.fragment,address,end-off)')
# All TUIC-specific operations now live in the codec, not the queue.
if 'tuicwire.' not in s:s=regex(s,r'^\s*"mirzaquic/purego/tuicwire"\n','')
put(p,s)
# HY2 uses the SAME writer and real admission hint, not a local grant snapshot.
p=core/'common/mirzaquic/native_peer_linux.go';s=p.read_text()
s=regex(s,r'^[ \t]*receiveActive[ \t]+atomic\.Bool\n','')
s=regex(s,r'^[ \t]*datagramReadGrant[ \t]+atomic\.Int64\n','')
s=regex(s,r'\n[ \t]*if p\.receiveActive\.Load\(\) && q\.MaxDatagramSize\(\) > 0 \{\n[^\n]*\n[^\n]*\n[ \t]*\}','')
s=regex(s,r'^[ \t]*p\.receiveActive\.Store\(true\)\n','')
s=fn(s,'func (p *NativePeer) MQReadGrant(','''func(p *NativePeer) ReadDatagramGrant(ctx context.Context,maximum,storage int)(int,error){return p.writer.IngressLimitSized(ctx,maximum,storage)}''')
s+='''
func(p *NativePeer) SubmitDatagramPackets(ctx context.Context,packets []mq.OwnedPacket,direct bool)(int,error){
 if e:=p.Context.Err();e!=nil{return 0,e}
 if direct{return p.writer.TrySubmitOwned(ctx,packets)}
 return p.writer.SubmitOwned(ctx,packets)
}
'''
put(p,s)
# Protocol wrapper encodes only metadata, transfers ownership of accepted
# packets, releases rejected suffixes exactly once and never waits on the
# transport owner in the direct TUN path.
p=core/'common/hysteria2wire/packet.go';s=p.read_text()
s=sub(s,'import (\n','import (\n mq "mirzaquic/purego/tuicbridge"\n "io"\n') if '"io"' not in s else sub(s,'import (\n','import (\n mq "mirzaquic/purego/tuicbridge"\n')
s=fn(s,'func (c *udpPacketConn) WritePacket(','''func(c *udpPacketConn) WritePacket(buffer *buf.Buffer,destination M.Socksaddr)error{
 one:=[1]*buf.Buffer{buffer};dst:=[1]M.Socksaddr{destination}
 return c.submitNativePackets(one[:],dst[:],false,true)
}''')
s=fn(s,'func (c *udpPacketConn) WriteTo(','''func(c *udpPacketConn) WriteTo(p []byte,addr net.Addr)(int,error){
 if c.ctx.Err()!=nil{return 0,net.ErrClosed}
 if len(p)>protocol.MaxUDPSize{return 0,syscall.EMSGSIZE}
 b:=buf.NewSize(len(p));_,_=b.Write(p)
 if e:=c.WritePacket(b,M.SocksaddrFromNet(addr));e!=nil{return 0,e}
 return len(p),nil
}''')
a=s.index('func (c *udpPacketConn) appendNativeParts(')
b=s.index('func (c *udpPacketConn) CreatePacketBatchWriter(',a)
s=s[:a]+s[b:]
s=fn(s,'func (c *udpPacketConn) MQReadGrant(','''func(c *udpPacketConn) MQReadGrant(maximum int)(int,error){
 if c.ctx.Err()!=nil{return 0,net.ErrClosed}
 if owner,ok:=c.quicConn.(interface{ReadDatagramGrant(context.Context,int,int)(int,error)});ok{return owner.ReadDatagramGrant(c.ctx,maximum,0)}
 return 0,E.New("missing native datagram admission")
}''')
s=fn(s,'func (c *udpPacketConn) WritePacketBatch(','''func(c *udpPacketConn) WritePacketBatch(buffers []*buf.Buffer,destinations []M.Socksaddr)error{
 return c.submitNativePackets(buffers,destinations,false,false)
}''')
s+='''
func(c *udpPacketConn) MQReadGrantSized(maximum,storage int)(int,error){
 if c.ctx.Err()!=nil{return 0,net.ErrClosed}
 if owner,ok:=c.quicConn.(interface{ReadDatagramGrant(context.Context,int,int)(int,error)});ok{return owner.ReadDatagramGrant(c.ctx,maximum,storage)}
 return c.MQReadGrant(maximum)
}
func(c *udpPacketConn) MQDirectReadyEnabled()bool{
 _,ok:=c.quicConn.(interface{SubmitDatagramPackets(context.Context,[]mq.OwnedPacket,bool)(int,error)})
 return ok
}
func(c *udpPacketConn) MQWritePacketBatchReady(buffers []*buf.Buffer,destinations []M.Socksaddr)error{
 return c.submitNativePackets(buffers,destinations,true,false)
}
// Descriptor scratch only; the native writer is the sole async owner.
var hy2OwnedScratch=sync.Pool{New:func()any{return new([]mq.OwnedPacket)}}
func(c *udpPacketConn) submitNativePackets(buffers []*buf.Buffer,destinations []M.Socksaddr,direct,strict bool)error{
 defer func(){for _,b:=range buffers{if b!=nil{b.Release()}}}()
 if c.ctx.Err()!=nil{return net.ErrClosed}
 if len(buffers)!=len(destinations){return E.New("packet batch mismatch")}
 owner,ok:=c.quicConn.(interface{SubmitDatagramPackets(context.Context,[]mq.OwnedPacket,bool)(int,error)})
 if !ok{return E.New("missing shared Mirza datagram writer")}
 scratch:=hy2OwnedScratch.Get().(*[]mq.OwnedPacket)
 if cap(*scratch)<len(buffers){*scratch=make([]mq.OwnedPacket,0,len(buffers))}
 packets:=(*scratch)[:0]
 defer func(){for i:=range packets{if packets[i].Payload!=nil{packets[i].Payload.Release()}};clear(packets);*scratch=packets[:0];hy2OwnedScratch.Put(scratch)}()
 for i,b:=range buffers{
  dst:=destinations[i]
  if b==nil{if strict{return E.New("nil UDP packet")};c.invalidTX.Add(1);continue}
  if b.Len()>protocol.MaxUDPSize{if strict{return syscall.EMSGSIZE};c.invalidTX.Add(1);continue}
  if !dst.IsValid()||(!dst.IsIP()&&len(dst.Fqdn)>255){if strict{return E.New("invalid UDP address")};c.invalidTX.Add(1);continue}
  var packet mq.OwnedPacket
  n,e:=mq.EncodeHysteria2Address(packet.Address[:],c.sessionID,dst.String())
  if e!=nil{if strict{return e};c.invalidTX.Add(1);continue}
  packet.AddressLen=n
  packet.Sequence=uint16(c.packetId.Add(1)%math.MaxUint16)
  packet.Payload=b
  packets=append(packets,packet)
  buffers[i]=nil // transfer to scratch; the admitted prefix transfers again
 }
 if len(packets)==0{return nil}
 n,e:=owner.SubmitDatagramPackets(c.ctx,packets,direct)
 if n<0||n>len(packets){panic("invalid shared datagram admission count")}
 for i:=0;i<n;i++{packets[i].Payload=nil}
 if e!=nil{return e}
 if !direct&&n!=len(packets){return io.ErrShortWrite}
 return nil
}
'''
assert 'writeNativeParts' not in s and 'appendNativeParts' not in s and 'SendDatagramParts' not in s
put(p,s)
# Update the real HY2 batch-isolation test for ownership transfer.
p=core/'common/hysteria2wire/audit_batch_test.go';s=p.read_text()
s=sub(s,'import (\n','import (\n mq "mirzaquic/purego/tuicbridge"\n')
s=fn(s,'func (s *auditBatchSender) SendDatagramParts(','''func(s *auditBatchSender) SubmitDatagramPackets(_ context.Context,packets []mq.OwnedPacket,_ bool)(int,error){
 for _,p:=range packets{s.received=append(s.received,string(p.Payload.Bytes()));p.Payload.Release()}
 return len(packets),nil
}''')
put(p,s)
sp.check_call(['gofmt','-w',*map(str,sorted(changed))])
print('MIRZA_HY2_TX=SHARED_OWNED_RING',flush=True)
print('MIRZA_HY2_TX_GRANT=EXISTING_WRITER_LEDGER',flush=True)
