from pathlib import Path
import re
import sys
import subprocess as sp

panel=Path.cwd()
root=Path(sys.argv[1]).resolve()

core=root/"sing-box"
mod=root/"modules/mirzaquic-purego"
hy=core/"common/hysteria2wire"
peer=core/"common/mirzaquic/native_peer_linux.go"

changed=[]

def put(p,s):
    p.write_text(s)
    changed.append(p)

def replace(s,a,b,n=1):
    assert s.count(a)==n,(a,s.count(a),n)
    return s.replace(a,b)

def regex(s,a,b,n=1):
    s,k=re.subn(a,b,s,flags=re.M)
    assert k==n,(a,k,n)
    return s

def imp(s,path):
    if '"'+path+'"' not in s:
        s=replace(s,"import (\n",'import (\n "'+path+'"\n')
    return s

def function(s,anchor,body):
    assert s.count(anchor)==1,anchor
    a=s.index(anchor)
    m=re.search(r"^(?:func|type) ",s[a+len(anchor):],re.M)
    b=a+len(anchor)+m.start() if m else len(s)
    return s[:a]+body.rstrip()+"\n\n"+s[b:]

for src,dst in (
    ("mirza-datagram-inbox.go.src","datagram_inbox_linux.go"),
    ("mirza-datagram-inbox-test.go.src","datagram_inbox_test.go"),
):
    p=mod/"transport"/dst
    assert not p.exists(),p
    put(p,(panel/"ci"/src).read_text())

# One RX budget per NativePeer, shared across all Hysteria2 associations.
# TX read hints come from the actual native owner's grant snapshot.

s=peer.read_text()

s=replace(
    s,
    "type NativePeer struct {",
    """type NativePeer struct {
 receiveBudget *transport.DatagramReceiveBudget
 receiveActive atomic.Bool
 datagramReadGrant atomic.Int64
"""
)

s=replace(
    s,
    "&NativePeer{",
    "&NativePeer{receiveBudget:transport.NewDatagramReceiveBudget(),",
)

s=replace(
    s,
    "p.maxDatagram.Store(int64(q.MaxDatagramSize()))",
    """p.maxDatagram.Store(int64(q.MaxDatagramSize()))
 if p.receiveActive.Load() && q.MaxDatagramSize()>0 {
  g:=q.DatagramAdmission()
  p.datagramReadGrant.Store(int64(max(1,g.PrefetchBytes/max(1,g.MTU))))
 }"""
)

s+="""
func(p *NativePeer) DatagramReceiveBudget()*transport.DatagramReceiveBudget{
 p.receiveActive.Store(true)
 return p.receiveBudget
}

func(p *NativePeer) MQReadGrant(maximum int)(int,error){
 if e:=p.Context.Err();e!=nil{return 0,e}
 return min(maximum,max(1,int(p.datagramReadGrant.Load()))),nil
}
"""

put(peer,s)

p=hy/"packet.go"
s=p.read_text()

s=imp(s,"fmt")
s=imp(s,"mirzaquic/purego/transport")

s=regex(
    s,
    r"^[ \t]*data[ \t]+chan \*udpMessage[ \t]*$",
    """ inbox *transport.DatagramInbox[*udpMessage]
 invalidTX atomic.Uint64
 readBatchMessages []*udpMessage
 readBatchBuffers []*buf.Buffer
 readBatchDestinations []M.Socksaddr"""
)

s=replace(
    s,
    "ctx, cancel := context.WithCancelCause(ctx)",
    """ctx, cancel := context.WithCancelCause(ctx)
 var budget *transport.DatagramReceiveBudget

 if owner,ok:=quicConn.(interface{
  DatagramReceiveBudget()*transport.DatagramReceiveBudget
 });ok{
  budget=owner.DatagramReceiveBudget()
 }else{
  // Standalone wire tests without a live peer.
  budget=transport.NewDatagramReceiveBudget()
 }"""
)

s=regex(
    s,
    r"data:[ \t]*make\(chan \*udpMessage, 64\),",
    """inbox:transport.NewDatagramInbox(
 budget,func(m *udpMessage){m.releaseMessage()},
 ),"""
)

s=function(s,"func (c *udpPacketConn) ReadPacket(",'''
func (c *udpPacketConn) ReadPacket(buffer *buf.Buffer)(destination M.Socksaddr,err error){
 var one [1]*udpMessage

 if _,err=c.inbox.Read(c.ctx,c.readDeadline.Wait(),one[:]);err!=nil{
  return M.Socksaddr{},err
 }

 p:=one[0]
 destination=M.ParseSocksaddr(p.destination).Unwrap()
 _,err=buffer.ReadOnceFrom(p.data)
 p.releaseMessage()

 return
}
''')

s=function(s,"func (c *udpPacketConn) ReadFrom(",'''
func (c *udpPacketConn) ReadFrom(p []byte)(int,net.Addr,error){
 var one [1]*udpMessage

 if _,e:=c.inbox.Read(c.ctx,c.readDeadline.Wait(),one[:]);e!=nil{
  return 0,nil,e
 }

 m:=one[0]
 n:=copy(p,m.data.Bytes())
 dst:=M.ParseSocksaddr(m.destination).Unwrap()
 m.releaseMessage()

 if dst.IsDomain(){return n,dst,nil}
 return n,dst.UDPAddr(),nil
}
''')

s=function(s,"func (c *udpPacketConn) inputPacket(",'''
func (c *udpPacketConn) inputPacket(m *udpMessage){
 if m.fragmentTotal>1{
  m=c.defragger.feed(m)
 }

 if m==nil{return}

 // Charge payload, address metadata and descriptor overhead.
 // No application-defined packet-count limit.
 cost:=uint64(m.data.RawCap()+len(m.destination)+128)

 if !c.inbox.Push(m,cost){
  m.releaseMessage()
 }
}
''')

s=function(s,"func (c *udpPacketConn) Close(",'''
func (c *udpPacketConn) Close()error{
 c.closeOnce.Do(func(){
  c.nativeMu.Lock()
  c.closeWithError(os.ErrClosed)
  stats:=c.inbox.Close()
  c.defragger.packetMap.Clear()
  c.nativeMu.Unlock()

  if os.Getenv("MQ_HY2_RX_STATS")=="1"{
   fmt.Fprintf(os.Stderr,
    "MQHY2_RX accepted=%d dropped=%d peak=%d peak_bytes=%d invalid_tx=%d\\n",
    stats.Accepted,stats.Dropped,stats.Peak,stats.PeakBytes,c.invalidTX.Load())
  }

  c.onDestroy()
 })

 return nil
}
''')

# Remove the retired legacy/native reassembly policy switch.
# Keep the original Hysteria2 wire format and size validation.

s=regex(s,r"^[ \t]*native[ \t]+bool[ \t]*\n","")
s=regex(s,r"^[ \t]*c\.defragger\.native = true[ \t]*\n","")
s=replace(s,"if d.native {","{",2)

# A complete ready packet group is submitted to the existing native writer.
# The Mirza packetizer still decides actual send admission and pacing.

s=function(s,"func (c *udpPacketConn) writeNativeParts(",'''
func(c *udpPacketConn) appendNativeParts(
 id uint16,dst string,data []byte,
 headers,payloads *[][]byte,
)error{
 mtu,e:=c.nativePayloadLimit()
 if e!=nil{return e}

 headerLen:=8+protocol.UVariantLen(uint64(len(dst)))+len(dst)
 payloadMTU:=mtu-headerLen

 if payloadMTU<=0{return syscall.EMSGSIZE}

 count:=max(1,(len(data)+payloadMTU-1)/payloadMTU)

 if count>255{return syscall.EMSGSIZE}

 storage:=make([]byte,count*headerLen)

 for i:=0;i<count;i++{
  h:=storage[i*headerLen:i*headerLen:(i+1)*headerLen]

  h=binary.BigEndian.AppendUint32(h,c.sessionID)
  h=binary.BigEndian.AppendUint16(h,id)
  h=append(h,byte(i),byte(count))
  h=protocol.AppendUVariant(h,uint64(len(dst)))
  h=append(h,dst...)

  lo:=i*payloadMTU
  hi:=min(len(data),lo+payloadMTU)

  *headers=append(*headers,h)
  *payloads=append(*payloads,data[lo:hi])
 }

 return nil
}

func(c *udpPacketConn) writeNativeParts(
 id uint16,dst string,data []byte,
)error{
 var headers,payloads [][]byte

 if e:=c.appendNativeParts(id,dst,data,&headers,&payloads);e!=nil{
  return e
 }

 return c.sendNativeParts(headers,payloads)
}

func(c *udpPacketConn) sendNativeParts(headers,payloads [][]byte)error{
 sender,ok:=c.quicConn.(interface{
  SendDatagramParts([][]byte,[][]byte)error
 })

 if !ok{return E.New("missing native datagram writer")}

 return sender.SendDatagramParts(headers,payloads)
}

func(c *udpPacketConn) CreatePacketBatchWriter()(N.PacketBatchWriter,bool){
 return c,true
}

func(c *udpPacketConn) MQReadGrant(maximum int)(int,error){
 if c.ctx.Err()!=nil{return 0,net.ErrClosed}

 if owner,ok:=c.quicConn.(interface{
  MQReadGrant(int)(int,error)
 });ok{
  return owner.MQReadGrant(maximum)
 }

 return maximum,nil
}

func(c *udpPacketConn) WritePacketBatch(
 buffers []*buf.Buffer,
 destinations []M.Socksaddr,
)error{
 defer buf.ReleaseMulti(buffers)

 if c.ctx.Err()!=nil{return net.ErrClosed}
 if len(buffers)!=len(destinations){return E.New("packet batch mismatch")}
 if len(buffers)==0{return nil}

 headers:=make([][]byte,0,len(buffers))
 payloads:=make([][]byte,0,len(buffers))

 for i,b:=range buffers{
  dst:=destinations[i]

  if b.Len()>protocol.MaxUDPSize{c.invalidTX.Add(1);continue}

  if !dst.IsIP() && len(dst.Fqdn)>255{
   c.invalidTX.Add(1)
   continue
  }

  id:=uint16(c.packetId.Add(1)%math.MaxUint16)

  if e:=c.appendNativeParts(
   id,dst.String(),b.Bytes(),&headers,&payloads,
  );e!=nil{
   if e==syscall.EMSGSIZE{c.invalidTX.Add(1);continue}
   return e
  }
 }

 if len(headers)==0{return nil}
 return c.sendNativeParts(headers,payloads)
}
''')

if not re.search(r"\bio\.",s):
    s=s.replace('\t"io"\n','')

assert not re.search(r"\bc\.data\b",s)
assert "make(chan *udpMessage" not in s

put(p,s)

# Batch RX takes ownership of already-ready packet buffers.
# No delay to fill a group.

put(hy/"packet_wait.go",'''
package hysteria2

import(
 "github.com/sagernet/sing/common/buf"
 M "github.com/sagernet/sing/common/metadata"
 N "github.com/sagernet/sing/common/network"
)

func(c *udpPacketConn) InitializeReadWaiter(options N.ReadWaitOptions)bool{
 c.readWaitOptions=options
 return false
}

func(c *udpPacketConn) takeMessage(p *udpMessage)(*buf.Buffer,M.Socksaddr){
 b:=p.data
 dst:=M.ParseSocksaddr(p.destination).Unwrap()
 p.release()
 return c.readWaitOptions.Copy(b),dst
}

func(c *udpPacketConn) WaitReadPacket()(*buf.Buffer,M.Socksaddr,error){
 var one [1]*udpMessage

 if _,e:=c.inbox.Read(c.ctx,c.readDeadline.Wait(),one[:]);e!=nil{
  return nil,M.Socksaddr{},e
 }

 b,dst:=c.takeMessage(one[0])

 return b,dst,nil
}

func(c *udpPacketConn) CreatePacketBatchReadWaiter()(N.PacketBatchReadWaiter,bool){
 return c,true
}

func(c *udpPacketConn) WaitReadPackets()([]*buf.Buffer,[]M.Socksaddr,error){
 limit:=max(1,c.readWaitOptions.BatchSize)

 if cap(c.readBatchMessages)<limit{
  c.readBatchMessages=make([]*udpMessage,limit)
 }else{
  c.readBatchMessages=c.readBatchMessages[:limit]
 }

 n,e:=c.inbox.Read(
  c.ctx,c.readDeadline.Wait(),c.readBatchMessages,
 )

 if e!=nil{return nil,nil,e}

 clear(c.readBatchBuffers)
 clear(c.readBatchDestinations)

 c.readBatchBuffers=c.readBatchBuffers[:0]
 c.readBatchDestinations=c.readBatchDestinations[:0]

 for _,m:=range c.readBatchMessages[:n]{
  b,dst:=c.takeMessage(m)
  c.readBatchBuffers=append(c.readBatchBuffers,b)
  c.readBatchDestinations=append(c.readBatchDestinations,dst)
 }

 clear(c.readBatchMessages[:n])

 return c.readBatchBuffers,c.readBatchDestinations,nil
}
''')

put(hy/"mirza_ready_batch_test.go",'''
package hysteria2

import(
 "context"
 "testing"
 "time"

 "github.com/sagernet/sing/common/buf"
 N "github.com/sagernet/sing/common/network"
)

func TestMirzaNativeUDPReadyBatchBeyond64(t *testing.T){
 c:=NewNativeUDPPacketConn(
  context.Background(),nil,7,
  func()(int,error){return 1400,nil},func(){},
 )

 defer c.Close()

 c.InitializeReadWaiter(N.ReadWaitOptions{BatchSize:128})

 for i:=0;i<128;i++{
  m:=allocMessage()

  *m=udpMessage{
   sessionID:7,
   packetID:uint16(i),
   fragmentTotal:1,
   destination:"127.0.0.1:53",
   data:buf.NewSize(1),
   referenced:true,
  }

  _,_=m.data.Write([]byte{byte(i)})
  c.InputNativeUDP(m)
 }

 _=c.SetReadDeadline(time.Now().Add(time.Second))

 buffers,_,e:=c.WaitReadPackets()

 if e!=nil{t.Fatal(e)}

 defer buf.ReleaseMulti(buffers)

 if len(buffers)!=128{
  t.Fatal("fixed receive limit remains",len(buffers))
 }

 for i,b:=range buffers{
  if b.Len()!=1 || b.Bytes()[0]!=byte(i){
   t.Fatal("packet order or ownership corrupted",i)
  }
 }
}
''')

sp.check_call(["gofmt","-w",*map(str,changed)])

print("MIRZA_HY2_FIXED_QUEUE=REMOVED")
print("MIRZA_HY2_RX_BUDGET=SHARED_NATIVE")
print("MIRZA_HY2_BATCH_PATH=APPLIED")
