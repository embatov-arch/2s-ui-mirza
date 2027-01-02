package quic

import (
	"bytes"
	"context"
	"testing"

    "github.com/sagernet/quic-go/internal/ackhandler"
    "github.com/sagernet/quic-go/internal/udp"
	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/wire"
)

type r1IdleFramer struct{frameSource}
func(r1IdleFramer) HasData()bool{return false}

func r1TestPacker(q *datagramQueue)*packetPacker{
	return &packetPacker{datagramQueue:q,framer:r1IdleFramer{},
		retransmissionQueue:newRetransmissionQueue(),maxDatagramFrameSize:1500}
}

func TestR1SingleDatagramPacker(t *testing.T){
	q:=newDatagramQueue(func(){},nil,nil)
	p:=r1TestPacker(q)
	v:=NewR1DatagramBatch(3)
	buf:=v.R1Storage(3300)
	for i:=range 3 {
		part:=buf[i*1100:(i+1)*1100:(i+1)*1100]
		part[0]=byte(i+1)
		v.Append(part)
	}
	if _,err:=q.addR1(context.Background(),v,nil);err!=nil {t.Fatal(err)}
	q.r1TX.packing=true
	var sealed [3][]byte
	for i:=range sealed {
		// Include a packet that fits only after eliding the final length.
		size:=protocol.ByteCount(1200)
		if i==1 {size=1101}
		pl:=p.composeNextPacket(size,false,false,0,protocol.Version1)
		if len(pl.frames)!=1 || &pl.frames[0]!=&p.r1Single[0] || pl.length!=1101 || pl.numDatagramFrames!=1 {
			t.Fatal("single DATAGRAM packing",i,pl.length)
		}
		var err error
		sealed[i],err=p.appendPacketPayload(nil,pl,0,protocol.Version1)
		if err!=nil {t.Fatal(err)}
	}
	q.r1EndSend()
	if q.Peek()!=nil || q.r1TX.retired!=nil {t.Fatal("batch not consumed")}
	for i,raw:=range sealed {
		if len(raw)!=1101 || raw[0]!=0x30 || raw[1]!=byte(i+1){t.Fatal("wrong wire order",i)}
	}
}

func TestR1MultipleDatagramPacker(t *testing.T){
	for _,control:=range []bool{false,true} {
		q:=newDatagramQueue(func(){},nil,nil)
		p:=r1TestPacker(q)
		want:=[]byte{0x31,2,1,2,0x30,3}
		if control {
			p.retransmissionQueue.addAppData(&wire.PingFrame{})
			want=append([]byte{1},want...)
		}
		if _,err:=q.addR1(context.Background(),r1TestBatch([][]byte{{1,2},{3}}),nil);err!=nil {t.Fatal(err)}
		q.r1TX.packing=true
		pl:=p.composeNextPacket(1200,false,false,0,protocol.Version1)
		if pl.numDatagramFrames!=2 || (control && pl.frames[0].Handler==nil) {t.Fatal("frame accounting")}
		raw,err:=p.appendPacketPayload(nil,pl,0,protocol.Version1)
		q.r1EndSend()
		if err!=nil || !bytes.Equal(raw,want) || q.Peek()!=nil {t.Fatal("mixed payload",raw,err)}
	}
}

// Compare serialization against the regular short-header writer. The test
// double records the exact AEAD inputs. The transport lab uses real keys.
type nqRecordingSealer struct {
    aad,body []byte
    pn protocol.PacketNumber
    masks int
    separate bool
}
func (s *nqRecordingSealer) Overhead() int {return 16}
func (s *nqRecordingSealer) Seal(dst,src []byte,pn protocol.PacketNumber,ad []byte)[]byte{
    s.separate=len(src)>0 && cap(dst)>0 && &dst[:1][0]!=&src[0]
    s.aad=bytes.Clone(ad)
    s.body=bytes.Clone(src)
    s.pn=pn
    return append(append(dst,src...),make([]byte,16)...)
}
func (s *nqRecordingSealer) EncryptHeader(sample []byte,first *byte,pn []byte) {
    if len(sample)!=16 || len(pn)==0 { panic("invalid protection sample") }
    s.masks++
}
type nqTestNumbers struct{packetNumberManager}
func (nqTestNumbers) PopPacketNumber(protocol.PacketNumberSpace)protocol.PacketNumber{return 7}

func TestR1NQAggregateWire(t *testing.T) {
    p:=&packetPacker{pnManager:nqTestNumbers{}}
    var id protocol.ConnectionID
    for width:=protocol.PacketNumberLen(1);width<=4;width++{
        for _,kp:=range []protocol.KeyPhaseBit{protocol.KeyPhaseZero,protocol.KeyPhaseOne}{
            f:=&wire.DatagramFrame{Data:bytes.Repeat([]byte{9},1100)}
            pl:=payload{frames:[]ackhandler.Frame{{Frame:f}},numDatagramFrames:1,length:1101}
            a,b:=new(nqRecordingSealer),new(nqRecordingSealer)
            old:=&udp.PacketBuffer{Data:make([]byte,9,1500)}
            next:=&udp.PacketBuffer{Data:make([]byte,9,1500)}
            packet,err:=p.appendShortHeaderPacket(old,id,7,width,kp,pl,0,1452,a,false,protocol.Version1)
            if err!=nil {t.Fatal(err)}
            f.DataLenPresent=true
            if err:=p.nqWrite(next,b,id,7,width,kp,f,packet.Length,protocol.Version1);err!=nil {t.Fatal(err)}
            if !bytes.Equal(old.Data,next.Data) || !bytes.Equal(a.aad,b.aad) ||
                !bytes.Equal(a.body,b.body) || a.pn!=b.pn || b.masks!=1 || !f.DataLenPresent {
                t.Fatal("aggregate differs from generic packet",width,kp)
            }
        }
    }
}

func TestR1NQAggregateBounds(t *testing.T) {
    series:=r1Series{step:1100,count:2}
    if series.nqRoom(2232,8)!=2 || series.nqRoom(2231,8)!=1 || series.nqRoom(1100,8)!=0 {t.Fatal("codec reservation")}
    series.count=63
    if series.nqRoom(65000,0)!=1 {t.Fatal("segment count")}
    series.tail=1110
    if series.nqRoom(65000,0)!=0 {t.Fatal("tail must end group")}
    f:=&wire.DatagramFrame{Data:make([]byte,1100),DataLenPresent:true}
    fits:=func(limit,peer,want protocol.ByteCount)bool{return nqFits(f,limit,peer,want,protocol.Version1)}
    if !fits(1101,1103,1101) || fits(1100,1500,1101) || fits(1400,1100,1101) ||
        fits(1400,1500,1100) || fits(2300,2500,1101) {t.Fatal("unsafe fast path eligibility")}
}

func TestR1NQPackedSource(t *testing.T) {
    const n=maxDatagramSendQueueLen
    q:=newDatagramQueue(func(){},nil,nil)
    p:=r1TestPacker(q)
    b:=NewR1PackedBatch(n,n*1100)
    // Simulate dirty pooled bytes. The entire exposed region must be new.
    for i:=range b.space {b.space[i]=0x9b}
    for i:=range n {
        header:=[]byte{0,byte(i)}
        body:=bytes.Repeat([]byte{byte(i+1)},1098)
        f:=b.AppendParts(header,body)
        f[0]=42
        clear(header)
        clear(body)
        if cap(f)!=1100 || len(f)!=1100 {t.Fatal("unbounded frame",i)}
    }
    if _,err:=q.addR1(context.Background(),b,nil);err!=nil {t.Fatal(err)}
    q.r1TX.packing=true
    var id protocol.ConnectionID
    for i:=range n {
        f:=q.Peek()
        want:=append([]byte{0x30,42,byte(i)},bytes.Repeat([]byte{byte(i+1)},1098)...)
        if f==nil || !bytes.Equal(p.nqPlaintext(f),want) {t.Fatal("incorrect source",i)}
        if i==0 {
            // The first packet may be consumed by the ordinary packer.
            q.Pop()
            continue
        }
        dst:=&udp.PacketBuffer{Data:make([]byte,0,1500)}
        seal:=new(nqRecordingSealer)
        size:=wire.ShortHeaderLen(id,2)+protocol.ByteCount(len(want)+seal.Overhead())
        if err:=p.nqWrite(dst,seal,id,7,2,protocol.KeyPhaseZero,f,size,protocol.Version1);err!=nil {t.Fatal(err)}
        if !seal.separate || !bytes.Equal(seal.body,want) || !bytes.Equal(f.Data,want[1:]) {
            t.Fatal("wrong AEAD source",i)
        }
        q.Pop()
        if i==7 {q.r1EndSend();q.r1TX.packing=true}
    }
    if q.r1TX.retired==nil || b.Data(n-1)==nil {t.Fatal("source recycled before flush")}
    q.r1EndSend()
    if q.Peek()!=nil {t.Fatal("unexpected suffix")}
    ordinary:=NewR1DatagramBatch(n)
    data:=ordinary.R1Storage(n*1101)
    for _,v:=range data {if v!=0 {t.Fatal("legacy storage exposed pooled data")}}
}
