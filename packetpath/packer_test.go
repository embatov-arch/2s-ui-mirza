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
}
func (s *nqRecordingSealer) Overhead() int {return 16}
func (s *nqRecordingSealer) Seal(dst,src []byte,pn protocol.PacketNumber,ad []byte)[]byte{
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
