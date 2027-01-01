package quic

import (
	"bytes"
	"context"
	"testing"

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
