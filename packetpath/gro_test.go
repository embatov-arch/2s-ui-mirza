package udp

import (
	"bytes"
	"testing"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

func TestR1GROOwnership(t *testing.T) {
	for _, expand := range []bool{false,true} {
		c := &oobConn{maxReceivePacketSize:1500,bufferPool:getPacketBufferPool(1500),
			r1:new(groInput),readPos:1,messages:[]ipv4.Message{{Buffers:make([][]byte,2)}}}
		c.r1Refill(0)
		if expand { c.R1RequireExpansion() }
		raw:=make([]byte,2501)
		for i:=range raw{raw[i]=byte(i)}
		p:=Packet{Buffer:c.bufferPool.Get()}
		p.Data=append(p.Buffer.Data[:0],raw[:1500]...)
		block:=c.r1.spill[0]
		copy(c.messages[0].Buffers[1],raw[1500:])
		first,err:=c.r1Split(p,ipv4.Message{N:len(raw)},1200)
		if err!=nil || !bytes.Equal(first.Data,raw[:1200]){t.Fatal("wrong first segment",err)}
		if cap(first.Data)<1500 { t.Fatal("missing decoder capacity") }
		clear(first.Data[:1500])
		first.Buffer.Release()
		mid,err:=c.ReadPacket()
		if err!=nil || !bytes.Equal(mid.Data,raw[1200:2400]) {t.Fatal("damaged middle",err)}
		if expand {
			if cap(mid.Data)<1500 || mid.Buffer.r1Owner!=nil { t.Fatal("unsafe expansion") }
			clear(mid.Data[:1500])
		} else {
			if &mid.Data[0]!=&block.data[1200] || cap(mid.Data)!=1200 || c.r1.spill[0]==block { t.Fatal("unsafe GRO view or copy") }
			clear(c.messages[0].Buffers[1])
		}
		last,err:=c.ReadPacket()
		if err!=nil || !bytes.Equal(last.Data,raw[2400:]) || c.r1.step!=0 {t.Fatal("damaged tail",err)}
		if !expand && (&last.Data[0]!=&block.data[2400] || cap(last.Data)!=len(last.Data)) {t.Fatal("tail copied or not bounded")}
		mid.Buffer.Split()
		mid.Buffer.Decrement()
		mid.Buffer.MaybeRelease()
		last.Buffer.Release()
		if !expand && (block.left.Load()!=1 || !bytes.Equal(mid.Data,raw[1200:2400])) {t.Fatal("premature recycle")}
		mid.Buffer.Release()
		for _,flag:=range []int{unix.MSG_TRUNC,unix.MSG_CTRUNC}{
			_,err:=c.r1Split(Packet{Buffer:c.bufferPool.Get()},ipv4.Message{Flags:flag},1200)
			if err!=errSkipR1{t.Fatal("truncation accepted")}
		}
	}
}
