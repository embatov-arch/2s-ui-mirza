package udp

import (
	"bytes"
	"testing"
	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

func TestR1GROOwnership(t *testing.T) {
	c:=&oobConn{maxReceivePacketSize:1500,bufferPool:getPacketBufferPool(1500),r1:new(groInput),readPos:1}
	raw:=make([]byte,2501)
	for i:=range raw{raw[i]=byte(i)}
	p:=Packet{Buffer:c.bufferPool.Get()}
	p.Data=append(p.Buffer.Data[:0],raw[:1500]...)
	c.r1.spill[0]=make([]byte,65535)
	copy(c.r1.spill[0][1500:],raw[1500:])
	first,err:=c.r1Split(p,ipv4.Message{N:len(raw)},1200)
	if err!=nil || !bytes.Equal(first.Data,raw[:1200]){t.Fatal("wrong first segment",err)}
	if cap(first.Data)<1500 { t.Fatal("decoder cannot reassemble a larger packet") }
	clear(first.Data[:1500])
	first.Buffer.Release()
	for _,want:=range [][]byte{raw[1200:2400],raw[2400:]}{
		if c.r1.step==0{t.Fatal("lost segment")}
		got,err:=c.ReadPacket()
		if err!=nil || !bytes.Equal(got.Data,want){t.Fatal("damaged tail",err)}
		got.Buffer.Release()
	}
	if c.r1.step!=0 {t.Fatal("unexpected extra datagram")}
	for _,flag:=range []int{unix.MSG_TRUNC,unix.MSG_CTRUNC}{
		_,err:=c.r1Split(Packet{Buffer:c.bufferPool.Get()},ipv4.Message{Flags:flag},1200)
		if err!=errSkipR1{t.Fatal("truncation accepted")}
	}
}
