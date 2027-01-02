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

func TestR1DrainReadyOnly(t *testing.T) {
	c:=&oobConn{bufferPool:getPacketBufferPool(1500),r1:new(groInput)}
	g:=c.r1
	g.pending=Packet{Data:[]byte{1,2,3,4,5}}
	g.step=2
	var dst [2]Packet
	if c.R1DrainReady(dst[:])!=2 || !bytes.Equal(dst[0].Data,[]byte{1,2}) || !bytes.Equal(dst[1].Data,[]byte{3,4}) {t.Fatal("wrong first group")}
	dst[0].Buffer.Release()
	dst[1].Buffer.Release()
	if c.R1DrainReady(dst[:])!=1 || !bytes.Equal(dst[0].Data,[]byte{5}) {t.Fatal("wrong last segment")}
	dst[0].Buffer.Release()
	if c.R1DrainReady(dst[:])!=0 {t.Fatal("replayed packet")}
}

// No backing socket. A refill instead of a bounded drain would fail here.
func r1BufferedInput(values ...string) *oobConn {
	c := &oobConn{batchConn: new(ipv4.PacketConn), maxReceivePacketSize: 1500,
		bufferPool: getPacketBufferPool(1500)}
	for i, value := range values {
		b := c.bufferPool.Get()
		b.Data = append(b.Data, value...)
		c.buffers[i] = b
		c.messages = append(c.messages, ipv4.Message{Buffers: [][]byte{b.Data}, N: len(value)})
	}
	return c
}

func TestR1DrainAcrossMessages(t *testing.T) {
	c := r1BufferedInput("bad", "one", "two")
	c.r1 = &groInput{pending: Packet{Data: []byte("abc")}, step: 2}
	c.messages[0].Flags = unix.MSG_TRUNC
	var dst [3]Packet
	if n := c.R1DrainReady(dst[:]); n != 3 || c.readPos != 2 {
		t.Fatal("wrong drain boundary", n, c.readPos)
	}
	for i, want := range []string{"ab", "c", "one"} {
		if string(dst[i].Data) != want { t.Fatal("wrong order", i) }
		dst[i].Buffer.Release()
	}
	if n := c.R1DrainReady(dst[:]); n != 1 || string(dst[0].Data) != "two" {
		t.Fatal("lost suffix", n)
	}
	dst[0].Buffer.Release()
}

func TestR1DrainNoGROErrorOrder(t *testing.T) {
	c := r1BufferedInput("one", "bad", "two")
	c.messages[1].OOB = []byte{1}
	c.messages[1].NN = 1
	var dst [3]Packet
	if n := c.R1DrainReady(dst[:]); n != 1 || string(dst[0].Data) != "one" {
		t.Fatal("lost valid prefix", n)
	}
	dst[0].Buffer.Release()
	if c.R1DrainReady(dst[:]) != 0 { t.Fatal("overtook pending error") }
	if _, err := c.ReadPacket(); err != unix.EINVAL { t.Fatal("wrong control error",err) }
	p, err := c.ReadPacket()
	if err != nil || string(p.Data) != "two" { t.Fatal("wrong suffix", err) }
	p.Buffer.Release()
	if c.R1DrainReady(dst[:]) != 0 { t.Fatal("replayed suffix") }
}

// The normal reader and the batch drain share the same metadata parser.
// Exercise a short record both at the start and after a complete header.
func TestR1ControlBounds(t *testing.T) {
	full := unix.UnixRights(7)
	tail := append(full, 1)
	for _, test := range []struct {
		oob []byte
		n int
	}{
		{[]byte{1}, 1},
		{tail, len(tail)},
		{full, len(full)+1},
		{full, -1},
		{make([]byte, unix.CmsgLen(0)), unix.CmsgLen(0)},
	} {
		c := r1BufferedInput("bad", "one", "two")
		c.messages[0].OOB = test.oob
		c.messages[0].NN = test.n
		if _,err:=c.ReadPacket();err!=unix.EINVAL {t.Fatal("control error",test.n,err)}
		if c.readPos!=1 {t.Fatal("wrong slot after error",c.readPos)}
		var items [2]Packet
		if n:=c.R1DrainReady(items[:]);n!=2 || string(items[0].Data)!="one" || string(items[1].Data)!="two" {
			t.Fatal("lost or replayed packet",n)
		}
		for _,p:=range items {p.Buffer.Release()}
		if c.R1DrainReady(items[:])!=0 {t.Fatal("duplicate suffix")}
	}
}

func TestR1GROConcurrentRelease(t *testing.T){
 block:=new(r1GROBlock)
 block.left.Store(2)
 b:=&block.views[0]
 *b=PacketBuffer{refCount:1,r1Owner:block,Data:block.data[:12:12]}
 b.Data[0]=42
 const readers=8
 for range readers{b.R1Retain()}
 b.Release()
 if block.left.Load()!=2{t.Fatal("premature block release")}
 done:=make(chan struct{},readers)
 for range readers{
  go func(){
   if b.Data[0]!=42{t.Error("changed view")}
   b.R1Release()
   done<-struct{}{}
  }()
 }
 for range readers{<-done}
 if block.left.Load()!=1{t.Fatal("lost segment reference")}
 block.release()
 b=GetPacketBuffer()
 b.R1Retain()
 b.R1Release()
 if b.r1Pins.Load()!=1{t.Fatal("lost QUIC pin")}
 b.Release()
}

func TestR1GROSharedVectors(t *testing.T) {
	block:=new(r1GROBlock)
	block.left.Store(64)
	const stride=101
	const size=63*stride+17
	for i:=range size {block.data[i]=byte(i/stride)}
	g:=&groInput{shared:block,step:stride,pending:Packet{Data:block.data[:size:size],ECN:1}}
	c:=&oobConn{r1:g}
	var v [32]Packet
	var keep *PacketBuffer
	seen:=0
	for _,width:=range []int{1,32,12,32} {
		n:=c.R1DrainReady(v[:width])
		if n!=min(64-seen,width){t.Fatal(n)}
		for _,p:=range v[:n] {
			want:=stride
			if seen==63{want=17}
			if p.ECN!=1||len(p.Data)!=want||cap(p.Data)!=want||p.Buffer!=&block.views[seen]||
				&p.Data[0]!=&block.data[seen*stride]||p.Data[0]!=byte(seen){t.Fatal(seen)}
			if seen==3{keep=p.Buffer}else{p.Buffer.Release()}
			seen++
		}
	}
	if c.R1DrainReady(v[:])!=0||g.shared!=nil||g.step!=0||block.left.Load()!=1||keep.Data[0]!=3{t.Fatal("lost GRO hold")}
	keep.Release()
}
