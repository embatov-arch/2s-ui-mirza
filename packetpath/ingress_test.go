package quic

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/udp"
	"github.com/sagernet/quic-go/internal/wire"
)

func r1TestPath() *pathReceiver {
	c:=&Conn{notifyReceivedPacket:make(chan struct{},1)}
	r:=&pathReceiver{Conn:c}
	c.receivedPackets.Init(r)
	return r
}

func r1TestInput(id,seq byte) udp.Packet {
	b:=udp.GetPacketBuffer()
	b.Data=append(b.Data,0x40,id,seq)
	return udp.Packet{Buffer:b,Data:b.Data,ECN:protocol.ECN(1)}
}

func TestR1MixedConnectionGroup(t *testing.T) {
	a,b:=r1TestPath(),r1TestPath()
	tr:=&Transport{connIDLen:1,handlers:map[protocol.ConnectionID]packetHandler{
		protocol.ParseConnectionID([]byte{1}):a,
		protocol.ParseConnectionID([]byte{2}):b,
	}}
	group:=[]udp.Packet{r1TestInput(1,1),r1TestInput(1,2),r1TestInput(2,3),r1TestInput(2,4),r1TestInput(1,5)}
	if r1ShortRun(group,1)!=2 || r1ShortRun(group,0)!=len(group) { t.Fatal("wrong connection boundary") }
	tr.r1DispatchReady(group)
	clear(group)
	for r,want:=range map[*pathReceiver][]byte{a:{1,2,5},b:{3,4}} {
		if len(r.notifyReceivedPacket)!=1 {t.Fatal("missing wakeup")}
		var items [8]r1Input
		n:=r.receivedPackets.r1Take(items[:])
		if n!=len(want) {t.Fatalf("received %d packets, wanted %d",n,len(want))}
		for i,item:=range items[:n] {
			if item.path!=activePathID || item.packet.data[2]!=want[i] || item.packet.ecn!=protocol.ECN(1) {t.Fatal("wrong path, sequence or ECN")}
		}
		r1DiscardInputs(items[:n])
	}
	for _,bad:=range [][]byte{nil,{0x40},{0xc0,1},{0,1}} {
		if r1ShortRun([]udp.Packet{{Data:bad}},1)!=0 {t.Fatal("accepted invalid short header")}
	}
}

func TestR1PathSwitchAndOverflow(t *testing.T) {
	old:=r1TestPath()
	curr:=&pathReceiver{Conn:old.Conn,id:9}
	old.id=7
	old.r1QueueGroup([]udp.Packet{r1TestInput(1,1),r1TestInput(1,2)})
	if old.receivedPackets.SwapActive(curr)!=old {t.Fatal("wrong old path")}
	curr.r1QueueGroup([]udp.Packet{r1TestInput(2,3)})
	var items [3]r1Input
	if curr.receivedPackets.r1Take(items[:])!=3 || items[0].path!=7 || items[1].path!=7 || items[2].path!=activePathID {
		t.Fatal("path IDs lost")
	}
	r1DiscardInputs(items[:])
	drops:=R1IngressDrops()
	group:=make([]udp.Packet,protocol.MaxConnUnprocessedPackets+2)
	for i:=range group {group[i]=r1TestInput(2,byte(i))}
	curr.r1QueueGroup(group)
	if R1IngressDrops()-drops!=2 || curr.receivedPackets.main.Len()!=protocol.MaxConnUnprocessedPackets {t.Fatal("wrong accepted prefix")}
	curr.receivedPackets.Clear()
}

func TestR1BurstOwnership(t *testing.T) {
	h:=newDatagramQueue(func(){},nil,nil)
	p:=wire.NewFrameParser(true,false,false)
	p.R1Burst=true
	h.r1RX.collect=true
	data:=make([]byte,1100)
	for i:=0;i<maxPacketsToProcess-1;i++ {
		data[0]=byte(i+1)
		frame,n,err:=p.ParseDatagramFrame(wire.FrameTypeDatagramNoLength,data,protocol.Version1)
		if err!=nil || n!=len(data) {t.Fatal(err)}
		h.HandleDatagramFrame(frame)
		clear(data)
	}
	if len(h.rcvd)!=0 || len(h.rcvQueue)!=0 { t.Fatal("published partial turn too early") }
	p.R1EndDatagrams()
	h.r1EndReceive()
	if len(h.rcvd)!=1 {t.Fatal("no wakeup at end of turn")}
	out,err:=r1ReadScalar(h,maxPacketsToProcess-1)
	if err!=nil || len(out)!=maxPacketsToProcess-1 {t.Fatal("lost batch",err)}
	for i,b:=range out {
		if len(b)!=1100 || cap(b)!=len(b) || b[0]!=byte(i+1) {t.Fatal("aliased payload",i)}
	}
	h.r1RX.collect=true
	for i:=0;i<maxDatagramRcvQueueLen-1;i++ {h.HandleDatagramFrame(&wire.DatagramFrame{Data:[]byte{1}})}
	h.r1EndReceive()
	before:=R1QueueDrops()
	h.r1RX.collect=true
	for i:=0;i<3;i++ {h.HandleDatagramFrame(&wire.DatagramFrame{Data:[]byte{byte(i+2)}})}
	h.r1EndReceive()
	next,err:=r1ReadScalar(h,maxDatagramRcvQueueLen)
	if err!=nil || len(next)!=maxDatagramRcvQueueLen || R1QueueDrops()-before!=2 || next[len(next)-1][0]!=2 {
		t.Fatal("wrong overflow or stale buffer")
	}
}

func TestR1SendStorageLifetime(t *testing.T) {
	q:=newDatagramQueue(func(){},nil,nil)
	b:=NewR1DatagramBatch(3)
	buf:=b.R1Storage(3300)
	for i:=0;i<3;i++ {
		buf[i*1100]=byte(i+1)
		b.Append(buf[i*1100:(i+1)*1100:(i+1)*1100])
	}
	if _,err:=q.addR1(context.Background(),b,nil);err!=nil {t.Fatal(err)}
	q.r1TX.packing=true
	first:=q.Peek()
	q.Pop()
	q.r1EndSend()
	if len(first.Data)!=1100 || q.r1Space()!=maxDatagramSendQueueLen-2 {t.Fatal("early release or lost credit")}
	q.r1TX.packing=true
	q.Pop()
	last:=q.Peek()
	q.Pop()
	if last.Data[0]!=3 || q.r1TX.retired==nil {t.Fatal("last frame recycled before serialization")}
	q.r1EndSend()
	if first.Data!=nil || last.Data!=nil || q.r1TX.retired!=nil || q.Peek()!=nil {t.Fatal("retained plaintext after sealing")}
}

func TestR1ConcurrentWriters(t *testing.T) {
	ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second)
	defer cancel()
	wake:=make(chan struct{},1)
	q:=newDatagramQueue(func(){select {case wake<-struct{}{}:default:}},nil,nil)
	const writers=4
	const count=217
	done:=make(chan error,writers)
	for id:=range writers {
		go func(){
			b:=NewR1DatagramBatch(count)
			for i:=range count {b.Append([]byte{byte(id),byte(i)})}
			_,err:=q.addR1(ctx,b,nil)
			done<-err
		}()
	}
	var next [writers]int
	for read:=0;read<writers*count; {
		if q.Peek()==nil {
			select {case <-ctx.Done():t.Fatal("stalled writer");case <-wake:}
		}
		q.r1TX.packing=true
		for range 11 {
			f:=q.Peek()
			if f==nil {break}
			id:=int(f.Data[0])
			if id>=writers || int(f.Data[1])!=next[id] {t.Fatal("lost, reordered or repeated frame")}
			next[id]++
			q.Pop()
			read++
		}
		q.r1EndSend()
	}
	for range writers { if err:=<-done;err!=nil {t.Fatal(err)} }
	if q.Peek()!=nil || q.r1Space()!=maxDatagramSendQueueLen {t.Fatal("queue did not drain")}
}

func TestR1ConcurrentOwnedHandoff(t *testing.T) {
    ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second)
    defer cancel()
    wake:=make(chan struct{},1)
    q:=newDatagramQueue(func(){select{case wake<-struct{}{}:default:}},nil,nil)
    done:=make(chan error,1)
    const n=maxDatagramSendQueueLen
    go func(){
        for group:=range 96 {
            b:=NewR1DatagramBatch(n)
            p:=b.R1Storage(n*64)
            for i:=range n {
                part:=p[i*64:(i+1)*64:(i+1)*64]
                part[0],part[1]=byte(group),byte(i)
                b.Append(part)
            }
            if _,err:=q.addR1(ctx,b,nil);err!=nil {done<-err;return}
        }
        done<-nil
    }()
    for seq:=0;seq<96*n; {
        if q.Peek()==nil {
            select {case <-ctx.Done():t.Fatal("stalled");case <-wake:}
            continue
        }
        q.r1TX.packing=true
        for range 13 {
            f:=q.Peek()
            if f==nil {break}
            q.Pop()
            if len(f.Data)!=64 || f.Data[0]!=byte(seq/n) || f.Data[1]!=byte(seq%n) {t.Fatal("invalid contents",seq)}
            seq++
        }
        q.r1EndSend()
    }
    if err:=<-done;err!=nil {t.Fatal(err)}
    if q.Peek()!=nil || q.r1Space()!=n {t.Fatal("unreleased capacity")}
}

func TestR1NQReadyTurn(t *testing.T) {
    c:=&Conn{config:&Config{EnableDatagrams:true}}
    if c.nqReadyTurn(true) {t.Fatal("handshake entered the ready path")}
    c.handshakeConfirmed=true
    if !c.nqReadyTurn(true) || c.nqReadyTurn(false) {t.Fatal("socket backpressure ignored")}
    c.config.EnableDatagrams=false
    if c.nqReadyTurn(true) {t.Fatal("non-DATAGRAM connection changed")}
    wake:=make(chan struct{},1)
    if nqTakeWake(wake) {t.Fatal("idle turn must wait")}
    wake<-struct{}{}
    if !nqTakeWake(wake) || nqTakeWake(wake) {t.Fatal("notification replayed")}
    wake<-struct{}{}
    if !nqTakeWake(wake) {t.Fatal("next notification lost")}
}

func TestR1NQGROConnectionBoundary(t *testing.T) {
	first:=[]byte{0x40,1,1}
	for _,tc:=range []struct{tail []byte; want bool}{
		{[]byte{0x40,1,2,0x40,1},true},
		{[]byte{0x40,1,2,0x40,2},false},
		{[]byte{0x40,1,2,0x40},false},
		{[]byte{0x40,1,2,0xc0,1},false},
		{[]byte{0,1,2},false},
	} {
		if nqSameConnection(first,tc.tail,3,1)!=tc.want {t.Fatal(tc.tail)}
	}
}

// Exercise the native socket through an actual listener lookup, without
// a timing assumption about when the consumer takes the first prefix.
func TestR1NQDirectGRO(t *testing.T) {
	t.Setenv("QUIC_GO_DISABLE_GSO","false")
	open:=func()udp.Conn{
		pc,err:=net.ListenUDP("udp4",&net.UDPAddr{IP:net.IPv4(127,0,0,1)})
		if err!=nil {t.Fatal(err)}
		t.Cleanup(func(){pc.Close()})
		c,err:=udp.Wrap(pc,false,1500)
		if err!=nil {t.Fatal(err)}
		return c
	}
	rx,tx:=open(),open()
	reader,ok:=rx.(nqGROReader)
	if !ok || !tx.Capabilities().GSO {t.Skip("no native UDP segmentation")}
	const step=128
	count:=maxPacketsToProcess+4
	raw:=make([]byte,step*count-5)
	for i:=range count {raw[i*step]=0x40; raw[i*step+1]=1; raw[i*step+2]=byte(i)}
	for _,mode:=range []string{"drain","migrate","close"} {
		old:=r1TestPath()
		old.config=&Config{EnableDatagrams:true}
		old.id=7
		tr:=&Transport{connIDLen:1,handlers:map[protocol.ConnectionID]packetHandler{
			protocol.ParseConnectionID([]byte{1}):old,
		}}
		if err:=rx.SetReadDeadline(time.Now().Add(time.Second));err!=nil {t.Fatal(err)}
		if n,err:=tx.WritePacket(raw,rx.LocalAddr(),nil,step,protocol.ECNNon);err!=nil || n!=len(raw) {t.Fatal(n,err)}
		first,err:=rx.ReadPacket()
		if err!=nil {t.Fatal(err)}
		if _,stride:=reader.NQPeekGRO();stride==0 {first.Buffer.Release();t.Skip("no GRO on loopback")}
		q:=&old.receivedPackets
		if !tr.nqDispatchGRO(reader,first) || q.Empty() || !q.main.Empty() || len(old.notifyReceivedPacket)!=1 {
			t.Fatal("direct group did not wake the connection")
		}
		if _,stride:=reader.NQPeekGRO();stride!=0 {t.Fatal("reader retained the group")}
		var items [maxPacketsToProcess]r1Input
		n:=q.r1Take(items[:])
		if n!=maxPacketsToProcess {t.Fatal("wrong turn size",n)}
		for i,item:=range items[:n] {
			if item.packet.data[2]!=byte(i) || item.path!=activePathID {t.Fatal("wrong prefix",i)}
		}
		r1DiscardInputs(items[:n])
		old.r1QueueGroup([]udp.Packet{r1TestInput(1,byte(count))})
		if mode=="close" {
			q.Clear()
			if !q.Empty(){t.Fatal("retained GRO suffix")}
			continue
		}
		wantPath:=pathID(activePathID)
		if mode=="migrate" {
			q.SwapActive(&pathReceiver{Conn:old.Conn,id:9})
			wantPath=old.id
		}
		got:=q.r1Take(items[:])
		if got!=count-n+1 || !q.Empty() {t.Fatal("lost suffix",mode,got)}
		for i,item:=range items[:got] {
			if item.path!=wantPath || item.packet.data[2]!=byte(n+i) {t.Fatal("suffix reordered",mode,i)}
			if n+i==count-1 && len(item.packet.data)!=step-5 {t.Fatal("truncated tail")}
		}
		r1DiscardInputs(items[:got])
	}
}
