package quic

import (
 "context"
 "testing"
 "github.com/sagernet/quic-go/internal/protocol"
 "github.com/sagernet/quic-go/internal/udp"
 "github.com/sagernet/quic-go/internal/wire"
)

func TestR1BorrowedParser(t *testing.T){
 p:=wire.NewFrameParser(true,false,false)
 p.R1Borrow=true
 raw:=[]byte{3,42,44,46,99}
 f,n,err:=p.ParseDatagramFrame(wire.FrameTypeDatagramWithLength,raw,protocol.Version1)
 if err!=nil || n!=4 || len(f.Data)!=3 || cap(f.Data)!=3 || &f.Data[0]!=&raw[1]{t.Fatal("unbounded or copied view",n,err)}
 if _,_,err=p.ParseDatagramFrame(wire.FrameTypeDatagramWithLength,[]byte{7,1},protocol.Version1);err==nil{t.Fatal("accepted truncation")}
 p.R1EndDatagrams()
 f,n,err=p.ParseDatagramFrame(wire.FrameTypeDatagramNoLength,raw,protocol.Version1)
 if err!=nil || n!=len(raw) || &f.Data[0]==&raw[0]{t.Fatal("scalar frame alias",err)}
}

func TestR1BorrowedMultipleFrames(t *testing.T){
 h:=newDatagramQueue(func(){},nil,nil)
 b:=udp.GetPacketBuffer()
 b.Data=append(b.Data,11,12,21,22)
 if !b.R1Contains(b.Data)||b.R1Contains(nil)||b.R1Contains([]byte{1}){t.Fatal("backing storage")}
 var held [2]R1PayloadOwner
 var data [2][]byte
 d:=&r1DatagramReader{ctx:context.Background(),active:true,borrow:true,consume:func(v R1ReceivedBatch) error{
  if len(v.Frames)!=2{t.Fatal("unexpected batch")}
  for i:=range held{
   held[i]=v.Retain(i)
   data[i]=v.Frames[i]
   if held[i]==nil || &data[i][0]!=&b.Data[i*2]{t.Fatal("frame copied")}
  }
  return nil
 }}
 h.r1RX.reader.Store(d)
 h.r1RX.collect=true
 h.r1RX.source=b
 h.HandleDatagramFrame(&wire.DatagramFrame{Data:b.Data[:2:2]})
 h.HandleDatagramFrame(&wire.DatagramFrame{Data:b.Data[2:4:4]})
 h.r1RX.source=nil
 b.Decrement()
 b.MaybeRelease()
 h.r1EndReceive()
 held[1].R1Release()
 other:=udp.GetPacketBuffer()
 if other==b || data[0][0]!=11 {t.Fatal("early reuse")}
 other.Release()
 held[0].R1Release()
}

func TestR1BorrowedCancellation(t *testing.T){
 h:=newDatagramQueue(func(){},nil,nil)
 ctx,cancel:=context.WithCancel(context.Background())
 defer cancel()
 d:=&r1DatagramReader{ctx:ctx,active:true,borrow:true,done:make(chan error,1)}
 h.r1RX.reader.Store(d)
 b:=udp.GetPacketBuffer()
 b.Data=append(b.Data,42)
 raw:=b.Data
 h.r1RX.collect=true
 h.r1RX.source=b
 h.HandleDatagramFrame(&wire.DatagramFrame{Data:raw})
 h.r1RX.source=nil
 b.Decrement()
 b.MaybeRelease()
 cancel()
 h.r1EndReceive()
 if <-d.done!=context.Canceled{t.Fatal("missing cancellation")}
 v,err:=h.Receive(context.Background())
 if err!=nil || len(v)!=1 || v[0]!=42 || &v[0]==&raw[0]{t.Fatal("scalar inbox retained a borrowed view",err)}
}
