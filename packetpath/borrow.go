package quic

import (
 "context"
 "errors"
 "github.com/sagernet/quic-go/internal/udp"
)

// One release is required per successful Retain.
type R1PayloadOwner interface { R1Release() }

// The vector lives for the callback. Retain borrowed payloads before handoff.
type R1ReceivedBatch struct {
 Frames [][]byte
 owners []*udp.PacketBuffer
}
func(v R1ReceivedBatch) Borrowed(i int)bool{return i>=0 && i<len(v.owners) && v.owners[i]!=nil}
func(v R1ReceivedBatch) Retain(i int) R1PayloadOwner {
 if !v.Borrowed(i){return nil}
 b:=v.owners[i]
 b.R1Retain()
 return b
}

// R1ConsumeBorrowed uses the same cancellation and ordering as R1ConsumeDatagrams.
func(c *Conn) R1ConsumeBorrowed(ctx context.Context, consume func(R1ReceivedBatch)error)error{
 if !c.config.EnableDatagrams{return errors.New("datagram support disabled")}
 return c.datagramQueue.r1Register(ctx,consume,c.notifyReceivedPacket,true)
}

// A packet may carry several DATAGRAMs, even across a publication boundary.
// Keep one local reference per frame until the callback has returned.
func(w *r1ReceiveWindow) borrow(i int){
 if w.owners==nil{w.owners=make([]*udp.PacketBuffer,maxPacketsToProcess)}
 w.source.Split()
 w.owners[i]=w.source
 w.borrowed++
}
func(w *r1ReceiveWindow) batch() R1ReceivedBatch{
 v:=R1ReceivedBatch{Frames:w.pending}
 if w.borrowed>0{v.owners=w.owners[:len(w.pending)]}
 return v
}
func(w *r1ReceiveWindow) reset(){
 if w.borrowed>0{
  for i,b:=range w.owners[:len(w.pending)]{
   if b==nil{continue}
   w.owners[i]=nil
   b.Decrement()
   b.MaybeRelease()
  }
  w.borrowed=0
 }
 clear(w.pending)
 w.pending=w.pending[:0]
}

// Cancellation between parsing and dispatch returns an owned prefix to
// the scalar inbox. Dropped suffixes never need an allocation.
func(w *r1ReceiveWindow) ownPrefix(n int){
 if w.borrowed==0{return}
 for i,b:=range w.owners[:n]{
  if b!=nil{
   data:=w.pending[i]
   owned:=make([]byte,len(data))
   copy(owned,data)
   w.pending[i]=owned
  }
 }
}
