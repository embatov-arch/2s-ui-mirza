package canceler

import (
 "github.com/sagernet/sing/common/buf"
 E "github.com/sagernet/sing/common/exceptions"
 M "github.com/sagernet/sing/common/metadata"
 N "github.com/sagernet/sing/common/network"
)

// Preserve timeout accounting when the inner connection supports batching.
type timedBatchReader struct {
 N.PacketBatchReadWaiter
 timer *TimeoutPacketConn
}
func (c *TimeoutPacketConn) CreatePacketBatchReadWaiter()(N.PacketBatchReadWaiter,bool){
 r,ok:=c.PacketConn.(N.PacketBatchReadWaiter)
 if !ok{return nil,false}
 return &timedBatchReader{r,c},true
}
func (r *timedBatchReader) WaitReadPackets()([]*buf.Buffer,[]M.Socksaddr,error){
 for {
  if err:=r.timer.setReadDeadline();err!=nil{return nil,nil,err}
  bs,ds,err:=r.PacketBatchReadWaiter.WaitReadPackets()
  if err==nil{r.timer.updateActive();return bs,ds,nil}
  if !E.IsTimeout(err)||r.timer.handleReadTimeout(err){return nil,nil,err}
 }
}
type timedBatchWriter struct {
 N.PacketBatchWriter
 timer *TimeoutPacketConn
}
func (c *TimeoutPacketConn) CreatePacketBatchWriter()(N.PacketBatchWriter,bool){
 w,ok:=c.PacketConn.(N.PacketBatchWriter)
 if !ok{return nil,false}
 return &timedBatchWriter{w,c},true
}
func (w *timedBatchWriter) WritePacketBatch(bs []*buf.Buffer,ds []M.Socksaddr)error{
 err:=w.PacketBatchWriter.WritePacketBatch(bs,ds)
 if err==nil{w.timer.updateActive()}
 return err
}
