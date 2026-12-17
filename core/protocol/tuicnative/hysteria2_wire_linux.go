//go:build linux && cgo && with_ngtcp2

package tuicnative

import (
    "bytes"
    "context"
    "encoding/binary"
    "errors"
    "fmt"
    "io"
    "net"
    "strconv"

    M "github.com/sagernet/sing/common/metadata"
)

// Hysteria2 protocol framing per https://hy2.app/docs/developers/Protocol/.
// Transport, stream lifetime, memory budget and reassembly are shared with TUIC.
const hy2MaxAddress=2048
func appendQUICVarint(b []byte,v uint64) []byte {
    switch {
    case v<64: return append(b,byte(v))
    case v<16384: return binary.BigEndian.AppendUint16(b,uint16(v)|0x4000)
    case v<1<<30: return binary.BigEndian.AppendUint32(b,uint32(v)|0x80000000)
    default: return binary.BigEndian.AppendUint64(b,v|0xc000000000000000)
    }
}
func readQUICVarint(r io.Reader)(uint64,error){
    var b [8]byte
    if _,err:=io.ReadFull(r,b[:1]);err!=nil{return 0,err}
    n:=1<<uint(b[0]>>6);v:=uint64(b[0]&63)
    if _,err:=io.ReadFull(r,b[1:n]);err!=nil{return 0,err}
    for _,x:=range b[1:n]{v=v<<8|uint64(x)}
    return v,nil
}
func hy2TCPRequest(dst M.Socksaddr)([]byte,error){
    a:=dst.String()
    if !dst.IsValid()||len(a)==0||len(a)>hy2MaxAddress{return nil,errors.New("invalid Hysteria2 target")}
    b:=appendQUICVarint(nil,0x401)
    b=appendQUICVarint(b,uint64(len(a)))
    b=append(b,a...)
    return appendQUICVarint(b,0),nil
}
func readHY2TCPResponse(r io.Reader)error{
    var status [1]byte
    if _,err:=io.ReadFull(r,status[:]);err!=nil{return err}
    n,err:=readQUICVarint(r)
    if err!=nil{return err}
    if n>2048{return errors.New("Hysteria2 response message too large")}
    msg:=make([]byte,int(n))
    if _,err=io.ReadFull(r,msg);err!=nil{return err}
    n,err=readQUICVarint(r)
    if err!=nil{return err}
    if n>4096{return errors.New("Hysteria2 response padding too large")}
    if _,err=io.CopyN(io.Discard,r,int64(n));err!=nil{return err}
    if status[0]!=0{return fmt.Errorf("Hysteria2 TCP rejected: %s",msg)}
    return nil
}
type hy2Packet struct {
    id uint32
    seq uint16
    index,total int
    addr M.Socksaddr
    data []byte
}
func parseHY2Packet(b []byte)(hy2Packet,error){
    if len(b)<9{return hy2Packet{},io.ErrUnexpectedEOF}
    f:=hy2Packet{id:binary.BigEndian.Uint32(b),seq:binary.BigEndian.Uint16(b[4:]),index:int(b[6]),total:int(b[7])}
    if f.total==0||f.index>=f.total{return f,errors.New("invalid Hysteria2 fragment")}
    r:=bytes.NewReader(b[8:])
    n,e:=readQUICVarint(r)
    if e!=nil{return f,e}
    if n==0||n>hy2MaxAddress||n>uint64(r.Len()){return f,errors.New("invalid Hysteria2 address length")}
    start:=len(b)-r.Len()
    a:=string(b[start:start+int(n)])
    host,port,e:=net.SplitHostPort(a)
    if e!=nil||host==""{return f,errors.New("invalid Hysteria2 address")}
    if _,e=strconv.ParseUint(port,10,16);e!=nil{return f,e}
    f.addr=M.ParseSocksaddr(a)
    if !f.addr.IsValid(){return f,errors.New("invalid Hysteria2 address")}
    f.data=b[start+int(n):]
    return f,nil
}
func (p *mirzaPacketConn) writeHY2(ctx context.Context,data []byte,dst M.Socksaddr)(int,error){
    a:=dst.String()
    if len(a)==0||len(a)>hy2MaxAddress{return 0,errors.New("invalid Hysteria2 address")}
    header:=make([]byte,8,8+8+len(a))
    binary.BigEndian.PutUint32(header,p.id)
    p.seq++
    binary.BigEndian.PutUint16(header[4:],p.seq)
    header=appendQUICVarint(header,uint64(len(a)))
    header=append(header,a...)
    chunk:=p.s.conn.MaxDatagramSize()-len(header)
    if chunk<=0{return 0,errors.New("no QUIC DATAGRAM capacity")}
    count:=(len(data)+chunk-1)/chunk
    if count==0{count=1}
    if count>255{return 0,errors.New("Hysteria2 fragment count exceeds wire limit")}
    header[7]=byte(count)
    b:=make([]byte,len(header)+min(chunk,len(data)))
    copy(b,header)
    for i,off:=0,0;i<count;i++ {
        n:=min(chunk,len(data)-off)
        b[6]=byte(i)
        copy(b[len(header):],data[off:off+n])
        if e:=p.s.conn.SendDatagram(ctx,b[:len(header)+n]);e!=nil{return 0,mirzaOperationError(ctx,e)}
        off+=n
    }
    return len(data),nil
}
