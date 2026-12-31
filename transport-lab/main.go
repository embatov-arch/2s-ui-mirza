package main
import (
 "context"
 "crypto/tls"
 "crypto/x509"
 "fmt"
 "io"
 "net"
 "os"
 "strconv"
 "time"
 "syscall"
 "runtime"
 "sync/atomic"
 "encoding/binary"
 "golang.org/x/sys/unix"
 q "github.com/sagernet/quic-go"
 h "github.com/sagernet/sing-quic/hysteria2"
 u "github.com/sagernet/sing-quic/tuic"
 "github.com/sagernet/sing/common/buf"
 "github.com/sagernet/sing/common/logger"
 M "github.com/sagernet/sing/common/metadata"
 N "github.com/sagernet/sing/common/network"
 T "github.com/sagernet/sing/common/tls"
)
type cfg struct { c *tls.Config; timeout time.Duration }
func(a *cfg)ServerName()string{return a.c.ServerName}
func(a *cfg)SetServerName(s string){a.c.ServerName=s}
func(a *cfg)NextProtos()[]string{return a.c.NextProtos}
func(a *cfg)SetNextProtos(s []string){a.c.NextProtos=s}
func(a *cfg)HandshakeTimeout()time.Duration{return a.timeout}
func(a *cfg)SetHandshakeTimeout(d time.Duration){a.timeout=d}
func(a *cfg)STDConfig()(*tls.Config,error){return a.c,nil}
func(a *cfg)Clone()T.Config{return &cfg{a.c.Clone(),a.timeout}}
func(a *cfg)Client(c net.Conn)(T.Conn,error){return tls.Client(c,a.c),nil}
func(a *cfg)Server(c net.Conn)(T.Conn,error){return tls.Server(c,a.c),nil}
func(a *cfg)Start()error{return nil}
func(a *cfg)Close()error{return nil}
var ctx=context.Background()
var server,stream,tx bool
var start time.Time
const address="10.202.0.2:47811"
var dest=M.ParseSocksaddr("192.0.2.1:8080")
func check(e error){if e!=nil{panic(e)}}
func stats()(float64,uint64){
 var r syscall.Rusage
 var m runtime.MemStats
 runtime.ReadMemStats(&m)
 check(syscall.Getrusage(syscall.RUSAGE_SELF,&r))
 return float64(r.Utime.Nano()+r.Stime.Nano())/1e9,m.TotalAlloc
}
type send func([]byte)error
type recv func([]byte)(int,error)
var raw bool
var gt,gr,ot,ir atomic.Uint64
func counts()(uint64,uint64,uint64,uint64){
 if raw{return gt.Load(),gr.Load(),ot.Load(),ir.Load()}
 return q.LabCounts()
}
func rawBench(c *net.UDPConn,a *net.UDPAddr){
 raw=true
 fd,e:=c.SyscallConn();check(e)
 check(fd.Control(func(f uintptr){
  if tx{check(unix.SetsockoptInt(int(f),unix.IPPROTO_UDP,unix.UDP_SEGMENT,1100))}else{check(unix.SetsockoptInt(int(f),unix.IPPROTO_UDP,unix.UDP_GRO,1))}
 }))
 oob:=make([]byte,128)
 run(func(b []byte)error{
  n,e:=c.WriteToUDP(b,a)
  if e==nil{ot.Add(1);if n>1100{gt.Add(1)}}
  return e
 },func(b []byte)(int,error){
  n,k,flags,x,e:=c.ReadMsgUDP(b,oob)
  if e!=nil{return 0,e}
  if flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC)!=0{panic("truncated raw UDP")}
  if server&&tx{a=x}
  ir.Add(1)
  if n>1100{
   ms,e:=unix.ParseSocketControlMessage(oob[:k]);check(e)
   for _,m:=range ms{if m.Header.Level==unix.IPPROTO_UDP&&m.Header.Type==unix.UDP_GRO&&binary.NativeEndian.Uint32(m.Data)==1100{gr.Add(1);break}}
  }
  return n,nil
 })
}
func run(w send,r recv){
 b:=make([]byte,65536)
 size:=1100
 if stream{size=32768};if raw&&tx{size=1100*48}
 if server {n,e:=r(b[:1]);check(e);if n!=1{panic("bad trigger")}} else {check(w([]byte{1}))}
 if time.Now().After(start){panic("late setup")}
 time.Sleep(time.Until(start))
 g0,r0,o0,i0:=counts();cpu,alloc:=stats()
 end:=start.Add(3*time.Second)
 var bytes int64
 if tx{
  paced:=os.Getenv("R1_LAB_GBPS")=="15"
  for time.Now().Before(end){
   if paced{
    due:=start.Add(time.Duration(((bytes+int64(size))*8+14)/15))
    if !due.Before(end){break}
    if delay:=time.Until(due);delay>0{
     ts:=unix.NsecToTimespec(delay.Nanoseconds())
     if err:=unix.Nanosleep(&ts,nil);err!=nil&&err!=unix.EINTR{panic(err)}
     continue
    }
   }
   check(w(b[:size]));bytes+=int64(size)
  }
 }else{
  var total atomic.Int64
  go func(){
   for {n,e:=r(b);if e!=nil{panic(e)};if !stream&&n%size!=0{panic("bad datagram")};total.Add(int64(n))}
  }()
  time.Sleep(time.Until(end.Add(150*time.Millisecond)))
  bytes=total.Load()
 }
 c,a:=stats();g,rn,o,i:=counts();fmt.Printf("GROUPS %d %d %d %d\n",g-g0,rn-r0,o-o0,i-i0)
 fmt.Printf("RESULT %d %.5f %d\n",bytes,c-cpu,a-alloc)
 time.Sleep(time.Second)
 os.Exit(0)
}
func rw(c io.ReadWriter){
 run(func(b []byte)error{for len(b)>0{n,e:=c.Write(b);if e!=nil{return e};if n==0{return io.ErrShortWrite};b=b[n:]};return nil},c.Read)
}
func packets(p net.PacketConn,a net.Addr){
 run(func(b []byte)error{_,e:=p.WriteTo(b,a);return e},func(b []byte)(int,error){n,x,e:=p.ReadFrom(b);if server&&tx{a=x};return n,e})
}
type handler struct{}
func(handler)NewConnectionEx(_ context.Context,c net.Conn,_,_ M.Socksaddr,_ N.CloseHandlerFunc){rw(c)}
func(handler)NewPacketConnectionEx(_ context.Context,c N.PacketConn,_,d M.Socksaddr,_ N.CloseHandlerFunc){
 run(func(b []byte) error {
  return c.WritePacket(buf.As(b),d)
 },func(b []byte)(int,error){
  packet:=buf.With(b)
  _,err:=c.ReadPacket(packet)
  return packet.Len(),err
 })
}
type client interface{
 DialConn(context.Context,M.Socksaddr)(net.Conn,error)
 ListenPacket(context.Context)(net.PacketConn,error)
}
func main(){
 mode:=os.Args[1];server=os.Args[2]=="server";stream=os.Args[3]=="stream";tx=server==(os.Args[4]=="DN")
 t,e:=strconv.ParseInt(os.Args[5],10,64);check(e);start=time.Unix(0,t)
 crt,e:=os.ReadFile(os.Args[6]);check(e)
 pool:=x509.NewCertPool();if !pool.AppendCertsFromPEM(crt){panic("certificate")}
 tc:=&cfg{&tls.Config{RootCAs:pool,ServerName:"lab.test",NextProtos:[]string{"h3"},MinVersion:tls.VersionTLS13},5*time.Second}
 var pc net.PacketConn
 if server{
  cert,e:=tls.LoadX509KeyPair(os.Args[6],os.Args[7]);check(e);tc.c.Certificates=[]tls.Certificate{cert}
  pc,e=net.ListenPacket("udp4",address);check(e)
  fmt.Println("READY")
 }
 addr:=M.ParseSocksaddr(address)
 if mode=="udp"{
  if !server{pc,e=net.ListenPacket("udp4","10.202.0.1:0");check(e)}
  rawBench(pc.(*net.UDPConn),addr.UDPAddr());return
 }
 if mode=="quic"{
  qc:=&q.Config{EnableDatagrams:true}
  var conn *q.Conn
  if server{l,e:=q.Listen(pc,tc.c,qc);check(e);conn,e=l.Accept(ctx);check(e)}else{conn,e=q.DialAddr(ctx,address,tc.c,qc);check(e)}
  fmt.Println("GSO_CAP",conn.ConnectionState().GSO)
  if stream{
   if server{s,e:=conn.AcceptStream(ctx);check(e);rw(s)}else{s,e:=conn.OpenStreamSync(ctx);check(e);rw(s)}
  }else{run(conn.SendDatagram,func(b []byte)(int,error){p,e:=conn.ReceiveDatagram(ctx);return len(p),e})}
  return
 }
 var sal,gecko string
 if mode=="sal"{sal="bench"}
 if mode=="gecko"{gecko="bench"}
 id:=[16]byte{1,2,3}
 log:=logger.NOP()
 if server{
  if mode=="tuic"{
   s,e:=u.NewService[int](u.ServiceOptions{Context:ctx,Logger:log,TLSConfig:tc,Handler:handler{},UDPTimeout:time.Minute,CongestionControl:"bbr"});check(e)
   s.UpdateUsers([]int{1},[][16]byte{id},[]string{"lab"});check(s.Start(pc))
  }else{
   s,e:=h.NewService[int](h.ServiceOptions{Context:ctx,Logger:log,TLSConfig:tc,Handler:handler{},UDPTimeout:time.Minute,SalamanderPassword:sal,GeckoPassword:gecko});check(e)
   s.UpdateUsers([]int{1},[]string{"lab"});check(s.Start(pc))
  }
  select{}
 }
 var c client
 if mode=="tuic"{c,e=u.NewClient(u.ClientOptions{Context:ctx,Dialer:N.SystemDialer,ServerAddress:addr,TLSConfig:tc,UUID:id,Password:"lab",CongestionControl:"bbr"})}else{
 c,e=h.NewClient(h.ClientOptions{Context:ctx,Dialer:N.SystemDialer,Logger:log,ServerAddress:addr,TLSConfig:tc,Password:"lab",SalamanderPassword:sal,GeckoPassword:gecko})}
 check(e)
 if stream{p,e:=c.DialConn(ctx,dest);check(e);rw(p)}else{p,e:=c.ListenPacket(ctx);check(e);packets(p,dest.UDPAddr())}
}
