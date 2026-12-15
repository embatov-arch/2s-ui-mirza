//go:build with_mirzaquic_purego && linux && (amd64 || arm64)

package core

import (
 "bytes"
 "fmt"
 "io"
 "net"
 "strconv"
 "sync"
 "testing"
 "time"
 "golang.org/x/net/proxy"
)

// Test-only local port redirection. One upstream socket preserves the server's
// view of the client; two real destination ports expose the native switch.
// Once the alternative is used, the first port stops forwarding. This is not
// a test of NAT source-port rebinding or Wi-Fi/mobile migration.
type mirzaHopRelay struct{
 fronts [2]*net.UDPConn
 up *net.UDPConn
 mu sync.Mutex
 first,active int
 client *net.UDPAddr
 firstClient string
 changed chan struct{}
 changedSource bool
 received [2]int
}
func newMirzaHopRelay(t *testing.T,serverPort int)*mirzaHopRelay{
 t.Helper();r:=&mirzaHopRelay{first:-1,active:-1,changed:make(chan struct{})}
 var e error
 r.up,e=net.DialUDP("udp4",nil,&net.UDPAddr{IP:net.IPv4(127,0,0,1),Port:serverPort});if e!=nil{t.Fatal(e)}
 t.Cleanup(func(){_ = r.up.Close();for _,s:=range r.fronts{if s!=nil{_ = s.Close()}}})
 for i:=range r.fronts{
  r.fronts[i],e=net.ListenUDP("udp4",&net.UDPAddr{IP:net.IPv4(127,0,0,1)});if e!=nil{t.Fatal(e)}
  go func(i int){
   b:=make([]byte,65535)
   for{n,a,e:=r.fronts[i].ReadFromUDP(b);if e!=nil{return}
    r.mu.Lock();r.received[i]++
    if r.first<0{r.first=i;r.active=i;r.firstClient=a.String()}
    if i!=r.first&&r.active==r.first{r.active=i;r.changedSource=a.String()!=r.firstClient;close(r.changed)}
    forward:=i==r.active;if forward{r.client=a};r.mu.Unlock()
    if forward{if _,e=r.up.Write(b[:n]);e!=nil{return}}
   }
  }(i)
 }
 go func(){b:=make([]byte,65535);for{n,e:=r.up.Read(b);if e!=nil{return};r.mu.Lock();i,a:=r.active,r.client;r.mu.Unlock();if i>=0&&a!=nil{if _,e=r.fronts[i].WriteToUDP(b[:n],a);e!=nil{return}}}}()
 return r
}
func(r *mirzaHopRelay)ports()[]string{a:=make([]string,2);for i,s:=range r.fronts{p:=s.LocalAddr().(*net.UDPAddr).Port;a[i]=fmt.Sprintf("%d:%d",p,p)};return a}

func TestMirzaHysteria2AutomaticPortHop(t *testing.T){
 target:=echoServer(t);cert,key:=writeTestCert(t)
 udpEcho,e:=net.ListenUDP("udp4",&net.UDPAddr{IP:net.IPv4(127,0,0,1)});if e!=nil{t.Fatal(e)};t.Cleanup(func(){_ = udpEcho.Close()})
 go func(){b:=make([]byte,65535);for{n,a,e:=udpEcho.ReadFromUDP(b);if e!=nil{return};_,_=udpEcho.WriteToUDP(b[:n],a)}}()
 for _,server:=range []string{"1","0"}{for _,mode:=range []string{"plain","salamander","gecko"}{t.Run("server-"+server+"-"+mode,func(t *testing.T){
  t.Setenv("MQ_HYSTERIA2_SERVER",server);t.Setenv("MQ_HYSTERIA2_CLIENT","1")
  var serverPort int
  applyObfs:=func(x map[string]any){if mode!="plain"{x["obfs"]=map[string]any{"type":mode,"password":"interop"}}}
  startTestCore(t,func()map[string]any{serverPort=freeUDPPort(t);in:=map[string]any{"type":"hysteria2","tag":"hy2-in","listen":"127.0.0.1","listen_port":serverPort,"users":[]any{map[string]any{"name":"u","password":"p"}},"up_mbps":100,"down_mbps":100,"tls":map[string]any{"enabled":true,"alpn":[]string{"h3"},"certificate_path":cert,"key_path":key}};applyObfs(in);return map[string]any{"log":map[string]any{"disabled":true},"inbounds":[]any{in},"outbounds":[]any{map[string]any{"type":"direct","tag":"direct"}}}})
  relay:=newMirzaHopRelay(t,serverPort);var mixedPort int
  startTestCore(t,func()map[string]any{mixedPort=freeTCPPort(t);out:=map[string]any{"type":"hysteria2","tag":"out","disable_chrome_parrot":true,"server":"127.0.0.1","server_port":relay.fronts[0].LocalAddr().(*net.UDPAddr).Port,"server_ports":relay.ports(),"hop_interval":"5s","password":"p","up_mbps":100,"down_mbps":100,"tls":map[string]any{"enabled":true,"server_name":"t.example.com","alpn":[]string{"h3"},"certificate_path":cert}};applyObfs(out);return map[string]any{"log":map[string]any{"disabled":true},"inbounds":[]any{map[string]any{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":mixedPort}},"outbounds":[]any{out}}})
  address:=net.JoinHostPort("127.0.0.1",strconv.Itoa(mixedPort));socks,e:=proxy.SOCKS5("tcp",address,nil,proxy.Direct);if e!=nil{t.Fatal(e)}
  c,e:=socks.Dial("tcp",target.String());if e!=nil{t.Fatal(e)};defer c.Close()
  _=c.SetDeadline(time.Now().Add(20*time.Second))
  echo:=func(i int){p:=bytes.Repeat([]byte{byte(i),43,99,77},1024);if _,e:=c.Write(p);e!=nil{t.Fatalf("stream write %d: %v",i,e)};b:=make([]byte,len(p));if _,e:=io.ReadFull(c,b);e!=nil||!bytes.Equal(b,p){t.Fatalf("stream echo %d: %v",i,e)}}
  echo(0);mirzaHysteria2SOCKSUDP(t,address,udpEcho.LocalAddr().(*net.UDPAddr))
  deadline:=time.Now().Add(12*time.Second);switched:=false
  for i:=1;time.Now().Before(deadline);i++{echo(i);select{case <-relay.changed:switched=true;default:};if switched{break};time.Sleep(150*time.Millisecond)}
  if !switched{t.Fatal("automatic destination-port hop did not occur")}
  relay.mu.Lock();before:=relay.received[relay.active];changedSource:=relay.changedSource;relay.mu.Unlock()
  if changedSource{t.Fatal("unexpected replacement of the original client UDP socket")}
  // Old port is now blocked. The same TCP stream and UDP association setup
  // must still work via the alternative; a probe alone cannot pass this test.
  for i:=100;i<104;i++{echo(i)}
  mirzaHysteria2SOCKSUDP(t,address,udpEcho.LocalAddr().(*net.UDPAddr))
  relay.mu.Lock();after:=relay.received[relay.active];relay.mu.Unlock();if after<=before{t.Fatal("no application exchange on alternate port")}
  t.Logf("MIRZA_HY2_AUTO_HOP=PASS server=%s mode=%s",server,mode)
 })}}
}
