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

// Each client source tuple gets a distinct real upstream UDP socket. This
// emulates port forwarding with source port changes, without privileges.
// Once a fresh source arrives the earlier mapping is blocked in both directions.
type rebindRelay struct {
 fronts [2]*net.UDPConn
 mu sync.Mutex
 entries map[string]*net.UDPConn
 active string
 changes int
 closed bool
 server *net.UDPAddr
}
func newRebindRelay(t *testing.T,serverPort int)*rebindRelay{
 t.Helper()
 r:=&rebindRelay{entries:make(map[string]*net.UDPConn),server:&net.UDPAddr{IP:net.IPv4(127,0,0,1),Port:serverPort}}
 t.Cleanup(func(){r.mu.Lock();r.closed=true;for _,u:=range r.entries{_ = u.Close()};r.mu.Unlock();for _,f:=range r.fronts{if f!=nil{_ = f.Close()}}})
 for i:=range r.fronts{
  f,e:=net.ListenUDP("udp4",&net.UDPAddr{IP:net.IPv4(127,0,0,1)});if e!=nil{t.Fatal(e)};r.fronts[i]=f
  go r.read(f,i)
 }
 return r
}
func(r *rebindRelay) read(f *net.UDPConn,i int){
 b:=make([]byte,65535)
 for{n,a,e:=f.ReadFromUDP(b);if e!=nil{return}
  k:=fmt.Sprintf("%d/%s",i,a.String())
  r.mu.Lock();if r.closed{r.mu.Unlock();return}
  u:=r.entries[k]
  if u==nil{
   u,e=net.DialUDP("udp4",nil,r.server);if e!=nil{r.mu.Unlock();return}
   r.entries[k]=u;if r.active!=""{r.changes++};r.active=k
   go r.reply(f,u,a,k)
  }
  active:=r.active==k;r.mu.Unlock()
  if active{if _,e=u.Write(b[:n]);e!=nil{return}}
 }
}
func(r *rebindRelay) reply(f,u *net.UDPConn,a *net.UDPAddr,k string){
 b:=make([]byte,65535)
 for{n,e:=u.Read(b);if e!=nil{return};r.mu.Lock();active:=r.active==k&&!r.closed;r.mu.Unlock();if active{if _,e=f.WriteToUDP(b[:n],a);e!=nil{return}}}
}
func(r *rebindRelay) count()int{r.mu.Lock();defer r.mu.Unlock();return r.changes}
func(r *rebindRelay) ports()[]string{a:=make([]string,2);for i,f:=range r.fronts{p:=f.LocalAddr().(*net.UDPAddr).Port;a[i]=fmt.Sprintf("%d:%d",p,p)};return a}

func TestMirzaHysteria2OriginalClientRebind(t *testing.T){
 target:=echoServer(t);cert,key:=writeTestCert(t)
 udpEcho,e:=net.ListenUDP("udp4",&net.UDPAddr{IP:net.IPv4(127,0,0,1)});if e!=nil{t.Fatal(e)};t.Cleanup(func(){_ = udpEcho.Close()})
 go func(){b:=make([]byte,65535);for{n,a,e:=udpEcho.ReadFromUDP(b);if e!=nil{return};_,_=udpEcho.WriteToUDP(b[:n],a)}}()
 for _,mode:=range []string{"plain","salamander","gecko"}{t.Run(mode,func(t *testing.T){
  t.Setenv("MQ_HYSTERIA2_SERVER","1");t.Setenv("MQ_HYSTERIA2_CLIENT","0")
  var serverPort int
  apply:=func(x map[string]any){if mode!="plain"{x["obfs"]=map[string]any{"type":mode,"password":"interop"}}}
  startTestCore(t,func()map[string]any{serverPort=freeUDPPort(t);in:=map[string]any{"type":"hysteria2","tag":"hy2-in","listen":"127.0.0.1","listen_port":serverPort,"users":[]any{map[string]any{"name":"u","password":"p"}},"up_mbps":100,"down_mbps":100,"tls":map[string]any{"enabled":true,"alpn":[]string{"h3"},"certificate_path":cert,"key_path":key}};apply(in);return map[string]any{"log":map[string]any{"level":"debug"},"inbounds":[]any{in},"outbounds":[]any{map[string]any{"type":"direct","tag":"direct"}}}})
  relay:=newRebindRelay(t,serverPort);var mixedPort int
  startTestCore(t,func()map[string]any{mixedPort=freeTCPPort(t);out:=map[string]any{"type":"hysteria2","tag":"out","disable_chrome_parrot":true,"server":"127.0.0.1","server_port":relay.fronts[0].LocalAddr().(*net.UDPAddr).Port,"server_ports":relay.ports(),"hop_interval":"5s","password":"p","up_mbps":100,"down_mbps":100,"tls":map[string]any{"enabled":true,"server_name":"t.example.com","alpn":[]string{"h3"},"certificate_path":cert}};apply(out);return map[string]any{"log":map[string]any{"level":"debug"},"inbounds":[]any{map[string]any{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":mixedPort}},"outbounds":[]any{out}}})
  addr:=net.JoinHostPort("127.0.0.1",strconv.Itoa(mixedPort));socks,e:=proxy.SOCKS5("tcp",addr,nil,proxy.Direct);if e!=nil{t.Fatal(e)}
  c,e:=socks.Dial("tcp",target.String());if e!=nil{t.Fatal(e)};defer c.Close()
  echo:=func(i int){_ = c.SetDeadline(time.Now().Add(4*time.Second));p:=bytes.Repeat([]byte{byte(i),43,99,77},1024);if _,e:=c.Write(p);e!=nil{t.Fatalf("stream write %d changes=%d: %v",i,relay.count(),e)};b:=make([]byte,len(p));if _,e:=io.ReadFull(c,b);e!=nil||!bytes.Equal(b,p){t.Fatalf("stream echo %d changes=%d: %v",i,relay.count(),e)}}
  echo(0);mirzaHysteria2SOCKSUDP(t,addr,udpEcho.LocalAddr().(*net.UDPAddr))
  end:=time.Now().Add(14*time.Second)
  for i:=1;relay.count()<2&&time.Now().Before(end);i++{echo(i);time.Sleep(100*time.Millisecond)}
  if n:=relay.count();n<2{t.Fatalf("expected two real source port changes, got %d",n)}
  for i:=100;i<104;i++{echo(i)}
  mirzaHysteria2SOCKSUDP(t,addr,udpEcho.LocalAddr().(*net.UDPAddr))
  t.Logf("MIRZA_HY2_SOURCE_REBIND=PASS mode=%s changes=%d",mode,relay.count())
 })}
}
