//go:build linux && cgo && with_ngtcp2

package transport

import (
 "bytes"
 "context"
 "crypto/ecdsa"
 "crypto/elliptic"
 "crypto/rand"
 "crypto/x509"
 "encoding/pem"
 "errors"
 "fmt"
 "io"
 "math/big"
 "net"
 "os"
 "path/filepath"
 "testing"
 "time"
)

// Both ends use the same C engine. The fixture supplies authentication and
// echoes application bytes; no legacy server or proxy implementation.
func TestNativeHysteria2ServerJumbo(t *testing.T){
 key,err:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader);if err!=nil{t.Fatal(err)}
 cert:=&x509.Certificate{SerialNumber:big.NewInt(1),DNSNames:[]string{"native.test"},NotBefore:time.Now().Add(-time.Hour),NotAfter:time.Now().Add(time.Hour),KeyUsage:x509.KeyUsageDigitalSignature|x509.KeyUsageCertSign,ExtKeyUsage:[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},IsCA:true,BasicConstraintsValid:true}
 der,err:=x509.CreateCertificate(rand.Reader,cert,cert,&key.PublicKey,key);if err!=nil{t.Fatal(err)}
 keyDER,err:=x509.MarshalPKCS8PrivateKey(key);if err!=nil{t.Fatal(err)}
 certPath,keyPath:=filepath.Join(t.TempDir(),"cert.pem"),filepath.Join(t.TempDir(),"key.pem")
 if err=os.WriteFile(certPath,pem.EncodeToMemory(&pem.Block{Type:"CERTIFICATE",Bytes:der}),0600);err!=nil{t.Fatal(err)}
 if err=os.WriteFile(keyPath,pem.EncodeToMemory(&pem.Block{Type:"PRIVATE KEY",Bytes:keyDER}),0600);err!=nil{t.Fatal(err)}
 socket,err:=net.ListenUDP("udp4",&net.UDPAddr{IP:net.IPv4(127,0,0,1)});if err!=nil{t.Fatal(err)}
 defer socket.Close()
 fd,err:=socket.File();if err!=nil{t.Fatal(err)}
 server,err:=NewServerListener(fd,certPath,keyPath,8,32*1024*1024);if err!=nil{t.Fatal(err)}
 ctx,cancel:=context.WithTimeout(context.Background(),25*time.Second)
 type stream struct{request ServerTCPRequest;accepted bool}
 type state struct{streams map[int64]*stream;rasm map[uint32]*Hysteria2Reassembly;seq uint16}
 states:=map[uint64]*state{}
 done:=make(chan error,1)
 go func(){
  defer server.Close()
  defer func(){for _,st:=range states{for _,r:=range st.rasm{r.Close()}}}()
  for ctx.Err()==nil{
   if _,e:=server.Step();e!=nil{done<-e;return}
   if e:=server.Visit(func(s ServerSession)error{
    pass,pending,e:=s.AuthRequest()
    if pending {if e=s.ReplyAuth(e==nil&&pass=="test-secret",true,0,0,true);e!=nil{return e}}
    if !pending&&e!=nil{return e}
    st:=states[s.ID()];if st==nil{st=&state{streams:map[int64]*stream{},rasm:map[uint32]*Hysteria2Reassembly{}};states[s.ID()]=st}
    for {id,ok,e:=s.NextStream();if e!=nil{return e};if !ok{break};st.streams[id]=&stream{}}
    for id,v:=range st.streams{
     if !v.accepted{
      addr,ready,e:=s.ReadRequest(id,&v.request);if e!=nil{return e};if !ready{continue}
      if addr!="192.0.2.1:443"{return fmt.Errorf("wrong TCP destination %s",addr)}
      ok,e:=s.ReplyTCP(id,true,"");if e!=nil{return e};if !ok{return errors.New("fixture response backpressure")};v.accepted=true
     }
     var b [16384]byte
     n,e:=s.Read(id,b[:]);if e!=nil&&e!=io.EOF{return e}
     if n>0 {ok,e:=s.Write(id,b[:n],false);if e!=nil{return e};if !ok{return errors.New("fixture TCP backpressure")}}
     if e==io.EOF {if e=s.Finish(id);e!=nil{return e};delete(st.streams,id)}
    }
    for{
     var b [2048]byte;n,e:=s.ReceiveDatagram(b[:]);if e!=nil{return e};if n==0{break}
     p,e:=ParseHysteria2Datagram(b[:n]);if e!=nil{return e}
     data:=p.Data
     if p.Count>1{
      ras:=st.rasm[p.ID];if ras==nil{ras=&Hysteria2Reassembly{};st.rasm[p.ID]=ras}
      var ready bool;data,ready=ras.Feed(b[:n],uint64(time.Now().UnixMilli()));if !ready{continue}
     }
     st.seq++;if st.seq==0{st.seq++}
     ok,e:=s.SendHysteria2(p.ID,st.seq,p.Address,data);if e!=nil{return e};if !ok{return errors.New("fixture UDP backpressure")}
    }
    return nil
   });e!=nil{done<-e;return}
   // Only the test fixture uses a short sleep; real owner can poll WaitState.
   time.Sleep(time.Millisecond)
  }
  done<-nil
 }()
 defer func(){cancel();if e:=<-done;e!=nil{t.Error(e)}}()
 dial:=func(password string)(*EventConn,error){
  udp,e:=net.DialUDP("udp4",nil,socket.LocalAddr().(*net.UDPAddr));if e!=nil{return nil,e}
  file,e:=ConnectedUDPFile(udp);_ = udp.Close();if e!=nil{return nil,e}
  c,e:=DialEventFileWithMode(ctx,file,certPath,"native.test","h3",BBR,"",false,0,0,true)
  if e!=nil{return nil,e}
  ok,e:=c.AuthenticateHysteria2(ctx,password,0,0,false)
  if e!=nil||!ok{c.Close();if e==nil{e=errors.New("UDP not enabled")};return nil,e}
  return c,nil
 }
 // Auth failure must not grant access. Then two authenticated connections
 // on the same UDP port, with identical Hysteria2 UDP session IDs.
 if bad,e:=dial("bad-secret");e==nil{bad.Close();t.Fatal("invalid password accepted")}
 for client:=0;client<2;client++{
  c,e:=dial("test-secret");if e!=nil{t.Fatal(e)}
  defer c.Close()
  id,e:=c.Open(ctx,false);if e!=nil{t.Fatal(e)}
  request,e:=Hysteria2TCPRequest("192.0.2.1",443);if e!=nil{t.Fatal(e)}
  if _,e=c.Write(ctx,id,request);e!=nil{t.Fatal(e)}
  if e=c.WaitHysteria2Response(ctx,id);e!=nil{t.Fatal(e)}
  payload:=[]byte("native server TCP")
  if _,e=c.Write(ctx,id,payload);e!=nil{t.Fatal(e)}
  got:=make([]byte,len(payload));if _,e=io.ReadFull(ContextStream{Conn:c,ID:id,Context:ctx},got);e!=nil||!bytes.Equal(got,payload){t.Fatalf("TCP echo: %v",e)}
  if e=c.CloseWrite(ctx,id);e!=nil{t.Fatal(e)}
  for i,size:=range []int{1200,4096,4097,8500,65507}{
   wire:=make([]byte,size);for j:=range wire{wire[j]=byte(client+j*31)}
   if e=c.SendHysteria2Datagram(ctx,7,uint16(i+1),"192.0.2.1:443",wire);e!=nil{t.Fatal(e)}
   var ras Hysteria2Reassembly
   for{
    var frame [2048]byte;n,e:=c.ReceiveDatagram(ctx,frame[:]);if e!=nil{ras.Close();t.Fatal(e)}
    p,e:=ParseHysteria2Datagram(frame[:n]);if e!=nil{ras.Close();t.Fatal(e)}
    data:=p.Data
    if p.Count>1{var ready bool;data,ready=ras.Feed(frame[:n],uint64(time.Now().UnixMilli()));if !ready{continue}}
    ras.Close();if p.ID!=7||!bytes.Equal(data,wire){t.Fatalf("native UDP length %d/%d",len(data),size)};break
   }
  }
 }
}
