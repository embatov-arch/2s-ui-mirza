//go:build linux && cgo && with_ngtcp2 && with_quic

package transport

// The Go HTTP/3 server is an independent interoperability fixture only.
// Production native packages must not import either Go QUIC implementation.
import (
 "bytes"
 "context"
 "crypto/ecdsa"
 "crypto/elliptic"
 "crypto/rand"
 "crypto/tls"
 "crypto/x509"
 "encoding/base64"
 "encoding/pem"
 "fmt"
 "io"
 "math/big"
 "net"
 "net/http"
 "os"
 "path/filepath"
 "sync"
 "testing"
 "time"

 "github.com/sagernet/quic-go/http3"
)

func interopCertificate(t *testing.T) (string, tls.Certificate) {
 t.Helper()
 key,err:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader);if err!=nil{t.Fatal(err)}
 cert:=&x509.Certificate{SerialNumber:big.NewInt(1),DNSNames:[]string{"doh.test"},NotBefore:time.Now().Add(-time.Hour),NotAfter:time.Now().Add(time.Hour),KeyUsage:x509.KeyUsageDigitalSignature|x509.KeyUsageCertSign,ExtKeyUsage:[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},IsCA:true,BasicConstraintsValid:true}
 der,err:=x509.CreateCertificate(rand.Reader,cert,cert,&key.PublicKey,key);if err!=nil{t.Fatal(err)}
 ca:=filepath.Join(t.TempDir(),"ca.pem")
 if err=os.WriteFile(ca,pem.EncodeToMemory(&pem.Block{Type:"CERTIFICATE",Bytes:der}),0600);err!=nil{t.Fatal(err)}
 return ca,tls.Certificate{Certificate:[][]byte{der},PrivateKey:key}
}

func TestNativeDoH3Interop(t *testing.T){
 ca,cert:=interopCertificate(t)
 sock,err:=net.ListenUDP("udp4",&net.UDPAddr{IP:net.IPv4(127,0,0,1)});if err!=nil{t.Fatal(err)}
 defer sock.Close()
 srv:=&http3.Server{TLSConfig:http3.ConfigureTLSConfig(&tls.Config{Certificates:[]tls.Certificate{cert}}),
 Handler:http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if r.URL.Path=="/reject"{w.WriteHeader(503);return}
  if r.URL.Path!="/dns-query"{w.WriteHeader(404);return}
  var data []byte;var e error
  if r.Method=="POST"{data,e=io.ReadAll(io.LimitReader(r.Body,65536))}else if r.Method=="GET"{data,e=base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))}else{e=fmt.Errorf("bad method")}
  if e!=nil||len(data)<12{w.WriteHeader(400);return}
  w.Header().Set("Content-Type","application/dns-message")
  _,_=w.Write(data)
 })}
 done:=make(chan error,1)
 go func(){done<-srv.Serve(sock)}()
 defer func(){_ = srv.Close();_ = sock.Close();<-done}()
 udp,err:=net.DialUDP("udp4",nil,sock.LocalAddr().(*net.UDPAddr));if err!=nil{t.Fatal(err)}
 defer udp.Close()
 file,err:=ConnectedUDPFile(udp);if err!=nil{t.Fatal(err)}
 ctx,cancel:=context.WithTimeout(context.Background(),20*time.Second);defer cancel()
 conn,err:=DialDoH3(ctx,file,ca,"doh.test");if err!=nil{t.Fatal(err)}
 defer conn.Close()
 // GET and POST concurrently on one native connection; independent streams
 // must not share response status, body storage or request lifetimes.
 var wg sync.WaitGroup
 errs:=make(chan error,8)
 for i:=0;i<8;i++{wg.Add(1);go func(i int){
  defer wg.Done()
  method:="POST";size:=12000+i
  if i%2==0{method="GET";size=64+i}
  wire:=make([]byte,size);for j:=range wire{wire[j]=byte(i+j)}
  out,e:=conn.ExchangeDoH3(ctx,"doh.test","/dns-query?test=1",method,wire)
  if e!=nil{errs<-e;return}
  if !bytes.Equal(out,wire){errs<-fmt.Errorf("response mismatch for %s: %d/%d",method,len(out),len(wire))}
 }(i)}
 wg.Wait();close(errs)
 for e:=range errs{t.Error(e)}
 if t.Failed(){return}
 query:=make([]byte,12)
 if _,err=conn.ExchangeDoH3(ctx,"doh.test","/reject","POST",query);err==nil{t.Fatal("HTTP 503 accepted")}
 out,err:=conn.ExchangeDoH3(ctx,"doh.test","/dns-query","POST",query)
 if err!=nil||!bytes.Equal(out,query){t.Fatalf("connection unusable after rejected request: %v",err)}
}
