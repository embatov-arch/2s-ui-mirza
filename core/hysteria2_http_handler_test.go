//go:build with_mirzaquic_purego && linux && (amd64 || arm64)

package core

import (
 "context"
 "crypto/tls"
 "crypto/x509"
 "fmt"
 "io"
 "net/http"
 "net/http/httptest"
 "os"
 "path/filepath"
 "strings"
 "testing"
 "time"

 "github.com/sagernet/quic-go/http3"
)

func TestMirzaHysteria2HTTPHandler(t *testing.T){
 t.Setenv("MQ_HYSTERIA2_SERVER","1")
 cert,key:=writeTestCert(t)
 pem,e:=os.ReadFile(cert);if e!=nil{t.Fatal(e)}
 roots:=x509.NewCertPool();if !roots.AppendCertsFromPEM(pem){t.Fatal("certificate PEM")}
 dir:=t.TempDir()
 if e=os.WriteFile(filepath.Join(dir,"index.html"),[]byte("local file fixture"),0600);e!=nil{t.Fatal(e)}
 upstream:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  b,e:=io.ReadAll(r.Body);if e!=nil{http.Error(w,"read failed",500);return}
  w.Header().Set("X-Fixture","proxy")
  _,_=fmt.Fprintf(w,"local proxy fixture: %s %s %s",r.Method,r.URL.Path,b)
 }));defer upstream.Close()
 for _,tc:=range []struct{name string;settings map[string]any;want string;code int}{
  {"default",nil,"404 page not found",404},
  {"string",map[string]any{"type":"string","content":"local string fixture"},"local string fixture",200},
  {"file",map[string]any{"type":"file","directory":dir},"local file fixture",200},
  {"proxy",map[string]any{"type":"proxy","url":upstream.URL,"rewrite_host":true},"local proxy fixture: GET / ",200},
 }{
  t.Run(tc.name,func(t *testing.T){
   port:=freeUDPPort(t)
   startTestCore(t,func()map[string]any{
    in:=map[string]any{"type":"hysteria2","tag":"hy2-in","listen":"127.0.0.1","listen_port":port,"users":[]any{map[string]any{"name":"u","password":"p"}},"tls":map[string]any{"enabled":true,"alpn":[]string{"h3"},"certificate_path":cert,"key_path":key}}
    if tc.settings!=nil{in["masquerade"]=tc.settings}
    return map[string]any{"log":map[string]any{"disabled":true},"inbounds":[]any{in},"outbounds":[]any{map[string]any{"type":"direct","tag":"direct"}}}
   })
   tr:=&http3.Transport{TLSClientConfig:&tls.Config{RootCAs:roots,ServerName:"t.example.com",NextProtos:[]string{"h3"}}};defer tr.Close()
   client:=&http.Client{Transport:tr,Timeout:10*time.Second}
   base:=fmt.Sprintf("https://127.0.0.1:%d",port)
   request:=func(method,path,host,password,body string)(int,string,http.Header){
    t.Helper();r,e:=http.NewRequestWithContext(context.Background(),method,base+path,strings.NewReader(body));if e!=nil{t.Fatal(e)}
    if host!=""{r.Host=host};if password!=""{r.Header.Set("Hysteria-Auth",password)}
    res,e:=client.Do(r);if e!=nil{t.Fatal(e)};defer res.Body.Close()
    b,e:=io.ReadAll(res.Body);if e!=nil{t.Fatal(e)}
    return res.StatusCode,string(b),res.Header
   }
   status,body,_:=request("GET","/","","","")
   if status!=tc.code||!strings.Contains(body,tc.want){t.Fatalf("GET: status=%d body=%q",status,body)}
   status,body,header:=request("POST","/auth","hysteria","wrong","fixture body")
   if status==233||header.Get("Hysteria-UDP")!=""{t.Fatal("invalid authentication accepted")}
   if tc.name=="proxy"&&(status!=200||body!="local proxy fixture: POST /auth fixture body"||header.Get("X-Fixture")!="proxy"){t.Fatalf("proxy POST: status=%d body=%q header=%v",status,body,header)}
   if tc.name=="string"&&(status!=200||body!=tc.want){t.Fatalf("string rejected auth: %d %q",status,body)}
   status,_,header=request("POST","/auth","hysteria","p","")
   if status!=233||header.Get("Hysteria-UDP")!="true"{t.Fatalf("valid auth after rejection: %d %v",status,header)}
   status,body,_=request("GET","/","","","")
   if status!=tc.code||!strings.Contains(body,tc.want){t.Fatalf("GET after auth: status=%d body=%q",status,body)}
   t.Logf("MIRZA_HY2_HTTP_HANDLER=PASS mode=%s",tc.name)
  })
 }
}
