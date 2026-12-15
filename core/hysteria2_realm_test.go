//go:build with_mirzaquic_purego && linux && (amd64 || arm64)

package core

import (
 "encoding/binary"
 "encoding/json"
 "fmt"
 "net"
 "net/http"
 "net/http/httptest"
 "strings"
 "sync"
 "testing"
 "time"
)

// Independent, local STUN and rendezvous endpoint. The actual sing-quic
// client and server still perform STUN, SSE, punch, TLS and Hysteria2 auth.
type mqRealmTestControl struct{
 url, stun string
 registered,eventsReady chan struct{}
 onceRegister,onceEvents sync.Once
 events chan []byte
 responses chan []string
 stop chan struct{}
}
func newMQRealmTestControl(t *testing.T)*mqRealmTestControl{
 t.Helper()
 r:=&mqRealmTestControl{registered:make(chan struct{}),eventsReady:make(chan struct{}),events:make(chan []byte,1),responses:make(chan []string,1),stop:make(chan struct{})}
 sock,e:=net.ListenUDP("udp4",&net.UDPAddr{IP:net.IPv4(127,0,0,1)});if e!=nil{t.Fatal(e)}
 r.stun=sock.LocalAddr().String()
 go func(){
  b:=make([]byte,2048)
  for{n,a,e:=sock.ReadFromUDP(b);if e!=nil{return};if n<20||binary.BigEndian.Uint32(b[4:8])!=0x2112a442{continue}
   ip:=a.IP.To4();if ip==nil{continue}
   var out [32]byte;binary.BigEndian.PutUint16(out[0:2],0x0101);binary.BigEndian.PutUint16(out[2:4],12);copy(out[4:20],b[4:20]);binary.BigEndian.PutUint16(out[20:22],0x0020);binary.BigEndian.PutUint16(out[22:24],8);out[25]=1;binary.BigEndian.PutUint16(out[26:28],uint16(a.Port)^0x2112)
   for i:=0;i<4;i++{out[28+i]=ip[i]^out[4+i]};_,_=sock.WriteToUDP(out[:],a)
  }
 }()
 srv:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,q *http.Request){
  path:=strings.TrimSuffix(q.URL.Path,"/")
  w.Header().Set("Content-Type","application/json")
  switch{
  case path=="/v1/test"&&q.Method==http.MethodPost:
   var body struct{Addresses []string `json:"addresses"`};if json.NewDecoder(q.Body).Decode(&body)!=nil||len(body.Addresses)==0{http.Error(w,"bad addresses",400);return}
   _=json.NewEncoder(w).Encode(map[string]any{"session_id":"test-session","ttl":60});r.onceRegister.Do(func(){close(r.registered)})
  case path=="/v1/test"&&q.Method==http.MethodDelete:w.WriteHeader(204)
  case path=="/v1/test/heartbeat":_=json.NewEncoder(w).Encode(map[string]int{"ttl":60})
  case path=="/v1/test/events":
   w.Header().Set("Content-Type","text/event-stream");w.WriteHeader(200);f:=w.(http.Flusher);f.Flush();r.onceEvents.Do(func(){close(r.eventsReady)})
   for{select{case b:=<-r.events:fmt.Fprintf(w,"event: punch\ndata: %s\n\n",b);f.Flush();case <-q.Context().Done():return;case <-r.stop:return}}
  case path=="/v1/test/connect":
   var body struct{Addresses []string `json:"addresses"`;Nonce string `json:"nonce"`;Obfs string `json:"obfs"`}
   if json.NewDecoder(q.Body).Decode(&body)!=nil||len(body.Addresses)==0{http.Error(w,"bad connect",400);return}
   b,_:=json.Marshal(body);select{case r.events<-b:case <-q.Context().Done():return;case <-r.stop:return}
   select{case addresses:=<-r.responses:body.Addresses=addresses;_=json.NewEncoder(w).Encode(body);case <-q.Context().Done():return;case <-r.stop:return}
  case strings.HasPrefix(path,"/v1/test/connects/"):
   var body struct{Addresses []string `json:"addresses"`};if json.NewDecoder(q.Body).Decode(&body)!=nil||len(body.Addresses)==0{http.Error(w,"bad response",400);return}
   select{case r.responses<-body.Addresses:w.WriteHeader(204);case <-q.Context().Done():return;case <-r.stop:return}
  default:http.NotFound(w,q)
  }
 }))
 r.url=srv.URL
 t.Cleanup(func(){close(r.stop);_=sock.Close();srv.Close()})
 return r
}
func(r *mqRealmTestControl) options()map[string]any{return map[string]any{"server_url":r.url,"token":"test-token","realm_id":"test","stun_servers":[]string{r.stun},"ip_version":4}}
func(r *mqRealmTestControl) wait(t *testing.T){
 t.Helper();deadline:=time.NewTimer(15*time.Second);defer deadline.Stop()
 select{case <-r.registered:case <-deadline.C:t.Fatal("Realm did not register")}
 select{case <-r.eventsReady:case <-deadline.C:t.Fatal("Realm did not open event stream")}
}
