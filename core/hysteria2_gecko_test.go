//go:build with_mirzaquic_purego && linux && (amd64 || arm64)

package core

import (
 "bytes"
 "errors"
 "net"
 "syscall"
 "testing"
 "time"

 hy2 "github.com/sagernet/sing-quic/hysteria2"
 "mirzaquic/purego/netbatch"
)

// Physical UDP exchange with the original Gecko API, outside the H3 layer.
// A mixed logical grant must preserve the order of the short/long/short
// packets. Reordered duplicate fragments must reassemble exactly once.
func TestMirzaGeckoWire(t *testing.T) {
 key:=[]byte("gecko-wire-interop")
 rx,e:=net.ListenUDP("udp4",&net.UDPAddr{IP:net.IPv4(127,0,0,1)})
 if e!=nil{t.Fatal(e)};defer rx.Close()
 tx,e:=net.DialUDP("udp4",nil,rx.LocalAddr().(*net.UDPAddr))
 if e!=nil{t.Fatal(e)};defer tx.Close()
 b,_,e:=netbatch.New(tx,false,false);if e!=nil{t.Fatal(e)}
 b.SetSalamander(key);b.SetFragmentCodec(hy2.NewGeckoCodec(key,600,1000))
 legacy:=hy2.NewGeckoCodec(key,600,1000)
 short:=append([]byte{0x40},bytes.Repeat([]byte{0x11},95)...)
 long:=append([]byte{0xc0},bytes.Repeat([]byte{0x5c},1199)...)
 last:=append([]byte{0x41},bytes.Repeat([]byte{0x22},117)...)
 packets:=[]netbatch.Packet{{Data:short},{Data:long},{Data:last}}
 n,e:=b.TrySendLogical(packets);if e!=nil||n!=len(packets){t.Fatal("logical grant",n,e)}
 if e=rx.SetReadDeadline(time.Now().Add(3*time.Second));e!=nil{t.Fatal(e)}
 wireCount:=0
 for i:=0;i<len(packets);{
  buf:=make([]byte,2048);n,addr,e:=rx.ReadFromUDP(buf);if e!=nil{t.Fatal(e)}
  wireCount++
  data,ok:=legacy.Decode(buf[:n],addr);if !ok{continue}
  if !bytes.Equal(data,packets[i].Data){t.Fatalf("wire decode packet %d mismatch",i)};i++
 }
 if wireCount<4{t.Fatalf("no physical fragmentation: %d packets",wireCount)}
 var fragments [][]byte
 if e=legacy.Encode(long,func(p []byte)error{fragments=append(fragments,bytes.Clone(p));return nil});e!=nil{t.Fatal(e)}
 if len(fragments)<2{t.Fatal("legacy failed to fragment")}
 peer:=tx.LocalAddr().(*net.UDPAddr)
 send:=func(p []byte){t.Helper();if _,e:=rx.WriteToUDP(p,peer);e!=nil{t.Fatal(e)}}
 send(fragments[len(fragments)-1]);send(fragments[len(fragments)-1])
 for i:=len(fragments)-2;i>=0;i--{send(fragments[i])}
 got:=0;deadline:=time.Now().Add(3*time.Second)
 for got==0&&time.Now().Before(deadline){
  _,e=b.TryReceive(func(p netbatch.Packet){if !bytes.Equal(p.Data,long){t.Error("native reassembly mismatch")};got++})
  if e!=nil&&!errors.Is(e,syscall.EAGAIN){t.Fatal(e)}
  if got==0{time.Sleep(time.Millisecond)}
 }
 if got!=1{t.Fatalf("expected one reassembled packet, got %d",got)}
 t.Log("MIRZA_GECKO_WIRE=PASS")
}
