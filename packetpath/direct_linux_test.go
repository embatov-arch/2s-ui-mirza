//go:build linux

package udp

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/sagernet/quic-go/internal/protocol"
)

func testNQDirectGSO(t *testing.T,raw *oobConn,receiver *net.UDPConn) {
	t.Helper()
	r,err:=Wrap(receiver,false,1500)
	if err!=nil {t.Fatal(err)}
	var oob []byte
	if raw.remoteAddr==nil {
		lo,err:=net.InterfaceByName("lo")
		if err!=nil {t.Fatal(err)}
		info:=PacketInfo{Addr:normalizedAddrPort(receiver.LocalAddr()).Addr(),IfIndex:uint32(lo.Index)}
		oob=info.OOB()
	}
	original:=bytes.Clone(oob)
	segments:=[][]byte{bytes.Repeat([]byte{0x81},100),bytes.Repeat([]byte{0x52},100),[]byte("tail")}
	b:=bytes.Join(segments,nil)
	start:=R1GSOGroups.Load()
	if !raw.R1TryWritePacket(b,receiver.LocalAddr(),oob,100,protocol.ECT0) {t.Fatal("native GSO write rejected")}
	if R1GSOGroups.Load()!=start+1 || !bytes.Equal(oob,original) {t.Fatal("missing GSO group or modified source metadata")}
	if err=receiver.SetReadDeadline(time.Now().Add(time.Second));err!=nil {t.Fatal(err)}
	for _,want:=range segments {
		p,err:=r.ReadPacket()
		if err!=nil {t.Fatal(err)}
		ok:=bytes.Equal(p.Data,want) && p.ECN==protocol.ECT0
		p.Buffer.Release()
		if !ok {t.Fatal("wrong native segment or ECN")}
	}
	single:=[]byte("one control packet")
	if !raw.R1TryWritePacket(single,receiver.LocalAddr(),oob,0,protocol.ECT0) {t.Fatal("single send failed")}
	p,err:=r.ReadPacket()
	if err!=nil {t.Fatal(err)}
	defer p.Buffer.Release()
	if !bytes.Equal(p.Data,single) || p.ECN!=protocol.ECT0 || R1GSOGroups.Load()!=start+1 {
		t.Fatal("single send changed payload, ECN or GSO count")
	}
}

func TestR1NQNativeDirectGSO(t *testing.T) {
	t.Setenv("QUIC_GO_DISABLE_GSO","false")
	for _,network:=range []string{"udp4","udp6"} {
		ip:=net.IPv4(127,0,0,1)
		if network=="udp6" {ip=net.IPv6loopback}
		for _,connected:=range []bool{false,true} {
			name:=network+"/unconnected"
			if connected {name=network+"/connected"}
			t.Run(name,func(t *testing.T){
				r,err:=net.ListenUDP(network,&net.UDPAddr{IP:ip})
				if err!=nil {t.Fatal(err)}
				defer r.Close()
				var s *net.UDPConn
				if connected {s,err=net.DialUDP(network,nil,r.LocalAddr().(*net.UDPAddr))} else {
					s,err=net.ListenUDP(network,&net.UDPAddr{IP:ip})
				}
				if err!=nil {t.Fatal(err)}
				defer s.Close()
				testNQDirectGSO(t,nativeR1Sender(t,s,connected),r)
			})
		}
	}
	t.Run("dual-stack",func(t *testing.T){
		s,err:=net.ListenUDP("udp",&net.UDPAddr{IP:net.IPv6unspecified})
		if err!=nil {t.Fatal(err)}
		defer s.Close()
		raw:=nativeR1Sender(t,s,false)
		for _,network:=range []string{"udp4","udp6","udp4"} {
			ip:=net.IPv4(127,0,0,1)
			if network=="udp6" {ip=net.IPv6loopback}
			r,err:=net.ListenUDP(network,&net.UDPAddr{IP:ip})
			if err!=nil {t.Fatal(err)}
			testNQDirectGSO(t,raw,r)
			r.Close()
		}
	})
}
