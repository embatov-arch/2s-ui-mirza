//go:build linux

package udp

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/sagernet/quic-go/internal/protocol"
)

// Check the actual kernel path, not just the capability flag. Different
// datagram sizes must remain separate, with the selected address family and ECN.
func testR1BatchRoundTrip(t *testing.T, raw *oobConn, receiver *net.UDPConn) {
	t.Helper()
	conn,err:=Wrap(receiver,false,1500)
	if err!=nil {t.Fatal(err)}
	if !raw.Capabilities().ECN || !conn.Capabilities().ECN {t.Fatal("ECN unavailable")}
	if raw.Capabilities().GSO {t.Fatal("GSO still enabled")}
	input:=[][]byte{[]byte("one"),[]byte("longer"),[]byte("x")}
	beforeGroups,beforePackets:=R1MMSGGroups.Load(),R1MMSGPackets.Load()
	var oob []byte
	if raw.remoteAddr==nil {
		lo,err:=net.InterfaceByName("lo")
		if err!=nil {t.Fatal(err)}
		info:=PacketInfo{Addr:normalizedAddrPort(receiver.LocalAddr()).Addr(),IfIndex:uint32(lo.Index)}
		oob=info.OOB()
	}
	original:=bytes.Clone(oob)
	n,err:=raw.R1WriteBatch(input,receiver.LocalAddr(),oob,protocol.ECT0)
	if !bytes.Equal(oob,original) {t.Fatal("packet info mutated")}
	if err!=nil || n!=len(input) {t.Fatal(n,err)}
	if R1MMSGGroups.Load()-beforeGroups!=1 || R1MMSGPackets.Load()-beforePackets!=uint64(len(input)) {t.Fatal("group counters not recorded")}
	if err=receiver.SetReadDeadline(time.Now().Add(time.Second));err!=nil {t.Fatal(err)}
	for _,want:=range input {
		p,err:=conn.ReadPacket()
		if err!=nil {t.Fatal(err)}
		got:=string(p.Data)
		p.Buffer.Release()
		if got!=string(want) || p.ECN!=protocol.ECT0 {t.Fatal("payload or ECN changed",got,string(want),p.ECN)}
	}
}

func nativeR1Sender(t *testing.T, sender *net.UDPConn, connected bool) *oobConn {
	t.Helper()
	var pc net.PacketConn=sender
	if connected {pc=WrapConnected(sender)}
	conn,err:=Wrap(pc,false,1500)
	if err!=nil {t.Fatal(err)}
	raw,ok:=conn.(*oobConn)
	if !ok || !raw.R1CanWriteBatch() {t.Fatal("native batch path unavailable")}
	return raw
}

func TestR1NativeWriteBatch(t *testing.T) {
	t.Setenv("QUIC_GO_DISABLE_GSO","true")
	for _,network:=range []string{"udp4","udp6"} {
		ip:=net.IPv4(127,0,0,1)
		if network=="udp6" {ip=net.IPv6loopback}
		for _,connected:=range []bool{false,true} {
			name:=network+"/unconnected"
			if connected {name=network+"/connected"}
			t.Run(name,func(t *testing.T){
				receiver,err:=net.ListenUDP(network,&net.UDPAddr{IP:ip})
				if err!=nil {t.Fatal(err)}
				defer receiver.Close()
				var sender *net.UDPConn
				if connected {sender,err=net.DialUDP(network,nil,receiver.LocalAddr().(*net.UDPAddr))} else {
					sender,err=net.ListenUDP(network,&net.UDPAddr{IP:ip})
				}
				if err!=nil {t.Fatal(err)}
				defer sender.Close()
				raw:=nativeR1Sender(t,sender,connected)
				if raw.ipv4Socket!=(network=="udp4") {t.Fatal("unexpected socket family")}
				testR1BatchRoundTrip(t,raw,receiver)
			})
		}
	}
	t.Run("dual-stack",func(t *testing.T){
		sender,err:=net.ListenUDP("udp",&net.UDPAddr{IP:net.IPv6unspecified})
		if err!=nil {t.Fatal(err)}
		defer sender.Close()
		raw:=nativeR1Sender(t,sender,false)
		if raw.ipv4Socket {t.Fatal("not a dual-stack socket")}
		for _,network:=range []string{"udp4","udp6","udp4"} {
			ip:=net.IPv4(127,0,0,1)
			if network=="udp6" {ip=net.IPv6loopback}
			receiver,err:=net.ListenUDP(network,&net.UDPAddr{IP:ip})
			if err!=nil {t.Fatal(err)}
			testR1BatchRoundTrip(t,raw,receiver)
			receiver.Close()
		}
	})
}
