//go:build linux

package udp

import (
	"net"
	"testing"
	"time"

	"github.com/sagernet/quic-go/internal/protocol"
)

func TestR1NativeWriteBatch(t *testing.T) {
	for _,connected:=range []bool{false,true} {
		name:="unconnected"
		if connected {name="connected"}
		t.Run(name,func(t *testing.T){
			t.Setenv("QUIC_GO_DISABLE_GSO","true")
			receiver,err:=net.ListenUDP("udp4",&net.UDPAddr{IP:net.IPv4(127,0,0,1)})
			if err!=nil {t.Fatal(err)}
			defer receiver.Close()
			addr:=receiver.LocalAddr().(*net.UDPAddr)
			var sender *net.UDPConn
			if connected {sender,err=net.DialUDP("udp4",nil,addr)} else {sender,err=net.ListenUDP("udp4",&net.UDPAddr{IP:net.IPv4(127,0,0,1)})}
			if err!=nil {t.Fatal(err)}
			defer sender.Close()
			var pc net.PacketConn=sender
			if connected {pc=WrapConnected(sender)}
			conn,err:=Wrap(pc,false,1500)
			if err!=nil {t.Fatal(err)}
			raw,ok:=conn.(*oobConn)
			if !ok || !raw.R1CanWriteBatch() {t.Fatal("native IPv4 batch path unavailable")}
			if raw.Capabilities().GSO {t.Fatal("GSO still enabled")}
			input:=[][]byte{[]byte("one"),[]byte("longer"),[]byte("x")}
			beforeGroups,beforePackets:=R1MMSGGroups.Load(),R1MMSGPackets.Load()
			n,err:=raw.R1WriteBatch(input,addr,nil,protocol.ECNUnsupported)
			if err!=nil || n!=len(input) {t.Fatal(n,err)}
			if R1MMSGGroups.Load()-beforeGroups!=1 || R1MMSGPackets.Load()-beforePackets!=uint64(len(input)) {t.Fatal("group counters not recorded") }
			if err=receiver.SetReadDeadline(time.Now().Add(time.Second));err!=nil {t.Fatal(err)}
			buf:=make([]byte,1500)
			for _,want:=range input {
				n,_,err:=receiver.ReadFromUDP(buf)
				if err!=nil || string(buf[:n])!=string(want) {t.Fatal(n,err,string(buf[:n]),string(want))}
			}
		})
	}
}
