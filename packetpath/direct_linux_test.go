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

func TestR1NQReadReadyNoWait(t *testing.T) {
    for _,network:=range []string{"udp4","udp6"} {
        t.Run(network,func(t *testing.T) {
            ip:=net.IPv4(127,0,0,1)
            if network=="udp6" {ip=net.IPv6loopback}
            pc,err:=net.ListenUDP(network,&net.UDPAddr{IP:ip})
            if err!=nil {t.Fatal(err)}
            defer pc.Close()
            raw,err:=Wrap(pc,false,1500)
            if err!=nil {t.Fatal(err)}
            c,ok:=raw.(*oobConn)
            if !ok || !c.NQCanPoll() {t.Skip("no native GRO")}
            if err=pc.SetReadDeadline(time.Now().Add(2*time.Second));err!=nil {t.Fatal(err)}
            if _,ready:=c.NQReadReady();ready || c.r1ReadErr!=nil {t.Fatal("empty read blocked or failed",c.r1ReadErr)}
            peer,err:=net.DialUDP(network,nil,pc.LocalAddr().(*net.UDPAddr))
            if err!=nil {t.Fatal(err)}
            defer peer.Close()
            if _,err=peer.Write([]byte("ready"));err!=nil {t.Fatal(err)}
            p,ready:=c.NQReadReady()
            if !ready || string(p.Data)!="ready" {t.Fatal("missed ready UDP message")}
            if c.NQBurst(32) {t.Fatal("lent socket for a single packet")}
            // The first segment is already in p. A short last segment
            // still counts toward the receive vector.
            c.r1.step=100
            c.r1.pending.Data=make([]byte,3000)
            if c.NQBurst(32) {t.Fatal("lent socket for a short isolated group")}
            c.r1.pending.Data=make([]byte,3001)
            if !c.NQBurst(32) {t.Fatal("full vector did not get the socket")}
            c.r1.pending=Packet{}
            c.r1.step=0
            p.Buffer.Release()
            if _,ready=c.NQReadReady();ready || c.r1ReadErr!=nil {t.Fatal("duplicate message or deferred error")}
            if _,err=peer.Write([]byte("ordinary"));err!=nil {t.Fatal(err)}
            p,err=c.ReadPacket()
            if err!=nil || string(p.Data)!="ordinary" {t.Fatal("ordinary reader could not resume",err)}
            p.Buffer.Release()
        })
    }
}
