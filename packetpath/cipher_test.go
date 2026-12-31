package r1packet

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	"golang.org/x/net/ipv4"
)

func TestR1EncryptedBoundary(t *testing.T){
	peer,err:=net.ListenUDP("udp4",&net.UDPAddr{IP:net.IPv4(127,0,0,1)})
	if err!=nil{t.Fatal(err)}
	defer peer.Close()
	s,err:=net.DialUDP("udp4",nil,peer.LocalAddr().(*net.UDPAddr))
	if err!=nil{t.Fatal(err)}
	defer s.Close()
	v:=[]*buf.Buffer{buf.As([]byte("abc")),buf.As([]byte("def")),buf.As([]byte("g")),buf.As(nil),buf.As([]byte("next"))}
	if runEnd(v,0)!=3 || runEnd(v,3)!=4 {t.Fatal("invalid group")}
	w:=cipherWire{Conn:s,batch:ipv4.NewPacketConn(s)}
	for _,mode:=range []int{0,1,2}{
		w.noGSO,w.scalar=mode>0,mode>1
		if err:=w.send(v);err!=nil{t.Fatal(err)}
		peer.SetReadDeadline(time.Now().Add(time.Second))
		for _,b:=range v{
			var p [32]byte
			n,_,e:=peer.ReadFromUDP(p[:])
			if e!=nil || !bytes.Equal(p[:n],b.Bytes()){t.Fatal(mode,n,e)}
		}
	}
}
