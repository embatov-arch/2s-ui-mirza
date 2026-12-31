package r1packet

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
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

type r1PartialBatch struct {
	*ipv4.PacketConn
	t *testing.T
	call int
}

func (b *r1PartialBatch) WriteBatch(v []ipv4.Message,_ int)(int,error){
	b.call++
	switch b.call {
	case 1:
		if len(v)!=3 || len(v[0].OOB)==0 || len(v[1].OOB)==0 ||
			string(bytes.Join(v[0].Buffers,nil))!="abcdefg" {b.t.Fatal("initial groups",v)}
		return 1,unix.EMSGSIZE
	case 2:
		if len(v)!=2 || len(v[0].OOB)!=0 || len(v[1].OOB)!=0 ||
			string(v[0].Buffers[0])!="xxxx" || string(v[1].Buffers[0])!="zzzz" {b.t.Fatal("bad retry",v)}
		return 1,nil
	case 3:
		if len(v)!=1 || len(v[0].OOB)!=0 || string(v[0].Buffers[0])!="zzzz" {b.t.Fatal("replayed prefix",v)}
	case 4:
		if len(v)!=1 || len(v[0].OOB)==0 || string(bytes.Join(v[0].Buffers,nil))!="yyyyywwwww" {b.t.Fatal("GSO lost",v)}
	default:
		b.t.Fatal("unexpected write")
	}
	return len(v),nil
}

func TestR1CipherShortWriteAndMTU(t *testing.T) {
	b:=&r1PartialBatch{t:t}
	w:=cipherWire{batch:b}
	var v []*buf.Buffer
	for _,s:=range []string{"abc","def","g","xxxx","zzzz","yyyyy","wwwww"} {v=append(v,buf.As([]byte(s)))}
	if err:=w.send(v);err!=nil || b.call!=4 || w.noGSO || w.scalar {t.Fatal(err,b.call)}
}
