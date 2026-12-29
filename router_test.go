package zeptun

import (
 "context"
 "github.com/sagernet/sing/common/bufio"
 "github.com/sagernet/sing/common/canceler"
 N "github.com/sagernet/sing/common/network"
	"bytes"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/sys/unix"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
)

func TestR1Policy(t *testing.T) {
	for _, cfg := range []string{
		`{"route":{"rules":[{"action":"sniff"}]}}`,
		`{"route":{"rules":[{"action":"route","override_port":8080}]}}`,
		`{"dns":{"reverse_mapping":true}}`,
		`{"outbounds":[{"type":"selector"}]}`,
	} {
		if plainPolicy([]byte(cfg)) {
			t.Fatalf("incorrect direct shortcut for %s", cfg)
		}
	}
	if !plainPolicy([]byte(`{"route":{"rules":[{"port":443,"action":"route","outbound":"proxy"}]}}`)) {
		t.Fatal("port policy")
	}
	if validateDevice([]byte(`{"stack":{"mode":"system"}}`)) == nil {
		t.Fatal("accepted kernel bypass")
	}
}

func TestR1PacketFrames(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pair[0])
	f := os.NewFile(uintptr(pair[1]), "test")
	peer, err := net.FileConn(f)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	dst := M.SocksaddrFrom(netip.MustParseAddr("192.0.2.1"), 443)
	p := &packets{c: peer.(*net.UnixConn), dst: dst}
	if err = p.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, frame := range [][]byte{{0, 3, 1, 2, 3, 4, 5, 6, 7}, {0, 0}} {
		if err = unix.Send(pair[0], frame, unix.MSG_NOSIGNAL); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range [][]byte{{1, 2, 3}, {4, 5, 6}, {7}, {}} {
		b := buf.NewPacket()
		got, err := p.ReadPacket(b)
		if err != nil || got != dst || !bytes.Equal(b.Bytes(), want) {
			t.Fatalf("read: %v %v %x", err, got, b.Bytes())
		}
		if err = p.WritePacket(b, dst); err != nil {
			t.Fatal(err)
		}
		raw := make([]byte, 16)
		n, err := unix.Read(pair[0], raw)
		if err != nil || n < 1 || raw[0] != 1 || !bytes.Equal(raw[1:n], want) {
			t.Fatalf("reply: %d %v", n, err)
		}
	}
}

func TestR1Batch(t *testing.T) {
 pair,err:=unix.Socketpair(unix.AF_UNIX,unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK,0)
 if err!=nil{t.Fatal(err)}
 defer unix.Close(pair[0])
 f:=os.NewFile(uintptr(pair[1]),"batch")
 peer,err:=net.FileConn(f)
 f.Close()
 if err!=nil{t.Fatal(err)}
 dst:=M.SocksaddrFrom(netip.MustParseAddr("192.0.2.1"),443)
 p:=&packets{c:peer.(*net.UnixConn),dst:dst}
 _,wrapped:=canceler.NewPacketConn(context.Background(),p,2*time.Second)
 defer wrapped.Close()
 reader,ok:=bufio.CreatePacketBatchReadWaiter(wrapped)
 if !ok{t.Fatal("reader hidden by timeout")}
 writer,ok:=bufio.CreatePacketBatchWriter(wrapped)
 if !ok{t.Fatal("writer hidden by timeout")}
 reader.InitializeReadWaiter(N.ReadWaitOptions{BatchSize:2,FrontHeadroom:4,RearHeadroom:2})
 for _,data:=range [][]byte{{0,3,1,2,3,4,5,6,7},{0,0},{0,0,9}}{
  if err:=unix.Send(pair[0],data,unix.MSG_NOSIGNAL);err!=nil{t.Fatal(err)}
 }
 want:=[][]byte{{1,2,3},{4,5,6},{7},{},{9}}
 for pos:=0;pos<len(want); {
  bs,ds,err:=reader.WaitReadPackets()
  if err!=nil||len(bs)<1||len(bs)>2||len(ds)!=len(bs){t.Fatalf("batch %v %d",err,len(bs))}
  for i,b:=range bs {
   if ds[i]!=dst||b.Start()<4||b.FreeLen()<2||!bytes.Equal(b.Bytes(),want[pos+i]){t.Fatal("batch payload or headroom")}
  }
  if err=writer.WritePacketBatch(bs,ds);err!=nil{t.Fatal(err)}
  for range bs {
   var v [16]byte
   n,err:=unix.Read(pair[0],v[:])
   if err!=nil||n<1||v[0]!=1||!bytes.Equal(v[1:n],want[pos]){t.Fatalf("reply %d: %v",pos,err)}
   pos++
  }
 }
 if err:=unix.Send(pair[0],[]byte{1},unix.MSG_NOSIGNAL);err!=nil{t.Fatal(err)}
 if _,_,err:=reader.WaitReadPackets();err==nil{t.Fatal("accepted malformed header")}
}

func TestR1BatchPressure(t *testing.T) {
 pair,err:=unix.Socketpair(unix.AF_UNIX,unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC,0)
 if err!=nil{t.Fatal(err)}
 defer unix.Close(pair[0])
 if err=unix.SetsockoptInt(pair[1],unix.SOL_SOCKET,unix.SO_SNDBUF,4096);err!=nil{t.Fatal(err)}
 f:=os.NewFile(uintptr(pair[1]),"pressure")
 peer,err:=net.FileConn(f)
 f.Close()
 if err!=nil{t.Fatal(err)}
 defer peer.Close()
 dst:=M.SocksaddrFrom(netip.MustParseAddr("192.0.2.1"),443)
 p:=&packets{c:peer.(*net.UnixConn),dst:dst}
 if err=p.SetWriteDeadline(time.Now().Add(2*time.Second));err!=nil{t.Fatal(err)}
 if err=unix.SetsockoptTimeval(pair[0],unix.SOL_SOCKET,unix.SO_RCVTIMEO,&unix.Timeval{Sec:3});err!=nil{t.Fatal(err)}
 bs:=make([]*buf.Buffer,97)
 ds:=make([]M.Socksaddr,len(bs))
 for i:=range bs {
  bs[i]=buf.NewSize(800)
  bs[i].Extend(800)[0]=byte(i)
  ds[i]=dst
 }
 done:=make(chan error,1)
 go func(){ done<-p.WritePacketBatch(bs,ds) }()
 time.Sleep(10*time.Millisecond)
 var packet [802]byte
 for i:=range bs {
  n,err:=unix.Read(pair[0],packet[:])
  if err!=nil||n!=801||packet[0]!=1||packet[1]!=byte(i){t.Fatalf("out of order or lost: %d %d %v",i,n,err)}
 }
 if err=<-done;err!=nil{t.Fatal(err)}
}
