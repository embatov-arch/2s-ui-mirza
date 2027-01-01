// Compare the installed quic-go packet path on both endpoints. No proxy layer.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"runtime"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	q "github.com/sagernet/quic-go"
)

const (
	address = "10.202.0.2:47811"
	size = 1100
	batch = 32
)

func check(err error) {
	if err != nil { panic(err) }
}

func usage() (float64, uint64, uint64) {
	var r syscall.Rusage
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	check(syscall.Getrusage(syscall.RUSAGE_SELF, &r))
	return float64(r.Utime.Nano()+r.Stime.Nano())/1e9, m.TotalAlloc, m.Mallocs
}

func main() {
	ctx := context.Background()
	server := os.Args[2]=="server"
	tx := server == (os.Args[4]=="DN")
	ns,err := strconv.ParseInt(os.Args[5],10,64)
	check(err)
	start := time.Unix(0,ns)
	end := start.Add(3*time.Second)
	t := &tls.Config{ServerName:"lab.test",NextProtos:[]string{"h3"},MinVersion:tls.VersionTLS13}
	config := &q.Config{EnableDatagrams:true}
	var c *q.Conn
	if server {
		key,e := tls.LoadX509KeyPair(os.Args[6],os.Args[7])
		check(e)
		t.Certificates=[]tls.Certificate{key}
		pc,e := net.ListenPacket("udp4",address)
		check(e)
		l,e := q.Listen(pc,t,config)
		check(e)
		fmt.Println("READY")
		c,err=l.Accept(ctx)
		check(err)
		_,err=c.ReceiveDatagram(ctx)
		check(err)
	} else {
		crt,e:=os.ReadFile(os.Args[6])
		check(e)
		t.RootCAs=x509.NewCertPool()
		if !t.RootCAs.AppendCertsFromPEM(crt) {panic("certificate")}
		c,err=q.DialAddr(ctx,address,t,config)
		check(err)
		check(c.SendDatagram([]byte{1}))
	}
	if !c.ConnectionState().GSO || time.Now().After(start) {panic("GSO unavailable or late setup")}
	var total atomic.Int64
	var count int64
	if !tx {
		go func(){
			var frames [][]byte
			for {
				v,e:=c.R1ReceiveDatagrams(ctx,frames)
				check(e)
				for _,d:=range v {if len(d)!=size {panic("DATAGRAM length changed")}}
				total.Add(int64(len(v)*size))
				frames=v
			}
		}()
	}
	time.Sleep(time.Until(start))
	g0,r0,o0,i0 := q.LabCounts()
	d0:=q.R1QueueDrops()
	iDrops:=q.R1IngressDrops()
	cpu,alloc,objects:=usage()
	if tx {
		for time.Now().Before(end) {
			b:=q.NewR1DatagramBatch(batch)
			data:=b.R1Storage(size*batch)
			for len(data)>0 {
				b.Append(data[:size:size])
				data=data[size:]
			}
			smaller,e:=c.R1QueueDatagrams(ctx,b)
			check(e)
			if smaller!=0 {panic("path too small")}
			count+=size*batch
		}
	} else {
		time.Sleep(time.Until(end.Add(150*time.Millisecond)))
		count=total.Load()
	}
	cpuEnd,allocEnd,objectsEnd:=usage()
	gs,gr,out,in:=q.LabCounts()
	fmt.Printf("GROUPS %d %d %d %d\n",gs-g0,gr-r0,out-o0,in-i0)
	fmt.Printf("DROPS %d\n",q.R1QueueDrops()-d0)
	fmt.Printf("INGRESS %d MALLOCS %d\n",q.R1IngressDrops()-iDrops,objectsEnd-objects)
	fmt.Printf("RESULT %d %.5f %d\n",count,cpuEnd-cpu,allocEnd-alloc)
	time.Sleep(time.Second)
}
