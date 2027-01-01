// Compare the installed quic-go packet path on both endpoints. No proxy layer.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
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
	var total,duplicates,deliveries atomic.Int64
	var count int64
	if !tx {
		// Track identities independently of arrival order. The bitmap is
		// owned by the one consumer and grows without limiting the sender.
		seen:=make([]uint64,1<<16)
		go func(){
			check(c.R1ConsumeDatagrams(ctx,func(frames [][]byte) error {
				fresh:=0
				for _,d:=range frames {
					if len(d)!=size {return fmt.Errorf("DATAGRAM length changed")}
					id:=binary.LittleEndian.Uint64(d)
					if binary.LittleEndian.Uint64(d[size-8:]) != ^id {return fmt.Errorf("DATAGRAM marker mismatch")}
					idx:=int(id>>6)
					for idx>=len(seen) {seen=append(seen,make([]uint64,len(seen))...)}
					bit:=uint64(1)<<(id&63)
					if seen[idx]&bit!=0 {duplicates.Add(1); continue}
					seen[idx]|=bit
					fresh++
				}
				total.Add(int64(fresh*size))
				deliveries.Add(1)
				return nil
			}))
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
			id:=uint64(count/size)
			for len(data)>0 {
				binary.LittleEndian.PutUint64(data,id)
				binary.LittleEndian.PutUint64(data[size-8:size],^id)
				id++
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
	if !tx {fmt.Printf("UNIQUE %d DUPLICATES %d DELIVERIES %d\n",count/size,duplicates.Load(),deliveries.Load())}
	gs,gr,out,in:=q.LabCounts()
	fmt.Printf("GROUPS %d %d %d %d\n",gs-g0,gr-r0,out-o0,in-i0)
	fmt.Printf("DROPS %d\n",q.R1QueueDrops()-d0)
	fmt.Printf("INGRESS %d MALLOCS %d\n",q.R1IngressDrops()-iDrops,objectsEnd-objects)
	fmt.Printf("RESULT %d %.5f %d\n",count,cpuEnd-cpu,allocEnd-alloc)
	time.Sleep(time.Second)
}
