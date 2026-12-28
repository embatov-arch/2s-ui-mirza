// Linux, one Zeptun instance and one sing-box router per process.
package main

/*
#include <stdlib.h>
#include "zeptun.h"
void bind_box(void);
*/
import "C"

import (
    "context"
    "fmt"
    "io"
    "net/netip"
    "os"
    "os/signal"
    "sync"
    "sync/atomic"
    "syscall"
    "time"
    "unsafe"

    box "github.com/sagernet/sing-box"
    "github.com/sagernet/sing-box/adapter"
    "github.com/sagernet/sing-box/include"
    "flag"
    "github.com/sagernet/sing-box/option"
    M "github.com/sagernet/sing/common/metadata"
    "golang.org/x/sys/unix"
)

var router adapter.Router
var root context.Context
var wg sync.WaitGroup
var tcp,udp,failures atomic.Int64
type pending struct {
    cancel context.CancelFunc
    fd int
}
var mu sync.Mutex
var jobs=make(map[int]*pending)

func fail(err any) int {
    if failures.Add(1)<=5 {fmt.Fprintln(os.Stderr,"BRIDGE ERROR",err)}
    return -1
}

// Transfer one duplicate to Zig. Close the Go wrapper so it no longer polls this socket.
func transfer(c io.Closer) int {
    defer c.Close()
    sc,ok:=c.(syscall.Conn)
    if !ok {return fail(fmt.Sprintf("no raw fd on %T",c))}
    raw,err:=sc.SyscallConn()
    if err!=nil {return fail(err)}
    fd:=-1
    var dupErr error
    err=raw.Control(func(n uintptr){fd,dupErr=unix.FcntlInt(n,unix.F_DUPFD_CLOEXEC,3)})
    if err!=nil || dupErr!=nil {
        if fd>=0 {unix.Close(fd)}
        return fail(fmt.Sprint(err,dupErr))
    }
    if err=unix.SetNonblock(fd,true); err!=nil {unix.Close(fd); return fail(err)}
    return fd
}

// A raw descriptor is valid only for a native direct socket with unchanged destination.
// Everything else, including DNS, sniffing and rejections, uses the full router.
func open(ctx context.Context,meta adapter.InboundContext,framed *C.uint8_t) int {
    var out adapter.Outbound
    if simpleRoutes {
        d:=router.PreMatch(meta,nil)
        if d.Action==adapter.PreMatchContinue && d.Outbound!=nil && d.Outbound.Type()=="direct" {
            out=d.Outbound
        }
    }
    if out==nil {
        fd:=handoff(meta)
        if fd>=0 && meta.Network=="udp" {*framed=1;udp.Add(1)}
        return fd
    }
    directCount.Add(1)
    ctx=adapter.WithContext(ctx,&meta)
    if meta.Network=="udp" {
        c,err:=out.ListenPacket(ctx,meta.Destination)
        if err!=nil {return fail(err)}
        fd:=transfer(c)
        if fd>=0 {udp.Add(1)}
        return fd
    }
    c,err:=out.DialContext(ctx,"tcp",meta.Destination)
    if err!=nil {return fail(err)}
    return transfer(c)
}

//export boxOpen
func boxOpen(proto,family C.uint8_t, src *C.uint8_t, sport C.uint16_t,dst *C.uint8_t,dport C.uint16_t,framed *C.uint8_t) C.int {
    if (family!=4 && family!=6) || (proto!=6 && proto!=17) {return -1}
    *framed=0
    // Copy addresses before returning across the C ABI.
    addr:=func(p *C.uint8_t) netip.Addr {
        if family==4 { return netip.AddrFrom4(*(*[4]byte)(unsafe.Pointer(p))) }
        return netip.AddrFrom16(*(*[16]byte)(unsafe.Pointer(p)))
    }
    from,to:=addr(src),addr(dst)
    m:=adapter.InboundContext{Inbound:"r1",InboundType:"tun",Source:M.SocksaddrFrom(from,uint16(sport)),Destination:M.SocksaddrFrom(to,uint16(dport))}
    if proto==17 {
        m.Network="udp"
        return C.int(open(root,m,framed))
    }
    m.Network="tcp"
    // This pair only signals completion. Payload never passes through it.
    pair,err:=unix.Socketpair(unix.AF_UNIX,unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC,0)
    if err!=nil {return C.int(fail(err))}
    ctx,cancel:=context.WithTimeout(root,6*time.Second)
    j:=&pending{cancel:cancel,fd:-1}
    mu.Lock()
    jobs[pair[0]]=j
    mu.Unlock()
    wg.Add(1)
    go func(){
        defer wg.Done()
        defer cancel()
        defer unix.Close(pair[1])
        fd:=open(ctx,m,nil)
        mu.Lock()
        defer mu.Unlock()
        if jobs[pair[0]]!=j {
            if fd>=0 {unix.Close(fd)}
            return
        }
        j.fd=fd
        // On failed notification, EOF also wakes Zig, which cancels this job.
        _=unix.Send(pair[1],[]byte{1},unix.MSG_NOSIGNAL)
    }()
    return C.int(pair[0])
}

//export boxTake
func boxTake(signalFD,accept C.int) C.int {
    mu.Lock()
    defer mu.Unlock()
    k:=int(signalFD)
    j:=jobs[k]
    if j==nil {return -1}
    delete(jobs,k)
    j.cancel()
    if accept==0 || j.fd<0 {
        if j.fd>=0 {unix.Close(j.fd)}
        return -1
    }
    tcp.Add(1)
    return C.int(j.fd)
}

func check(r C.int) error {
    if r==0 {return nil}
    return fmt.Errorf("zeptun %d %s",int(r),C.GoString(C.zeptun_strerror(r)))
}
func run() error {
    configPath:=flag.String("config","box.json","sing-box JSON config")
    devicePath:=flag.String("device","lab.json","Zeptun JSON config")
    server:=flag.Bool("server",false,"run sing-box only for a test peer")
    flag.Parse()
    data,err:=os.ReadFile(*configPath)
    if err!=nil{return err}
    ctx,cancel:=context.WithCancel(include.Context(context.Background()))
    root=ctx
    defer cancel()
    var opts option.Options
    if err=opts.UnmarshalJSONContext(ctx,data);err!=nil{return err}
    simpleRoutes=plainPolicy(data)
    if !*server && len(opts.Inbounds)!=0 {return fmt.Errorf("client inbounds must be empty: Zeptun owns TUN")}
    stop:=make(chan os.Signal,1)
    signal.Notify(stop,syscall.SIGTERM,os.Interrupt)
    defer signal.Stop(stop)
    b,err:=box.New(box.Options{Context:ctx,Options:opts})
    if err!=nil {return err}
    if err=b.Start();err!=nil {return err}
    defer b.Close()
    router=b.Router()
    if *server {fmt.Println("PEER READY");<-stop;return nil}
    cfg,err:=os.ReadFile(*devicePath)
    if err!=nil {return err}
    if err=validateDevice(cfg);err!=nil{return err}
    text:=C.CString(string(cfg))
    defer C.free(unsafe.Pointer(text))
    var engine *C.Zeptun
    C.bind_box()
    if err=check(C.zeptun_create_from_json(text,C.size_t(len(cfg)),&engine));err!=nil {return err}
    defer func(){
        cancel()
        C.zeptun_destroy(engine)
        wg.Wait()
        mu.Lock()
        defer mu.Unlock()
        for _,j:=range jobs {if j.fd>=0 {unix.Close(j.fd)}}
        fmt.Printf("ROUTER direct=%d routed_tcp=%d routed_udp=%d\n",directCount.Load(),routedTCP.Load(),routedUDP.Load())
        fmt.Printf("BRIDGE tcp=%d udp=%d errors=%d pending=%d\n",tcp.Load(),udp.Load(),failures.Load(),len(jobs))
    }()
    if err=check(C.zeptun_start(engine));err!=nil {return err}
    fmt.Println("READY")
    <-stop
    return check(C.zeptun_stop(engine))
}
func main(){if err:=run();err!=nil {fmt.Fprintln(os.Stderr,err);os.Exit(1)}}
