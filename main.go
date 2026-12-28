// Linux/amd64, single-engine direct benchmark. No general proxy configuration.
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
    "github.com/sagernet/sing-box/adapter/certificate"
    "github.com/sagernet/sing-box/adapter/endpoint"
    "github.com/sagernet/sing-box/adapter/inbound"
    "github.com/sagernet/sing-box/adapter/outbound"
    "github.com/sagernet/sing-box/adapter/service"
    "github.com/sagernet/sing-box/dns"
    "github.com/sagernet/sing-box/dns/transport/local"
    "github.com/sagernet/sing-box/protocol/direct"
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
    if failures.Add(1)<=5 {fmt.Fprintln(os.Stderr,"DIRECT ERROR",err)}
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

func open(ctx context.Context,meta adapter.InboundContext) int {
    decision:=router.PreMatch(meta,nil)
    out:=decision.Outbound
    if decision.Action!=adapter.PreMatchContinue || out==nil || out.Tag()!="bench-direct" || out.Type()!="direct" {
        return fail(fmt.Sprintf("unexpected route action %v outbound %T",decision.Action,out))
    }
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
func boxOpen(proto,family C.uint8_t, src *C.uint8_t, sport C.uint16_t,dst *C.uint8_t,dport C.uint16_t) C.int {
    if family!=4 || (proto!=6 && proto!=17) {return -1}
    // Copy both addresses before the callback returns. Never retain a Zig pointer.
    from:=netip.AddrFrom4(*(*[4]byte)(unsafe.Pointer(src)))
    to:=netip.AddrFrom4(*(*[4]byte)(unsafe.Pointer(dst)))
    if to!=netip.AddrFrom4([4]byte{10,88,0,1}) {return -1}
    m:=adapter.InboundContext{Inbound:"r1",InboundType:"tun",Source:M.SocksaddrFrom(from,uint16(sport)),Destination:M.SocksaddrFrom(to,uint16(dport))}
    if proto==17 {
        m.Network="udp"
        return C.int(open(root,m))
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
        fd:=open(ctx,m)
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
    // No inbound registration. Zeptun is the only TUN owner.
    outbounds:=outbound.NewRegistry()
    direct.RegisterOutbound(outbounds)
    resolvers:=dns.NewTransportRegistry()
    local.RegisterTransport(resolvers)
    parent:=box.Context(context.Background(),inbound.NewRegistry(),outbounds,endpoint.NewRegistry(),resolvers,service.NewRegistry(),certificate.NewRegistry())
    ctx,cancel:=context.WithCancel(parent)
    root=ctx
    defer cancel()
    var opts option.Options
    err:=opts.UnmarshalJSONContext(ctx,[]byte(`{"log":{"level":"warn"},"outbounds":[{"type":"direct","tag":"bench-direct","bind_interface":"eth0"}],"route":{"final":"bench-direct"}}`))
    if err!=nil {return err}
    b,err:=box.New(box.Options{Context:ctx,Options:opts})
    if err!=nil {return err}
    if err=b.Start();err!=nil {return err}
    defer b.Close()
    router=b.Router()
    cfg,err:=os.ReadFile("lab.json")
    if err!=nil {return err}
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
        fmt.Printf("BRIDGE tcp=%d udp=%d errors=%d pending=%d\n",tcp.Load(),udp.Load(),failures.Load(),len(jobs))
    }()
    stop:=make(chan os.Signal,1)
    signal.Notify(stop,syscall.SIGTERM,os.Interrupt)
    defer signal.Stop(stop)
    if err=check(C.zeptun_start(engine));err!=nil {return err}
    fmt.Println("READY")
    <-stop
    return check(C.zeptun_stop(engine))
}
func main(){if err:=run();err!=nil {fmt.Fprintln(os.Stderr,err);os.Exit(1)}}
