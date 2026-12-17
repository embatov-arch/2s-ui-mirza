//go:build linux && cgo && with_ngtcp2

package transport

/*
#include <stdlib.h>
#include "engine.h"

// Return only offsets and scalar fields to Go. The upstream parser's
// borrowed payload pointer must never be retained across the cgo call.
typedef struct {
    uint32_t sid;
    uint16_t pkt;
    uint8_t frag, nfrag;
    char addr[264];
    size_t offset, len;
} mirza_hy2_view;

static inline int mirza_hy2_parse(const uint8_t *data,size_t n,mirza_hy2_view *out) {
    struct hy2_udp_msg m;
    int rc=hy2_udp_parse(data,n,&m);
    if(rc)return rc;
    out->sid=m.sid;out->pkt=m.pkt;out->frag=m.frag;out->nfrag=m.nfrag;
    size_t i=0;for(;i<sizeof(out->addr)-1 && m.addr[i];i++)out->addr[i]=m.addr[i];
    out->addr[i]=0;out->offset=(size_t)(m.data-data);out->len=m.n;
    return 0;
}
*/
import "C"

import (
    "context"
    "errors"
    "fmt"
    "strings"
    "unsafe"
)

// Hysteria2TCPRequest uses the upstream Steer wire encoder, not Go framing.
func Hysteria2TCPRequest(host string,port uint16)([]byte,error) {
    if host==""||strings.IndexByte(host,0)>=0{return nil,errors.New("invalid Hysteria2 host")}
    h:=C.CString(host)
    defer C.free(unsafe.Pointer(h))
    var b [320]byte
    n:=int(C.hy2_tcp_request(ptr(b[:]),C.size_t(len(b)),h,C.uint16_t(port),0))
    if n==0{return nil,errors.New("invalid Hysteria2 TCP request")}
    return b[:n],nil
}

type Hysteria2PacketView struct {
    ID uint32
    Sequence uint16
    Fragment,Count uint8
    Address string
    Data []byte
}
func ParseHysteria2Datagram(b []byte)(Hysteria2PacketView,error){
    var v C.mirza_hy2_view
    if C.mirza_hy2_parse(ptr(b),C.size_t(len(b)),&v)!=0{return Hysteria2PacketView{},errors.New("invalid Hysteria2 datagram")}
    off,n:=int(v.offset),int(v.len)
    if off<0||off>len(b)||n!=len(b)-off{return Hysteria2PacketView{},errors.New("invalid Hysteria2 payload extent")}
    return Hysteria2PacketView{uint32(v.sid),uint16(v.pkt),uint8(v.frag),uint8(v.nfrag),C.GoString(&v.addr[0]),b[off:]},nil
}

// WaitHysteria2Response parses and consumes just the header in the native
// stream chunks, preserving any already received application payload.
func (c *EventConn) WaitHysteria2Response(ctx context.Context,id int64)error{
    c.mu.Lock()
    defer c.mu.Unlock()
    var state C.struct_hy2_tcp_response_stream
    var resp C.struct_hy2_tcp_resp
    for {
        if e:=c.stateLocked(ctx);e!=nil{return e}
        switch C.mq_hy2_response(c.raw.engine,C.int64_t(id),&state,&resp) {
        case 1:c.signalLocked();return nil
        case -2:c.signalLocked();return fmt.Errorf("Hysteria2 TCP rejected: %s",C.GoString(&resp.msg[0]))
        case 0:c.signalLocked()
        default:return errors.New("invalid Hysteria2 TCP response")
        }
        if e:=c.waitLocked(ctx);e!=nil{return e}
    }
}

// SendHysteria2Datagram uses one C call per original datagram in the
// normal case. Fragment admission is atomic and bounded by shared memory.
func (c *EventConn) SendHysteria2Datagram(ctx context.Context,sid uint32,seq uint16,addr string,data []byte)error{
    if addr==""||strings.IndexByte(addr,0)>=0{return errors.New("invalid Hysteria2 address")}
    a:=C.CString(addr)
    defer C.free(unsafe.Pointer(a))
    c.mu.Lock()
    defer c.mu.Unlock()
    for {
        if e:=c.stateLocked(ctx);e!=nil{return e}
        switch C.mq_hy2_send(c.raw.engine,C.uint32_t(sid),C.uint16_t(seq),a,ptr(data),C.size_t(len(data))){
        case 1:c.signalLocked();return nil
        case 0:c.signalLocked()
        default:return errors.New("Hysteria2 DATAGRAM cannot be framed for current path")
        }
        if e:=c.waitLocked(ctx);e!=nil{return e}
    }
}
