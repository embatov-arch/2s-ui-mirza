// SPDX-License-Identifier: GPL-3.0-or-later
// Adapted from SagerNet/sing-box protocol/tun/inbound.go at ad93cbc1.
// The Go router owns RuleSets, neighbor discovery and DNS. No TUN device here.
package zeptunpolicy

import (
 "context"
 "net"
 "net/netip"
 "slices"
 "sync"
 "sync/atomic"

 "github.com/sagernet/sing-box/adapter"
 C "github.com/sagernet/sing-box/constant"
 tun "github.com/sagernet/sing-tun"
 M "github.com/sagernet/sing/common/metadata"
 N "github.com/sagernet/sing/common/network"
 "go4.org/netipx"
)

type Config struct {
 Router adapter.Router
 Tag string
 DNS []netip.Addr
 IncludeMAC, ExcludeMAC []net.HardwareAddr
 Include, Exclude []adapter.RuleSet
}
type snapshot struct {
 include,exclude []*netipx.IPSet
}
type Policy struct {
 cfg Config
 active atomic.Pointer[snapshot]
 mu sync.Mutex
 closed bool
 cleanup []func()
}

func New(cfg Config) *Policy {
 p:=&Policy{cfg:cfg}
 for _, group:=range [][]adapter.RuleSet{cfg.Include,cfg.Exclude}{
  for _,set:=range group {
   set.IncRef()
   handle:=set.RegisterCallback(p.refresh)
   p.cleanup=append(p.cleanup,func(){set.UnregisterCallback(handle);set.DecRef()})
  }
 }
 p.refresh(nil)
 return p
}
func(p *Policy) refresh(_ adapter.RuleSet){
 p.mu.Lock()
 defer p.mu.Unlock()
 if p.closed{return}
 s:=new(snapshot)
 for _,set:=range p.cfg.Include{s.include=append(s.include,set.ExtractIPSet()...)}
 for _,set:=range p.cfg.Exclude{s.exclude=append(s.exclude,set.ExtractIPSet()...)}
 p.active.Store(s)
}
func(p *Policy) Close(){
 p.mu.Lock()
 if p.closed{p.mu.Unlock();return}
 p.closed=true
 p.active.Store(nil)
 p.mu.Unlock()
 for _,fn:=range p.cleanup{fn()}
}
func match(sets []*netipx.IPSet,ip netip.Addr)bool{
 for _,s:=range sets{if s!=nil&&s.Contains(ip){return true}}
 return false
}
func(p *Policy) allowed(src,dst netip.Addr)bool{
 s:=p.active.Load()
 if s==nil||match(s.exclude,dst)||len(p.cfg.Include)>0&&!match(s.include,dst){return false}
 if len(p.cfg.IncludeMAC)+len(p.cfg.ExcludeMAC)==0{return true}
 nr:=p.cfg.Router.NeighborResolver()
 if nr==nil{return false}
 mac,ok:=nr.LookupMAC(src)
 if !ok||len(mac)!=6{return false}
 eq:=func(m net.HardwareAddr)bool{return slices.Equal(m,mac)}
 return !slices.ContainsFunc(p.cfg.ExcludeMAC,eq)&&(len(p.cfg.IncludeMAC)==0||slices.ContainsFunc(p.cfg.IncludeMAC,eq))
}
// Excluded traffic is dropped, never redirected to an unrequested direct socket.
// Evaluate once per new flow. The caller must honor the full returned verdict.
func(p *Policy) Judge(proto uint8,src,dst netip.AddrPort,first []byte)tun.FlowVerdict{
 if !p.allowed(src.Addr(),dst.Addr()){return tun.FlowVerdict{Action:tun.ActionDrop}}
 if slices.Contains(p.cfg.DNS,dst.Addr()){
  if proto==17{return tun.FlowVerdict{Action:tun.ActionHijackDNS}}
  return tun.FlowVerdict{Action:tun.ActionAccept}
 }
 return adapter.JudgeFlow(p.cfg.Router,adapter.InboundContext{Inbound:p.cfg.Tag,InboundType:C.TypeTun},proto,src,dst,first)
}
func(p *Policy) DNSPacket(ctx context.Context,data []byte,src,dst M.Socksaddr,writer N.PacketWriter){
 p.cfg.Router.HijackDNSPacket(ctx,data,writer,adapter.InboundContext{Inbound:p.cfg.Tag,InboundType:C.TypeTun,Network:N.NetworkUDP,Source:src,Destination:dst,Protocol:C.ProtocolDNS})
}
