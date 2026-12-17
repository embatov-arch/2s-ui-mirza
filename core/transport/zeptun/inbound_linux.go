//go:build linux && cgo && with_zeptun && with_zeptun_native

package zeptun

import (
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "time"

 "github.com/sagernet/sing-box/adapter"
 "github.com/sagernet/sing-box/adapter/inbound"
 C "github.com/sagernet/sing-box/constant"
 "github.com/sagernet/sing-box/log"
 "github.com/sagernet/sing-box/option"
 "github.com/sagernet/sing/service"
)

func RegisterInbound(r *inbound.Registry){inbound.Register[option.TunInboundOptions](r,C.TypeTun,NewInbound)}
type Inbound struct{
 inbound.Adapter
 router adapter.Router
 logger log.ContextLogger
 config []byte
 workers int
}
func NewInbound(ctx context.Context,r adapter.Router,logger log.ContextLogger,tag string,o option.TunInboundOptions)(adapter.Inbound,error){
 if platform:=service.FromContext[adapter.PlatformInterface](ctx);platform!=nil&&platform.UsePlatformInterface(){return nil,errors.New("Zeptun platform FD adapter not implemented")}
 config,workers,err:=nativeTunConfig(o)
 if err!=nil{return nil,err}
 return &Inbound{Adapter:inbound.NewAdapter(C.TypeTun,tag),router:r,logger:logger,config:config,workers:workers},nil
}
func nativeTunConfig(o option.TunInboundOptions)([]byte,int,error){
 // Start with the explicit manual-route Linux profile. Do not ignore
 // options from the old stack or install unsafe default routes.
 raw,err:=json.Marshal(o);if err!=nil{return nil,0,err}
 var fields map[string]json.RawMessage
 if err=json.Unmarshal(raw,&fields);err!=nil{return nil,0,err}
 allowed:=map[string]bool{"interface_name":true,"mtu":true,"address":true,"dns_mode":true,"udp_timeout":true,"udp_nat_max":true,"multi_queue":true,"stack":true}
 for key,value:=range fields{
  if !allowed[key]&&string(value)!="null"&&string(value)!="false"&&string(value)!="0"&&string(value)!="\"\""&&string(value)!="[]"&&string(value)!="{}"{
   return nil,0,fmt.Errorf("Zeptun manual-route profile: unsupported option %s",key)
  }
 }
 if o.Stack!=""&&o.Stack!="zeptun"&&o.Stack!="go"{return nil,0,errors.New("Zeptun replaces the old stack; omit stack")}
 if o.DNSMode!=""&&o.DNSMode!="disabled"{return nil,0,errors.New("Zeptun: use dns_mode disabled and Router DNS rules")}
 if len(o.Address)==0{return nil,0,errors.New("Zeptun requires TUN addresses")}
 name:=o.InterfaceName;if name==""{name="zeptun0"};if len(name)>=16{return nil,0,errors.New("Zeptun interface name too long")}
 mtu:=o.MTU;if mtu==0{mtu=9000};if mtu<1280||mtu>65535{return nil,0,errors.New("Zeptun MTU outside supported range")}
 workers:=1;if o.MultiQueue{workers=2}
 timeout:=time.Duration(o.UDPTimeout);if timeout==0{timeout=C.UDPTimeout}
 if timeout<time.Millisecond||timeout/time.Millisecond>time.Duration(^uint32(0)){return nil,0,errors.New("Zeptun invalid UDP timeout")}
 addrs:=make([]string,0,len(o.Address));for _,a:=range o.Address{addrs=append(addrs,a.String())}
 stack:=map[string]any{"mode":"userspace","udp_idle_timeout_ms":uint32(timeout/time.Millisecond)}
 if o.UDPNATMax!=0{stack["max_udp_sessions"]=o.UDPNATMax}
 doc:=map[string]any{"preset":"desktop",
 "tun":map[string]any{"name":name,"mtu":mtu,"queues":workers,"multi_queue":o.MultiQueue,"offload":true,"jumbo":true,"configure":true,"address":addrs},
 "stack":stack,"handler":map[string]any{"kind":"direct"},
 "route":map[string]any{"auto_route":false,"auto_redirect":false},
 "io":map[string]any{"backend":"auto","workers":workers,"elastic":"off","monitor_network":false},
 "dns":map[string]any{"hijack":false,"fake_ip":false,"systemd_resolved":false},"log_level":"info"}
 b,err:=json.Marshal(doc);return b,workers,err
}
func(t *Inbound) Start(stage adapter.StartStage,scope *adapter.Scope)error{
 if stage!=adapter.StartStatePostStart{return nil}
 p:=NewRouterProvider(scope.Context(),t.router,t.Tag(),t.workers)
 engine,err:=StartProvider(t.config,p)
 if err!=nil{p.Stop();return err}
 p.RunWake(engine)
 scope.Add(func()error{p.Stop();p.JoinWake();return engine.Close()})
 t.logger.Info("native Zeptun TUN started (Router compatibility bridge)")
 return nil
}
var _ adapter.Inbound=(*Inbound)(nil)
