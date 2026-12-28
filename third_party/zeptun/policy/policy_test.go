package zeptunpolicy
import (
 "testing"
 "net"
 "net/netip"
 "github.com/sagernet/sing-box/adapter"
 tun "github.com/sagernet/sing-tun"
 "go4.org/netipx"
)
type neighbors struct{adapter.NeighborResolver}
func(neighbors)LookupMAC(netip.Addr)(net.HardwareAddr,bool){return net.HardwareAddr{2,0,0,0,0,1},true}
type router struct{adapter.Router}
func(router)NeighborResolver()adapter.NeighborResolver{return neighbors{}}
func TestPolicy(t *testing.T){
 src:=netip.MustParseAddrPort("192.0.2.1:1234")
 dst:=netip.MustParseAddrPort("192.0.2.2:53")
 mac:=net.HardwareAddr{2,0,0,0,0,1}
 p:=New(Config{Router:router{},IncludeMAC:[]net.HardwareAddr{mac},DNS:[]netip.Addr{dst.Addr()}})
 defer p.Close()
 if p.Judge(17,src,dst,nil).Action!=tun.ActionHijackDNS{t.Fatal("DNS")}
 var b netipx.IPSetBuilder
 b.Add(dst.Addr())
 set,err:=b.IPSet()
 if err!=nil{t.Fatal(err)}
 p.active.Store(&snapshot{exclude:[]*netipx.IPSet{set}})
 if p.allowed(src.Addr(),dst.Addr()){t.Fatal("excluded IP")}
 p.refresh(nil)
 if !p.allowed(src.Addr(),dst.Addr()){t.Fatal("refresh")}
 q:=New(Config{Router:router{},ExcludeMAC:[]net.HardwareAddr{mac}})
 defer q.Close()
 if q.allowed(src.Addr(),dst.Addr()){t.Fatal("excluded MAC")}
}
