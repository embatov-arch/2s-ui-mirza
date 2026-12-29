package zeptun

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/sagernet/sing-box/adapter"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/sys/unix"
)

// Only L3/L4 policies can be decided before the first read.
// Do not use a raw descriptor if inspection, mapping or action options are involved.
func plainPolicy(data []byte) bool {
	var config struct {
		Route        map[string]json.RawMessage
		DNS          map[string]json.RawMessage
		Outbounds    []map[string]json.RawMessage
		Experimental json.RawMessage
		Endpoints    json.RawMessage
		Services     json.RawMessage
	}
	if json.Unmarshal(data, &config) != nil || len(config.Experimental)+len(config.Endpoints)+len(config.Services) > 0 {
		return false
	}
	for _, v := range config.Outbounds {
		var typ string
		if json.Unmarshal(v["type"], &typ) != nil {
			return false
		}
		if _, detour := v["detour"]; detour {
			return false
		}
		switch typ {
		case "selector", "urltest":
			return false
		}
	}
	for k := range config.DNS {
		if k != "servers" && k != "final" {
			return false
		}
	}
	if len(config.DNS) > 0 {
		var servers []map[string]json.RawMessage
		if json.Unmarshal(config.DNS["servers"], &servers) != nil {
			return false
		}
		for _, s := range servers {
			if string(s["type"]) != "\"hosts\"" {
				return false
			}
		}
	}
	for k := range config.Route {
		if k != "rules" && k != "final" {
			return false
		}
	}
	raw, ok := config.Route["rules"]
	if !ok {
		return true
	}
	var rules []map[string]json.RawMessage
	if json.Unmarshal(raw, &rules) != nil {
		return false
	}
	for _, r := range rules {
		switch string(r["action"]) {
		case "\"route\"", "\"reject\"", "\"hijack-dns\"":
		default:
			return false
		}
		for k := range r {
			switch k {
			case "action", "network", "ip_cidr", "port", "inbound", "outbound", "ip_version", "source_ip_cidr", "source_port":
			default:
				return false
			}
		}
	}
	return true
}

func validateDevice(raw []byte) error {
	var d struct {
		Stack struct {
			Mode string
			NAT  string `json:"udp_nat"`
			ICMP string
		}
		Handler struct{ Kind string }
		DNS     struct {
			Resolved *bool `json:"systemd_resolved"`
			Hijack   bool
			Fake     bool `json:"fake_ip"`
			Upstream json.RawMessage
		}
		Route struct {
			Redirect bool `json:"auto_redirect"`
		}
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		return err
	}
	if d.Stack.Mode != "userspace" || d.Stack.NAT != "address_port" || d.Stack.ICMP != "drop" || d.Handler.Kind != "direct" || d.Route.Redirect || d.DNS.Resolved == nil || *d.DNS.Resolved || d.DNS.Hijack || d.DNS.Fake || len(d.DNS.Upstream) > 0 {
		return fmt.Errorf("requires userspace, address_port, icmp drop and direct socket handler; set dns.systemd_resolved=false and route DNS only in sing-box")
	}
	return nil
}

type decision struct {
	rule    adapter.Rule
	matched bool
}

func (l *link) R1Decision() (adapter.Rule, bool) { return l.route.rule, l.route.matched }

func (z *Inbound) prepare(ctx context.Context, meta *adapter.InboundContext) (decision, adapter.Outbound, error) {
	if selector, ok := z.router.(interface {
		PrepareR1(context.Context, *adapter.InboundContext) (adapter.Rule, adapter.Outbound, error)
	}); ok {
		rule, out, err := selector.PrepareR1(ctx, meta)
		return decision{rule: rule, matched: err == nil}, out, err
	}
	return decision{}, nil, nil
}

// Both transports share the same bounded exchange. No payload file descriptors.
func (z *Inbound) handoff(m adapter.InboundContext, d decision) int {
	fd, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err != nil {
		return z.fail(err)
	}
	ctx, cancel := context.WithCancel(z.root)
	l := z.newLink(fd, m.Source, m.Destination, m.Network == "tcp")
	l.route = d
	l.cancel = cancel
	z.links.Store(fd, l)
	stop := context.AfterFunc(ctx, func() { l.Close() })
	closed := N.OnceClose(func(_ error) { stop(); l.Close(); cancel() })
	z.wg.Add(1)
	go func() {
		defer z.wg.Done()
		if m.Network == "tcp" {
			z.routedTCP.Add(1)
			z.router.RouteConnectionEx(ctx, &stream{l}, m, closed)
		} else {
			z.routedUDP.Add(1)
			z.router.RoutePacketConnectionEx(ctx, &packets{l}, m, closed)
		}
	}()
	return fd
}
