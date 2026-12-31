// Installed into sing-box/route. Only the R1 metadata-only policy calls PrepareR1.
package route

import (
	"context"

	"github.com/sagernet/sing-box/adapter"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"
)

// A nil rule is a real decision (the default outbound). Keep it distinct
// from an unprepared connection, which still needs the ordinary matcher.
func r1Decision(conn any) (adapter.Rule, bool) {
	if d, ok := conn.(interface{ R1Decision() (adapter.Rule, bool) }); ok {
		return d.R1Decision()
	}
	return nil, false
}

func (r *Router) PrepareR1(ctx context.Context, m *adapter.InboundContext) (adapter.Rule, adapter.Outbound, error) {
	dst := m.Destination
	rule, _, _, _, err := r.matchRule(ctx, m, nil, nil)
	if err != nil {
		return nil, nil, err
	}
	if len(r.trackers) != 0 || !dst.IsIP() || m.Destination != dst || m.FakeIP || m.RouteOriginalDestination.IsValid() {
		return rule, nil, nil
	}
	var out adapter.Outbound
	if rule == nil {
		out = r.outbound.Default()
	} else {
		action, route := rule.Action().(*R.RuleActionRoute)
		if !route {
			return rule, nil, nil
		}
		out, _ = r.outbound.Outbound(action.Outbound)
	}
	if out != nil && out.Type() == "direct" && common.Contains(out.Network(), m.Network) {
		if flow, ok := out.(adapter.FlowOutbound); ok && flow.PreMatchFlow(m.Network, dst.Addr) == adapter.PreMatchContinue {
			return rule, out, nil
		}
	}
	return rule, nil, nil
}

// Inspect only sing's sniff cache. An arbitrary wrapper can carry policy,
// translation or counters. Leave those on the standard copy path.
func r1UnderCache(conn N.PacketConn) N.PacketConn {
	for {
		cached, ok := conn.(*bufio.CachedPacketConn)
		if !ok {
			return conn
		}
		conn = cached.PacketConn
	}
}
