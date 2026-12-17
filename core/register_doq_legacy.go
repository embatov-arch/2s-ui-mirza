//go:build !linux || !cgo || !with_ngtcp2

package core

import (
 "github.com/sagernet/sing-box/dns"
 "github.com/sagernet/sing-box/dns/transport/quic"
)
func registerDoQ(r *dns.TransportRegistry){quic.RegisterTransport(r)}
