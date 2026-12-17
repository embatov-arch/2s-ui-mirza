//go:build !linux || !cgo || !with_zeptun || !with_zeptun_native

package core

import(
 "github.com/sagernet/sing-box/adapter/inbound"
 "github.com/sagernet/sing-box/protocol/tun"
)
func registerTunInbound(r *inbound.Registry){tun.RegisterInbound(r)}
