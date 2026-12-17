//go:build !linux || !cgo || !with_ngtcp2

package core

import (
    "github.com/sagernet/sing-box/adapter/outbound"
    "github.com/sagernet/sing-box/protocol/tuic"
    "github.com/sagernet/sing-box/protocol/hysteria2"
)

func registerTUICOutbound(registry *outbound.Registry) {
    tuic.RegisterOutbound(registry)
}

func registerHysteria2Outbound(registry *outbound.Registry) {hysteria2.RegisterOutbound(registry)}
