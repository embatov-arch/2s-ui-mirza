//go:build !linux || !cgo || !with_ngtcp2

package core

import (
    "github.com/sagernet/sing-box/adapter/outbound"
    "github.com/sagernet/sing-box/protocol/tuic"
)

func registerTUICOutbound(registry *outbound.Registry) {
    tuic.RegisterOutbound(registry)
}
