//go:build linux && cgo && with_ngtcp2

package core

import (
    "github.com/sagernet/sing-box/adapter/outbound"
    "github.com/shenaba/2s-ui/core/protocol/tuicnative"
)

func registerTUICOutbound(registry *outbound.Registry) {
    tuicnative.RegisterOutbound(registry)
}
