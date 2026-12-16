#!/usr/bin/env bash
# Shared Linux/Android native transport preparation. Run from panel root.
# No production process, socket, queue, timer, or fallback engine is added here.
set -Eeuo pipefail
case "${1:-}" in
  native)
    python3 ci/native-data-path.py snapshot .mirza-j3
    python3 ci/integrate-hysteria.py .mirza-j3
    python3 ci/integrate-hysteria2.py .mirza-j3
    python3 ci/integrate-http3-native.py .mirza-j3
    python3 ci/integrate-dns-native.py .mirza-j3
    python3 ci/integrate-unified.py .mirza-j3
    python3 ci/integrate-v2ray-native.py .mirza-j3
    python3 ci/repair-native-udp.py .mirza-j3
    python3 ci/integrate-masque-native.py .mirza-j3
    python3 ci/integrate-networkquality-native.py .mirza-j3
    python3 ci/integrate-cloudflared-wire.py .mirza-j3
    python3 ci/integrate-cloudflared-native.py .mirza-j3
    python3 ci/integrate-realm.py .mirza-j3
    python3 ci/integrate-gecko.py .mirza-j3
    python3 ci/integrate-sing-quic-common.py .mirza-j3
    python3 ci/integrate-hy2-http-handler.py .mirza-j3
    python3 ci/integrate-port-path.py .mirza-j3
    python3 ci/integrate-auto-port-hop.py .mirza-j3
    python3 ci/integrate-local-hop.py .mirza-j3
    python3 ci/integrate-chrome-tls.py .mirza-j3
    python3 ci/integrate-chrome-profile.py .mirza-j3
    python3 ci/integrate-chrome-initial.py .mirza-j3
    python3 ci/integrate-hy2-chrome.py .mirza-j3
    python3 ci/integrate-native-defaults.py .mirza-j3
    python3 ci/retire-legacy-protocols.py .mirza-j3
    python3 ci/extract-hysteria-common.py .mirza-j3
    gofmt -w core/register.go core/register_test.go core/inbound_users.go core/inbound_defaults_test.go core/quic_obfs_test.go core/proxyprotocol_test.go
    cp ci/hysteria2-native-options-test.go.src .mirza-j3/sing-box/protocol/hysteria2/mirza_native_options_test.go
    gofmt -w .mirza-j3/sing-box/protocol/hysteria2/mirza_native_options_test.go
    gofmt -w core/quic_close_test.go core/protocol/{tuic,hysteria2}/users.go
    ;;
  final)
    python3 ci/native-only.py .mirza-j3
    python3 ci/detach-cloudflared-quic.py .mirza-j3
    python3 ci/remove-legacy-quic.py .mirza-j3
    python3 ci/repair-clean-panel.py .mirza-j3
    python3 ci/hy2-controller.py .mirza-j3
    python3 ci/audit-core-fix.py .mirza-j3
    python3 ci/shared-hy2-tx.py .mirza-j3
    python3 ci/udp-ready-experiment.py .mirza-j3
    python3 ci/gso-safe.py .mirza-j3
    python3 ci/audit-hy2-udp-limit.py .mirza-j3
    python3 ci/audit-tuic-options.py .mirza-j3
    python3 ci/naive-native-v5.py .mirza-j3
    python3 ci/path-recovery-v6.py .mirza-j3
    python3 ci/common-recovery-v7.py .mirza-j3
    python3 ci/native-data-path.py finalize .mirza-j3
    test ! -d .mirza-j3/trace-deps/quic-go
    test ! -d .mirza-j3/trace-deps/sing-quic
    ;;
  *) echo "Usage: $0 native|final" >&2; exit 2;;
esac
