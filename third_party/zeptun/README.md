# Experimental native UDP transport for Zeptun

Zeptun v1.1.3: 7b584572a46facce35cbc2ba1657fa4ce1973d13. Core: sing-box v1.15.0-alpha.17 (fcb5e9cd7eff1c0db45843c2e446783df2f7683e).

The source patch adds native UDP open/send/receive/close callbacks with original flow, session token and GSO segment size. Proxy UDP sessions use the existing Zeptun NAT, bypassing its socket handler and without a SOCKS or sing-box listener. Direct flows keep the original handler. RX writes into the Zeptun pool; TX is borrowed during the callback (not guaranteed zero-copy for async transports). Callback implementations must be nonblocking. A wake API allows notification of RX work. The patch also adds a C ABI echo smoke test.

This is opt-in and not registered in production. Requires userspace stack, direct handler, Zeptun DNS and auto_redirect disabled. Registration selects full-tuple NAT, disables elastic migration and uses local ICMP. TCP without explicit Direct verdict is rejected in this mode. Full TCP adapter, alpha.17 Router/DNS/FakeIP integration, native ngtcp2 binding, traffic accounting and Android tests are still required. Do not remove the old registration before the replacement is verified. The Go module pins are changed but dependency sums and compilation have not been verified. No live server changes.

Apply using `scripts/prepare-zeptun-native.sh /path/to/clean/zeptun`, then use Zig 0.16.0 and `zig build test-ffi`. The smoke test is a plain UDP echo, not a GSO or QUIC benchmark.
