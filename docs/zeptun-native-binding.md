# Native TUN binding status

The `with_zeptun,with_zeptun_native` build tags expose StartNative in
core/transport/zeptun. It registers both TCP and UDP callbacks before
starting Zeptun and refuses to start without either. It does not activate
the old sing-box relay or a local SOCKS endpoint. The original ABI-only
check remains usable with the unmodified upstream library.

A real transport provider is still required: the C binding table is not
a Router implementation. The alpha.17 Router must resolve policy (including
sniff, DNS, FakeIP, per-app routing, selected outbound and accounting)
before opening the chosen transport. PreMatch alone is insufficient:
alpha.17 Direct returns PreMatchContinue for TCP/UDP, and other routes can
require asynchronous resolution. Do not interpret that result as DIRECT.

TCP descriptor adoption is only sufficient for transports that provide
a connected stream fd. Existing Mirza QUIC stream wrappers expose net.Conn,
not an fd. A nonblocking native stream adapter is still required for them.
No socketpair is part of the production design. The TCP smoke uses one
only as a controlled test peer. UDP callbacks retain GSO metadata at the
Zeptun boundary, but encapsulated QUIC datagrams still need protocol framing.

Neither the native engine nor these callbacks are registered in the production
TUN registry yet. No old component is removed. Build and runtime verification
are mandatory before using the experimental entry point.
