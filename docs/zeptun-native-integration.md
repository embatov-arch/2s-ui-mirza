# Native TUN migration: Zeptun v1.1.3

Status: ABI preflight only. Existing TUN registration and routing are unchanged.
The panel currently uses sing-box v1.14.9 and sing-tun revision 9920e8469dfc.
The comparison baseline on srv-23916 was sing-box v1.15.0-alpha.17.

## Measured Linux Direct benchmark
One worker, MTU 9000; GSO 1200-byte payload, 32 segments:
Sing 4.468 Gbit/s, 1.689 process CPU ns/byte;
Zeptun 9.620 Gbit/s, 0.623 process CPU ns/byte.
8500-byte payload, 7 segments: 8.039 vs 11.052 Gbit/s.
Both ran at saturation with significant loss; these are not lossless rates.
These are standalone Direct results, not integrated QUIC results.

## ABI boundary
Upstream v1.1.3 exports a flow verdict callback, protect callback, external
device packet IO and passthrough packet batches. It does not export a
custom proxy handler for terminated TCP byte streams or UDP payload batches.
The PROXY verdict selects the configured built-in handler, not a caller
provided Hysteria2/TUIC transport. Passthrough callbacks receive raw packets;
they are not a replacement for the sing-box Router session interface.
The callback buffers are returned to Zeptun's pool after the callback.

## Required implementation before switching core/register.go
1. Add a native transport handler to Zeptun (or a fork) with open/close,
   TCP stream data and UDP batch submission/completion; include explicit
   buffer ownership, GSO metadata, session identity and backpressure.
2. Connect route decisions to the existing sing-box Router; never default
   unknown or unsupported proxy routes to DIRECT. Preserve DNS, IPv6,
   package exclusions, counters and Android protect.
3. Connect the native handler directly to the chosen QUIC transport without
   a localhost SOCKS5 hop. Maintain datagram boundaries and PMTU.
4. Verify lifecycle, cancellation and safe fallback before making it default.
   Audit other sing-tun consumers separately; replacing the inbound alone
   is not sufficient to remove the module.

Run the opt-in ABI check: bash scripts/zeptun-abi-check.sh
It downloads checksum-pinned official static archives and builds a small CGO
test; no Zig rebuild, TUN creation or production service restart. Static
linking and Android compatibility must still be validated on the targets.
