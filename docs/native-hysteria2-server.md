# Native Hysteria2 server transport status

The shared ngtcp2/nghttp3 server listener supports configuring native Salamander and Gecko before its first Step. Gecko handshake reassembly is isolated per peer, has a fixed 256-entry cache and bounded fragment memory. TX uses the existing Steer wire codec. No additional proxy or Go QUIC transport is used.

Brutal negotiation uses the existing patched ngtcp2 congestion controller, with the original Hysteria2 bandwidth rules and BBR fallback. Tests exercise automatic BBR and configured Brutal.

Port hopping reuses the established QUIC session. The listener demultiplexes by CID rather than a fixed remote UDP port; ngtcp2 validates paths and selects the outbound peer. As in upstream Hysteria 2 (https://v2.hysteria.network/docs/advanced/Port-Hopping/), an externally advertised server port range still needs nftables/iptables redirection to the listening port. No host firewall changes are performed by this listener. The interoperability test forwards a second local destination port to the listener and changes the source port, exercising the same-session TCP and UDP path.

The test matrix covers plain QUIC, Salamander and Gecko, password rejection, multiple sessions, configured Brutal, a changed UDP destination and source port, and intact UDP datagrams through 65507 bytes. Passing unit and network tests are required before registering the new server as the default production inbound.

Not yet complete: panel inbound/Router adapter, live TLS certificate reload, HTTP masquerade, and automatic server port-range firewall lifecycle. The legacy server remains registered until those requirements are implemented and the integration is verified.
