# NQ

NQ is the Go QUIC transport used by the Zeptun R1 builds in this branch.
The installer applies the changes to a disposable copy of SagerNet/quic-go
at `65dfae751cb1`. Its import path stays `github.com/sagernet/quic-go` so
sing-box, Hysteria2 and TUIC share the same QUIC types and transport.
Linux releases identify the engine and upstream version in `nq.txt`.

## Sending

The standalone ngtcp2 reference uses a byte allowance for an aggregate
and updates the next pacing time using the bytes written. NQ adapts that
model to Reno's existing token budget. One send turn has a single timestamp.
Every eligible packet consumes credit before the next admission decision.
NQ publishes the resulting balance, statistics and loss alarm before the
connection processes incoming traffic, including after a partial turn.

Packet numbers, congestion window checks, ECN, ACK history and loss handling
remain per packet. Handshakes, path probes, unvalidated paths, external
congestion controllers and qlog tracing keep their ordinary accounting.
NQ can group equal-length short packets even below the current path MTU.
It also supports a short tail and the ordinary UDP path without GSO.
For a complete GSO group carrying DATAGRAM frames on an idle native Linux
socket, the connection loop writes it directly with MSG_DONTWAIT. Entries
already committed to the socket-readiness worker cannot be overtaken. A
busy socket, separate tail, or unsupported codec uses the existing writer
without replaying any accepted group.

## Comparison

The Linux workflow accepts the commit marker `[nq-direct]`. It runs the
R1 tests and compares the parent and current packet paths on one runner.
Both use 1100-byte DATAGRAMs for three seconds per direction with no rate
cap. Upload samples sender CPU in both Go probes. Download is unprofiled.
The optional `[ng-ref]` marker adds the existing native ngtcp2 reference
while the pinned reference artifact is available. That probe counts
received bytes. The Go probes also validate sequence markers and report
duplicates. These are direct transport measurements, excluding proxy and
TUN processing.
