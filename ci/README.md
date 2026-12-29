# Linux R1 build graph

The native job produces libzeptun.so.1 and zeptun.h. The Go executable
links the library dynamically. The two caches use separate keys. A native
implementation change reuses the executable when its Go sources, cgo
interface and public header are unchanged. Keep both sides of any callback
ABI change in the same commit.

| Changed input | GitHub work |
| --- | --- |
| doh_test.go | DoH package tests |
| router_test.go | Bridge package tests using the native library |
| fd_test.py | FD smoke check with the packaged binary |
| bench.py or peer.json | Short routing probe with the packaged binary |
| dns.patch | DoH package tests, link and TUN checks |
| R1 or Go exchange | Affected builds, bridge tests and TUN checks |

A missing cache entry rebuilds that component. A push whose base is unavailable
runs all quick checks. The r1-shared-linux artifact contains only
linux-amd64-v3.tar.gz. The native library and measurement logs are separate
artifacts. The policy probe covers prepared direct, VLESS, DNS and rejection.
The FD check forces the ordinary router path.

The optional benchmark compares bridge and router with iperf3. Choose
benchmark in workflow_dispatch when available, or include [r1-bench] in a
push touching the workflow inputs. The all option also runs quick checks.
