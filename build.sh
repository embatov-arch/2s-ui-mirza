#!/usr/bin/env bash
# Run from the checkout with the pinned box and candidate trees alongside this file.
set -euo pipefail
export CGO_ENABLED=1 GOWORK=off GOFLAGS="-mod=readonly -tags=with_quic,with_utls"
export LD_LIBRARY_PATH="$PWD"
(
 cd box
 git apply --check ../core.patch
 git apply ../core.patch
 python3 - <<'PY'
from pathlib import Path
p=Path("route/route.go")
s=p.read_text().replace('import (','import (\n\t"os"\n\t"fmt"',1)
entry="func (r *Router) RouteConnectionEx(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {"
assert s.count(entry)==1
s=s.replace(entry,entry+'''
	if os.Getenv("R1_LAB") == "bridge" && metadata.Destination.Port == 5201 {
		outbound := r.outbound.Default()
		if outbound.Tag() != "native" { panic("lab outbound mismatch") }
		fmt.Fprintln(os.Stderr, "LAB bridge Connection")
		r.connection.NewConnection(ctx, outbound, conn, metadata, onClose)
		return
	}''')
target='\t\tr.connection.NewConnection(ctx, outbound, conn, metadata, onClose)'
assert s.count(target)==2
idx=s.rindex(target)
s=s[:idx]+'''		if os.Getenv("R1_LAB") == "router" && metadata.Destination.Port == 5201 {
			if outbound.Tag() != "native" { panic("lab route mismatch") }
			fmt.Fprintln(os.Stderr, "LAB router Connection")
		}
'''+s[idx:]
entry="func (r *Router) RoutePacketConnectionEx(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {"
assert s.count(entry)==1
s=s.replace(entry,entry+'''
	if os.Getenv("R1_LAB") == "bridge" && metadata.Destination.Port == 5201 {
		outbound := r.outbound.Default()
		if outbound.Tag() != "native" { panic("lab outbound mismatch") }
		fmt.Fprintln(os.Stderr, "LAB bridge PacketConnection")
		r.connection.NewPacketConnection(ctx, outbound, conn, metadata, onClose)
		return
	}''')
target='\t\tr.connection.NewPacketConnection(ctx, outbound, conn, metadata, onClose)'
assert s.count(target)==2
idx=s.rindex(target)
s=s[:idx]+'''		if os.Getenv("R1_LAB") == "router" && metadata.Destination.Port == 5201 {
			if outbound.Tag() != "native" { panic("lab route mismatch") }
			fmt.Fprintln(os.Stderr, "LAB router PacketConnection")
		}
'''+s[idx:]
p.write_text(s)
PY
 gofmt -w route/route.go
 pkg=protocol/zeptun
 mkdir "$pkg"
 cp ../batch.go ../inbound.go ../router.go ../router_test.go ../bind.c ../candidate/include/zeptun.h "$pkg/"
 cp ../libzeptun.so.1 "$pkg/libzeptun.so"
 cp ../doh_test.go dns/transport/r1_test.go
 go mod download github.com/sagernet/sing
 dep=$(go list -m -f '{{.Dir}}' github.com/sagernet/sing)
 test -f "$dep/common/canceler/packet_timeout.go"
 # Work on an isolated copy of the exact selected dependency.
 mkdir ../sing-batch
 cp -R "$dep/." ../sing-batch/
 chmod u+w ../sing-batch/common/canceler
 cp ../timeout_batch.go ../sing-batch/common/canceler/r1_timeout_batch.go
 go mod edit -replace=github.com/sagernet/sing=../sing-batch
 gofmt -w "$pkg"/{batch,router,router_test,inbound}.go
 go list -deps ./cmd/sing-box > ../results/go-deps.txt
 grep -Fx github.com/sagernet/sing-box/protocol/zeptun ../results/go-deps.txt
 if grep -Fx github.com/sagernet/sing-box/protocol/tun ../results/go-deps.txt; then exit 1; fi
 go list -deps -f '{{.ImportPath}} {{join .Imports " "}}' ./cmd/sing-box |
   awk '{for(i=2;i<=NF;i++) if($i ~ /^github.com\/sagernet\/sing-tun(\/|$)/)print $1,"->",$i}' > ../results/sing-tun-imports.txt
 go test -count=3 -timeout 30s -ldflags '-checklinkname=0' "./$pkg" ./dns/transport -run '^TestR1' -v
 go build -ldflags '-checklinkname=0 -r $ORIGIN' -o ../sing-box ./cmd/sing-box
)
./sing-box check -c box.json
./sing-box check -c peer.json
