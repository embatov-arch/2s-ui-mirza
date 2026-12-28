#!/usr/bin/env bash
# Run from the checkout with the pinned box and candidate trees alongside this file.
set -euo pipefail
export CGO_ENABLED=1 GOWORK=off GOFLAGS="-mod=readonly -tags=with_quic,with_utls"
export LD_LIBRARY_PATH="$PWD"
(
 cd box
 git apply --check ../core.patch
 git apply ../core.patch
 pkg=protocol/zeptun
 mkdir "$pkg"
 cp ../inbound.go ../router.go ../router_test.go ../bind.c ../candidate/include/zeptun.h "$pkg/"
 cp ../libzeptun.so.1 "$pkg/libzeptun.so"
 cp ../doh_test.go dns/transport/r1_test.go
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
