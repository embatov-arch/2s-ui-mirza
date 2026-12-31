#!/usr/bin/env bash
set -euo pipefail
source ci/go.env
mode=${1:?expected dns, unit or binary}
cd box
case "$mode" in
 dns)
  git apply ../dns.patch
  cp ../doh_test.go dns/transport/r1_test.go
  exec go test -count=1 -timeout 30s -ldflags '-checklinkname=0' ./dns/transport -run '^TestR1' -v ;;
 unit|binary) ;;
 *) exit 2 ;;
esac
pkg=protocol/zeptun
mkdir "$pkg"
cp ../{inbound,router,exchange,batch,mmsg,stream,r1udp}.go ../bind.c ../native-out/zeptun.h "$pkg/"
cp ../native-out/libzeptun.so.1 "$pkg/libzeptun.so"
if [[ $mode == unit ]]; then
 for test in ../*_test.go; do
   if [[ $test != ../doh_test.go ]]; then cp "$test" "$pkg/"; fi
 done
fi
git apply ../core.patch ../dns.patch ../relay.patch
cp ../selection.go route/r1_selection.go
python3 ../packetpath/install.py
if [[ $mode == unit ]]; then
 go test -mod=mod -count=1 -timeout 30s -ldflags '-checklinkname=0' "./$pkg" ./common/r1packet \
   github.com/sagernet/sing-quic/hysteria2 github.com/sagernet/sing-quic/tuic -run '^TestR1' -v
 cd .r1-deps/quic-go
 exec go test -mod=mod -count=1 -timeout 30s . ./internal/udp -run '^TestR1' -v
fi
mkdir -p ../release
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
go list -deps -f '{{.ImportPath}} {{join .Imports " "}}' ./cmd/sing-box > ../release/imports.txt
cut -d' ' -f1 ../release/imports.txt > ../release/go-deps.txt
grep -Fx github.com/sagernet/sing-box/protocol/zeptun ../release/go-deps.txt
if grep -Fx github.com/sagernet/sing-box/protocol/tun ../release/go-deps.txt; then exit 1; fi
awk '{for(i=2;i<=NF;i++) if($i ~ /^github.com\/sagernet\/sing-tun(\/|$)/) print $1,"->",$i}' ../release/imports.txt > ../release/sing-tun-imports.txt
rm ../release/imports.txt
go build -ldflags '-checklinkname=0 -r $ORIGIN' -o ../release/sing-box ./cmd/sing-box
