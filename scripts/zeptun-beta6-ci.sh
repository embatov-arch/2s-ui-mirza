#!/usr/bin/env bash
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
old=$GITHUB_WORKSPACE
out=$RUNNER_TEMP/beta6
mkdir "$out"
z=$out/zeptun
s=$out/sing-box
fetch(){
 git init -q "$1"
 git -C "$1" fetch --no-tags --depth=1 "https://github.com/$2.git" "$3"
 git -C "$1" checkout --detach FETCH_HEAD
 test "$(git -C "$1" rev-parse HEAD)" = "$3"
}
fetch "$s" SagerNet/sing-box ad93cbc1c4088f025dcc57842f66e76cb8c29085
fetch "$z" Noisemux/zeptun ec93fcce9b5554bfc420f04fb22b5ed57cc1a41c
cd "$z"
for n in 1 2 3 4; do
 f=("$old"/third_party/zeptun/000$n-*.patch)
 if [[ $n == 4 && ! -f "${f[0]}" ]]; then continue; fi
 test "${#f[@]}" = 1
 sed 's/@intFromEnum(timeouts.Kind.udp_idle)/@backingInt(timeouts.Kind.udp_idle)/g' "${f[0]}" > "$out/$n.patch"
 git apply --check "$out/$n.patch"
 git apply "$out/$n.patch"
done
grep -q 'native_token: u64 = 0,' src/stack/udp.zig
git apply "$old/third_party/zeptun/r1.patch"
g=$s/transport/zeptun
mkdir -p "$s/transport"
mkdir "$g"
cp "$old"/core/transport/zeptun/*.{go,h} "$g/"
cd "$s"
python3 - <<'PY'
from pathlib import Path
p=Path("protocol/tun/inbound.go")
s=p.read_text()
a="inbound.Register[option.TunInboundOptions](registry, C.TypeTun, NewInbound)"
assert s.count(a)==1
p.write_text(s.replace('import (','import (\n zeptun "github.com/sagernet/sing-box/transport/zeptun"',1).replace(a,'zeptun.RegisterInbound(registry)'))
p=Path("transport/zeptun/inbound_linux.go")
s=p.read_text()
i=s.index(' // Legacy subscription') if ' // Legacy subscription' in s else s.index('{',s.index('func NewInbound('))+1
j=s.index(' if platform:=',i) if ' if platform:=' in s else i
s=s[:i]+''' if o.Stack!="" && o.Stack!="zeptun" {return nil,errors.New("Zeptun build: omit stack or specify zeptun")}
 if o.Platform!=nil {return nil,errors.New("Linux Zeptun build: unsupported platform settings")}
'''+s[j:]
p.write_text(s)
PY
# Scope the C flags to this package, including the static archive.
cp "$z/include/zeptun.h" "$g/"
gcc -std=gnu11 -I"$g" -Wall -Werror -fsyntax-only -x c "$g/provider.h"
gcc -std=gnu11 -I"$g" -Wall -Werror -fsyntax-only "$z/tests/ffi_smoke.c"
echo 'PATCH AND C HEADER CHECKS OK'
cd "$z"
zig=$(command -v zig)
test "$("$zig" version)" = 0.17.1
"$zig" build test-ffi -j2 -Doptimize=fast -Dtarget=x86_64-linux-gnu -Dcpu=x86_64_v3
"$zig" build -j2 -Doptimize=fast -Dtarget=x86_64-linux-gnu -Dcpu=x86_64_v3
cp zig-out/lib/libzeptun.a "$g/"
cd "$s"
cat > "$g/link_linux.go" <<'GO'
package zeptun
/*
#cgo LDFLAGS: ${SRCDIR}/libzeptun.a -lpthread -lm -ldl
*/
import "C"
GO
export CGO_ENABLED=1 GOWORK=off
gofmt -w "$g"/*.go protocol/tun/inbound.go
tags=with_zeptun,with_zeptun_native,with_quic,with_utls,badlinkname,tfogo_checklinkname0
go test -mod=readonly -tags "$tags" -timeout 60s -count=1 -v ./transport/zeptun
go build -mod=readonly -tags "$tags" -ldflags '-checklinkname=0 -X github.com/sagernet/sing-box/constant.Version=1.15.0-beta.6-zeptun-r2' -o "$out/sing-box-zeptun" ./cmd/sing-box
cd "$out"
./sing-box-zeptun version
cat > lab.json <<'JSON'
{"inbounds":[{"type":"tun","tag":"tun-in","interface_name":"tun0","address":["172.19.0.1/30"],"mtu":1500,"auto_route":false,"dns_mode":"disabled"}],"outbounds":[{"type":"direct","tag":"direct","bind_interface":"eth0"}],"route":{"final":"direct"}}
JSON
./sing-box-zeptun check -c lab.json
echo "BUILD OK $out/sing-box-zeptun"
