#!/usr/bin/env bash
# Run after prepare-native-core.sh final. Keep reference servers out of go.mod.
set -Eeuo pipefail
cd "$(dirname "$0")/../.mirza-j3"
export CGO_ENABLED=0
tags=with_quic,with_mirzaquic_purego,with_gvisor,with_purego,tfogo_checklinkname0
(cd modules/mirzaquic-purego && go test -mod=mod -count=1 -timeout=3m ./...)
cd sing-box
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cp go.mod "$tmp/native.mod"
cp go.sum "$tmp/native.sum"
native=(./common/mirzaquic/... ./common/connpool ./common/hysteria2wire
        ./protocol/tuic ./protocol/hysteria2 ./protocol/naive ./transport/v2rayquic ./dns/transport)
interop=(./common/httpclient ./common/networkquality ./transport/http ./dns/transport/quic)
flags=(-mod=mod -tags "$tags" -ldflags=-checklinkname=0 -count=1 -timeout=3m)
go list -mod=mod -modfile="$tmp/native.mod" -tags "$tags" -deps "${native[@]}" "${interop[@]}" > "$tmp/deps"
if grep -E '^github\.com/(sagernet/(quic-go|sing-quic)|quic-go/quic-go)(/|$)' "$tmp/deps"; then
    echo 'Legacy dependency in production graph' >&2
    exit 1
fi
go test "${flags[@]}" -modfile="$tmp/native.mod" "${native[@]}"
cp "$tmp/native.mod" "$tmp/interop.mod"
cp "$tmp/native.sum" "$tmp/interop.sum"
go mod edit -require=github.com/sagernet/quic-go@v0.66.0-sing-box-mod.1.0.20261130042949-65dfae751cb1 "$tmp/interop.mod"
go test "${flags[@]}" -modfile="$tmp/interop.mod" "${interop[@]}" -run '^TestMirza'
