#!/usr/bin/env bash
set -Eeuo pipefail
ROOT=$(pwd)
REF=eb3116ab3e7ce5685f8f2fdcc631b592615cddc6
# Use the actual previously successful panel tree, not the current protocol
# edits. Only the already-prepared J3 TUIC adapter and dependency pins are
# carried over. The J3 engine has not yet been extended by other overlays.
refdir=$(mktemp -d "${RUNNER_TEMP}/mirza-j3-reference-XXXXXX")
trap 'rm -rf -- "$refdir"' EXIT
git fetch --no-tags --depth=1 origin "$REF"
git archive "$REF" | tar -xf - -C "$refdir"
cp go.mod go.sum "$refdir/"
cp -a core/protocol/tuic/. "$refdir/core/protocol/tuic/"
cp core/tuic_native_regression_test.go core/hysteria2_native_test.go "$refdir/core/"
cd "$refdir"
TAGS=with_quic,with_grpc,with_utls,with_acme,with_gvisor,badlinkname,tfogo_checklinkname0,with_tailscale,with_cloudflared,with_openconnect,with_openvpn,with_usbip,with_mirzaquic_purego,with_purego
CGO_ENABLED=1 go test -vet=off -p=2 -tags "$TAGS" -ldflags=-checklinkname=0 -run '^Test(MirzaTUICDataPathRegression|ConfigCompatClean)$' -count=1 -v -timeout=150s ./core 2>&1 | tee "$ROOT/j3-reference-tests.log"
