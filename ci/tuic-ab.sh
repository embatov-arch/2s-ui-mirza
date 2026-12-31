#!/usr/bin/env bash
# Sourced by the plan and the Linux binary build. Ordinary R1 builds never
# fetch the experimental engine or switch the default TUIC implementation.
tuic_ab_enabled() {
    local root
    root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
    [[ $(git -C "$root" log -1 --format=%s) == *'[tuic-ab]'* ]]
}

tuic_ab_install() {
    local rev=f6a12fd12615ffba2ea6533673eae7485bf77997
    local src="$RUNNER_TEMP/r1-mirzaquic" flags
    git init -q "$src"
    git -C "$src" fetch --no-tags --depth=1 https://github.com/embatov-arch/SFA-Mieru.git "$rev"
    git -C "$src" checkout --detach FETCH_HEAD
    test "$(git -C "$src" rev-parse HEAD)" = "$rev"
    python3 ../packetpath/ngtcp2_install.py "$src"
    if ! command -v ninja >/dev/null; then
        sudo apt-get update -qq
        sudo apt-get install -y ninja-build
    fi
    # The upstream script pins both ngtcp2 and BoringSSL by commit.
    GITHUB_ENV=/dev/null bash "$src/ci/native-build.sh" linux
    flags="$src/.native/linux/cgo.env"
    CGO_CFLAGS=$(sed -n 's/^CGO_CFLAGS=//p' "$flags")
    CGO_LDFLAGS=$(sed -n 's/^CGO_LDFLAGS=//p' "$flags")
    test -n "$CGO_CFLAGS" && test -n "$CGO_LDFLAGS" || return 1
    export CGO_CFLAGS CGO_LDFLAGS
    export GOFLAGS="-mod=readonly -tags=with_quic,with_utls,with_ngtcp2"
    # The pinned native module requires Go 1.27.4. Use the runner toolchain in the disposable module.
    go mod edit -go=1.27.4 -require=mirzaquic/ngtcp2@v0.0.0 -replace="mirzaquic/ngtcp2=$src/modules/mirzaquic"
    go test -mod=mod -count=1 -timeout=30s -ldflags '-checklinkname=0' ./protocol/tuic -run '^TestR1Mirza' -v
    printf 'SFA-Mieru=%s\n' "$rev" > ../release/tuic-ab.txt
}
