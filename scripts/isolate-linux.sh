#!/usr/bin/env bash
set -Eeuo pipefail

W=${1:?native work directory}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
SRC="$ROOT/core/transport/ngtcp2"
D="$W/build/mirzaquic-private"

mkdir -p "$D"

source "$W/cgo.env"

SSL=$(find "$W/build/boringssl" -name libssl.a -print -quit)
CRYPTO=$(find "$W/build/boringssl" -name libcrypto.a -print -quit)

test -f "$SSL"
test -f "$CRYPTO"

OBJECTS=()

for src in "$SRC"/*.c; do
    obj="$D/$(basename "${src%.c}").o"

    clang -O3 -fPIC \
        -ffunction-sections -fdata-sections \
        -I"$W/install/include" \
        -I"$W/src/boringssl/include" \
        -c "$src" -o "$obj"

    OBJECTS+=("$obj")
done

llvm-nm --format=posix \
    --extern-only --defined-only "${OBJECTS[@]}" |
    awk '$1 ~ /^(mq_|xqc_|hy2_|tuic_)/ {print $1}' |
    LC_ALL=C sort -u > "$D/exports.txt"

test -s "$D/exports.txt"

for api in mq_new mq_free mq_step mq_write_some \
    mq_read mq_send_datagram mq_recv_datagram_out \
    mq_wake_new; do
    grep -Fxq "$api" "$D/exports.txt"
done

/usr/bin/ld.bfd -r --force-group-allocation \
    -o "$D/combined.o" "${OBJECTS[@]}" \
    --start-group \
    "$W/install/lib/libnghttp3.a" \
    "$W/install/lib/libngtcp2_crypto_boringssl.a" \
    "$W/install/lib/libngtcp2.a" \
    "$SSL" "$CRYPTO" \
    --end-group

llvm-objcopy \
    --keep-global-symbols="$D/exports.txt" \
    "$D/combined.o" "$D/private.o"

llvm-nm --format=posix \
    --extern-only --defined-only "$D/private.o" |
    awk '{print $1}' |
    LC_ALL=C sort -u > "$D/actual-exports.txt"

diff -u "$D/exports.txt" "$D/actual-exports.txt"

llvm-nm --undefined-only "$D/private.o" \
    > "$D/undefined.txt"

if grep -Eq '[[:space:]](SSL_|TLS_|EVP_|CRYPTO_|ERR_|X509_|BIO_|OPENSSL_|SHA[0-9]|AES_|RSA_|EC_|BN_|RAND_|ngtcp2_|nghttp3_|_ZN4bssl)' \
    "$D/undefined.txt"; then
    cat "$D/undefined.txt"
    echo "PRIVATE_CRYPTO_ISOLATION=FAIL"
    exit 1
fi

llvm-ar rcs "$D/libmirzaquic-private.a" "$D/private.o"

cat > "$D/check-callbacks.S" <<'ASM'
.text
.global mq_go_verify
mq_go_verify:
    ud2
.global mq_go_server_certificate
mq_go_server_certificate:
    ud2
.global mqGoRealmIntercept
mqGoRealmIntercept:
    ud2
.section .note.GNU-stack,"",@progbits
ASM

clang -fPIC -c "$D/check-callbacks.S" \
    -o "$D/check-callbacks.o"

clang++ -fuse-ld=lld -shared \
    -Wl,--no-undefined \
    "$D/check-callbacks.o" \
    -Wl,--whole-archive \
    "$D/libmirzaquic-private.a" \
    -Wl,--no-whole-archive \
    -lpthread -ldl -lm \
    -o "$D/link-check.so"

# Remove C sources only in the disposable CI checkout.
mkdir -p "$D/source-backup"
mv "$SRC"/*.c "$D/source-backup/"

{
    printf 'export CGO_ENABLED=1\n'
    printf 'export CGO_CFLAGS=%q\n' "$CGO_CFLAGS"
    printf 'export CGO_LDFLAGS=%q\n' \
        "$D/libmirzaquic-private.a -lstdc++ -lpthread -ldl -lm"
} > "$W/cgo.env"

echo "MIRZAQUIC_PRIVATE_LINK_CHECK=PASS"
sha256sum "$D/libmirzaquic-private.a"
