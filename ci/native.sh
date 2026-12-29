#!/usr/bin/env bash
set -euo pipefail
mkdir -p native-out
cd candidate
git apply ../r1.patch
diff -u <(printf '%s\n' build.zig src/device/linux.zig src/ffi/ffi.zig src/handler/handler.zig src/packet/pool.zig src/stack/tcp.zig src/stack/udp.zig) <(git diff --name-only)
zig build boxlib -Dtarget=x86_64-linux-gnu -Dcpu=x86_64_v3 -Doptimize=fast
cp -L zig-out/lib/libzeptun.so ../native-out/libzeptun.so.1
cp include/zeptun.h ../native-out/
