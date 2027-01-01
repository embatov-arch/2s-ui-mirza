#!/usr/bin/env bash
# Called only by [nq-direct] [nq-crypto]. No pprof, rates or proxy wrappers.
set -euo pipefail
mkdir -p out
rev=55ddb98e0c32fbd11f3b8cb4fb03c9872940c7a8
git init -q native
git -C native fetch --no-tags --depth=1 https://github.com/embatov-arch/SFA-Mieru.git "$rev"
git -C native checkout --detach FETCH_HEAD
test "$(git -C native rev-parse HEAD)" = "$rev"
if ! command -v ninja >/dev/null || ! command -v ethtool >/dev/null; then
  sudo apt-get update -qq
  sudo apt-get install -y ninja-build ethtool
fi
# Build the same pinned native reference locally on this Actions runner.
# Keep the C flags out of both the following Go build and other workflow steps.
GITHUB_ENV="$PWD/out/native.env" bash native/ci/native-build.sh linux
python3 transport-lab/peer.py
# Only generate the metered test tree. Compile the two modes together below.
sed '/^      CGO_ENABLED=0 go build .*meter-main.go/d' transport-lab/direct/build.sh > out/nq-build.sh
NQ_METER=1 bash out/nq-build.sh
# CC0 experimental kernels only in the throwaway Linux probe.
vaes_rev=8b31faa8777e126f92fa730c81916e1ac19830fd
git init -q out/exciting
git -C out/exciting fetch --no-tags --depth=1 https://github.com/JackDoan/exciting-crypto.git "$vaes_rev"
git -C out/exciting checkout --detach FETCH_HEAD
test "$(git -C out/exciting rev-parse HEAD)" = "$vaes_rev"
python3 ci/nq/vaes.py
python3 ci/nq/apply.py
cflags=$(sed -n 's/^CGO_CFLAGS=//p' out/native.env)
ldflags=$(sed -n 's/^CGO_LDFLAGS=//p' out/native.env)
root=$PWD
(
  export CGO_ENABLED=1
  export CGO_CFLAGS="-O3 -I$root/native/.native/linux/src/boringssl/include"
  crypto=$(find "$root/native/.native/linux/build/boringssl" -name libcrypto.a -type f -print -quit)
  test -f "$crypto"
  export CGO_LDFLAGS="$crypto -lstdc++ -lpthread -ldl -lm"
  cd after/box
  NQ_ENGINE=boring go test -mod=mod -ldflags '-checklinkname=0' -count=1 -run '^TestLabBoringVector$' github.com/sagernet/quic-go/internal/handshake
  go build -mod=mod -ldflags '-checklinkname=0' -o "$root/out/boring-probe" "$root/out/meter-main.go"
)
cc -O3 -Inative/modules/mirzaquic/transport $cflags out/meter-peer.c -o out/native-probe $ldflags -lm
{
  lscpu | grep -E 'Model name|^CPU\(s\):|Flags:'
  go version
  echo 'Linux IPv4, 1100-byte QUIC DATAGRAM, 3s/direction, no cap. NQ validates IDs, native counts bytes.'
  echo 'Sample ~1/128 calls. Elapsed ns include clock cost (timer). Percentiles saturate at 4095 ns.'
  echo 'AEAD input bytes: open includes tag, small <1000. hp_mask pools both directions. CPU includes all process threads.'
  echo 'Suites: 0x1301 AES-128-GCM, 0x1302 AES-256-GCM, 0x1303 ChaCha20-Poly1305.'
  echo 'STAGE units: packets except udp_read_wait (socket messages incl. waiting) and queue_full_wait (waits). Durations overlap.'
  echo 'Go and VAES share the same CGO_ENABLED=0 probe. Stage timing is enabled for the separate BoringSSL probe.'
  for engine in go vaes boring ngtcp2; do
    case "$engine" in
      go|vaes) cp out/pure-probe out/probe ;;
      boring) cp out/boring-probe out/probe ;;
    esac
    mode=quic
    if [[ $engine == ngtcp2 ]]; then mode=ngtcp2; fi
    echo "ENGINE $engine"
    sudo timeout -k 5s 45s env NQ_METER=1 NQ_ENGINE="$engine" python3 -u out/run.py --datagrams-only "$mode"
  done
} 2>&1 | tee out/results.txt
if [[ $(awk '$4=="CIPHER" {print $5}' out/results.txt | sort -u | wc -l) != 1 ]]; then
  echo 'WARNING: different negotiated cipher suites. Do not compare as identical algorithms.' | tee -a out/results.txt
fi
python3 ci/nq/report.py out/results.txt | tee -a out/comparison.txt
cat out/comparison.txt >> out/results.txt
