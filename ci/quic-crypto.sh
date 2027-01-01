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
NQ_METER=1 bash transport-lab/direct/build.sh
cflags=$(sed -n 's/^CGO_CFLAGS=//p' out/native.env)
ldflags=$(sed -n 's/^CGO_LDFLAGS=//p' out/native.env)
cc -O3 -Inative/modules/mirzaquic/transport $cflags out/meter-peer.c -o out/native-probe $ldflags -lm
{
  lscpu | grep -E 'Model name|^CPU\(s\):|Flags:'
  go version
  echo 'Linux IPv4, 1100-byte QUIC DATAGRAM, 3s/direction, no cap. NQ validates IDs, native counts bytes.'
  echo 'Sample ~1/128 calls. Elapsed ns include clock cost (timer). Percentiles saturate at 4095 ns.'
  echo 'AEAD input bytes: open includes tag, small <1000. hp_mask pools both directions. CPU includes all process threads.'
  echo 'Suites: 0x1301 AES-128-GCM, 0x1302 AES-256-GCM, 0x1303 ChaCha20-Poly1305.'
  sudo timeout -k 5s 60s env NQ_METER=1 python3 -u out/run.py --datagrams-only quic ngtcp2
} 2>&1 | tee out/results.txt
if [[ $(awk '$4=="CIPHER" {print $5}' out/results.txt | sort -u | wc -l) != 1 ]]; then
  echo 'WARNING: different negotiated cipher suites. Do not compare as identical algorithms.' | tee -a out/results.txt
fi
