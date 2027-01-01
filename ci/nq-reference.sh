#!/usr/bin/env bash
# Source from either QUIC lab. Use the same pinned ngtcp2 and BoringSSL.
nq_prepare_reference() {
  local rev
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
if [[ ${NQ_TRACE:-0} == 1 ]]; then
  python3 ci/nq/trace_native.py native/ci/native-build.sh
fi
GITHUB_ENV="$PWD/out/native.env" bash native/ci/native-build.sh linux
python3 transport-lab/peer.py

}
