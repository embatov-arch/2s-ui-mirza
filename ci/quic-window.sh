#!/usr/bin/env bash
# The Actions checkout is disposable. Only the shared Go probe is needed.
set -euo pipefail
mkdir -p out
if ! command -v ethtool >/dev/null; then
  sudo apt-get update -qq
  sudo apt-get install -y ethtool
fi
# Omit native-peer instrumentation and let vaes.py build both Go executables.
sed -i "/^shutil.copyfile(here\/'meter.h'/,\$d" transport-lab/crypto/instrument.py
sed '/^      CGO_ENABLED=0 go build .*meter-main.go/d' transport-lab/direct/build.sh > out/nq-build.sh
NQ_METER=1 bash out/nq-build.sh
rev=8b31faa8777e126f92fa730c81916e1ac19830fd
git init -q out/exciting
git -C out/exciting fetch --no-tags --depth=1 https://github.com/JackDoan/exciting-crypto.git "$rev"
git -C out/exciting checkout --detach FETCH_HEAD
test "$(git -C out/exciting rev-parse HEAD)" = "$rev"
NQ_WINDOW=1 python3 ci/nq/vaes.py
{
  lscpu | grep -E '^Model name|^CPU\(s\):'
  echo 'NQ VAES, CGO_ENABLED=0, 1100 bytes, 32 per submission, no cap. Queue wait includes time asleep.'
  for label in baseline aggregate; do
    echo "ENGINE $label"
    cp "out/$label" out/probe
    sudo timeout -k 5s 45s env NQ_METER=1 NQ_ENGINE=vaes python3 -u out/run.py --datagrams-only quic
  done
} 2>&1 | tee out/results.txt
python3 ci/nq/window.py out/results.txt | tee out/comparison.txt
cat out/comparison.txt >> out/results.txt
