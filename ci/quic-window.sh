#!/usr/bin/env bash
# Profile just the current NQ and the pinned native reference.
set -euo pipefail
mkdir -p out
source ci/nq-reference.sh
NQ_TRACE=1 nq_prepare_reference
sed '/^      CGO_ENABLED=0 go build .*meter-main.go/d' transport-lab/direct/build.sh > out/nq-build.sh
NQ_METER=1 bash out/nq-build.sh
rev=8b31faa8777e126f92fa730c81916e1ac19830fd
git init -q out/exciting
git -C out/exciting fetch --no-tags --depth=1 https://github.com/JackDoan/exciting-crypto.git "$rev"
git -C out/exciting checkout --detach FETCH_HEAD
test "$(git -C out/exciting rev-parse HEAD)" = "$rev"
python3 ci/nq/reference.py
python3 ci/nq/trace.py
NQ_VECTORS=1 python3 ci/nq/vaes.py
mv out/pure-probe out/probe
cflags=$(sed -n 's/^CGO_CFLAGS=//p' out/native.env)
ldflags=$(sed -n 's/^CGO_LDFLAGS=//p' out/native.env)
cc -O3 -g -no-pie -Inative/modules/mirzaquic/transport $cflags out/meter-peer.c -o out/native-probe $ldflags -lm
{
  lscpu | grep -E '^Model name|^CPU\(s\):'
  echo 'Linux IPv4, unique DATAGRAM payload 1100 B, 32 per submission, 3s/direction, GSO/GRO, no cap.'
  echo 'NQ VAES batch CGO_ENABLED=0 Reno, ngtcp2 BoringSSL CUBIC with padding.'
  echo 'NQ: connection-loop DATAGRAM producer, up to 4 ready batches per send turn, no producer goroutine.'
  echo 'NQ dedicated Linux socket: connection-owned nonblocking recvmmsg, inline sendmsg and netpoll when idle.'
  echo 'STAGE is sampled elapsed time. Nested stages overlap. Socket reads and queue waits may sleep.'
  echo 'VECTOR counts group calls. NQ scalar seal/open meters cover exceptions only. Compare total CPU per delivered packet.'
  for label in NQ ngtcp2; do
    echo "ENGINE $label"
    mode=quic
    if [[ $label == ngtcp2 ]]; then mode=ngtcp2; fi
    sudo timeout -k 5s 45s env NQ_METER=1 NQ_ENGINE=vaes python3 -u out/run.py --datagrams-only "$mode"
  done
} 2>&1 | tee out/results.txt
{
  python3 ci/nq/trace_report.py
  for profile in out/NQ-*.pprof; do
    echo "CPU $profile"
    go tool pprof -top -nodecount=15 out/probe "$profile"
  done
} | tee out/comparison.txt
cat out/comparison.txt >> out/results.txt
