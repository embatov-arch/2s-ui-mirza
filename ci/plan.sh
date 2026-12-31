#!/usr/bin/env bash
# Read the entire push. If its base is unavailable, choose all quick checks.
set -euo pipefail
source ci/versions.env
for key in zig go zeptun singbox iperf; do echo "$key=${!key}"; done
native=$(sha256sum r1.patch ci/native.sh | sha256sum | cut -d' ' -f1)
echo "native=r1-linux-amd64v3-$zig-$zeptun-$native"
product=$(sha256sum core.patch relay.patch dns.patch selection.go inbound.go router.go exchange.go stream.go batch.go mmsg.go r1udp.go packetpath/* bind.c build.sh ci/go.env | sha256sum | cut -d' ' -f1)
echo "binary=box-linux-amd64v3-$go-$singbox-$product"
unit=false dns=false fd=false policy=false package=false perf=false
quick() { unit=true; dns=true; fd=true; policy=true; }
case "${MODE:-push}" in
  benchmark) perf=true ;;
  quick) quick ;;
  all) quick; perf=true ;;
  push)
    if [[ -z "${BEFORE:-}" ]] || ! git diff --no-renames --name-only -z "$BEFORE" HEAD -- > "$RUNNER_TEMP/r1-changes"; then
      quick
    else
      while IFS= read -r -d '' file; do
        case "$file" in
          doh_test.go) dns=true ;;
          *_test.go) unit=true ;;
          dns.patch) dns=true; fd=true; policy=true ;;
          core.patch|relay.patch|selection.go) fd=true; policy=true ;;
          fd_test.py) fd=true ;;
          bench.py|peer.json) policy=true ;;
          probe.py|box.json|lab.json) fd=true; policy=true ;;
          r1.patch|*.go|*.c|packetpath/*|ci/native.sh) unit=true; fd=true; policy=true ;;
          ci/*|build.sh|.github/workflows/zeptun-r1-direct-quick.yml) quick ;;
        esac
      done < "$RUNNER_TEMP/r1-changes"
    fi ;;
  *) exit 2 ;;
esac
if [[ "${BENCH_REQUEST:-}" == true ]]; then perf=true; fi
if $fd || $policy || $perf; then package=true; fi
for key in unit dns fd policy package perf; do echo "$key=${!key}"; done
