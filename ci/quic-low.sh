#!/usr/bin/env bash
# Keep the server lab's credit calculation, clocks and Reno configuration.
# Each pair runs serially on one worker. Match the non-VAES VPS crypto path.
set -euo pipefail
export NQ_LOW=1
bash labs/nq-server/build
{
  sudo python3 -u package/run.py --family both --direction both --nq-crypto go \
    --rates 5,10,50,100,300,500,1000 --seconds 2
  python3 ci/nq/low_report.py
} 2>&1 | tee out/results.txt
