from pathlib import Path
import sys
import re

root = Path(sys.argv[1]).resolve()

# Reuse the pinned and previously implemented network
# namespace / TUN / iperf benchmark, not a synthetic echo.
src = root / "ci/final-bench.py"
dst = root / "ci/bench-native-only.py"

s = src.read_text()

def replace(a,b,n=1):
    global s
    assert s.count(a)==n,(a,s.count(a),n)
    s=s.replace(a,b)

replace(
    "OUT=ROOT/'bench-results'; OUT.mkdir(exist_ok=True)",
    '''PROXY=os.environ["MIRZA_BENCH_PROTOCOL"]
assert PROXY in ("tuic","hysteria2"),PROXY
OUT=ROOT/("bench-results-"+PROXY)
OUT.mkdir(exist_ok=False)'''
)

replace(
    "BINS={'stock':ROOT/'dist/sing-box-stock','mirza':ROOT/'dist/sing-box-trace'}",
    "BINS={'mirza':ROOT/'dist/sing-box-trace'}"
)

# Use the actual revision being benchmarked.
s,n=re.subn(
    r"^CUSTOM='[^']+'",
    'CUSTOM=os.environ["MIRZA_BENCH_COMMIT"]',
    s,flags=re.M
)
assert n==1

s,n=re.subn(
    r"^STOCK='[^']+'",
    "STOCK='not-tested'",
    s,flags=re.M
)
assert n==1

replace(
    "if variant=='mirza':",
    "if variant=='mirza' and PROXY=='tuic':"
)

# Reuse the original network topology.
# Only substitute the application protocol configuration.
marker=" for b in BINS.values():"

replace(
    marker,
    ''' if PROXY=="hysteria2":
  server=json.loads(sc.read_text())
  client=json.loads(cc.read_text())

  inbound=server["inbounds"][0]
  outbound=client["outbounds"][0]

  inbound["type"]="hysteria2"
  outbound["type"]="hysteria2"

  inbound["users"]=[{"name":"bench","password":pw}]

  for k in ("congestion_control","auth_timeout","zero_rtt_handshake"):
   inbound.pop(k,None)

  for k in ("uuid","congestion_control","udp_relay_mode"):
   outbound.pop(k,None)

  inbound["up_mbps"]=0
  inbound["down_mbps"]=0
  outbound["up_mbps"]=0
  outbound["down_mbps"]=0

  # No configured bandwidth ceiling.
  sc.write_text(json.dumps(server))
  cc.write_text(json.dumps(client))

'''+marker
)

replace(
    "for variant in (('stock','mirza') if rep==1 else ('mirza','stock')):",
    "for variant in ('mirza',):"
)

replace(
    "for variant in ('stock','mirza'):",
    "for variant in ('mirza',):"
)

# TCP includes an unpaced maximum-throughput run.
# UDP uses the offered-rate matrix for reliable loss measurement.
replace(
    "for rate in RATES:",
    "for rate in ((*RATES,0) if proto=='tcp' else RATES):",
    2
)

replace(
    "f'{rate}M'",
    "('0' if rate==0 else f'{rate}M')"
)

replace(
    "len(allrows)!=64",
    "len(allrows)!=36"
)

replace(
    "{len(allrows)}/64",
    "{len(allrows)}/36"
)

replace(
    "out=dict(variant=variant,protocol=proto,",
    "out=dict(proxy=PROXY,variant=variant,protocol=proto,"
)

replace(
    "meta=dict(stock=STOCK,",
    "meta=dict(proxy=PROXY,stock=STOCK,"
)

compile(s,str(dst),"exec")
dst.write_text(s)

print("MIRZA_NATIVE_BENCHMARK_PREPARED=PASS")
