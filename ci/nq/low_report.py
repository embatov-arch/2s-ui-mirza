"""Report CPU per delivered byte only for comparable low-rate pairs."""
import csv
from pathlib import Path
import re

root = Path("package")
with (root/"results.csv").open() as f:
    rows = list(csv.DictReader(f))

pairs = {}
for row in rows:
    ip, rate, direction, engine = (row[k] for k in ("family", "target_mbps", "direction", "engine"))
    pair = pairs.setdefault((ip, rate, direction), {})
    if engine in pair:
        raise ValueError("duplicate benchmark row")
    pair[engine] = row

def values(text, pattern):
    m = re.search(pattern, text, re.M)
    if not m:
        raise ValueError("missing counter: "+pattern)
    return tuple(map(int, m.groups()))

def counters(ip, rate, direction, engine):
    prefix = root/"logs"/f"{ip.lower()}-{rate}-{direction}-{engine}"
    tx, rx = (Path(f"{prefix}-{i}.txt").read_text() for i in ((0,1) if direction=="UP" else (1,0)))
    delivered, dup, deliveries = values(rx, r"^UNIQUE (\d+) DUPLICATES (\d+) DELIVERIES (\d+)")
    if dup or not delivered:
        raise ValueError(f"{prefix}: invalid delivery")
    txmsg, = values(tx, r"^GROUPS \d+ \d+ (\d+) \d+")
    rxmsg, = values(rx, r"^GROUPS \d+ \d+ \d+ (\d+)")
    def usage(text):
        user, system, voluntary, involuntary = values(text, r"^USAGE user_us=(\d+) system_us=(\d+) voluntary=(\d+) involuntary=(\d+)")
        return (voluntary+involuntary)*1000/delivered, system*1000/delivered
    tc, ts = usage(tx)
    rc, rs = usage(rx)
    label = f"{ip} {rate:>4} {direction} {engine:7}"
    extra = ""
    if engine=="NQ":
        regs, = values(tx, r"^REGISTRATIONS (\d+)")
        turns, polls, hits = values(rx, r"^SOCKET turns=(\d+).*? polls=(\d+) hits=(\d+)")
        source, = values(tx, r"^SOCKET .*? separate_src=(\d+)")
        extra = (f" packets/registration={delivered/max(1,regs):.2f}"
                 f" rx_turns={turns} empty_polls={polls-hits} direct_sources={source}"
                 f" packets/delivery={delivered/max(1,deliveries):.2f}")
    print(f"{label} switches/1k tx/rx={tc:.2f}/{rc:.2f} sys_ns/packet={ts:.1f}/{rs:.1f}"
          f" delivered/socket_msg={delivered/max(1,txmsg):.2f}/{delivered/max(1,rxmsg):.2f}"+extra)

expected = {(ip, str(rate), direction) for ip in ("IPv4","IPv6")
            for rate in (5,10,50,100,300,500,1000) for direction in ("UP","DN")}
if set(pairs)!=expected:
    raise ValueError("incomplete rate matrix")
matched = parity = 0
for key, pair in pairs.items():
    nq, ng = pair["NQ"], pair["ngtcp2"]
    for engine in ("NQ", "ngtcp2"):
        counters(*key, engine)
    def ratio(field):
        return float(nq[field])/max(1e-12,float(ng[field]))
    reasons = []
    if len({r[f] for r in pair.values() for f in ("cipher_tx","cipher_rx")})!=1:
        reasons.append("cipher")
    if any(r["target_status"]!="OK" or abs(float(r["rx_mbps"])/int(key[1])-1)>.01 for r in pair.values()):
        reasons.append("rate")
    if abs(ratio("rx_mbps")-1)>.01:
        reasons.append("delivery")
    if any(float(r["loss_pct"])>.1 for r in pair.values()):
        reasons.append("loss")
    if reasons:
        print("UNMATCHED", *key, ",".join(reasons))
        continue
    matched += 1
    total = ratio("total_cpu_ms_per_MB")
    parity += total<=1
    print("MATCHED", *key, f"NQ/ngtcp2 CPU per delivered MB tx={ratio('tx_cpu_ms_per_MB'):.3f}"
          f" rx={ratio('rx_cpu_ms_per_MB'):.3f} total={total:.3f}")
print(f"LOW_RATE comparable={matched}/{len(expected)} NQ_at_or_below_ngtcp2={parity}/{matched}")
if not matched:
    raise ValueError("no comparable results")
