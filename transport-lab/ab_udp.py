"""Paired test of already-built R1 binaries; no compilation or full sweep."""
import importlib.util
import json
import os
from pathlib import Path
import re
import sys

mode = sys.argv[1]
if mode not in ("udp","gsro"):
    raise ValueError(mode)
kind = mode.upper()
iperf = str(Path(sys.argv[2]).resolve(strict=True))
before, after = (Path(arg).resolve(strict=True) for arg in sys.argv[3:])
# QUIC GSO is enabled for the GSRO fixture; actual socket counters
# determine which offload path was exercised, not just this setting.
os.environ["QUIC_GO_DISABLE_GSO"] = "false" if mode == "gsro" else "true"
rate = 500
seconds = 4
binaries = {"before": before, "after": after}
for directory in binaries.values():
    (directory / "rows.jsonl").write_text("")
    (directory / "summary").write_text(f"Paired TUIC {kind}, 500 Mbit/s, 4s, QUIC GSO {os.environ['QUIC_GO_DISABLE_GSO']} (disable flag)\n")
    if (directory / "tuic-ab.txt").exists():
        raise RuntimeError("native ngtcp2 variant is not the control")
rows = {}

def socket_counts(path):
    matches = re.findall(r"R1_TRANSPORT [^\n]+", path.read_text(errors="replace"))
    if not matches:
        raise RuntimeError("missing socket counters: " + str(path))
    return {k:int(v) for k,v in re.findall(r"(\w+)=(\d+)", matches[-1])}

# AB in UP, BA in DN: both on the same runner, each case exactly once.
for label, direction in (("before","UP"),("after","UP"),("after","DN"),("before","DN")):
    directory = binaries[label]
    os.chdir(directory)
    sys.argv = ["bench.py", iperf, "throughput"]
    spec = importlib.util.spec_from_file_location("r1bench", directory/"bench.py")
    bench = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bench)
    bench.failed = []
    assert bench.profile and not bench.cpu_run and not bench.tuic_ab
    original = bench.test
    def fixed_test(*args, **kwargs):
        kwargs.update(rate=rate,seconds=seconds)
        return original(*args, **kwargs)
    bench.test = fixed_test
    old_count = len(Path("rows.jsonl").read_text().splitlines())
    print("\n==========",label,direction,"==========",flush=True)
    bench.bench("tuic",(kind,direction=="DN"))
    lines = Path("rows.jsonl").read_text().splitlines()
    if bench.failed or len(lines)!=old_count+1:
        raise RuntimeError(f"incomplete {label} {direction}: {bench.failed}")
    row = json.loads(lines[-1])
    if row["mode"]!=kind or row["direction"]!=direction or row["mbps"]!=rate:
        raise RuntimeError("unexpected test case")
    received_mb = row["receiver_bytes"]/1e6
    if not received_mb:
        raise RuntimeError("no received UDP payload")
    client = socket_counts(Path(f"tuic-{kind}-{direction}-engine.log"))
    server = socket_counts(Path(f"tuic-{kind}-{direction}-peer.log"))
    if mode=="udp" and (client.get("process_quic_gso")!=0 or server.get("process_quic_gso")!=0):
        raise RuntimeError("QUIC GSO was not disabled")
    # The pinned peer-only report predates mmsg counters; the TUN
    # endpoint logs them. Do not invent a server counter or rebuild it.
    if label=="after" and ("process_quic_mmsg_groups" not in client or "process_quic_mmsg_packets" not in client):
        raise RuntimeError("missing new client sendmmsg counters")
    row["client_ms_per_mb"]=10*row["client_cpu"]*row["elapsed"]/received_mb
    row["server_ms_per_mb"]=10*row["proxy_cpu"]*row["elapsed"]/received_mb
    row["client_socket"]=client
    row["server_socket"]=server
    rows[label,direction]=row
    print(json.dumps({"variant":label,**row},sort_keys=True),flush=True)

print(f"\n========== PAIRED {kind} / QUIC GSO {'REQUESTED' if mode=='gsro' else 'OFF'} ==========")
print("dir variant TX_Mbps RX_Mbps loss_pct client_CPU_ms/MB server_CPU_ms/MB mmsg_groups_client/server GSO_groups_client/server GRO_groups_client/server")
for direction in ("UP","DN"):
    for label in ("before","after"):
        r=rows[label,direction]
        c,s=r["client_socket"],r["server_socket"]
        print(direction,label,f'{r["tx"]*1000:.2f} {r["rx"]*1000:.2f} {r["metric"]:.3f} {r["client_ms_per_mb"]:.3f} {r["server_ms_per_mb"]:.3f}',
              f'{c.get("process_quic_mmsg_groups","-")}/{s.get("process_quic_mmsg_groups","-")}',
              f'{c.get("process_quic_gso","-")}/{s.get("process_quic_gso","-")}',
              f'{c.get("process_quic_gro","-")}/{s.get("process_quic_gro","-")}')
        if mode=="gsro":
            sender,receiver=(c,s) if direction=="UP" else (s,c)
            gs,gr=sender.get("process_quic_gso",0),receiver.get("process_quic_gro",0)
            print("  QUIC payload-direction GSO/GRO:",gs,gr,"CONFIRMED" if gs>0 and gr>0 else "NOT BOTH OBSERVED")
    a,b=rows["before",direction],rows["after",direction]
    print(direction,"delta CPU ms/MB client/server:",
          *(f'{100*(b[k]/a[k]-1):+.2f}%' if a[k] else "n/a" for k in ("client_ms_per_mb","server_ms_per_mb")))
print("A dash indicates a counter not recorded by that pinned binary. CPU cost divided by delivered payload, not offered traffic. One paired sample; not an Android or VPS result.")
