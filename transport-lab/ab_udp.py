"""Compare ready R1 binaries under uncapped UDP load on one runner."""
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
seconds = 4
binaries = {"before": before, "after": after}
for directory in binaries.values():
    (directory / "rows.jsonl").write_text("")
    (directory / "summary").write_text(f"Uncapped {kind}, iperf3 -u -b 0 -l 1350, {seconds}s per case\n")
    if (directory / "tuic-ab.txt").exists():
        raise RuntimeError("unexpected native ngtcp2 variant")

def counters(log, name):
    lines = re.findall(r"^" + name + r" [^\n]+", log, re.M)
    if not lines:
        raise RuntimeError("missing " + name)
    return {k:int(v) for k,v in re.findall(r"(\w+)=(\d+)", lines[-1])}

# Each case has a fresh client and server. The same driver runs both binaries.
def measure(tag, direction, label):
    directory = binaries[label]
    os.chdir(directory)
    sys.argv = ["bench.py", iperf, "throughput"]
    spec = importlib.util.spec_from_file_location("r1bench", after / "bench.py")
    bench = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bench)
    bench.failed = []
    assert bench.profile and not bench.cpu_run and not bench.tuic_ab
    original = bench.test
    def uncapped(*args, **kwargs):
        kwargs.update(rate=0, seconds=seconds)
        return original(*args, **kwargs)
    bench.test = uncapped
    results = Path("rows.jsonl")
    old_count = len(results.read_text().splitlines())
    print("\n==========", tag, direction, label, "==========", flush=True)
    bench.bench(tag, (kind, direction == "DN"))
    lines = results.read_text().splitlines()
    if bench.failed or len(lines) != old_count+1:
        raise RuntimeError(f"incomplete {tag} {label} {direction}: {bench.failed}")
    row = json.loads(lines[-1])
    if (row["route"], row["mode"], row["direction"], row["mbps"], row["seconds"]) != (tag, kind, direction, 0, seconds):
        raise RuntimeError("unexpected test case")
    received_mb = row["receiver_bytes"]/1e6
    if not received_mb:
        raise RuntimeError("no received UDP payload")
    logs = [Path(f"{tag}-{kind}-{direction}-{stage}.log").read_text(errors="replace")
            for stage in ("engine", "peer")]
    sockets = [counters(log, "R1_TRANSPORT") for log in logs]
    queues = [counters(log, "R1_QUIC_RX") for log in logs]
    if mode == "udp" and any(s["process_quic_gso"] for s in sockets):
        raise RuntimeError("QUIC GSO was not disabled")
    tx, rx = (0, 1) if direction == "UP" else (1, 0)
    sender, receiver = queues[tx], queues[rx]
    if label == "after" and not sender.get(tag+"_submitted"):
        raise RuntimeError("missing new sender counters")
    row.update(variant=label, sockets=sockets, queues=queues,
               client_ms_per_mb=10*row["client_cpu"]*row["elapsed"]/received_mb,
               server_ms_per_mb=10*row["proxy_cpu"]*row["elapsed"]/received_mb,
               r1_drops=counters(logs[0], "R1")["udp_dropped"],
               quic_drops=receiver["queue_drops"], session_drops=receiver[tag+"_session_drops"],
               submitted=sender.get(tag+"_submitted", "-"),
               fragmented=sender.get(tag+"_fragmented", "-"),
               queued_frames=sender.get(tag+"_queued_frames", "-"),
               gso=sockets[tx]["process_quic_gso"], gro=sockets[rx]["process_quic_gro"])
    print(json.dumps(row, sort_keys=True), flush=True)
    return row

rows = []
errors = []
for tag in ("tuic", "hy2"):
    for direction, order in (("UP", ("before", "after")), ("DN", ("after", "before"))):
        for label in order:
            try:
                rows.append(measure(tag, direction, label))
            except Exception as exc:
                errors.append((tag, direction, label, str(exc)))
                print("FAILED", errors[-1], flush=True)

print(f"\nUncapped {kind} / 1350 bytes / {seconds}s / hy2 uses Salamander")
print("protocol dir version TX_Mbps RX_Mbps loss_pct client_ms/MB server_ms/MB R1_drops RX_quic_drops RX_session_drops TX_submitted TX_fragmented TX_frames TX_GSO RX_GRO")
for r in rows:
    print(r["route"], r["direction"], r["variant"],
          f'{r["tx"]*1000:.2f} {r["rx"]*1000:.2f} {r["metric"]:.3f}',
          f'{r["client_ms_per_mb"]:.3f} {r["server_ms_per_mb"]:.3f}',
          *(r[k] for k in ("r1_drops", "quic_drops", "session_drops", "submitted",
                           "fragmented", "queued_frames", "gso", "gro")))
print("RX is delivered payload under overload. GSO/GRO are observed groups. Dashes mark unavailable counters.")
if errors or len(rows) != 8:
    raise SystemExit(f"Incomplete load comparison: {errors}")
