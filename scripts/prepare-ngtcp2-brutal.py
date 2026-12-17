#!/usr/bin/env python3
"""Port the Steer Brutal controller to the pinned ngtcp2 revision.
Only runtime switching is exported; the settings ABI is unchanged.
"""
from pathlib import Path
import subprocess
import sys
import shutil
src = Path(sys.argv[1])
root = Path(__file__).resolve().parents[1]
vendor = root / "third_party" / "ngtcp2-brutal"
expected = "6a22a4d7a111f6b52391910e40ad3681a09cfb9c"
if subprocess.check_output(["git","-C",str(src),"rev-parse","HEAD"],text=True).strip() != expected:
    raise SystemExit("wrong ngtcp2 revision")
# Refuse ambiguous anchors and partial application.
edits = [
  [
    "lib/includes/ngtcp2/ngtcp2.h",
    "  NGTCP2_CC_ALGO_BBR = 0x02\n} ngtcp2_cc_algo;",
    "  NGTCP2_CC_ALGO_BBR = 0x02,\n  NGTCP2_CC_ALGO_BRUTAL = 0x03\n} ngtcp2_cc_algo;"
  ],
  [
    "lib/includes/ngtcp2/ngtcp2.h",
    "/**\n * @function\n *\n * `ngtcp2_conn_set_keep_alive_timeout`",
    "/**\n * Switch an established connection to Brutal (bytes/sec), or BBR if zero.\n */\nNGTCP2_EXTERN int ngtcp2_conn_set_cc_brutal(ngtcp2_conn *conn, uint64_t bps, ngtcp2_tstamp ts);\n\n/**\n * @function\n *\n * `ngtcp2_conn_set_keep_alive_timeout`"
  ],
  [
    "lib/ngtcp2_conn.h",
    "#include \"ngtcp2_bbr.h\"",
    "#include \"ngtcp2_bbr.h\"\n#include \"ngtcp2_brutal.h\""
  ],
  [
    "lib/ngtcp2_conn.h",
    "    ngtcp2_cc_bbr bbr;",
    "    ngtcp2_cc_bbr bbr;\n    ngtcp2_cc_brutal brutal;"
  ],
  [
    "lib/CMakeLists.txt",
    "  ngtcp2_bbr.c",
    "  ngtcp2_bbr.c\n  ngtcp2_brutal.c"
  ]
]
updates = {}
for path, old, new in edits:
    p = src / path
    s = updates.get(p, p.read_text())
    if s.count(new) == 1:
        continue
    if s.count(old) != 1:
        raise SystemExit("Brutal patch anchor mismatch: " + path)
    updates[p] = s.replace(old,new,1)
p = src / "lib/ngtcp2_conn.c"
s = p.read_text()
setter = (vendor / "set-cc-brutal.inc").read_text()
if setter not in s:
    if "ngtcp2_conn_set_cc_brutal(" in s:
        raise SystemExit("conflicting Brutal setter")
    updates[p] = s.rstrip() + "\n\n" + setter
for p, s in updates.items():
    p.write_text(s)
for name in ("ngtcp2_brutal.c", "ngtcp2_brutal.h"):
    shutil.copyfile(vendor / name, src / "lib" / name)
