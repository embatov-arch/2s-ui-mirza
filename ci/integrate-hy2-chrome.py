#!/usr/bin/env python3
from pathlib import Path
import subprocess
import sys

root = Path(sys.argv[1]).resolve()

p = root / "sing-box/protocol/hysteria2/mirza_native_linux.go"
s = p.read_text()

old = '\tif o.ChromeParrot {\n\t\treturn nil, errors.New("native Hysteria2 candidate: Chrome parrot is not supported yet")\n\t}\n'

assert s.count(old) == 1
p.write_text(s.replace(old, ""))

subprocess.check_call(["gofmt", "-w", str(p)])

for name in (
    "chrome_profile_linux.go",
    "chrome_initial_linux.go",
):
    assert not (root / "modules/mirzaquic-purego/transport" / name).exists()

print("MIRZA_CHROME_PARROT=REMOVED_FROM_BUILD")
