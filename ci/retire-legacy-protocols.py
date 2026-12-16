from pathlib import Path
import re
import shutil
import sys
import subprocess as sp

root = Path(sys.argv[1]).resolve() / "sing-box"
changed = []

for file, proto, expected in (
    ("include/registry.go", "vmess", 3),
    ("include/quic.go", "hysteria", 3),
):
    p = root / file
    s = p.read_text()

    pattern = (
        r'^\t"github\.com/sagernet/sing-box/protocol/'
        + proto + r'"\n'
        + r'|^\t' + proto
        + r'\.Register(?:Inbound|Outbound)\(registry\)\n'
    )

    s, n = re.subn(pattern, "", s, flags=re.M)
    assert n == expected, (p, n)
    p.write_text(s)
    changed.append(p)

p = root / "include/quic_stub.go"
s = p.read_text()
s, n = re.subn(
    r'^\t(?:inbound|outbound)\.Register'
    r'\[option\.Hysteria(?:Inbound|Outbound)Options\]'
    r'[^\n]*\n(?:[^\n]*\n)*?^\t\}\)\n',
    "",
    s,
    flags=re.M
)
assert n == 2, (p, n)
p.write_text(s)
changed.append(p)

sp.check_call(["gofmt", "-w", *map(str, changed)])

for proto in ("vmess", "hysteria"):
    p = root / "protocol" / proto
    assert p.is_dir(), p
    shutil.rmtree(p)
    print("REMOVED_UPSTREAM_PROTOCOL", proto)

print("MIRZA_LEGACY_PROTOCOL_RETIREMENT=APPLIED")
