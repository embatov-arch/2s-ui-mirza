from pathlib import Path
import re
import shutil
import sys

panel=Path.cwd()
root=Path(sys.argv[1]).resolve()

# The reference tests have already been executed separately.
# Preserve their source outside the cleaned production package.

reference=root/"reference-tests"
reference.mkdir(exist_ok=False)

core=panel/"core"

# Preserve the shared UDP test helper.
p=core/"quic_close_test.go"
s=p.read_text()
a=s.index("func freeUDPPort(")

helper=core/"native_udp_port_test.go"

assert not helper.exists()

helper.write_text(
    'package core\n\n'
    'import ("net";"testing")\n\n'
    +s[a:]
)

# Migrate tests of the extracted application protocol.

for p in core.rglob("*_test.go"):
    s=p.read_text()

    s=s.replace(
        '"github.com/sagernet/sing-quic/hysteria2"',
        '"github.com/sagernet/sing-box/common/hysteria2wire"'
    )

    s=s.replace(
        '"github.com/sagernet/sing-quic/quiccommon"',
        '"github.com/sagernet/sing-box/common/quiccommon"'
    )

    p.write_text(s)

# Explicitly separate tests requiring an independent old peer.
# Do not exclude any other tests automatically.

for name in (
    "quic_close_test.go",
    "naive_forwarded_test.go",
    "hysteria2_http_handler_test.go",
    "hysteria2_source_rebind_test.go",
):
    p=core/name
    assert p.is_file(),p
    shutil.move(p,reference/name)
    print("REFERENCE_ONLY_TEST",name)

# Native/native only: do not report native/native as legacy interop.

p=core/"hysteria2_native_test.go"
s=p.read_text()

old='[][2]string{{"1", "1"}, {"1", "0"}, {"0", "1"}}'
assert s.count(old)==1

p.write_text(s.replace(old,'[][2]string{{"1", "1"}}'))

for name in (
    "hysteria2_auto_hop_test.go",
    "hysteria2_local_hop_test.go",
):
    p=core/name
    s=p.read_text()

    s,n=re.subn(
        r'\[\]string\{\s*"1",\s*"0"\s*\}',
        '[]string{"1"}',
        s
    )

    assert n==1,(name,n)
    p.write_text(s)

# Do not permit a test to silently restore a removed engine.

pattern=re.compile(
    r'"(?:github\.com/sagernet/(?:quic-go|sing-quic)'
    r'|github\.com/quic-go/quic-go)(?:/[^"]*)?"'
)

for p in core.rglob("*_test.go"):
    assert not pattern.search(p.read_text()),(
        "Unexpected legacy test dependency",p
    )

print("MIRZA_CLEAN_REGRESSION_PREPARED=PASS")
