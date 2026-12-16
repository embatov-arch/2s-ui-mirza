from pathlib import Path
import re
import shutil
import subprocess as sp
import sys

panel = Path.cwd().resolve()
root = Path(sys.argv[1]).resolve()
core = root / "sing-box"
quic = root / "trace-deps/sing-quic"

old = quic / "hysteria"
common = quic / "quiccommon"

assert old.is_dir(), old
assert common.is_dir(), common

changed = []

# Extract the original constants without changing their values.
names = {
    "MbpsToBps",
    "DefaultStreamReceiveWindow",
    "DefaultConnReceiveWindow",
    "DefaultMaxIdleTimeout",
    "DefaultKeepAlivePeriod",
}

source = (old / "protocol.go").read_text()
constants = []

for line in source.splitlines():
    m = re.match(r"\s*(\w+)\s*=", line)
    if m and m.group(1) in names:
        constants.append(line.strip())

assert len(constants) == len(names), constants

# Reuse the original port range parser.
source = (old / "client.go").read_text()
m = re.search(
    r"^func ParsePorts\([^\n]+\n.*?^\}",
    source,
    re.M | re.S
)
assert m, "ParsePorts not found"

p = common / "hysteria_settings.go"
assert not p.exists()

p.write_text(
    'package quiccommon\n\n'
    'import (\n'
    '"math"\n'
    '"strconv"\n'
    '"strings"\n'
    '"time"\n'
    'E "github.com/sagernet/sing/common/exceptions"\n'
    ')\n\n'
    'const (\n'
    + '\n'.join(constants)
    + '\n)\n\n'
    + m.group(0)
    + '\n'
)
changed.append(p)

# The reference Hysteria2 client still uses the original
# port hopping implementation for independent interop tests.
# Native Mirza port hopping remains unchanged.
hop = quic / "hysteria2/internal/legacyhop"
hop.mkdir(parents=True, exist_ok=False)

p = hop / "hop.go"
s = (old / "hop.go").read_text()
assert s.count("package hysteria\n") == 1
p.write_text(s.replace(
    "package hysteria\n",
    "package legacyhop\n",
    1
))
changed.append(p)

base = "github.com/sagernet/sing-quic"
common_path = base + "/quiccommon"
legacy_path = base + "/hysteria2/internal/legacyhop"

def pattern(path):
    return re.compile(
        r'^([ \t]*)(?:(\w+)[ \t]+)?"'
        + re.escape(path)
        + r'"[ \t]*\n',
        re.M
    )

def move_import(s, match, alias):
    existing = pattern(common_path).search(s)

    if existing:
        target = existing.group(2) or "quiccommon"
        s = s[:match.start()] + s[match.end():]
    else:
        target = "quiccommon"
        s = (
            s[:match.start()]
            + match.group(1)
            + '"' + common_path + '"\n'
            + s[match.end():]
        )

    if alias != target:
        s = re.sub(
            r"\b" + re.escape(alias) + r"\.",
            target + ".",
            s
        )

    return s

allowed = names | {"ParsePorts"}

for directory in (panel / "core", core, quic):

    for p in directory.rglob("*.go"):

        if old in p.parents:
            continue

        s = p.read_text()
        original = s

        match = pattern(base + "/hysteria").search(s)

        if match:
            alias = match.group(2) or "hysteria"

            symbols = set(re.findall(
                r"\b" + re.escape(alias) + r"\.(\w+)",
                s
            ))

            if "NewHopConn" in symbols:
                assert p == quic / "hysteria2/client.go", p

                s = s.replace(
                    alias + ".NewHopConn",
                    "legacyhop.NewHopConn"
                )

                s = s.replace(
                    "import (\n",
                    'import (\n"' + legacy_path + '"\n',
                    1
                )

                symbols.remove("NewHopConn")
                match = pattern(base + "/hysteria").search(s)

            assert symbols <= allowed, (p, symbols - allowed)

            s = move_import(s, match, alias)

        # Remove imports of the heavy qtls root where
        # only transport-neutral options/context are used.
        match = pattern(base).search(s)

        if match:
            alias = match.group(2) or "qtls"

            symbols = set(re.findall(
                r"\b" + re.escape(alias) + r"\.(\w+)",
                s
            ))

            neutral = {
                "QUICOptions",
                "ContextWithKeepSession",
                "KeepSessionFromContext",
            }

            if symbols and symbols <= neutral:
                s = move_import(s, match, alias)

        if s != original:
            p.write_text(s)
            changed.append(p)
            print("MOVED_SHARED_IMPORT", p)


# Retain the old Brutal implementation exclusively for
# the remaining legacy Hysteria2 interoperability path.
# Mirza QUIC uses its own existing recovery controller.

old_cc = old / "congestion"
new_cc = quic / "hysteria2/internal/legacycongestion"

assert old_cc.is_dir(), old_cc
assert not new_cc.exists(), new_cc

shutil.copytree(old_cc, new_cc)

old_import = base + "/hysteria/congestion"
new_import = base + "/hysteria2/internal/legacycongestion"

for p in new_cc.rglob("*.go"):
    changed.append(p)

for name in ("client.go", "service.go"):
    p = quic / "hysteria2" / name
    s = p.read_text()

    assert s.count('"' + old_import + '"') == 1, p

    s = s.replace(
        '"' + old_import + '"',
        '"' + new_import + '"'
    )

    p.write_text(s)
    changed.append(p)

    print("MOVED_LEGACY_CONGESTION_IMPORT", p)

print("MIRZA_LEGACY_BRUTAL_ISOLATED=PASS")

# Verify that nothing still imports Hysteria1.
for directory in (panel / "core", core, quic):
    for p in directory.rglob("*.go"):
        if old in p.parents:
            continue
        source = p.read_text()
        assert not re.search(
            r'"' + re.escape(base + "/hysteria") + r'(?:/[^"]*)?"',
            source
        ), ("Retired Hysteria1 import remains", p)

sp.check_call([
    "gofmt", "-w",
    *map(str, dict.fromkeys(changed))
])

shutil.rmtree(old)

assert not old.exists()

print("MIRZA_HYSTERIA1_LIBRARY=REMOVED")
print("MIRZA_SHARED_QUIC_IMPORTS=EXTRACTED")
