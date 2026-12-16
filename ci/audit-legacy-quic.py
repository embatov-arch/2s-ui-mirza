from pathlib import Path
import json
import re
import subprocess as sp
import sys

root = Path(sys.argv[1]).resolve()
tags = sys.argv[2]

prefixes = (
    "github.com/sagernet/quic-go",
    "github.com/quic-go/quic-go",
    "github.com/sagernet/sing-quic",
)

def legacy(name):
    return any(
        name == p or name.startswith(p + "/")
        for p in prefixes
    )

all_legacy = set()
all_edges = set()

targets = (
    ("panel", Path.cwd(), ["."]),
    ("standalone", root / "sing-box", ["./cmd/sing-box"]),
    ("libbox-linux", root / "sing-box", ["./experimental/libbox"]),
)

for name, cwd, packages in targets:

    raw = sp.check_output([
        "go", "list",
        "-tags", tags,
        "-deps", "-json",
        *packages
    ], cwd=cwd, text=True)

    decoder = json.JSONDecoder()
    pos = 0

    while pos < len(raw):

        while pos < len(raw) and raw[pos].isspace():
            pos += 1

        if pos == len(raw):
            break

        pkg, pos = decoder.raw_decode(raw, pos)

        path = pkg["ImportPath"]

        if legacy(path):
            all_legacy.add(path)

        assert path != "github.com/sagernet/sing-quic/hysteria", path
        assert not path.startswith(
            "github.com/sagernet/sing-quic/hysteria/"
        ), path

        imports = [
            x for x in pkg.get("Imports", [])
            if legacy(x)
        ]

        if not imports or legacy(path):
            continue

        for dep in imports:
            all_edges.add((path, dep))

        directory = Path(pkg.get("Dir", "."))

        for file in pkg.get("GoFiles", []) + pkg.get("CgoFiles", []):
            source = directory / file

            if not source.is_file():
                continue

            for number, line in enumerate(
                source.read_text(errors="replace").splitlines(), 1
            ):
                if any('"' + dep + '"' in line for dep in imports):
                    print(
                        "LEGACY_IMPORT",
                        name, path,
                        file + ":" + str(number),
                        line.strip()
                    )

for path, dep in sorted(all_edges):
    print("DEPENDENCY", path, "->", dep)

for prefix in prefixes:
    count = sum(
        p == prefix or p.startswith(prefix + "/")
        for p in all_legacy
    )
    print("LEGACY_PACKAGE_COUNT", prefix, count)

print("MIRZA_HYSTERIA1_DEPENDENCY=ABSENT")
print(
    "MIRZA_LEGACY_QUIC_RELEASE_READY="
    + ("YES" if not all_legacy else "NO")
)
