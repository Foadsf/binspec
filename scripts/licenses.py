"""Writes THIRD-PARTY-LICENSES.txt: the licence texts of everything inside the executable.

    python scripts/licenses.py > THIRD-PARTY-LICENSES.txt
"""
import json
import pathlib
import subprocess
import sys

root = pathlib.Path(__file__).resolve().parent.parent
meta = json.loads(subprocess.check_output(["cargo", "metadata", "--format-version", "1", "--locked"], cwd=root))
packages = {p["id"]: p for p in meta["packages"]}
nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
start = next(i for i, p in packages.items() if p["name"] == "binspec")
seen, todo = set(), [start]
while todo:
    n = todo.pop()
    if n in seen:
        continue
    seen.add(n)
    todo += [d["pkg"] for d in nodes[n]["deps"] if any(k["kind"] is None for k in d["dep_kinds"])]

out = ["binspec contains the following third-party components.\n"]
texts = {}


def add(title, body):
    texts.setdefault(body.strip().replace("\r\n", "\n"), []).append(title)


ghidra = root / "vendor/ghidra"
add("Ghidra decompiler and processor specifications 12.2, https://github.com/NationalSecurityAgency/ghidra (Apache-2.0)", (ghidra / "LICENSE").read_text("utf-8") + "\n\n" + (ghidra / "NOTICE").read_text("utf-8"))
zlib = (ghidra / "zlib/zlib.h").read_text("utf-8")
add("zlib, https://zlib.net (Zlib)", zlib[zlib.index("/*") + 2 : zlib.index("*/")])
allocator = next(pathlib.Path(p["manifest_path"]).parent for p in meta["packages"] if p["name"] == "libmimalloc-sys")
add("mimalloc, https://github.com/microsoft/mimalloc (MIT)", sorted(allocator.glob("c_src/**/LICENSE"))[0].read_text("utf-8"))
missing = []
for i in sorted(seen, key=lambda i: (packages[i]["name"], packages[i]["version"])):
    p = packages[i]
    if p["source"] is None:
        continue
    title = f'{p["name"]} {p["version"]}, {p["repository"] or "https://crates.io/crates/" + p["name"]} ({p["license"]})'
    folder = pathlib.Path(p["manifest_path"]).parent
    files = sorted(f for f in folder.iterdir() if f.is_file() and f.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "UNLICENSE")))
    if not files:
        missing.append(title)
    for f in files:
        # One licence is enough where the user may choose; MIT is the shortest.
        if len(files) > 1 and "MIT" in (p["license"] or "") and "MIT" not in f.name.upper():
            continue
        add(title, f.read_text("utf-8", "replace"))
for body, titles in texts.items():
    out.append("=" * 80 + "\n" + "\n".join(sorted(set(titles))) + "\n" + "-" * 80 + "\n" + body + "\n")
if missing:
    out.append("=" * 80 + "\nThese packages name a licence but do not include its text:\n" + "\n".join(missing) + "\n")
sys.stdout.reconfigure(encoding="utf-8", newline="\n")
sys.stdout.write("\n".join(out))
