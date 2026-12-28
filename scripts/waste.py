#!/usr/bin/env python3
"""What the compiler left in a program, read from binspec's JSON output.

    binspec PROGRAM -f json -o model.json && python3 scripts/waste.py model.json

Lists functions that were emitted several times with the same algorithm, and the largest ones.
Functions with the same algorithm differ at most in registers, order or addresses of code, so a
linker that folds identical code does not find all of them.
"""
import collections
import json
import re
import sys


def main():
    m = json.load(open(sys.argv[1], encoding="utf8"))
    functions = [f for f in m["functions"] if f["recovery"] == "complete" and f.get("body")]
    total = sum(f["size"] for f in functions)
    same = collections.defaultdict(list)
    for f in functions:
        # Local names are numbered by the decompiler and carry no meaning.
        names, text = {}, json.dumps([f["returns"], [p["type"] for p in f.get("parameters", [])], f["body"]])
        for v in f.get("parameters", []) + f.get("locals", []):
            names[v["name"]] = f"v{len(names)}"
        if names:
            text = re.sub(r'"(' + "|".join(map(re.escape, sorted(names, key=len, reverse=True))) + r')"', lambda x: f'"{names[x[1]]}"', text)
        same[text].append(f)
    groups = [sorted(g, key=lambda f: f["size"]) for g in same.values() if len(g) > 1 and g[0]["size"] >= 32]
    waste = lambda g: sum(f["size"] for f in g[1:])
    groups.sort(key=lambda g: (-waste(g), g[0]["address"]))
    print(f"{len(functions)} complete functions, {total} bytes")
    print(f"{sum(len(g) - 1 for g in groups)} repeat the algorithm of another one: {sum(map(waste, groups))} bytes, {sum(map(waste, groups)) / max(total, 1):.1%}")
    for g in groups[:15]:
        print(f"  {len(g):4} times {g[0]['size']:6} bytes: {g[0].get('demangled') or g[0]['name']}, {g[1].get('demangled') or g[1]['name']}"[:200])
    print("recovery:", dict(collections.Counter(f["recovery"] for f in m["functions"])))
    lost = collections.Counter(re.sub(r"\d", "#", w)[:110] for f in m["functions"] if f["recovery"] != "complete" for w in f.get("warnings", []))
    print("\n".join(f"  {n:5} {w}" for w, n in lost.most_common(15)))
    print("largest functions")
    for f in sorted(m["functions"], key=lambda f: -f["size"])[:12]:
        print(f"  {f['size']:7} bytes {f['instructions']:6} instructions, complexity {f['cyclomatic_complexity']:4}, {f['recovery']}: {f.get('demangled') or f['name']}"[:170])


if __name__ == "__main__":
    main()