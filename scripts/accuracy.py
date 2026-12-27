#!/usr/bin/env python3
"""How well does binspec recover signatures? Scored against what the compiler wrote down.

    python3 scripts/accuracy.py BINSPEC UNSTRIPPED_ELF [FUNCTIONS] [SEED]

Takes the C++ functions of an x86-64 or AArch64 program that still has its symbols, analyses a
stripped copy, and compares the number of parameters with the mangled names. Needs binutils.
binspec itself is a good subject: about ten thousand functions of Ghidra's decompiler are in it.
"""
import collections
import json
import random
import re
import subprocess
import sys
import tempfile


def split(args):
    """Top-level comma separated parts."""
    depth, part, parts = 0, "", []
    for c in args:
        depth += (c in "(<[{") - (c in ")>]}")
        if c == "," and depth == 0:
            parts.append(part)
            part = ""
        else:
            part += c
    return [p for p in (x.strip() for x in parts + [part]) if p and p != "void"]


def signature(name):
    """(owner and name, parameters) of a demangled function."""
    name = re.sub(r"( const| volatile|&+| \[clone [^\]]*\]| \([^()]*\))+$", "", name)
    if not name.endswith(")"):
        return None
    depth = 0
    for i in range(len(name) - 1, -1, -1):
        depth += (name[i] == ")") - (name[i] == "(")
        if depth == 0:
            return name[:i], split(name[i + 1 : -1])
    return None


def main():
    first = "--first" in sys.argv
    if first:  # the program's first functions instead of a sample, read like a whole program
        sys.argv.remove("--first")
    tool, program = sys.argv[1:3]
    count, seed = int((sys.argv + ["300"])[3]), int((sys.argv + ["", "1"])[4]) if len(sys.argv) > 4 else 1
    symbols = subprocess.check_output(["nm", "-S", "--defined-only", program], text=True).splitlines()
    table = collections.defaultdict(set)
    sizes = {}
    for line in symbols:
        p = line.split()
        if len(p) == 4 and p[2] in "tTwW" and p[3].startswith("_Z") and "ghidra" in p[3]:
            table[int(p[0], 16)].add(p[3])
            sizes[int(p[0], 16)] = int(p[1], 16)
    # Identical functions share one address; which one is meant is then unknown.
    truth = {a: next(iter(n)) for a, n in table.items() if len(n) == 1 and 24 <= sizes[a] <= 900}
    plain = subprocess.run(["c++filt"], input="\n".join(truth.values()), text=True, capture_output=True).stdout.splitlines()
    truth = dict(zip(truth, plain))
    order = sorted(truth)
    rng = random.Random(seed)
    # Half of them in a row, so that callers and callees are both read, and half from everywhere.
    at = rng.randrange(max(1, len(order) - count))
    chosen = sorted(set(order[at : at + count // 2]) | set(rng.sample(order, min(len(order), count // 2))))
    with tempfile.TemporaryDirectory() as d:
        subprocess.check_call(["strip", "-s", "-o", d + "/program", program])
        command = [tool, "-q", "-f", "json", d + "/program"]
        if first:
            command += ["--max-functions", str(count)]
        else:
            for a in chosen:
                command += ["--function", hex(a)]
        model = json.loads(subprocess.check_output(command))
    n = collections.Counter()
    wrong = []
    for f in model["functions"]:
        a = int(f["address"], 16)
        s = signature(truth.get(a, ""))
        if s is None or "..." in s[1]:
            continue
        name, args = s
        want = len(args)
        # A member function also takes the object, and a mangled name does not tell static ones.
        owner = name.split("(")[0].rsplit("::", 1)[0]
        member = "::" in name and re.search(r"(^|::)[A-Z_][A-Za-z_0-9]*(<.*>)?$", owner) is not None
        got = len(f["parameters"])
        n["functions"] += 1
        n[f["recovery"]] += 1
        # One more is the address for a result that is returned in memory.
        allowed = {want + member, want + member + 1} if member else {want, want + 1}
        if got == want + member:
            n["exact"] += 1
        elif got in allowed or (member and got == want):
            n["explainable"] += 1
        else:
            n["wrong"] += 1
            wrong.append(f"  {f['name']} ({f['size']} bytes): {got} instead of {want + member}: {truth[a][:140]}")
    total = max(n["functions"], 1)
    print(f"parameters: {n['exact'] / total:.1%} exact, {n['explainable'] / total:.1%} differ by a hidden one, {n['wrong'] / total:.1%} wrong; {dict(n)}")
    print("\n".join(wrong[:20]))


if __name__ == "__main__":
    main()