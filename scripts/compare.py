#!/usr/bin/env python3
"""Compare two binspec executables on the same programs: time, memory, recovery and output.

    python3 scripts/compare.py OLD NEW [--functions N] PROGRAM...

Processor time counts all worker processes and hardly depends on what else the computer does.
Needs Linux.
"""
import argparse
import collections
import difflib
import hashlib
import json
import os
import subprocess
import time


def differences(a, b, path="", out=None):
    """The first places where two models differ."""
    out = [] if out is None else out
    if len(out) >= 12 or a == b:
        return out
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(a.keys() | b.keys()):
            differences(a.get(k), b.get(k), f"{path}.{k}", out)
    elif isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        for i, (x, y) in enumerate(zip(a, b)):
            name = x.get("name", i) if isinstance(x, dict) else i
            differences(x, y, f"{path}[{name}]", out)
    elif isinstance(a, str) and isinstance(b, str) and "\n" in a:
        lines = [d for d in difflib.unified_diff(a.split("\n"), b.split("\n"), n=0, lineterm="") if d[:3] not in ("---", "+++")]
        out.append(path + "\n      " + "\n      ".join(d[:160] for d in lines[:10]))
    else:
        out.append(f"{path}: {str(a)[:200]} | {str(b)[:200]}")
    return out


def run(tool, program, functions, jobs):
    command = [tool, "-q", "-f", "json", "-j", str(jobs), program]
    if functions:
        command += ["--max-functions", str(functions)]
    before, start = os.times(), time.time()
    p = subprocess.run(command, capture_output=True)
    after = os.times()
    cpu = after.children_user + after.children_system - before.children_user - before.children_system
    if p.returncode:
        return {"error": p.stderr.decode(errors="replace")[-200:], "wall": time.time() - start, "cpu": cpu}
    m = json.loads(p.stdout)
    m.pop("generator")
    return {
        "wall": time.time() - start,
        "cpu": cpu,
        "recovery": dict(collections.Counter(f["recovery"] for f in m["functions"])),
        "hash": hashlib.sha256(json.dumps(m).encode()).hexdigest()[:12],
        "model": m,
    }


def main():
    a = argparse.ArgumentParser()
    a.add_argument("old")
    a.add_argument("new")
    a.add_argument("programs", nargs="+")
    a.add_argument("--functions", type=int)
    a.add_argument("--same", action="store_true", help="skip the old one, only see whether the new one always answers the same")
    a.add_argument("--workers", action="store_true", help="also run the old one with one worker")
    o = a.parse_args()
    for program in o.programs:
        print(f"{os.path.basename(program)}, first {o.functions} functions" if o.functions else os.path.basename(program), flush=True)
        first = None
        runs = [("old, 1 worker", o.old, 1)] if o.workers else []
        if not o.same:
            runs.append(("old", o.old, 4))
        for name, tool, jobs in runs + [("new", o.new, 4), ("new, 1 worker", o.new, 1), ("new, 7 workers", o.new, 7)]:
            r = run(tool, program, o.functions, jobs)
            print(f"  {name:<15} {r['wall']:7.1f} s elapsed {r['cpu']:7.1f} s processor  {r.get('hash', '-')}  {r.get('recovery') or r.get('error')}", flush=True)
            if tool == o.new and "model" in r:
                first = first or r["model"]
                for d in differences(first, r["model"]):
                    print("    differs from 4 workers:", d, flush=True)


if __name__ == "__main__":
    main()