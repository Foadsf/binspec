#!/usr/bin/env python3
"""Compare two binspec executables on the same programs: time, memory, recovery and output.

    python3 scripts/compare.py OLD NEW [--functions N] PROGRAM...

Processor time counts all worker processes and hardly depends on what else the computer does.
Needs Linux.
"""
import argparse
import collections
import hashlib
import json
import os
import subprocess
import time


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
    }


def main():
    a = argparse.ArgumentParser()
    a.add_argument("old")
    a.add_argument("new")
    a.add_argument("programs", nargs="+")
    a.add_argument("--functions", type=int)
    o = a.parse_args()
    for program in o.programs:
        print(f"{os.path.basename(program)}, first {o.functions} functions" if o.functions else os.path.basename(program), flush=True)
        for name, tool, jobs in [("old", o.old, 4), ("new", o.new, 4), ("new, 1 worker", o.new, 1), ("new, 7 workers", o.new, 7)]:
            r = run(tool, program, o.functions, jobs)
            print(f"  {name:<15} {r['wall']:7.1f} s elapsed {r['cpu']:7.1f} s processor  {r.get('hash', '-')}  {r.get('recovery') or r.get('error')}", flush=True)


if __name__ == "__main__":
    main()