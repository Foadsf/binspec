#!/usr/bin/env python3
"""Repeatable performance and recovery benchmark harness for binspec."""
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def run_case(binspec: Path, target: Path, extra_args: list[str], cache_dir: Path) -> dict:
    t0 = time.perf_counter()
    out = subprocess.check_output(
        [str(binspec), "-q", "--cache-dir", str(cache_dir), "-f", "json", *extra_args, str(target)]
    )
    cold = time.perf_counter() - t0
    t1 = time.perf_counter()
    subprocess.check_output(
        [str(binspec), "-q", "--cache-dir", str(cache_dir), "-f", "sysml", *extra_args, str(target)]
    )
    warm = time.perf_counter() - t1
    m = json.loads(out)
    funcs = m.get("functions", [])
    complete = sum(1 for f in funcs if f.get("recovery") == "complete")
    partial = sum(1 for f in funcs if f.get("recovery") == "partial")
    failed = sum(1 for f in funcs if f.get("recovery") == "failed")
    return {
        "binary": target.name,
        "arch": m.get("architecture"),
        "functions": len(funcs),
        "complete": complete,
        "partial": partial,
        "failed": failed,
        "cold_s": round(cold, 3),
        "warm_s": round(warm, 3),
        "speedup": round(cold / max(warm, 1e-6), 1),
    }


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    exe = root / "target" / "fast" / ("binspec.exe" if sys.platform == "win32" else "binspec")
    if len(sys.argv) > 1:
        exe = Path(sys.argv[1]).resolve()
    if not exe.is_file():
        print(f"binspec binary not found: {exe}", file=sys.stderr)
        return 1
    cases = [
        (root / "tests/bin/sample.x86_64-linux-gnu", []),
        (root / "tests/bin/unoptimised.x86_64-linux-gnu", []),
        (root / "tests/bin/sample.aarch64-macos", []),
        (root / "tests/bin/sample.wasm32-wasi", []),
        (root / "tests/bin/pdb_sample.x86_64-windows-msvc", ["--pdb", str(root / "tests/pdb/pdb_sample.pdb")]),
    ]
    cdir = Path(tempfile.mkdtemp(prefix="binspec_bench_"))
    try:
        rows = [run_case(exe, path, args, cdir) for path, args in cases if path.is_file()]
        print(f"{'Binary':<34} {'Arch':<10} {'Funcs':>5} {'OK/Part/Fail':>13} {'Cold(s)':>8} {'Warm(s)':>8} {'Cache':>7}")
        for r in rows:
            rec = f"{r['complete']}/{r['partial']}/{r['failed']}"
            print(f"{r['binary']:<34} {r['arch']:<10} {r['functions']:>5} {rec:>13} {r['cold_s']:>8.3f} {r['warm_s']:>8.3f} {r['speedup']:>6.1f}x")
    finally:
        shutil.rmtree(cdir, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
