#!/usr/bin/env python3
"""Hybrid static + dynamic bridge connecting appsurface.py / surfacekit.py with binspec.

Usage:
    python scripts/appsurface-fuse.py <BINARY_OR_TARGET> [--binspec binspec] [--appsurface appsurface.py]
                                      [--har trace.har] [--output-dir out] [--redact-secrets]

Runs `appsurface.py probe --json <target>` (when available) to capture live UIA/AT-SPI/Win32/TUI
runtime telemetry, writes a clean JSON snapshot, and invokes `binspec --bundle --ui-capture`
to produce a unified static + live SysML v2 / HTML / Slint / QML / JSON specification.
"""
import argparse
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile


def main() -> int:
    ap = argparse.ArgumentParser(description="Fuse live appsurface.py probes with binspec static analysis")
    ap.add_argument("binary", help="Path to target executable/binary")
    ap.add_argument("--target", help="Process name for appsurface.py probe (defaults to binary stem)")
    ap.add_argument("--binspec", default="binspec", help="Path to binspec executable")
    ap.add_argument("--appsurface", default=None, help="Path to appsurface.py (auto-detected if omitted)")
    ap.add_argument("--har", default=None, help="Optional HAR 1.2 network capture file")
    ap.add_argument("--format", "-f", default="json", help="Output format when --output-dir is not set")
    ap.add_argument("--output-dir", default=None, help="Write all binspec formats into this directory")
    ap.add_argument("--redact-secrets", action="store_true", help="Scrub embedded secrets before emission")
    args = ap.parse_args()

    bin_path = pathlib.Path(args.binary).resolve()
    if not bin_path.is_file():
        print(f"error: binary not found: {bin_path}", file=sys.stderr)
        return 1

    appsurface = args.appsurface
    if not appsurface:
        for cand in [
            shutil.which("appsurface.py"),
            str(pathlib.Path(r"C:\dev\scripts\appsurface.py")),
            str(pathlib.Path.home() / "dev" / "scripts" / "appsurface.py"),
        ]:
            if cand and pathlib.Path(cand).is_file():
                appsurface = cand
                break

    tmp = pathlib.Path(tempfile.mkdtemp(prefix="binspec_fuse_"))
    try:
        cap_file = None
        if appsurface:
            target_name = args.target or str(bin_path)
            probe = subprocess.run(
                [sys.executable, appsurface, "capture", target_name, "--static-only", "--json"],
                capture_output=True,
                text=True,
            )
            if probe.returncode != 0 or not probe.stdout.strip().startswith("{"):
                probe = subprocess.run(
                    [sys.executable, appsurface, "probe", args.target or bin_path.stem, "--json"],
                    capture_output=True,
                    text=True,
                )
            if probe.stdout.strip().startswith("{"):
                try:
                    payload = json.loads(probe.stdout)
                    cap_file = tmp / "appsurface_capture.json"
                    cap_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")
                except json.JSONDecodeError:
                    pass

        cmd = [args.binspec, str(bin_path), "--bundle"]
        if cap_file:
            cmd.extend(["--ui-capture", str(cap_file)])
        if args.har:
            cmd.extend(["--har", args.har])
        if args.redact_secrets:
            cmd.append("--redact-secrets")
        if args.output_dir:
            cmd.extend(["--output-dir", args.output_dir])
        else:
            cmd.extend(["-f", args.format])

        res = subprocess.run(cmd)
        return res.returncode
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
