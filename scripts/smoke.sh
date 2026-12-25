#!/bin/sh
# Checks an executable on the system it is made for: sh scripts/smoke.sh PATH
set -e
bin=$1
case $bin in /*) ;; *) bin=./$bin ;; esac
"$bin" --version
"$bin" --list-archs | grep -q 'AARCH64:LE:64:v8A'
"$bin" --licenses | grep -q Ghidra
# One program per processor family, with the decompiler in worker processes.
for f in x86_64-linux-gnu aarch64-macos x86_64-windows-gnu mips-linux-gnueabi riscv64-linux-gnu; do
  "$bin" "tests/bin/sample.$f" -q -f sysml | grep -c 'action def' | sed "s/\$/ actions in sample.$f/"
done
# Same output as on the computer the example was made with.
"$bin" tests/bin/sample.x86_64-linux-gnu -q -f sysml | cmp - docs/example/sample.sysml
"$bin" tests/bin/sample.x86_64-linux-gnu -q -f json | cmp - docs/example/sample.json
echo "$1 works"
