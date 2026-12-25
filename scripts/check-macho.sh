#!/bin/sh
# Checks a cross-built universal macOS executable on another system:
# sh scripts/check-macho.sh FILE RCODESIGN [LLVM-OBJDUMP]
set -e
file=$1
objdump=${3:-llvm-objdump-18}
fail() { echo "$file: $1"; exit 1; }
for arch in x86_64 arm64; do
  "$objdump" --macho --arch=$arch --private-headers "$file" > headers.txt || fail "no code for $arch"
  # Nothing but what every Mac has.
  libraries=$(awk '$1 == "cmd" { load = $2 == "LC_LOAD_DYLIB" } load && $1 == "name" { print $2 }' headers.txt | sort -u)
  for l in ${libraries:-nothing}; do
    case $l in /usr/lib/libSystem.B.dylib | /usr/lib/libiconv.2.dylib | /usr/lib/libcharset.1.dylib) ;; *) fail "$arch needs $l" ;; esac
  done
  # Runs from macOS 11 on.
  oldest=$(awk '$1 == "cmd" { build = $2 == "LC_BUILD_VERSION" || $2 == "LC_VERSION_MIN_MACOSX" } build && ($1 == "minos" || $1 == "version") { print $2; exit }' headers.txt)
  case $oldest in 10.*|11.0) ;; *) fail "$arch needs macOS $oldest" ;; esac
  # Apple silicon refuses code without a signature.
  grep -q LC_CODE_SIGNATURE headers.txt || fail "$arch is not signed"
  echo $arch: $libraries, "macOS $oldest, signed"
done
rm headers.txt
[ "$("$2" print-signature-info "$file" | grep -c 'identifier: io.github.foadsf.binspec')" = 2 ] || fail "signature is not that of binspec"