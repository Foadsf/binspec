#!/bin/sh
# Checks a cross-built macOS executable on Linux: sh scripts/check-macho.sh FILE RCODESIGN
set -e
file=$1
llvm-lipo-18 -archs "$file" | tee /dev/stderr | grep -q x86_64
llvm-lipo-18 -archs "$file" | grep -q arm64
for arch in x86_64 arm64; do
  # Nothing but what every Mac has.
  libraries=$(llvm-otool-18 -arch $arch -L "$file" | grep '^	' | awk '{print $1}' | sort -u)
  echo "$arch: $libraries"
  test -n "$libraries"
  ! echo "$libraries" | grep -v '^/usr/lib/libSystem.B.dylib$'
  # Runs from macOS 11 on.
  llvm-objdump-18 --macho --arch=$arch --private-headers "$file" | grep -A4 -E 'LC_BUILD_VERSION|LC_VERSION_MIN_MACOSX' | tee /dev/stderr | grep -qE '(minos|version) (10\.|11\.0)'
done
# Apple silicon refuses code without a signature.
test "$("$2" print-signature-info "$file" | grep -c 'identifier: io.github.foadsf.binspec')" = 2