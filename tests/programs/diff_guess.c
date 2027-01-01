// Same C interface with different bodies so the decompiler guesses different signatures.
// Built as stripped shared libraries:
// zig cc -target aarch64-linux-gnu -O2 -fPIC -shared -nostdlib -s -Wl,-z,undefs -o tests/bin/diff-guess-v1.aarch64-linux-gnu tests/programs/diff_guess.c
// zig cc -target aarch64-linux-gnu -O2 -fPIC -shared -nostdlib -s -Wl,-z,undefs -DV2 -o tests/bin/diff-guess-v2.aarch64-linux-gnu tests/programs/diff_guess.c
extern int g(int, int);

int same(int a, int b)
{
#ifndef V2
    return g(a, b);
#else
    int r = g(a, b);
    return r > 5 ? 5 : r;
#endif
}
