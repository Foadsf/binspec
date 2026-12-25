// Wrappers that only pass on what they are given. Built as stripped shared libraries:
// zig cc -target T -O2 -s -shared -fPIC -nostdlib -Wl,-Bsymbolic -o tests/bin/forward.T tests/programs/forward.c
#define API __attribute__((visibility("default"), noinline))

API long mix(long a, const long *b, long n)
{
    for (long i = 0; i < n; i++)
        a = a * 31 + b[i];
    return a;
}

API long same(long a, const long *b, long n) { return mix(a, b, n); }

API long above(long a, const long *b, long n) { return same(a, b, n); }

API long part(long a, const long *b, long n) { return mix(a, b, n) ^ a; }