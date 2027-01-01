// A library whose local functions are named only in .gnu_debugdata, the small packed ELF file that Android and Fedora leave in stripped files.
// Built as (F is tests/bin/debugdata-full.x86_64-linux-gnu, objcopy, strip and nm are those of LLVM):
//   zig cc -target x86_64-linux-gnu -O2 -g0 -fPIC -shared -nostdlib -Wl,-z,undefs tests/programs/debugdata.c -o F
// Android:
//   objcopy --only-keep-debug F a; strip --strip-debug a -o min; xz min; strip F -o s
//   objcopy --add-section .gnu_debugdata=min.xz s tests/bin/debugdata-android.x86_64-linux-gnu
// Fedora, with the names that .dynsym does not have in "keep":
//   objcopy --only-keep-debug F a; objcopy -S --keep-symbols=keep a min; xz min
//   objcopy --add-section .gnu_debugdata=min.xz s tests/bin/debugdata-fedora.x86_64-linux-gnu
// debugdata-wrong has the table of an arm64 file, and arm-stub-debugdata is arm-stub-mode with the names of arm-stub-names, both made like Android's.
extern int g(int);
static int counter = 5;
__attribute__((noinline)) static int hidden_helper(int x) { return g(x) * 3 + g(x + 1) + counter++; }
__attribute__((noinline)) static int walk(const int *p, int n)
{
    int s = 0;
    for (int i = 0; i < n; i++) s += g(p[i]) ^ hidden_helper(s);
    return s;
}
static int by_pointer(int a) { return g(a) - 7; }
int (*table[2])(int) = {by_pointer, hidden_helper};
int visible(int x) { return hidden_helper(x) + 1; }
int sum(const int *p, int n) { return walk(p, n) + table[n & 1](n); }