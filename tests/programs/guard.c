// A function with a buffer in its frame, built with and without protection of the stack.
// Stripped programs that bring all of their library along, as guard.T and noguard.T, T being
// x86_64-linux-gnu, i686-linux-gnu, aarch64-linux-gnu, riscv64-linux-gnu or x86_64-freebsd:
// clang --target=T -O2 -fstack-protector-strong -ffreestanding -fno-asynchronous-unwind-tables -s -static -nostdlib -fuse-ld=lld -Wl,-e,start -o tests/bin/guard.T tests/programs/guard.c
// The same with -fno-stack-protector is tests/bin/noguard.T, and without -s tests/bin/noguard-names.x86_64-linux-gnu.
// For Windows, T being x86_64-windows-gnu or aarch64-windows-gnu, M being i386pep or arm64pe:
// clang --target=T -O2 -fstack-protector-strong -ffreestanding -fno-asynchronous-unwind-tables -c -o guard.o tests/programs/guard.c
// ld.lld -m M -e start -s --no-insert-timestamp -o tests/bin/guard.T guard.o
// With Visual C++ (19.51) for x64 and x86, and /GS- for noguard:
// cl /O2 /GS /MD /Brepro tests/programs/guard.c /link /Brepro /out:tests/bin/guard.x86_64-windows-msvc
#ifdef _MSC_VER
#define APART __declspec(noinline)
#else
#define APART __attribute__((noinline))
#endif

APART void fill(char *to, const char *from)
{
    while ((*to++ = *from++)) {
    }
}

APART int digest(const char *s)
{
    char copy[32];
    int n = 0;
    fill(copy, s);
    for (char *p = copy; *p; p++)
        n = n * 31 + *p;
    return n;
}

#ifdef _MSC_VER
int main(int argc, char **argv) { return digest(argv[argc - 1]); }
#else
// Some C libraries have this in every program, whether anything calls it or not.
unsigned long __stack_chk_guard = 0x5bd1e995;
void __stack_chk_fail(void)
{
    for (;;) {
    }
}

int start(const char *s) { return digest(s) + 1; }
#endif