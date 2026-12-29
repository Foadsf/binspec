// Functions that stop the program with an instruction that is invalid on purpose, and what calls them.
// Built as stripped shared libraries, T being powerpc64le-linux-gnu or riscv64-linux-gnu:
// clang --target=T -O2 -s -shared -fPIC -nostdlib -fuse-ld=lld -Wl,-Bsymbolic,--no-relax,--image-base=0x10000 -o tests/bin/stops.T tests/programs/stops.c
#define API __attribute__((visibility("default"), noinline))

#ifdef __riscv
#define STOP __asm__ volatile("unimp")
#define DAMAGE __asm__ volatile(".word 0xffffffff")
#else
#define STOP __asm__ volatile(".long 0")
#define DAMAGE __asm__ volatile(".long 1")
#endif

volatile long state, log_of[8];

API void stop(long why)
{
    state = why;
    STOP;
    __builtin_unreachable();
}

API void report(const char *text, long why)
{
    state += text[0];
    stop(why);
    STOP;
    __builtin_unreachable();
}

// Only one of its ways leads to the end of the program.
API long checked(const long *p, long n)
{
    if (n < 0) {
        report("negative", n);
        STOP;
        __builtin_unreachable();
    }
    return p[n] * 3;
}

// This is not one of the instructions that are used for it.
API long damaged(const long *p, long n)
{
    if (n < 0) {
        state = n;
        DAMAGE;
        __builtin_unreachable();
    }
    return p[n] * 5;
}

API long note(long x)
{
    log_of[x & 7] = x;
    return state ^ x;
}

API void release(long *p)
{
    long n = note(p[0]);
    for (long i = 1; i < n; i++)
        log_of[i & 7] += note(p[i]);
    p[0] = 0;
}

// Their last call is a jump, on RISC-V in two steps: auipc t1, jr t1.
API void drop(long *p)
{
    if (p)
        release(p + 1);
}

API void drop_field(long **p) { release(p[2]); }