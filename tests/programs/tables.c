// Computed jumps without a test of the index: the compiler knows that each switch covers every value.
// Built as a stripped shared library:
// clang --target=x86_64-linux-gnu -O2 -mbmi -s -shared -fPIC -fno-plt -nostdlib -fuse-ld=lld -Wl,-Bsymbolic,--image-base=0x10000 -o tests/bin/tables.x86_64-linux-gnu tests/programs/tables.c
#define API __attribute__((visibility("default"), noinline))

volatile long log_of[8];

// Different enough that no table of results can replace the jumps.
#define CASES(x)                          \
    case 0: log_of[0] = x; return x + 3;  \
    case 1: log_of[1] = x * x; break;     \
    case 2: log_of[2] = x - 7; return x;  \
    case 3: log_of[3] = x ^ 5; break;     \
    case 4: log_of[4] = x / 3; return -x; \
    case 5: log_of[5] = x << 4; break;    \
    default: __builtin_unreachable();

struct item { long value, kind; };

// The index is a field of a structure: mov 8(%rdi), %rax
API long by_field(const struct item *i)
{
    long x = i->value;
    switch (i->kind) { CASES(x) }
    return x + log_of[6];
}

// Rust keeps the kind in values that the content never has: cmovns
API long by_niche(const long *p, long x)
{
    unsigned long kind = *p >= 0 ? 5 : (unsigned long)*p ^ (1ul << 63);
    switch (kind) { CASES(x) }
    return x + log_of[6];
}

// A size that is a power of two: tzcnt
API long by_size(unsigned long size, long x)
{
    switch (__builtin_ctzl(size)) { CASES(x) }
    return x + log_of[6];
}

struct shape { const struct methods { void *drop; long (*area)(const struct shape *, long); } *methods; };

// Not a table at all, but a call as the last thing that the function does: jmp *8(%rax)
API long by_method(const struct shape *s, long x)
{
    return s->methods->area(s, x + 1);
}

// The same through a pointer that the loader fills in, as in the start-up code of every program:
// jmp *%rax
extern void hook(void) __attribute__((weak));
API void by_hook(void)
{
    void (*h)(void) = hook;
    __asm__("" : "+r"(h));
    if (h) h();
}

#define FUNCTION(name) ".text\n.globl " name "\n.type " name ",@function\n.balign 16\n" name ":\n"
#define END(name) ".size " name ",.-" name "\n"
#define JUMP(field, table)                                        \
    "  movzbl " field "(%rdi), %ecx\n  leaq " table "f(%rip), %rdx\n" \
    "  movslq (%rdx,%rcx,4), %rax\n  addq %rdx, %rax\n  jmp *%rax\n"

// The second table lies right behind the first, and only a case of the first one names it. Until that
// is known, its entries look like more of the first, and lead to code that nothing else reaches.
__asm__(FUNCTION("by_two")
    JUMP("0", "91")
    "1: " JUMP("1", "92")
    "2: leaq 1(%rsi), %rax\n  ret\n"
    "3: jmp 6f\n  .skip 8-(.-3b), 0x90\n" // 8 bytes before the next: the size of the first table
    "4: leaq 2(%rsi), %rax\n  ret\n"
    "5: leaq (%rsi,%rsi), %rax\n  ret\n"
    "6: " JUMP("2", "93")
    "7: leaq 4(%rsi), %rax\n  ret\n"
    "8: leaq 5(%rsi), %rax\n  ret\n"
    END("by_two")
    ".section .rodata\n.balign 4\n"
    "91: .long 1b-91b, 2b-91b\n"
    "92: .long 4b-92b, 5b-92b, 0x7fffffff\n"
    "93: .long 7b-93b, 8b-93b, 0x7fffffff\n.text\n");

// What gcc puts into every program: the two addresses are the same, so that the jump is never reached.
__asm__(FUNCTION("by_start")
    "  leaq log_of(%rip), %rdi\n  leaq log_of(%rip), %rax\n  cmpq %rdi, %rax\n  je 1f\n"
    "  movq hook@GOTPCREL(%rip), %rax\n  testq %rax, %rax\n  je 1f\n  jmp *%rax\n"
    "1: ret\n"
    END("by_start"));

// And without a register in between, from a .got that has no other entry: jmp *hook(%rip)
API void by_slot(void)
{
    if (hook) hook();
}
