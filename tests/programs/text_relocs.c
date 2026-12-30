// Texts preceded by '\n'/'\t', texts referenced via absolute relocations in .text, and a fixed-stride string table.
// Built with zig cc -O2 -fPIC -shared -nostdlib -s -Wl,-z,undefs -Wl,-z,notext:
//   zig cc -target aarch64-linux-gnu ... tests/programs/text_relocs.c -o tests/bin/text-relocs.aarch64-linux-gnu
//   zig cc -target x86_64-linux-gnu  ... tests/programs/text_relocs.c -o tests/bin/text-relocs.x86_64-linux-gnu
//   zig cc -target x86-linux-gnu     ... tests/programs/text_relocs.c -o tests/bin/text-relocs.x86-linux-gnu

extern void take_ptr(const void *);

__attribute__((visibility("hidden"), aligned(16)))
const struct {
#if !defined(__x86_64__) && !defined(__i386__)
    unsigned char pad[4096];
#endif
    char n1; char s1[15];
    char n2; char s2[15];
    char units[4][4];
} ro = {
#if !defined(__x86_64__) && !defined(__i386__)
    { 1 },
#endif
    10, "hello there", 9, "good morning", { "B", "KiB", "MiB", "GiB" }
};

void after_nl(void) { take_ptr(ro.s1); }
void after_tab(void) { take_ptr(ro.s2); }
void str_tbl(void) { take_ptr(ro.units); }

#if defined(__x86_64__) || defined(__i386__)
extern const char abs_msg[];
__asm__(
    ".section .rodata\n"
    ".byte 1\n.space 4095\n"
    ".globl abs_msg\n"
    ".hidden abs_msg\n"
    "abs_msg: .asciz \"cannot open file\"\n"
    ".text\n"
);
void abs_reloc(void) {
    const char *p;
#if defined(__x86_64__)
    __asm__("movabsq $abs_msg, %0" : "=r"(p));
#else
    __asm__("movl $abs_msg, %0" : "=r"(p));
#endif
    take_ptr(p);
}
#endif
