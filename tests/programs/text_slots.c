// Texts reached through pointers that only .relr.dyn relocates, and a plain number behind a call that equals a
// text's address. Built as tests/bin/text-slots.x86_64-linux-gnu with gcc 13 and GNU ld 2.42, as zig has no such option:
// gcc -O2 -fno-toplevel-reorder -fPIC -shared -nostdlib -s -fcf-protection=none -Wl,--build-id=none -Wl,-z,noseparate-code -Wl,-z,pack-relative-relocs -DNUM=0x1370 tests/programs/text_slots.c

#define S_(x) #x
#define S(x) S_(x)

extern void take(unsigned long);
extern void take_ptr(const void *);

__attribute__((visibility("hidden"), used)) const char pad[4096] = { 1 };
__attribute__((visibility("hidden"), aligned(16))) const struct { char pad[16]; char s[24]; } ro = { "0123456789abcde", "cannot open file" };
__attribute__((visibility("hidden"))) const char *const volatile names[] = { "cannot close file", "cannot read file" };

void direct(void) { take_ptr(ro.s); }
void slot_0(void) { take_ptr(names[0]); }
void slot_1(void) { take_ptr(names[1]); }

// The call pushes its return address, which the load right behind it does not read.
unsigned long after_call(unsigned long *p)
{
    unsigned long v;
    take(1);
    __asm__("mov (%1), %0\n\tor $" S(NUM) ", %0" : "=r"(v) : "r"(p));
    return v;
}
