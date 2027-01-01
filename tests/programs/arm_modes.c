// Mixed ARM and Thumb shared libraries for symbol, pointer, and .ARM.exidx mode resolution.
// Built as stripped shared libraries (with -g0 so no local paths are embedded):
// zig cc -target thumb-linux-gnueabihf -g0 -O2 -fPIC -shared -nostdlib -s -Wl,-z,undefs -DSYM_MODE tests/programs/arm_modes.c -o tests/bin/arm-sym-mode.arm-linux-gnueabihf
// zig cc -target thumb-linux-gnueabihf -g0 -O2 -fPIC -shared -nostdlib -s -Wl,-z,undefs -DEXIDX_MODE tests/programs/arm_modes.c -o tests/bin/arm-exidx-mode.arm-linux-gnueabihf
// zig cc -target thumb-linux-gnueabihf -g0 -O2 -fPIC -shared -nostdlib -s -fvisibility=hidden -Wl,-z,undefs -Wl,--no-gc-sections -DHIDDEN_MODE tests/programs/arm_modes.c -o tests/bin/arm-hidden-mode.arm-linux-gnueabihf
// The linker adds stubs between ARM and Thumb code here. With -x only their own mapping symbols stay:
// zig cc -target thumb-linux-gnueabihf -g0 -O2 -fPIC -funwind-tables -DSTUB_MODE -c tests/programs/arm_modes.c -o arm_modes.o
// ld.lld -shared -x arm_modes.o -o tests/bin/arm-stub-names.arm-linux-gnueabihf
// llvm-strip -s tests/bin/arm-stub-names.arm-linux-gnueabihf -o tests/bin/arm-stub-mode.arm-linux-gnueabihf

extern int g(int);

#ifdef SYM_MODE
int in_thumb(int x) { return g(x) + 1; }
__attribute__((target("arm"))) int in_arm(int x) { return g(x) * 5 + g(x + 2); }
#endif

#ifdef EXIDX_MODE
__attribute__((used, noinline)) static int before(int x) { return g(x) * 3 + g(x + 1); }
int visible(int x) { return g(x) + 1; }
__attribute__((used, noinline)) static int after(int x) { return g(x) * 5 + g(x + 2); }
#endif

#ifdef HIDDEN_MODE
__attribute__((used, noinline)) static int lead_thumb(int x) { return g(x) * 3 + g(x + 1); }
__attribute__((used, noinline)) static int ptr_thumb(int x) { return g(x) + 7; }
__attribute__((used, noinline, target("arm"))) static int ptr_arm(int x) { return g(x) * 5 + g(x + 2); }
__attribute__((used, noinline)) static int after_arm_thumb(int x) { return g(x) * 9 + g(x + 4); }
__attribute__((used, noinline, target("arm"))) static int stray_arm(int x) { return g(x) * 11 + g(x + 6); }
int (*const ops[])(int) = { ptr_thumb, ptr_arm };
#endif

#ifdef STUB_MODE
#define ARM __attribute__((used, noinline, target("arm")))
#define THUMB __attribute__((used, noinline))
// An exported label without a type: the symbol does not say that this is Thumb code.
__asm__(".syntax unified\n.thumb\n.globl label\nlabel: push {r4, lr}\n bl g\n adds r0, #7\n pop {r4, pc}\n.p2align 2\n");
THUMB int thumb_two(int x, int y) { return g(x) * 3 + y; }
ARM int arm_two(int x, int y) { return g(x) * 5 - y; }
ARM static int arm_tail(int x, int y) { return thumb_two(y, x + 9); }
THUMB static int thumb_tail(int x, int y) { return arm_two(y, x + 11); }
ARM static void arm_ends(int x) { for (;;) g(x + 13); }
THUMB static int thumb_calls(int x) { if (x > 17) arm_ends(x); return g(x) + 19; }
THUMB int last(int x) { return g(x) + 23; }
#endif
