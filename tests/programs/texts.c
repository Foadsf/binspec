// Short texts, texts below address 0x1000, tables, and numbers that match text or function addresses.
// Built as tests/bin/texts.T and tests/bin/texts-pad.T with zig cc -O2 -fPIC -shared -nostdlib -s -Wl,-z,undefs:
// zig cc -target aarch64-linux-gnu -O2 -fPIC -shared -nostdlib -s -Wl,-z,undefs -DNUM_SHORT=0x6a4 -DNUM_LONG=0x69b -DNUM_OR=0x6a7 -DNUM_FN=0x108bc tests/programs/texts.c -o tests/bin/texts.aarch64-linux-gnu
// zig cc -target aarch64-linux-gnu -O2 -fPIC -shared -nostdlib -s -Wl,-z,undefs -DPAD -DNUM_SHORT=0x16cc -DNUM_LONG=0x16c3 -DNUM_OR=0x16cf -DNUM_FN=0x118e4 tests/programs/texts.c -o tests/bin/texts-pad.aarch64-linux-gnu
// zig cc -target x86_64-linux-gnu -O2 -fPIC -shared -nostdlib -s -Wl,-z,undefs -DNUM_SHORT=0x6b8 -DNUM_LONG=0x6af -DNUM_OR=0x6bb -DNUM_FN=0x19a0 tests/programs/texts.c -o tests/bin/texts.x86_64-linux-gnu
// zig cc -target x86_64-linux-gnu -O2 -fPIC -shared -nostdlib -s -Wl,-z,undefs -DPAD -DNUM_SHORT=0x16d8 -DNUM_LONG=0x16cf -DNUM_OR=0x16db -DNUM_FN=0x29c0 tests/programs/texts.c -o tests/bin/texts-pad.x86_64-linux-gnu
// zig cc -target riscv64-linux-gnu -O2 -fPIC -shared -nostdlib -s -Wl,-z,undefs -DNUM_SHORT=0x6dc -DNUM_LONG=0x6d3 -DNUM_OR=0x6df -DNUM_FN=0x1a4c tests/programs/texts.c -o tests/bin/texts.riscv64-linux-gnu
// zig cc -target riscv64-linux-gnu -O2 -fPIC -shared -nostdlib -s -Wl,-z,undefs -DPAD -DNUM_SHORT=0x1704 -DNUM_LONG=0x16fb -DNUM_OR=0x1707 -DNUM_FN=0x2a74 tests/programs/texts.c -o tests/bin/texts-pad.riscv64-linux-gnu
// zig cc -target thumb-linux-gnueabihf -mcpu=cortex_a7 -O2 -fPIC -shared -nostdlib -s -Wl,-z,undefs -DNUM_SHORT=0x594 -DNUM_LONG=0x58b -DNUM_OR=0x597 -DNUM_FN=0x105a8 tests/programs/texts.c -o tests/bin/texts.thumb-linux-gnueabihf
// zig cc -target mipsel-linux-gnueabi -O2 -fPIC -shared -nostdlib -s -Wl,-z,undefs -DNUM_SHORT=0x4dc -DNUM_LONG=0x4d3 -DNUM_OR=0x4df -DNUM_FN=0x10780 tests/programs/texts.c -o tests/bin/texts.mipsel-linux-gnueabi
// zig cc -target x86-linux-gnu -O2 -fPIC -shared -nostdlib -s -Wl,-z,undefs -DNUM_SHORT=0x4d4 -DNUM_LONG=0x4cb -DNUM_OR=0x4d7 -DNUM_FN=0x17c0 tests/programs/texts.c -o tests/bin/texts.x86-linux-gnu

#ifdef PAD
const unsigned char pad[4096] = { 1 };
#endif

extern int log_print(int, const char *, const char *, ...);
extern void take(unsigned long);
extern void take_ptr(const void *);

__attribute__((visibility("hidden"))) const char mid_str[] = "hello_world";
__attribute__((visibility("hidden"))) char rw_buf[] = "writable_text";
__attribute__((visibility("hidden"))) const unsigned char nonprint[] = { 1, 2, 3, 4, 0 };
__attribute__((visibility("hidden"))) const char empty_str[] = "";
__attribute__((visibility("hidden"))) const unsigned u32_tbl[4] = { 0x40, 0x80, 0x20, 0x800 };
__attribute__((visibility("hidden"))) extern const char __ehdr_start[];

void s1(void) { log_print(4, "ab", "%s", "x"); }
void s2(void) { log_print(4, "abc", "%s\n", "abcd"); }
void s3(void) { log_print(4, "abcde", "%d items\n", 5); }

void num_short(void) { take(NUM_SHORT); }
void num_long(void) { take(NUM_LONG); }
void num_or(unsigned long n) { take(n | NUM_OR); }
void num_both(unsigned long n) { log_print(4, "ab", "%lu", n | NUM_SHORT); }
void num_fn(unsigned long n) { take(n & NUM_FN); }
void num_fn_plain(void) { take(NUM_FN); }

unsigned tbl_index(unsigned i) { return u32_tbl[i & 3]; }
int tbl_cmp(const unsigned *p) { return p == u32_tbl; }

void not_mid(void) { take_ptr(mid_str + 3); }
void not_rw(void) { take_ptr(rw_buf); }
void not_code(void) { take_ptr((const void *)s1); }
void not_ehdr(void) { take_ptr(__ehdr_start + 0x34); }
void not_print(void) { take_ptr(nonprint); }
void not_empty(void) { take_ptr(empty_str); }
