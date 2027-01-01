// Global variable addresses, typed accesses, bit copies, duplicate static names, and big offsets.
// Built with zig cc (linked with tests/programs/globals_other.c):
// zig cc -target aarch64-linux-gnu -O2 -g0 -fPIC -shared -nostdlib -Wl,-z,undefs -DNUM_GLOB=0x31198UL tests/programs/globals.c tests/programs/globals_other.c -o tests/bin/globals.aarch64-linux-gnu
// zig cc -target aarch64-linux-gnu -O2 -g0 -s -fPIC -shared -nostdlib -Wl,-z,undefs -DNUM_GLOB=0x31198UL tests/programs/globals.c tests/programs/globals_other.c -o tests/bin/globals-stripped.aarch64-linux-gnu
// zig cc -target x86_64-linux-gnu -O2 -g0 -fPIC -shared -nostdlib -Wl,-z,undefs -DNUM_GLOB=0x4320UL tests/programs/globals.c tests/programs/globals_other.c -o tests/bin/globals.x86_64-linux-gnu
// zig cc -target arm-linux-gnueabihf -O2 -g0 -fPIC -shared -nostdlib -Wl,-z,undefs -DNUM_GLOB=0x30d88UL tests/programs/globals.c tests/programs/globals_other.c -o tests/bin/globals.arm-linux-gnueabihf
// zig cc -target x86-linux-gnu -O2 -g0 -fPIC -shared -nostdlib -Wl,-z,undefs -DNUM_GLOB=0x40b8UL tests/programs/globals.c tests/programs/globals_other.c -o tests/bin/globals.x86-linux-gnu
// zig cc -target x86_64-linux-gnu -O1 -g -fdebug-prefix-map=$PWD=. -fPIC -shared -nostdlib -Wl,-z,undefs -DNUM_GLOB=0x4320UL tests/programs/globals.c tests/programs/globals_other.c -o tests/bin/globals-dwarf.x86_64-linux-gnu

#include <stdint.h>
#include <stddef.h>

extern void *malloc(size_t);
extern void copy(void *, const void *);
extern void take_ptr(const void *);
extern void take_val(int);
extern void take_num(unsigned long);

int counter = 7;
int param_1 = 5;
float ratio = 1.5f;
uint32_t mixed = 0x12345678u;
uint32_t tbl[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
uint64_t wide[2] = { 10, 20 };
uint32_t small_a = 1;
uint32_t small_b = 2;

static struct Ctx {
    int a, b;
    void *p;
    short s;
    char c[30];
} ctx;

struct Big {
    uint8_t pad[0x1200];
    uint32_t far;
};
struct Big big;

static int dup_counter = 10;

int read_counter(void) { return counter; }
void bump_counter(void) { counter = counter + 1; }
int *addr_counter(void) { return &counter; }
void pass_both(void) { take_ptr(&counter); take_val(counter); }

void *keep(void) { return &ctx; }
void set(void) { ctx.b = 0xd0; ctx.p = malloc(0xff000); ctx.s = 0; }
void take(void **o) { *o = ctx.p; copy(ctx.p, ctx.c); }

float use_ratio(float x) { return ratio + x; }
uint32_t ratio_bits(void) {
    uint32_t u;
    __builtin_memcpy(&u, &ratio, sizeof(u));
    return u;
}

uint32_t read_mixed(void) { return mixed; }
void write_mixed_u16(uint16_t v) { *(volatile uint16_t *)&mixed = v; }
uint8_t read_mixed_b3(void) { return ((volatile uint8_t *)&mixed)[3]; }

uint32_t read_tbl(void) { return tbl[3] + tbl[0]; }
uint32_t sum_tbl(void) {
    uint32_t s = 0;
    for (uint32_t *p = tbl; p < tbl + 8; p++) s += *p;
    return s;
}

void swap_wide(void) {
    uint64_t t = wide[0];
    wide[0] = wide[1];
    wide[1] = t;
}

uint64_t read_wide_small(void) { return *(volatile uint64_t *)&small_a; }
uint32_t read_narrow_small(void) { return small_a; }

uint32_t read_big_far(void) { return big.far; }

int bump_dup_a(void) { dup_counter += 1; return dup_counter; }

int add_param_global(int x) { return x + param_1; }

#ifndef NUM_GLOB
#define NUM_GLOB 0x10000UL
#endif
void num_plain(void) { take_num(NUM_GLOB); }
void num_or(unsigned long x) { take_num(x | NUM_GLOB); }
void num_and(unsigned long x) { take_num(x & NUM_GLOB); }
