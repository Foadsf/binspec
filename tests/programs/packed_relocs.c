// Packed relocation fixture: GOT GLOB_DAT to exported pointer variables, RELATIVE string and hidden callback
// pointers (without unwind tables, so only relocations name the callback), and intentional __ehdr_start reads.
// Compiled with zig cc -target aarch64-linux-gnu (or arm-linux-gnueabihf) -O2 -fPIC -fno-unwind-tables -fno-asynchronous-unwind-tables -c,
// linked with ld.lld -shared -s --unresolved-symbols=ignore-all -z max-page-size=4096 and
//   --pack-dyn-relocs=android for tests/bin/packed-relocs.*,
//   --pack-dyn-relocs=android+relr --use-android-relr-tags for tests/bin/packed-relocs-relr.*
extern void writeInterfaceToken(void *p, const char *desc);
extern const unsigned char __ehdr_start[];

const char *desc = "android.hardware.gnss.IGnss";
__attribute__((weak)) const char *const ro_desc = "android.hardware.gnss.IGnssCallback";

__attribute__((noinline)) static int hidden_cb(int x) { return x * 7 + 3; }
int (*const cb_table[2])(int) = { hidden_cb, hidden_cb };

void call_rw(void *p) { writeInterfaceToken(p, desc); }
void call_ro(void *p) { writeInterfaceToken(p, ro_desc); }
unsigned short ehdr_type(void) { return *(const unsigned short *)(__ehdr_start + 16); }
int ehdr_magic(void) { return __ehdr_start[0] == 0x7f && __ehdr_start[1] == 'E' && __ehdr_start[2] == 'L' && __ehdr_start[3] == 'F'; }
