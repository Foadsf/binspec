// Empty (0), sentinel (-1), import, and real entries in ELF init/fini/ctors/dtors arrays.
// Built with zig cc -O2 -fno-unwind-tables -fno-asynchronous-unwind-tables -nostdlib -s:
//   init-array.aarch64-linux-gnu:    -target aarch64-linux-gnu -fPIC -shared -Wl,-z,undefs -T tests/programs/init_array_noroseg.ld
//   init-array.x86-linux-gnu:        -target x86-linux-gnu -fPIC -shared -Wl,-z,undefs -T tests/programs/init_array_noroseg.ld
//   init-array-ro.aarch64-linux-gnu: -target aarch64-linux-gnu -fPIC -shared -Wl,-z,undefs
//   init-array-ro.x86-linux-gnu:     -target x86-linux-gnu -fPIC -shared -Wl,-z,undefs
//   init-array-exec.aarch64-linux-gnu: -target aarch64-linux-gnu -DEXEC -fno-pie -no-pie -static

#ifdef EXEC
static volatile int sink;
static int g(int x) { sink = x; return x; }
__attribute__((noinline)) static void real_preinit(void) { g(10); }
__attribute__((section(".preinit_array"), used)) static void (*const preinit_entries[])(void) = {
    (void (*)(void))0,
    real_preinit,
    (void (*)(void))-1,
};
#else
extern int g(int);
extern void ext_init(void);
#endif

__attribute__((noinline)) static void real_init(void) { g(11); }
__attribute__((noinline)) static void real_fini(void) { g(22); }
__attribute__((noinline)) static void real_ctor(void) { g(33); }
__attribute__((noinline)) static void real_dtor(void) { g(44); }

__attribute__((section(".init_array"), used)) static void (*const init_entries[])(void) = {
    (void (*)(void))0,
    (void (*)(void))-1,
    real_init,
#ifndef EXEC
    ext_init,
#endif
};

__attribute__((section(".fini_array"), used)) static void (*const fini_entries[])(void) = {
    (void (*)(void))0,
    real_fini,
    (void (*)(void))-1,
};

__attribute__((section(".ctors"), used)) static void (*const ctor_entries[])(void) = {
    (void (*)(void))-1,
    real_ctor,
    (void (*)(void))0,
};

__attribute__((section(".dtors"), used)) static void (*const dtor_entries[])(void) = {
    (void (*)(void))-1,
    real_dtor,
    (void (*)(void))0,
};

#ifdef EXEC
void _start(void) { g(99); }
#else
int visible(int x) { return g(x) + 1; }
#endif
