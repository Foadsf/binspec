// Wrappers, floating-point constants/results, cross-caller import consensus, and unknown-parameter notes.
// Built as stripped shared libraries:
// zig cc -target aarch64-linux-gnu -O2 -fPIC -shared -nostdlib -s -Wl,-z,undefs -o tests/bin/wrappers.aarch64-linux-gnu tests/programs/wrappers.c
// zig cc -target x86_64-linux-gnu -O2 -fPIC -shared -nostdlib -s -Wl,-z,undefs -o tests/bin/wrappers.x86_64-linux-gnu tests/programs/wrappers.c
// zig cc -target riscv64-linux-gnu -O2 -fPIC -shared -nostdlib -s -Wl,-z,undefs -o tests/bin/wrappers.riscv64-linux-gnu tests/programs/wrappers.c
// zig cc -target arm-linux-gnueabihf -O2 -fPIC -shared -nostdlib -s -Wl,-z,undefs -o tests/bin/wrappers.arm-linux-gnueabihf tests/programs/wrappers.c

typedef struct { int (*a)(int, int); int (*b)(double); int (*z)(void); int (*self)(void *); } D;
typedef struct { const D *ops; int n; } Dev;
extern const D *driver;
extern int direct(double, int);
extern int ext_d(double), ext_f(float), ext_ff(float, float), ext_di(double, int), ext_z(void), ext_only(void);
extern int ext_u64(unsigned long long);
extern double ext_rd(int);
extern int ext_fk(float), ext_any(int, int, int), ext_int(int);
extern long ext_long(int);
extern int ext_log(const char *, ...);
extern int getpid(void);
extern int sink;

/* Five functions from the issue */
int int_tail(int x, int y) { return driver->a(x, y); }
int int_call(int x, int y) { return driver->a(x, y) + 1; }
int fp_call(double x) { return driver->b(x) + 1; }
int fp_direct(double x, int y) { return direct(x, y) + 1; }
int tail_direct(int x) { return direct(1.0, x); }

/* Indirect zero-arg call (target must not become an argument) */
int one_zero(void) { return driver->z() + 1; }

/* Floating-point constants and integer/non-finite negative controls */
int flt_double(void) { return ext_d(1.0) + 1; }
int flt_float(void) { return ext_f(1.0f) + 1; }
int flt_two(void) { return ext_ff(1.5f, -2.0f) + 1; }
int flt_zero(void) { return ext_d(0.0) + 1; }
int flt_log(void) { return ext_log("%f", 2.5) + 1; }
int neg_int_hex(void) { return ext_u64(0x3ff0000000000000ULL) + 1; }
int neg_nonfinite(void) { return ext_d(__builtin_inf()) + 1; }

/* Same-file floating-point results, ARM hard-float doubles and backfill */
__attribute__((noinline)) double loc_scale(double x, double k) { return x * k + 1.0; }
__attribute__((noinline)) float loc_half(float x) { return x * 0.5f; }
__attribute__((noinline)) int loc_mix(double x, int n) { return (int)(x * 3.0) + n; }
__attribute__((noinline)) double loc_backfill(float a, double b, float c) { return (double)a + b + (double)c; }
double fwd_scale(double x, double k) { return loc_scale(x, k); }
float fwd_half(float x) { return loc_half(x); }
int fwd_mix(double x, int n) { return loc_mix(x, n); }
int fwd_mix_const(int n) { return loc_mix(1.0, n); }
double call_backfill(void) { return loc_backfill(1.5f, 2.5, 3.5f); }

/* Cross-caller import consensus and negative controls */
int fwd_ext(double x, int y) { return ext_di(x, y) + 1; }
int fwd_ext_known(double x, int y) { return ext_di(x * 2.0, y * 3) + 2; }
double fwd_ret(int x) { return ext_rd(x); }
double fwd_ret_known(int x) { return ext_rd(x * 3) + 0.5; }
int neg_left(int x) { sink = x; return ext_z(); }
int ext_only_wrap(void) { return ext_only() + 1; }
int known_libc(void) { return getpid() + 1; }

/* Plain C vtable-like dispatch: must not invent object argument */
int neg_self_without(Dev *d) { return d->ops->z() + 1; }

/* A constant does not tell a float from a double, one argument here and three there prove nothing,
   and a caller that cuts off a long does not make it an int */
int fwd_fk(float x) { return ext_fk(x) + 1; }
int fwd_fk_const(void) { return ext_fk(2.0f) + 2; }
int fwd_any(int a) { return ext_any(a, a, a) + 1; }
int any_one(int a) { return ((int (*)(int))ext_any)(a * 3) + 2; }
int any_three(int a) { return ext_any(a * 3, 4, 5) + 3; }
long fwd_long(int x) { return ext_long(x); }
int cut_long(int x) { return (int)ext_long(x * 3) + 1; }
int fwd_int(int x) { return ext_int(x); }
int use_int(int x) { return ext_int(x * 3) + 1; }
int use_int_too(int x) { return ext_int(x * 5) * 7; }

/* Parameters that are not used keep their place and kind */
__attribute__((noinline)) int loc_unused(double a, double b, int n) { return (b > 3.0) + n; }
int call_unused(double x, int n) { return loc_unused(x * 2.0, x, n) + 1; }
__attribute__((noinline)) double loc_gap(float a, double unused, double c, int n) { return a + c * n; }
double call_gap(double x, int n) { return loc_gap(1.5f, x, x * 2.0, n) + 1.0; }
