// A library in two files that call each other and both have a function `twice` of their own.
// Built as a static library and, in one piece, as a shared one, with T being x86_64-linux-gnu:
// clang --target=T -O2 -fPIC -ffreestanding -fno-asynchronous-unwind-tables -DPART=1 -c -o area.o tests/programs/parts.c
// clang --target=T -O2 -fPIC -ffreestanding -fno-asynchronous-unwind-tables -DPART=2 -c -o volume.o tests/programs/parts.c
// llvm-ar rcsD tests/bin/parts.T.a area.o volume.o
// clang --target=T -O2 -fPIC -ffreestanding -fsemantic-interposition -DPART=3 -s -shared -nostdlib -fuse-ld=lld -o tests/bin/parts.T.so tests/programs/parts.c
#define PRIVATE static __attribute__((noinline))
#define EITHER __attribute__((weak, noinline))

typedef __SIZE_TYPE__ size_t;
void *malloc(size_t);
int printf(const char *, ...);
int area(int, int);

#if PART != 3
EITHER int half(int x) { return x / 2; } // in both files; a linker keeps one
#endif

#if PART & 1
PRIVATE int twice(int x) { return 2 * x + 11; }

__attribute__((noinline)) int area(int w, int h) { return twice(w) * h; }

int rounded(int x) { return area(x, x) + 5; }
#endif

#if PART == 2
PRIVATE int twice(int x) { return 2 * x + 13; }
#endif

#if PART & 2
int volume(int w, int h, int d) { return area(w, h) * twice(d); }

int *unchecked(int n)
{
    int *p = malloc(4 * (size_t)n);
    p[0] = n;
    p[1] = 0;
    return p;
}

int *checked(int n)
{
    int *p = malloc(4 * (size_t)n);
    if (!p) return 0;
    p[0] = n;
    p[1] = 0;
    return p;
}

int *passed_on(int n) { return malloc(4 * (size_t)n); }

void show(int wide, int n) { printf(wide ? "%8d\n" : "%d\n", n); }

void show_with(const char *format, int n) { printf(format, n); }

#if PART == 2
int half_volume(int w, int h, int d) { return half(volume(w, h, d)); }
#endif
#endif
