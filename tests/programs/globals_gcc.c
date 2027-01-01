// Addresses of global variables as gcc writes them: plain numbers in a program for a fixed address, and sums
// with the offset of a field or of the element before an array. Built with gcc 13:
// O="-O2 -ffreestanding -fno-builtin -fno-ipa-icf -fno-toplevel-reorder -fcf-protection=none -fno-asynchronous-unwind-tables -fno-stack-protector -nostdlib -Wl,--build-id=none -Wl,-z,noseparate-code"
// gcc $O -static -fno-pie -no-pie tests/programs/globals_gcc.c -o tests/bin/globals-fixed.x86_64-linux-gnu
// gcc $O -static -fno-pie -no-pie -g -fdebug-prefix-map=$PWD=. tests/programs/globals_gcc.c -o tests/bin/globals-fixed-dwarf.x86_64-linux-gnu
// gcc $O -fPIC -shared -Wl,-Bsymbolic tests/programs/globals_gcc.c -o tests/bin/globals-gcc.x86_64-linux-gnu

int first = 1, second = 2;
int list[6] = { 1, 2, 3 };
int after = 9;
unsigned char flag = 1;
unsigned char more[7] = { 1 };
struct Item { int kind, size; char name[24]; } item = { 1, 2, "x" };

__attribute__((noinline)) int scan(int *a, int *b) { *a = 1; *b = 2; __asm__ volatile("" ::: "memory"); return 0; }

// Two neighbours: the second is not "one past the end of the first".
int neighbours(void) { return scan(&first, &second); }
int *choose(int k) { return k ? &after : list; }

// The end of `list` is the address of `after`.
int sum(void) {
    int s = 0;
    for (int *p = list; p != list + 6; p++) { s += *p; __asm__ volatile("" ::: "memory"); }
    return s;
}

// Eight bytes from a variable of one.
unsigned long wide_flag(void) { return *(volatile unsigned long *)&flag + 1; }

// Only the sum of the address and the offset is in the code.
void name_char(long i, char c) { item.name[i] = c; item.kind = 3; }
int previous(long i) { return list[i - 1]; }

// A number in the range of the variables, but no address of one.
int number(int x) { return x * 3 + 0x1234; }

void _start(void) { neighbours(); choose(1); sum(); wide_flag(); name_char(1, 2); previous(1); number(1); for (;;) {} }