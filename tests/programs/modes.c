// ARM code with a Thumb function in the middle, as C libraries have them. Nothing in the stripped program
// says which is which, apart from the instruction that calls it:
// clang --target=armv7-linux-gnueabihf -marm -O2 -funwind-tables -s -static -nostdlib -fuse-ld=lld -Wl,-e,begin,--image-base=0x10000 -o tests/bin/modes.arm-linux-gnueabihf tests/programs/modes.c
#define ARM __attribute__((noinline, target("arm")))
#define THUMB __attribute__((noinline, target("thumb")))

volatile int log_of[8];

ARM int before(int a, int b)
{
    log_of[0] = a - b;
    return a * 11 + b;
}

THUMB int short_code(int a, int b)
{
    log_of[1] = a ^ b;
    return a * 7 + 1234 - b;
}

ARM int after_1(int a, int b)
{
    log_of[2] = a + b;
    return a * 13 - b;
}

ARM int after_2(const int *p, int n)
{
    int sum = 0;
    for (int i = 0; i < n; i++)
        sum += p[i] * 17;
    return sum;
}

ARM int after_3(int a)
{
    if (a > 100)
        log_of[3] = a;
    return a - 19;
}

void begin(void)
{
    int k = log_of[7];
    for (int i = 0; i < 5; i++) {
        k += before(k, i);
        k ^= short_code(k, i);
        k += after_1(k, i);
        k ^= after_2((const int *)log_of, k & 7);
        k += after_3(k);
        log_of[4] = k;
        log_of[5] = k * 3;
        log_of[6] = k * 5;
    }
    for (;;)
        log_of[7] = k;
}