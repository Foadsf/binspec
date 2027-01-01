// The same source with full and with thin debug information, which names the functions and leaves out their types.
// Built as:
//   gcc -O2 -g  -fdebug-prefix-map=$PWD=. -fPIC -shared -nostdlib tests/programs/thin_debug.c -o tests/bin/debug-full.x86_64-linux-gnu
//   gcc -O2 -g1 -fdebug-prefix-map=$PWD=. -fPIC -shared -nostdlib tests/programs/thin_debug.c -o tests/bin/debug-thin.x86_64-linux-gnu
int scale(int value, int factor) { return value * factor; }
long total(const int *values, int count)
{
    long sum = 0;
    for (int i = 0; i < count; i++) sum += values[i];
    return sum;
}
