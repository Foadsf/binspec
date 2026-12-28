// Spends most of its time measuring the same text again and again, and some of it adding up.
// The workflow profile.yml records it with perf and expects binspec to say so.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

__attribute__((noinline)) void replace(char *s)
{
    for (size_t i = 0; i < strlen(s); i++)
        if (s[i] == 'a')
            s[i] = 'b';
}

__attribute__((noinline)) float add(const float *v, int n)
{
    float sum = 0;
    for (int i = 0; i < n; i++)
        sum += v[i];
    return sum;
}

int main(void)
{
    enum { LENGTH = 400000, VALUES = 4096 };
    char *text = malloc(LENGTH + 1);
    float *values = malloc(VALUES * sizeof *values), all = 0;
    memset(text, 'a', LENGTH);
    text[LENGTH] = 0;
    replace(text);
    for (int i = 0; i < VALUES; i++)
        values[i] = (float)i;
    for (int i = 0; i < 40000; i++) {
        values[i % VALUES] += 1; // or the compiler adds up only once
        all += add(values, VALUES);
    }
    printf("%c %g\n", text[LENGTH - 1], all);
    free(text);
    free(values);
    return 0;
}
