// Small program whose algorithms are known, compiled for many targets by the test suite.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct node {
    struct node *next;
    int key;
    char label[12];
} node;

enum shape { CIRCLE = 1, SQUARE = 2, TRIANGLE = 5 };

static node *head;
unsigned counter = 7;

__attribute__((noinline)) unsigned crc32(const unsigned char *data, unsigned length)
{
    unsigned crc = 0xffffffffu;
    for (unsigned i = 0; i < length; i++) {
        crc ^= data[i];
        for (int bit = 0; bit < 8; bit++)
            crc = (crc & 1) ? (crc >> 1) ^ 0xedb88320u : crc >> 1;
    }
    return ~crc;
}

__attribute__((noinline)) int insert(int key, const char *label)
{
    node *n = malloc(sizeof *n);
    if (n == NULL) {
        fprintf(stderr, "out of memory for %s\n", label);
        exit(3);
    }
    n->key = key;
    strncpy(n->label, label, sizeof n->label - 1);
    n->label[sizeof n->label - 1] = 0;
    n->next = head;
    head = n;
    return ++counter;
}

__attribute__((noinline)) int find(int key)
{
    int position = 0;
    for (node *n = head; n != NULL; n = n->next) {
        if (n->key == key)
            return position;
        if (n->key < 0)
            continue;
        position++;
    }
    return -1;
}

__attribute__((noinline)) const char *describe(int code)
{
    switch (code) {
    case CIRCLE: return "circle";
    case SQUARE: return "square";
    case 3: return "pentagon";
    case 4: return "hexagon";
    case TRIANGLE: return "triangle";
    case 6: return "star";
    default: return "unknown shape";
    }
}

__attribute__((noinline)) double mean(const double *v, int n)
{
    double sum = 0;
    for (int i = 0; i < n; i++)
        sum += v[i];
    return n > 0 ? sum / n : 0;
}

static int by_value(const void *a, const void *b)
{
    return *(const int *)a - *(const int *)b;
}

int main(int argc, char **argv)
{
    int values[4] = {argc, 9, 2, 5};
    double samples[3] = {1.5, argc, 4.0};
    qsort(values, 4, sizeof values[0], by_value);
    for (int i = 0; i < argc; i++)
        insert(i, argv[i]);
    printf("crc %08x\n", crc32((const unsigned char *)argv[0], (unsigned)strlen(argv[0])));
    printf("%s at %d, mean %f\n", describe(argc), find(argc), mean(samples, 3));
    return values[0] + (int)counter;
}
