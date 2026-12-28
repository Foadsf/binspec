// Known slow or imprecise functions (bad_*) and the better way to write each of them (good_*).
// clang -target T -O2 -g -fno-vectorize -fno-slp-vectorize -fno-unroll-loops -ffp-contract=off -fPIC -shared -nostdlib
//   -fuse-ld=lld -o tests/bin/bottlenecks.T tests/programs/bottlenecks.c
typedef unsigned long size;

size strlen(const char *);
char *strcat(char *, const char *);
char *strcpy(char *, const char *);
char *fgets(char *, int, void *);
void *malloc(size);
void free(void *);
long read(int, void *, size);
long write(int, const void *, size);
int fflush(void *);
double sin(double);
double exp(double);
double expm1(double);
double log(double);
double log1p(double);
void use(const void *);

void bad_length(char *s)
{
    for (size i = 0; i < strlen(s); i++)
        if (s[i] == 'a')
            s[i] = 'b';
}

void good_length(char *s)
{
    size n = strlen(s);
    for (size i = 0; i < n; i++)
        if (s[i] == 'a')
            s[i] = 'b';
}

// Every line is another text.
size good_lines(void *file)
{
    char line[200];
    size all = 0;
    while (fgets(line, sizeof line, file))
        all += strlen(line);
    return all;
}

void bad_append(char *out, char **parts, int n)
{
    for (int i = 0; i < n; i++)
        strcat(out, parts[i]);
}

void good_append(char *out, char **parts, int n)
{
    for (int i = 0; i < n; i++) {
        strcpy(out, "- ");
        strcat(out, parts[i]);
        use(out);
    }
}

void bad_blocks(int n)
{
    for (int i = 0; i < n; i++) {
        void *p = malloc(4096);
        use(p);
        free(p);
    }
}

void good_blocks(int n)
{
    void *p = malloc(4096);
    for (int i = 0; i < n; i++)
        use(p);
    free(p);
}

void bad_transfer(int from, int to)
{
    char c;
    while (read(from, &c, 1) == 1)
        write(to, &c, 1);
}

void good_transfer(int from, int to)
{
    char c[4096];
    long n;
    while ((n = read(from, c, sizeof c)) > 0)
        write(to, c, (size)n);
}

void bad_flush(int n, void *file)
{
    for (int i = 0; i < n; i++) {
        use(file);
        fflush(file);
    }
}

void bad_scale(double *v, int n, double by)
{
    for (int i = 0; i < n; i++)
        v[i] = v[i] / by;
}

void good_scale(double *v, int n, double by)
{
    double factor = 1 / by;
    for (int i = 0; i < n; i++)
        v[i] = v[i] * factor;
}

float bad_sum(const float *v, int n)
{
    float sum = 0;
    for (int i = 0; i < n; i++)
        sum += v[i];
    return sum;
}

double good_sum(const float *v, int n)
{
    double sum = 0;
    for (int i = 0; i < n; i++)
        sum += v[i];
    return sum;
}

void bad_steps(double end, double *out)
{
    for (double t = 0; t < end; t += 0.1)
        *out++ = sin(t);
}

void good_steps(int n, double *out)
{
    for (int i = 0; i < n; i++)
        *out++ = sin(i * 0.1);
}

double bad_ratio(int a, int b)
{
    return a / b;
}

double good_ratio(int a, int b)
{
    return (double)a / b;
}

int bad_percent(int part, int all)
{
    return part / all * 100;
}

int good_percent(int part, int all)
{
    return part * 100 / all;
}

int bad_same(double a, double b)
{
    return a == b;
}

int good_same(double a, double b)
{
    double d = a - b;
    return d < 1e-9 && d > -1e-9;
}

double bad_growth(double x)
{
    return exp(x) - 1;
}

double good_growth(double x)
{
    return expm1(x);
}

double bad_logarithm(double x)
{
    return log(1 + x);
}

double good_logarithm(double x)
{
    return log1p(x);
}

double bad_narrow(double a, double b)
{
    float product = (float)(a * b);
    return product * a;
}

double good_narrow(double a, double b)
{
    return a * b * a;
}

float bad_time(long ticks, float start)
{
    return (float)ticks - start;
}

double good_time(long ticks, double start)
{
    return (double)ticks - start;
}
