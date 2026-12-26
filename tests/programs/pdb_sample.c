// Minimal Windows PE + PDB fixture for testing PDB type and signature recovery.
// Built with:
//   clang -target x86_64-pc-windows-msvc -g -gcodeview -O0 -c tests/programs/pdb_sample.c -o pdb_sample.obj
//   lld-link /debug /entry:mainCRTStartup /subsystem:console /out:tests/bin/pdb_sample.x86_64-windows-msvc /pdb:tests/pdb/pdb_sample.pdb pdb_sample.obj

typedef struct Point {
    int x;
    int y;
    struct Point *next;
} Point;

union Value {
    int i;
    double d;
};

enum Color {
    RED = 1,
    GREEN = 2,
    BLUE = 5
};

int compute(const Point *pt, enum Color c, int scale)
{
    return (pt->x + pt->y) * scale + (int)c;
}

int mainCRTStartup(void)
{
    Point p = { 3, 4, 0 };
    union Value v;
    v.i = compute(&p, BLUE, 2);
    return v.i;
}
