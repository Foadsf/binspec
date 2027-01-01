// Second translation unit for tests/programs/globals.c: defines a second `static int dup_counter`.
static int dup_counter = 20;
int bump_dup_b(void) { dup_counter += 2; return dup_counter; }
