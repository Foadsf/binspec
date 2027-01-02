// Indirect calls through COM interfaces, C function-pointer tables, non-COM
// vtables, aligned frame-pointer functions, saved callee-saved registers in
// front of a zero-argument call, and ambiguous call sequences in 32-bit
// Windows programs.
//
// Built as stripped 32-bit Windows executables without and with frame pointers:
// zig c++ -target x86-windows-gnu -O1 -fno-inline -fomit-frame-pointer -nostdlib -e start -s -o tests/bin/com-calls.x86-windows-gnu tests/programs/com_calls.cpp
// zig c++ -target x86-windows-gnu -O1 -fno-inline -fno-omit-frame-pointer -nostdlib -e start -s -o tests/bin/com-calls-fp.x86-windows-gnu tests/programs/com_calls.cpp

struct IObj {
    virtual long __stdcall QueryInterface(const void *, void **) = 0;
    virtual unsigned long __stdcall AddRef() = 0;
    virtual unsigned long __stdcall Release() = 0;
    virtual long __stdcall Get(int, int *, int) = 0;
};

struct INonCom {
    virtual int __stdcall First(int) = 0;            // slot 0: 2 stack args (not 3)
    virtual int __stdcall Second(int, int, int) = 0; // slot 4: 4 stack args (not 1)
    virtual int __stdcall Third(int, int) = 0;       // slot 8: 3 stack args (not 1)
};

struct Ops {
    int (__cdecl *c1)(int);
    int (__cdecl *c2)(int, int);
    int (__cdecl *c3)(int, int, int);
    int (__stdcall *s0)();
    int (__stdcall *s1)(int);
    int (__stdcall *s2)(int, int);
};

extern "C" __declspec(dllexport) int work(IObj *o, int n) {
    int v = 0, w = 0;
    if (o->Get(n, &v, 7) < 0) return -1;
    o->AddRef();
    o->Get(v, &w, 9);
    o->Release();
    return v + w;
}

extern "C" __declspec(dllexport) int work_aligned(IObj *o, int n) {
    alignas(16) int buf[4] = {n, 0, 0, 0};
    int w = 0;
    if (o->Get(buf[0], &buf[1], 7) < 0) return -1;
    o->AddRef();
    o->Get(buf[1], &w, 9);
    o->Release();
    return buf[1] + w;
}

extern "C" __declspec(dllexport) int cdecl_table(Ops *ops, int a, int b) {
    int r1 = ops->c2(a, 11);
    int r2 = ops->c3(r1, b, 13);
    int r3 = ops->c1(r2 + 17);
    return r1 + r2 + r3;
}

extern "C" __declspec(dllexport) int non_com_slots(INonCom *o, int a, int b) {
    if (o->First(19) < 0) return -1;
    int r1 = o->Second(a, 23, 29);
    int r2 = o->Third(b, r1);
    return r1 + r2;
}

extern "C" __declspec(dllexport) int saved_regs_zero_args(Ops *ops, int a, int b) {
    int x = ops->s0();
    int y = ops->s2(a + x, b + 31);
    return x + y + a + b;
}

extern "C" __declspec(dllexport) int ambiguous_pair(Ops *ops, int a, int b) {
    int r1 = ops->s1(a);
    int r2 = ops->s2(r1, b);
    return r1 + r2;
}

extern "C" int start() {
    return work(0, 1) + work_aligned(0, 2) + cdecl_table(0, 3, 4)
         + non_com_slots(0, 5, 6) + saved_regs_zero_args(0, 7, 8)
         + ambiguous_pair(0, 9, 10);
}
