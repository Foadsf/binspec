// Exported Itanium C++ functions: ordinary (parameters in name, return type not) and template (both in name).
// Built as stripped shared libraries:
// zig c++ -target aarch64-linux-gnu -O2 -fPIC -shared -nostdlib -fno-exceptions -fno-rtti -s -Wl,-z,undefs -o tests/bin/diff-cpp-v1.aarch64-linux-gnu tests/programs/diff_cpp.cpp
// zig c++ -target aarch64-linux-gnu -O2 -fPIC -shared -nostdlib -fno-exceptions -fno-rtti -s -Wl,-z,undefs -DV2 -o tests/bin/diff-cpp-v2.aarch64-linux-gnu tests/programs/diff_cpp.cpp
// zig c++ -target aarch64-linux-gnu -O2 -fPIC -shared -nostdlib -fno-exceptions -fno-rtti -s -Wl,-z,undefs -DBREAK_PARAM -o tests/bin/diff-cpp-break.aarch64-linux-gnu tests/programs/diff_cpp.cpp
extern "C" int ext_call(int, int);

#ifndef BREAK_PARAM
int compute(int a, int b)
#else
int compute(int a, long b)
#endif
{
#ifndef V2
    return ext_call(a, (int)b);
#else
    int r = ext_call(a, (int)b);
    return r > 5 ? 5 : r;
#endif
}

template <typename T>
T clamp_val(T x)
{
#ifndef V2
    return (T)ext_call((int)x, 0);
#else
    int r = ext_call((int)x, 0);
    return (T)(r > 10 ? 10 : r);
#endif
}

template int clamp_val<int>(int);
