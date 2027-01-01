// C++ virtual tables: multiple inheritance, virtual base (with members), pure virtual, diamond.
// Built as stripped shared libraries with and without RTTI:
// zig c++ -target aarch64-linux-gnu -O2 -fPIC -shared -nostdlib -fno-exceptions -s -Wl,-z,undefs -o tests/bin/vtables-rtti.aarch64-linux-gnu tests/programs/vtables.cpp
// zig c++ -target aarch64-linux-gnu -O2 -fPIC -shared -nostdlib -fno-exceptions -fno-rtti -s -Wl,-z,undefs -o tests/bin/vtables-nortti.aarch64-linux-gnu tests/programs/vtables.cpp
// zig c++ -target x86_64-linux-gnu -O2 -fPIC -shared -nostdlib -fno-exceptions -s -Wl,-z,undefs -o tests/bin/vtables-rtti.x86_64-linux-gnu tests/programs/vtables.cpp
// zig c++ -target x86_64-linux-gnu -O2 -fPIC -shared -nostdlib -fno-exceptions -fno-rtti -s -Wl,-z,undefs -o tests/bin/vtables-nortti.x86_64-linux-gnu tests/programs/vtables.cpp
// zig c++ -target arm-linux-gnueabihf -O2 -fPIC -shared -nostdlib -fno-exceptions -s -Wl,-z,undefs -o tests/bin/vtables-rtti.arm-linux-gnueabihf tests/programs/vtables.cpp
// zig c++ -target arm-linux-gnueabihf -O2 -fPIC -shared -nostdlib -fno-exceptions -fno-rtti -s -Wl,-z,undefs -o tests/bin/vtables-nortti.arm-linux-gnueabihf tests/programs/vtables.cpp

struct A { virtual void a(); virtual int b(); virtual ~A(); int x; };
struct I { virtual int q(int); virtual ~I(); };
struct M : A, I { int b() override; int q(int) override; ~M() override; };
struct V : virtual A { void a() override; ~V() override; };
void A::a() { x = 1; }
int A::b() { return 2; }
A::~A() {}
int I::q(int v) { return v; }
I::~I() {}
int M::b() { return 3; }
int M::q(int v) { return v + x; }
M::~M() {}
void V::a() { x = 5; }
V::~V() {}

struct Pure { virtual void f() = 0; virtual int g(); virtual ~Pure(); int p; };
int Pure::g() { return p; }
Pure::~Pure() {}

struct BaseNV { int m; virtual void h(); };
void BaseNV::h() { m = 1; }
struct SubNV : virtual BaseNV { int n; };

struct Top { int t; virtual void f(); virtual ~Top(); };
void Top::f() { t = 1; }
Top::~Top() {}
struct Left : virtual Top { int l; void f() override; virtual void fl(); };
void Left::f() { t = l; }
void Left::fl() { l = 2; }
struct Right : virtual Top { int r; virtual void fr(); };
void Right::fr() { r = 3; }
struct Diamond : Left, Right { int d; void f() override; void fr() override; };
void Diamond::f() { t = d; }
void Diamond::fr() { r = d; }

// The virtual base has no data, so its offset is 0 and only the table for the constructors tells where the slots begin.
struct Near : virtual I { int q(int) override; virtual int z(); };
int Near::q(int v) { return v + 4; }
int Near::z() { return 7; }

A *m1() { return new M; }
A *m2() { return new V; }
void *m3(int k) { return k ? (void *)new Diamond : (void *)new SubNV; }
I *m4() { return new Near; }
