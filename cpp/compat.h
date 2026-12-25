// Force-included before every vendored Ghidra source.
// `unsigned long` is 32 bits wide on Windows and on 32-bit Unix, where std::stoul and strtoul
// cannot represent the 64-bit constants that SLEIGH specifications contain.
#ifndef BINSPEC_COMPAT_H
#define BINSPEC_COMPAT_H
#include <cstdlib>
#include <string>
#define stoul stoull
#define strtoul strtoull
#endif
