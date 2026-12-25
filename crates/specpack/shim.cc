// C entry point for Ghidra's SLEIGH compiler. The stand-alone main() is renamed away by
// never being referenced; only run_compilation() is used.
#include "slgh_compile.hh"
#include <exception>
#include <iostream>

using namespace ghidra;

extern "C" int specpack_compile(const char *in, const char *out)
{
  static bool started = false;
  if (!started) {
    AttributeId::initialize();
    ElementId::initialize();
    started = true;
  }
  try {
    SleighCompile compiler;
    map<string, string> defines;
    compiler.setAllOptions(defines, false, true, false, false, false, false, true, false);
    return compiler.run_compilation(in, out);
  } catch (const LowlevelError &e) {
    std::cerr << e.explain << std::endl;
  } catch (const std::exception &e) {
    std::cerr << e.what() << std::endl;
  }
  return 2;
}
