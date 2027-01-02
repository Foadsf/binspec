// What `stack_solve.cc` needs to know about a call, and its only entry point.
//
// Copyright the binspec contributors. SPDX-License-Identifier: MIT OR Apache-2.0
#pragma once
#include "compat.h"
#include "architecture.hh"
#include "funcdata.hh"

#include <functional>
#include <map>
#include <set>
#include <vector>

namespace ghidra {

struct StackCallQuery {
  bool isKnown = false;       // `knownPop` holds
  int4 knownPop = 0;          // bytes the callee takes from the stack, with the return address
  bool isNoReturn = false;
  bool isStackHelper = false; // moves the stack pointer of its caller (`__EH_prolog`, `_alloca_probe`)
  bool isLocked = false;      // has a declaration
  bool isDirect = false;
  int4 fixup = -1;            // a check the compiler added, to be replaced by this fixup
  uintb resolvedTarget = 0;
};

/// Finds out how many bytes each call of a 32-bit x86 function removes from the stack and tells the
/// decompiler, before it runs. `lookup(pc, target, is direct, slot, has slot)` describes a call.
/// Returns the number of calls something was said about.
extern int4 bs_solve_stack32(Architecture *arch, Funcdata *fd, uintb entry, const std::map<uintb, int4> &seen,
                             const std::set<uintb> &tails, const std::map<uintb, std::vector<Address>> &jumpTables,
                             const std::function<StackCallQuery(uintb, uintb, bool, uintb, bool)> &lookup);

} // namespace ghidra
