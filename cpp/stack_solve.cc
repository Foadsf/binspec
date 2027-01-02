// How many bytes does each call of a 32-bit Windows function remove from the stack? `__cdecl` removes none,
// `__stdcall`, COM methods, `__thiscall` and `__fastcall` remove their own arguments, and a call through a
// pointer does not tell.
//
// This looks at the instructions of a function before the decompiler does. Each unknown call is a variable.
// Where paths meet, at each `ret` and where a saved register is read back, the stack pointer has to fit, which
// gives linear equations. Calls with exactly one answer get it as an override, the others stay as they are.
//
// Copyright the binspec contributors. SPDX-License-Identifier: MIT OR Apache-2.0
#include "stack_solve.h"
#include "fspec.hh"
#include "override.hh"
#include "translate.hh"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <tuple>
#include <utility>

namespace ghidra {

namespace {

constexpr int4 MAX_UNKNOWN_VARS = 512;
constexpr int4 MAX_STACK_POP = 128;

struct RawOp {
  OpCode opc;
  bool hasOut;
  VarnodeData out;
  int4 n;
  VarnodeData in[3];
};

class RawEmit : public PcodeEmit {
public:
  std::vector<RawOp> ops;
  void dump(const Address &, OpCode opc, VarnodeData *out, VarnodeData *vars, int4 isize) override
  {
    RawOp r{opc, out != nullptr, out != nullptr ? *out : VarnodeData{}, std::min(isize, 3), {}};
    for (int4 i = 0; i < r.n; ++i) r.in[i] = vars[i];
    ops.push_back(r);
  }
};

// Linear expression over unknown call cleanups x_0, x_1, ... (bytes popped beyond return addr):
//   value = base + off + sum_i (coeff_i * x_{var_i})
struct StackExpr {
  int4 base = -1; // -1 = not a stack address; 0 = entry ESP; >0 = fresh base (and esp, alloca, etc.)
  int64_t off = 0;
  std::vector<std::pair<int4, int4>> terms; // sorted by var id, nonzero coeffs

  bool valid() const { return base >= 0; }
  bool isConst() const { return base >= 0 && terms.empty(); }

  void addTerm(int4 var, int4 c)
  {
    if (c == 0) return;
    for (auto it = terms.begin(); it != terms.end(); ++it) {
      if (it->first == var) {
        it->second += c;
        if (it->second == 0) terms.erase(it);
        return;
      }
      if (it->first > var) {
        terms.insert(it, {var, c});
        return;
      }
    }
    terms.push_back({var, c});
  }
};

// Lightweight value provenance for prologue saves, SEH frames, and vtable/table target keys.
struct ValTag {
  enum Kind { NONE, INIT_REG, PARAM, FS0, CONST, DEREF, DEREF2 } kind = NONE;
  int4 reg = -1;      // for INIT_REG
  int64_t a = 0;      // PARAM offset, CONST value, or base kind/id
  int64_t b = 0;      // DEREF/DEREF2 offset
  int4 subKind = 0;   // underlying obj kind for DEREF/DEREF2
  int64_t subA = 0;   // underlying obj id/offset for DEREF/DEREF2

  bool operator==(const ValTag &o) const
  {
    return kind == o.kind && reg == o.reg && a == o.a && b == o.b && subKind == o.subKind && subA == o.subA;
  }
  bool operator<(const ValTag &o) const
  {
    return std::tie(kind, reg, a, b, subKind, subA) < std::tie(o.kind, o.reg, o.a, o.b, o.subKind, o.subA);
  }
};

struct TargetKey {
  enum Kind { NONE, DIRECT, IMPORT, GLOBAL, VTABLE, TABLE } kind = NONE;
  ValTag obj;
  int64_t slot = 0;

  bool valid() const { return kind != NONE; }
  bool operator==(const TargetKey &o) const { return kind == o.kind && obj == o.obj && slot == o.slot; }
  bool operator<(const TargetKey &o) const { return std::tie(kind, obj, slot) < std::tie(o.kind, o.obj, o.slot); }
};

struct Insn {
  uintb pc = 0;
  int4 len = 0;
  std::vector<RawOp> ops;
  std::vector<int4> succs;
  bool isRet = false;
  bool isTail = false;
  bool isCall = false;
  bool isCallInd = false;
  bool isCallNext = false;
  bool isSwi = false;
  uintb directTarget = 0;
  uintb iatSlot = 0;
  bool hasIatSlot = false;
  uint8_t writesReg = 0; // bitmask of GP regs written (incl. sub-regs)
  int4 popReg = -1;      // >=0 if plain `pop r32`
  int4 movLoadReg = -1;  // >=0 if `mov r32, [esp+k]` or `[ebp+k]`
};

struct CallSite {
  int4 insnIdx = -1;
  uintb pc = 0;
  StackCallQuery q;
  TargetKey key;
  ValTag vtableObj;
  int64_t vtableSlot = -1;
  bool objPushedFirst = false;
  int4 iunknownBytes = -1; // 12, 4, or 4 (bytes beyond return addr)
  int4 varId = -1;         // index in solver variable list (or -1 if known/helper)
  int4 origId = -1;        // unique per-call-site index
  StackExpr spBefore;
  int64_t directPushes = 0;
  int64_t preSubPad = 0;
  int64_t ownMaxPop = MAX_STACK_POP;
  bool hasBodyCdeclCleanup = false;
  bool postSpDead = false;
};

struct LinRow {
  std::vector<int64_t> c;
  int64_t rhs = 0;
};

static int64_t igcd(int64_t a, int64_t b)
{
  if (a < 0) a = -a;
  if (b < 0) b = -b;
  while (b != 0) {
    int64_t t = a % b;
    a = b;
    b = t;
  }
  return a;
}

static int64_t sext32(uintb v) { return (int64_t)(int32_t)(uint32_t)v; }

struct Solver {
  Architecture *arch;
  Funcdata *fd;
  AddrSpace *spc;
  VarnodeData regs[8]{}; // EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI
  VarnodeData regFs{};
  bool hasFs = false;

  std::vector<Insn> insns;
  std::map<uintb, int4> pcToIdx;
  std::vector<int4> rpo;
  std::vector<int4> rpoPos;

  bool initRegs()
  {
    static const char *names[8] = {"EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"};
    const Translate *t = arch->translate;
    try {
      for (int4 i = 0; i < 8; ++i) regs[i] = t->getRegister(names[i]);
    } catch (const LowlevelError &) {
      return false;
    }
    try {
      regFs = t->getRegister("FS_OFFSET");
      hasFs = true;
    } catch (const LowlevelError &) {
      hasFs = false;
    }
    return true;
  }

  // Exact 4-byte GP register match, or -1.
  int4 exactReg(const VarnodeData &v) const
  {
    if (v.size != 4) return -1;
    for (int4 i = 0; i < 8; ++i)
      if (v.space == regs[i].space && v.offset == regs[i].offset) return i;
    return -1;
  }

  // Bitmask of GP registers overlapping `v`.
  uint8_t overlapRegs(const VarnodeData &v) const
  {
    uint8_t m = 0;
    for (int4 i = 0; i < 8; ++i) {
      if (v.space == regs[i].space && v.offset < regs[i].offset + 4 && v.offset + v.size > regs[i].offset) m |= (uint8_t)(1u << i);
    }
    return m;
  }

  bool isFsReg(const VarnodeData &v) const { return hasFs && v.space == regFs.space && v.offset == regFs.offset; }

  // Decode all instructions in `seen` and build CFG edges + RPO from `entry`.
  void buildCfg(uintb entry, const std::map<uintb, int4> &seen, const std::set<uintb> &tails,
                const std::map<uintb, std::vector<Address>> &jumpTables,
                const std::function<StackCallQuery(uintb, uintb, bool, uintb, bool)> &lookup,
                std::vector<CallSite> &calls)
  {
    insns.reserve(seen.size());
    for (const auto &kv : seen) {
      pcToIdx[kv.first] = (int4)insns.size();
      Insn in;
      in.pc = kv.first;
      in.len = kv.second;
      in.isTail = tails.count(kv.first) != 0;
      insns.push_back(in);
    }
    RawEmit raw;
    for (int4 i = 0; i < (int4)insns.size(); ++i) {
      Insn &in = insns[i];
      raw.ops.clear();
      try {
        arch->translate->oneInstruction(raw, Address(spc, in.pc));
      } catch (const LowlevelError &) {
        continue;
      }
      in.ops = raw.ops;
      bool falls = true;
      // Trap/halt instructions (`int3`, `ud2`, `int 0x29` `__fastfail`) never fall through.
      {
        uint1 rawBytes[2] = {0, 0};
        try {
          arch->loader->loadFill(rawBytes, in.len >= 2 ? 2 : 1, Address(spc, in.pc));
          if (rawBytes[0] == 0xcc || (in.len >= 2 && rawBytes[0] == 0x0f && rawBytes[1] == 0x0b) ||
              (in.len >= 2 && rawBytes[0] == 0xcd && rawBytes[1] == 0x29))
            falls = false;
        } catch (const LowlevelError &) {
        }
      }
      std::set<uintb> uniqOut;
      std::vector<uintb> brs;
      for (const RawOp &o : in.ops) {
        if (o.hasOut) in.writesReg |= overlapRegs(o.out);
        if (o.opc == CPUI_CALLOTHER && o.hasOut && o.out.space->getType() == IPTR_INTERNAL) uniqOut.insert(o.out.offset);
        bool rel = o.n > 0 && o.in[0].space != nullptr && o.in[0].space->getType() == IPTR_CONSTANT;
        if (o.opc == CPUI_BRANCH && !rel) {
          falls = false;
          if (!in.isTail) brs.push_back(o.in[0].offset);
        } else if (o.opc == CPUI_CBRANCH && !rel) {
          brs.push_back(o.in[0].offset);
        } else if (o.opc == CPUI_BRANCHIND) {
          falls = false;
          auto jt = jumpTables.find(in.pc);
          if (jt != jumpTables.end() && !jt->second.empty()) {
            for (const Address &a : jt->second) brs.push_back(a.getOffset());
          } else if (o.n > 0 && exactReg(o.in[0]) >= 0) {
            // Register-direct indirect jump (`jmp *%eax`) without a jump table is a tail call (e.g. `__tailMerge`).
            in.isTail = true;
          }
        } else if (o.opc == CPUI_RETURN) {
          in.isRet = true;
          falls = false;
        } else if (o.opc == CPUI_CALL) {
          uintb tgt = o.n > 0 ? o.in[0].offset : 0;
          if (tgt == in.pc + (uintb)in.len) {
            in.isCallNext = true;
          } else {
            in.isCall = true;
            in.directTarget = tgt;
          }
        } else if (o.opc == CPUI_CALLIND) {
          if (o.n > 0 && o.in[0].space->getType() == IPTR_INTERNAL && uniqOut.count(o.in[0].offset) != 0) {
            in.isSwi = true;
          } else {
            in.isCallInd = true;
            // Check for direct memory operand `call dword ptr [imm32]` (IAT slot):
            // SLEIGH emits either `CALLIND(ram:imm32)` or `u = LOAD(ram, const:imm32); CALLIND(u)`.
            if (o.n > 0) {
              if (o.in[0].space == spc) {
                in.hasIatSlot = true;
                in.iatSlot = o.in[0].offset;
              } else if (o.in[0].space->getType() == IPTR_INTERNAL) {
                for (const RawOp &p : in.ops) {
                  if (!p.hasOut || p.out.space != o.in[0].space || p.out.offset != o.in[0].offset) continue;
                  if (p.opc == CPUI_COPY && p.n >= 1 && p.in[0].space == spc) {
                    in.hasIatSlot = true;
                    in.iatSlot = p.in[0].offset;
                  } else if (p.opc == CPUI_LOAD && p.n >= 2) {
                    if (p.in[1].space->getType() == IPTR_CONSTANT) {
                      in.hasIatSlot = true;
                      in.iatSlot = p.in[1].offset;
                    } else if (p.in[1].space->getType() == IPTR_INTERNAL) {
                      for (const RawOp &q : in.ops) {
                        if (q.opc == CPUI_COPY && q.hasOut && q.out.space == p.in[1].space && q.out.offset == p.in[1].offset && q.n >= 1 &&
                            q.in[0].space->getType() == IPTR_CONSTANT) {
                          in.hasIatSlot = true;
                          in.iatSlot = q.in[0].offset;
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }
      // Classify simple `pop r32` (LOAD from ESP, ESP += 4, writes r32 != ESP, and does NOT copy another reg to ESP like `leave`).
      if (!in.isCall && !in.isCallInd && !in.isRet && !in.isTail) {
        int4 loadCnt = 0, add4Esp = 0, targetReg = -1;
        bool writesEspOther = false;
        for (const RawOp &o : in.ops) {
          if (o.opc == CPUI_LOAD && o.n >= 2 && exactReg(o.in[1]) == 4) {
            ++loadCnt;
            if (o.hasOut) {
              int4 r = exactReg(o.out);
              if (r == 4) writesEspOther = true;
              else if (r >= 0) targetReg = r;
            }
          } else if (o.opc == CPUI_COPY && o.hasOut && exactReg(o.out) == 4) {
            writesEspOther = true;
          } else if (o.opc == CPUI_COPY && o.hasOut && o.n >= 1 && o.in[0].space->getType() == IPTR_INTERNAL && loadCnt == 1) {
            int4 r = exactReg(o.out);
            if (r == 4) writesEspOther = true;
            else if (r >= 0) targetReg = r;
          } else if (o.opc == CPUI_INT_ADD && o.hasOut && exactReg(o.out) == 4 && o.n >= 2 && exactReg(o.in[0]) == 4 &&
                     o.in[1].space->getType() == IPTR_CONSTANT && sext32(o.in[1].offset) == 4) {
            ++add4Esp;
          }
        }
        if (loadCnt == 1 && add4Esp == 1 && targetReg >= 0 && !writesEspOther && in.ops.size() <= 4) in.popReg = targetReg;
      }
      if (in.isCall || in.isCallInd) {
        CallSite cs;
        cs.insnIdx = i;
        cs.pc = in.pc;
        cs.q = lookup(in.pc, in.directTarget, in.isCall, in.iatSlot, in.hasIatSlot);
        if (cs.q.isNoReturn) falls = false;
        calls.push_back(cs);
      }
      if (falls) {
        auto it = pcToIdx.find(in.pc + (uintb)in.len);
        if (it != pcToIdx.end()) in.succs.push_back(it->second);
      }
      for (uintb t : brs) {
        auto it = pcToIdx.find(t);
        if (it != pcToIdx.end() && std::find(in.succs.begin(), in.succs.end(), it->second) == in.succs.end()) in.succs.push_back(it->second);
      }
    }
    // Iterative DFS for deterministic reverse postorder from `entry`.
    auto eit = pcToIdx.find(entry);
    if (eit == pcToIdx.end()) return;
    int4 n = (int4)insns.size();
    std::vector<uint8_t> vis(n, 0);
    std::vector<std::pair<int4, size_t>> stk{{eit->second, 0}};
    vis[eit->second] = 1;
    std::vector<int4> post;
    post.reserve(n);
    while (!stk.empty()) {
      int4 u = stk.back().first;
      size_t &k = stk.back().second;
      if (k < insns[u].succs.size()) {
        int4 v = insns[u].succs[k++];
        if (!vis[v]) {
          vis[v] = 1;
          stk.push_back({v, 0});
        }
      } else {
        post.push_back(u);
        stk.pop_back();
      }
    }
    rpo.assign(post.rbegin(), post.rend());
    rpoPos.assign(n, -1);
    for (int4 i = 0; i < (int4)rpo.size(); ++i) rpoPos[rpo[i]] = i;
  }

  // Run one full analysis & solve attempt. `mergeKeys` toggles target-key equivalence merging.
  bool solveAttempt(std::vector<CallSite> &calls, bool mergeKeys, std::vector<int4> &solvedPop, bool &ambiguous)
  {
    int4 n = (int4)insns.size();
    if (rpo.empty()) return true;

    // Map insnIdx -> index in `calls`.
    std::vector<int4> callAt(n, -1);
    for (int4 i = 0; i < (int4)calls.size(); ++i) {
      if (rpoPos[calls[i].insnIdx] >= 0) callAt[calls[i].insnIdx] = i;
      calls[i].varId = -1;
      calls[i].origId = i;
      calls[i].key = {};
      calls[i].vtableObj = {};
      calls[i].vtableSlot = -1;
      calls[i].objPushedFirst = false;
      calls[i].iunknownBytes = -1;
      calls[i].spBefore = {};
      calls[i].directPushes = 0;
      calls[i].preSubPad = 0;
      calls[i].ownMaxPop = MAX_STACK_POP;
      calls[i].hasBodyCdeclCleanup = false;
      calls[i].postSpDead = false;
    }

    // Backward liveness:
    //  canReachRet[u]: some path from u reaches a `ret` or `tail`.
    //  regCleanAfter[u]: bitmask of GP regs NOT written on any path strictly after u to ret/tail.
    //  espUsedAfter[u]: ESP is read or adjusted (other than overwritten by EBP/leave) before ret/tail.
    std::vector<uint8_t> canReachRet(n, 0);
    std::vector<uint8_t> regCleanAfter(n, 0xff);
    for (int4 iter = 0; iter < 16; ++iter) {
      bool changed = false;
      for (int4 ri = (int4)rpo.size() - 1; ri >= 0; --ri) {
        int4 u = rpo[ri];
        const Insn &in = insns[u];
        uint8_t reach = (in.isRet || in.isTail) ? 1 : 0;
        uint8_t clean = 0xff;
        if (!in.isRet && !in.isTail) {
          bool any = false;
          for (int4 v : in.succs) {
            if (!canReachRet[v]) continue;
            reach = 1;
            any = true;
            // Register is clean after u only if v does not write it and it stays clean after v.
            uint8_t vClean = (uint8_t)(regCleanAfter[v] & ~insns[v].writesReg);
            // Calls clobber caller-saved regs EAX(0), ECX(1), EDX(2).
            if (insns[v].isCall || insns[v].isCallInd) vClean &= (uint8_t)~0x07u;
            clean &= vClean;
          }
          if (!any) clean = 0;
        }
        if (reach != canReachRet[u] || clean != regCleanAfter[u]) {
          canReachRet[u] = reach;
          regCleanAfter[u] = clean;
          changed = true;
        }
      }
      if (!changed) break;
    }

    // Assign preliminary unique variable IDs to unknown non-tail calls (merged later if `mergeKeys`).
    int4 numOrigVars = 0;
    for (CallSite &cs : calls) {
      if (rpoPos[cs.insnIdx] < 0) continue;
      if (!cs.q.isKnown && !cs.q.isStackHelper && !cs.q.isNoReturn && !insns[cs.insnIdx].isTail) {
        cs.varId = numOrigVars++;
      }
    }
    if (numOrigVars > MAX_UNKNOWN_VARS) return false;

    // Abstract state propagated along the CFG in RPO.
    struct State {
      StackExpr sp[8];
      ValTag val[8];
      uint8_t savedMask = 0; // subset of {3:EBX, 5:EBP, 6:ESI, 7:EDI} currently saved on stack
      bool sehActive = false;
      int64_t directPushes = 0;
      int64_t preSubPad = 0;
      int64_t pendingPush = 0;   // uncleaned pushes before previous straight-line open call
      bool eaxLiveFromCall = false; // EAX holds previous call's return value (not yet overwritten)
      bool eaxUsedSinceCall = false;// previous call's EAX was read (e.g. nested arg evaluation)
      int4 lastCallIdx = -1;     // most recent call in straight-line run without intervening push/call
      bool hadOpenBefore = false;// an earlier unsolved call had uncleaned pushes since last clean point
      ValTag lastPushVal;
    };

    int4 nextBase = 1;
    std::vector<State> inState(n);
    std::vector<bool> hasIn(n, false);
    std::vector<int4> joinBase(n, -1); // fresh base assigned if predecessors disagree on ESP base

    // Saved callee-saved register slots (from entry while holding INIT_REG).
    StackExpr savedSlot[8];
    bool savedRecorded[8] = {};
    bool savedRestored[8] = {}; // proven restored before a ret/tail
    StackExpr sehSlot;
    bool sehRecorded = false;
    bool hasFramePtrReset = false;

    // Collect equations & inequalities in original per-call variable space (0..numOrigVars-1).
    std::vector<LinRow> eqs;
    std::vector<LinRow> ineqs; // sum c[i]*x[i] <= rhs
    std::vector<std::tuple<int4, int4, StackExpr>> restoreChecks; // (reg, insnIdx, readAddr)
    std::vector<std::pair<int4, int64_t>> ebpLocalAccesses;       // (insnIdx, slot in base 0)
    std::vector<std::pair<int4, StackExpr>> spAfterCall;          // (callIdx, sp after call)
    std::vector<std::pair<int4, StackExpr>> spAfterBodyAdd;       // (insnIdx, sp after non-epilogue add esp)
    std::vector<int4> callSavedMask(calls.size(), 0);
    std::vector<bool> callSehActive(calls.size(), false);
    std::vector<int64_t> callLeaFloor(calls.size(), 0);           // lowest local slot whose addr was taken via lea before call

    auto emitEq = [&](const StackExpr &a, const StackExpr &b) {
      if (!a.valid() || !b.valid() || a.base != b.base) return;
      LinRow r;
      r.c.assign(numOrigVars, 0);
      r.rhs = b.off - a.off;
      for (const auto &t : a.terms) r.c[t.first] += t.second;
      for (const auto &t : b.terms) r.c[t.first] -= t.second;
      bool any = false;
      for (int64_t v : r.c)
        if (v != 0) any = true;
      if (any || r.rhs != 0) eqs.push_back(std::move(r));
    };

    auto emitLeq = [&](const StackExpr &a, int4 base, int64_t limit) {
      if (!a.valid() || a.base != base) return;
      LinRow r;
      r.c.assign(numOrigVars, 0);
      r.rhs = limit - a.off;
      for (const auto &t : a.terms) r.c[t.first] += t.second;
      bool any = false;
      for (int64_t v : r.c)
        if (v != 0) any = true;
      if (any || r.rhs < 0) ineqs.push_back(std::move(r));
    };

    // Initialize entry state.
    int4 entryIdx = rpo[0];
    State init;
    init.sp[4].base = 0;
    init.sp[4].off = 0;
    for (int4 r = 0; r < 8; ++r) {
      init.val[r].kind = ValTag::INIT_REG;
      init.val[r].reg = r;
    }
    inState[entryIdx] = init;
    hasIn[entryIdx] = true;

    // Pre-check which instructions are purely epilogue (no calls, pushes, or branches to non-epilogue).
    std::vector<uint8_t> isEpilogue(n, 0);
    for (int4 iter = 0; iter < 16; ++iter) {
      bool changed = false;
      for (int4 ri = (int4)rpo.size() - 1; ri >= 0; --ri) {
        int4 u = rpo[ri];
        const Insn &in = insns[u];
        uint8_t ep = 0;
        if (in.isRet || in.isTail) {
          ep = 1;
        } else if (!in.isCall && !in.isCallInd && !in.succs.empty()) {
          bool allEp = true;
          bool hasPushOrSub = false;
          for (const RawOp &o : in.ops) {
            if (o.opc == CPUI_INT_SUB && o.hasOut && exactReg(o.out) == 4) hasPushOrSub = true;
            if (o.opc == CPUI_INT_ADD && o.hasOut && exactReg(o.out) == 4 && o.n >= 2 && o.in[1].space->getType() == IPTR_CONSTANT &&
                sext32(o.in[1].offset) < 0)
              hasPushOrSub = true;
          }
          if (!hasPushOrSub) {
            for (int4 v : in.succs)
              if (!isEpilogue[v]) allEp = false;
            if (allEp) ep = 1;
          }
        }
        if (ep != isEpilogue[u]) {
          isEpilogue[u] = ep;
          changed = true;
        }
      }
      if (!changed) break;
    }

    // Track lea-taken local slots in straight-line code before a call.
    std::vector<int64_t> curLeaFloor(n, 0);
    bool sawNonPrologueOp = false;

    for (int4 ri = 0; ri < (int4)rpo.size(); ++ri) {
      int4 u = rpo[ri];
      if (!hasIn[u]) continue;
      State st = inState[u];
      const Insn &in = insns[u];
      int64_t leaFloor = curLeaFloor[u];

      // Per-instruction unique temporary maps.
      std::vector<std::pair<uintb, StackExpr>> uSp;
      std::vector<std::pair<uintb, ValTag>> uVal;
      auto rdSp = [&](const VarnodeData &v) -> StackExpr {
        if (v.space->getType() == IPTR_INTERNAL) {
          for (auto it = uSp.rbegin(); it != uSp.rend(); ++it)
            if (it->first == v.offset) return it->second;
          return {};
        }
        int4 r = exactReg(v);
        return r >= 0 ? st.sp[r] : StackExpr{};
      };
      auto wrSp = [&](const VarnodeData &v, const StackExpr &e) {
        if (v.space->getType() == IPTR_INTERNAL) {
          uSp.push_back({v.offset, e});
          return;
        }
        uint8_t m = overlapRegs(v);
        int4 r = exactReg(v);
        for (int4 k = 0; k < 8; ++k)
          if (m & (1u << k)) st.sp[k] = (k == r) ? e : StackExpr{};
      };
      auto rdVal = [&](const VarnodeData &v) -> ValTag {
        if (v.space->getType() == IPTR_CONSTANT) {
          ValTag t;
          t.kind = ValTag::CONST;
          t.a = (int64_t)v.offset;
          return t;
        }
        if (v.space->getType() == IPTR_INTERNAL) {
          for (auto it = uVal.rbegin(); it != uVal.rend(); ++it)
            if (it->first == v.offset) return it->second;
          return {};
        }
        if (isFsReg(v)) {
          ValTag t;
          t.kind = ValTag::FS0;
          return t;
        }
        int4 r = exactReg(v);
        return r >= 0 ? st.val[r] : ValTag{};
      };
      auto wrVal = [&](const VarnodeData &v, const ValTag &t) {
        if (v.space->getType() == IPTR_INTERNAL) {
          uVal.push_back({v.offset, t});
          return;
        }
        uint8_t m = overlapRegs(v);
        int4 r = exactReg(v);
        for (int4 k = 0; k < 8; ++k)
          if (m & (1u << k)) st.val[k] = (k == r) ? t : ValTag{};
      };

      StackExpr espBefore = st.sp[4];
      bool espResetFromOther = false;
      bool insnIsPush = false;
      bool insnIsSubEsp = false;
      bool insnIsAddEsp = false;
      int64_t insnEspDelta = 0;
      ValTag pushedVal;
      StackExpr pushAddr;
      int4 insnLoadReg = -1;
      StackExpr insnLoadAddr;
      bool insnReadsStackViaEbp = false;
      int64_t ebpAccessSlot = 0;

      // Track whether previous call's return value (EAX) is read before being overwritten.
      if (!in.isCall && !in.isCallInd && st.eaxLiveFromCall) {
        bool readsEax = false;
        for (const RawOp &o : in.ops) {
          for (int4 k = 0; k < o.n; ++k) {
            if (overlapRegs(o.in[k]) & 1u) {
              // Ignore `xor eax, eax` / `sub eax, eax` self-zeroing idioms.
              bool selfZero = (o.opc == CPUI_INT_XOR || o.opc == CPUI_INT_SUB) && o.n >= 2 && o.in[0].space == o.in[1].space &&
                              o.in[0].offset == o.in[1].offset && o.in[0].size == o.in[1].size;
              if (!selfZero) readsEax = true;
            }
          }
          if (readsEax) break;
          if (o.hasOut && (overlapRegs(o.out) & 1u)) {
            st.eaxLiveFromCall = false;
            break;
          }
        }
        if (readsEax) st.eaxUsedSinceCall = true;
        if (in.writesReg & 1u) st.eaxLiveFromCall = false;
      }

      // Check for `call $+5` (push eip, fallthrough).
      if (in.isCallNext) {
        if (st.sp[4].valid()) st.sp[4].off -= 4;
        st.directPushes += 4;
      } else {
        for (const RawOp &o : in.ops) {
          if (o.opc == CPUI_STORE && o.n >= 3) {
            StackExpr addr = rdSp(o.in[1]);
            ValTag val = rdVal(o.in[2]);
            ValTag dstTag = rdVal(o.in[1]);
            // `mov fs:[0], esp` establishes SEH frame.
            if (dstTag.kind == ValTag::FS0 && dstTag.a == 0 && addr.valid() == false) {
              StackExpr storedSp = rdSp(o.in[2]);
              if (storedSp.valid()) {
                if (!sehRecorded && storedSp.isConst()) {
                  sehSlot = storedSp;
                  sehRecorded = true;
                }
                st.sehActive = true;
                st.directPushes = 0;
                st.preSubPad = 0;
              } else {
                st.sehActive = false; // unlinking SEH (`mov fs:[0], ecx`)
              }
            } else if (addr.valid()) {
              // Storing initial callee-saved register onto stack.
              if (val.kind == ValTag::INIT_REG && (val.reg == 3 || val.reg == 5 || val.reg == 6 || val.reg == 7)) {
                if (!savedRecorded[val.reg] && addr.isConst()) {
                  savedSlot[val.reg] = addr;
                  savedRecorded[val.reg] = true;
                }
                if (savedRecorded[val.reg] && addr.base == savedSlot[val.reg].base && addr.isConst() && addr.off == savedSlot[val.reg].off) {
                  st.savedMask |= (uint8_t)(1u << val.reg);
                }
              }
              if (val.kind == ValTag::FS0 && addr.isConst()) {
                // `push fs:[0]`: part of SEH record (`push -1; push handler; push fs:[0]`).
                if (!sehRecorded) {
                  sehSlot = addr;
                  sehRecorded = true;
                }
                st.sehActive = true;
                st.directPushes = 0;
              }
              // Check if store is via EBP (local variable `[ebp - k]`).
              if (exactReg(o.in[1]) != 4 && addr.base == 0 && addr.isConst() && addr.off < 0) {
                insnReadsStackViaEbp = true;
                ebpAccessSlot = addr.off;
              }
              pushedVal = val;
              pushAddr = addr;
            }
            continue;
          }
          if (o.opc == CPUI_CALL || o.opc == CPUI_CALLIND) continue;
          if (!o.hasOut) continue;

          StackExpr outSp;
          ValTag outVal;
          if (o.opc == CPUI_COPY && o.n >= 1) {
            outSp = rdSp(o.in[0]);
            outVal = rdVal(o.in[0]);
            if (exactReg(o.out) == 4 && exactReg(o.in[0]) != 4) espResetFromOther = true;
          } else if ((o.opc == CPUI_INT_SEXT || o.opc == CPUI_INT_ZEXT) && o.n >= 1) {
            ValTag va = rdVal(o.in[0]);
            if (va.kind == ValTag::CONST) {
              outVal.kind = ValTag::CONST;
              outVal.a = (o.opc == CPUI_INT_SEXT) ? (int64_t)sign_extend((uintb)va.a, o.in[0].size, o.out.size) : (va.a & calc_mask(o.in[0].size));
            }
          } else if ((o.opc == CPUI_INT_ADD || o.opc == CPUI_INT_SUB) && o.n >= 2) {
            StackExpr a = rdSp(o.in[0]), b = rdSp(o.in[1]);
            ValTag va = rdVal(o.in[0]), vb = rdVal(o.in[1]);
            bool aConst = va.kind == ValTag::CONST;
            bool bConst = vb.kind == ValTag::CONST;
            if (o.opc == CPUI_INT_ADD && aConst && b.valid()) {
              std::swap(a, b);
              std::swap(va, vb);
              std::swap(aConst, bConst);
            }
            if (a.valid() && bConst) {
              int64_t d = sext32((uintb)vb.a);
              outSp = a;
              outSp.off += (o.opc == CPUI_INT_ADD ? d : -d);
              if (exactReg(o.out) == 4 && exactReg(o.in[0]) != 4) espResetFromOther = true;
            } else if (va.kind == ValTag::FS0 && bConst) {
              outVal = va;
              outVal.a += (o.opc == CPUI_INT_ADD ? sext32((uintb)vb.a) : -sext32((uintb)vb.a));
            } else if ((va.kind == ValTag::INIT_REG || va.kind == ValTag::PARAM || va.kind == ValTag::DEREF) && bConst) {
              int64_t d = sext32((uintb)vb.a);
              outVal = va;
              outVal.b += (o.opc == CPUI_INT_ADD ? d : -d);
            } else if (aConst && bConst) {
              int64_t d = sext32((uintb)vb.a);
              outVal.kind = ValTag::CONST;
              outVal.a = (uint32_t)(va.a + (o.opc == CPUI_INT_ADD ? d : -d));
            } else if (o.opc == CPUI_INT_SUB && o.in[0].space == o.in[1].space && o.in[0].offset == o.in[1].offset &&
                       o.in[0].size == o.in[1].size) {
              outVal.kind = ValTag::CONST;
              outVal.a = 0;
            }
          } else if (o.opc == CPUI_INT_XOR && o.n >= 2 && o.in[0].space == o.in[1].space && o.in[0].offset == o.in[1].offset &&
                     o.in[0].size == o.in[1].size) {
            outVal.kind = ValTag::CONST;
            outVal.a = 0;
          } else if (o.opc == CPUI_LOAD && o.n >= 2) {
            StackExpr addr = rdSp(o.in[1]);
            ValTag ptr = rdVal(o.in[1]);
            if (ptr.kind == ValTag::FS0 && ptr.a == 0) {
              outVal.kind = ValTag::FS0;
              outVal.a = 0;
            } else if (addr.valid()) {
              if (addr.base == 0 && addr.isConst() && addr.off >= 4) {
                outVal.kind = ValTag::PARAM;
                outVal.a = addr.off;
              } else if (addr.base == 0 && addr.isConst() && addr.off < 0 && exactReg(o.in[1]) != 4) {
                insnReadsStackViaEbp = true;
                ebpAccessSlot = addr.off;
              }
              insnLoadAddr = addr;
              int4 r = exactReg(o.out);
              if (r >= 0) insnLoadReg = r;
            } else if (ptr.kind == ValTag::INIT_REG || ptr.kind == ValTag::PARAM) {
              outVal.kind = ValTag::DEREF;
              outVal.subKind = (int4)ptr.kind;
              outVal.subA = (ptr.kind == ValTag::INIT_REG ? ptr.reg : ptr.a);
              outVal.a = ptr.b; // offset on first deref
              outVal.b = 0;
            } else if (ptr.kind == ValTag::DEREF) {
              outVal.kind = ValTag::DEREF2;
              outVal.subKind = ptr.subKind;
              outVal.subA = ptr.subA;
              outVal.a = ptr.a;
              outVal.b = ptr.b;
            } else if (ptr.kind == ValTag::CONST) {
              outVal.kind = ValTag::DEREF;
              outVal.subKind = (int4)ValTag::CONST;
              outVal.subA = ptr.a;
              outVal.a = 0;
              outVal.b = 0;
            }
          }
          // Record `lea reg, [esp + k]` taking address of a local stack slot.
          if (o.opc != CPUI_LOAD && outSp.valid() && outSp.base == 0 && outSp.isConst() && outSp.off < 0 && exactReg(o.out) >= 0 &&
              exactReg(o.out) != 4 && exactReg(o.out) != 5) {
            if (outSp.off < leaFloor) leaFloor = outSp.off;
          }
          // If ESP was overwritten by something non-linear (e.g. `and esp, -16`, `sub esp, eax`, `pop esp`):
          if (exactReg(o.out) == 4 && !outSp.valid()) {
            outSp.base = nextBase++;
            outSp.off = 0;
          }
          wrSp(o.out, outSp);
          wrVal(o.out, outVal);
          if (o.opc == CPUI_COPY && o.hasOut && insnLoadAddr.valid()) {
            int4 r = exactReg(o.out);
            if (r >= 0) insnLoadReg = r;
          }
        }
      }

      if (insnReadsStackViaEbp) ebpLocalAccesses.push_back({u, ebpAccessSlot});

      // Classify ESP movement of this non-call, non-ret instruction.
      if (!in.isCall && !in.isCallInd && !in.isCallNext && !in.isRet && !in.isTail) {
        if (espResetFromOther) {
          hasFramePtrReset = true;
          st.directPushes = 0;
          st.preSubPad = 0;
          st.pendingPush = 0;
          st.eaxLiveFromCall = false;
          st.eaxUsedSinceCall = false;
          st.lastCallIdx = -1;
          st.hadOpenBefore = false;
          // `leave` also pops EBP from `[ebp]`.
          if (insnLoadAddr.valid() && (in.writesReg & (1u << 5)) && canReachRet[u] && (regCleanAfter[u] & (1u << 5))) {
            savedRestored[5] = true;
            st.savedMask &= (uint8_t)~(1u << 5);
            restoreChecks.push_back({5, u, insnLoadAddr});
          }
        } else if (espBefore.valid() && st.sp[4].valid() && espBefore.base == st.sp[4].base && espBefore.terms == st.sp[4].terms) {
          insnEspDelta = st.sp[4].off - espBefore.off;
          if (insnEspDelta < 0) {
            if (pushAddr.valid()) insnIsPush = true;
            else insnIsSubEsp = true;
          } else if (insnEspDelta > 0) {
            insnIsAddEsp = true;
          }
        } else if (st.sp[4].valid() && (!espBefore.valid() || st.sp[4].base != espBefore.base)) {
          // Fresh base (e.g. `and esp, -16`, `alloca`).
          st.directPushes = 0;
          st.preSubPad = 0;
          st.pendingPush = 0;
          st.eaxLiveFromCall = false;
          st.eaxUsedSinceCall = false;
          st.lastCallIdx = -1;
          st.hadOpenBefore = false;
        }
      }

      // Handle callee-saved register restore (`pop r` or epilogue `mov r, [esp+k]`).
      auto checkRestore = [&](int4 r, const StackExpr &addr) {
        if (r != 3 && r != 5 && r != 6 && r != 7) return;
        if (!canReachRet[u] || !(regCleanAfter[u] & (1u << r))) return;
        if (!savedRecorded[r]) return;
        savedRestored[r] = true;
        st.savedMask &= (uint8_t)~(1u << r);
        restoreChecks.push_back({r, u, addr});
      };
      if (in.popReg >= 0 && espBefore.valid()) {
        checkRestore(in.popReg, espBefore);
      } else if (insnLoadReg >= 0 && insnLoadAddr.valid() && !espResetFromOther && isEpilogue[u] && insnLoadAddr.off < 0) {
        checkRestore(insnLoadReg, insnLoadAddr);
      }

      // Update push/sub/add tracking for non-call instructions.
      if (insnIsPush) {
        bool isPrologSave = (pushedVal.kind == ValTag::INIT_REG && (pushedVal.reg == 3 || pushedVal.reg == 5 || pushedVal.reg == 6 || pushedVal.reg == 7) &&
                             savedRecorded[pushedVal.reg] && pushAddr.base == savedSlot[pushedVal.reg].base && pushAddr.isConst() &&
                             pushAddr.off == savedSlot[pushedVal.reg].off);
        bool isSehPush = (pushedVal.kind == ValTag::FS0) ||
                         (sehRecorded && pushAddr.base == sehSlot.base && pushAddr.isConst() && pushAddr.off >= sehSlot.off &&
                          pushAddr.off <= sehSlot.off + 8);
        if (!isPrologSave && !isSehPush) {
          st.directPushes += -insnEspDelta;
          st.lastPushVal = pushedVal;
          st.lastCallIdx = -1;
          sawNonPrologueOp = true;
        }
      } else if (insnIsSubEsp) {
        // A body `sub esp, k` (<= 32 bytes) either pads alignment (<=12 before pushes) or allocates
        // stack-argument slots (e.g. `push eax; sub esp, 0xc; call fn` or `sub esp, 0x10; call fn`).
        if (sawNonPrologueOp && -insnEspDelta <= 32) {
          if (-insnEspDelta <= 12 && st.directPushes == 0) st.preSubPad += -insnEspDelta;
          else st.directPushes += -insnEspDelta;
        } else {
          // Prologue local frame allocation resets direct push count.
          st.directPushes = 0;
          st.preSubPad = 0;
          st.pendingPush = 0;
          st.lastCallIdx = -1;
        }
      } else if (insnIsAddEsp) {
        bool isCalleePop = (in.popReg == 3 || in.popReg == 5 || in.popReg == 6 || in.popReg == 7) && savedRecorded[in.popReg];
        // A plain `add esp, N` (not `pop`) in the body right after a call is `__cdecl` cleanup.
        // Only treat `pop ecx`/`pop edx` as a 4-byte `__cdecl` cleanup if the call had exactly 1 push,
        // the register was not saved at entry, and the next instruction is not a tail jump (`__tailMerge`).
        bool isDeadCallerPop = (in.popReg == 1 || in.popReg == 2) && !savedRecorded[in.popReg] && st.lastCallIdx >= 0 &&
                               calls[st.lastCallIdx].directPushes == 4 && !in.succs.empty() && !insns[in.succs[0]].isTail &&
                               (insns[in.succs[0]].isRet || (insns[in.succs[0]].writesReg & (1u << in.popReg)));
        bool bodyAdjust = (!isEpilogue[u] || hasFramePtrReset) && !isCalleePop && (in.popReg < 0 || isDeadCallerPop);
        if (bodyAdjust && st.lastCallIdx >= 0) {
          CallSite &prev = calls[st.lastCallIdx];
          bool onlyAlignPad = (prev.preSubPad > 0 && insnEspDelta == prev.preSubPad && prev.directPushes > 0);
          if (!onlyAlignPad && !st.hadOpenBefore && insnEspDelta >= 4 && (insnEspDelta <= prev.directPushes + prev.preSubPad)) {
            prev.hasBodyCdeclCleanup = true;
          }
          spAfterBodyAdd.push_back({u, st.sp[4]});
        } else if (bodyAdjust && in.popReg < 0) {
          spAfterBodyAdd.push_back({u, st.sp[4]});
        }
        st.directPushes = std::max<int64_t>(0, st.directPushes - insnEspDelta);
        st.preSubPad = 0;
        st.pendingPush = std::max<int64_t>(0, st.pendingPush - insnEspDelta);
        st.lastCallIdx = -1;
        if (st.directPushes == 0) st.hadOpenBefore = false;
      }

      // Handle call instructions. Undo the return-address `-4` that SLEIGH emitted for CALL/CALLIND
      // so `spBefore` is ESP right before the call and the net change across the call is `+x_i` (`knownPop - 4`).
      if (callAt[u] >= 0) {
        int4 ci = callAt[u];
        CallSite &cs = calls[ci];
        st.sp[4] = espBefore;
        cs.spBefore = espBefore;
        cs.directPushes = st.directPushes;
        cs.preSubPad = st.preSubPad;
        cs.ownMaxPop = st.directPushes + st.preSubPad + (st.eaxUsedSinceCall ? st.pendingPush : 0);
        callSavedMask[ci] = st.savedMask;
        callSehActive[ci] = st.sehActive;
        callLeaFloor[ci] = leaFloor;
        sawNonPrologueOp = true;

        // Build target equivalence key + IUnknown hint.
        if (in.isCall) {
          cs.key = {TargetKey::DIRECT, {}, (int64_t)in.directTarget};
        } else if (cs.q.resolvedTarget != 0) {
          cs.key = {TargetKey::IMPORT, {}, (int64_t)cs.q.resolvedTarget};
        } else if (in.hasIatSlot) {
          cs.key = {TargetKey::GLOBAL, {}, (int64_t)in.iatSlot};
        } else {
          // Inspect CALLIND target value tag.
          for (const RawOp &o : in.ops) {
            if (o.opc != CPUI_CALLIND || o.n < 1) continue;
            ValTag tgt = rdVal(o.in[0]);
            if (tgt.kind == ValTag::DEREF2 && (tgt.subKind == (int4)ValTag::INIT_REG || tgt.subKind == (int4)ValTag::PARAM) && tgt.a == 0) {
              ValTag obj;
              obj.kind = (ValTag::Kind)tgt.subKind;
              if (obj.kind == ValTag::INIT_REG) obj.reg = (int4)tgt.subA;
              else obj.a = tgt.subA;
              cs.key = {TargetKey::VTABLE, obj, tgt.b};
              cs.vtableObj = obj;
              cs.vtableSlot = tgt.b;
              if (st.directPushes >= 4 && st.lastPushVal == obj) {
                cs.objPushedFirst = true;
                if (tgt.b == 0) cs.iunknownBytes = 12;
                else if (tgt.b == 4 || tgt.b == 8) cs.iunknownBytes = 4;
              }
            } else if (tgt.kind == ValTag::DEREF && (tgt.subKind == (int4)ValTag::INIT_REG || tgt.subKind == (int4)ValTag::PARAM)) {
              ValTag obj;
              obj.kind = (ValTag::Kind)tgt.subKind;
              if (obj.kind == ValTag::INIT_REG) obj.reg = (int4)tgt.subA;
              else obj.a = tgt.subA;
              cs.key = {TargetKey::TABLE, obj, tgt.a};
            } else if (tgt.kind == ValTag::DEREF && tgt.subKind == (int4)ValTag::CONST) {
              cs.key = {TargetKey::GLOBAL, {}, tgt.subA};
            }
          }
        }

        // Update ESP across call.
        if (cs.q.fixup >= 0) {
          // CFG target validation (`call [__guard_check_icall_fptr]`): pops 0 args, preserves pushes & registers.
        } else if (cs.q.isStackHelper) {
          st.sp[4].base = nextBase++;
          st.sp[4].off = 0;
          st.sp[4].terms.clear();
          st.directPushes = 0;
          st.preSubPad = 0;
          st.pendingPush = 0;
          st.eaxLiveFromCall = false;
          st.eaxUsedSinceCall = false;
          st.lastCallIdx = -1;
          st.hadOpenBefore = false;
        } else if (cs.q.isKnown) {
          int64_t popArgs = std::max<int64_t>(0, (int64_t)cs.q.knownPop - 4);
          if (st.sp[4].valid()) st.sp[4].off += popArgs;
          int64_t rem = popArgs;
          int64_t takeD = std::min(st.directPushes, rem);
          st.directPushes -= takeD;
          rem -= takeD;
          st.pendingPush = std::max<int64_t>(0, st.pendingPush - rem);
          st.preSubPad = 0;
          st.eaxLiveFromCall = true;
          st.eaxUsedSinceCall = false;
          st.lastCallIdx = -1;
        } else if (cs.varId >= 0) {
          if (st.sp[4].valid()) st.sp[4].addTerm(cs.varId, 1);
          spAfterCall.push_back({ci, st.sp[4]});
          st.hadOpenBefore = (st.hadOpenBefore || (st.lastCallIdx >= 0));
          st.pendingPush = (st.eaxUsedSinceCall ? st.pendingPush : 0) + st.directPushes + st.preSubPad;
          st.eaxLiveFromCall = true;
          st.eaxUsedSinceCall = false;
          st.lastCallIdx = ci;
          st.directPushes = 0;
          st.preSubPad = 0;
        }
        // Clobber caller-saved registers EAX(0), ECX(1), EDX(2), except across CFG target checks.
        if (cs.q.fixup < 0) {
          for (int4 r = 0; r < 3; ++r) {
            st.sp[r] = {};
            st.val[r] = {};
          }
          leaFloor = 0;
        }
      }

      // Return or tail-call equation: ESP right BEFORE `ret`/`ret N`/`jmp tail` must be 0 in base 0.
      if (in.isRet || in.isTail) {
        if (espBefore.valid() && espBefore.base == 0) {
          StackExpr zero;
          zero.base = 0;
          zero.off = 0;
          emitEq(espBefore, zero);
        }
      }

      // Propagate to CFG successors. A conditional branch ends any straight-line nested-call group.
      if (in.succs.size() >= 2) {
        st.pendingPush = 0;
        st.eaxLiveFromCall = false;
        st.eaxUsedSinceCall = false;
      }
      for (int4 v : in.succs) {
        if (!hasIn[v]) {
          inState[v] = st;
          hasIn[v] = true;
          curLeaFloor[v] = leaFloor;
        } else {
          if (st.sp[4].valid() && inState[v].sp[4].valid() && st.sp[4].base == inState[v].sp[4].base) {
            emitEq(st.sp[4], inState[v].sp[4]);
          }
          if (st.directPushes != inState[v].directPushes) {
            inState[v].pendingPush = 0;
          }
        }
      }
    }

    // Emit callee-saved register restore equations (only for confirmed saves).
    for (const auto &rc : restoreChecks) {
      int4 r = std::get<0>(rc);
      if (savedRecorded[r] && savedRestored[r]) emitEq(std::get<2>(rc), savedSlot[r]);
    }

    // Compute minLiveLocalAfter[u] for `[ebp - k]` accesses so frame floor never crosses live locals.
    std::vector<int64_t> minLocalAfter(n, 0);
    for (const auto &acc : ebpLocalAccesses) {
      if (acc.second < minLocalAfter[acc.first]) minLocalAfter[acc.first] = acc.second;
    }
    for (int4 iter = 0; iter < 16; ++iter) {
      bool changed = false;
      for (int4 ri = (int4)rpo.size() - 1; ri >= 0; --ri) {
        int4 u = rpo[ri];
        if (insns[u].isRet || insns[u].isTail) continue;
        int64_t m = minLocalAfter[u];
        for (int4 v : insns[u].succs) {
          if (minLocalAfter[v] < m) m = minLocalAfter[v];
        }
        if (m < minLocalAfter[u]) {
          minLocalAfter[u] = m;
          changed = true;
        }
      }
      if (!changed) break;
    }

    // Emit frame-floor inequalities after every unknown call and body `add esp`.
    auto floorFor = [&](int4 base, int4 savedMask, bool sehAct, int64_t locFloor, int64_t leaFl) -> std::pair<bool, int64_t> {
      bool has = false;
      int64_t fl = 0;
      if (base == 0) {
        has = true;
        fl = 0;
        if (locFloor < fl) fl = locFloor;
        if (leaFl < fl) fl = leaFl;
      }
      for (int4 r : {3, 5, 6, 7}) {
        if ((savedMask & (1 << r)) && savedRecorded[r] && savedRestored[r] && savedSlot[r].base == base && savedSlot[r].isConst()) {
          if (!has || savedSlot[r].off < fl) {
            fl = savedSlot[r].off;
            has = true;
          }
        }
      }
      if (sehAct && sehRecorded && sehSlot.base == base && sehSlot.isConst()) {
        if (!has || sehSlot.off < fl) {
          fl = sehSlot.off;
          has = true;
        }
      }
      return {has, fl};
    };

    for (const auto &pr : spAfterCall) {
      int4 ci = pr.first;
      int4 u = calls[ci].insnIdx;
      int64_t succLoc = 0;
      for (int4 v : insns[u].succs)
        if (minLocalAfter[v] < succLoc) succLoc = minLocalAfter[v];
      auto fl = floorFor(pr.second.base, callSavedMask[ci], callSehActive[ci], succLoc, callLeaFloor[ci]);
      if (fl.first) emitLeq(pr.second, pr.second.base, fl.second);
    }
    for (const auto &pr : spAfterBodyAdd) {
      int4 u = pr.first;
      auto fl = floorFor(pr.second.base, inState[u].savedMask, inState[u].sehActive, minLocalAfter[u], 0);
      if (fl.first) emitLeq(pr.second, pr.second.base, fl.second);
    }

    // Group variables by target key if `mergeKeys` is enabled.
    std::vector<int4> origToVar(numOrigVars, -1);
    int4 numVars = 0;
    std::map<TargetKey, int4> keyToVar;
    for (CallSite &cs : calls) {
      if (cs.varId < 0) continue;
      int4 v = -1;
      if (mergeKeys && cs.key.valid()) {
        auto it = keyToVar.find(cs.key);
        if (it != keyToVar.end()) v = it->second;
        else {
          v = numVars++;
          keyToVar[cs.key] = v;
        }
      } else {
        v = numVars++;
      }
      origToVar[cs.varId] = v;
      cs.varId = v;
    }

    if (numVars == 0) {
      ambiguous = false;
      return true;
    }

    // Remap equations and inequalities to merged variable indices.
    auto remapRows = [&](const std::vector<LinRow> &src) {
      std::vector<LinRow> dst;
      for (const LinRow &r : src) {
        LinRow nr;
        nr.c.assign(numVars, 0);
        nr.rhs = r.rhs;
        for (int4 i = 0; i < numOrigVars; ++i)
          if (r.c[i] != 0) nr.c[origToVar[i]] += r.c[i];
        bool any = false;
        for (int64_t x : nr.c)
          if (x != 0) any = true;
        if (any || nr.rhs != 0) dst.push_back(std::move(nr));
      }
      return dst;
    };
    std::vector<LinRow> mEqs = remapRows(eqs);
    std::vector<LinRow> mIneqs = remapRows(ineqs);

    // Add proven body `__cdecl` cleanup equations (`x_v == 0`).
    for (const CallSite &cs : calls) {
      if (cs.varId >= 0 && cs.hasBodyCdeclCleanup) {
        LinRow r;
        r.c.assign(numVars, 0);
        r.c[cs.varId] = 1;
        r.rhs = 0;
        mEqs.push_back(std::move(r));
      }
    }

    std::vector<int64_t> lo(numVars, 0), hi(numVars, MAX_STACK_POP);
    std::vector<int4> val(numVars, -1); // >= 0 when uniquely solved

    // Exact integer RREF + bound propagation fixed point.
    auto propagate = [&]() -> bool {
      for (int4 round = 0; round < numVars + 8; ++round) {
        bool changed = false;
        // Substitute known values into equations & inequalities.
        for (LinRow &r : mEqs) {
          for (int4 j = 0; j < numVars; ++j) {
            if (r.c[j] != 0 && val[j] >= 0) {
              r.rhs -= r.c[j] * val[j];
              r.c[j] = 0;
              changed = true;
            }
          }
        }
        for (LinRow &r : mIneqs) {
          for (int4 j = 0; j < numVars; ++j) {
            if (r.c[j] != 0 && val[j] >= 0) {
              r.rhs -= r.c[j] * val[j];
              r.c[j] = 0;
              changed = true;
            }
          }
        }
        // Gaussian elimination (RREF) on `mEqs` using exact int64 with gcd scaling.
        int4 pivRow = 0;
        for (int4 col = 0; col < numVars && pivRow < (int4)mEqs.size(); ++col) {
          int4 sel = -1;
          for (int4 r = pivRow; r < (int4)mEqs.size(); ++r) {
            if (mEqs[r].c[col] != 0) {
              if (sel < 0 || std::llabs(mEqs[r].c[col]) < std::llabs(mEqs[sel].c[col])) sel = r;
            }
          }
          if (sel < 0) continue;
          if (sel != pivRow) std::swap(mEqs[sel], mEqs[pivRow]);
          if (mEqs[pivRow].c[col] < 0) {
            for (int64_t &x : mEqs[pivRow].c) x = -x;
            mEqs[pivRow].rhs = -mEqs[pivRow].rhs;
          }
          for (int4 r = 0; r < (int4)mEqs.size(); ++r) {
            if (r == pivRow || mEqs[r].c[col] == 0) continue;
            int64_t a = mEqs[pivRow].c[col], b = mEqs[r].c[col];
            int64_t g = igcd(a, b);
            int64_t ma = b / g, mb = a / g;
            if (std::llabs(ma) > (1LL << 24) || std::llabs(mb) > (1LL << 24)) continue;
            int64_t rowG = 0;
            for (int4 k = 0; k < numVars; ++k) {
              mEqs[r].c[k] = mEqs[r].c[k] * mb - mEqs[pivRow].c[k] * ma;
              rowG = igcd(rowG, mEqs[r].c[k]);
            }
            mEqs[r].rhs = mEqs[r].rhs * mb - mEqs[pivRow].rhs * ma;
            rowG = igcd(rowG, mEqs[r].rhs);
            if (rowG > 1) {
              for (int64_t &x : mEqs[r].c) x /= rowG;
              mEqs[r].rhs /= rowG;
            }
            // Numbers that grow without end: do without this equation.
            bool huge = std::llabs(mEqs[r].rhs) > (1LL << 31);
            for (int64_t x : mEqs[r].c) huge = huge || std::llabs(x) > (1LL << 31);
            if (huge) {
              std::fill(mEqs[r].c.begin(), mEqs[r].c.end(), 0);
              mEqs[r].rhs = 0;
            }
          }
          ++pivRow;
        }
        auto empty = [](const LinRow &r) { return r.rhs == 0 && std::all_of(r.c.begin(), r.c.end(), [](int64_t x) { return x == 0; }); };
        mEqs.erase(std::remove_if(mEqs.begin(), mEqs.end(), empty), mEqs.end());
        // Check consistency and extract single-variable & same-sign bounds from equations.
        for (const LinRow &r : mEqs) {
          int4 nz = 0, lastJ = -1;
          bool allPos = true, allNeg = true;
          for (int4 j = 0; j < numVars; ++j) {
            if (r.c[j] == 0) continue;
            ++nz;
            lastJ = j;
            if (r.c[j] < 0) allPos = false;
            if (r.c[j] > 0) allNeg = false;
          }
          if (nz == 0) {
            if (r.rhs != 0) return false;
            continue;
          }
          if (nz == 1) {
            int64_t c = r.c[lastJ];
            if (r.rhs % c != 0) return false;
            int64_t v = r.rhs / c;
            if (v < lo[lastJ] || v > hi[lastJ] || (v & 3) != 0) return false;
            lo[lastJ] = hi[lastJ] = v;
            if (val[lastJ] < 0) {
              val[lastJ] = (int4)v;
              changed = true;
            }
            continue;
          }
          if (allPos || allNeg) {
            int64_t sgn = allPos ? 1 : -1;
            int64_t rhs = r.rhs * sgn;
            int64_t minSum = 0, maxSum = 0;
            for (int4 j = 0; j < numVars; ++j) {
              int64_t c = r.c[j] * sgn;
              if (c == 0) continue;
              minSum += c * lo[j];
              maxSum += c * hi[j];
            }
            if (rhs < minSum || rhs > maxSum) return false;
            for (int4 j = 0; j < numVars; ++j) {
              int64_t c = r.c[j] * sgn;
              if (c == 0) continue;
              int64_t newHi = (rhs - (minSum - c * lo[j])) / c;
              int64_t newLo = (rhs - (maxSum - c * hi[j]) + c - 1) / c;
              newHi = (newHi / 4) * 4;
              newLo = ((newLo + 3) / 4) * 4;
              if (newHi < hi[j]) {
                hi[j] = newHi;
                changed = true;
              }
              if (newLo > lo[j]) {
                lo[j] = newLo;
                changed = true;
              }
              if (lo[j] > hi[j]) return false;
            }
          }
        }
        // Tighten upper bounds from inequalities `sum c[j]*x[j] <= rhs`.
        for (const LinRow &r : mIneqs) {
          bool allPos = true;
          int64_t minSum = 0;
          for (int4 j = 0; j < numVars; ++j) {
            if (r.c[j] < 0) {
              allPos = false;
              break;
            }
            if (r.c[j] > 0) minSum += r.c[j] * lo[j];
          }
          if (!allPos) continue;
          if (minSum > r.rhs) return false;
          for (int4 j = 0; j < numVars; ++j) {
            if (r.c[j] <= 0) continue;
            int64_t rem = r.rhs - (minSum - r.c[j] * lo[j]);
            int64_t newHi = (rem / r.c[j] / 4) * 4;
            if (newHi < hi[j]) {
              hi[j] = newHi;
              changed = true;
            }
            if (lo[j] > hi[j]) return false;
          }
        }
        for (int4 j = 0; j < numVars; ++j) {
          if (val[j] < 0 && lo[j] == hi[j]) {
            val[j] = (int4)lo[j];
            changed = true;
          }
        }
        if (!changed) break;
      }
      return true;
    };

    if (!propagate()) return false;

    // Step 5 (part 1): For variables left open inside active equations, tighten upper bounds by
    // pushes that belong to no later call (`ownMaxPop`), on a trial copy so it never contradicts
    // exact stack equations.
    {
      std::vector<bool> inEq(numVars, false);
      for (const LinRow &r : mEqs)
        for (int4 j = 0; j < numVars; ++j)
          if (r.c[j] != 0) inEq[j] = true;
      std::vector<int64_t> varMax(numVars, -1);
      for (const CallSite &cs : calls) {
        if (cs.varId < 0 || val[cs.varId] >= 0 || !inEq[cs.varId]) continue;
        int64_t cap = (cs.ownMaxPop / 4) * 4;
        if (varMax[cs.varId] < 0 || cap > varMax[cs.varId]) varMax[cs.varId] = cap;
      }
      auto savedEqs = mEqs;
      auto savedIneqs = mIneqs;
      auto savedLo = lo, savedHi = hi;
      auto savedVal = val;
      bool tightened = false;
      for (int4 j = 0; j < numVars; ++j) {
        if (varMax[j] >= 0 && varMax[j] < hi[j]) {
          hi[j] = varMax[j];
          tightened = true;
        }
      }
      if (tightened && !propagate()) {
        mEqs = std::move(savedEqs);
        mIneqs = std::move(savedIneqs);
        lo = std::move(savedLo);
        hi = std::move(savedHi);
        val = std::move(savedVal);
      }
    }

    // `IUnknown` tie-breaking (slots 0->12, 4->4, 8->4) ONLY when compatible with all stack constraints
    // and no already-solved call on the same object contradicts `IUnknown`.
    std::set<ValTag> nonComObjs;
    for (const CallSite &cs : calls) {
      if (cs.varId < 0 || cs.vtableObj.kind == ValTag::NONE) continue;
      if (val[cs.varId] >= 0 && (cs.vtableSlot == 0 || cs.vtableSlot == 4 || cs.vtableSlot == 8)) {
        int4 want = (cs.vtableSlot == 0) ? 12 : 4;
        if (val[cs.varId] != want) nonComObjs.insert(cs.vtableObj);
      }
    }
    std::vector<std::pair<int4, int4>> iunkCands;
    for (const CallSite &cs : calls) {
      if (cs.varId < 0 || val[cs.varId] >= 0 || cs.iunknownBytes < 0) continue;
      if (nonComObjs.count(cs.vtableObj) != 0) continue;
      if (cs.iunknownBytes >= lo[cs.varId] && cs.iunknownBytes <= hi[cs.varId]) {
        iunkCands.push_back({cs.varId, cs.iunknownBytes});
      }
    }
    if (!iunkCands.empty()) {
      // Only apply IUnknown hints to variables that appear in at least one equation,
      // and check consistency on a trial copy first (never against the stack).
      std::vector<bool> inEq(numVars, false);
      for (const LinRow &r : mEqs)
        for (int4 j = 0; j < numVars; ++j)
          if (r.c[j] != 0) inEq[j] = true;
      auto savedEqs = mEqs;
      auto savedIneqs = mIneqs;
      auto savedLo = lo, savedHi = hi;
      auto savedVal = val;
      bool added = false;
      for (const auto &pr : iunkCands) {
        if (!inEq[pr.first] || val[pr.first] >= 0) continue;
        LinRow r;
        r.c.assign(numVars, 0);
        r.c[pr.first] = 1;
        r.rhs = pr.second;
        mEqs.push_back(std::move(r));
        added = true;
      }
      if (added && !propagate()) {
        mEqs = std::move(savedEqs);
        mIneqs = std::move(savedIneqs);
        lo = std::move(savedLo);
        hi = std::move(savedHi);
        val = std::move(savedVal);
      }
    }

    // Fill results. Any unsolved variable is left untouched (`-1`) and marks the function ambiguous.
    solvedPop.assign(calls.size(), -1);
    ambiguous = false;
    for (size_t i = 0; i < calls.size(); ++i) {
      const CallSite &cs = calls[i];
      if (cs.varId < 0) continue;
      if (val[cs.varId] >= 0) {
        solvedPop[i] = 4 + val[cs.varId];
      } else {
        if (insns[cs.insnIdx].isCallInd && !cs.q.isKnown) ambiguous = true;
      }
    }
    return true;
  }
};

} // namespace

int4 bs_solve_stack32(Architecture *arch, Funcdata *fd, uintb entry, const std::map<uintb, int4> &seen,
                      const std::set<uintb> &tails, const std::map<uintb, std::vector<Address>> &jumpTables,
                      const std::function<StackCallQuery(uintb, uintb, bool, uintb, bool)> &lookup)
{
  if (arch == nullptr || fd == nullptr || arch->defaultfp == nullptr || seen.empty()) return 0;
  Solver solver{arch, fd, arch->getDefaultCodeSpace()};
  if (!solver.initRegs()) return 0;

  std::vector<CallSite> calls;
  solver.buildCfg(entry, seen, tails, jumpTables, lookup, calls);
  if (calls.empty()) return 0;

  std::vector<int4> solvedPop;
  bool ambiguous = false;
  bool ok = solver.solveAttempt(calls, true, solvedPop, ambiguous);
  if (!ok) {
    solvedPop.clear();
    ambiguous = false;
    ok = solver.solveAttempt(calls, false, solvedPop, ambiguous);
  }
  // Equations that contradict each other: something about this function was not understood.
  if (!ok)
    for (const CallSite &cs : calls)
      ambiguous = ambiguous || (!cs.q.isDirect && !cs.q.isKnown && !cs.q.isNoReturn && solver.rpoPos[cs.insnIdx] >= 0 && !solver.insns[cs.insnIdx].isTail);

  // Install FuncProto overrides for indirect calls (COM vtable calls, function pointers, unlocked IAT
  // imports, and CFG target checks). Direct calls keep Ghidra's normal call-graph signature recovery.
  AddrSpace *spc = arch->getDefaultCodeSpace();
  Scope *glb = arch->symboltab->getGlobalScope();
  int4 installed = 0;
  for (size_t i = 0; i < calls.size(); ++i) {
    const CallSite &cs = calls[i];
    if (cs.q.fixup >= 0) {
      // The compiler added this check. As a call it would take the arguments that lie on the stack for
      // the next one, or destroy the result of this function, so only its effect on the stack pointer
      // stays. A fixup needs a direct call.
      std::unique_ptr<FuncProto> proto(new FuncProto());
      proto->setInternal(arch->defaultfp, arch->types->getTypeVoid());
      proto->setInjectId(cs.q.fixup);
      if (!cs.q.isDirect) fd->getOverride().insertDeindirect(Address(spc, cs.pc), Address(spc, cs.q.resolvedTarget));
      fd->getOverride().insertProtoOverride(Address(spc, cs.pc), proto.release());
      ++installed;
      continue;
    }
    if (cs.q.isDirect || cs.q.isStackHelper || cs.q.isNoReturn || cs.q.isLocked || solver.insns[cs.insnIdx].isTail) continue;
    int4 ep = -1;
    if (cs.q.isKnown && cs.q.knownPop >= 4) {
      ep = cs.q.knownPop;
    } else if (ok && i < solvedPop.size() && solvedPop[i] >= 4) {
      ep = solvedPop[i];
    }
    if (ep < 4) continue;
    Funcdata *callee = cs.q.resolvedTarget != 0 ? glb->queryFunction(Address(spc, cs.q.resolvedTarget)) : nullptr;
    if (callee != nullptr && (callee->getFuncProto().isInputLocked() || callee->getFuncProto().getInjectId() >= 0 ||
                              callee->getFuncProto().getExtraPop() != ProtoModel::extrapop_unknown))
      continue;
    std::unique_ptr<FuncProto> proto(new FuncProto());
    if (callee != nullptr && callee->getFuncProto().isOutputLocked()) proto->copy(callee->getFuncProto());
    else proto->setInternal(arch->defaultfp, arch->types->getTypeVoid());
    if (callee != nullptr) proto->copyFlowEffects(callee->getFuncProto());
    proto->setExtraPop(ep);
    fd->getOverride().insertProtoOverride(Address(spc, cs.pc), proto.release());
    ++installed;
  }

  if (ambiguous) {
    fd->warningHeader("Unable to determine stack cleanup uniquely for indirect call(s)");
  }
  return installed;
}

} // namespace ghidra
