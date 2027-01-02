// In-memory C interface to Ghidra's decompiler. Everything the decompiler normally reads from
// disk (.sla, .pspec, .cspec, the program image) is handed over as buffers, using only
// subclassing, so the vendored sources stay unmodified.
//
// Copyright the binspec contributors. SPDX-License-Identifier: MIT OR Apache-2.0
#include "compat.h"
#include "stack_solve.h"
#include "flow.hh"
#include "funcdata.hh"
#include "grammar.hh"
#include "printc.hh"
#include "slaformat.hh"
#include "sleigh.hh"
#include "sleigh_arch.hh"

#include <algorithm>
#include <cstring>
#include <memory>
#include <mutex>
#include <new>
#include <set>

// The decompiler builds its graphs from millions of small nodes. The allocators of Windows and of
// musl spend a large part of the run on them, so the C++ side uses mimalloc instead. macOS keeps
// its own: mimalloc needs headers there that only Apple's SDK has.
#ifndef __APPLE__
extern "C" {
void *mi_malloc(size_t size);
void mi_free(void *p);
size_t mi_usable_size(const void *p);
}
#endif
#ifdef _WIN32
extern "C" __declspec(dllimport) void *__stdcall GetCurrentThread(void);
extern "C" __declspec(dllimport) int __stdcall GetThreadTimes(void *, uint64_t *, uint64_t *, uint64_t *, uint64_t *);
#else
#include <time.h>
#endif
/// Processor time of this thread in microseconds. It does not depend on what else is running.
extern "C" uint64_t bs_cpu_time(void)
{
#ifdef _WIN32
  uint64_t t[4] = {0, 0, 0, 0};
  GetThreadTimes(GetCurrentThread(), &t[0], &t[1], &t[2], &t[3]);
  return (t[2] + t[3]) / 10;
#else
  struct timespec t = {0, 0};
  clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t);
  return (uint64_t)t.tv_sec * 1000000 + (uint64_t)t.tv_nsec / 1000;
#endif
}
#ifndef __APPLE__
/// Some functions make the decompiler take all memory of the computer within seconds, long before
/// their time is over. What it holds is counted, because that is the same on every system.
static int64_t memoryLimit = sizeof(void *) > 4 ? (int64_t)4 << 30 : INT64_MAX;
static thread_local int64_t held = 0;
struct TooMuchMemory : std::bad_alloc {
  const char *what() const noexcept override { return "memory limit reached"; }
};
static void *obtain(size_t n)
{
  if ((int64_t)n > memoryLimit - held) throw TooMuchMemory();
  void *p = mi_malloc(n);
  if (p == nullptr) throw std::bad_alloc();
  held += (int64_t)mi_usable_size(p);
  return p;
}
static void *obtain(size_t n, const std::nothrow_t &) noexcept
{
  try {
    return obtain(n);
  } catch (const std::bad_alloc &) {
    return nullptr;
  }
}
static void release(void *p) noexcept
{
  if (p == nullptr) return;
  held -= (int64_t)mi_usable_size(p);
  mi_free(p);
}
void *operator new(size_t n) { return obtain(n); }
void *operator new[](size_t n) { return obtain(n); }
void *operator new(size_t n, const std::nothrow_t &t) noexcept { return obtain(n, t); }
void *operator new[](size_t n, const std::nothrow_t &t) noexcept { return obtain(n, t); }
void operator delete(void *p) noexcept { release(p); }
void operator delete[](void *p) noexcept { release(p); }
void operator delete(void *p, size_t) noexcept { release(p); }
void operator delete[](void *p, size_t) noexcept { release(p); }
void operator delete(void *p, const std::nothrow_t &) noexcept { release(p); }
void operator delete[](void *p, const std::nothrow_t &) noexcept { release(p); }
#endif
/// Allow this many bytes on top of what is held now. macOS has no limit, see above.
extern "C" void bs_limit_memory(uint64_t bytes)
{
#ifndef __APPLE__
  memoryLimit = held + (int64_t)bytes;
#else
  (void)bytes;
#endif
}

using namespace ghidra;

namespace {

struct Segment {
  uintb addr;
  uintb size; // may exceed the number of file bytes; the rest reads as zero
  std::vector<uint1> bytes;
  bool readonly;
};

class MemoryImage : public LoadImage {
public:
  std::vector<Segment> segs; // sorted by address
  std::vector<std::pair<uintb, uintb>> constant; // extra read-only ranges
  std::vector<std::pair<uintb, uintb>> relocs;   // sorted non-overlapping (addr, size) slots holding relocated pointers
  AddrSpace *space = nullptr;
  uintb shift = 0;

  MemoryImage() : LoadImage("binspec") {}

  const Segment *find(uintb off) const
  {
    auto it = std::upper_bound(segs.begin(), segs.end(), off, [](uintb o, const Segment &s) { return o < s.addr; });
    for (int4 back = 0; back < 4 && it != segs.begin(); ++back) {
      --it;
      if (off - it->addr < it->size) return &*it;
    }
    return nullptr;
  }

  void loadFill(uint1 *ptr, int4 size, const Address &addr) override
  {
    if (addr.getSpace() != space) throw DataUnavailError("no data for this address space");
    // An Address counts bytes in every space. Only numbers in the program count words, on processors
    // such as the AVR.
    uintb off = shift != 0 ? space->wrapOffset(addr.getOffset() - shift) : addr.getOffset();
    bool any = false;
    for (int4 i = 0; i < size; ++i) {
      const Segment *s = find(off + i);
      ptr[i] = 0;
      if (s == nullptr) continue;
      any = true;
      uintb rel = off + i - s->addr;
      if (rel < s->bytes.size()) ptr[i] = s->bytes[rel];
    }
    if (!any) throw DataUnavailError("address is not part of the program");
    if (shift == 0 || relocs.empty()) return;
    int4 psz = (int4)space->getAddrSize();
    if (psz != 4 && psz != 8) return;
    uintb end = off + (uintb)size, mask = calc_mask(psz);
    bool big = space->isBigEndian();
    auto it = std::upper_bound(relocs.begin(), relocs.end(), off, [](uintb o, const std::pair<uintb, uintb> &r) { return o < r.first; });
    if (it != relocs.begin()) --it;
    for (; it != relocs.end() && it->first < end; ++it) {
      uintb rEnd = it->first + it->second;
      if (rEnd <= off) continue;
      uintb slot = it->first;
      if (off > slot) slot += ((off - slot) / (uintb)psz) * (uintb)psz;
      for (; slot + (uintb)psz <= rEnd && slot < end; slot += (uintb)psz) {
        if (slot + (uintb)psz <= off) continue;
        uint1 raw[8] = {0};
        for (int4 k = 0; k < psz; ++k) {
          const Segment *s = find(slot + k);
          if (s != nullptr && slot + k - s->addr < s->bytes.size()) raw[k] = s->bytes[slot + k - s->addr];
        }
        uintb v = 0;
        for (int4 k = 0; k < psz; ++k) v = (v << 8) | raw[big ? k : psz - 1 - k];
        v = (v + shift) & mask;
        for (int4 k = 0; k < psz; ++k) raw[big ? psz - 1 - k : k] = (uint1)(v >> (8 * k));
        uintb lo = std::max(off, slot), hi = std::min(end, slot + (uintb)psz);
        for (uintb a = lo; a < hi; ++a) ptr[a - off] = raw[a - slot];
      }
    }
  }

  void getReadonly(RangeList &list) const override
  {
    // The decompiler never comes to the end of a range that goes beyond the last address.
    auto add = [&](uintb first, uintb size) {
      uintb last = first + std::min(size - 1, ~first);
      last = std::min(last, space->getHighest());
      if (size != 0 && first <= last) list.insertRange(space, first, last);
    };
    for (const Segment &s : segs)
      if (s.readonly) add(s.addr, s.size);
    for (const auto &c : constant) add(c.first, c.second);
  }

  string getArchType(void) const override { return "binspec"; }
  void adjustVma(long) override {}
};

/// Reads the already decompressed payload of a compiled SLEIGH specification.
class RawSlaDecode : public PackedDecode {
public:
  explicit RawSlaDecode(const AddrSpaceManager *m) : PackedDecode(m) {}
  void ingest(const uint1 *p, size_t n)
  {
    size_t last = 0;
    while (n > 0) {
      last = std::min<size_t>(n, BUFFER_SIZE);
      std::memcpy(allocateNextInputBuffer(0), p, last);
      p += last;
      n -= last;
    }
    endIngest((int4)last);
  }
};

class ShiftedContext;

class MemorySleigh : public Sleigh {
  const uint1 *sla;
  size_t slaLen;
  LoadImage *img;
  ContextDatabase *ctx;
  bool keepContext = false;
  mutable bool used = false, stale = false;

  void refresh(void) const
  {
    used = true;
    if (!stale || !isInitialized()) return;
    stale = false;
    auto *self = const_cast<MemorySleigh *>(this);
    DocumentStorage empty;
    self->keepContext = true;
    try {
      self->reset(img, ctx);
      self->Sleigh::initialize(empty);
    } catch (...) {
      self->keepContext = false;
      throw;
    }
    self->keepContext = false;
  }

public:
  bool isArm = false;
  ShiftedContext *shifted = nullptr;

  MemorySleigh(LoadImage *ld, ContextDatabase *c, const uint1 *p, size_t n) : Sleigh(ld, c), sla(p), slaLen(n), img(ld), ctx(c) {}
  void invalidate(void) const
  {
    if (used) stale = true;
  }
  void registerContext(const string &name, int4 sbit, int4 ebit) override
  {
    if (!keepContext) Sleigh::registerContext(name, sbit, ebit);
  }
  void initialize(DocumentStorage &store) override
  {
    if (!isInitialized()) {
      RawSlaDecode decoder(this);
      decoder.ingest(sla, slaLen);
      decode(decoder);
    }
    Sleigh::initialize(store);
  }
  int4 instructionLength(const Address &a) const override
  {
    refresh();
    return Sleigh::instructionLength(a);
  }
  int4 printAssembly(AssemblyEmit &emit, const Address &a) const override
  {
    refresh();
    return Sleigh::printAssembly(emit, a);
  }
  /// Code that goes on where the program has ended is bad code, and no reason to give up on what comes
  /// before it: a function whose last call does not return may well be the last one in its segment.
  int4 oneInstruction(PcodeEmit &emit, const Address &a) const override;
};

/// V < c || V == c  =>  V < c + 1, where the comparisons see V through different sums.
///
/// Unoptimised code tests the bound of a switch with `sub` instead of `cmp`. The decompiler then
/// folds the equality into an earlier subtraction and no longer notices that both tests concern
/// the same value, so that it neither finds the bound nor the jump table behind it.
class RuleSplitBound : public Rule {
  /// The value `vn` is computed from by adding constants, and their sum.
  static Varnode *base(Varnode *vn, uintb &sum)
  {
    sum = 0;
    for (int4 i = 0; i < 4 && vn->isWritten(); ++i) {
      PcodeOp *def = vn->getDef();
      if (def->code() != CPUI_INT_ADD || !def->getIn(1)->isConstant()) break;
      sum += def->getIn(1)->getOffset();
      vn = def->getIn(0);
    }
    return vn;
  }

public:
  RuleSplitBound(const string &g) : Rule(g, 0, "splitbound") {}
  Rule *clone(const ActionGroupList &list) const override
  {
    return list.contains(getGroup()) ? new RuleSplitBound(getGroup()) : nullptr;
  }
  void getOpList(vector<uint4> &list) const override { list.push_back(CPUI_BOOL_OR); }
  int4 applyOp(PcodeOp *op, Funcdata &data) override
  {
    for (int4 slot = 0; slot < 2; ++slot) {
      Varnode *a = op->getIn(slot), *b = op->getIn(1 - slot);
      if (!a->isWritten() || !b->isWritten()) continue;
      PcodeOp *less = a->getDef(), *equal = b->getDef();
      if (less->code() != CPUI_INT_LESS || equal->code() != CPUI_INT_EQUAL) continue;
      if (!less->getIn(1)->isConstant() || !equal->getIn(1)->isConstant()) continue;
      Varnode *v = less->getIn(0), *w = equal->getIn(0);
      if (v->isFree() || v->getSize() != w->getSize()) continue;
      uintb mask = calc_mask(v->getSize()), sumV, sumW, bound = less->getIn(1)->getOffset();
      if (base(v, sumV) != base(w, sumW) || bound == mask) continue;
      if (((equal->getIn(1)->getOffset() - sumW + sumV) & mask) != bound) continue;
      data.opSetOpcode(op, CPUI_INT_LESS);
      data.opSetInput(op, v, 0);
      data.opSetInput(op, data.newConstant(v->getSize(), bound + 1), 1);
      return 1;
    }
    return 0;
  }
};

/// Has both halves of a floating-point comparison use one and the same value from memory.
///
/// `comisd xmm0, [m]` is described with a read of memory for every flag it sets. `x >= *m` is then
/// `*m < x || x == *m` with two different values for `*m`, which nothing recognises any more: the
/// result reads like a test for equality that the program does not contain.
class RuleOneLoad : public Rule {
  /// The read `vn` comes from, if nothing else can be the reason for a different value.
  static PcodeOp *load(Varnode *vn)
  {
    if (!vn->isWritten() || vn->getDef()->code() != CPUI_LOAD || vn->isAddrForce()) return nullptr;
    return vn->getDef();
  }

public:
  RuleOneLoad(const string &g) : Rule(g, 0, "oneload") {}
  Rule *clone(const ActionGroupList &list) const override
  {
    return list.contains(getGroup()) ? new RuleOneLoad(getGroup()) : nullptr;
  }
  void getOpList(vector<uint4> &list) const override
  {
    list.push_back(CPUI_BOOL_OR);
    list.push_back(CPUI_BOOL_AND);
  }
  int4 applyOp(PcodeOp *op, Funcdata &data) override
  {
    PcodeOp *tests[2];
    for (int4 i = 0; i < 2; ++i) {
      if (!op->getIn(i)->isWritten()) return 0;
      tests[i] = op->getIn(i)->getDef();
      OpCode c = tests[i]->code();
      if (c != CPUI_FLOAT_LESS && c != CPUI_FLOAT_LESSEQUAL && c != CPUI_FLOAT_EQUAL && c != CPUI_FLOAT_NOTEQUAL) return 0;
    }
    for (int4 i = 0; i < 2; ++i) {
      for (int4 j = 0; j < 2; ++j) {
        PcodeOp *a = load(tests[0]->getIn(i)), *b = load(tests[1]->getIn(j));
        if (a == nullptr || b == nullptr || a == b || a->getParent() != b->getParent()) continue;
        if (a->getOut()->getSize() != b->getOut()->getSize()) continue;
        if (a->getIn(0)->getOffset() != b->getIn(0)->getOffset() || a->getIn(1) != b->getIn(1)) continue;
        if (b->getSeqNum().getOrder() < a->getSeqNum().getOrder()) std::swap(a, b);
        bool same = true;
        for (auto between = a->getBasicIter(); same && *between != b; ++between)
          same = (*between)->code() != CPUI_STORE && !(*between)->isCall();
        if (!same) continue;
        data.totalReplace(b->getOut(), a->getOut());
        data.opDestroy(b);
        return 1;
      }
    }
    return 0;
  }
};

/// Keeps the merges of a block (MULTIEQUAL) in front of its other operations.
///
/// The solver of the stack pointer turns a merge into an addition where it stands. The other merges
/// of the block are then behind an ordinary operation, but whatever removes an edge or a block looks
/// at the first operations only. The rest keeps an input for an edge that is gone, which ends in an
/// exception at best and reads beyond the end of the list of edges at worst.
class ActionMergesFirst : public Action {
public:
  ActionMergesFirst(const string &g) : Action(0, "mergesfirst", g) {}
  Action *clone(const ActionGroupList &list) const override
  {
    return list.contains(getGroup()) ? new ActionMergesFirst(getGroup()) : nullptr;
  }
  int4 apply(Funcdata &data) override
  {
    const BlockGraph &graph = data.getBasicBlocks();
    for (int4 i = 0; i < graph.getSize(); ++i) {
      BlockBasic *block = (BlockBasic *)graph.getBlock(i);
      std::vector<PcodeOp *> early, others;
      for (auto op = block->beginOp(); op != block->endOp(); ++op) {
        if ((*op)->code() != CPUI_MULTIEQUAL) {
          others.push_back(*op);
        } else if (!others.empty()) {
          early.insert(early.end(), others.begin(), others.end());
          others.clear();
        }
      }
      for (auto op = early.rbegin(); op != early.rend(); ++op) {
        data.opUninsert(*op);
        data.opInsertBegin(*op, block); // behind the merges
      }
    }
    return 0;
  }

  /// Have it done after every action called `after`.
  static void insert(Action *action, const string &after, const string &group)
  {
    struct Open : ActionGroup {
      static vector<Action *> &members(ActionGroup &g) { return g.*(&Open::list); }
    };
    ActionGroup *g = dynamic_cast<ActionGroup *>(action);
    if (g == nullptr) return;
    vector<Action *> &list = Open::members(*g);
    for (size_t i = 0; i < list.size(); ++i) {
      insert(list[i], after, group);
      if (list[i]->getName() == after) list.insert(list.begin() + ++i, new ActionMergesFirst(group));
    }
  }
};

/// The global scope, noting at which addresses the decompiler wants to know about a function.
/// Many of these lookups leave no trace in the result: the code around them turns out to be dead.
class RecordingScope : public ScopeInternal {
public:
  mutable std::set<Address> asked;
  RecordingScope(uint8 id, const string &nm, Architecture *g) : ScopeInternal(id, nm, g) {}
  Funcdata *findFunction(const Address &addr) const override
  {
    asked.insert(addr);
    return ScopeInternal::findFunction(addr);
  }
};

/// Maps shifted code addresses back to their real context (e.g. ARM `TMode`) without poisoning ContextCache,
/// and holds temporary per-function ARM-mode addresses behind Thumb `bx pc` without mutating ContextInternal.
class ShiftedContext : public ContextInternal {
public:
  uintb shift = 0;
  AddrSpace *codeSpace = nullptr;
  int4 tmodeWord = -1;
  uintm tmodeMask = 0;
  std::set<uintb> localArm;
  // Thumb or not from these addresses on, whatever was set at others: where the function starts, and
  // where its code runs on into another known function.
  mutable std::map<uintb, bool> kept;
  const std::map<uintb, uint4> *known = nullptr;
  mutable std::vector<uintm> localBuf, rangeBuf;

  void registerVariable(const string &nm, int4 sbit, int4 ebit) override
  {
    ContextInternal::registerVariable(nm, sbit, ebit);
    if (nm == "TMode") {
      ContextBitRange r(sbit, ebit);
      tmodeWord = r.getWord();
      tmodeMask = r.getMask() << r.getShift();
    }
  }
  bool keptAt(uintb at) const
  {
    auto start = known->find(at);
    if (start != known->end()) kept.insert({at, start->second != 0});
    auto i = kept.upper_bound(at);
    return (i == kept.begin() ? i : std::prev(i))->second;
  }
  const uintm *patch(const Address &real, const uintm *res, std::vector<uintm> &buf) const
  {
    bool arm = localArm.count(real.getOffset()) != 0;
    if ((!arm && kept.empty()) || tmodeWord < 0) return res;
    int4 sz = getContextSize();
    if ((int4)buf.size() < sz) buf.resize(sz);
    std::memcpy(buf.data(), res, (size_t)sz * sizeof(uintm));
    buf[tmodeWord] &= ~tmodeMask;
    if (!arm && keptAt(real.getOffset())) buf[tmodeWord] |= tmodeMask;
    return buf.data();
  }
  const uintm *getContext(const Address &addr) const override
  {
    Address real = (shift != 0 && addr.getSpace() == codeSpace)
      ? Address(codeSpace, codeSpace->wrapOffset(addr.getOffset() - shift))
      : addr;
    const uintm *res = ContextInternal::getContext(real);
    return addr.getSpace() == codeSpace ? patch(real, res, localBuf) : res;
  }
  const uintm *getContext(const Address &addr, uintb &first, uintb &last) const override
  {
    if (addr.getSpace() == codeSpace && (shift != 0 || !localArm.empty())) {
      Address real = shift != 0 ? Address(codeSpace, codeSpace->wrapOffset(addr.getOffset() - shift)) : addr;
      uintb f = 0, l = 0;
      const uintm *res = ContextInternal::getContext(real, f, l);
      first = 1;
      last = 0;
      return patch(real, res, localBuf);
    }
    const uintm *res = ContextInternal::getContext(addr, first, last);
    if (addr.getSpace() != codeSpace || kept.empty()) return res;
    res = patch(addr, res, rangeBuf);
    auto i = kept.upper_bound(addr.getOffset());
    if (i != kept.end()) last = std::min(last, i->first - 1);
    if (i != kept.begin()) first = std::max(first, std::prev(i)->first);
    auto start = known->upper_bound(addr.getOffset());
    if (start != known->end()) last = std::min(last, start->first - 1);
    return res;
  }
};

class MemoryArchitecture : public SleighArchitecture {
public:
  RecordingScope *lookups = nullptr;
  ShiftedContext *shiftedContext = nullptr;
  std::unique_ptr<MemoryImage> pending;
  MemoryImage *image;
  string pspec, cspec;
  std::vector<uint1> sla;
  std::vector<string> truncations;
  std::map<uintb, uintb> extSlots; // import slot -> import target address
  uintb addrShift = 0;
  enum { OTHER, ARM, POWERPC, RISCV } family = OTHER;

  MemoryArchitecture(const string &id, ostream *err)
    : SleighArchitecture("binspec", id, err), pending(new MemoryImage()), image(pending.get())
  {
    extra_pool_rules.push_back(new RuleSplitBound("base"));
    extra_pool_rules.push_back(new RuleOneLoad("base"));
  }

  string getDescription(void) const override { return archid; }
  void nameFunction(const Address &addr, string &name) const override
  {
    ostringstream s;
    s << "fn_" << hex << addr.getOffset();
    name = s.str();
  }

  Scope *buildDatabase(DocumentStorage &) override
  {
    symboltab = new Database(this, true);
    lookups = new RecordingScope(0, "", this);
    symboltab->attachScope(lookups, nullptr);
    return lookups;
  }

protected:
  void buildAction(DocumentStorage &store) override
  {
    Architecture::buildAction(store);
    ActionMergesFirst::insert(allacts.setCurrent("universal"), "stackptrflow", "stackptrflow");
    allacts.resetDefaults(); // the others are made from this one
  }
  void buildLoader(DocumentStorage &) override { loader = pending.release(); }
  void buildContext(DocumentStorage &) override
  {
    shiftedContext = new ShiftedContext();
    context = shiftedContext;
  }
  void resolveArchitecture(void) override
  {
    archid = getTarget();
    auto is = [&](const char *name) { return archid.compare(0, std::strlen(name), name) == 0; };
    family = is("ARM:") ? ARM : is("PowerPC:") ? POWERPC : is("RISCV:") ? RISCV : OTHER;
  }
  void buildSpecFile(DocumentStorage &store) override
  {
    for (const string *text : {&pspec, &cspec}) {
      istringstream s(*text);
      store.registerTag(store.parseDocument(s)->getRoot());
    }
  }
  Translate *buildTranslator(DocumentStorage &) override
  {
    auto *sl = new MemorySleigh(loader, context, sla.data(), sla.size());
    sl->isArm = family == ARM;
    sl->shifted = shiftedContext;
    return sl;
  }
  void modifySpaces(Translate *trans) override
  {
    for (const string &t : truncations) {
      istringstream s(t);
      XmlDecode decoder(this);
      decoder.ingestStream(s);
      TruncationTag tag;
      tag.decode(decoder);
      trans->truncateSpace(tag);
    }
  }
  void postSpecFile(void) override
  {
    Architecture::postSpecFile();
    image->space = getDefaultCodeSpace();
    if (shiftedContext != nullptr) shiftedContext->codeSpace = getDefaultCodeSpace();
  }
};

/// The instruction word at an address, or 0 where the file holds no code.
uint4 wordAt(const MemoryArchitecture *arch, uintb at, int4 size)
{
  const Segment *s = arch->image->find(at);
  if (s == nullptr || at - s->addr + size > s->bytes.size()) return 0;
  const uint1 *p = &s->bytes[at - s->addr];
  uint4 w = 0;
  for (int4 i = 0; i < size; ++i) w |= (uint4)p[arch->getDefaultCodeSpace()->isBigEndian() ? size - 1 - i : i] << 8 * i;
  return w;
}

/// RISC-V reaches a distant function in two steps: `auipc t1, high` and `jr low(t1)`, or with a return
/// address `auipc ra, high` and `jalr low(ra)`. `at` is the second.
bool farTarget(const MemoryArchitecture *arch, uintb at, bool call, uintb &target)
{
  if (arch->family != MemoryArchitecture::RISCV || at < 4) return false;
  uint4 high = wordAt(arch, at - 4, 4), jump = wordAt(arch, at, 4), reg = jump >> 15 & 31;
  if ((jump & 0x7fff) != (call ? 0xe7 : 0x67) || reg == 0 || (high & 0x7f) != 0x17 || (high >> 7 & 31) != reg) return false;
  uintb t = at - 4 + (uintb)sign_extend((intb)(high & 0xfffff000), 31) + (uintb)sign_extend((intb)(jump >> 20), 11);
  target = t & ~(uintb)1 & calc_mask(arch->getDefaultCodeSpace()->getAddrSize());
  return true;
}

/// Does this call change between the ARM and the Thumb instruction set?
bool isExchange(const MemoryArchitecture *arch, uintb at, bool thumb)
{
  if (!thumb) return wordAt(arch, at, 4) >> 25 == 0x7d;
  return (wordAt(arch, at, 2) & 0xf800) == 0xf000 && (wordAt(arch, at + 2, 2) & 0xd000) == 0xc000;
}

/// Thumb `bx pc` (0x4778) jumps to `(pc + 4) & ~3` in ARM state (ARM ARM A8.8.27).
bool isThumbBxPc(const MemoryArchitecture *arch, uintb at)
{
  return arch->family == MemoryArchitecture::ARM && arch->shiftedContext != nullptr && arch->shiftedContext->tmodeWord >= 0 &&
    arch->context->getVariable("TMode", Address(arch->getDefaultCodeSpace(), at)) != 0 && wordAt(arch, at, 2) == 0x4778;
}

/// Light control-flow walk over raw p-code. Finds jumps that are really tail calls, and
/// measures the function, before the decompiler proper runs.
class FlowScan : public PcodeEmit {
public:
  std::vector<uintb> branch, cbranch, calls;
  std::vector<VarnodeData> indirect;
  bool falls = true, ret = false, callind = false;
  /// Whether anything so far wrote to memory or to where arguments are passed.
  bool stored = false, prepared = false;
  const ProtoModel *model = nullptr;

  void reset(void)
  {
    branch.clear();
    cbranch.clear();
    calls.clear();
    indirect.clear();
    falls = true;
    ret = callind = false;
  }
  void dump(const Address &, OpCode opc, VarnodeData *out, VarnodeData *vars, int4) override
  {
    bool relative = vars != nullptr && vars[0].space != nullptr && vars[0].space->getType() == IPTR_CONSTANT;
    if (opc == CPUI_STORE) stored = true;
    if (out != nullptr && model != nullptr && model->possibleInputParam(Address(out->space, out->offset), out->size)) prepared = true;
    falls = true;
    switch (opc) {
    case CPUI_BRANCH:
      if (relative) break;
      branch.push_back(vars[0].offset);
      falls = false;
      break;
    case CPUI_CBRANCH:
      if (!relative) cbranch.push_back(vars[0].offset);
      break;
    case CPUI_BRANCHIND:
      indirect.push_back(vars[0]);
      falls = false;
      break;
    case CPUI_CALL:
      calls.push_back(vars[0].offset);
      break;
    case CPUI_CALLIND:
      callind = true;
      break;
    case CPUI_RETURN:
      ret = true;
      falls = false;
      break;
    default:
      break;
    }
  }
};

bool isReadonlyAddr(const MemoryImage *img, uintb off);

/// Finds the table behind a computed jump whose index the program does not test, because the
/// compiler knows that a switch covers all values of an enumeration. The decompiler gives up on
/// these: without a test the index has no limit.
class TableReader : public PcodeEmit {
  /// What is known about a value: nothing, a constant, a constant plus something unknown, or an
  /// entry of a table (`add + (entry << shift)`, the table starting at `base`).
  struct Value {
    enum Kind { unknown, constant, offset, entry } kind = unknown;
    uintb base = 0, add = 0;
    int4 size = 0, shift = 0;
    bool extended = false, negative = false; // negative: entries are signed
    bool byte = false;    // came from an unknown value of one byte
    bool limited = false; // came from a value that was limited by calculation
    bool scaled = false;  // contains a multiple of something unknown, as the place of an entry does
  };
  typedef std::pair<AddrSpace *, uintb> Place;
  std::map<Place, std::pair<int4, Value>> state;
  const std::map<Place, std::set<uintb>> *elsewhere = nullptr;
  const MemoryImage *image;
  Address current;           // the instruction being read
  bool conditional = false;  // the rest of it may be skipped, or was already executed several times
  std::vector<Place> places; // what it has written so far
  std::vector<Place> unsure; // what may have its old value afterwards

  /// Instructions such as `cmov` and `tzcnt` branch within themselves, and those of 32-bit ARM can
  /// be skipped as a whole. What they write is certain only until the next instruction.
  void settle(void)
  {
    for (const Place &p : unsure) {
      auto it = state.find(p);
      if (it == state.end()) continue;
      it->second.second = Value();
      it->second.second.limited = true;
    }
    unsure.clear();
    places.clear();
    conditional = false;
  }

  Value read(const VarnodeData &v) const
  {
    Value r;
    if (v.space->getType() == IPTR_CONSTANT) {
      r.kind = Value::constant;
      r.base = v.offset;
      return r;
    }
    auto it = state.find(Place(v.space, v.offset));
    if (it != state.end()) return it->second.first >= (int4)v.size ? it->second.second : r;
    if (elsewhere != nullptr) {
      // Set in another block, always to the same address.
      auto e = elsewhere->find(Place(v.space, v.offset));
      if (e != elsewhere->end() && e->second.size() == 1) {
        r.kind = Value::constant;
        r.base = *e->second.begin();
      }
    }
    return r;
  }
  void write(const VarnodeData &v, const Value &x)
  {
    for (auto it = state.lower_bound(Place(v.space, v.offset >= 16 ? v.offset - 16 : 0)); it != state.end() && it->first.first == v.space && it->first.second < v.offset + v.size;) {
      if (it->first.second + it->second.first > v.offset) it = state.erase(it);
      else ++it;
    }
    state[Place(v.space, v.offset)] = {(int4)v.size, x};
    (conditional ? unsure : places).push_back(Place(v.space, v.offset));
  }

public:
  explicit TableReader(const MemoryImage *img) : image(img) {}
  std::map<Place, std::set<uintb>> constants; ///< addresses that single instructions put into registers
  bool found = false;
  Value target;

  void begin(const std::map<Place, std::set<uintb>> *all)
  {
    state.clear();
    places.clear();
    unsure.clear();
    current = Address();
    conditional = false;
    elsewhere = all;
    found = false;
  }
  void dump(const Address &at, OpCode opc, VarnodeData *out, VarnodeData *in, int4 n) override
  {
    if (at != current) {
      settle();
      current = at;
    }
    if (opc == CPUI_CBRANCH || opc == CPUI_BRANCH) {
      bool within = in[0].space->getType() == IPTR_CONSTANT;
      if (within && sign_extend(in[0].offset, in[0].size, 8) >> 63 != 0) {
        // A loop: what it has written so far was written more than once.
        unsure.insert(unsure.end(), places.begin(), places.end());
        conditional = true;
      }
      if (opc == CPUI_CBRANCH) conditional = true;
    }
    if (opc == CPUI_BRANCHIND) {
      target = read(in[0]);
      found = target.kind == Value::entry;
    }
    if (out == nullptr) return;
    Value a, b, r;
    if (opc != CPUI_LOAD && n > 0) a = read(in[0]);
    if (n > 1) b = read(in[1]);
    const bool ca = a.kind == Value::constant, cb = b.kind == Value::constant;
    uintb mask = calc_mask(out->size);
    switch (opc) {
    case CPUI_COPY:
      r = a;
      break;
    case CPUI_INT_AND:
      r.byte = cb && b.base == 0xff;
      r.limited = cb && !r.byte;
      break;
    case CPUI_INT_REM:
      r.limited = true;
      break;
    case CPUI_INT_ZEXT:
    case CPUI_INT_SEXT:
      r = a;
      if (a.kind == Value::unknown && in[0].size == 1) r.byte = true;
      if (r.kind == Value::entry && !r.extended) {
        r.extended = true;
        r.negative = opc == CPUI_INT_SEXT;
      } else if (ca && opc == CPUI_INT_SEXT)
        r.base = sign_extend(a.base, in[0].size, out->size);
      break;
    case CPUI_INT_ADD:
      if (cb && !ca) std::swap(a, b);
      if (a.kind == Value::constant) {
        r = b;
        if (b.kind == Value::entry) r.add = (b.add + a.base) & mask;
        else {
          r.base = ((b.kind == Value::unknown ? 0 : b.base) + a.base) & mask;
          if (b.kind == Value::unknown) r.kind = Value::offset;
        }
      } else if (a.kind == Value::offset && b.kind == Value::unknown) r = a;
      else if (b.kind == Value::offset && a.kind == Value::unknown) r = b;
      break;
    case CPUI_INT_LEFT:
    case CPUI_INT_MULT: {
      if (!cb) break;
      int4 shift = opc == CPUI_INT_LEFT ? (int4)std::min<uintb>(b.base, 63) : popcount(b.base - 1);
      if (opc == CPUI_INT_MULT && (b.base & (b.base - 1)) != 0) break;
      if (ca) {
        r = a;
        r.base = (a.base << shift) & mask;
      } else if (a.kind == Value::entry && a.add == 0) {
        r = a;
        r.shift += shift;
      }
      break;
    }
    case CPUI_LOAD:
      // A field of a structure is read in the same way. Its distance is small and nothing is scaled,
      // but in a library that starts at address 0 even that can be the address of something.
      if (b.kind == Value::offset && (b.scaled || b.byte || b.base >= 0x1000) && isReadonlyAddr(image, b.base)) {
        r.kind = Value::entry;
        r.base = b.base;
        r.size = out->size;
      }
      break;
    default:
      break;
    }
    if (opc == CPUI_LOAD || opc == CPUI_INT_ADD || opc == CPUI_INT_LEFT || opc == CPUI_INT_MULT) {
      r.byte = a.byte || b.byte;
      r.limited = a.limited || b.limited;
      r.scaled = opc == CPUI_INT_ADD ? a.scaled || b.scaled : opc != CPUI_LOAD && !ca;
    }
    write(*out, r);
    if (r.kind == Value::constant && out->space->getType() == IPTR_PROCESSOR && r.base >= 0x1000) constants[Place(out->space, out->offset)].insert(r.base);
  }
};

/// Pick a power-of-two address shift D that avoids all loaded segments and preserves SLEIGH unique offsets.
uintb pickShift(const MemoryImage *img, AddrSpace *spc)
{
  if (spc == nullptr || spc->getAddrSize() < 4 || spc->getWordSize() != 1) return 0;
  static const uintb cands64[] = {0x4000000ULL, 0x10000000ULL, 0x40000000ULL, 0x400000000ULL, 0x40000000000ULL};
  static const uintb cands32[] = {0x4000000ULL, 0x8000000ULL, 0x10000000ULL, 0x20000000ULL, 0x40000000ULL};
  const uintb *cands = spc->getAddrSize() >= 8 ? cands64 : cands32;
  uintb hi = spc->getHighest();
  for (int i = 0; i < 5; ++i) {
    uintb d = cands[i];
    bool ok = true;
    for (const Segment &a : img->segs) {
      if (a.addr > hi - d || a.size > hi - (a.addr + d)) { ok = false; break; }
      uintb s0 = a.addr + d, e0 = s0 + a.size;
      for (const Segment &b : img->segs) {
        uintb bEnd = b.size <= hi - b.addr && b.addr + b.size <= hi - 0x20000 ? b.addr + b.size + 0x20000 : hi;
        if (s0 < bEnd && e0 > b.addr) { ok = false; break; }
      }
      if (!ok) break;
    }
    if (ok) return d;
  }
  return 0;
}

/// Restores image/context shift and `allowContextSet` on every exit path, including exceptions.
struct ShiftGuard {
  MemoryArchitecture *arch;
  ShiftGuard(MemoryArchitecture *a, uintb d) : arch(a)
  {
    arch->image->shift = d;
    arch->shiftedContext->shift = d;
    arch->translate->allowContextSet(false);
  }
  ~ShiftGuard()
  {
    arch->image->shift = 0;
    arch->shiftedContext->shift = 0;
    arch->translate->allowContextSet(true);
  }
};

struct RawOp {
  OpCode opc;
  bool hasOut;
  VarnodeData out;
  int4 n;
  VarnodeData in[3];
};

class RawCollect : public PcodeEmit {
public:
  std::vector<RawOp> ops;
  void dump(const Address &, OpCode opc, VarnodeData *out, VarnodeData *vars, int4 isize) override
  {
    RawOp r{opc, out != nullptr, out != nullptr ? *out : VarnodeData{}, std::min(isize, 3), {}};
    for (int4 i = 0; i < r.n; ++i) r.in[i] = vars[i];
    ops.push_back(r);
  }
};

/// Thumb `bx pc` (0x4778) switches to ARM at `Align(pc + 4, 4)` without polluting ContextDatabase.
/// SLEIGH's ARM description emits an indirect branch to unaligned `pc + 4` and leaves `TMode` unchanged.
int4 MemorySleigh::oneInstruction(PcodeEmit &emit, const Address &a) const
{
  refresh();
  try {
    if (isArm && shifted != nullptr && shifted->tmodeWord >= 0 && a.getSpace() == shifted->codeSpace &&
        (ctx->getContext(a)[shifted->tmodeWord] & shifted->tmodeMask) != 0) {
      uint1 b[2] = {0};
      img->loadFill(b, 2, a);
      uint4 hw = a.getSpace()->isBigEndian() ? ((uint4)b[0] << 8 | b[1]) : ((uint4)b[1] << 8 | b[0]);
      if (hw == 0x4778) {
        RawCollect raw;
        bool hadShift = shifted->shift != 0;
        if (!hadShift) const_cast<MemorySleigh *>(this)->allowContextSet(false);
        try {
          Sleigh::oneInstruction(raw, a);
        } catch (...) {
          if (!hadShift) const_cast<MemorySleigh *>(this)->allowContextSet(true);
          throw;
        }
        if (!hadShift) const_cast<MemorySleigh *>(this)->allowContextSet(true);
        uintb dstOff = a.getSpace()->wrapOffset((a.getOffset() + 4) & ~(uintb)3);
        VarnodeData dst{a.getSpace(), dstOff, a.getSpace()->getAddrSize()};
        bool hasCond = false;
        for (const RawOp &o : raw.ops)
          if (o.opc == CPUI_CBRANCH) hasCond = true;
        if (!hasCond) {
          emit.dump(a, CPUI_BRANCH, nullptr, &dst, 1);
        } else {
          for (RawOp &o : raw.ops) {
            if (o.opc == CPUI_BRANCHIND) emit.dump(a, CPUI_BRANCH, nullptr, &dst, 1);
            else emit.dump(a, o.opc, o.hasOut ? &o.out : nullptr, o.n > 0 ? o.in : nullptr, o.n);
          }
        }
        return 2;
      }
    }
    return Sleigh::oneInstruction(emit, a);
  } catch (const DataUnavailError &e) {
    throw BadDataError(e.explain);
  }
}

/// Evaluates a short straight-line ARM/Thumb stub ending in an indirect jump (`bx ip`, `ldr pc,[pc,#-4]`,
/// `add pc,ip,pc`, `movw/movt/[add pc]/bx ip`) to recover the exact target address and Thumb bit (bit 0).
/// It does not look back past `joins`, where a jump from elsewhere can bring other values along.
bool armStubTarget(const MemoryArchitecture *arch, AddrSpace *spc, const std::map<uintb, int4> &seen, const std::set<uintb> &joins, uintb at, uintb &target, bool &thumb)
{
  if (arch->family != MemoryArchitecture::ARM) return false;
  std::vector<uintb> path{at};
  for (auto i = seen.find(at); path.size() < 8 && i != seen.begin() && joins.count(i->first) == 0;) {
    auto prev = std::prev(i);
    if (prev->first + prev->second != i->first) break;
    path.push_back(prev->first);
    i = prev;
  }
  struct Val { bool ok = false; uintb v = 0, raw = 0; int4 size = 0; };
  typedef std::pair<AddrSpace *, uintb> Place;
  std::map<Place, Val> regs;
  std::vector<std::pair<uintb, Val>> uniq;
  bool big = spc->isBigEndian();
  auto loadConst = [&](uintb addr, int4 sz) -> Val {
    if (sz <= 0 || sz > 8 || arch->extSlots.count(addr) != 0 || !isReadonlyAddr(arch->image, addr)) return {};
    uint1 b[8] = {0};
    try { arch->image->loadFill(b, sz, Address(spc, addr)); } catch (const LowlevelError &) { return {}; }
    uintb v = 0;
    for (int4 k = 0; k < sz; ++k) v = (v << 8) | b[big ? k : sz - 1 - k];
    return {true, v, v, sz};
  };
  auto rd = [&](const VarnodeData &d) -> Val {
    if (d.space->getType() == IPTR_CONSTANT) return {true, d.offset, d.offset, (int4)d.size};
    if (d.space == spc) return loadConst(d.offset, (int4)d.size);
    if (d.space->getType() == IPTR_INTERNAL) {
      for (auto it = uniq.rbegin(); it != uniq.rend(); ++it)
        if (it->first == d.offset && it->second.size == (int4)d.size) return it->second;
      return {};
    }
    auto it = regs.find(Place(d.space, d.offset));
    return it != regs.end() && it->second.size == (int4)d.size ? it->second : Val{};
  };
  auto wr = [&](const VarnodeData &d, const Val &x) {
    if (d.space->getType() == IPTR_INTERNAL) { uniq.push_back({d.offset, x}); return; }
    if (d.space == spc) return;
    if (x.ok) regs[Place(d.space, d.offset)] = x;
    else regs.erase(Place(d.space, d.offset));
  };
  RawCollect raw;
  for (auto p = path.rbegin(); p != path.rend(); ++p) {
    raw.ops.clear();
    uniq.clear();
    try { arch->translate->oneInstruction(raw, Address(spc, *p)); } catch (const LowlevelError &) { return false; }
    bool lastInsn = *p == at;
    for (const RawOp &o : raw.ops) {
      if (o.opc == CPUI_CBRANCH) return false;
      if (o.opc == CPUI_BRANCHIND && lastInsn && o.n > 0) {
        Val dst = rd(o.in[0]);
        if (!dst.ok) return false;
        target = dst.v & ~(uintb)1;
        thumb = (dst.raw & 1) != 0;
        return true;
      }
      if (!o.hasOut) continue;
      int4 osz = (int4)o.out.size;
      uintb omask = calc_mask(osz);
      Val va = o.opc == CPUI_LOAD ? Val{} : (o.n > 0 ? rd(o.in[0]) : Val{});
      Val vb = o.n > 1 ? rd(o.in[1]) : Val{};
      Val r;
      if (o.opc == CPUI_LOAD && o.n >= 2 && vb.ok) {
        r = loadConst(vb.v, osz);
      } else if (o.opc == CPUI_COPY && va.ok) {
        r = {true, va.v & omask, lastInsn ? va.raw : (va.v & omask), osz};
      } else if (o.opc == CPUI_INT_ZEXT && va.ok) {
        uintb v = (va.v & calc_mask(o.in[0].size)) & omask;
        r = {true, v, v, osz};
      } else if (o.opc == CPUI_INT_SEXT && va.ok) {
        uintb v = sign_extend(va.v, o.in[0].size, osz) & omask;
        r = {true, v, v, osz};
      } else if (o.opc == CPUI_SUBPIECE && va.ok && vb.ok) {
        uintb sh = vb.v * 8, v = sh < 64 ? ((va.v >> sh) & omask) : 0;
        r = {true, v, v, osz};
      } else if (o.opc == CPUI_PIECE && va.ok && vb.ok) {
        uintb v = ((va.v << (o.in[1].size * 8)) | (vb.v & calc_mask(o.in[1].size))) & omask;
        r = {true, v, v, osz};
      } else if (va.ok && vb.ok) {
        uintb v = 0;
        bool good = true;
        switch (o.opc) {
        case CPUI_INT_ADD: v = (va.v + vb.v) & omask; break;
        case CPUI_INT_SUB: v = (va.v - vb.v) & omask; break;
        case CPUI_INT_OR:  v = (va.v | vb.v) & omask; break;
        case CPUI_INT_AND: v = (va.v & vb.v) & omask; break;
        case CPUI_INT_XOR: v = (va.v ^ vb.v) & omask; break;
        case CPUI_INT_LEFT: if (vb.v < 64) v = (va.v << vb.v) & omask; else good = false; break;
        case CPUI_INT_RIGHT: if (vb.v < 64) v = ((va.v & calc_mask(o.in[0].size)) >> vb.v) & omask; else good = false; break;
        default: good = false; break;
        }
        if (good) {
          bool keepRaw = lastInsn && o.opc == CPUI_INT_AND && (vb.v == 0xfffffffeULL || vb.v == 0xfffffffcULL);
          r = {true, v, keepRaw ? va.raw : v, osz};
        }
      }
      wr(o.out, r);
    }
  }
  return false;
}

/// Differential shifted-address p-code evaluator: decodes each instruction at `pc` and `pc + D`
/// so values that move by `D` are addresses and values that stay fixed are plain numbers.
struct AddrScan {
  struct Val {
    bool ok = false;
    uintb a = 0, b = 0;
    int4 size = 0;
    bool operator==(const Val &o) const { return ok == o.ok && a == o.a && b == o.b && size == o.size; }
    bool isNum() const { return ok && a == b; }
  };
  typedef std::pair<AddrSpace *, uintb> Place;
  typedef std::map<Place, Val> Regs;

  MemoryArchitecture *arch;
  AddrSpace *spc;
  uintb shift, addrMask, pushedAt = 0;
  int4 addrSize;
  bool bigEnd;
  Val pushed;
  RawCollect raw0, raw1;
  std::vector<std::pair<uintb, Val>> uniq;
  std::set<uintb> addrs, nums;

  AddrScan(MemoryArchitecture *a, uintb d)
    : arch(a), spc(a->getDefaultCodeSpace()), shift(d), addrMask(calc_mask(spc->getAddrSize())), addrSize((int4)spc->getAddrSize()), bigEnd(spc->isBigEndian())
  {}

  bool isReg(AddrSpace *s) const { return s != spc && s->getType() == IPTR_PROCESSOR; }
  bool isAddr(const Val &v) const { return v.ok && v.size >= 4 && (((v.b - v.a) & calc_mask(v.size)) == (shift & calc_mask(v.size))); }
  bool inImage(uintb v) const
  {
    return v != 0 && (arch->image->find(v) != nullptr || (arch->family == MemoryArchitecture::ARM && (v & 1) != 0 && arch->image->find(v - 1) != nullptr));
  }
  void noteAddr(uintb v) { if (inImage(v)) addrs.insert(v); }
  void noteNum(uintb v) { if (inImage(v)) nums.insert(v); }

  Val loadRo(uintb pa, uintb pb, int4 sz) const
  {
    if (sz <= 0 || sz > 8 || !isReadonlyAddr(arch->image, pa)) return {};
    uint1 b0[8] = {0}, b1[8] = {0};
    try {
      arch->image->loadFill(b0, sz, Address(spc, pa));
      ShiftGuard sg(arch, shift);
      arch->image->loadFill(b1, sz, Address(spc, pb));
    } catch (const LowlevelError &) {
      return {};
    }
    uintb v0 = 0, v1 = 0;
    for (int4 k = 0; k < sz; ++k) {
      int4 idx = bigEnd ? k : sz - 1 - k;
      v0 = (v0 << 8) | b0[idx];
      v1 = (v1 << 8) | b1[idx];
    }
    // What the loader writes may be an address whose relocation is not known here, so it proves no number.
    if (v0 == v1 && !arch->image->find(pa)->readonly) return {};
    return {true, v0, v1, sz};
  }

  Val readReg(const Regs &regs, const VarnodeData &v) const
  {
    if (v.space->getType() == IPTR_INTERNAL) {
      for (auto it = uniq.rbegin(); it != uniq.rend(); ++it)
        if (it->first == v.offset && it->second.size == (int4)v.size) return it->second;
      return {};
    }
    auto it = regs.find(Place(v.space, v.offset));
    if (it != regs.end() && it->second.size == (int4)v.size) return it->second;
    // Sub-register read inside a wider register (e.g. EAX inside RAX, w0 inside x0).
    for (auto c = regs.lower_bound(Place(v.space, v.offset >= 16 ? v.offset - 16 : 0)); c != regs.end() && c->first.first == v.space && c->first.second <= v.offset; ++c) {
      if (c->second.ok && c->second.size <= 8 && c->first.second + (uintb)c->second.size >= v.offset + v.size) {
        int4 sh = (int4)(bigEnd ? (c->first.second + c->second.size - v.offset - v.size) : (v.offset - c->first.second)) * 8;
        uintb m = calc_mask(v.size);
        return {true, (c->second.a >> sh) & m, (c->second.b >> sh) & m, (int4)v.size};
      }
    }
    return {};
  }

  void writeReg(Regs &regs, const VarnodeData &v, const Val &x)
  {
    if (v.space->getType() == IPTR_INTERNAL) {
      uniq.push_back({v.offset, x});
      return;
    }
    for (auto it = regs.lower_bound(Place(v.space, v.offset >= 16 ? v.offset - 16 : 0)); it != regs.end() && it->first.first == v.space && it->first.second < v.offset + v.size;) {
      if (it->first.second + (uintb)it->second.size > v.offset) it = regs.erase(it);
      else ++it;
    }
    if (x.ok) regs[Place(v.space, v.offset)] = x;
  }

  void clobberCall(Regs &regs) const
  {
    const ProtoModel *m = arch->defaultfp;
    for (auto it = regs.begin(); it != regs.end();) {
      if (m != nullptr && m->hasEffect(Address(it->first.first, it->first.second), it->second.size) == EffectRecord::unaffected) ++it;
      else it = regs.erase(it);
    }
  }

  void evalOps(Regs &regs, const std::vector<RawOp> &ops0, const std::vector<RawOp> &ops1, uintb pc, int4 len, bool &falls)
  {
    uniq.clear();
    bool isCall = false, hasCond = false;
    for (const RawOp &o : ops0) {
      if (o.opc == CPUI_CALL || o.opc == CPUI_CALLIND) isCall = true;
      if (o.opc == CPUI_CBRANCH && o.n > 0 && o.in[0].space->getType() == IPTR_CONSTANT) hasCond = true;
    }
    Regs pre = hasCond ? regs : Regs{};
    auto rd = [&](const RawOp &o0, const RawOp &o1, int4 k) -> Val {
      if (k >= o0.n) return {};
      if (o0.in[k].space->getType() == IPTR_CONSTANT && o1.in[k].space->getType() == IPTR_CONSTANT)
        return {true, o0.in[k].offset, o1.in[k].offset, (int4)o0.in[k].size};
      if (o0.in[k].space == spc && o1.in[k].space == spc && ((o1.in[k].offset - o0.in[k].offset) & addrMask) == shift)
        return loadRo(o0.in[k].offset, o1.in[k].offset, (int4)o0.in[k].size);
      return readReg(regs, o0.in[k]);
    };
    for (size_t i = 0; i < ops0.size(); ++i) {
      const RawOp &o0 = ops0[i], &o1 = ops1[i];
      if (o0.opc == CPUI_BRANCH || o0.opc == CPUI_CBRANCH) {
        if (o0.opc == CPUI_BRANCH && o0.n > 0 && o0.in[0].space != arch->getConstantSpace() &&
            !(o0.in[0].space == spc && o0.in[0].offset == pc + (uintb)len))
          falls = false;
        continue;
      }
      if (o0.opc == CPUI_BRANCHIND || o0.opc == CPUI_RETURN) { falls = false; continue; }
      if (o0.opc == CPUI_CALL || o0.opc == CPUI_CALLIND) {
        uintb tgt = (o0.opc == CPUI_CALL && o0.n > 0 && o0.in[0].space == spc) ? o0.in[0].offset : 0;
        if (tgt != 0 && tgt == pc + (uintb)len) continue; // `call next; pop reg`
        clobberCall(regs);
        pushedAt = 0; // by the time the next instruction runs, the callee has taken it off the stack
        continue;
      }
      if (o0.opc == CPUI_STORE && o0.n >= 3) {
        Val val = rd(o0, o1, 2);
        if (isAddr(val) && val.a == pc + (uintb)len) { pushed = val; pushedAt = pc + (uintb)len; }
        continue;
      }
      if (!o0.hasOut) continue;
      Val r;
      int4 osz = (int4)o0.out.size;
      uintb omask = calc_mask(osz);
      Val va = o0.opc == CPUI_LOAD ? Val{} : rd(o0, o1, 0);
      Val vb = o0.n > 1 ? rd(o0, o1, 1) : Val{};
      if (o0.opc == CPUI_LOAD && o0.n >= 2) {
        if (pc == pushedAt && pushed.size == osz) { r = pushed; pushedAt = 0; }
        else if (isAddr(vb)) r = loadRo(vb.a, vb.b, osz);
      } else if (o0.opc == CPUI_COPY) {
        r = va;
      } else if (o0.opc == CPUI_INT_ZEXT && va.ok) {
        uintb m0 = calc_mask(o0.in[0].size);
        r = {true, (va.a & m0) & omask, (va.b & m0) & omask, osz};
      } else if (o0.opc == CPUI_INT_SEXT && va.ok) {
        r = {true, sign_extend(va.a, o0.in[0].size, osz) & omask, sign_extend(va.b, o0.in[0].size, osz) & omask, osz};
      } else if (o0.opc == CPUI_SUBPIECE && va.ok && vb.isNum()) {
        uintb sh = vb.a * 8;
        r = sh < 64 ? Val{true, (va.a >> sh) & omask, (va.b >> sh) & omask, osz} : Val{true, 0, 0, osz};
      } else if ((o0.opc == CPUI_INT_XOR || o0.opc == CPUI_INT_SUB) && o0.n >= 2 && o0.in[0].space == o0.in[1].space && o0.in[0].offset == o0.in[1].offset && o0.in[0].size == o0.in[1].size) {
        r = {true, 0, 0, osz};
      } else if (va.ok && vb.ok) {
        switch (o0.opc) {
        case CPUI_INT_ADD: r = {true, (va.a + vb.a) & omask, (va.b + vb.b) & omask, osz}; break;
        case CPUI_INT_SUB: r = {true, (va.a - vb.a) & omask, (va.b - vb.b) & omask, osz}; break;
        case CPUI_INT_OR:  r = {true, (va.a | vb.a) & omask, (va.b | vb.b) & omask, osz}; break;
        case CPUI_INT_AND: r = {true, (va.a & vb.a) & omask, (va.b & vb.b) & omask, osz}; break;
        case CPUI_INT_XOR: r = {true, (va.a ^ vb.a) & omask, (va.b ^ vb.b) & omask, osz}; break;
        case CPUI_INT_LEFT: if (vb.a < 64 && vb.b < 64) r = {true, (va.a << vb.a) & omask, (va.b << vb.b) & omask, osz}; break;
        case CPUI_INT_RIGHT: if (vb.a < 64 && vb.b < 64) { uintb m0 = calc_mask(o0.in[0].size); r = {true, ((va.a & m0) >> vb.a) & omask, ((va.b & m0) >> vb.b) & omask, osz}; } break;
        default: break;
        }
      } else if (!isCall) {
        switch (o0.opc) {
        case CPUI_INT_ADD: case CPUI_INT_SUB: case CPUI_INT_OR: case CPUI_INT_AND: case CPUI_INT_XOR: case CPUI_INT_MULT:
        case CPUI_INT_EQUAL: case CPUI_INT_NOTEQUAL: case CPUI_INT_LESS: case CPUI_INT_SLESS: case CPUI_INT_LESSEQUAL: case CPUI_INT_SLESSEQUAL:
          if (!va.ok && vb.isNum()) noteNum(vb.a);
          if (!vb.ok && va.isNum()) noteNum(va.a);
          break;
        default: break;
        }
      }
      if (o0.out.space != spc) writeReg(regs, o0.out, r);
      if (!isCall && (isReg(o0.out.space) || o0.out.space == spc)) {
        if (isAddr(r)) noteAddr(r.a);
        else if (r.isNum()) noteNum(r.a);
      }
    }
    if (hasCond) {
      for (auto it = regs.begin(); it != regs.end();) {
        auto s = pre.find(it->first);
        if (s == pre.end() || !(s->second == it->second)) it = regs.erase(it);
        else ++it;
      }
    }
  }

  void run(const Address &entry, const std::map<uintb, int4> &seen, const std::set<uintb> &targets)
  {
    Regs init;
    for (const TrackedContext &tc : arch->context->getTrackedSet(entry)) {
      if ((int4)tc.loc.size == addrSize && tc.loc.space->getType() == IPTR_PROCESSOR && (tc.val != 0 || arch->image->find(0) != nullptr))
        init[Place(tc.loc.space, tc.loc.offset)] = {true, tc.val, (tc.val + shift) & addrMask, addrSize};
    }
    Regs regs = init;
    uintb prevEnd = 0;
    for (const auto &kv : seen) {
      uintb pc = kv.first;
      if (pc != prevEnd || targets.count(pc) != 0) { regs = init; pushedAt = 0; }
      raw1.ops.clear();
      raw0.ops.clear();
      bool ok = true;
      try {
        // In this order: it leaves the context of `pc` (such as ARM's TMode) in SLEIGH's cache for the shifted one.
        arch->translate->oneInstruction(raw0, Address(spc, pc));
        ShiftGuard sg(arch, shift);
        arch->translate->oneInstruction(raw1, Address(spc, spc->wrapOffset(pc + shift)));
      } catch (const LowlevelError &) { ok = false; }
      bool falls = true;
      if (ok && raw0.ops.size() == raw1.ops.size()) {
        bool same = true;
        for (size_t i = 0; same && i < raw0.ops.size(); ++i) same = raw0.ops[i].opc == raw1.ops[i].opc;
        if (same) evalOps(regs, raw0.ops, raw1.ops, pc, kv.second, falls);
      }
      prevEnd = falls ? pc + (uintb)kv.second : 0;
    }
  }
};

/// Does this address contain an index, as in `table + i * 8`? Constant distances are no index.
/// What was itself read from memory, or came from a call, is taken as it is.
bool isIndexed(const Varnode *start)
{
  std::set<const Varnode *> seen;
  std::vector<const Varnode *> work{start};
  while (!work.empty()) {
    const Varnode *vn = work.back();
    work.pop_back();
    if (!vn->isWritten() || !seen.insert(vn).second) continue;
    if (seen.size() > 64) return true;
    const PcodeOp *op = vn->getDef();
    switch (op->code()) {
    case CPUI_LOAD:
    case CPUI_CALL:
    case CPUI_CALLIND:
      break;
    case CPUI_COPY:
    case CPUI_CAST:
    case CPUI_INDIRECT:
      work.push_back(op->getIn(0));
      break;
    case CPUI_MULTIEQUAL:
      for (int4 i = 0; i < op->numInput(); ++i) work.push_back(op->getIn(i));
      break;
    case CPUI_INT_ADD:
    case CPUI_PTRADD:
    case CPUI_PTRSUB:
      if (!op->getIn(1)->isConstant()) return true;
      work.push_back(op->getIn(0));
      break;
    default:
      return true;
    }
  }
  return false;
}

/// Does a computed jump go to a pointer as it was found, instead of to an entry of a table? That is
/// how a function ends in a call through a method table or a callback.
bool isPlainPointer(const Varnode *start)
{
  std::set<const Varnode *> seen;
  std::vector<const Varnode *> work{start};
  while (!work.empty()) {
    const Varnode *vn = work.back();
    work.pop_back();
    if (!vn->isWritten() || !seen.insert(vn).second) continue;
    if (seen.size() > 64) return false;
    const PcodeOp *op = vn->getDef();
    switch (op->code()) {
    case CPUI_CALL:
    case CPUI_CALLIND:
      break;
    case CPUI_COPY:
    case CPUI_CAST:
    case CPUI_INDIRECT:
      work.push_back(op->getIn(0));
      break;
    case CPUI_MULTIEQUAL:
      for (int4 i = 0; i < op->numInput(); ++i) work.push_back(op->getIn(i));
      break;
    case CPUI_LOAD:
      if (isIndexed(op->getIn(1))) return false;
      break;
    default:
      return false;
    }
  }
  return true;
}

struct FormatSpec {
  char ret;
  std::vector<char> fixed;
  size_t fmtIndex;
  bool isScanf;
  bool isWindows;
  int4 bits;
};

/// The C parser keeps its state in global variables.
std::mutex parseCMutex;

/// The usual printer output, noting which instructions each line of text was made from.
class LineRecorder : public EmitPrettyPrint {
  std::vector<std::set<Address>> lines;
  bool on = false;
  void note(const PcodeOp *op)
  {
    if (on && op != nullptr) lines.back().insert(op->getAddr());
  }
  void next(void)
  {
    if (on) lines.emplace_back();
  }

public:
  void begin(void)
  {
    lines.assign(1, {});
    on = true;
  }
  /// The lines since `begin`, by position in the text.
  const std::vector<std::set<Address>> &end(void)
  {
    on = false;
    return lines;
  }
  void tagLine(void) override
  {
    EmitPrettyPrint::tagLine();
    next();
  }
  void tagLine(int4 indent) override
  {
    EmitPrettyPrint::tagLine(indent);
    next();
  }
  int4 beginStatement(const PcodeOp *op) override
  {
    note(op);
    return EmitPrettyPrint::beginStatement(op);
  }
  void tagVariable(const string &name, syntax_highlight hl, const Varnode *vn, const PcodeOp *op) override
  {
    EmitPrettyPrint::tagVariable(name, hl, vn, op);
    note(op);
  }
  void tagOp(const string &name, syntax_highlight hl, const PcodeOp *op) override
  {
    EmitPrettyPrint::tagOp(name, hl, op);
    note(op);
  }
  void tagFuncName(const string &name, syntax_highlight hl, const Funcdata *fd, const PcodeOp *op) override
  {
    EmitPrettyPrint::tagFuncName(name, hl, fd, op);
    note(op);
  }
  void tagField(const string &name, syntax_highlight hl, const Datatype *ct, int4 off, const PcodeOp *op) override
  {
    EmitPrettyPrint::tagField(name, hl, ct, off, op);
    note(op);
  }
  void tagBitField(const string &name, syntax_highlight hl, const Datatype *ct, int4 id, const PcodeOp *op) override
  {
    EmitPrettyPrint::tagBitField(name, hl, ct, id, op);
    note(op);
  }
};

/// Gives access to the emitter of a printer, which only its subclasses may replace.
struct PrinterEmitter : public PrintLanguage {
  static Emit *&of(PrintLanguage *p) { return p->*(&PrinterEmitter::emit); }
};

/// The C printer, but an access that is larger than its variable says how large it is: `_0_8_` behind the
/// name, as for parts of variables. Ghidra only puts an underscore in front, which loses the width.
struct WidthPrinter : public PrintC {
  WidthPrinter(Architecture *a, const string &nm) : PrintC(a, nm) {}

protected:
  void pushMismatchSymbol(const Symbol *sym, int4 off, int4 sz, const Varnode *vn, const PcodeOp *op) override
  {
    if (off != 0) return PrintC::pushMismatchSymbol(sym, off, sz, vn, op);
    pushAtom(Atom(sym->getDisplayName() + "._0_" + std::to_string(sz) + "_", vartoken, EmitMarkup::var_color, op, vn));
  }
};

class WidthPrinterCapability : public PrintLanguageCapability {
public:
  WidthPrinterCapability(void)
  {
    name = "c-with-widths";
    isdefault = false;
  }
  PrintLanguage *buildLanguage(Architecture *a) override { return new WidthPrinter(a, name); }
};
WidthPrinterCapability widthPrinterCapability;

struct Session {
  ostringstream log;
  DocumentStorage store;
  std::unique_ptr<MemoryArchitecture> arch;
  std::map<uintb, bool> functions; // word address -> noreturn
  std::map<uintb, FormatSpec> formatFns; // word address -> format-string variadic spec
  std::map<uintb, std::vector<Address>> tables; // jump tables of the last function, by position of the jump
  std::set<uintb> cut; // those that were shortened
  bool used = false;
  bool locate = false;              // report where in the program every line of the result comes from
  LineRecorder *recorder = nullptr; // belongs to the printer
  string error;

  Address code(uintb addr) const { return Address(arch->getDefaultCodeSpace(), addr); }
  uintb bytes(const Address &a) const { return a.getOffset(); }
  Scope *global(void) const { return arch->symboltab->getGlobalScope(); }

  std::map<uintb, uint4> modes;             // the instruction set of functions, 1 for Thumb
  bool keepMode = false;                    // no symbols say where it changes within a function
  std::map<uintb, string> fixups, declared; // by address of the function

  /// How a function of a 16-bit program returns. Its callers have to know: a far return takes the
  /// segment from the stack too, and most functions remove their own parameters.
  struct Ending {
    bool known = false, far = false, helper = false;
    int4 removes = 0; // all bytes, with the return address
  };
  std::map<uintb, Ending> endings; // of the imports, and of what was looked at
  bool segmented = false;          // there are near and far calls
  bool unknownExtraPop = false;    // 32-bit x86 with unknown callee stack cleanup (Windows)
  std::set<uintb> externals;       // what the import slots point to
  uintb guardSlot = 0;             // pointer to the check of control flow guard
  int4 checkFixup = -1;            // instead of calls that only check something

  /// The first byte that is not a prefix, and the 16 bits behind it.
  bool opcode(uintb pc, uint1 &code, uint1 &next, uint4 &operand) const
  {
    uint1 b[8] = {0};
    try {
      arch->image->loadFill(b, 8, Address(arch->getDefaultCodeSpace(), pc));
    } catch (const LowlevelError &) {
      return false;
    }
    int4 i = 0;
    while (i < 4 && (b[i] == 0x26 || b[i] == 0x2e || b[i] == 0x36 || b[i] == 0x3e || (b[i] >= 0x64 && b[i] <= 0x67) || b[i] >= 0xf2 && b[i] <= 0xf3)) ++i;
    code = b[i];
    next = b[i + 1];
    operand = b[i + 1] | b[i + 2] << 8;
    return true;
  }

  /// Found by following the code to the first return. That depends on nothing but the program.
  Ending ending(uintb entry)
  {
    auto had = endings.find(entry);
    if (had != endings.end()) return had->second;
    AddrSpace *spc = arch->getDefaultCodeSpace();
    Ending result;
    FlowScan scan;
    std::set<uintb> seen;
    std::vector<uintb> work{entry};
    uint1 begin = 0, second = 0;
    uint4 rest = 0;
    // A function that starts with taking the return address from the stack puts it back where it likes.
    if (!opcode(entry, begin, second, rest) || (begin >= 0x58 && begin <= 0x5f) || begin == 0x8f) work.clear();
    while (!work.empty() && !result.known && seen.size() < 20000) {
      uintb pc = work.back();
      work.pop_back();
      while (seen.size() < 20000 && seen.insert(pc).second) {
        int4 len;
        scan.reset();
        try {
          len = arch->translate->oneInstruction(scan, Address(spc, pc));
        } catch (const UnimplError &e) {
          len = e.instruction_length;
        } catch (const LowlevelError &) {
          break;
        }
        if (len <= 0) break;
        if (scan.ret) {
          uint1 code = 0, next = 0;
          uint4 operand = 0;
          if (!opcode(pc, code, next, operand)) break;
          result.known = true;
          result.far = code == 0xca || code == 0xcb || code == 0xcf;
          result.removes = (result.far ? 4 : 2) + (code == 0xca || code == 0xc2 ? operand : 0) + (code == 0xcf ? 2 : 0);
          break;
        }
        for (uintb t : scan.cbranch) work.push_back(t);
        for (uintb t : scan.branch) {
          auto other = endings.find(t); // a jump to an import
          if (other != endings.end() && other->second.known) result = other->second;
          else work.push_back(t);
        }
        if (!scan.falls || result.known) break;
        pc += len;
      }
    }
    endings[entry] = result;
    return result;
  }

  /// Whether `target` is an import that never returns, or a jump to one.
  bool endsProgram(uintb target) const
  {
    uint1 b[6];
    try {
      arch->image->loadFill(b, 6, Address(arch->getDefaultCodeSpace(), target));
      if (b[0] == 0xff && b[1] == 0x25) {
        auto slot = arch->extSlots.find((uintb)b[2] | (uintb)b[3] << 8 | (uintb)b[4] << 16 | (uintb)b[5] << 24);
        if (slot != arch->extSlots.end()) target = slot->second;
      }
    } catch (const LowlevelError &) {
    }
    auto f = functions.find(target);
    return f != functions.end() && f->second && externals.count(target) != 0;
  }

  /// How many bytes a 32-bit x86 function removes from the stack, if all its `ret` agree, and whether
  /// it is a helper that moves the stack pointer of its caller (`__EH_prolog`, `_alloca_probe`).
  ///
  /// The answer is kept, so it may only depend on the file and its imports: what else is known
  /// (functions that never return, say) differs from one worker to the next while they run.
  Ending ending32(uintb entry)
  {
    auto had = endings.find(entry);
    if (had != endings.end()) return had->second;
    Ending &result = endings[entry];
    uint1 code = 0, next = 0;
    uint4 operand = 0;
    if (!opcode(entry, code, next, operand)) return result;
    // It starts by taking its return address from the stack.
    if ((code >= 0x58 && code <= 0x5f) || code == 0x8f) {
      result.helper = true;
      return result;
    }
    AddrSpace *spc = arch->getDefaultCodeSpace();
    FlowScan scan;
    std::set<uintb> seen;
    std::vector<uintb> work{entry};
    int4 agreed = 0, fsWrites = 0;
    bool conflict = false, swaps = false;
    auto ends = [&](int4 removes) {
      if (removes < 4 || (agreed != 0 && agreed != removes)) conflict = true;
      agreed = removes;
    };
    while (!work.empty() && !conflict) {
      uintb pc = work.back();
      work.pop_back();
      uint1 before = 0;
      while (!conflict && seen.insert(pc).second) {
        uint1 raw = 0;
        int4 len;
        if (seen.size() > 20000 || !opcode(pc, code, next, operand)) {
          conflict = true;
          break;
        }
        scan.reset();
        try {
          arch->image->loadFill(&raw, 1, Address(spc, pc));
          len = arch->translate->oneInstruction(scan, Address(spc, pc));
        } catch (const UnimplError &e) {
          len = e.instruction_length;
        } catch (const LowlevelError &) {
          break;
        }
        // `int3`, `ud2` and `int 0x29` (`__fastfail`)
        if (len <= 0 || code == 0xcc || (code == 0x0f && next == 0x0b) || (code == 0xcd && next == 0x29)) break;
        if (raw == 0x64 && (code == 0xa3 || code == 0x89)) ++fsWrites; // `mov fs:[0], reg`
        if (code == 0x94) swaps = true;                                // `xchg eax, esp`
        if (scan.ret) {
          if (code == 0xc3 && ((before >= 0x50 && before <= 0x57) || before == 0xff)) swaps = true; // `push reg; ret`
          ends(code == 0xc2 ? 4 + (int4)operand : code == 0xc3 ? 4 : 0);
          break;
        }
        work.insert(work.end(), scan.cbranch.begin(), scan.cbranch.end());
        work.insert(work.end(), scan.branch.begin(), scan.branch.end());
        for (const VarnodeData &v : scan.indirect) {
          auto slot = v.space == spc ? arch->extSlots.find(v.offset) : arch->extSlots.end();
          if (slot == arch->extSlots.end()) continue;
          const Funcdata *import = global()->queryFunction(Address(spc, slot->second));
          int4 pops = import != nullptr ? import->getFuncProto().getExtraPop() : ProtoModel::extrapop_unknown;
          auto known = endings.find(slot->second);
          ends(pops != ProtoModel::extrapop_unknown ? pops : known != endings.end() && known->second.known ? known->second.removes : 0);
        }
        before = code;
        if (!scan.falls || std::any_of(scan.calls.begin(), scan.calls.end(), [&](uintb t) { return endsProgram(t); })) break;
        pc += len;
      }
    }
    // Small functions that end with another stack pointer, or leave an exception frame behind.
    result.helper = (swaps || fsWrites == 1) && seen.size() <= 40;
    result.known = !result.helper && !conflict && agreed != 0;
    result.removes = result.known ? agreed : 0;
    return result;
  }
  ProtoModel *model(bool far) const { return arch->getModel(far ? "__stdcall16far" : "__stdcall16near"); }

  /// The instruction at `pc` calls `target`, or something unknown.
  FuncProto *callingConvention(uintb pc, const uintb *target)
  {
    uint1 code = 0, next = 0;
    uint4 operand = 0;
    if (!opcode(pc, code, next, operand)) return nullptr;
    Ending e;
    if (target != nullptr) e = ending(*target);
    if (!e.known) e.far = code == 0x9a || code == 0xea || (code == 0xff && ((next >> 3 & 7) == 3 || (next >> 3 & 7) == 5));
    ProtoModel *m = model(e.far);
    if (m == nullptr) return nullptr;
    Funcdata *fd = target == nullptr ? nullptr : global()->queryFunction(Address(arch->getDefaultCodeSpace(), *target));
    std::unique_ptr<FuncProto> proto(new FuncProto());
    if (fd != nullptr && fd->getFuncProto().isInputLocked()) proto->copy(fd->getFuncProto());
    else proto->setInternal(m, arch->types->getTypeVoid());
    if (fd != nullptr) proto->copyFlowEffects(fd->getFuncProto());
    if (e.known) proto->setExtraPop(e.removes);
    return proto.release();
  }

  /// How many bytes a function with a declaration removes from the stack. The decompiler leaves that
  /// open on 32-bit Windows. Its own code says it best, and of an import the parameters do.
  void applyDeclaredExtraPop(const Address &a, const string &text)
  {
    Funcdata *fd = unknownExtraPop ? global()->queryFunction(a) : nullptr;
    if (fd == nullptr) return;
    FuncProto &fp = fd->getFuncProto();
    if (!fp.isInputLocked() || fp.isDotdotdot() || fp.getExtraPop() != ProtoModel::extrapop_unknown) return;
    Ending e = ending32(a.getOffset());
    if (e.known) {
      fp.setExtraPop(e.removes);
    } else if (!e.helper && text.find(" __stdcall ") != string::npos) {
      int4 end = 4;
      for (int4 i = 0; i < fp.numParams(); ++i) {
        const ProtoParameter *p = fp.getParam(i);
        if (p->getAddress().getSpace()->getType() != IPTR_SPACEBASE) continue;
        end = std::max(end, ((int4)p->getAddress().getOffset() + p->getSize() + 3) & ~3);
      }
      fp.setExtraPop(end);
    }
  }
  /// `__security_check_cookie`: compares ECX with a variable and returns, or never does. No register changes.
  bool isCookieCheck32(uintb tgt) const
  {
    uint1 b[12] = {0};
    try {
      arch->image->loadFill(b, 12, Address(arch->getDefaultCodeSpace(), tgt));
    } catch (const LowlevelError &) {
      return false;
    }
    if (b[0] != 0x3b || b[1] != 0x0d) return false;
    if (b[6] == 0xf2 && b[7] == 0x75 && b[8] == 0x02 && b[9] == 0xf2 && b[10] == 0xc3) return true; // with the prefixes of MPX
    if (b[6] != 0x75) return false;
    if (b[7] == 0x03 && b[8] == 0xc2 && b[9] == 0x00 && b[10] == 0x00) return true;
    if (b[7] == 0x02 && b[8] == 0xf3 && b[9] == 0xc3) return true;
    if (b[7] == 0x01 && b[8] == 0xc3) return true;
    return false;
  }

  /// Replace what is known about a function by what was said about it.
  void renew(const Address &a)
  {
    Funcdata *old = global()->queryFunction(a);
    if (old == nullptr) return;
    string name = old->getName();
    global()->removeSymbol(old->getSymbol());
    Funcdata *fd = global()->addFunction(a, name)->getFunction();
    auto f = functions.find(a.getOffset());
    if (f != functions.end() && f->second) fd->getFuncProto().setNoReturn(true);
    auto x = fixups.find(a.getOffset());
    if (x != fixups.end()) {
      int4 id = arch->pcodeinjectlib->getPayloadId(InjectPayload::CALLFIXUP_TYPE, x->second);
      if (id >= 0) fd->getFuncProto().setInjectId(id);
    }
    auto d = declared.find(a.getOffset());
    if (d != declared.end()) {
      std::lock_guard<std::mutex> lock(parseCMutex);
      istringstream in(d->second);
      parse_C(arch.get(), in);
      applyDeclaredExtraPop(a, d->second);
    }
  }
};

template <typename F> int guard(Session *s, F f)
{
  try {
    f();
    return 0;
  } catch (const LowlevelError &e) {
    s->error = e.explain;
  } catch (const DecoderError &e) {
    s->error = e.explain;
  } catch (const std::exception &e) {
    s->error = e.what();
  } catch (...) {
    s->error = "unknown decompiler exception";
  }
  if (s->error.empty()) s->error = "unspecified decompiler error";
  return -1;
}

Datatype *specType(Architecture *arch, char c, int4 bits, bool windows)
{
  TypeFactory *tf = arch->types;
  int4 ptrSize = arch->getDefaultCodeSpace()->getAddrSize();
  auto ptrTo = [&](Datatype *base) { return tf->getTypePointer(ptrSize, base, 1); };
  switch (c) {
  case 'v': return tf->getTypeVoid();
  case 'i': return tf->getBase(bits < 32 ? 2 : 4, TYPE_INT);
  case 'u': return tf->getBase(bits < 32 ? 2 : 4, TYPE_UINT);
  case 'l': return tf->getBase((bits >= 64 && !windows) ? 8 : 4, TYPE_INT);
  case 'z': return tf->getBase(bits >= 64 ? 8 : (bits < 32 ? 2 : 4), TYPE_UINT);
  case 'q': return tf->getBase(8, TYPE_INT);
  case 'd': return tf->getBase(8, TYPE_FLOAT);
  case 's': return ptrTo(tf->getBase(1, TYPE_INT));
  case 'w': return ptrTo(tf->getBase(windows ? 2 : 4, TYPE_UINT));
  default: return ptrTo(tf->getTypeVoid());
  }
}

bool resolveConstAddr(const Varnode *vn, AddrSpace *spc, MemoryImage *img, uintb &out, int depth = 0)
{
  if (vn == nullptr || depth > 6) return false;
  if (vn->isConstant()) {
    out = AddrSpace::addressToByte(vn->getOffset(), spc->getWordSize());
    return true;
  }
  if (!vn->isWritten()) return false;
  const PcodeOp *def = vn->getDef();
  switch (def->code()) {
  case CPUI_COPY:
  case CPUI_CAST:
  case CPUI_INT_ZEXT:
  case CPUI_INT_SEXT:
    return resolveConstAddr(def->getIn(0), spc, img, out, depth + 1);
  case CPUI_PTRSUB:
    if (def->getIn(0)->isConstant() && def->getIn(0)->getOffset() == 0 && def->getIn(1)->isConstant()) {
      out = AddrSpace::addressToByte(def->getIn(1)->getOffset(), spc->getWordSize());
      return true;
    }
    return false;
  case CPUI_LOAD: {
    if (img == nullptr || def->numInput() < 2) return false;
    uintb ptrAddr = 0;
    if (!resolveConstAddr(def->getIn(1), spc, img, ptrAddr, depth + 1)) return false;
    if (!isReadonlyAddr(img, ptrAddr)) return false;
    int4 sz = vn->getSize();
    if (sz != 4 && sz != 8) return false;
    uint1 buf[8] = {0};
    try {
      img->loadFill(buf, sz, Address(spc, ptrAddr));
    } catch (...) {
      return false;
    }
    uintb v = 0;
    bool big = spc->isBigEndian();
    for (int4 i = 0; i < sz; ++i) {
      v = (v << 8) | buf[big ? i : (sz - 1 - i)];
    }
    out = v;
    return true;
  }
  case CPUI_INT_ADD: {
    uintb a = 0, b = 0;
    if (resolveConstAddr(def->getIn(0), spc, img, a, depth + 1) && resolveConstAddr(def->getIn(1), spc, img, b, depth + 1)) {
      out = a + b;
      return true;
    }
    return false;
  }
  default:
    return false;
  }
}

bool isReadonlyAddr(const MemoryImage *img, uintb off)
{
  const Segment *seg = img->find(off);
  if (seg == nullptr) return false;
  if (seg->readonly) return true;
  for (const auto &c : img->constant)
    if (c.second != 0 && off >= c.first && off - c.first < c.second) return true;
  return false;
}

bool readReadonlyWideString(const MemoryImage *img, uintb addr, size_t wcharSize, bool bigEndian, string &out)
{
  out.clear();
  if ((wcharSize != 2 && wcharSize != 4) || !isReadonlyAddr(img, addr)) return false;
  for (size_t i = 0; i < 1024; ++i) {
    uint32_t ch = 0;
    for (size_t b = 0; b < wcharSize; ++b) {
      const Segment *seg = img->find(addr + i * wcharSize + b);
      if (seg == nullptr) return false;
      uintb rel = addr + i * wcharSize + b - seg->addr;
      uint1 byte = rel < seg->bytes.size() ? seg->bytes[rel] : 0;
      if (bigEndian) ch = (ch << 8) | byte;
      else ch |= (uint32_t)byte << (8 * b);
    }
    if (ch == 0) return !out.empty();
    if (ch > 0x7e || (ch < 0x20 && ch != '\t' && ch != '\n' && ch != '\r')) return false;
    out.push_back((char)ch);
  }
  return false;
}

string trimType(const string &s)
{
  size_t a = 0, b = s.size();
  while (a < b && (s[a] == ' ' || s[a] == '\t')) ++a;
  while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t')) --b;
  return s.substr(a, b - a);
}

Datatype *resolveType(MemoryArchitecture *arch, const string &raw, int depth = 0)
{
  if (depth > 10) return nullptr;
  string s = trimType(raw);
  while (true) {
    if (s.compare(0, 6, "const ") == 0) s = trimType(s.substr(6));
    else if (s.compare(0, 9, "volatile ") == 0) s = trimType(s.substr(9));
    else if (s.compare(0, 9, "restrict ") == 0) s = trimType(s.substr(9));
    else break;
  }
  if (s.empty()) return nullptr;
  TypeFactory *tf = arch->types;
  int4 ptrSize = arch->getDefaultCodeSpace()->getAddrSize();
  uint4 wordSize = arch->getDefaultDataSpace()->getWordSize();
  // Trailing array dimension: `T[N]`
  if (s.back() == ']') {
    size_t lb = s.rfind('[');
    if (lb == string::npos || lb == 0) return nullptr;
    string numStr = trimType(s.substr(lb + 1, s.size() - lb - 2));
    if (numStr.empty()) return nullptr;
    unsigned long long count = 0;
    for (char c : numStr) {
      if (c < '0' || c > '9') return nullptr;
      count = count * 10 + (unsigned long long)(c - '0');
      if (count > 1000000) return nullptr;
    }
    if (count == 0) return nullptr;
    Datatype *elem = resolveType(arch, s.substr(0, lb), depth + 1);
    if (elem == nullptr || elem->getSize() <= 0) return nullptr;
    return tf->getTypeArray((int4)count, elem);
  }
  // Trailing pointer or reference: `T *` / `T &`
  if (s.back() == '*' || s.back() == '&') {
    string baseStr = trimType(s.substr(0, s.size() - 1));
    Datatype *base = resolveType(arch, baseStr, depth + 1);
    if (base == nullptr) base = tf->getTypeVoid();
    return tf->getTypePointer(ptrSize, base, wordSize);
  }
  // Strip C tag prefixes (`struct Foo`, `union Bar`, `enum Baz`)
  if (s.compare(0, 7, "struct ") == 0) s = trimType(s.substr(7));
  else if (s.compare(0, 6, "union ") == 0) s = trimType(s.substr(6));
  else if (s.compare(0, 5, "enum ") == 0) s = trimType(s.substr(5));

  if (s == "void") return tf->getTypeVoid();
  if (s == "bool" || s == "_Bool") return tf->getBase(1, TYPE_BOOL);
  if (s == "char" || s == "signed char" || s == "int8_t" || s == "int1") return tf->getBase(1, TYPE_INT);
  if (s == "unsigned char" || s == "uint8_t" || s == "uint1") return tf->getBase(1, TYPE_UINT);
  if (s == "short" || s == "short int" || s == "int16_t" || s == "int2") return tf->getBase(2, TYPE_INT);
  if (s == "unsigned short" || s == "uint16_t" || s == "uint2" || s == "wchar2") return tf->getBase(2, TYPE_UINT);
  if (s == "int" || s == "int32_t" || s == "int4") return tf->getBase(4, TYPE_INT);
  if (s == "unsigned int" || s == "unsigned" || s == "uint32_t" || s == "uint4" || s == "wchar4") return tf->getBase(4, TYPE_UINT);
  if (s == "long long" || s == "int64_t" || s == "int8") return tf->getBase(8, TYPE_INT);
  if (s == "unsigned long long" || s == "uint64_t" || s == "uint8") return tf->getBase(8, TYPE_UINT);
  if (s == "long") return tf->getBase(ptrSize >= 8 ? 8 : 4, TYPE_INT);
  if (s == "unsigned long" || s == "size_t") return tf->getBase(ptrSize >= 8 ? 8 : 4, TYPE_UINT);
  if (s == "ssize_t" || s == "ptrdiff_t") return tf->getBase(ptrSize >= 8 ? 8 : 4, TYPE_INT);
  if (s == "float" || s == "float4") return tf->getBase(4, TYPE_FLOAT);
  if (s == "double" || s == "float8") return tf->getBase(8, TYPE_FLOAT);
  if (s == "wchar_t") return tf->getBase(2, TYPE_UINT);
  return tf->findByName(s);
}

bool readReadonlyCString(const MemoryImage *img, uintb addr, string &out)
{
  out.clear();
  if (!isReadonlyAddr(img, addr)) return false;
  for (size_t i = 0; i < 1024; ++i) {
    const Segment *seg = img->find(addr + i);
    if (seg == nullptr) return false;
    uintb rel = addr + i - seg->addr;
    uint1 b = rel < seg->bytes.size() ? seg->bytes[rel] : 0;
    if (b == 0) return !out.empty();
    if (b < 0x20 && b != '\t' && b != '\n' && b != '\r') return false;
    out.push_back((char)b);
  }
  return false;
}

bool parseFormatArgs(const string &fmt, const FormatSpec &fs, Architecture *arch, std::vector<Datatype *> &args)
{
  TypeFactory *tf = arch->types;
  int4 ptrSize = arch->getDefaultCodeSpace()->getAddrSize();
  Datatype *voidPtr = tf->getTypePointer(ptrSize, tf->getTypeVoid(), 1);
  Datatype *charPtr = tf->getTypePointer(ptrSize, tf->getBase(1, TYPE_INT), 1);
  Datatype *intT = tf->getBase(fs.bits < 32 ? 2 : 4, TYPE_INT);
  Datatype *uintT = tf->getBase(fs.bits < 32 ? 2 : 4, TYPE_UINT);
  Datatype *longT = tf->getBase((fs.bits >= 64 && !fs.isWindows) ? 8 : 4, TYPE_INT);
  Datatype *ulongT = tf->getBase((fs.bits >= 64 && !fs.isWindows) ? 8 : 4, TYPE_UINT);
  Datatype *int64T = tf->getBase(8, TYPE_INT);
  Datatype *uint64T = tf->getBase(8, TYPE_UINT);
  Datatype *sizeT = tf->getBase(fs.bits >= 64 ? 8 : (fs.bits < 32 ? 2 : 4), TYPE_UINT);
  Datatype *ssizeT = tf->getBase(fs.bits >= 64 ? 8 : (fs.bits < 32 ? 2 : 4), TYPE_INT);
  Datatype *doubleT = tf->getBase(8, TYPE_FLOAT);

  for (size_t i = 0; i < fmt.size(); ++i) {
    if (fmt[i] != '%') continue;
    ++i;
    if (i >= fmt.size()) return false;
    if (fmt[i] == '%') continue;

    bool suppress = false;
    if (fs.isScanf) {
      if (fmt[i] == '*') {
        suppress = true;
        ++i;
      }
      while (i < fmt.size() && fmt[i] >= '0' && fmt[i] <= '9') ++i;
    } else {
      while (i < fmt.size() && std::strchr("-+ #0'", fmt[i]) != nullptr) ++i;
      if (i < fmt.size() && fmt[i] == '*') {
        args.push_back(intT);
        ++i;
      } else {
        while (i < fmt.size() && fmt[i] >= '0' && fmt[i] <= '9') ++i;
      }
      if (i < fmt.size() && fmt[i] == '.') {
        ++i;
        if (i < fmt.size() && fmt[i] == '*') {
          args.push_back(intT);
          ++i;
        } else {
          while (i < fmt.size() && fmt[i] >= '0' && fmt[i] <= '9') ++i;
        }
      }
    }
    if (i >= fmt.size()) return false;
    int lenMod = 0; // 1 = l, 2 = ll/j, 3 = z/t
    if (fmt[i] == 'h') {
      ++i;
      if (i < fmt.size() && fmt[i] == 'h') ++i;
    } else if (fmt[i] == 'l') {
      ++i;
      if (i < fmt.size() && fmt[i] == 'l') {
        lenMod = 2;
        ++i;
      } else {
        lenMod = 1;
      }
    } else if (fmt[i] == 'j') {
      lenMod = 2;
      ++i;
    } else if (fmt[i] == 'z' || fmt[i] == 't') {
      lenMod = 3;
      ++i;
    } else if (fmt[i] == 'L') {
      ++i;
    }
    if (i >= fmt.size()) return false;
    char spec = fmt[i];
    if (fs.isScanf) {
      if (spec == '[') {
        ++i;
        if (i < fmt.size() && fmt[i] == '^') ++i;
        if (i < fmt.size() && fmt[i] == ']') ++i;
        while (i < fmt.size() && fmt[i] != ']') ++i;
        if (i >= fmt.size()) return false;
      } else if (std::strchr("diuoxXfFeEgGaAcspn", spec) == nullptr) {
        return false;
      }
      if (!suppress) args.push_back((spec == 's' || spec == 'c' || spec == '[') ? charPtr : voidPtr);
      continue;
    }
    switch (spec) {
    case 'd':
    case 'i':
      args.push_back(lenMod == 2 ? int64T : (lenMod == 3 ? ssizeT : (lenMod == 1 ? longT : intT)));
      break;
    case 'u':
    case 'o':
    case 'x':
    case 'X':
      args.push_back(lenMod == 2 ? uint64T : (lenMod == 3 ? sizeT : (lenMod == 1 ? ulongT : uintT)));
      break;
    case 'c':
      args.push_back(intT);
      break;
    case 'f':
    case 'F':
    case 'e':
    case 'E':
    case 'g':
    case 'G':
    case 'a':
    case 'A':
      args.push_back(doubleT);
      break;
    case 's':
      args.push_back(lenMod == 1 ? voidPtr : charPtr);
      break;
    case 'p':
    case 'n':
      args.push_back(voidPtr);
      break;
    default:
      return false;
    }
    if (args.size() > 16) return false;
  }
  return !args.empty();
}

typedef void (*EmitFn)(void *ctx, int kind, uint64_t value, const char *text, size_t len);
enum Kind { K_CODE = 0, K_WARNING = 1, K_CALL = 2, K_NORETURN = 3, K_INSNS = 4, K_END = 5, K_DECISIONS = 6, K_INDIRECT = 7, K_THUNK = 8, K_JUMP = 9, K_GLOBALS = 10, K_TAIL = 11, K_LOOKUP = 12, K_RANGE = 13, K_RANGE_END = 14, K_LINE = 15, K_AT = 16, K_PLACE = 17, K_ADDR = 18, K_NUM = 19 };

} // namespace

/// Is the invalid instruction at this address one that compilers and C libraries use to stop the
/// program? Called by the decompiler, see PATCHES in build.rs. A function does not start with one,
/// and memory that the file does not fill holds none.
namespace ghidra {
bool bs_stops(const Funcdata &data, const Address &addr)
{
  const auto *arch = dynamic_cast<const MemoryArchitecture *>(data.getArch());
  if (arch == nullptr || addr == data.getAddress() || addr.getSpace() != arch->getDefaultCodeSpace()) return false;
  const uintb at = addr.getOffset();
  const Segment *s = arch->image->find(at);
  const int4 size = arch->family == MemoryArchitecture::RISCV ? 2 : 4;
  if (s == nullptr || at - s->addr + size > s->bytes.size()) return false;
  switch (arch->family) {
  case MemoryArchitecture::POWERPC: return wordAt(arch, at, 4) == 0; // .long 0
  case MemoryArchitecture::RISCV: return wordAt(arch, at, 2) == 0 || wordAt(arch, at, 4) == 0xc0001073; // unimp
  default: return false;
  }
}
} // namespace ghidra

// printc.cc registers the C printer from a static object. Linkers only keep that object file if
// something refers to it, so refer to its constructor.
static PrintLanguage *make_printer(Architecture *a) { return new PrintC(a); }
PrintLanguage *(*volatile bs_keep_printer)(Architecture *) = make_printer;

extern "C" {

Session *bs_new(const char *id, const char *pspec, size_t pn, const char *cspec, size_t cn, const uint8_t *sla, size_t sn)
{
  static std::once_flag started;
  Session *s = new Session();
  guard(s, [&] {
    std::call_once(started, [] {
      AttributeId::initialize();
      ElementId::initialize();
      CapabilityPoint::initializeAll();
      ArchitectureCapability::sortCapabilities();
    });
    s->arch.reset(new MemoryArchitecture(id, &s->log));
    s->arch->pspec.assign(pspec, pn);
    s->arch->cspec.assign(cspec, cn);
    s->arch->sla.assign(sla, sla + sn);
  });
  return s;
}
void bs_free(Session *s) { delete s; }
const char *bs_error(Session *s) { return s->error.c_str(); }
void bs_add_truncation(Session *s, const char *xml) { s->arch->truncations.push_back(xml); }

void bs_add_segment(Session *s, uint64_t addr, uint64_t size, const uint8_t *data, size_t n, int readonly)
{
  s->arch->image->segs.push_back(Segment{addr, size, std::vector<uint1>(data, data + n), readonly != 0});
}

void bs_add_constant(Session *s, uint64_t addr, uint64_t size) { s->arch->image->constant.push_back({addr, size}); }
void bs_add_reloc(Session *s, uint64_t addr, uint64_t size) { s->arch->image->relocs.push_back({addr, size}); }

/// To be called before `bs_init`.
void bs_locate(Session *s) { s->locate = true; }

int bs_init(Session *s)
{
  if (!s->error.empty()) return -1;
  return guard(s, [&] {
    auto &segs = s->arch->image->segs;
    std::sort(segs.begin(), segs.end(), [](const Segment &a, const Segment &b) { return a.addr < b.addr; });
    auto &rels = s->arch->image->relocs;
    std::sort(rels.begin(), rels.end());
    s->arch->init(s->store);
    s->arch->setPrintLanguage("c-with-widths");
    s->arch->addrShift = pickShift(s->arch->image, s->arch->getDefaultCodeSpace());
    // Whoever reads the result takes an int to have 32 bits. On processors with a smaller one, the
    // decompiler would rely on arithmetic that wraps around sooner, and not say so with a cast.
    struct Open : CastStrategy {
      static int4 &size(CastStrategy &c) { return c.*(&Open::promoteSize); }
    };
    int4 &size = Open::size(*s->arch->print->getCastStrategy());
    size = std::max(size, 4);
    s->arch->readonlypropagate = true;
    PrintLanguage *p = s->arch->print;
    if (s->locate) {
      Emit *&emitter = PrinterEmitter::of(p);
      s->recorder = new LineRecorder();
      delete emitter;
      emitter = s->recorder;
      p->setCommentStyle("c"); // the emitter knows how to continue a comment
    }
    p->setMaxLineSize(10000);
    p->setIndentIncrement(1);
    p->setNamespaceStrategy(PrintLanguage::NO_NAMESPACES);
    p->setInstructionComment(0);
    p->setHeaderComment(0);
    s->segmented = s->arch->getDefaultCodeSpace()->getAddrSize() == 4 && s->arch->getModel("__stdcall16far") != nullptr;
    if (s->segmented) s->model(true)->setPrintInDecl(false);
    s->unknownExtraPop = !s->segmented && s->arch->getDefaultCodeSpace()->getAddrSize() == 4 && s->arch->defaultfp != nullptr &&
      s->arch->defaultfp->getExtraPop() == ProtoModel::extrapop_unknown && s->arch->archid.compare(0, 10, "x86:LE:32:") == 0;
    if (s->unknownExtraPop) {
      std::lock_guard<std::mutex> lock(parseCMutex);
      s->checkFixup = s->arch->pcodeinjectlib->manualCallFixup("compiler_check", "ESP = ESP + 4;");
    }
  });
}

/// Tell how a function returns that is not part of the program. `removes`: the bytes it takes from the
/// stack, with the return address, or 0 if that is not known.
int bs_set_ending(Session *s, uint64_t addr, int is_far, int removes)
{
  return guard(s, [&] {
    if (!s->segmented && !s->unknownExtraPop) return;
    Session::Ending e;
    e.known = removes > 0;
    e.far = is_far != 0;
    e.removes = removes;
    s->endings[s->code(addr).getOffset()] = e;
  });
}

/// The pointer through which a 32-bit Windows program calls the check of control flow guard. The check
/// gets the target of the next call in ECX and changes nothing.
int bs_set_guard_check(Session *s, uint64_t slot)
{
  return guard(s, [&] {
    if (!s->unknownExtraPop) return;
    s->guardSlot = s->code(slot).getOffset();
  });
}

/// 1 when the address space can hold the given byte address
int bs_address_ok(Session *s, uint64_t addr)
{
  AddrSpace *spc = s->arch->getDefaultCodeSpace();
  return addr <= spc->getHighest();
}

int bs_add_function(Session *s, uint64_t addr, int noreturn, const char *fixup)
{
  return guard(s, [&] {
    Address a = s->code(addr);
    Funcdata *fd = s->global()->queryFunction(a);
    if (fd == nullptr) {
      string name;
      s->arch->nameFunction(a, name);
      fd = s->global()->addFunction(a, name)->getFunction();
    }
    if (noreturn) fd->getFuncProto().setNoReturn(true);
    if (fixup != nullptr && *fixup != 0) {
      int4 id = s->arch->pcodeinjectlib->getPayloadId(InjectPayload::CALLFIXUP_TYPE, fixup);
      if (id >= 0) fd->getFuncProto().setInjectId(id);
      s->fixups[a.getOffset()] = fixup;
    }
    bool &nr = s->functions[a.getOffset()];
    if (noreturn) nr = true;
  });
}

/// Declare that the pointer stored at `slot` is filled by the OS loader with `target`.
int bs_add_import_slot(Session *s, uint64_t slot, uint64_t target)
{
  return guard(s, [&] {
    Address a = s->code(slot);
    ostringstream n;
    n << "slot_" << hex << slot;
    s->global()->addExternalRef(a, s->code(target), n.str());
    s->arch->extSlots[a.getOffset()] = s->code(target).getOffset();
    s->externals.insert(s->code(target).getOffset());
  });
}

int bs_set_context(Session *s, const char *var, uint64_t addr, uint32_t value)
{
  return guard(s, [&] {
    s->arch->context->setVariable(var, s->code(addr), value);
    // SLEIGH caches both decoded instructions and the last context range without watching ContextDatabase.
    if (auto *sl = dynamic_cast<const MemorySleigh *>(s->arch->translate)) sl->invalidate();
    if (std::strcmp(var, "TMode") == 0) s->modes[s->code(addr).getOffset()] = value;
  });
}

/// Only calls and returns change between ARM and Thumb, so that a function is read in the state it starts in,
/// up to where its code runs on into another function.
void bs_keep_mode(Session *s) { s->keepMode = true; }

int bs_get_context(Session *s, const char *var, uint64_t addr, uint32_t *value)
{
  return guard(s, [&] { *value = s->arch->context->getVariable(var, s->code(addr)); });
}

/// Assume a register holds a constant on entry to the function at `addr`.
int bs_set_entry_register(Session *s, uint64_t addr, const char *reg, uint64_t value)
{
  return guard(s, [&] {
    Address a = s->code(addr);
    TrackedSet set = s->arch->context->getTrackedSet(a);
    const VarnodeData &loc = s->arch->translate->getRegister(reg);
    set.erase(std::remove_if(set.begin(), set.end(), [&](const TrackedContext &t) { return t.loc == loc; }), set.end());
    set.emplace_back();
    set.back().loc = loc;
    set.back().val = value;
    s->arch->context->createSet(a, a + 1) = set;
  });
}
int bs_add_format_fn(Session *s, uint64_t addr, const char *sig, size_t fmt_index, int is_scanf, int is_windows, int bits)
{
  return guard(s, [&] {
    if (sig == nullptr || sig[0] == 0 || sig[1] != '(') return;
    FormatSpec fs;
    fs.ret = sig[0];
    for (size_t i = 2; sig[i] != 0 && sig[i] != ')'; ++i) {
      if (sig[i] != 'v' && sig[i] != '.') fs.fixed.push_back(sig[i]);
    }
    fs.fmtIndex = fmt_index;
    fs.isScanf = is_scanf != 0;
    fs.isWindows = is_windows != 0;
    fs.bits = bits;
    s->formatFns[s->code(addr).getOffset()] = fs;
  });
}

int bs_add_enum(Session *s, const char *name, uint32_t size, const char **names, const int64_t *vals, size_t n)
{
  return guard(s, [&] {
    if (name == nullptr || *name == 0 || n == 0) return;
    TypeFactory *tf = s->arch->types;
    if (tf->findByName(name) != nullptr) return;
    TypeEnum *te = tf->getTypeEnum(name);
    if (te == nullptr) return;
    map<uintb, string> nmap;
    for (size_t i = 0; i < n; ++i) {
      if (names[i] == nullptr || *names[i] == 0) continue;
      uintb v = (uintb)vals[i];
      if (size == 1) v &= 0xffULL;
      else if (size == 2) v &= 0xffffULL;
      else if (size == 4) v &= 0xffffffffULL;
      if (nmap.find(v) == nmap.end()) nmap[v] = names[i];
    }
    if (!nmap.empty()) tf->setEnumValues(nmap, te);
  });
}

int bs_add_record_stub(Session *s, const char *name, int is_union)
{
  return guard(s, [&] {
    if (name == nullptr || *name == 0) return;
    TypeFactory *tf = s->arch->types;
    if (tf->findByName(name) != nullptr) return;
    if (is_union) tf->getTypeUnion(name);
    else tf->getTypeStruct(name);
  });
}

int bs_set_record_fields(Session *s, const char *name, int is_union, uint32_t size, const char **fnames, const char **ftypes, const uint32_t *foffsets, size_t n)
{
  return guard(s, [&] {
    if (name == nullptr || *name == 0 || size == 0 || size > 0x100000) return;
    TypeFactory *tf = s->arch->types;
    Datatype *dt = tf->findByName(name);
    if (dt == nullptr || !dt->isIncomplete()) return;
    struct RawField { uint32_t off; string name; Datatype *ty; };
    std::vector<RawField> raw;
    raw.reserve(n);
    std::set<string> used;
    for (size_t i = 0; i < n; ++i) {
      if (fnames[i] == nullptr || ftypes[i] == nullptr) continue;
      Datatype *ft = resolveType(s->arch.get(), ftypes[i]);
      if (ft == nullptr || ft->getSize() <= 0 || ft->isIncomplete()) continue;
      uint32_t off = is_union ? 0 : foffsets[i];
      if ((uint64_t)off + (uint64_t)ft->getSize() > (uint64_t)size) continue;
      string fn = fnames[i];
      if (fn.empty() || used.count(fn) != 0) fn = "field_" + std::to_string(off) + "_" + std::to_string(i);
      used.insert(fn);
      raw.push_back(RawField{off, fn, ft});
    }
    if (!is_union) {
      std::sort(raw.begin(), raw.end(), [](const RawField &a, const RawField &b) { return a.off < b.off; });
      std::vector<TypeField> fd;
      std::vector<TypeBitField> bits;
      Datatype *byteT = tf->getBase(1, TYPE_UINT);
      uint32_t cursor = 0;
      uint32_t maxAlign = 1;
      for (const RawField &rf : raw) {
        uint32_t align = rf.ty->getAlignment() > 0 ? (uint32_t)rf.ty->getAlignment() : 1;
        uint32_t aligned = (cursor + align - 1) & ~(align - 1);
        if (rf.off < aligned) continue; // skip overlapping or unaligned packed duplicates
        if (rf.off > aligned && rf.off > cursor) {
          uint32_t gap = rf.off - cursor;
          Datatype *padT = gap == 1 ? byteT : tf->getTypeArray((int4)gap, byteT);
          fd.emplace_back(0, -1, "_pad_" + std::to_string(cursor), padT);
          cursor = rf.off;
        }
        fd.emplace_back(0, -1, rf.name, rf.ty);
        cursor = rf.off + (uint32_t)rf.ty->getAlignSize();
        if (align > maxAlign) maxAlign = align;
      }
      uint32_t finalAligned = (cursor + maxAlign - 1) & ~(maxAlign - 1);
      if (!fd.empty() && size > finalAligned && size > cursor) {
        uint32_t tail = size - cursor;
        Datatype *padT = tail == 1 ? byteT : tf->getTypeArray((int4)tail, byteT);
        fd.emplace_back(0, -1, "_pad_tail", padT);
      }
      if (!fd.empty() && dt->getMetatype() == TYPE_STRUCT) {
        tf->assignRawFields((TypeStruct *)dt, fd, bits);
      } else {
        tf->destroyType(dt);
      }
    } else {
      std::vector<TypeField> fd;
      for (const RawField &rf : raw) {
        fd.emplace_back((int4)fd.size(), 0, rf.name, rf.ty);
      }
      if (!fd.empty() && dt->getMetatype() == TYPE_UNION) {
        tf->assignRawFields((TypeUnion *)dt, fd);
      } else {
        tf->destroyType(dt);
      }
    }
  });
}

int bs_add_global(Session *s, uint64_t addr, const char *name, const char *type_str)
{
  return guard(s, [&] {
    if (name == nullptr || *name == 0 || type_str == nullptr || *type_str == 0) return;
    Datatype *dt = resolveType(s->arch.get(), type_str);
    if (dt == nullptr || dt->getSize() <= 0 || dt->isIncomplete()) return;
    AddrSpace *spc = s->arch->getDefaultDataSpace();
    if (addr > spc->getHighest()) return;
    Address a(spc, addr);
    if (s->global()->findAddr(a, Address()) != nullptr) return;
    SymbolEntry *entry = s->global()->addSymbol(name, dt, a, Address());
    if (entry != nullptr && entry->getSymbol() != nullptr) {
      s->global()->setAttribute(entry->getSymbol(), Varnode::typelock | Varnode::namelock);
    }
  });
}

int bs_declare(Session *s, const char *text)
{
  return guard(s, [&] {
    string t = text;
    size_t at = t.compare(0, 7, "extern ") == 0 ? t.find("fn_") : string::npos;
    Address a;
    if (at != string::npos) {
      a = s->code(std::strtoull(t.c_str() + at + 3, nullptr, 16));
      // A new declaration replaces the one before, instead of being added to it.
      if (s->declared.erase(a.getOffset()) != 0) s->renew(a);
    }
    std::lock_guard<std::mutex> lock(parseCMutex);
    istringstream in(t);
    parse_C(s->arch.get(), in);
    if (at != string::npos) {
      // Only the parameters are known: what callers do with the result still decides its type.
      if (t.compare(0, 14, "extern /*out*/") == 0) {
        if (Funcdata *fd = s->global()->queryFunction(a)) fd->getFuncProto().setOutputLock(false);
      }
      // On 32-bit Windows, Ghidra's `__stdcall` model has extrapop="unknown", so `parse_C` leaves
      // extrapop unknown even when the declaration locks all stack parameters.
      s->applyDeclaredExtraPop(a, t);
      s->declared[a.getOffset()] = t;
    }
  });
}

/// `last`: where the function ends, or 0.
/// `retry`: end the jump tables found by the previous call, for the same function, at the first
/// entry outside of [addr, last).
/// `stub`: the address is expected to be an import stub, where a computed call is final too.
int bs_decompile(Session *s, uint64_t addr, uint32_t max_insns, int is_stub, uint64_t last, int retry, EmitFn emit, void *ctx)
{
  s->error.clear();
  s->arch->lookups->asked.clear();
  // Clearing after each function also takes away what loading left in the global scope, such as the
  // names of import slots. The first function must not see more than all others do.
  if (!s->used) s->global()->clearUnlocked();
  s->used = true;
  Funcdata *fd = nullptr;
  int res = guard(s, [&] {
    Address entry = s->code(addr);
    fd = s->global()->queryFunction(entry);
    if (fd == nullptr) throw LowlevelError("no function at this address");
    // Clearing a function keeps these, among them the calls an earlier reading resolved.
    fd->getOverride() = Override();
    MemoryArchitecture *arch = s->arch.get();
    // Temporary ARM-mode addresses after Thumb `bx pc` live only for this function.
    struct LocalArmGuard {
      MemoryArchitecture *a;
      ~LocalArmGuard()
      {
        if (a->shiftedContext != nullptr && !a->shiftedContext->localArm.empty()) {
          a->shiftedContext->localArm.clear();
          if (auto *sl = dynamic_cast<const MemorySleigh *>(a->translate)) sl->invalidate();
        }
      }
    } localArmGuard{arch};
    // A SLEIGH context commit in an earlier function can have changed this.
    auto mode = s->modes.find(entry.getOffset());
    if (s->keepMode && arch->shiftedContext->tmodeWord >= 0) {
      auto &kept = arch->shiftedContext->kept;
      arch->shiftedContext->known = &s->modes;
      kept.clear();
      kept[entry.getOffset()] = mode != s->modes.end() ? mode->second != 0 : arch->context->getVariable("TMode", entry) != 0;
      if (auto *sl = dynamic_cast<const MemorySleigh *>(arch->translate)) sl->invalidate();
    } else if (mode != s->modes.end() && arch->context->getVariable("TMode", entry) != mode->second) {
      arch->context->setVariable("TMode", entry, mode->second);
      if (auto *sl = dynamic_cast<const MemorySleigh *>(arch->translate)) sl->invalidate();
    }
    arch->max_instructions = max_insns;
    arch->max_baddata = 64; // a few wrong entries of a jump table are no reason to give up

    // Pass 1: raw p-code walk.
    const Translate *trans = arch->translate;
    AddrSpace *spc = entry.getSpace();
    FlowScan scan;
    scan.model = arch->defaultfp;
    std::map<uintb, int4> seen;
    std::vector<std::pair<uintb, bool>> work{{entry.getOffset(), false}};
    std::vector<uintb> tails, indirects;
    std::set<uintb> jumps, forwards, checks, targets;
    std::map<uintb, std::vector<uintb>> sites; // calls, and what they call if that is known
    std::map<uintb, bool> callModes; // on ARM: Thumb state of direct call targets from the call instruction
    bool plainReturn = false;
    uint64_t decisions = 0;
    bool anyBranch = false;
    uintb overrunAt = 0;
    std::map<uintb, std::vector<Address>> read; // jump tables found here, by position of the jump
    std::map<uintb, std::pair<uintb, int4>> bases; // where they start, and the size of an entry
    std::map<uintb, uintb> far; // targets of jumps in two steps, by position of the second
    // Jumps to other functions are calls, followed by a return.
    auto end_in_call = [&](uintb at) {
      auto f = far.find(at);
      if (f != far.end()) fd->getOverride().insertDeindirect(Address(spc, at), Address(spc, f->second));
      fd->getOverride().insertFlowOverride(Address(spc, at), "callreturn");
    };
    auto follow = [&] {
    while (!work.empty() && seen.size() < max_insns) {
      uintb pc = work.back().first;
      bool arm = work.back().second;
      work.pop_back();
      while (seen.size() < max_insns && seen.find(pc) == seen.end()) {
        if (arm && arch->shiftedContext != nullptr && arch->shiftedContext->localArm.insert(pc).second) {
          if (auto *sl = dynamic_cast<const MemorySleigh *>(arch->translate)) sl->invalidate();
        }
        bool bxpc = !arm && isThumbBxPc(arch, pc);
        int4 len;
        scan.reset();
        try {
          len = trans->oneInstruction(scan, Address(spc, pc));
        } catch (const UnimplError &e) {
          len = e.instruction_length;
        } catch (const LowlevelError &) {
          break;
        }
        if (len <= 0) break;
        seen[pc] = len;
        for (uintb t : scan.cbranch) {
          decisions += 1;
          anyBranch = true;
          checks.insert(pc);
          if (t != pc + (uintb)len) targets.insert(t);
          work.push_back({t, arm});
        }
        for (auto v = scan.indirect.begin(); v != scan.indirect.end();) {
          uintb t;
          if (v->space == spc || !farTarget(arch, pc, false, t)) {
            ++v;
            continue;
          }
          far[pc] = t;
          scan.branch.push_back(t);
          v = scan.indirect.erase(v);
        }
        for (uintb t : scan.branch) {
          if (bxpc) {
            // Inline Thumb->ARM switch (`bx pc`): keep following in ARM mode as part of this function/stub.
            work.push_back({t, true});
            continue;
          }
          arch->lookups->asked.insert(Address(spc, t));
          auto f = s->functions.find(t);
          if (f != s->functions.end() && t != entry.getOffset()) {
            tails.push_back(pc);
            forwards.insert(t);
            if (arch->family == MemoryArchitecture::ARM && !s->modes.empty())
              callModes[t] = arch->context->getVariable("TMode", Address(spc, pc)) != 0;
          } else {
            anyBranch = true;
            jumps.insert(t);
            if (t != pc + (uintb)len) targets.insert(t);
            work.push_back({t, arm});
          }
        }
        for (const VarnodeData &v : scan.indirect) {
          bool slot = v.space == spc && arch->extSlots.count(v.offset) != 0;
          if (slot) tails.push_back(pc);
          else indirects.push_back(pc);
        }
        if (scan.ret) plainReturn = true;
        if (scan.callind || !scan.calls.empty()) sites[pc] = scan.calls;
        bool stops = false;
        if (is_stub && scan.callind) {
          indirects.push_back(pc);
          stops = true;
        }
        uintb callee;
        if (scan.callind && !is_stub && farTarget(arch, pc, true, callee)) {
          scan.calls.push_back(callee);
          // Known from the start, the decompiler does not read on behind a call that never returns.
          if (s->functions.count(callee) != 0) fd->getOverride().insertDeindirect(Address(spc, pc), Address(spc, callee));
        }
        for (uintb t : scan.calls) {
          arch->lookups->asked.insert(Address(spc, t));
          if (arch->family == MemoryArchitecture::ARM && !s->modes.empty()) {
            // The call itself says which instruction set its target uses. Keep it out of arch->context
            // so a misdecoded function cannot leave split points behind for later functions.
            bool thumb = arch->context->getVariable("TMode", Address(spc, pc)) != 0;
            callModes[t] = thumb != isExchange(arch, pc, thumb);
          }
          auto f = s->functions.find(t);
          if (f != s->functions.end() && f->second) stops = true;
        }
        if (!scan.falls || stops) break;
        pc += len;
        if (!is_stub && last != 0 && overrunAt == 0 && pc >= last && pc != entry.getOffset()) {
          if (pc < last + 16) arch->lookups->asked.insert(Address(spc, pc));
          if (s->functions.count(pc) != 0) overrunAt = pc;
        }
      }
    }
    };
    follow();
    // Resolve constant ARM/Thumb indirect-jump stubs (`ldr ip,[pc]; add pc,ip,pc`, `ldr pc,[pc,#-4]`,
    // `movw/movt/[add pc]/bx ip`) so the target address and its ARM/Thumb bit (bit 0) are preserved.
    if (arch->family == MemoryArchitecture::ARM && !is_stub) {
      for (uintb at : indirects) {
        uintb t = 0;
        bool thumb = false;
        if (armStubTarget(arch, spc, seen, targets, at, t, thumb) && t != entry.getOffset() && arch->image->find(t) != nullptr) {
          far[at] = t;
          if (!s->modes.empty()) callModes[t] = thumb;
          arch->lookups->asked.insert(Address(spc, t));
        }
      }
    }
    // On a retry, read the tables the decompiler found no end for. The first time, only those with
    // an index of one byte that nothing tests: the decompiler takes them to have 256 entries, and
    // following what lies behind the real ones can take minutes.
    // Likewise in a function that is nothing but such a jump so far. It looks like an import stub, and
    // nobody would notice that all its cases are missing.
    const bool brief = !anyBranch && indirects.size() == 1 && seen.size() <= 8;
    bool table = false; // it is a table, whether its end is known or not
    if ((last != 0 || brief) && !is_stub && spc->getWordSize() == 1) {
      uintb end = s->code(last).getOffset();
      std::set<uintb> tried, scanned;
      TableReader all(arch->image); // for the addresses that the function names
      for (size_t next = 0; next < indirects.size(); ++next) {
        uintb at = indirects[next];
        auto known = s->tables.find(at);
        if (!tried.insert(at).second || (retry && known != s->tables.end() && !known->second.empty())) continue;
        TableReader reader(arch->image);
        for (const auto &i : seen) {
          if (!scanned.insert(i.first).second) continue;
          all.begin(nullptr); // one instruction at a time
          try {
            trans->oneInstruction(all, Address(spc, i.first));
          } catch (const LowlevelError &) {
          }
        }
        // The instructions that lead straight to the jump.
        std::vector<uintb> path{at};
        for (auto i = seen.find(at); path.size() < 24 && i != seen.begin();) {
          auto before = std::prev(i);
          if (before->first + before->second != i->first) break;
          path.push_back(before->first);
          i = before;
        }
        reader.begin(&all.constants);
        try {
          for (auto p = path.rbegin(); p != path.rend(); ++p) trans->oneInstruction(reader, Address(spc, *p));
        } catch (const LowlevelError &) {
          continue;
        }
        if (!reader.found) continue;
        table = true;
        bool checked = reader.target.limited || std::any_of(path.begin(), path.end(), [&](uintb p) { return checks.count(p) != 0; });
        if (!retry && !brief && (checked || !reader.target.byte)) continue;
        const auto &t = reader.target;
        std::set<uintb> starts; // other tables and texts end this one
        for (const auto &c : all.constants) starts.insert(c.second.begin(), c.second.end());
        std::vector<Address> list;
        uintb mask = calc_mask(spc->getAddrSize());
        for (uintb k = t.base; list.size() < 1024; k += t.size) {
          if ((k != t.base && starts.count(k) != 0) || !isReadonlyAddr(arch->image, k) || !isReadonlyAddr(arch->image, k + t.size - 1)) break;
          uint1 raw[8] = {0};
          if (t.size > 8) break;
          arch->image->loadFill(raw, t.size, Address(spc, k));
          uintb v = 0;
          for (int4 i = 0; i < t.size; ++i) v = (v << 8) | raw[spc->isBigEndian() ? i : t.size - 1 - i];
          if (t.negative) v = sign_extend(v, t.size, 8);
          v = (t.add + (v << t.shift)) & mask;
          if (v < entry.getOffset() || v >= end) break;
          auto i = seen.upper_bound(v);
          if (i != seen.begin() && (--i)->first != v && v < i->first + i->second) break; // inside an instruction
          list.push_back(Address(spc, v));
        }
        if (list.size() < 2) continue;
        bool jtArm = arch->shiftedContext != nullptr && arch->shiftedContext->localArm.count(at) != 0;
        for (const Address &a : list) work.push_back({a.getOffset(), jtArm});
        decisions += std::set<Address>(list.begin(), list.end()).size() - 1;
        anyBranch = true;
        read[at] = list;
        bases[at] = {t.base, t.size};
        follow();
      }
      // The code behind one table may name the next one, which then ends the first.
      for (auto &r : read) {
        const auto &b = bases[r.first];
        for (const auto &c : all.constants)
          for (uintb a : c.second)
            if (a > b.first && (a - b.first) / b.second < r.second.size()) r.second.resize(std::max<uintb>((a - b.first) / b.second, 1), Address());
      }
    }
    // A short straight run that ends in one computed jump is a linker or import stub.
    bool stub = brief && !table;
    if (stub) tails.push_back(indirects[0]);
    for (uintb t : tails) end_in_call(t);

    if (!retry) s->cut.clear();
    else {
      uintb end = s->code(last).getOffset();
      auto inside = [&](uintb a) { return a >= entry.getOffset() && a < end; };
      for (const auto &t : s->tables) {
        size_t n = 0;
        while (n < t.second.size() && inside(t.second[n].getOffset())) ++n;
        if (n == 0 || !inside(t.first) || (n == t.second.size() && s->cut.count(t.first) == 0)) continue;
        s->cut.insert(t.first);
        std::vector<Address> kept(t.second.begin(), t.second.begin() + n);
        fd->installJumpTable(Address(spc, t.first))->setOverride(kept, Address(), 0, 0);
      }
    }
    for (const auto &t : read) fd->installJumpTable(Address(spc, t.first))->setOverride(t.second, Address(), 0, 0);

    // Near and far functions find their parameters in different places; 32-bit Windows calls
    // may remove their own stack arguments (`__stdcall`, COM, `__thiscall`, `__fastcall`).
    std::set<uintb> agreed;
    int4 stackOverrides = 0;
    std::set<uintb> leftOut; // called, but not in the result
    auto agree = [&] {
      if (s->unknownExtraPop && !is_stub) {
        std::set<uintb> tailSet(tails.begin(), tails.end());
        auto lookup = [&](uintb, uintb directTarget, bool hasDirect, uintb iatSlot, bool hasSlot) -> StackCallQuery {
          StackCallQuery q;
          q.isDirect = hasDirect;
          uintb tgt = 0;
          if (hasDirect) {
            tgt = directTarget;
          } else if (hasSlot && iatSlot == s->guardSlot) {
            q.fixup = s->checkFixup;
            q.isKnown = true;
            q.knownPop = 4;
            q.resolvedTarget = iatSlot;
            return q;
          } else if (hasSlot) {
            auto ex = arch->extSlots.find(iatSlot);
            if (ex != arch->extSlots.end()) {
              tgt = ex->second;
            }
          }
          q.resolvedTarget = tgt;
          if (tgt != 0) {
            auto nf = s->functions.find(tgt);
            if (nf != s->functions.end() && nf->second) q.isNoReturn = true;
            Funcdata *cfd = s->global()->queryFunction(Address(spc, tgt));
            if (cfd != nullptr && cfd->getFuncProto().getInjectId() >= 0) {
              q.isStackHelper = true;
              return q;
            }
            if (hasDirect && s->isCookieCheck32(tgt)) {
              q.isKnown = true;
              q.knownPop = 4;
              q.fixup = s->checkFixup;
              leftOut.insert(tgt);
              return q;
            }
            if (cfd != nullptr && (cfd->getFuncProto().isInputLocked() || cfd->getFuncProto().getExtraPop() != ProtoModel::extrapop_unknown)) {
              q.isLocked = true;
              if (cfd->getFuncProto().getExtraPop() != ProtoModel::extrapop_unknown) {
                q.isKnown = true;
                q.knownPop = cfd->getFuncProto().getExtraPop();
              }
              return q;
            }
            if (hasDirect) {
              Session::Ending e = s->ending32(tgt);
              if (e.helper) {
                q.isStackHelper = true;
              } else if (e.known) {
                q.isKnown = true;
                q.knownPop = e.removes;
              }
            } else {
              auto oe = s->endings.find(tgt);
              if (oe != s->endings.end() && oe->second.known) {
                q.isKnown = true;
                q.knownPop = oe->second.removes;
              }
            }
          }
          return q;
        };
        stackOverrides = bs_solve_stack32(arch, fd, entry.getOffset(), seen, tailSet, read, lookup);
        return;
      }
      if (!s->segmented) return;
      for (const auto &c : sites) {
        if (!agreed.insert(c.first).second) continue;
        FuncProto *proto = s->callingConvention(c.first, c.second.empty() ? nullptr : &c.second[0]);
        if (proto != nullptr) fd->getOverride().insertProtoOverride(Address(spc, c.first), proto);
      }
      for (uintb t : tails) {
        if (!agreed.insert(t).second) continue;
        scan.reset();
        try {
          trans->oneInstruction(scan, Address(spc, t));
        } catch (const LowlevelError &) {
          continue;
        }
        FuncProto *proto = s->callingConvention(t, scan.branch.empty() ? nullptr : &scan.branch[0]);
        if (proto != nullptr) fd->getOverride().insertProtoOverride(Address(spc, t), proto);
      }
    };
    agree();
    if (s->segmented && !fd->getFuncProto().isInputLocked()) {
      Session::Ending e = s->ending(entry.getOffset());
      ProtoModel *m = s->model(e.far);
      if (e.known && m != nullptr) {
        fd->getFuncProto().setModel(m);
        fd->getFuncProto().setModelLock(true);
        fd->getFuncProto().setExtraPop(e.removes);
      }
    }

    // Pass 2: the real decompiler.
    Action *act = arch->allacts.getCurrent();
    act->reset(*fd);
    act->perform(*fd);

    // The code behind the jump tables that the decompiler found belongs to the function as well.
    std::set<uintb> tabled;
    for (const auto &r : read) tabled.insert(r.first);
    size_t direct_tails = tails.size();
    bool addedTable = false;
    for (int4 i = 0; i < fd->numJumpTables(); ++i) {
      const JumpTable *jt = fd->getJumpTable(i);
      std::set<uintb> targets;
      std::vector<Address> addrs;
      for (int4 k = 0; k < jt->numEntries(); ++k) {
        Address a = jt->getAddressByIndex(k);
        if (targets.insert(a.getOffset()).second) addrs.push_back(a);
      }
      if (targets.empty() || !tabled.insert(jt->getOpAddress().getOffset()).second) continue;
      bool jtArm = arch->shiftedContext != nullptr && arch->shiftedContext->localArm.count(jt->getOpAddress().getOffset()) != 0;
      for (uintb t : targets) work.push_back({t, jtArm});
      read[jt->getOpAddress().getOffset()] = std::move(addrs);
      addedTable = true;
      decisions += targets.size() - 1;
      anyBranch = true;
    }
    follow();
    int4 prevOverrides = stackOverrides;
    if (tails.size() > direct_tails) {
      // Cases that end in a jump to another function: that is a call, not more of this function.
      for (size_t i = direct_tails; i < tails.size(); ++i) end_in_call(tails[i]);
      agree();
      arch->clearAnalysis(fd);
      act->reset(*fd);
      act->perform(*fd);
    } else if (s->unknownExtraPop && addedTable) {
      agree();
      if (stackOverrides > prevOverrides) {
        arch->clearAnalysis(fd);
        act->reset(*fd);
        act->perform(*fd);
      }
    }

    // Refine call-site prototypes for printf/scanf-family calls with constant format strings.
    // This recovers floating-point variadic arguments on all targets and stack-passed variadic
    // arguments on Apple silicon. Kept stateless across worker invocations for scheduling determinism.
    if (!s->formatFns.empty()) {
      bool addedProto = false;
      for (int4 i = 0; i < fd->numCalls(); ++i) {
        FuncCallSpecs *fc = fd->getCallSpecs(i);
        const Address &target = fc->getEntryAddress();
        if (target.isInvalid()) continue;
        auto it = s->formatFns.find(target.getOffset());
        if (it == s->formatFns.end()) continue;
        const FormatSpec &fs = it->second;
        PcodeOp *op = fc->getOp();
        if (op == nullptr || op->numInput() <= (int4)(1 + fs.fmtIndex)) continue;
        uintb strAddr = 0;
        if (!resolveConstAddr(op->getIn(1 + fs.fmtIndex), spc, arch->image, strAddr)) continue;
        string fmt;
        bool isWide = fs.fmtIndex < fs.fixed.size() && fs.fixed[fs.fmtIndex] == 'w';
        bool okFmt = isWide
          ? readReadonlyWideString(arch->image, strAddr, fs.isWindows ? 2 : 4, arch->getDefaultDataSpace()->isBigEndian(), fmt)
          : readReadonlyCString(arch->image, strAddr, fmt);
        if (!okFmt) continue;
        std::vector<Datatype *> varargs;
        if (!parseFormatArgs(fmt, fs, arch, varargs)) continue;
        PrototypePieces pieces;
        pieces.model = arch->defaultfp;
        pieces.outtype = specType(arch, fs.ret, fs.bits, fs.isWindows);
        for (size_t k = 0; k < fs.fixed.size(); ++k) {
          pieces.intypes.push_back(specType(arch, fs.fixed[k], fs.bits, fs.isWindows));
          pieces.innames.push_back("a" + std::to_string(k));
        }
        pieces.firstVarArgSlot = (int4)fs.fixed.size();
        for (size_t k = 0; k < varargs.size(); ++k) {
          pieces.intypes.push_back(varargs[k]);
          pieces.innames.push_back("a" + std::to_string(fs.fixed.size() + k));
        }
        std::unique_ptr<FuncProto> fp(new FuncProto());
        fp->setInternal(pieces.model, pieces.outtype);
        fp->updateAllTypes(pieces);
        fp->setInputLock(true);
        fp->setOutputLock(true);
        fp->setDotdotdot(false);
        fd->getOverride().insertProtoOverride(op->getAddr(), fp.release());
        addedProto = true;
      }
      if (addedProto) {
        arch->clearAnalysis(fd);
        act->reset(*fd);
        act->perform(*fd);
      }
    }

    ostringstream out;
    arch->print->setOutputStream(&out);
    if (s->recorder != nullptr) s->recorder->begin();
    arch->print->docFunction(fd);
    string text = out.str();
    emit(ctx, K_CODE, 0, text.data(), text.size());
    if (s->recorder != nullptr) {
      const auto &lines = s->recorder->end();
      // The printer breaks a line that is too long by itself. The numbers would be wrong after it.
      if ((size_t)std::count(text.begin(), text.end(), '\n') + 1 == lines.size())
        for (size_t i = 0; i < lines.size(); ++i) {
          std::set<uintb> at;
          for (const Address &a : lines[i])
            if (a.getSpace() == spc) at.insert(s->bytes(a));
          if (!at.empty()) emit(ctx, K_LINE, i, "", 0);
          for (uintb a : at) emit(ctx, K_AT, a, "", 0);
        }
    }
    // Declarations of the globals this code names. Printing all of them costs more than the function
    // itself in programs with debug information.
    ostringstream globals;
    arch->print->setOutputStream(&globals);
    PrintC *printer = dynamic_cast<PrintC *>(arch->print);
    std::set<string> names;
    for (size_t i = 0; i < text.size();) {
      size_t from = i;
      while (i < text.size() && (isalnum((unsigned char)text[i]) || text[i] == '_')) ++i;
      if (i > from && !isdigit((unsigned char)text[from])) {
        names.insert(text.substr(from, i - from));
      }
      if (i == from) ++i;
    }
    for (const string &n : names) {
      vector<Symbol *> found;
      s->global()->queryByName(n, found);
      for (const Symbol *sym : found) {
        if (dynamic_cast<const FunctionSymbol *>(sym) != nullptr || dynamic_cast<const LabSymbol *>(sym) != nullptr) continue;
        printer->docSingleGlobal(sym);
        // Small processors keep variables in memories of their own, where the same address means
        // something else than in the program.
        const MapEntry *entry = dynamic_cast<const MapEntry *>(sym->getFirstWholeMap());
        if (entry == nullptr || entry->getAddr().getSpace() == arch->getDefaultCodeSpace()) continue;
        const AddrSpace *home = entry->getAddr().getSpace();
        if (home->getType() == IPTR_PROCESSOR)
          emit(ctx, K_PLACE, AddrSpace::byteToAddress(entry->getAddr().getOffset(), home->getWordSize()), n.data(), n.size());
      }
    }
    text = globals.str();
    emit(ctx, K_GLOBALS, 0, text.data(), text.size());

    // Jumps behind which something may be missing. Those that end the function in a call are not among
    // them, nor are those that turned out to be never reached.
    std::set<Address> open;
    for (int4 i = 0; i < fd->numCalls(); ++i) {
      const FuncCallSpecs *c = fd->getCallSpecs(i);
      const PcodeOp *op = c->getOp();
      if (c->isBadJumpTable() && op->code() == CPUI_CALLIND && !isPlainPointer(op->getIn(0))) open.insert(op->getAddr());
    }
    for (auto c = arch->commentdb->beginComment(entry); c != arch->commentdb->endComment(entry); ++c) {
      if (((*c)->getType() & (Comment::warning | Comment::warningheader)) == 0) continue;
      const string &t = (*c)->getText();
      if (open.count((*c)->getAddr()) == 0 && (t.find("Could not recover jumptable") != string::npos || t.find("Treating indirect jump as call") != string::npos)) continue;
      emit(ctx, K_WARNING, s->bytes((*c)->getAddr()), t.data(), t.size());
    }
    int4 direct = 0, indirect = 0;
    for (int4 i = 0; i < fd->numCalls(); ++i) {
      const Address &t = fd->getCallSpecs(i)->getEntryAddress();
      if (t.isInvalid()) {
        indirect += 1;
        continue;
      }
      direct += 1;
      auto cm = callModes.find(t.getOffset());
      const char *tag = cm == callModes.end() ? "" : (cm->second ? "T" : "A");
      emit(ctx, K_CALL, s->bytes(t), tag, *tag ? 1 : 0);
    }
    for (uintb t : leftOut) emit(ctx, K_CALL, s->bytes(Address(spc, t)), "", 0);
    if (indirect) emit(ctx, K_INDIRECT, indirect, "", 0);
    // The function itself also remembers what an earlier attempt came across, before it was known where
    // the calls lead that never return.
    bool returns = false, damaged = false;
    for (auto o = fd->beginOp(CPUI_RETURN); o != fd->endOp(CPUI_RETURN); ++o) {
      if ((*o)->isDead()) continue;
      if ((*o)->getHaltType() == 0) returns = true;
      if ((*o)->getHaltType() & (PcodeOp::badinstruction | PcodeOp::unimplemented)) damaged = true;
    }
    if (!returns && !damaged) emit(ctx, K_NORETURN, 1, "", 0);
    // One that passes on other arguments than it got is a function of its own. Stubs on PowerPC store r2.
    bool passes = !scan.prepared && (!scan.stored || arch->family == MemoryArchitecture::POWERPC);
    if (!anyBranch && tails.size() == 1 && direct == 1 && indirect == 0 && seen.size() <= 8 && passes) emit(ctx, K_THUNK, 1, "", 0);
    uintb end = entry.getOffset();
    // Contiguous extent from the entry; out-of-line parts do not count towards the size.
    for (auto it = seen.find(end); it != seen.end() && it->first <= end + 16; ++it)
      end = std::max<uintb>(end, it->first + it->second);
    if (overrunAt != 0) {
      bool live = false;
      for (auto o = fd->beginOpAlive(); o != fd->endOpAlive(); ++o) {
        uintb oa = (*o)->getAddr().getOffset();
        if (oa >= overrunAt && oa < end) { live = true; break; }
      }
      if (live) {
        const char msg[] = "Code continues past the size of this symbol into another function";
        emit(ctx, K_WARNING, s->bytes(Address(spc, overrunAt)), msg, sizeof(msg) - 1);
      }
    }
    for (uintb t : jumps)
      if (t < entry.getOffset() || t >= end) emit(ctx, K_JUMP, s->bytes(Address(spc, t)), "", 0);
    if (s->locate) {
      // All its instructions, as few pieces. Instructions that overlap belong to one piece.
      uintb from = 0, to = 0;
      auto piece = [&] {
        if (to <= from) return;
        emit(ctx, K_RANGE, s->bytes(Address(spc, from)), "", 0);
        emit(ctx, K_RANGE_END, s->bytes(Address(spc, to)), "", 0);
      };
      for (const auto &i : seen) {
        uintb stop = i.first + i.second;
        if (i.first > to || to == 0) {
          piece();
          from = i.first;
          to = stop;
        }
        to = std::max(to, stop);
      }
      piece();
    }
    if (!is_stub && !s->segmented && arch->addrShift != 0) {
      for (const auto &r : read)
        for (const Address &a : r.second) targets.insert(a.getOffset());
      for (int4 i = 0; i < fd->numJumpTables(); ++i) {
        const JumpTable *j = fd->getJumpTable(i);
        for (int4 k = 0; k < j->numEntries(); ++k) targets.insert(j->getAddressByIndex(k).getOffset());
      }
      AddrScan as(arch, arch->addrShift);
      as.run(entry, seen, targets);
      for (uintb v : as.addrs) emit(ctx, K_ADDR, s->bytes(Address(spc, v)), "", 0);
      for (uintb v : as.nums) emit(ctx, K_NUM, s->bytes(Address(spc, v)), "", 0);
    }
    // Where every way out is a jump to another function, the result is that function's result.
    std::set<uintb> computed(indirects.begin(), indirects.end());
    for (uintb t : tabled) computed.erase(t);
    for (int4 i = 0; i < fd->numCalls(); ++i) {
      const FuncCallSpecs *c = fd->getCallSpecs(i);
      if (!c->getEntryAddress().isInvalid() && computed.erase(c->getOp()->getAddr().getOffset()) != 0) forwards.insert(c->getEntryAddress().getOffset());
    }
    if (!plainReturn && computed.empty())
      for (uintb t : forwards) emit(ctx, K_TAIL, s->bytes(Address(spc, t)), "", 0);
    emit(ctx, K_INSNS, seen.size(), "", 0);
    emit(ctx, K_END, s->bytes(Address(spc, end)), "", 0);
    emit(ctx, K_DECISIONS, decisions, "", 0);
  });
  // Leave nothing behind, so results cannot depend on the order functions are processed in.
  guard(s, [&] {
    string keep = s->error;
    AddrSpace *spc = s->arch->getDefaultCodeSpace();
    Address entry = s->code(addr);
    for (const Address &a : s->arch->lookups->asked)
      if (a.getSpace() == spc && s->bytes(a) != addr) emit(ctx, K_LOOKUP, s->bytes(a), "", 0);
    s->tables.clear();
    // Kept by address only: whether something is a text depends on who asked first, and for which type.
    s->arch->stringManager->clear();
    if (fd != nullptr) {
      for (int4 i = 0; i < fd->numJumpTables(); ++i) {
        JumpTable *jt = fd->getJumpTable(i);
        std::vector<Address> &list = s->tables[jt->getOpAddress().getOffset()];
        for (int4 k = 0; k < jt->numEntries(); ++k) list.push_back(jt->getAddressByIndex(k));
      }
      s->arch->clearAnalysis(fd);
      while (fd->numJumpTables() > 0) fd->removeJumpTable(fd->getJumpTable(0));
      s->global()->clearUnlocked();
      // Clearing a function keeps some of what was found out about it, for a second pass. The next
      // reading, of this function or of one that calls it, has to start from the declaration alone.
      s->renew(entry);
    }
    s->error = keep;
  });
  return res;
}

} // extern "C"
