// In-memory C interface to Ghidra's decompiler. Everything the decompiler normally reads from
// disk (.sla, .pspec, .cspec, the program image) is handed over as buffers, using only
// subclassing, so the vendored sources stay unmodified.
//
// Copyright the binspec contributors. SPDX-License-Identifier: MIT OR Apache-2.0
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
#include <set>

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
  AddrSpace *space = nullptr;

  MemoryImage() : LoadImage("binspec") {}

  const Segment *find(uintb off) const
  {
    auto it = std::upper_bound(segs.begin(), segs.end(), off, [](uintb o, const Segment &s) { return o < s.addr; });
    if (it == segs.begin()) return nullptr;
    --it;
    return off - it->addr < it->size ? &*it : nullptr;
  }

  void loadFill(uint1 *ptr, int4 size, const Address &addr) override
  {
    if (addr.getSpace() != space) throw DataUnavailError("no data for this address space");
    uintb off = AddrSpace::addressToByte(addr.getOffset(), space->getWordSize());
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
  }

  void getReadonly(RangeList &list) const override
  {
    for (const Segment &s : segs)
      if (s.readonly && s.size != 0)
        list.insertRange(space, s.addr / space->getWordSize(), (s.addr + s.size - 1) / space->getWordSize());
    for (const auto &c : constant)
      list.insertRange(space, c.first / space->getWordSize(), (c.first + c.second - 1) / space->getWordSize());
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

class MemorySleigh : public Sleigh {
  const uint1 *sla;
  size_t slaLen;

public:
  MemorySleigh(LoadImage *ld, ContextDatabase *c, const uint1 *p, size_t n) : Sleigh(ld, c), sla(p), slaLen(n) {}
  void initialize(DocumentStorage &store) override
  {
    if (!isInitialized()) {
      RawSlaDecode decoder(this);
      decoder.ingest(sla, slaLen);
      decode(decoder);
    }
    Sleigh::initialize(store);
  }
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

class MemoryArchitecture : public SleighArchitecture {
public:
  std::unique_ptr<MemoryImage> pending;
  MemoryImage *image;
  string pspec, cspec;
  std::vector<uint1> sla;
  std::vector<string> truncations;
  std::map<uintb, bool> extSlots; // import slots

  MemoryArchitecture(const string &id, ostream *err)
    : SleighArchitecture("binspec", id, err), pending(new MemoryImage()), image(pending.get())
  {
    extra_pool_rules.push_back(new RuleSplitBound("base"));
  }

  string getDescription(void) const override { return archid; }
  void nameFunction(const Address &addr, string &name) const override
  {
    ostringstream s;
    s << "fn_" << hex << AddrSpace::addressToByte(addr.getOffset(), addr.getSpace()->getWordSize());
    name = s.str();
  }

protected:
  void buildLoader(DocumentStorage &) override { loader = pending.release(); }
  void resolveArchitecture(void) override { archid = getTarget(); }
  void buildSpecFile(DocumentStorage &store) override
  {
    for (const string *text : {&pspec, &cspec}) {
      istringstream s(*text);
      store.registerTag(store.parseDocument(s)->getRoot());
    }
  }
  Translate *buildTranslator(DocumentStorage &) override
  {
    return new MemorySleigh(loader, context, sla.data(), sla.size());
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
  }
};

/// Light control-flow walk over raw p-code. Finds jumps that are really tail calls, and
/// measures the function, before the decompiler proper runs.
class FlowScan : public PcodeEmit {
public:
  std::vector<uintb> branch, cbranch, calls;
  std::vector<VarnodeData> indirect;
  bool falls = true, ret = false, callind = false;

  void reset(void)
  {
    branch.clear();
    cbranch.clear();
    calls.clear();
    indirect.clear();
    falls = true;
    ret = callind = false;
  }
  void dump(const Address &, OpCode opc, VarnodeData *, VarnodeData *vars, int4) override
  {
    bool relative = vars != nullptr && vars[0].space != nullptr && vars[0].space->getType() == IPTR_CONSTANT;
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

struct Session {
  ostringstream log;
  DocumentStorage store;
  std::unique_ptr<MemoryArchitecture> arch;
  std::map<uintb, bool> functions; // word address -> noreturn
  std::map<uintb, std::vector<Address>> tables; // jump tables of the last function, by position of the jump
  std::set<uintb> cut; // those that were shortened
  string error;

  Address code(uintb byteAddr) const
  {
    AddrSpace *spc = arch->getDefaultCodeSpace();
    return Address(spc, AddrSpace::byteToAddress(byteAddr, spc->getWordSize()));
  }
  uintb bytes(const Address &a) const { return AddrSpace::addressToByte(a.getOffset(), a.getSpace()->getWordSize()); }
  Scope *global(void) const { return arch->symboltab->getGlobalScope(); }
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

typedef void (*EmitFn)(void *ctx, int kind, uint64_t value, const char *text, size_t len);
enum Kind { K_CODE = 0, K_WARNING = 1, K_CALL = 2, K_NORETURN = 3, K_INSNS = 4, K_END = 5, K_DECISIONS = 6, K_INDIRECT = 7, K_THUNK = 8, K_JUMP = 9, K_GLOBALS = 10, K_TAIL = 11 };

} // namespace

// printc.cc registers the C printer from a static object. Linkers only keep that object file if
// something refers to it, so refer to its constructor.
static PrintLanguage *make_printer(Architecture *a) { return new PrintC(a); }
PrintLanguage *(*volatile bs_keep_printer)(Architecture *) = make_printer;

extern "C" {

Session *bs_new(const char *id, const char *pspec, size_t pn, const char *cspec, size_t cn, const uint8_t *sla, size_t sn)
{
  static bool started = false;
  Session *s = new Session();
  guard(s, [&] {
    if (!started) {
      AttributeId::initialize();
      ElementId::initialize();
      CapabilityPoint::initializeAll();
      ArchitectureCapability::sortCapabilities();
      started = true;
    }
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

int bs_init(Session *s)
{
  if (!s->error.empty()) return -1;
  return guard(s, [&] {
    auto &segs = s->arch->image->segs;
    std::sort(segs.begin(), segs.end(), [](const Segment &a, const Segment &b) { return a.addr < b.addr; });
    s->arch->init(s->store);
    s->arch->readonlypropagate = true;
    PrintLanguage *p = s->arch->print;
    p->setMaxLineSize(10000);
    p->setIndentIncrement(1);
    p->setNamespaceStrategy(PrintLanguage::NO_NAMESPACES);
    p->setInstructionComment(0);
    p->setHeaderComment(0);
  });
}

/// 1 when the address space can hold the given byte address
int bs_address_ok(Session *s, uint64_t addr)
{
  AddrSpace *spc = s->arch->getDefaultCodeSpace();
  return AddrSpace::byteToAddress(addr, spc->getWordSize()) <= spc->getHighest();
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
    }
    s->functions[a.getOffset()] = noreturn != 0;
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
    s->arch->extSlots[a.getOffset()] = true;
  });
}

int bs_set_context(Session *s, const char *var, uint64_t addr, uint32_t value)
{
  return guard(s, [&] { s->arch->context->setVariable(var, s->code(addr), value); });
}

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
int bs_declare(Session *s, const char *text)
{
  return guard(s, [&] {
    istringstream in(text);
    parse_C(s->arch.get(), in);
  });
}

/// `last`: when set, ends the jump tables found by the previous call, for the same function, at the
/// first entry outside of [addr, last).
/// `stub`: the address is expected to be an import stub, where a computed call is final too.
int bs_decompile(Session *s, uint64_t addr, uint32_t max_insns, int is_stub, uint64_t last, EmitFn emit, void *ctx)
{
  s->error.clear();
  Funcdata *fd = nullptr;
  int res = guard(s, [&] {
    Address entry = s->code(addr);
    fd = s->global()->queryFunction(entry);
    if (fd == nullptr) throw LowlevelError("no function at this address");
    // Clearing a function keeps these, among them the calls an earlier reading resolved.
    fd->getOverride() = Override();
    MemoryArchitecture *arch = s->arch.get();
    arch->max_instructions = max_insns;

    // Pass 1: raw p-code walk.
    const Translate *trans = arch->translate;
    AddrSpace *spc = entry.getSpace();
    FlowScan scan;
    std::map<uintb, int4> seen;
    std::vector<uintb> work{entry.getOffset()};
    std::vector<uintb> tails, indirects;
    std::set<uintb> jumps, forwards;
    bool plainReturn = false;
    uint64_t decisions = 0;
    bool anyBranch = false;
    while (!work.empty() && seen.size() < max_insns) {
      uintb pc = work.back();
      work.pop_back();
      while (seen.size() < max_insns && seen.find(pc) == seen.end()) {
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
          work.push_back(t);
        }
        for (uintb t : scan.branch) {
          auto f = s->functions.find(t);
          if (f != s->functions.end() && t != entry.getOffset()) {
            tails.push_back(pc);
            forwards.insert(t);
          } else {
            anyBranch = true;
            jumps.insert(t);
            work.push_back(t);
          }
        }
        for (const VarnodeData &v : scan.indirect) {
          bool slot = v.space == spc && arch->extSlots.count(v.offset) != 0;
          if (slot) tails.push_back(pc);
          else indirects.push_back(pc);
        }
        if (scan.ret) plainReturn = true;
        bool stops = false;
        if (is_stub && scan.callind) {
          indirects.push_back(pc);
          stops = true;
        }
        for (uintb t : scan.calls) {
          auto f = s->functions.find(t);
          if (f != s->functions.end() && f->second) stops = true;
        }
        if (!scan.falls || stops) break;
        pc += len / spc->getWordSize();
      }
    }
    // A short straight run that ends in one computed jump is a linker or import stub.
    bool stub = !anyBranch && indirects.size() == 1 && seen.size() <= 8;
    if (stub) tails.push_back(indirects[0]);
    for (uintb t : tails) fd->getOverride().insertFlowOverride(Address(spc, t), "callreturn");

    if (last == 0) s->cut.clear();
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

    // Pass 2: the real decompiler.
    Action *act = arch->allacts.getCurrent();
    act->reset(*fd);
    act->perform(*fd);

    ostringstream out;
    arch->print->setOutputStream(&out);
    arch->print->docFunction(fd);
    string text = out.str();
    emit(ctx, K_CODE, 0, text.data(), text.size());
    ostringstream globals;
    arch->print->setOutputStream(&globals);
    arch->print->docAllGlobals();
    text = globals.str();
    emit(ctx, K_GLOBALS, 0, text.data(), text.size());

    for (auto c = arch->commentdb->beginComment(entry); c != arch->commentdb->endComment(entry); ++c) {
      if (((*c)->getType() & (Comment::warning | Comment::warningheader)) == 0) continue;
      const string &t = (*c)->getText();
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
      emit(ctx, K_CALL, s->bytes(t), "", 0);
    }
    if (indirect) emit(ctx, K_INDIRECT, indirect, "", 0);
    bool returns = false;
    for (auto o = fd->beginOp(CPUI_RETURN); o != fd->endOp(CPUI_RETURN); ++o)
      if (!(*o)->isDead() && (*o)->getHaltType() == 0) returns = true;
    if (!returns && !fd->hasBadData() && !fd->hasUnimplemented()) emit(ctx, K_NORETURN, 1, "", 0);
    if (!anyBranch && tails.size() == 1 && direct == 1 && indirect == 0 && seen.size() <= 8) emit(ctx, K_THUNK, 1, "", 0);
    uintb end = entry.getOffset();
    // Contiguous extent from the entry; out-of-line parts do not count towards the size.
    for (auto it = seen.find(end); it != seen.end() && it->first <= end + 16; ++it)
      end = std::max<uintb>(end, it->first + it->second / spc->getWordSize());
    for (uintb t : jumps)
      if (t < entry.getOffset() || t >= end) emit(ctx, K_JUMP, s->bytes(Address(spc, t)), "", 0);
    // Where every way out is a jump to another function, the result is that function's result.
    std::set<uintb> computed(indirects.begin(), indirects.end());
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
    s->tables.clear();
    if (fd != nullptr) {
      for (int4 i = 0; i < fd->numJumpTables(); ++i) {
        JumpTable *jt = fd->getJumpTable(i);
        std::vector<Address> &list = s->tables[jt->getOpAddress().getOffset()];
        for (int4 k = 0; k < jt->numEntries(); ++k) list.push_back(jt->getAddressByIndex(k));
      }
      s->arch->clearAnalysis(fd);
      while (fd->numJumpTables() > 0) fd->removeJumpTable(fd->getJumpTable(0));
      s->global()->clearUnlocked();
    }
    s->error = keep;
  });
  return res;
}

} // extern "C"
