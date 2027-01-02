// Compiles the vendored Ghidra decompiler and SLEIGH engine as a static library. The vendored files
// are unmodified; the changes listed in PATCHES are made on a copy.
use std::path::{Path, PathBuf};

const SOURCES: &[&str] = &[
    // CORE
    "xml", "marshal", "space", "float", "address", "pcoderaw", "translate", "opcodes", "globalcontext",
    // DECCORE
    "capability", "architecture", "options", "graph", "cover", "block", "cast", "typeop", "database", "cpool",
    "comment", "stringmanage", "modelrules", "fspec", "action", "loadimage", "grammar", "varnode", "op", "type",
    "variable", "varmap", "jumptable", "emulate", "emulateutil", "flow", "userop", "expression", "multiprecision",
    "funcdata", "funcdata_block", "funcdata_op", "funcdata_varnode", "unionresolve", "pcodeinject", "heritage",
    "prefersplit", "rangeutil", "ruleaction", "subflow", "blockaction", "merge", "double", "transform", "constseq",
    "bitfield", "coreaction", "condexe", "override", "dynamic", "crc32", "prettyprint", "printlanguage", "printc",
    "printjava", "memstate", "opbehavior", "paramid", "signature",
    // SLEIGH
    "sleigh", "pcodeparse", "pcodecompile", "sleighbase", "slghsymbol", "slghpatexpress", "slghpattern", "semantics",
    "context", "slaformat", "compression", "filemanage",
    // EXTRA
    "sleigh_arch", "inject_sleigh",
];

/// Changes to the vendored files, made on a copy: the file, and what is replaced by what.
const PATCHES: &[(&str, &[(&str, &str)])] = &[
    // Two places put variables in order by where they happen to lie in memory, which depends on what
    // the process did before. The order they were made in is always the same.
    (
        "merge",
        &[
            ("if (vn < vn2) continue;", "if (vn->getCreateIndex() < vn2->getCreateIndex()) continue;"),
            (
                "sort(correctable.begin(),correctable.end(),PcodeOpNode::compareByHigh);",
                "stable_sort(correctable.begin(),correctable.end(),[](const PcodeOpNode &a,const PcodeOpNode &b) {\n    \
                 return a.op->getIn(a.slot)->getHigh()->getInstance(0)->getCreateIndex() < b.op->getIn(b.slot)->getHigh()->getInstance(0)->getCreateIndex(); });",
            ),
        ],
    ),
    // The position of a variable has to be known before that changes which decides on it, see ordered.h.
    // An indirect call uses slot 0 for the jump target; reusing that register must not count as passing it.
    (
        "funcdata_varnode",
        &[
            (
                "    vn->def->setOutput((Varnode *)0);\n    vn->def = (PcodeOp *)0;\n",
                "    vn->lociter.settle();\n    vn->defiter.settle();\n    vn->def->setOutput((Varnode *)0);\n    vn->def = (PcodeOp *)0;\n",
            ),
            (
                "      if (op == opmatch) {\n\tif (op->getIn(trial.getSlot())==vn) continue;\n      }\n",
                "      if (op == opmatch) {\n\tif (op->getIn(trial.getSlot())==vn && !(op->code()==CPUI_CALLIND && op->getIn(0)==vn)) continue;\n      }\n",
            ),
        ],
    ),
    // Compilers end a path that must not go on with an instruction that is invalid on purpose. That is
    // the end of the path, and no sign of damage. bridge.cc knows these instructions.
    (
        "flow",
        &[
            ("namespace ghidra {\n", "namespace ghidra {\n\nextern bool bs_stops(const Funcdata &data,const Address &addr);\n"),
            (
                "    if ((flags & error_baddata)!=0)\n      throw err;\t\t// rethrow\n    else {\n      countBadData(err.explain);",
                "    if (bs_stops(data,curaddr)) {\n      step = 1;\n      artificialHalt(curaddr,PcodeOp::halt);\n    }\n    \
                 else if ((flags & error_baddata)!=0)\n      throw err;\t\t// rethrow\n    else {\n      countBadData(err.explain);",
            ),
        ],
    ),
    // The tables that binspec installs can belong to jumps that are never reached, or not fit them. The
    // first have no jump, the others kept one of a function that no longer exists: both crashed.
    (
        "funcdata_block",
        &[
            (
                "    if (mode != JumpTable::success)\n      return (JumpTable *)0;\n    jt->setIndirectOp(op);\t// Relink table back to original op\n",
                "    if (mode != JumpTable::success) {\n      jumpvec.erase(std::find(jumpvec.begin(),jumpvec.end(),jt));\n      delete jt;\n      return (JumpTable *)0;\n    }\n    jt->setIndirectOp(op);\n",
            ),
            (
                "  for(iter=jumpvec.begin();iter!=jumpvec.end();++iter)\n    (*iter)->switchOver(flow);\n",
                "  for(int4 i=(int4)jumpvec.size()-1;i>=0;--i)\n    if (jumpvec[i]->getIndirectOp() == (PcodeOp *)0 || jumpvec[i]->numEntries() == 0) removeJumpTable(jumpvec[i]);\n  for(iter=jumpvec.begin();iter!=jumpvec.end();++iter)\n    (*iter)->switchOver(flow);\n",
            ),
        ],
    ),
    // Constants passed in floating-point registers to calls with unknown or variadic parameters
    // should print as floating-point numbers when finite and non-denormal, not as raw hex integers.
    (
        "typeop",
        &[
            (
                "Datatype *TypeOpCall::getInputLocal(const PcodeOp *op,int4 slot) const\n",
                "static Datatype *floatConstArg(TypeFactory *tlst,const FuncCallSpecs *fc,const PcodeOp *op,int4 slot)\n\
{\n\
  const Varnode *invn = op->getIn(slot);\n\
  if (!invn->isConstant()) return (Datatype *)0;\n\
  int4 sz = invn->getSize();\n\
  if (sz != 4 && sz != 8) return (Datatype *)0;\n\
  ParamActive *act = const_cast<FuncCallSpecs *>(fc)->getActiveInput();\n\
  const ParamEntry *entry = (const ParamEntry *)0;\n\
  if (act != (const ParamActive *)0) {\n\
    for(int4 i=0;i<act->getNumTrials();++i) {\n\
      const ParamTrial &tr(act->getTrial(i));\n\
      if (tr.getSlot() == slot) { entry = tr.getEntry(); break; }\n\
    }\n\
  }\n\
  if (entry == (const ParamEntry *)0 || entry->getType() != TYPECLASS_FLOAT) return (Datatype *)0;\n\
  uintb val = invn->getOffset();\n\
  if (sz == 4) {\n\
    uint4 exp = ((uint4)val >> 23) & 0xffU;\n\
    uint4 mant = (uint4)val & 0x7fffffU;\n\
    if (exp == 0xffU || (exp == 0 && mant != 0)) return (Datatype *)0;\n\
    return tlst->getBase(4,TYPE_FLOAT);\n\
  }\n\
  uintb exp = (val >> 52) & 0x7ffULL;\n\
  uintb mant = val & 0xfffffffffffffULL;\n\
  if (exp == 0x7ffULL || (exp == 0 && mant != 0)) return (Datatype *)0;\n\
  return tlst->getBase(8,TYPE_FLOAT);\n\
}\n\n\
Datatype *TypeOpCall::getInputLocal(const PcodeOp *op,int4 slot) const\n",
            ),
            (
                "    else if (param->isThisPointer()) {\n      // Known \"this\" pointer is effectively typelocked even if the prototype as a whole isn't\n      ct = param->getType();\n      if (ct->getMetatype() == TYPE_PTR && ((TypePointer*) ct)->getPtrTo()->getMetatype() == TYPE_STRUCT)\n\treturn ct;\n    }\n  }\n  return TypeOp::getInputLocal(op,slot);\n}",
                "    else if (param->isThisPointer()) {\n      // Known \"this\" pointer is effectively typelocked even if the prototype as a whole isn't\n      ct = param->getType();\n      if (ct->getMetatype() == TYPE_PTR && ((TypePointer*) ct)->getPtrTo()->getMetatype() == TYPE_STRUCT)\n\treturn ct;\n    }\n  }\n  if ((ct = floatConstArg(tlst,fc,op,slot)) != (Datatype *)0)\n    return ct;\n  return TypeOp::getInputLocal(op,slot);\n}",
            ),
            (
                "    else if (param->isThisPointer()) {\n      ct = param->getType();\n      if (ct->getMetatype() == TYPE_PTR && ((TypePointer *)ct)->getPtrTo()->getMetatype() == TYPE_STRUCT)\n\treturn ct;\n    }\n  }\n  return TypeOp::getInputLocal(op,slot);\n}",
                "    else if (param->isThisPointer()) {\n      ct = param->getType();\n      if (ct->getMetatype() == TYPE_PTR && ((TypePointer *)ct)->getPtrTo()->getMetatype() == TYPE_STRUCT)\n\treturn ct;\n    }\n  }\n  if ((ct = floatConstArg(tlst,fc,op,slot)) != (Datatype *)0)\n    return ct;\n  return TypeOp::getInputLocal(op,slot);\n}",
            ),
        ],
    ),
    // On 64-bit float registers (RISC-V fmv.w.x/flw, zero- or NaN-boxed 32-bit floats), print
    // finite non-denormal single-precision constants in float parameter slots as floats.
    (
        "printc",
        &[(
            "  case TYPE_UNKNOWN:\n    push_integer(val,ct->getSize(),false,tag,vn,op,displayFormat);\n    return;\n",
            "  case TYPE_UNKNOWN:\n\
    if (vn != (const Varnode *)0 && op != (const PcodeOp *)0 &&\n\
        (op->code() == CPUI_CALL || op->code() == CPUI_CALLIND) &&\n\
        ct->getSize() == 8 && ((val >> 32) == 0 || (val >> 32) == 0xffffffffULL || val == 0x8000000080000000ULL)) {\n\
      int4 slot = op->getSlot(vn);\n\
      FuncCallSpecs *fc = (op->code() == CPUI_CALL && op->getIn(0)->getSpace()->getType() == IPTR_FSPEC)\n\
        ? FuncCallSpecs::getFspecFromConst(op->getIn(0)->getAddr())\n\
        : (op->getParent() != (BlockBasic *)0 ? op->getParent()->getFuncdata()->getCallSpecs(op) : (FuncCallSpecs *)0);\n\
      if (fc != (FuncCallSpecs *)0 && slot > 0) {\n\
        ParamActive *act = fc->getActiveInput();\n\
        const ParamEntry *entry = (const ParamEntry *)0;\n\
        if (act != (ParamActive *)0) {\n\
          for(int4 i=0;i<act->getNumTrials();++i) {\n\
            const ParamTrial &tr(act->getTrial(i));\n\
            if (tr.getSlot() == slot) { entry = tr.getEntry(); break; }\n\
          }\n\
        }\n\
        if (entry != (const ParamEntry *)0 && entry->getType() == TYPECLASS_FLOAT) {\n\
          uint4 bits = (uint4)val;\n\
          uint4 exp = (bits >> 23) & 0xffU;\n\
          uint4 mant = bits & 0x7fffffU;\n\
          if (exp != 0xffU && !(exp == 0 && mant != 0)) {\n\
            push_float(bits,4,tag,vn,op);\n\
            return;\n\
          }\n\
        }\n\
      }\n\
    }\n\
    push_integer(val,ct->getSize(),false,tag,vn,op,displayFormat);\n\
    return;\n",
        )],
    ),
    // On AArch64, scalar double operations zero-extend their 8-byte result into a 16-byte vector
    // register (q0). Allow SubvariableFlow to trace 8-byte zero extensions so double returns are
    // not kept as 16-byte arrays.
    (
        "subflow",
        &[(
            "  SubvariableFlow subflow(&data,vn,mask,invn->isPtrFlow(),false,false);\n",
            "  bool big = invn->getSize() == 8 && vn->getSize() > 8;\n  SubvariableFlow subflow(&data,vn,mask,invn->isPtrFlow(),false,big);\n",
        )],
    ),
    // Wide overlapping register entries (such as d0..d7 over s0..s15 on ARM hard-float) inherit
    // first-in-class from the entry they cover, occupy all of their overlapped groups in trials,
    // and do not synthesize phantom single-precision parameters in gaps before dN: an odd one is
    // alignment, and pairs are doubles that the function does not use.
    (
        "fspec",
        &[
            (
                "      if (entry.isOverlap()) continue;\t// Don't count resources (already counted overlapped entry)\n      overlapSet.insert(overlapSet.end(),entry.groupSet.begin(),entry.groupSet.end());\n",
                "      if (entry.isOverlap()) continue;\t// Don't count resources (already counted overlapped entry)\n      if (entry.isFirstInClass()) flags |= first_storage;\n      overlapSet.insert(overlapSet.end(),entry.groupSet.begin(),entry.groupSet.end());\n",
            ),
            (
                "      // Make sure we list that the entries group is marked\n      int4 grp = entrySlot->getGroup();\n      while(hitlist.size() <= grp)\n\thitlist.push_back((const ParamEntry *)0);\n      const ParamEntry *lastentry = hitlist[grp];\n      if (lastentry == (const ParamEntry *)0)\n\thitlist[grp] = entrySlot; // This is the first hit for this group\n",
                "      // Make sure we list that every group covered by this entry is marked\n      const vector<int4> &grps(entrySlot->getAllGroups());\n      for(int4 j=0;j<grps.size();++j) {\n\tint4 grp = grps[j];\n\twhile(hitlist.size() <= grp)\n\t  hitlist.push_back((const ParamEntry *)0);\n\tif (hitlist[grp] == (const ParamEntry *)0)\n\t  hitlist[grp] = entrySlot;\n      }\n",
            ),
            (
                "      curentry = selectUnreferenceEntry(i, (floatCount > intCount) ? TYPECLASS_FLOAT : TYPECLASS_GENERAL);\n      if (curentry == (const ParamEntry *)0)\n\tcontinue;\n",
                "      curentry = selectUnreferenceEntry(i, (floatCount > intCount) ? TYPECLASS_FLOAT : TYPECLASS_GENERAL);\n      if (curentry == (const ParamEntry *)0)\n\tcontinue;\n      int4 next = i + 1;\n      while(next < hitlist.size() && hitlist[next] == (const ParamEntry *)0) ++next;\n      if (curentry->getType() == TYPECLASS_FLOAT && next < hitlist.size() &&\n\t  hitlist[next]->getType() == TYPECLASS_FLOAT && hitlist[next]->getAllGroups().size() == 2) {\n\tif (((next - i) & 1) != 0) continue;\t// Alignment\n\tlist<ParamEntry>::const_iterator iter;\n\tfor(iter=entry.begin();iter!=entry.end();++iter)\n\t  if ((*iter).getGroup() == i && (*iter).getType() == TYPECLASS_FLOAT && (*iter).getAllGroups().size() == 2) {\n\t    curentry = &(*iter);\n\t    hitlist[i + 1] = curentry;\n\t    break;\n\t  }\n      }\n",
            ),
            // A double in two registers is one parameter that is not used, not two.
            (
                "      if (i==start) {\n\tchainlength += (trial.slotGroup() - groupstart + 1);\n      }\n",
                "      if (trial.getEntry()->getType() == TYPECLASS_FLOAT && trial.getEntry()->getAllGroups().size() == 2)\n\tchainlength += 1;\n      else if (i==start) {\n\tchainlength += (trial.slotGroup() - groupstart + 1);\n      }\n",
            ),
        ],
    ),
    // Scalar float/double alignment in hard-float ARM register lists (where 8-byte dN entries exist)
    // leaves skipped single-precision registers open for later float arguments (backfill).
    (
        "modelrules",
        &[
            (
                "\tif (align <= regSize || (resourcesConsumed % align) == 0)\n\t  break;\n\ttmpStatus[entry->getGroup()] = -1;\t// Consume unaligned register\n",
                "\tif (align <= regSize || (resourcesConsumed % align) == 0)\n\t  break;\n\tbool hf = resourceType == TYPECLASS_FLOAT && !consumeFromStack && dt->getMetatype() == TYPE_FLOAT &&\n\t  !tiles.empty() && resource->possibleParam(Address(tiles[0]->getSpace(), tiles[0]->getBase()), 8);\n\tif (!hf)\n\t  tmpStatus[entry->getGroup()] = -1;\t// Consume unaligned register\n",
            ),
            (
                "bool MultiSlotAssign::fillinOutputMap(ParamActive *active) const\n\n{\n  int4 count = 0;\n  int4 curGroup = -1;\n  int4 partial = -1;\n  for(int4 i=0;i<active->getNumTrials();++i) {\n    ParamTrial &trial(active->getTrial(i));\n    const ParamEntry *entry = trial.getEntry();\n    if (entry == (const ParamEntry *)0) break;\n    if (entry->getType() != resourceType)\t// Trials must come from action's type_class\n      return false;\n    if (count == 0) {\n      if (!entry->isFirstInClass())\n\treturn false;\t\t\t\t// Trials must start on first entry of the type_class\n    }\n    else {\n      if (entry->getGroup() != curGroup + 1)\t\t\t// Trials must be consecutive\n\treturn false;\n    }\n    curGroup = entry->getGroup();\n",
                "bool MultiSlotAssign::fillinOutputMap(ParamActive *active) const\n\n{\n  int4 count = 0;\n  int4 curGroup = -1;\n  int4 partial = -1;\n  for(int4 i=0;i<active->getNumTrials();++i) {\n    ParamTrial &trial(active->getTrial(i));\n    const ParamEntry *entry = trial.getEntry();\n    if (entry == (const ParamEntry *)0) break;\n    if (entry->getType() != resourceType)\t// Trials must come from action's type_class\n      return false;\n    if (count == 0) {\n      if (!entry->isFirstInClass())\n\treturn false;\t\t\t\t// Trials must start on first entry of the type_class\n    }\n    else {\n      if (entry->getGroup() != curGroup + 1)\t\t\t// Trials must be consecutive\n\treturn false;\n    }\n    curGroup = entry->getAllGroups().back();\n",
            ),
        ],
    ),
    // On ARM hard-float, d0..d7 overlap pairs of s0..s15. Split partial dN call trials whose upper
    // or lower half is an untouched input, recombine sN+sN+1 input pairs feeding a PIECE into dN,
    // and split dN inputs only read as 4-byte SUBPIECEs back into sN. On all processors, a parameter
    // that is only known to arrive in a floating-point register is a floating-point number: declared
    // as anything else, its callers would be read as passing it in an integer register.
    (
        "coreaction",
        &[
            (
                "\tAddrSpace *spc = paramtrial.getAddress().getSpace();\n\tif (spc->getType() != IPTR_SPACEBASE) continue;\n\tint4 slot = paramtrial.getSlot();\n\tVarnode *vn = op->getIn(slot);\n\tif (!vn->isWritten()) continue;\n\tPcodeOp *concatop = vn->getDef();\n\tif (concatop->code() != CPUI_PIECE) continue;\n\tif (!fc->hasModel()) continue;\n\tVarnode *mostvn = concatop->getIn(0);\n\tVarnode *leastvn = concatop->getIn(1);\n",
                "\tAddrSpace *spc = paramtrial.getAddress().getSpace();\n\tint4 slot = paramtrial.getSlot();\n\tVarnode *vn = op->getIn(slot);\n\tif (!vn->isWritten()) continue;\n\tPcodeOp *concatop = vn->getDef();\n\tif (concatop->code() != CPUI_PIECE) continue;\n\tif (!fc->hasModel()) continue;\n\tVarnode *mostvn = concatop->getIn(0);\n\tVarnode *leastvn = concatop->getIn(1);\n\tif (spc->getType() != IPTR_SPACEBASE) {\n\t  const ProtoModel *pm = data.getArch()->defaultfp;\n\t  int4 slotW, szW;\n\t  if (spc->getType() != IPTR_PROCESSOR || paramtrial.getSize() != 8 || pm == (const ProtoModel *)0 ||\n\t      !pm->possibleInputParamWithSlot(paramtrial.getAddress(), 8, slotW, szW) || szW <= 1 ||\n\t      mostvn->isInput() == leastvn->isInput()) continue;\n\t}\n",
            ),
            (
                "  const FuncProto &fp( data.getFuncProto() );\n  if (fp.isInputLocked() && data.isDoublePrecisOn()) {",
                "  const FuncProto &fp( data.getFuncProto() );\n\
  const ProtoModel *pm = data.getArch()->defaultfp;\n\
  if (!fp.isInputLocked() && pm != (const ProtoModel *)0) {\n\
    vector<pair<Varnode *,Varnode *>> joins;\n\
    for(auto it = data.beginOpAlive(); it != data.endOpAlive(); ++it) {\n\
      PcodeOp *op = *it;\n\
      if (op->code() != CPUI_PIECE) continue;\n\
      Varnode *hi = op->getIn(0), *lo = op->getIn(1);\n\
      if (!hi->isInput() || !lo->isInput() || hi->getSize() != 4 || lo->getSize() != 4) continue;\n\
      if (hi->getSpace() != lo->getSpace() || lo->getSpace()->getType() != IPTR_PROCESSOR) continue;\n\
      Address base = lo->getSpace()->isBigEndian() ? hi->getAddr() : lo->getAddr();\n\
      Address other = lo->getSpace()->isBigEndian() ? lo->getAddr() : hi->getAddr();\n\
      int4 slotW, szW;\n\
      if (base + 4 != other || !pm->possibleInputParamWithSlot(base, 8, slotW, szW) || szW <= 1) continue;\n\
      bool otherUse = false;\n\
      for(auto d = hi->beginDescend(); d != hi->endDescend(); ++d)\n\
        if (*d != op && (*d)->code() != CPUI_RETURN) { otherUse = true; break; }\n\
      for(auto d = lo->beginDescend(); !otherUse && d != lo->endDescend(); ++d)\n\
        if (*d != op && (*d)->code() != CPUI_RETURN) { otherUse = true; break; }\n\
      if (!otherUse) joins.push_back(make_pair(hi, lo));\n\
    }\n\
    for(auto &pr : joins) {\n\
      if (pr.first->isInput() && pr.second->isInput()) {\n\
        data.combineInputVarnodes(pr.first, pr.second);\n\
        count += 1;\n\
      }\n\
    }\n\
    vector<Varnode *> splits;\n\
    for(auto it = data.beginDef(Varnode::input); it != data.endDef(Varnode::input); ++it) {\n\
      Varnode *vn = *it;\n\
      if (vn->getSize() != 8 || vn->getSpace()->getType() != IPTR_PROCESSOR || vn->hasNoDescend()) continue;\n\
      int4 slotW, szW, s0, z0, s1, z1;\n\
      if (!pm->possibleInputParamWithSlot(vn->getAddr(), 8, slotW, szW) || szW <= 1) continue;\n\
      if (!pm->possibleInputParamWithSlot(vn->getAddr(), 4, s0, z0) ||\n\
          !pm->possibleInputParamWithSlot(vn->getAddr() + 4, 4, s1, z1) || s0 == s1) continue;\n\
      bool ok = true;\n\
      for(auto d = vn->beginDescend(); d != vn->endDescend(); ++d) {\n\
        PcodeOp *sub = *d;\n\
        if (sub->code() != CPUI_SUBPIECE || sub->getOut()->getSize() != 4 ||\n\
            (sub->getIn(1)->getOffset() != 0 && sub->getIn(1)->getOffset() != 4)) { ok = false; break; }\n\
      }\n\
      if (ok) splits.push_back(vn);\n\
    }\n\
    for(Varnode *vn : splits) {\n\
      Address vaddr = vn->getAddr();\n\
      bool be = vn->getSpace()->isBigEndian();\n\
      vector<pair<PcodeOp *,int4>> subs;\n\
      for(auto d = vn->beginDescend(); d != vn->endDescend(); ++d)\n\
        subs.push_back(make_pair(*d, (int4)(*d)->getIn(1)->getOffset()));\n\
      for(auto &pr : subs) {\n\
        data.opRemoveInput(pr.first, 1);\n\
        data.opUnsetInput(pr.first, 0);\n\
      }\n\
      data.deleteVarnode(vn);\n\
      for(auto &pr : subs) {\n\
        Address pa = be ? (vaddr + (4 - pr.second)) : (vaddr + pr.second);\n\
        Varnode *pvn = data.findVarnodeInput(4, pa);\n\
        if (pvn == (Varnode *)0) pvn = data.setInputVarnode(data.newVarnode(4, pa));\n\
        data.opSetOpcode(pr.first, CPUI_COPY);\n\
        data.opSetInput(pr.first, pvn, 0);\n\
      }\n\
      count += 1;\n\
    }\n\
  }\n\
  if (fp.isInputLocked() && data.isDoublePrecisOn()) {",
            ),
            (
                "    data.getFuncProto().deriveInputMap(&active); // Derive the correct prototype from trials\n",
                "    data.getFuncProto().deriveInputMap(&active); // Derive the correct prototype from trials\n\
    for(int4 i=0;i<active.getNumTrials();++i) {\n\
      ParamTrial &pt(active.getTrial(i));\n\
      const ParamEntry *pe = pt.getEntry();\n\
      int4 sl = pt.getSlot() - 1;\n\
      if (!pt.isUnref() && pt.isUsed() && pe != (const ParamEntry *)0 &&\n\
          pe->getType() == TYPECLASS_FLOAT && (pt.getSize() == 4 || pt.getSize() == 8) &&\n\
          sl >= 0 && sl < (int4)typeList.size() && typeList[sl]->getMetatype() == TYPE_UNKNOWN)\n\
        typeList[sl] = data.getArch()->types->getBase(pt.getSize(), TYPE_FLOAT);\n\
    }\n",
            ),
            // A parameter that nothing reads has only its register to tell what it is. Without a type
            // its callers would pass it in an integer register. Of the 16 bytes of a register on
            // AArch64, a parameter is rarely more than the lower 8.
            (
                "\t  typeList.push_back(data.getArch()->types->getBase(paramtrial.getSize(), TYPE_UNKNOWN));\n\t  paramtrial.setSlot(slot + 1);\n",
                "\t  const ParamEntry *pe = paramtrial.getEntry();\n\t  type_metatype meta = TYPE_UNKNOWN;\n\t  if (pe != (const ParamEntry *)0 && pe->getType() == TYPECLASS_FLOAT) {\n\t    int4 more = paramtrial.getSize() - 8;\n\t    if (more > 0)\n\t      paramtrial.setAddress(paramtrial.getAddress() + (paramtrial.getAddress().isBigEndian() ? more : 0), 8);\n\t    if (paramtrial.getSize() == 4 || paramtrial.getSize() == 8) meta = TYPE_FLOAT;\n\t  }\n\t  typeList.push_back(data.getArch()->types->getBase(paramtrial.getSize(), meta));\n\t  paramtrial.setSlot(slot + 1);\n",
            ),
        ],
    ),
    // Do not re-split an already-heritaged range when there are no new free reads (e.g. after
    // combineInputVarnodes merged s0+s1 into d0 on ARM hard-float).
    (
        "heritage",
        &[(
            "    if ((*iter).size > 4 && max < (*iter).size) {\n",
            "    if ((*iter).size > 4 && max < (*iter).size && !(readvars.empty() && (*iter).oldAddresses())) {\n",
        )],
    ),
];

fn main() {
    let root = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("../..");
    let vendor = root.join("vendor/ghidra");
    let windows = std::env::var("CARGO_CFG_TARGET_OS").unwrap() == "windows";

    let mut zlib = cc::Build::new();
    zlib.include(vendor.join("zlib")).warnings(false).define("NO_GZIP", None);
    for f in ["adler32", "deflate", "inffast", "inflate", "inftrees", "trees", "zutil"] {
        zlib.file(vendor.join("zlib").join(format!("{f}.c")));
    }

    let mut b = cc::Build::new();
    b.cpp(true).std("c++14").warnings(false).include(vendor.join("cpp")).define("LOCAL_ZLIB", None);
    b.flag_if_supported("-ffp-contract=off"); // identical constant folding on every host
    if windows {
        b.define("_WINDOWS", None).define("NOMINMAX", None).flag_if_supported("/EHsc");
    }
    let compat = root.join("cpp/compat.h");
    if b.get_compiler().is_like_msvc() {
        b.flag(format!("/FI{}", compat.display())).flag("/bigobj");
    } else {
        b.flag("-include").flag(compat.to_str().unwrap());
    }
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let mut patched = Vec::new();
    for (file, changes) in PATCHES {
        let mut text = std::fs::read_to_string(vendor.join("cpp").join(format!("{file}.cc"))).unwrap().replace("\r\n", "\n");
        for (old, new) in *changes {
            assert_eq!(text.matches(old).count(), 1, "{file}.cc has changed: {old}");
            text = text.replace(old, new);
        }
        std::fs::write(out.join(format!("{file}.cc")), text).unwrap();
        patched.push(*file);
    }
    for f in SOURCES {
        b.file(if patched.contains(f) { out.join(format!("{f}.cc")) } else { vendor.join("cpp").join(format!("{f}.cc")) });
    }
    b.compile("ghidradecomp");
    zlib.compile("ghidrazlib");

    for p in ["build.rs", "../../cpp/compat.h", "../../cpp/ordered.h", "../../vendor/ghidra"] {
        println!("cargo:rerun-if-changed={}", Path::new(p).display());
    }
}
