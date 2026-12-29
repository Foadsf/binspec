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
    (
        "funcdata_varnode",
        &[(
            "    vn->def->setOutput((Varnode *)0);\n    vn->def = (PcodeOp *)0;\n",
            "    vn->lociter.settle();\n    vn->defiter.settle();\n    vn->def->setOutput((Varnode *)0);\n    vn->def = (PcodeOp *)0;\n",
        )],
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
