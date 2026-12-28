// Compiles the vendored, unmodified Ghidra decompiler and SLEIGH engine as a static library.
use std::path::{Path, PathBuf};

const SOURCES: &[&str] = &[
    // CORE
    "xml",
    "marshal",
    "space",
    "float",
    "address",
    "pcoderaw",
    "translate",
    "opcodes",
    "globalcontext",
    // DECCORE
    "capability",
    "architecture",
    "options",
    "graph",
    "cover",
    "block",
    "cast",
    "typeop",
    "database",
    "cpool",
    "comment",
    "stringmanage",
    "modelrules",
    "fspec",
    "action",
    "loadimage",
    "grammar",
    "varnode",
    "op",
    "type",
    "variable",
    "varmap",
    "jumptable",
    "emulate",
    "emulateutil",
    "flow",
    "userop",
    "expression",
    "multiprecision",
    "funcdata",
    "funcdata_block",
    "funcdata_op",
    "funcdata_varnode",
    "unionresolve",
    "pcodeinject",
    "heritage",
    "prefersplit",
    "rangeutil",
    "ruleaction",
    "subflow",
    "blockaction",
    "merge",
    "double",
    "transform",
    "constseq",
    "bitfield",
    "coreaction",
    "condexe",
    "override",
    "dynamic",
    "crc32",
    "prettyprint",
    "printlanguage",
    "printc",
    "printjava",
    "memstate",
    "opbehavior",
    "paramid",
    "signature",
    // SLEIGH
    "sleigh",
    "pcodeparse",
    "pcodecompile",
    "sleighbase",
    "slghsymbol",
    "slghpatexpress",
    "slghpattern",
    "semantics",
    "context",
    "slaformat",
    "compression",
    "filemanage",
    // EXTRA
    "sleigh_arch",
    "inject_sleigh",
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
    for f in SOURCES {
        b.file(vendor.join("cpp").join(format!("{f}.cc")));
    }
    b.compile("ghidradecomp");
    zlib.compile("ghidrazlib");

    for p in ["build.rs", "../../cpp/compat.h", "../../vendor/ghidra"] {
        println!("cargo:rerun-if-changed={}", Path::new(p).display());
    }
}
