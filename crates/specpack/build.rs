// Builds Ghidra's SLEIGH compiler as a static library with a C entry point.
use std::path::Path;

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
    // SLACOMP
    "slgh_compile",
    "slghparse",
    "slghscan",
];

fn main() {
    let root = Path::new("../../vendor/ghidra");
    let mut zlib = cc::Build::new();
    zlib.include(root.join("zlib")).warnings(false).define("NO_GZIP", None);
    for f in ["adler32", "deflate", "inffast", "inflate", "inftrees", "trees", "zutil"] {
        zlib.file(root.join("zlib").join(format!("{f}.c")));
    }

    let mut b = cc::Build::new();
    b.cpp(true)
        .std("c++14")
        .warnings(false)
        .include(root.join("cpp"))
        .include(root.join("zlib"))
        .define("LOCAL_ZLIB", None)
        .define("main", "sleigh_main_unused");
    if std::env::var("CARGO_CFG_TARGET_OS").unwrap() == "windows" {
        b.define("_WINDOWS", None).define("NOMINMAX", None).flag_if_supported("/EHsc");
    }
    let compat = Path::new("../../cpp/compat.h").canonicalize().unwrap();
    let compat = compat.to_str().unwrap().trim_start_matches(r"\\?\").to_string();
    if b.get_compiler().is_like_msvc() {
        b.flag(format!("/FI{compat}"));
    } else {
        b.flag("-include").flag(&compat);
    }
    for f in SOURCES {
        b.file(root.join("cpp").join(format!("{f}.cc")));
    }
    b.file("shim.cc");
    b.compile("slacomp");
    zlib.compile("slazlib");
    println!("cargo:rerun-if-changed=shim.cc");
    println!("cargo:rerun-if-changed=../../vendor/ghidra");
}
