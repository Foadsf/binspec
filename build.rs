// Compiles the C bridge to the decompiler library built by crates/ghidra-decompiler.
fn main() {
    let mut b = cc::Build::new();
    b.cpp(true).std("c++14").warnings(false).include("vendor/ghidra/cpp").define("LOCAL_ZLIB", None);
    if std::env::var("CARGO_CFG_TARGET_OS").unwrap() == "windows" {
        b.define("_WINDOWS", None).define("NOMINMAX", None).flag_if_supported("/EHsc");
    }
    b.file("cpp/bridge.cc").file("cpp/stack_solve.cc").compile("binspecbridge");
    for p in ["build.rs", "cpp/bridge.cc", "cpp/stack_solve.cc", "cpp/stack_solve.h", "cpp/compat.h", "cpp/ordered.h", "specs/specs.bin"] {
        println!("cargo:rerun-if-changed={p}");
    }
}
