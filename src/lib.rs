//! Programmatic Rust library interface for `binspec`.
//!
//! Turns ELF, PE, COFF, NE, LE, MZ, Mach-O, WebAssembly, archive, and raw machine-code binaries into a
//! deterministic [`ir::Model`] and emits SysML v2, PlantUML, Mermaid, Graphviz DOT, SARIF v2.1.0,
//! C pseudocode, JSON, and semantic binary diffs.

pub mod analyze;
pub mod archive;
pub mod blob;
pub mod bottlenecks;
pub mod cache;
pub mod capture;
pub mod clift;
pub mod debug;
pub mod diff;
pub mod dos;
pub mod dotnet;
pub mod emit;
pub mod engine;
pub mod firmware;
pub mod forward;
pub mod guard;
pub mod image;
pub mod ioctl;
pub mod ir;
pub mod jvm;
pub mod libc;
pub mod lower;
pub mod mcp;
pub mod profile;
pub mod protocols;
pub mod pyinstaller;
pub mod redact;
pub mod resources;
pub mod security;
pub mod specs;
pub mod stats;
pub mod surfaces;
pub mod system;
pub mod ui;
pub mod unpack;
pub mod vtables;
pub mod wasm;
pub mod whereis;
pub mod win16;
pub mod winhelp;

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::Duration;

pub fn parse_number(s: &str) -> Result<u64, String> {
    let t = s.replace('_', "");
    match t.strip_prefix("0x").or(t.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16),
        None => t.parse(),
    }
    .map_err(|e| format!("'{s}' is not a number: {e}"))
}

pub fn sha256(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

/// Analyse a binary on disk with default settings (all functions, full algorithm detail).
pub fn analyze_file(path: &Path) -> Result<ir::Model> {
    let data = std::fs::read(path).with_context(|| format!("cannot read '{}'", path.display()))?;
    let full = std::path::absolute(path)?;
    let full_str = full.to_str().context("the path is not valid Unicode")?.to_string();
    let opts = analyze::Options {
        job: engine::Job {
            path: full_str,
            pdb: None,
            dsym: None,
            svd: None,
            snapshot: None,
            in_process: true,
            sha256: sha256(&data),
            arch: None,
            base: 0,
            entries: Vec::new(),
            slice: None,
            member: None,
            scan_prologues: false,
            max_insns: 100_000,
            measure: false,
            locate: false,
        },
        jobs: 1,
        timeout: Duration::from_secs(120),
        max_functions: usize::MAX,
        only: Vec::new(),
        interface_only: false,
        data_only: false,
        skip_runtime: false,
        bundle: false,
        fn_cache_dir: None,
        quiet: true,
    };
    analyze::analyze(&data, &opts)
}
