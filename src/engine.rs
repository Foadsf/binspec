//! Safe wrapper around the C++ bridge, and the worker processes that run it.
//!
//! The decompiler runs in child processes of this same executable. That gives parallelism, and
//! a crash or endless loop on hostile input costs one function instead of the whole run.

use crate::debug::DebugInfo;
use crate::image::{LoadOptions, Loaded, Program};
use crate::specs::Specs;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Condvar, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::Duration;

#[allow(unused_imports)]
use ghidra_decompiler as _;
#[cfg(not(target_vendor = "apple"))]
#[allow(unused_imports)]
use mimalloc as _; // the bridge calls it

type EmitFn = extern "C" fn(*mut c_void, c_int, u64, *const c_char, usize);

extern "C" {
    fn bs_new(id: *const c_char, p: *const u8, pn: usize, c: *const u8, cn: usize, s: *const u8, sn: usize) -> *mut c_void;
    fn bs_free(s: *mut c_void);
    fn bs_cpu_time() -> u64;
    fn bs_limit_memory(bytes: u64);
    fn bs_error(s: *mut c_void) -> *const c_char;
    fn bs_add_truncation(s: *mut c_void, xml: *const c_char);
    fn bs_add_segment(s: *mut c_void, addr: u64, size: u64, data: *const u8, n: usize, readonly: c_int);
    fn bs_add_constant(s: *mut c_void, addr: u64, size: u64);
    fn bs_add_reloc(s: *mut c_void, addr: u64, size: u64);
    fn bs_locate(s: *mut c_void);
    fn bs_init(s: *mut c_void) -> c_int;
    fn bs_address_ok(s: *mut c_void, addr: u64) -> c_int;
    fn bs_add_function(s: *mut c_void, addr: u64, noreturn: c_int, fixup: *const c_char) -> c_int;
    fn bs_add_import_slot(s: *mut c_void, slot: u64, target: u64) -> c_int;
    fn bs_set_ending(s: *mut c_void, addr: u64, is_far: c_int, removes: c_int) -> c_int;
    fn bs_set_context(s: *mut c_void, var: *const c_char, addr: u64, value: u32) -> c_int;
    fn bs_keep_mode(s: *mut c_void);
    fn bs_set_guard_check(s: *mut c_void, slot: u64) -> c_int;
    fn bs_get_context(s: *mut c_void, var: *const c_char, addr: u64, value: *mut u32) -> c_int;
    fn bs_set_entry_register(s: *mut c_void, addr: u64, reg: *const c_char, value: u64) -> c_int;
    fn bs_add_format_fn(s: *mut c_void, addr: u64, sig: *const c_char, fmt_index: usize, is_scanf: c_int, is_windows: c_int, bits: c_int) -> c_int;
    fn bs_add_enum(s: *mut c_void, name: *const c_char, size: u32, names: *const *const c_char, vals: *const i64, n: usize) -> c_int;
    fn bs_add_record_stub(s: *mut c_void, name: *const c_char, is_union: c_int) -> c_int;
    fn bs_add_global(s: *mut c_void, addr: u64, name: *const c_char, type_str: *const c_char) -> c_int;
    fn bs_set_record_fields(
        s: *mut c_void,
        name: *const c_char,
        is_union: c_int,
        size: u32,
        fnames: *const *const c_char,
        ftypes: *const *const c_char,
        foffsets: *const u32,
        n: usize,
    ) -> c_int;
    fn bs_declare(s: *mut c_void, text: *const c_char) -> c_int;
    fn bs_decompile(s: *mut c_void, addr: u64, max_insns: u32, stub: c_int, last: u64, retry: c_int, emit: EmitFn, ctx: *mut c_void) -> c_int;
}

/// What the analysis knows about a function before it is decompiled.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct Known {
    pub addr: u64,
    pub noreturn: bool,
    pub thumb: Option<bool>,
    /// Import this stub stands for, by position in `Program::imports`.
    pub like: Option<usize>,
    /// Signature in the decompiler's C dialect.
    pub declare: Option<String>,
}

#[derive(Serialize, Deserialize, Default, Clone)]
pub struct Output {
    pub addr: u64,
    pub code: String,
    /// Declarations of the global variables the code refers to.
    pub globals: String,
    /// Those of them that are in another memory than the program, with their address there.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub places: Vec<(String, u64)>,
    pub warnings: Vec<String>,
    /// Direct call targets, with the Thumb state on ARM.
    pub calls: Vec<(u64, Option<bool>)>,
    /// Jump targets outside the function's contiguous code.
    pub jumps: Vec<u64>,
    /// Where the decompiler asked about a function, in code it kept and in code it dropped.
    #[serde(default)]
    pub lookups: Vec<u64>,
    /// The functions this one ends in, when it has no other way to return.
    pub tails: Vec<u64>,
    pub indirect: u64,
    pub noreturn: bool,
    pub thunk: bool,
    pub instructions: u64,
    pub end: u64,
    pub decisions: u64,
    pub error: Option<String>,
    /// The pieces of the program this function consists of, as (start, end); only with `Job::locate`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ranges: Vec<(u64, u64)>,
    /// Lines of `code` with the addresses of the instructions they come from; only with `Job::locate`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lines: Vec<(u32, Vec<u64>)>,
    /// Values computed as PC- or relocation-dependent addresses in this function.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addrs: Vec<u64>,
    /// Values loaded or used as shift-invariant plain numbers in this function.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nums: Vec<u64>,
    /// Pre-lifted C AST produced inside the worker process so the coordinator avoids serial C parsing.
    #[serde(default)]
    pub lifted: Option<crate::clift::Lifted>,
    /// Microseconds of processor time for taking in what the worker was told, and for this function.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spent: Option<(u64, u64)>,
    /// How many facts the workers had been told when this function was read.
    #[serde(skip)]
    pub knew: usize,
}

/// The text of the exception in bridge.cc.
const MEMORY: &str = "memory limit reached";

impl Output {
    fn out_of_memory(&self) -> bool {
        self.error.as_deref().is_some_and(|e| e.contains(MEMORY))
    }
}

struct Engine {
    s: *mut c_void,
    arm: bool,
    windows: bool,
    bits: u32,
    registers: Vec<(CString, u64)>,
    self_register: Option<CString>,
    /// Declarations of the imports, by position.
    prototypes: Vec<Option<String>>,
    /// Format-string variadic metadata of imports, by position.
    formats: Vec<Option<(&'static str, usize, bool)>>,
    fixups: Vec<(u64, CString)>,
    /// Known ends of functions.
    ends: std::collections::BTreeMap<u64, u64>,
    /// Known C-identifier debug type names for worker-side `clift::lift_with_types`.
    extra_types: std::collections::BTreeSet<String>,
}

impl Drop for Engine {
    fn drop(&mut self) {
        unsafe { bs_free(self.s) }
    }
}

extern "C" fn collect(ctx: *mut c_void, kind: c_int, value: u64, text: *const c_char, len: usize) {
    let out = unsafe { &mut *(ctx as *mut Output) };
    let text = || String::from_utf8_lossy(unsafe { std::slice::from_raw_parts(text as *const u8, len) }).into_owned();
    match kind {
        0 => out.code = text(),
        1 => out.warnings.push(text()),
        2 => out.calls.push((value, match text().as_str() { "T" => Some(true), "A" => Some(false), _ => None })),
        3 => out.noreturn = true,
        4 => out.instructions = value,
        5 => out.end = value,
        6 => out.decisions = value,
        7 => out.indirect = value,
        8 => out.thunk = true,
        9 => out.jumps.push(value),
        10 => out.globals = text(),
        11 => out.tails.push(value),
        12 => out.lookups.push(value),
        13 => out.ranges.push((value, value)),
        14 => out.ranges.last_mut().unwrap().1 = value,
        15 => out.lines.push((value as u32, Vec::new())),
        16 => out.lines.last_mut().unwrap().1.push(value),
        17 => out.places.push((text(), value)),
        18 => out.addrs.push(value),
        19 => out.nums.push(value),
        _ => {}
    }
}

fn prototype(p: &Program, name: &str, addr: u64) -> Option<String> {
    if p.format == "NE" {
        return crate::win16::prototype(name, addr);
    }
    let d = crate::libc::prototype(crate::libc::bare(name), addr, p.bits, p.format == "PE" || p.format == "COFF")?;
    // With these calling conventions the decompiler finds variable arguments only when it is not
    // told about the fixed ones.
    let blind = p.arch.starts_with("riscv") || p.arch.starts_with("loongarch") || p.arch == "aarch64" && p.format == "Mach-O";
    Some(d).filter(|d| !(blind && d.contains("...")))
}

/// Signs that a jump table was read beyond its end.
const LOST: &[&str] = &["Bad instruction", "overlaps", "Truncating", "jumptable", "switch case", "Heritage"];

impl Engine {
    fn check(&self, r: c_int) -> Result<()> {
        if r != 0 {
            bail!("{}", unsafe { CStr::from_ptr(bs_error(self.s)) }.to_string_lossy());
        }
        Ok(())
    }

    fn new(p: &Program, debug: &DebugInfo, specs: &Specs, locate: bool) -> Result<Engine> {
        let lang = p.language.as_deref().context("no processor specification")?;
        let l = specs.load(lang, &p.compiler, p.hard_float)?;
        let id = CString::new(format!("{lang}:{}", p.compiler))?;
        let s = unsafe {
            bs_new(id.as_ptr(), l.pspec.as_ptr(), l.pspec.len(), l.cspec.as_ptr(), l.cspec.len(), l.sla.as_ptr(), l.sla.len())
        };
        let mut e = Engine {
            s,
            arm: lang.starts_with("ARM:"),
            windows: p.format == "PE" || p.format == "COFF",
            bits: p.bits,
            registers: p.registers.iter().map(|r| (CString::new(r.0).unwrap(), r.1)).collect(),
            self_register: p.self_register.map(|r| CString::new(r).unwrap()),
            prototypes: p.imports.iter().map(|i| prototype(p, &i.name, 0)).collect(),
            formats: p.imports.iter().map(|i| crate::libc::format_spec(&i.name)).collect(),
            fixups: Vec::new(),
            ends: p.seeds.iter().filter_map(|(a, s)| Some((*a, a.checked_add(s.size?)?))).collect(),
            extra_types: debug.types.iter().filter(|t| crate::debug::is_c_ident(&t.name)).map(|t| t.name.clone()).collect(),
        };
        if unsafe { *bs_error(s) } != 0 {
            e.check(-1)?;
        }
        for (space, size) in &l.truncate {
            let xml = CString::new(format!("<truncate_space space=\"{space}\" size=\"{size}\"/>"))?;
            unsafe { bs_add_truncation(s, xml.as_ptr()) };
        }
        for g in &p.segments {
            let skip = if g.write { 0 } else { p.header_end(g) };
            if skip > 0 {
                let cut = (skip as usize).min(g.data.len());
                unsafe { bs_add_segment(s, g.addr, skip, g.data.as_ptr(), cut, 0) };
                if skip < g.size {
                    let rest = &g.data[cut..];
                    unsafe { bs_add_segment(s, g.addr + skip, g.size - skip, rest.as_ptr(), rest.len(), 1) };
                }
            } else {
                unsafe { bs_add_segment(s, g.addr, g.size, g.data.as_ptr(), g.data.len(), (!g.write) as c_int) };
            }
        }
        for &(a, n) in &p.constant {
            unsafe { bs_add_constant(s, a, n) };
        }
        for &(a, n) in &p.reloc_slots {
            unsafe { bs_add_reloc(s, a, n) };
        }
        if locate {
            unsafe { bs_locate(s) };
        }
        e.check(unsafe { bs_init(s) }).context("decompiler start-up")?;

        // Old ARM processors have no Thumb instructions, and their specification no such state.
        let mut v = 0;
        e.arm = e.arm && unsafe { bs_get_context(s, c"TMode".as_ptr(), 0, &mut v) } == 0;
        if e.arm && p.format == "ELF" && !p.mapped {
            unsafe { bs_keep_mode(s) };
        }

        // Helper functions the compiler specification can describe by effect (stack probes, PIC thunks).
        let cspec = String::from_utf8_lossy(&l.cspec);
        for part in cspec.split("<callfixup name=\"").skip(1) {
            let Some((name, rest)) = part.split_once('"') else { continue };
            let rest = rest.split("</callfixup>").next().unwrap_or("");
            for t in rest.split("<target name=\"").skip(1).filter_map(|t| t.split_once('"')) {
                for (a, s) in &p.seeds {
                    if s.name.as_deref() == Some(t.0) {
                        e.fixups.push((*a, CString::new(name)?));
                    }
                }
            }
        }
        if let Some(slot) = p.guard_check.filter(|a| unsafe { bs_address_ok(s, *a) } != 0) {
            e.check(unsafe { bs_set_guard_check(s, slot) })?;
        }
        for i in &p.imports {
            if unsafe { bs_address_ok(s, i.addr) } == 0 {
                continue;
            }
            if !i.is_data {
                let bare = crate::libc::bare(&i.name);
                e.function(&Known { addr: i.addr, noreturn: crate::libc::never_returns(bare), thumb: None, like: None, declare: None }, false)?;
            }
            for &slot in &i.slots {
                if p.plain_slots.contains(&slot) {
                    continue;
                }
                e.check(unsafe { bs_add_import_slot(s, slot, i.addr) })?;
            }
            if !i.is_data && p.format == "NE" {
                let bytes = crate::win16::parameter_bytes(i.library.as_deref().unwrap_or(""), &i.name);
                e.check(unsafe { bs_set_ending(s, i.addr, 1, bytes.map_or(0, |n| 4 + n as c_int)) })?;
            } else if !i.is_data && e.windows && e.bits == 32 && p.arch == "x86" {
                // `_name@12`: __stdcall with 12 bytes of parameters
                let bytes = i.name.rsplit_once('@').filter(|_| !i.name.starts_with(['?', '@'])).and_then(|n| n.1.parse::<u8>().ok());
                if let Some(n) = bytes.filter(|n| n % 4 == 0) {
                    e.check(unsafe { bs_set_ending(s, i.addr, 0, 4 + n as c_int) })?;
                }
            }
            if !i.is_data {
                if let Some(d) = prototype(p, &i.name, i.addr) {
                    // A prototype is a hint; the program is analysed without it if it does not fit.
                    let _ = e.check(unsafe { bs_declare(s, CString::new(d)?.as_ptr()) });
                }
                if let Some((sig, idx, is_scanf)) = crate::libc::format_spec(&i.name) {
                    let _ = e.check(unsafe { bs_add_format_fn(s, i.addr, CString::new(sig)?.as_ptr(), idx, is_scanf as c_int, e.windows as c_int, e.bits as c_int) });
                }
            }
        }
        for (&a, on) in &p.thumb {
            e.thumb(a, *on)?;
        }
        // Register DWARF/PDB composite types (enums, then struct/union stubs, then topologically ordered fields)
        // so Ghidra recovers named field accesses instead of raw pointer arithmetic.
        let mut defined_types = std::collections::BTreeSet::new();
        for t in &debug.types {
            if t.kind == "enum" && !t.values.is_empty() && crate::debug::is_c_ident(&t.name) {
                if let Ok(cname) = CString::new(t.name.as_str()) {
                    let cnames: Vec<CString> = t.values.iter().filter_map(|(n, _)| CString::new(n.as_str()).ok()).collect();
                    let ptrs: Vec<*const c_char> = cnames.iter().map(|c| c.as_ptr()).collect();
                    let vals: Vec<i64> = t.values.iter().filter(|(n, _)| !n.contains('\0')).map(|(_, v)| *v).collect();
                    if ptrs.len() == vals.len() && !ptrs.is_empty() {
                        if unsafe { bs_add_enum(s, cname.as_ptr(), t.size as u32, ptrs.as_ptr(), vals.as_ptr(), ptrs.len()) } == 0 {
                            defined_types.insert(t.name.clone());
                        }
                    }
                }
            }
        }
        let records: Vec<&crate::ir::TypeDef> = debug
            .types
            .iter()
            .filter(|t| matches!(t.kind, "struct" | "union") && t.size > 0 && t.size <= 0x100000 && !t.fields.is_empty() && crate::debug::is_c_ident(&t.name))
            .collect();
        let mut stubs_added = Vec::new();
        for t in &records {
            if let Ok(cname) = CString::new(t.name.as_str()) {
                let is_union = (t.kind == "union") as c_int;
                if unsafe { bs_add_record_stub(s, cname.as_ptr(), is_union) } == 0 {
                    stubs_added.push(*t);
                }
            }
        }
        // Order records so embedded value-field dependencies are populated before enclosing records.
        let mut remaining: Vec<&crate::ir::TypeDef> = stubs_added;
        for _ in 0..8 {
            if remaining.is_empty() {
                break;
            }
            let mut next_round = Vec::new();
            let mut progressed = false;
            for t in remaining {
                let pending_dep = t.fields.iter().any(|f| {
                    let ft = f.ty.trim();
                    if ft.contains('*') || ft.contains('&') {
                        return false;
                    }
                    let base = ft
                        .trim_start_matches("const ")
                        .trim_start_matches("struct ")
                        .trim_start_matches("union ")
                        .split('[')
                        .next()
                        .unwrap_or("")
                        .trim();
                    base != t.name && !defined_types.contains(base) && records.iter().any(|r| r.name == base)
                });
                if pending_dep {
                    next_round.push(t);
                    continue;
                }
                if let Ok(cname) = CString::new(t.name.as_str()) {
                    let is_union = (t.kind == "union") as c_int;
                    let mut fnames = Vec::with_capacity(t.fields.len());
                    let mut ftypes = Vec::with_capacity(t.fields.len());
                    let mut foffsets = Vec::with_capacity(t.fields.len());
                    for f in &t.fields {
                        if let (Ok(fn_c), Ok(ft_c)) = (CString::new(f.name.as_str()), CString::new(f.ty.as_str())) {
                            fnames.push(fn_c);
                            ftypes.push(ft_c);
                            foffsets.push(f.offset as u32);
                        }
                    }
                    let nptrs: Vec<*const c_char> = fnames.iter().map(|c| c.as_ptr()).collect();
                    let tptrs: Vec<*const c_char> = ftypes.iter().map(|c| c.as_ptr()).collect();
                    if unsafe { bs_set_record_fields(s, cname.as_ptr(), is_union, t.size as u32, nptrs.as_ptr(), tptrs.as_ptr(), foffsets.as_ptr(), nptrs.len()) } == 0 {
                        defined_types.insert(t.name.clone());
                        progressed = true;
                    }
                }
            }
            remaining = next_round;
            if !progressed {
                // Break any remaining cycles cleanly.
                for t in remaining {
                    if let Ok(cname) = CString::new(t.name.as_str()) {
                        let is_union = (t.kind == "union") as c_int;
                        let mut fnames = Vec::new();
                        let mut ftypes = Vec::new();
                        let mut foffsets = Vec::new();
                        for f in &t.fields {
                            if let (Ok(fn_c), Ok(ft_c)) = (CString::new(f.name.as_str()), CString::new(f.ty.as_str())) {
                                fnames.push(fn_c);
                                ftypes.push(ft_c);
                                foffsets.push(f.offset as u32);
                            }
                        }
                        let nptrs: Vec<*const c_char> = fnames.iter().map(|c| c.as_ptr()).collect();
                        let tptrs: Vec<*const c_char> = ftypes.iter().map(|c| c.as_ptr()).collect();
                        let _ = unsafe { bs_set_record_fields(s, cname.as_ptr(), is_union, t.size as u32, nptrs.as_ptr(), tptrs.as_ptr(), foffsets.as_ptr(), nptrs.len()) };
                    }
                }
                break;
            }
        }
        for (&a, g) in &debug.globals {
            if crate::debug::is_c_ident(&g.name) && unsafe { bs_address_ok(s, a) } != 0 {
                if let (Ok(cn), Ok(ct)) = (CString::new(g.name.as_str()), CString::new(g.ty.as_str())) {
                    let _ = unsafe { bs_add_global(s, a, cn.as_ptr(), ct.as_ptr()) };
                }
            }
        }
        // Register format-string call-site recovery for statically linked printf/scanf wrappers too.
        for (&a, seed) in &p.seeds {
            if let Some(name) = &seed.name {
                let norm = name.strip_prefix("__mingw_").unwrap_or(name);
                if let Some((sig, idx, is_scanf)) = crate::libc::format_spec(norm) {
                    if let Ok(csig) = CString::new(sig) {
                        let _ = unsafe { bs_add_format_fn(s, a, csig.as_ptr(), idx, is_scanf as c_int, e.windows as c_int, e.bits as c_int) };
                    }
                }
            }
        }
        for (&a, f) in &debug.functions {
            if p.seeds.contains_key(&a) {
                e.function(&Known { addr: a, noreturn: false, thumb: None, like: None, declare: None }, true)?;
                if let Some(d) = f.declaration(a, p.bits, &defined_types) {
                    let _ = e.check(unsafe { bs_declare(s, CString::new(d)?.as_ptr()) });
                }
            }
        }
        Ok(e)
    }

    fn thumb(&self, a: u64, on: bool) -> Result<()> {
        if !self.arm {
            return Ok(());
        }
        self.check(unsafe { bs_set_context(self.s, c"TMode".as_ptr(), a, on as u32) })
    }

    fn function(&self, k: &Known, internal: bool) -> Result<()> {
        let fixup = self.fixups.iter().find(|f| f.0 == k.addr).map_or(std::ptr::null(), |f| f.1.as_ptr());
        self.check(unsafe { bs_add_function(self.s, k.addr, k.noreturn as c_int, fixup) })?;
        if let Some(d) = k.like.and_then(|i| self.prototypes[i].as_ref()) {
            let d = CString::new(d.replacen(" fn_0(", &format!(" fn_{:x}(", k.addr), 1))?;
            let _ = self.check(unsafe { bs_declare(self.s, d.as_ptr()) });
        }
        if let Some((sig, idx, is_scanf)) = k.like.and_then(|i| self.formats[i]) {
            let _ = self.check(unsafe { bs_add_format_fn(self.s, k.addr, CString::new(sig)?.as_ptr(), idx, is_scanf as c_int, self.windows as c_int, self.bits as c_int) });
        }
        if let Some(d) = &k.declare {
            let _ = self.check(unsafe { bs_declare(self.s, CString::new(d.as_str())?.as_ptr()) });
        }
        if let Some(t) = k.thumb {
            self.thumb(k.addr, t)?;
        }
        if internal {
            for (r, v) in &self.registers {
                self.check(unsafe { bs_set_entry_register(self.s, k.addr, r.as_ptr(), *v) })?;
            }
            if let Some(r) = &self.self_register {
                self.check(unsafe { bs_set_entry_register(self.s, k.addr, r.as_ptr(), k.addr) })?;
            }
        }
        Ok(())
    }

    fn decompile(&self, addr: u64, max_insns: u32, stub: bool) -> Output {
        let end = self.ends.get(&addr).copied();
        let mut out = self.attempt(addr, max_insns, stub, end.unwrap_or(0), false);
        // Compilers leave out the bounds check when a switch covers all values of an enumeration.
        // The end of the table is then only known from where its entries lead.
        let lost = |o: &Output| o.error.is_some() as usize * 100 + o.warnings.iter().filter(|w| LOST.iter().any(|l| w.contains(l))).count();
        if let Some(end) = end.filter(|_| lost(&out) > 0 && !out.out_of_memory()) {
            let mut again = self.attempt(addr, max_insns, stub, end, true);
            let both: std::collections::BTreeSet<u64> = out.lookups.iter().chain(&again.lookups).copied().collect();
            if lost(&again) < lost(&out) {
                std::mem::swap(&mut out, &mut again);
            }
            out.lookups = both.into_iter().collect();
        }
        if !stub && out.error.is_none() && !out.code.is_empty() {
            out.lifted = crate::clift::lift_with_lines(&out.code, &self.extra_types, &out.lines).ok();
        }
        out
    }

    fn attempt(&self, addr: u64, max_insns: u32, stub: bool, last: u64, retry: bool) -> Output {
        let mut out = Output { addr, ..Default::default() };
        let r = unsafe { bs_decompile(self.s, addr, max_insns, stub as c_int, last, retry as c_int, collect, &mut out as *mut Output as *mut c_void) };
        if let Err(e) = self.check(r) {
            out = Output { addr, error: Some(e.to_string()), instructions: out.instructions, end: out.end, lookups: out.lookups, ..Default::default() };
        }
        out.warnings.sort();
        out.warnings.dedup();
        out.calls.sort_unstable();
        out.calls.dedup();
        if self.arm {
            for c in &mut out.calls {
                if c.1.is_none() {
                    let mut v = 0;
                    if unsafe { bs_get_context(self.s, c"TMode".as_ptr(), c.0, &mut v) } == 0 {
                        c.1 = Some(v != 0);
                    }
                }
            }
        }
        out
    }
}

/// How a worker finds and reads the same program as its parent.
#[derive(Serialize, Deserialize, Clone)]
pub struct Job {
    pub path: String,
    pub pdb: Option<String>,
    pub dsym: Option<String>,
    #[serde(default)]
    pub svd: Option<String>,
    /// Optional pre-parsed binary snapshot written once by the parent so N workers skip re-parsing.
    #[serde(default)]
    pub snapshot: Option<String>,
    /// Run the decompiler in-process on a dedicated thread instead of spawning `--internal-worker`
    /// (used when `binspec` is embedded as a Rust library inside another executable).
    #[serde(default)]
    pub in_process: bool,
    pub sha256: String,
    pub arch: Option<String>,
    pub base: u64,
    pub entries: Vec<u64>,
    pub slice: Option<String>,
    pub member: Option<String>,
    #[serde(default)]
    pub scan_prologues: bool,
    pub max_insns: u32,
    /// Report the time spent with every answer.
    #[serde(default)]
    pub measure: bool,
    /// Report which instructions the functions and their statements come from.
    #[serde(default)]
    pub locate: bool,
}

#[derive(Serialize, Deserialize)]
struct SnapshotHeader {
    format: String,
    arch: String,
    bits: u32,
    big: bool,
    #[serde(default)]
    hard_float: bool,
    language: Option<String>,
    compiler: String,
    segments: Vec<SegMeta>,
    constant: Vec<(u64, u64)>,
    reloc_slots: Vec<(u64, u64)>,
    plain_slots: BTreeSet<u64>,
    guard_check: Option<u64>,
    imports: Vec<crate::image::Import>,
    seeds: BTreeMap<u64, crate::image::Seed>,
    thumb: BTreeMap<u64, bool>,
    mapped: bool,
    registers: Vec<(String, u64)>,
    self_register: Option<String>,
    debug: DebugInfo,
}

#[derive(Serialize, Deserialize)]
struct SegMeta {
    addr: u64,
    size: u64,
    data_len: usize,
    write: bool,
    exec: bool,
}

const SNAP_MAGIC: &[u8; 8] = b"BSNAP001";

fn write_snapshot(p: &Program, debug: &DebugInfo) -> Result<PathBuf> {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("binspec_snap_{}_{}.bin", std::process::id(), n));
    let hdr = SnapshotHeader {
        format: p.format.clone(),
        arch: p.arch.clone(),
        bits: p.bits,
        big: p.big,
        hard_float: p.hard_float,
        language: p.language.clone(),
        compiler: p.compiler.clone(),
        segments: p.segments.iter().map(|s| SegMeta { addr: s.addr, size: s.size, data_len: s.data.len(), write: s.write, exec: s.exec }).collect(),
        constant: p.constant.clone(),
        reloc_slots: p.reloc_slots.clone(),
        plain_slots: p.plain_slots.clone(),
        guard_check: p.guard_check,
        imports: p
            .imports
            .iter()
            .map(|i| crate::image::Import { library: i.library.clone(), name: i.name.clone(), is_data: i.is_data, slots: i.slots.clone(), addr: i.addr })
            .collect(),
        seeds: p.seeds.clone(),
        thumb: p.thumb.clone(),
        mapped: p.mapped,
        registers: p.registers.iter().map(|&(r, v)| (r.to_string(), v)).collect(),
        self_register: p.self_register.map(String::from),
        debug: debug.clone(),
    };
    let hdr_bytes = serde_json::to_vec(&hdr)?;
    let mut f = std::io::BufWriter::new(std::fs::File::create(&path)?);
    f.write_all(SNAP_MAGIC)?;
    f.write_all(&(hdr_bytes.len() as u64).to_le_bytes())?;
    f.write_all(&hdr_bytes)?;
    for s in &p.segments {
        f.write_all(&s.data)?;
    }
    f.flush()?;
    Ok(path)
}

fn read_snapshot(path: &str) -> Result<(Program, DebugInfo)> {
    let mut f = std::io::BufReader::new(std::fs::File::open(path)?);
    let mut magic = [0u8; 8];
    f.read_exact(&mut magic)?;
    if &magic != SNAP_MAGIC {
        bail!("invalid worker snapshot");
    }
    let mut len_buf = [0u8; 8];
    f.read_exact(&mut len_buf)?;
    let hdr_len = u64::from_le_bytes(len_buf) as usize;
    let mut hdr_bytes = vec![0u8; hdr_len];
    f.read_exact(&mut hdr_bytes)?;
    let hdr: SnapshotHeader = serde_json::from_slice(&hdr_bytes)?;
    let mut segments = Vec::with_capacity(hdr.segments.len());
    for sm in hdr.segments {
        let mut data = vec![0u8; sm.data_len];
        f.read_exact(&mut data)?;
        segments.push(crate::image::Segment { addr: sm.addr, size: sm.size, data, write: sm.write, exec: sm.exec });
    }
    let intern_reg = |r: &str| -> &'static str {
        match r {
            "gp" => "gp",
            "t9" => "t9",
            "r2" => "r2",
            "r12" => "r12",
            "r13" => "r13",
            "r30" => "r30",
            "x2" => "x2",
            "x3" => "x3",
            other => Box::leak(other.to_string().into_boxed_str()),
        }
    };
    let p = Program {
        format: hdr.format,
        arch: hdr.arch,
        bits: hdr.bits,
        big: hdr.big,
        hard_float: hdr.hard_float,
        language: hdr.language,
        compiler: hdr.compiler,
        segments,
        constant: hdr.constant,
        reloc_slots: hdr.reloc_slots,
        plain_slots: hdr.plain_slots,
        guard_check: hdr.guard_check,
        imports: hdr.imports,
        seeds: hdr.seeds,
        thumb: hdr.thumb,
        mapped: hdr.mapped,
        registers: hdr.registers.iter().map(|(r, v)| (intern_reg(r), *v)).collect(),
        self_register: hdr.self_register.as_deref().map(intern_reg),
        ..Default::default()
    };
    Ok((p, hdr.debug))
}

impl Job {
    pub fn options(&self) -> LoadOptions<'_> {
        LoadOptions {
            arch: self.arch.as_deref(),
            base: self.base,
            entries: &self.entries,
            slice: self.slice.as_deref(),
            member: self.member.as_deref(),
            scan_prologues: self.scan_prologues,
        }
    }
}

#[derive(Serialize, Deserialize)]
enum Request {
    Know(Vec<Known>),
    Run(u64),
    Stub(u64),
}

/// Entry point of a worker process.
pub fn worker_main() -> Result<()> {
    // Deeply nested code makes the decompiler recurse deeply.
    std::thread::Builder::new().stack_size(64 << 20).spawn(worker_loop)?.join().expect("worker thread")
}

fn write_frame(w: &mut impl Write, payload: &[u8]) -> std::io::Result<()> {
    w.write_all(&(payload.len() as u32).to_le_bytes())?;
    w.write_all(payload)?;
    w.flush()
}

fn read_frame(r: &mut impl Read) -> std::io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(Some(buf))
}

fn worker_loop() -> Result<()> {
    let mut input = BufReader::with_capacity(64 * 1024, std::io::stdin().lock());
    let mut out = BufWriter::with_capacity(64 * 1024, std::io::stdout().lock());
    let job_bytes = read_frame(&mut input)?.context("no job")?;
    let job: Job = serde_json::from_slice(&job_bytes)?;
    let specs = Specs::open()?;
    let (p, debug) = if let Some(snap) = &job.snapshot {
        read_snapshot(snap)?
    } else {
        let data = std::fs::read(&job.path)?;
        if crate::sha256(&data) != job.sha256 {
            bail!("the input changed while it was being analysed");
        }
        let (data, _) = crate::unpack::open(&data, job.member.as_deref())?;
        let Loaded::Program(p) = crate::image::load(&data, &specs, &job.options())? else { bail!("not a program") };
        let mut p = *p;
        let mut debug = crate::debug::read(&data, &mut p, &job.options(), job.pdb.as_deref(), job.dsym.as_deref(), Some(&job.path))?;
        if let Some(svd_path) = job.svd.as_deref() {
            let xml = std::fs::read_to_string(svd_path)?;
            for reg in crate::firmware::parse_svd(&xml)? {
                p.objects.entry(reg.addr).or_insert((reg.name.clone(), reg.size_bytes));
                debug.globals.entry(reg.addr).or_insert(crate::debug::DebugGlobal {
                    name: reg.name,
                    ty: crate::firmware::svd_c_type(reg.size_bytes).into(),
                    size: reg.size_bytes,
                });
            }
        }
        (p, debug)
    };
    let engine = Engine::new(&p, &debug, &specs, job.locate);
    match &engine {
        Ok(_) => write_frame(&mut out, b"ready")?,
        Err(e) => {
            let msg = format!("error {}", format!("{e:#}").replace('\n', " "));
            write_frame(&mut out, msg.as_bytes())?;
            return Ok(());
        }
    }
    let engine = engine?;
    if let Some(kilobytes) = std::env::var("BINSPEC_MEMORY").ok().and_then(|v| v.parse::<u32>().ok()) {
        unsafe { bs_limit_memory((kilobytes as u64) << 10) };
    }
    let mut told = 0;
    let now = || unsafe { bs_cpu_time() };
    while let Some(frame) = read_frame(&mut input)? {
        let start = now();
        match serde_json::from_slice(&frame)? {
            Request::Know(ks) => {
                for k in ks {
                    engine.function(&k, true)?;
                }
                told += now() - start;
            }
            Request::Run(a) => {
                let mut r = engine.decompile(a, job.max_insns, false);
                if job.measure {
                    r.spent = Some((std::mem::take(&mut told), now() - start));
                }
                answer(&mut out, r)?;
            }
            Request::Stub(a) => answer(&mut out, engine.decompile(a, 64, true))?,
        }
    }
    Ok(())
}

fn answer(out: &mut impl Write, r: Output) -> Result<()> {
    let payload = serde_json::to_vec(&r)?;
    Ok(write_frame(out, &payload)?)
}

/// A thread that reads deeply nested functions back.
fn reader() -> std::thread::Builder {
    std::thread::Builder::new().stack_size(16 << 20)
}

enum WorkerTransport {
    Subprocess {
        child: Child,
        stdin: BufWriter<ChildStdin>,
        frames: Receiver<Vec<u8>>,
    },
    InProcess {
        tx: Option<Sender<Request>>,
        rx: Receiver<Output>,
        handle: Option<JoinHandle<()>>,
    },
}

struct Worker {
    transport: WorkerTransport,
    told: usize,
    /// Only while checking: the facts this worker was told and the functions it read.
    past: Option<(Vec<Known>, Vec<u64>)>,
}

impl Drop for Worker {
    fn drop(&mut self) {
        match &mut self.transport {
            WorkerTransport::Subprocess { child, .. } => {
                let _ = child.kill();
                let _ = child.wait();
            }
            WorkerTransport::InProcess { tx, handle, .. } => {
                let _ = tx.take();
                if let Some(h) = handle.take() {
                    let _ = h.join();
                }
            }
        }
    }
}

impl Worker {
    fn start(job: &Job) -> Result<Worker> {
        if job.in_process {
            return Self::start_in_process(job);
        }
        let mut child = Command::new(std::env::current_exe()?)
            .arg("--internal-worker")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context("cannot start a worker process")?;
        let mut stdin = BufWriter::with_capacity(64 * 1024, child.stdin.take().unwrap());
        let mut stdout = BufReader::with_capacity(64 * 1024, child.stdout.take().unwrap());
        let (tx, frames) = channel();
        std::thread::spawn(move || {
            while let Ok(Some(frame)) = read_frame(&mut stdout) {
                if tx.send(frame).is_err() {
                    break;
                }
            }
        });
        write_frame(&mut stdin, &serde_json::to_vec(job)?)?;
        let w = Worker { transport: WorkerTransport::Subprocess { child, stdin, frames }, told: 0, past: std::env::var_os("BINSPEC_CHECK").map(|_| Default::default()) };
        let WorkerTransport::Subprocess { frames, .. } = &w.transport else { unreachable!() };
        match frames.recv_timeout(Duration::from_secs(300)) {
            Ok(b) if b == b"ready" => Ok(w),
            Ok(b) => {
                let s = String::from_utf8_lossy(&b);
                bail!("{}", s.trim_start_matches("error "))
            }
            Err(_) => bail!("the decompiler did not start"),
        }
    }

    fn start_in_process(job: &Job) -> Result<Worker> {
        let (req_tx, req_rx) = channel::<Request>();
        let (res_tx, res_rx) = channel::<Output>();
        let (ready_tx, ready_rx) = channel::<Result<(), String>>();
        let job_clone = job.clone();
        let handle = std::thread::Builder::new()
            .stack_size(64 << 20)
            .spawn(move || {
                let init = (|| -> Result<Engine> {
                    let specs = Specs::open()?;
                    let (p, debug) = if let Some(snap) = &job_clone.snapshot {
                        read_snapshot(snap)?
                    } else {
                        let data = std::fs::read(&job_clone.path)?;
        let (data, _) = crate::unpack::open(&data, job_clone.member.as_deref())?;
                        let Loaded::Program(p) = crate::image::load(&data, &specs, &job_clone.options())? else {
                            bail!("not a program");
                        };
                        let mut p = *p;
                        let debug = crate::debug::read(
                            &data,
                            &mut p,
                            &job_clone.options(),
                            job_clone.pdb.as_deref(),
                            job_clone.dsym.as_deref(),
                            Some(&job_clone.path),
                        )?;
                        (p, debug)
                    };
                    Engine::new(&p, &debug, &specs, job_clone.locate)
                })();
                let engine = match init {
                    Ok(e) => {
                        let _ = ready_tx.send(Ok(()));
                        e
                    }
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!("{e:#}")));
                        return;
                    }
                };
                for req in req_rx {
                    match req {
                        Request::Know(ks) => {
                            for k in ks {
                                if engine.function(&k, true).is_err() {
                                    return;
                                }
                            }
                        }
                        Request::Run(a) => {
                            if res_tx.send(engine.decompile(a, job_clone.max_insns, false)).is_err() {
                                return;
                            }
                        }
                        Request::Stub(a) => {
                            if res_tx.send(engine.decompile(a, 64, true)).is_err() {
                                return;
                            }
                        }
                    }
                }
            })
            .context("cannot start in-process decompiler thread")?;
        match ready_rx.recv_timeout(Duration::from_secs(300)) {
            Ok(Ok(())) => Ok(Worker {
                transport: WorkerTransport::InProcess { tx: Some(req_tx), rx: res_rx, handle: Some(handle) },
                told: 0,
                past: None,
            }),
            Ok(Err(e)) => bail!("{e}"),
            Err(_) => bail!("the decompiler did not start"),
        }
    }

    fn run_delta(&mut self, addr: u64, stub: bool, delta: &[Known], limit: Duration) -> Result<Output, &'static str> {
        let started = std::time::Instant::now();
        let mut r = self.ask(addr, stub, delta, limit);
        if let Some((facts, read)) = &mut self.past {
            facts.extend_from_slice(delta);
            if let (false, Ok(out), Some(job)) = (stub, &r, CHECKED.get()) {
                check(job, facts, read, out, limit);
            }
            read.push(addr);
        }
        if !stub {
            if r.is_err() {
                crate::stats::count("crashes and time limits", 1);
            }
            let spent = r.as_mut().ok().and_then(|o| o.spent.take());
            crate::stats::reading(addr, started.elapsed(), r.as_ref().map_or(0, |o| o.instructions), spent);
        }
        r
    }

    fn ask(&mut self, addr: u64, stub: bool, delta: &[Known], limit: Duration) -> Result<Output, &'static str> {
        let crash = "the decompiler crashed on this function";
        match &mut self.transport {
            WorkerTransport::Subprocess { stdin, frames, .. } => {
                if !delta.is_empty() {
                    let payload = serde_json::to_vec(&Request::Know(delta.to_vec())).map_err(|_| crash)?;
                    write_frame(stdin, &payload).map_err(|_| crash)?;
                    self.told += delta.len();
                }
                let req = if stub { Request::Stub(addr) } else { Request::Run(addr) };
                let payload = serde_json::to_vec(&req).map_err(|_| crash)?;
                write_frame(stdin, &payload).map_err(|_| crash)?;
                match frames.recv_timeout(limit) {
                    // What such a function leaves behind stays in the process, so a new one takes over.
                    Ok(b) => match crate::ir::read_json::<Output>(&b) {
                        Ok(out) if out.out_of_memory() => Err(MEMORY),
                        r => r.map_err(|_| "unreadable decompiler answer"),
                    },
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err("time limit reached (raise it with --timeout)"),
                    Err(_) => Err(crash),
                }
            }
            WorkerTransport::InProcess { tx, rx, .. } => {
                let tx = tx.as_ref().ok_or(crash)?;
                if !delta.is_empty() {
                    tx.send(Request::Know(delta.to_vec())).map_err(|_| crash)?;
                    self.told += delta.len();
                }
                let req = if stub { Request::Stub(addr) } else { Request::Run(addr) };
                tx.send(req).map_err(|_| crash)?;
                match rx.recv_timeout(limit) {
                    Ok(out) => Ok(out),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err("time limit reached (raise it with --timeout)"),
                    Err(_) => Err(crash),
                }
            }
        }
    }

    fn run(&mut self, addr: u64, stub: bool, known: &[Known], limit: Duration) -> Result<Output, &'static str> {
        let delta = if self.told < known.len() { &known[self.told..] } else { &[] };
        self.run_delta(addr, stub, delta, limit)
    }
}

/// Set while checking, see [`check`].
static CHECKED: std::sync::OnceLock<Job> = std::sync::OnceLock::new();

/// With BINSPEC_CHECK in the environment, every reading is repeated by a new worker that knows the
/// same but has read nothing. A difference means that something survives inside a worker, which
/// makes the result depend on scheduling. The functions whose reading causes it are named.
fn check(job: &Job, facts: &[Known], read: &[u64], out: &Output, limit: Duration) {
    let again = |first: &[u64]| -> Option<Output> {
        let mut w = Worker::start(job).ok()?;
        w.past = None;
        let mut delta = facts;
        for a in first {
            let _ = w.ask(*a, false, delta, limit);
            delta = &[];
        }
        w.ask(out.addr, false, delta, limit).ok()
    };
    let same = |o: &Option<Output>| o.as_ref().is_none_or(|o| (&o.code, &o.globals, &o.warnings, &o.ranges, &o.lines, &o.addrs, &o.nums) == (&out.code, &out.globals, &out.warnings, &out.ranges, &out.lines, &out.addrs, &out.nums));
    let fresh = again(&[]);
    if same(&fresh) {
        return;
    }
    let fresh = fresh.unwrap_or_default();
    let change = out.code.lines().zip(fresh.code.lines()).find(|(a, b)| a != b);
    eprintln!("not the same: fn_{:x} after {} others with {} facts: {change:?} {:?} {:?}", out.addr, read.len(), facts.len(), out.warnings, fresh.warnings);
    if !same(&again(read)) {
        eprintln!("  nor when the others are read again with the same facts");
        return;
    }
    // Halve the list of functions read before as long as one half is enough.
    let mut cause = read.to_vec();
    while cause.len() > 1 {
        let (a, b) = cause.split_at(cause.len() / 2);
        cause = if same(&again(b)) {
            b.to_vec()
        } else if same(&again(a)) {
            a.to_vec()
        } else {
            break;
        };
    }
    eprintln!("  caused by reading {}", cause.iter().map(|a| format!("fn_{a:x}")).collect::<Vec<_>>().join(" "));
}

/// Reading a function of more instructions than this takes as long as reading hundreds of others.
/// Such a function waits until the rest is known, so that it does not have to be read again.
pub const LARGE: u64 = 2000;

pub struct Pool {
    job: Job,
    snapshot_path: Option<PathBuf>,
    workers: Vec<Option<Worker>>,
    limit: Duration,
    /// Everything the workers were told so far; replayed after a crash.
    known: Vec<Known>,
    /// Sizes as the file states them. Large functions go first, so that none is left for the end.
    sizes: BTreeMap<u64, u64>,
    /// Where finished readings are kept, and what they depend on besides the function's address.
    cache: Option<(PathBuf, String)>,
}

fn largest_first(sizes: &BTreeMap<u64, u64>, addrs: &mut [u64]) {
    addrs.sort_by_key(|a| (std::cmp::Reverse(sizes.get(a).copied().unwrap_or(0)), *a));
}

impl Drop for Pool {
    fn drop(&mut self) {
        self.workers.clear();
        if let Some(p) = &self.snapshot_path {
            let _ = std::fs::remove_file(p);
        }
    }
}

impl Pool {
    pub fn new(mut job: Job, p: &Program, debug: &DebugInfo, workers: usize, limit: Duration) -> Result<Pool> {
        let snapshot_path = write_snapshot(p, debug).ok();
        if let Some(sp) = &snapshot_path {
            job.snapshot = sp.to_str().map(String::from);
        }
        // Start one now, so that a broken set-up is reported instead of hidden in every function.
        let _t = crate::stats::phase("start first worker");
        if std::env::var_os("BINSPEC_CHECK").is_some() {
            let _ = CHECKED.set(job.clone());
        }
        let first = Worker::start(&job)?;
        let mut v: Vec<Option<Worker>> = vec![Some(first)];
        v.resize_with(workers.max(1), || None);
        let sizes = p.seeds.iter().filter_map(|(a, s)| Some((*a, s.size?))).collect();
        Ok(Pool { job, snapshot_path, workers: v, limit, known: Vec::new(), sizes, cache: None })
    }

    pub fn use_cache(&mut self, dir: PathBuf, context: String) {
        self.cache = Some((dir, context));
    }

    /// Keep readings that were made with everything there is to know.
    pub fn store<'a>(&self, outputs: impl Iterator<Item = &'a Output>) {
        if let Some((dir, context)) = &self.cache {
            for o in outputs.filter(|o| o.error.is_none() && o.knew != usize::MAX) {
                let _ = crate::cache::put_fn(dir, &crate::cache::fn_digest(context, o.addr), o);
            }
        }
    }

    /// How many facts the workers know, or will know before their next function.
    pub fn facts(&self) -> usize {
        self.known.len()
    }

    pub fn tell(&mut self, k: impl IntoIterator<Item = Known>) {
        self.known.extend(k);
    }

    /// Stream functions through the worker pool without batch barriers: as each function completes,
    /// `on_output` receives its result and returns `(new_addrs, new_known)` to enqueue immediately.
    /// Only the very large ones wait until there is nothing else left to read.
    pub fn run_streaming<F>(&mut self, mut initial: Vec<u64>, mut on_output: F)
    where
        F: FnMut(Output) -> (Vec<u64>, Vec<Known>),
    {
        if initial.is_empty() {
            return;
        }
        // By the size in the file, at four bytes for an instruction, until one was read.
        let mut large: BTreeMap<u64, bool> = self.sizes.iter().map(|(a, n)| (*a, *n > LARGE * 4)).collect();
        let mut waiting: Vec<u64>;
        (waiting, initial) = initial.into_iter().partition(|a| large.get(a) == Some(&true));
        if initial.is_empty() {
            std::mem::swap(&mut initial, &mut waiting);
        }
        largest_first(&self.sizes, &mut initial);
        let n = self.workers.len().max(1);
        let queue_state = (Mutex::new((VecDeque::from(initial), false)), Condvar::new());
        let known_lock = RwLock::new(std::mem::take(&mut self.known));
        let (tx, rx) = channel::<Output>();
        let job = &self.job;
        let limit = self.limit;
        let cache = &self.cache;
        let sizes = &self.sizes;
        let mut in_flight = queue_state.0.lock().unwrap().0.len();

        std::thread::scope(|s| {
            for slot in self.workers.iter_mut().take(n) {
                let (queue_state, known_lock, tx) = (&queue_state, &known_lock, tx.clone());
                let _ = reader().spawn_scoped(s, move || loop {
                    let addr = {
                        let (lock, cvar) = queue_state;
                        let mut guard = lock.lock().unwrap();
                        while guard.0.is_empty() && !guard.1 {
                            guard = cvar.wait(guard).unwrap();
                        }
                        match guard.0.pop_front() {
                            Some(a) => a,
                            None => break,
                        }
                    };
                    let kept = cache.as_ref().and_then(|(dir, context)| crate::cache::get_fn(dir, &crate::cache::fn_digest(context, addr)));
                    if let Some(mut out) = kept {
                        crate::stats::count("readings from the cache", 1);
                        out.knew = usize::MAX;
                        if tx.send(out).is_err() {
                            break;
                        }
                        continue;
                    }
                    if slot.is_none() {
                        *slot = Worker::start(job).ok();
                    }
                    let (delta, knew) = {
                        let guard = known_lock.read().unwrap();
                        let told = slot.as_ref().map_or(0, |w| w.told);
                        (if told < guard.len() { guard[told..].to_vec() } else { Vec::new() }, guard.len())
                    };
                    let r = match slot {
                        Some(w) => w.run_delta(addr, false, &delta, limit),
                        None => Err("cannot start a worker process"),
                    };
                    let mut r = r.unwrap_or_else(|e| {
                        *slot = None;
                        Output { addr, error: Some(e.into()), ..Default::default() }
                    });
                    r.knew = knew;
                    if tx.send(r).is_err() {
                        break;
                    }
                });
            }
            drop(tx);
            while in_flight > 0 {
                let Ok(out) = rx.recv() else { break };
                in_flight -= 1;
                if out.error.is_none() {
                    large.insert(out.addr, out.instructions > LARGE);
                }
                let (more, new_known) = on_output(out);
                let (late, mut more): (Vec<u64>, Vec<u64>) = more.into_iter().partition(|a| large.get(a) == Some(&true));
                waiting.extend(late);
                if in_flight == 0 && more.is_empty() {
                    more = std::mem::take(&mut waiting);
                    largest_first(sizes, &mut more);
                }
                if !new_known.is_empty() {
                    known_lock.write().unwrap().extend(new_known);
                }
                if !more.is_empty() {
                    let (lock, cvar) = &queue_state;
                    let mut guard = lock.lock().unwrap();
                    for a in more {
                        guard.0.push_back(a);
                        in_flight += 1;
                    }
                    cvar.notify_all();
                }
            }
            let (lock, cvar) = &queue_state;
            lock.lock().unwrap().1 = true;
            cvar.notify_all();
        });
        self.known = known_lock.into_inner().unwrap();
    }

    /// Decompile all functions; results come back in the order of `addrs`.
    pub fn run(&mut self, addrs: &[u64], stubs: bool, progress: &(dyn Fn(usize) + Sync)) -> Vec<Output> {
        let mut order: Vec<usize> = (0..addrs.len()).collect();
        order.sort_by_key(|&i| std::cmp::Reverse(self.sizes.get(&addrs[i]).copied().unwrap_or(0)));
        let order = &order;
        let next = AtomicUsize::new(0);
        let done = AtomicUsize::new(0);
        let results: Mutex<Vec<Option<Output>>> = Mutex::new((0..addrs.len()).map(|_| None).collect());
        let (job, known, limit) = (&self.job, &self.known[..], self.limit);
        // A worker takes a moment to start; only use more than there are if there is work for them.
        // A very large function is work enough.
        let started = self.workers.iter().filter(|w| w.is_some()).count();
        let large = addrs.iter().filter(|a| self.sizes.get(a).is_some_and(|n| *n > LARGE * 4)).count();
        let n = self.workers.len().min(addrs.len().div_ceil(8).max(large).max(started.min(addrs.len()))).max(1);
        std::thread::scope(|s| {
            for slot in self.workers.iter_mut().take(n) {
                let (next, done, results) = (&next, &done, &results);
                let _ = reader().spawn_scoped(s, move || loop {
                    let Some(&i) = order.get(next.fetch_add(1, Ordering::Relaxed)) else { break };
                    if slot.is_none() {
                        *slot = Worker::start(job).ok();
                    }
                    let r = match slot {
                        Some(w) => w.run(addrs[i], stubs, known, limit),
                        None => Err("cannot start a worker process"),
                    };
                    let r = r.unwrap_or_else(|e| {
                        *slot = None;
                        Output { addr: addrs[i], error: Some(e.into()), ..Default::default() }
                    });
                    results.lock().unwrap()[i] = Some(r);
                    progress(done.fetch_add(1, Ordering::Relaxed) + 1);
                });
            }
        });
        results.into_inner().unwrap().into_iter().map(|r| r.unwrap()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Ghidra's XML parser uses process-global state, so in-process unit tests serialize Engine::new.
    static ENGINE_LOCK: Mutex<()> = Mutex::new(());

    fn raw_engine(lang: &str, base: u64, code: &[u8], thumb: &[(u64, bool)]) -> Engine {
        let specs = Specs::open().unwrap();
        let compiler = specs.compiler(lang, "default").unwrap().to_string();
        let mut p = Program {
            format: "raw".into(),
            kind: "raw_code".into(),
            os: "none".into(),
            arch: lang.split(':').next().unwrap().to_ascii_lowercase(),
            bits: 32,
            language: Some(lang.into()),
            compiler,
            segments: vec![crate::image::Segment { addr: base, size: code.len() as u64, data: code.to_vec(), write: false, exec: true }],
            thumb: thumb.iter().copied().collect(),
            ..Default::default()
        };
        p.seeds.insert(base, crate::image::Seed { name: None, size: None, source: "test" });
        Engine::new(&p, &DebugInfo::default(), &specs, false).unwrap()
    }

    /// Changing TMode on the same worker must invalidate SLEIGH's DisassemblyCache when the same
    /// address is decoded again.
    #[test]
    fn arm_disassembly_cache_clears_on_tmode_change() {
        let _lock = ENGINE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // 0x1000: Thumb `adds r0, r0, r1; bx lr` (4 bytes). As ARM, 1 instruction (`strbmi`) falling
        // off the end of the segment, so 0x1000 stays in ARM's 2-slot DisassemblyCache.
        let code = [0x40, 0x18, 0x70, 0x47];
        let e = raw_engine("ARM:LE:32:v8", 0x1000, &code, &[(0x1000, false)]);
        e.function(&Known { addr: 0x1000, noreturn: false, thumb: Some(false), like: None, declare: None }, true).unwrap();
        // As a stub, because a full reading decodes more addresses at its end, which can push 0x1000 out.
        let wrong = e.decompile(0x1000, 200, true);
        assert!(wrong.warnings.iter().any(|w| w.contains("Bad instruction")) && wrong.instructions == 1, "expected ARM misdecode: insns={} warns={:?}\n{}", wrong.instructions, wrong.warnings, wrong.code);
        e.thumb(0x1000, true).unwrap();
        let right = e.decompile(0x1000, 200, false);
        assert!(right.warnings.is_empty() && right.instructions == 2 && right.code.contains("param_1 + param_2"), "stale DisassemblyCache: insns={} warns={:?}\n{}", right.instructions, right.warnings, right.code);
    }

    /// Splitting a range with bs_set_context must invalidate SLEIGH's ContextCache even when the
    /// target address has never been decoded before (not in DisassemblyCache).
    #[test]
    fn arm_context_cache_clears_on_tmode_split() {
        let _lock = ENGINE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // 0x1000: ARM `bx lr` (4 bytes)
        // 0x1004: Thumb `adds r0, r0, r1; bx lr` (4 bytes)
        // 0x1008: ARM `add r0, r0, r1; bx lr` (8 bytes)
        let code = [
            0x1e, 0xff, 0x2f, 0xe1,
            0x40, 0x18, 0x70, 0x47,
            0x01, 0x00, 0x80, 0xe0, 0x1e, 0xff, 0x2f, 0xe1,
        ];
        let e = raw_engine("ARM:LE:32:v8", 0x1000, &code, &[(0x1000, false)]);
        for a in [0x1000, 0x1004, 0x1008] {
            e.function(&Known { addr: a, noreturn: false, thumb: None, like: None, declare: None }, true).unwrap();
        }
        let first = e.decompile(0x1000, 200, false);
        assert!(first.warnings.is_empty() && first.instructions == 1, "{:?}", first.warnings);
        e.thumb(0x1004, true).unwrap();
        e.thumb(0x1008, false).unwrap();
        let second = e.decompile(0x1004, 200, false);
        assert!(second.warnings.is_empty() && second.instructions == 2 && second.code.contains("param_1 + param_2"), "stale ContextCache: insns={} warns={:?}\n{}", second.instructions, second.warnings, second.code);
        // Neighbouring ARM function at 0x1008 must stay ARM.
        let arm = e.decompile(0x1008, 200, false);
        assert!(arm.warnings.is_empty() && arm.instructions == 2 && arm.code.contains("param_1 + param_2"), "ARM neighbour broken: insns={} warns={:?}\n{}", arm.instructions, arm.warnings, arm.code);
    }

    /// The same cache invalidation applies to other processors' context variables (MIPS16 ISA_MODE).
    #[test]
    fn mips16_isa_mode_clears_sleigh_caches() {
        let _lock = ENGINE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // 0x1000: MIPS32 `jr $ra; nop` (8 bytes)
        // 0x1008: MIPS16 `jr $ra` (0xe820) with delay-slot `li $v0, 42` (0x6a2a).
        //         As MIPS32 word 0x6a2ae820 (opcode 0x1a, MIPS64 `ldl`), 0x1008 is invalid.
        let code = [
            0x08, 0x00, 0xe0, 0x03, 0x00, 0x00, 0x00, 0x00,
            0x20, 0xe8, 0x2a, 0x6a,
        ];
        // ContextCache on MIPS16 ISA_MODE: 0x1000 caches [0x1000, max] with ISA_MODE=0; splitting
        // at 0x1008 to ISA_MODE=1 must invalidate ContextCache before 0x1008 is decoded.
        let e = raw_engine("MIPS:LE:32:default", 0x1000, &code, &[]);
        for a in [0x1000, 0x1008] {
            e.function(&Known { addr: a, noreturn: false, thumb: None, like: None, declare: None }, true).unwrap();
        }
        let first = e.decompile(0x1000, 200, false);
        assert!(first.warnings.is_empty(), "{:?}", first.warnings);
        e.check(unsafe { bs_set_context(e.s, c"ISA_MODE".as_ptr(), 0x1008, 1) }).unwrap();
        let second = e.decompile(0x1008, 200, false);
        assert!(second.warnings.is_empty() && (second.code.contains("42") || second.code.contains("0x2a")), "stale MIPS ContextCache: insns={} warns={:?}\n{}", second.instructions, second.warnings, second.code);
        // DisassemblyCache on MIPS16 ISA_MODE: 0x1008 + 0x100a are now in MIPS's 2-slot cache as
        // MIPS16; switching ISA_MODE back to 0 must clear DisassemblyCache.
        e.check(unsafe { bs_set_context(e.s, c"ISA_MODE".as_ptr(), 0x1008, 0) }).unwrap();
        let third = e.decompile(0x1008, 200, false);
        assert!(third.warnings.iter().any(|w| w.contains("Bad instruction")), "stale MIPS DisassemblyCache: insns={} warns={:?}\n{}", third.instructions, third.warnings, third.code);
    }

    /// Tracked entry registers live in ContextInternal::trackbase (outside ContextCache/DisassemblyCache),
    /// so changing one on the same worker already takes effect on the next decompilation.
    #[test]
    fn changed_entry_register_takes_effect_on_same_worker() {
        let _lock = ENGINE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // 0x1000: MIPS32 `addiu $v0, $gp, 0x10; jr $ra; nop` (12 bytes)
        let code = [0x10, 0x00, 0x82, 0x27, 0x08, 0x00, 0xe0, 0x03, 0x00, 0x00, 0x00, 0x00];
        let e = raw_engine("MIPS:LE:32:default", 0x1000, &code, &[]);
        e.function(&Known { addr: 0x1000, noreturn: false, thumb: None, like: None, declare: None }, true).unwrap();
        e.check(unsafe { bs_set_entry_register(e.s, 0x1000, c"gp".as_ptr(), 0x10000) }).unwrap();
        let r1 = e.decompile(0x1000, 200, false);
        assert!(r1.code.contains("0x10010") || r1.code.contains("65552"), "gp=0x10000:\n{}", r1.code);
        e.check(unsafe { bs_set_entry_register(e.s, 0x1000, c"gp".as_ptr(), 0x20000) }).unwrap();
        let r2 = e.decompile(0x1000, 200, false);
        assert!(r2.code.contains("0x20010") || r2.code.contains("131088"), "gp=0x20000:\n{}", r2.code);
    }

    /// Thumb `bx pc` transitions to ARM at `(pc + 4) & ~3` for both stubs and mixed functions,
    /// computed ARM/Thumb stubs preserve target mode (bit 0), and no temporary TMode leaks.
    #[test]
    fn arm_bx_pc_and_interworking_stubs() {
        let _lock = ENGINE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // 0x1000: Thumb mixed_fn (bx pc at 4n+2, no nop): adds r0,#3; bx pc; .arm add r0,r0,#5; bx lr
        // 0x100c: Thumb stub_b: bx pc; nop; .arm ldr ip,[pc]; add pc,ip,pc; .word 0; (0x101c) b 0x1040
        // 0x1020: Thumb stub_c: bx pc; nop; .arm ldr pc,[pc,#-4]; .word 0x1040
        // 0x102c: Thumb stub_v7 (ARM target 0x1040): movw ip,#0x1040; movt ip,#0; bx ip
        // 0x1038: Thumb neighbor: adds r0,r0,r1; bx lr (must stay Thumb after mixed_fn/stubs!)
        // 0x1040: ARM target: add r0,r0,#17; bx lr
        let code: Vec<u8> = [
            // 0x1000: adds r0, #3 (0x3003); bx pc (0x4778)
            0x03, 0x30, 0x78, 0x47,
            // 0x1004: .arm add r0, r0, #5 (0xe2800005); bx lr (0xe12fff1e)
            0x05, 0x00, 0x80, 0xe2, 0x1e, 0xff, 0x2f, 0xe1,
            // 0x100c: bx pc (0x4778); nop (0x46c0)
            0x78, 0x47, 0xc0, 0x46,
            // 0x1010: .arm ldr ip, [pc] (0xe59fc000); add pc, ip, pc (0xe08cf00f); .word 0x24 (0x1040 - 0x1014 - 8 = 0x24)
            0x00, 0xc0, 0x9f, 0xe5, 0x0f, 0xf0, 0x8c, 0xe0, 0x24, 0x00, 0x00, 0x00,
            // 0x101c: .arm b 0x1040 (imm = (0x1040 - 0x1024)/4 = 7 -> 0xea000007)
            0x07, 0x00, 0x00, 0xea,
            // 0x1020: bx pc (0x4778); b #-6 (0xe7fd); .arm ldr pc, [pc, #-4] (0xe51ff004); .word 0x1040
            0x78, 0x47, 0xfd, 0xe7, 0x04, 0xf0, 0x1f, 0xe5, 0x40, 0x10, 0x00, 0x00,
            // 0x102c: movw ip, #0x1040 (f241 0c40); movt ip, #0 (f2c0 0c00); bx ip (4760); nop (bf00)
            0x41, 0xf2, 0x40, 0x0c, 0xc0, 0xf2, 0x00, 0x0c, 0x60, 0x47, 0x00, 0xbf,
            // 0x1038: Thumb neighbor: adds r0, r0, r1 (0x1840); bx lr (0x4770); nop; nop
            0x40, 0x18, 0x70, 0x47, 0x00, 0xbf, 0x00, 0xbf,
            // 0x1040: ARM target: add r0, r0, #17 (0xe2800011); bx lr (0xe12fff1e)
            0x11, 0x00, 0x80, 0xe2, 0x1e, 0xff, 0x2f, 0xe1,
        ].to_vec();
        let e = raw_engine("ARM:LE:32:v8", 0x1000, &code, &[(0x1000, true), (0x1040, false)]);
        for (a, t) in [(0x1000, true), (0x100c, true), (0x1020, true), (0x102c, true), (0x1038, true), (0x1040, false)] {
            e.function(&Known { addr: a, noreturn: false, thumb: Some(t), like: None, declare: None }, true).unwrap();
        }
        // Mixed Thumb->ARM function without nop (bx pc at 4n+2) computes param_1 + 8 cleanly.
        let mixed = e.decompile(0x1000, 200, false);
        assert!(mixed.warnings.is_empty() && mixed.code.contains("param_1 + 8"), "mixed_fn:\n{}\nwarns={:?}", mixed.code, mixed.warnings);
        // All three stub forms resolve to ARM target 0x1040 with thumb=Some(false) and thunk=true.
        for stub_addr in [0x100c, 0x1020, 0x102c] {
            let s = e.decompile(stub_addr, 200, false);
            assert!(s.warnings.is_empty() && s.thunk && s.calls == [(0x1040, Some(false))], "stub {stub_addr:#x}: thunk={} calls={:?} warns={:?}\n{}", s.thunk, s.calls, s.warnings, s.code);
        }
        // Temporary ARM context inside mixed_fn/stubs must not leak to Thumb neighbor 0x1038.
        let mut tmode = 0;
        assert_eq!(unsafe { bs_get_context(e.s, c"TMode".as_ptr(), 0x1004, &mut tmode) }, 0);
        assert_eq!(tmode, 1, "TMode at 0x1004 leaked after mixed_fn");
        let nb = e.decompile(0x1038, 200, false);
        assert!(nb.warnings.is_empty() && nb.code.contains("param_1 + param_2"), "neighbor:\n{}", nb.code);
        // Safety net: falling through past symbol end into a known function warns; tail call does not.
        let tail = e.attempt(0x101c, 200, false, 0x1020, false);
        assert!(!tail.warnings.iter().any(|w| w.contains("past the size")), "tail call warned: {:?}", tail.warnings);
        let ov_code = [0x01, 0x30, 0x02, 0x30, 0x70, 0x47]; // 0x1000: adds r0,#1; 0x1002: adds r0,#2; bx lr
        let ov = raw_engine("ARM:LE:32:v8", 0x1000, &ov_code, &[(0x1000, true)]);
        for a in [0x1000, 0x1002] {
            ov.function(&Known { addr: a, noreturn: false, thumb: Some(true), like: None, declare: None }, true).unwrap();
        }
        let ov_out = ov.attempt(0x1000, 200, false, 0x1002, false);
        assert!(ov_out.warnings.iter().any(|w| w.contains("past the size of this symbol")), "missing overrun warning: {:?}", ov_out.warnings);
        // Big-endian ARM (BE32): Thumb `bx pc; nop` -> ARM `add r0, r0, #5; bx lr`.
        let be_code = [0x47, 0x78, 0x46, 0xc0, 0xe2, 0x80, 0x00, 0x05, 0xe1, 0x2f, 0xff, 0x1e];
        let be = raw_engine("ARM:BE:32:v8", 0x1000, &be_code, &[(0x1000, true)]);
        be.function(&Known { addr: 0x1000, noreturn: false, thumb: Some(true), like: None, declare: None }, true).unwrap();
        let be_out = be.decompile(0x1000, 200, false);
        assert!(be_out.warnings.is_empty() && be_out.code.contains("param_1 + 5"), "BE32 bx pc:\n{}\nwarns={:?}", be_out.code, be_out.warnings);
    }
}
