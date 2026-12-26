//! Safe wrapper around the C++ bridge, and the worker processes that run it.
//!
//! The decompiler runs in child processes of this same executable. That gives parallelism, and
//! a crash or endless loop on hostile input costs one function instead of the whole run.

use crate::debug::DebugInfo;
use crate::image::{LoadOptions, Loaded, Program};
use crate::specs::Specs;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Mutex;
use std::time::Duration;

#[allow(unused_imports)]
use ghidra_decompiler as _;

type EmitFn = extern "C" fn(*mut c_void, c_int, u64, *const c_char, usize);

extern "C" {
    fn bs_new(id: *const c_char, p: *const u8, pn: usize, c: *const u8, cn: usize, s: *const u8, sn: usize) -> *mut c_void;
    fn bs_free(s: *mut c_void);
    fn bs_error(s: *mut c_void) -> *const c_char;
    fn bs_add_truncation(s: *mut c_void, xml: *const c_char);
    fn bs_add_segment(s: *mut c_void, addr: u64, size: u64, data: *const u8, n: usize, readonly: c_int);
    fn bs_add_constant(s: *mut c_void, addr: u64, size: u64);
    fn bs_init(s: *mut c_void) -> c_int;
    fn bs_address_ok(s: *mut c_void, addr: u64) -> c_int;
    fn bs_add_function(s: *mut c_void, addr: u64, noreturn: c_int, fixup: *const c_char) -> c_int;
    fn bs_add_import_slot(s: *mut c_void, slot: u64, target: u64) -> c_int;
    fn bs_set_context(s: *mut c_void, var: *const c_char, addr: u64, value: u32) -> c_int;
    fn bs_get_context(s: *mut c_void, var: *const c_char, addr: u64, value: *mut u32) -> c_int;
    fn bs_set_entry_register(s: *mut c_void, addr: u64, reg: *const c_char, value: u64) -> c_int;
    fn bs_add_format_fn(s: *mut c_void, addr: u64, sig: *const c_char, fmt_index: usize, is_scanf: c_int, is_windows: c_int, bits: c_int) -> c_int;
    fn bs_declare(s: *mut c_void, text: *const c_char) -> c_int;
    fn bs_decompile(s: *mut c_void, addr: u64, max_insns: u32, stub: c_int, last: u64, emit: EmitFn, ctx: *mut c_void) -> c_int;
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
    pub warnings: Vec<String>,
    /// Direct call targets, with the Thumb state on ARM.
    pub calls: Vec<(u64, Option<bool>)>,
    /// Jump targets outside the function's contiguous code.
    pub jumps: Vec<u64>,
    /// The functions this one ends in, when it has no other way to return.
    pub tails: Vec<u64>,
    pub indirect: u64,
    pub noreturn: bool,
    pub thunk: bool,
    pub instructions: u64,
    pub end: u64,
    pub decisions: u64,
    pub error: Option<String>,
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
        2 => out.calls.push((value, None)),
        3 => out.noreturn = true,
        4 => out.instructions = value,
        5 => out.end = value,
        6 => out.decisions = value,
        7 => out.indirect = value,
        8 => out.thunk = true,
        9 => out.jumps.push(value),
        10 => out.globals = text(),
        11 => out.tails.push(value),
        _ => {}
    }
}

fn prototype(p: &Program, name: &str, addr: u64) -> Option<String> {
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

    fn new(p: &Program, debug: &DebugInfo, specs: &Specs) -> Result<Engine> {
        let lang = p.language.as_deref().context("no processor specification")?;
        let l = specs.load(lang, &p.compiler)?;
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
        };
        if unsafe { *bs_error(s) } != 0 {
            e.check(-1)?;
        }
        for (space, size) in &l.truncate {
            let xml = CString::new(format!("<truncate_space space=\"{space}\" size=\"{size}\"/>"))?;
            unsafe { bs_add_truncation(s, xml.as_ptr()) };
        }
        for g in &p.segments {
            unsafe { bs_add_segment(s, g.addr, g.size, g.data.as_ptr(), g.data.len(), (!g.write) as c_int) };
        }
        for &(a, n) in &p.constant {
            unsafe { bs_add_constant(s, a, n) };
        }
        e.check(unsafe { bs_init(s) }).context("decompiler start-up")?;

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
        for i in &p.imports {
            if unsafe { bs_address_ok(s, i.addr) } == 0 {
                continue;
            }
            if !i.is_data {
                let bare = crate::libc::bare(&i.name);
                e.function(&Known { addr: i.addr, noreturn: crate::libc::never_returns(bare), thumb: None, like: None, declare: None }, false)?;
            }
            for &slot in &i.slots {
                if p.constant.contains(&(slot, p.bits as u64 / 8)) {
                    continue; // its contents, the import's address, say the same
                }
                e.check(unsafe { bs_add_import_slot(s, slot, i.addr) })?;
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
        for (&a, f) in &debug.functions {
            if p.seeds.contains_key(&a) {
                e.function(&Known { addr: a, noreturn: false, thumb: None, like: None, declare: None }, true)?;
                if let Some(d) = f.declaration(a, p.bits) {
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
        let out = self.attempt(addr, max_insns, stub, 0);
        // Compilers leave out the bounds check when a switch covers all values of an enumeration.
        // The end of the table is then only known from where its entries lead.
        let lost = |o: &Output| o.error.is_some() as usize * 100 + o.warnings.iter().filter(|w| LOST.iter().any(|l| w.contains(l))).count();
        let Some(&end) = self.ends.get(&addr).filter(|_| lost(&out) > 0) else { return out };
        let again = self.attempt(addr, max_insns, stub, end);
        if lost(&again) < lost(&out) { again } else { out }
    }

    fn attempt(&self, addr: u64, max_insns: u32, stub: bool, last: u64) -> Output {
        let mut out = Output { addr, ..Default::default() };
        let r = unsafe { bs_decompile(self.s, addr, max_insns, stub as c_int, last, collect, &mut out as *mut Output as *mut c_void) };
        if let Err(e) = self.check(r) {
            out = Output { addr, error: Some(e.to_string()), instructions: out.instructions, end: out.end, ..Default::default() };
        }
        out.warnings.sort();
        out.warnings.dedup();
        out.calls.sort_unstable();
        out.calls.dedup();
        if self.arm {
            for c in &mut out.calls {
                let mut v = 0;
                if unsafe { bs_get_context(self.s, c"TMode".as_ptr(), c.0, &mut v) } == 0 {
                    c.1 = Some(v != 0);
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
    pub sha256: String,
    pub arch: Option<String>,
    pub base: u64,
    pub entries: Vec<u64>,
    pub slice: Option<String>,
    pub member: Option<String>,
    pub max_insns: u32,
}

impl Job {
    pub fn options(&self) -> LoadOptions<'_> {
        LoadOptions {
            arch: self.arch.as_deref(),
            base: self.base,
            entries: &self.entries,
            slice: self.slice.as_deref(),
            member: self.member.as_deref(),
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
    std::thread::Builder::new().stack_size(512 << 20).spawn(worker_loop)?.join().expect("worker thread")
}

fn worker_loop() -> Result<()> {
    let mut lines = std::io::stdin().lock().lines();
    let mut out = std::io::stdout().lock();
    let job: Job = serde_json::from_str(&lines.next().context("no job")??)?;
    let specs = Specs::open()?;
    let data = std::fs::read(&job.path)?;
    if crate::sha256(&data) != job.sha256 {
        bail!("the input changed while it was being analysed");
    }
    let Loaded::Program(p) = crate::image::load(&data, &specs, &job.options())? else { bail!("not a program") };
    let mut p = *p;
    let debug = crate::debug::read(&data, &mut p, &job.options(), job.pdb.as_deref(), job.dsym.as_deref(), Some(&job.path))?;
    drop(data);
    let engine = Engine::new(&p, &debug, &specs);
    match &engine {
        Ok(_) => writeln!(out, "ready")?,
        Err(e) => {
            writeln!(out, "error {}", format!("{e:#}").replace('\n', " "))?;
            return Ok(());
        }
    }
    out.flush()?;
    let engine = engine?;
    for l in lines {
        match serde_json::from_str(&l?)? {
            Request::Know(ks) => {
                for k in ks {
                    engine.function(&k, true)?;
                }
            }
            Request::Run(a) => answer(&mut out, engine.decompile(a, job.max_insns, false))?,
            Request::Stub(a) => answer(&mut out, engine.decompile(a, 64, true))?,
        }
    }
    Ok(())
}

fn answer(out: &mut impl Write, r: Output) -> Result<()> {
    serde_json::to_writer(&mut *out, &r)?;
    out.write_all(b"\n")?;
    Ok(out.flush()?)
}

struct Worker {
    child: Child,
    stdin: ChildStdin,
    lines: Receiver<String>,
    told: usize,
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Worker {
    fn start(job: &Job) -> Result<Worker> {
        let mut child = Command::new(std::env::current_exe()?)
            .arg("--internal-worker")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context("cannot start a worker process")?;
        let mut stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let (tx, lines) = channel();
        std::thread::spawn(move || {
            for l in stdout.lines().map_while(Result::ok) {
                if tx.send(l).is_err() {
                    break;
                }
            }
        });
        writeln!(stdin, "{}", serde_json::to_string(job)?)?;
        let w = Worker { child, stdin, lines, told: 0 };
        match w.lines.recv_timeout(Duration::from_secs(300)) {
            Ok(l) if l == "ready" => Ok(w),
            Ok(l) => bail!("{}", l.trim_start_matches("error ")),
            Err(_) => bail!("the decompiler did not start"),
        }
    }

    fn send(&mut self, r: &Request) -> Result<()> {
        writeln!(self.stdin, "{}", serde_json::to_string(r)?)?;
        Ok(self.stdin.flush()?)
    }

    fn run(&mut self, addr: u64, stub: bool, known: &[Known], limit: Duration) -> Result<Output, &'static str> {
        let crash = "the decompiler crashed on this function";
        if self.told < known.len() {
            self.send(&Request::Know(known[self.told..].to_vec())).map_err(|_| crash)?;
            self.told = known.len();
        }
        self.send(&if stub { Request::Stub(addr) } else { Request::Run(addr) }).map_err(|_| crash)?;
        match self.lines.recv_timeout(limit) {
            Ok(l) => serde_json::from_str(&l).map_err(|_| "unreadable decompiler answer"),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err("time limit reached (raise it with --timeout)"),
            Err(_) => Err(crash),
        }
    }
}

pub struct Pool {
    job: Job,
    workers: Vec<Option<Worker>>,
    limit: Duration,
    /// Everything the workers were told so far; replayed after a crash.
    known: Vec<Known>,
}

impl Pool {
    pub fn new(job: Job, workers: usize, limit: Duration) -> Result<Pool> {
        // Start one now, so that a broken set-up is reported instead of hidden in every function.
        let first = Worker::start(&job)?;
        let mut v: Vec<Option<Worker>> = vec![Some(first)];
        v.resize_with(workers.max(1), || None);
        Ok(Pool { job, workers: v, limit, known: Vec::new() })
    }

    pub fn tell(&mut self, k: impl IntoIterator<Item = Known>) {
        self.known.extend(k);
    }

    /// Decompile all functions; results come back in the order of `addrs`.
    pub fn run(&mut self, addrs: &[u64], stubs: bool, progress: &(dyn Fn(usize) + Sync)) -> Vec<Output> {
        let next = AtomicUsize::new(0);
        let done = AtomicUsize::new(0);
        let results: Mutex<Vec<Option<Output>>> = Mutex::new((0..addrs.len()).map(|_| None).collect());
        let (job, known, limit) = (&self.job, &self.known[..], self.limit);
        // A worker takes a moment to start; only use as many as there is work for.
        let n = self.workers.len().min(addrs.len().div_ceil(8)).max(1);
        std::thread::scope(|s| {
            for slot in self.workers.iter_mut().take(n) {
                let (next, done, results) = (&next, &done, &results);
                s.spawn(move || loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= addrs.len() {
                        break;
                    }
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
