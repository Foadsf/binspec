//! Drives the decompiler over a whole program and assembles the specification.

use crate::clift::{self, Lifted};
use crate::debug::{self, DebugInfo};
use crate::engine::{Job, Known, Output, Pool};
use crate::image::{self, Loaded, Program};
use crate::ir::*;
use crate::specs::Specs;
use crate::{blob, libc, stats};
use anyhow::{bail, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{IsTerminal, Write};
use std::time::Duration;

pub struct Options {
    pub job: Job,
    pub jobs: usize,
    pub timeout: Duration,
    pub max_functions: usize,
    /// Names or addresses; empty means all functions.
    pub only: Vec<String>,
    /// Skip the function bodies.
    pub interface_only: bool,
    pub data_only: bool,
    /// Omit standard C/C++/OS runtime boilerplate functions from the output.
    pub skip_runtime: bool,
    /// Inspect sibling files beside the binary (AppxManifest, Electron ASAR, toolkit DLLs, `.ui`/`.qml`, `.desktop`).
    pub bundle: bool,
    /// Optional cache directory for per-function incremental decompilation caching.
    pub fn_cache_dir: Option<std::path::PathBuf>,
    pub quiet: bool,
}

/// A model that describes nothing yet.
pub fn empty_model() -> Model {
    Model {
        schema: SCHEMA,
        generator: format!("binspec {}", env!("CARGO_PKG_VERSION")),
        sha256: String::new(),
        size: 0,
        kind: "data".into(),
        format: "data".into(),
        os: "none".into(),
        architecture: "none".into(),
        bits: 0,
        endianness: "unspecified",
        processor_specification: None,
        stripped: false,
        entry_points: Vec::new(),
        diagnostics: Vec::new(),
        libraries: Vec::new(),
        sections: Vec::new(),
        imports: Vec::new(),
        exports: Vec::new(),
        types: Vec::new(),
        globals: Vec::new(),
        constants: Vec::new(),
        strings: Vec::new(),
        functions: Vec::new(),
        vtables: Vec::new(),
        members: Vec::new(),
        ui: None,
        surfaces: None,
        security: None,
        protocols: None,
        data: None,
        resources: Vec::new(),
        help: None,
        code_map: Vec::new(),
    }
}

pub fn analyze(data: &[u8], o: &Options) -> Result<Model> {
    let specs = Specs::open()?;
    let t = stats::phase("read file");
    let size = data.len() as u64;
    let (unpacked, note) = if o.data_only { (std::borrow::Cow::Borrowed(data), None) } else { crate::unpack::open(data, o.job.member.as_deref())? };
    let data = &*unpacked;
    let loaded = if o.data_only { Loaded::Data } else { image::load(data, &specs, &o.job.options())? };
    drop(t);
    let mut m = Model { sha256: o.job.sha256.clone(), size, ..empty_model() };
    m.diagnostics.extend(note);
    if !o.data_only {
        m.resources = crate::resources::list(data);
        m.help = crate::winhelp::read(data);
    }
    let bundle = if o.bundle && !o.job.path.is_empty() {
        Some(crate::ui::bundle::scan_bundle(std::path::Path::new(&o.job.path)))
    } else {
        None
    };

    // Native JVM `.class` / `.jar` bytecode lifter (before generic archive/data fallback)
    if !o.data_only && (crate::jvm::is_jvm_class(data) || crate::jvm::is_jar_archive(data)) {
        if crate::jvm::lift_if_jvm(data, &mut m, o.max_functions, o.interface_only) {
            m.ui = crate::ui::extract_with_bundle(data, &m, bundle.as_ref());
            m.surfaces = crate::surfaces::discover(data, &m, bundle.as_ref());
            m.security = crate::security::audit(data, &m);
            m.protocols = crate::protocols::extract(data);
            return Ok(m);
        }
    }

    match loaded {
        Loaded::Data => {
            m.data = Some(blob::profile(data));
            if !o.data_only {
                m.ui = crate::ui::extract_with_bundle(data, &m, bundle.as_ref());
                m.surfaces = crate::surfaces::discover(data, &m, bundle.as_ref());
                m.security = crate::security::audit(data, &m);
                m.protocols = crate::protocols::extract(data);
                if let Some(fw) = crate::firmware::parse_container(data) {
                    m.diagnostics.push(format!(
                        "{} firmware image detected; pass --arch (for example --arch arm-cortex) to analyse",
                        fw.format
                    ));
                } else if m.ui.is_none() && m.protocols.is_none() && m.help.is_none() {
                    m.diagnostics.push("not a recognised program; use --arch (and --base) if this is raw machine code".into());
                }
            }
        }
        Loaded::Archive(members) => {
            m.kind = "archive".into();
            m.format = "ar archive".into();
            m.members = members.into_iter().map(|(name, size)| Member { name, size: size as u64 }).collect();
            m.diagnostics.push("the files in this archive hold no code that can be read together; try one of them with --member NAME".into());
        }
        Loaded::Program(p) => {
            program(*p, data, o, &specs, &mut m, bundle.as_ref())?;
            if m.kind == "archive" {
                m.format = "ar archive".into();
            } else if let Some(p) = crate::pyinstaller::find(data) {
                m.members = p.entries.into_iter().filter(|e| e.is_file()).map(|e| Member { name: e.name, size: e.size as u64 }).collect();
            }
        }
    }
    Ok(m)
}

struct Found {
    out: Output,
    lifted: Option<Lifted>,
}

/// Results of decompiling, keyed by function address.
struct Discovery {
    done: BTreeMap<u64, Found>,
    /// Forwarding stubs and what they lead to.
    thunks: BTreeMap<u64, u64>,
    noreturn: BTreeSet<u64>,
    known: BTreeSet<u64>,
    /// On ARM: functions whose instruction set was only assumed.
    guessed: BTreeSet<u64>,
    /// On ARM: current Thumb state assigned to each known function.
    mode: BTreeMap<u64, bool>,
    /// The guessed functions were tried in the other instruction set too; what they say now holds.
    settled: bool,
}

impl Discovery {
    /// Functions that this one calls with another instruction set than was assumed for them. The call
    /// knows it, unless the code was not understood. Each is corrected only once.
    fn corrected(&mut self, out: &Output) -> Vec<(u64, bool)> {
        if self.guessed.is_empty() || out.error.is_some() || out.warnings.iter().any(|w| w.contains("Bad instruction")) {
            return Vec::new();
        }
        let wrong = |c: &&(u64, Option<bool>)| c.1.is_some() && self.mode.get(&c.0).is_some_and(|t| Some(*t) != c.1);
        let wrong: Vec<(u64, bool)> = out.calls.iter().filter(wrong).map(|c| (c.0, c.1 == Some(true))).collect();
        let flipped: Vec<(u64, bool)> = wrong.into_iter().filter(|c| self.guessed.remove(&c.0)).collect();
        for &(a, on) in &flipped {
            self.mode.insert(a, on);
        }
        flipped
    }
}

/// The instruction set of an ARM function that is only known by its address: closest known before, else behind.
fn thumb_at(p: &Program, a: u64) -> Option<bool> {
    p.thumb.range(..=a).next_back().or_else(|| p.thumb.range(a..).next()).map(|t| *t.1)
}

/// Whether a reading ended in bytes that are no code in the instruction set it assumed.
fn misread(out: &Output) -> bool {
    out.error.is_some() || out.instructions == 0 || out.warnings.iter().any(|w| w.contains("Bad instruction"))
}

/// Reads guessed ARM and Thumb functions that make no sense in the other instruction set, and keeps
/// that reading if it does. What the guessed functions say holds from then on. Returns the functions to
/// read again, those that are new, and those that turned out not to return, by address.
fn retry_guessed_arm(pool: &mut Pool, p: &Program, d: &mut Discovery, extra_types: &BTreeSet<String>) -> (Vec<u64>, Vec<u64>, Vec<u64>) {
    d.settled = true;
    if d.guessed.is_empty() {
        return (Vec::new(), Vec::new(), Vec::new());
    }
    // A misread function seems to call places inside others, so only calls from the rest mark a start.
    let mut starts: BTreeSet<u64> = p.seeds.keys().chain(&d.guessed).copied().collect();
    starts.extend(d.done.iter().filter(|f| !d.guessed.contains(f.0)).flat_map(|f| f.1.out.calls.iter().map(|c| c.0)));
    let limit_of = |a: u64| -> u64 {
        let sym_end = p.seeds.get(&a).and_then(|s| s.size).map(|n| a.saturating_add(n));
        let next = starts.range(a.saturating_add(1)..).next().copied();
        let section = p.sections.iter().find(|s| s.mapped && s.exec && a >= s.addr && a - s.addr < s.size).map(|s| s.addr.saturating_add(s.size));
        [sym_end, next, section].into_iter().flatten().min().unwrap_or(u64::MAX)
    };
    // Hardly any other bytes are valid ARM code. ARM code read as Thumb is often valid by chance, but
    // then it soon jumps somewhere else.
    let leaves = |out: &Output, a: u64, l: u64| out.end > l || out.jumps.iter().any(|&j| j < a || j >= l);
    let stops_early = |out: &Output, l: u64| !out.tails.is_empty() && l.saturating_sub(out.end) >= 16;
    let mut suspects: Vec<(u64, bool, u64)> = Vec::new();
    for &a in &d.guessed {
        let (Some(f), Some(&old)) = (d.done.get(&a), d.mode.get(&a)) else { continue };
        let l = limit_of(a);
        let suspect = misread(&f.out) || (old && (leaves(&f.out, a, l) || stops_early(&f.out, l)));
        // ARM code is aligned.
        if suspect && !(old && a & 3 != 0) {
            suspects.push((a, old, l));
        }
    }
    let (mut tell, mut flipped): (Vec<Known>, Vec<u64>) = (Vec::new(), Vec::new());
    let known = |addr: u64, thumb: Option<bool>| Known { addr, noreturn: false, thumb, like: None, declare: None };
    if !suspects.is_empty() {
        pool.tell(suspects.iter().map(|s| known(s.0, Some(!s.1))));
        let addrs: Vec<u64> = suspects.iter().map(|s| s.0).collect();
        let mut other: BTreeMap<u64, Output> = pool.run(&addrs, false, &|_| ()).into_iter().map(|o| (o.addr, o)).collect();
        for (a, old, l) in suspects {
            let fits = |o: &Output| !misread(o) && if old { misread(&d.done[&a].out) || !leaves(o, a, l) } else { !stops_early(o, l) };
            let Some(mut out) = other.remove(&a).filter(fits) else {
                tell.push(known(a, Some(old)));
                continue;
            };
            d.mode.insert(a, !old);
            d.guessed.remove(&a);
            d.thunks.remove(&a);
            let lifted = out.lifted.take().or_else(|| clift::lift_with_types(&out.code, extra_types).ok());
            d.done.insert(a, Found { out, lifted });
            flipped.push(a);
        }
    }
    let (mut fresh, mut ends): (BTreeMap<u64, Option<bool>>, BTreeSet<u64>) = Default::default();
    for (&a, f) in d.guessed.iter().filter_map(|a| d.done.get_key_value(a)) {
        if f.out.noreturn && f.out.error.is_none() && d.noreturn.insert(a) {
            ends.insert(a);
        }
        for &(t, thumb) in f.out.calls.iter().filter(|_| misread(&f.out)) {
            let t = p.aliases.get(&t).copied().unwrap_or(t);
            if !d.known.contains(&t) && p.is_code(t) {
                fresh.entry(t).or_insert(thumb.or(thumb_at(p, t)));
            }
        }
    }
    ends.extend(p.aliases.iter().filter(|x| ends.contains(x.1)).map(|x| *x.0).collect::<Vec<_>>());
    d.known.extend(fresh.keys());
    d.mode.extend(fresh.iter().filter_map(|(a, t)| t.map(|t| (*a, t))));
    tell.extend(fresh.iter().map(|(a, t)| known(*a, *t)));
    tell.extend(ends.iter().map(|a| Known { noreturn: true, ..known(*a, None) }));
    pool.tell(tell);
    (flipped, fresh.into_keys().collect(), ends.into_iter().collect())
}

fn program(
    mut p: Program,
    data: &[u8],
    o: &Options,
    specs: &Specs,
    m: &mut Model,
    bundle: Option<&crate::ui::bundle::BundleScanResult>,
) -> Result<()> {
    let t = stats::phase("read debug information");
    let mut info = debug::read(data, &mut p, &o.job.options(), o.job.pdb.as_deref(), o.job.dsym.as_deref(), Some(&o.job.path))?;
    drop(t);
    if let Some(svd_path) = o.job.svd.as_deref() {
        let xml = std::fs::read_to_string(svd_path).map_err(|e| anyhow::anyhow!("cannot read SVD '{svd_path}': {e}"))?;
        let regs = crate::firmware::parse_svd(&xml)?;
        let count = regs.len();
        for reg in regs {
            p.objects.entry(reg.addr).or_insert((reg.name.clone(), reg.size_bytes));
            info.globals.entry(reg.addr).or_insert(crate::debug::DebugGlobal {
                name: reg.name,
                ty: crate::firmware::svd_c_type(reg.size_bytes).into(),
                size: reg.size_bytes,
            });
        }
        p.notes.push(format!("loaded {count} MMIO peripheral registers from CMSIS-SVD"));
    }
    // Two files may each have a `static` variable of the same name, and a variable may be called like a function.
    let taken: BTreeSet<&str> = p.seeds.values().filter_map(|s| s.name.as_deref())
        .chain(p.imports.iter().map(|i| i.name.as_str()))
        .chain(info.functions.values().map(|f| f.declared.name.as_str()))
        .collect();
    let named: BTreeMap<u64, &str> =
        p.objects.iter().map(|(&a, (n, _))| (a, n.as_str())).chain(info.globals.iter().map(|(&a, g)| (a, g.name.as_str()))).collect();
    let unique = image::unique_names(named.into_iter().map(|(a, n)| (a, if taken.contains(n) { format!("{n}_{a:x}") } else { n.to_string() })));
    for (a, n) in unique {
        if let Some(o) = p.objects.get_mut(&a) {
            o.0.clone_from(&n);
        }
        if let Some(g) = info.globals.get_mut(&a) {
            g.name = n;
        }
    }
    m.kind = p.kind.into();
    m.format = p.format.clone();
    m.os = p.os.clone();
    m.architecture = p.arch.clone();
    m.bits = p.bits;
    m.endianness = if p.big { "big" } else { "little" };
    m.stripped = p.stripped;
    m.members = p.members.iter().map(|(name, size)| Member { name: name.clone(), size: *size as u64 }).collect();
    m.entry_points = p.entries.clone();
    m.libraries = p.libraries.clone();
    m.diagnostics.append(&mut p.notes);
    m.types = info.types.clone();
    m.sections = p
        .sections
        .iter()
        .map(|s| Section {
            name: s.name.clone(),
            address: s.addr,
            size: s.size,
            kind: s.kind,
            writable: s.write,
            executable: s.exec,
            entropy: s.entropy,
        })
        .collect();
    for s in m.sections.iter().filter(|s| s.executable && s.size >= 4096 && s.entropy > 7.2) {
        m.diagnostics.push(format!("section '{}' looks compressed or encrypted; the program may be packed", s.name));
    }
    if p.sections.iter().any(|s| s.name.starts_with("UPX")) || data.windows(4).take(4096).any(|w| w == b"UPX!") {
        m.diagnostics.push("packed with UPX; unpack it (upx -d) before relying on this specification".into());
    }

    // Native .NET PE/CLR (ECMA-335 BSJB) lifter
    if p.format == "PE" && crate::dotnet::is_dotnet_pe(data) {
        if crate::dotnet::lift_if_dotnet(data, m, o.max_functions, o.interface_only) {
            m.ui = crate::ui::extract_with_bundle(data, m, bundle);
            m.surfaces = crate::surfaces::discover(data, m, bundle);
            m.security = crate::security::audit(data, m);
            m.protocols = crate::protocols::extract(data);
            return Ok(());
        }
    }

    // Seed C++ virtual method table slots so methods invoked only through vtables are discovered.
    let vtable_slots = scan_vtables(&mut p);

    let mut d = Discovery {
        done: BTreeMap::new(),
        thunks: BTreeMap::new(),
        noreturn: BTreeSet::new(),
        known: BTreeSet::new(),
        guessed: p.guessed.clone(),
        mode: p.thumb.clone(),
        settled: false,
    };
    if p.format == "WebAssembly" {
        crate::wasm::lift_module(data, &p, o, m)?;
        if o.skip_runtime {
            filter_runtime_functions(m);
        }
        refine_callgraph_signatures(m);
        m.ui = crate::ui::extract_with_bundle(data, m, bundle);
        m.surfaces = crate::surfaces::discover(data, m, bundle);
        m.security = crate::security::audit(data, m);
        m.protocols = crate::protocols::extract(data);
        return Ok(());
    }
    if let Some(l) = &p.language {
        m.processor_specification = Some(format!("{l}:{}", p.compiler));
        if o.max_functions == 0 {
            m.diagnostics.push("functions were not looked for (--detail structure)".into());
        } else if !p.seeds.is_empty() || p.pointers.iter().any(|a| p.is_code(*a)) {
            discover(&p, &info, o, &mut d, m)?;
        }
    } else {
        m.diagnostics.push(format!("no processor specification for {}: functions are not analysed", p.arch));
    }
    let _ = specs;
    let t = stats::phase("assemble model");
    assemble(&p, &info, o, d, m, &vtable_slots);
    if o.skip_runtime {
        filter_runtime_functions(m);
    }
    refine_callgraph_signatures(m);
    drop(t);
    let t = stats::phase("user interface");
    m.ui = crate::ui::extract_with_bundle(data, m, bundle);
    drop(t);
    let t = stats::phase("surfaces");
    m.surfaces = crate::surfaces::discover(data, m, bundle);
    drop(t);
    let t = stats::phase("security");
    m.security = crate::security::audit(image::object_bytes(data, &o.job.options()).unwrap_or(data), m);
    drop(t);
    let t = stats::phase("protocols");
    m.protocols = crate::protocols::extract(data);
    drop(t);
    Ok(())
}

/// Far pointers are put together from a segment and an offset. Where the segment is the one of the
/// stack or of the variables, the offset alone says what is meant.
fn far_pointers(body: &mut [Stmt], p: &Program) {
    let data = p.registers.iter().find(|r| r.0 == "DS").map(|r| r.1);
    let is_stack = |e: &Expr| matches!(e, Expr::Var(n) if n == "unaff_SS" || n == "in_SS");
    fn local(e: &Expr) -> bool {
        match e {
            Expr::Cast { value, .. } => local(value),
            Expr::Binary { left, right, .. } => local(left) || local(right),
            Expr::AddressOf(v) => matches!(&**v, Expr::Var(_) | Expr::Index { .. } | Expr::Field { .. }),
            Expr::Var(n) => n.contains("Stack_"),
            _ => false,
        }
    }
    walk(
        body,
        &mut |e| {
            if let Expr::Cast { value, .. } = e {
                if matches!(&**value, Expr::Call(c) if matches!(&c.target, Target::Primitive(n) | Target::Function(n) if n == "CONCAT22")) {
                    *e = std::mem::replace(&mut **value, Expr::Bool(false));
                }
            }
            let Expr::Call(c) = e else { return };
            if !matches!(&c.target, Target::Primitive(n) | Target::Function(n) if n == "CONCAT22") || c.arguments.len() != 2 {
                return;
            }
            let own = matches!(&c.arguments[0], Expr::Int(n) if n.parse::<u64>().ok() == data);
            if let (true, Expr::Int(o)) = (own, &c.arguments[1]) {
                // Both are known: this is an address.
                let (Some(d), Ok(o)) = (data, o.parse::<u64>()) else { return };
                *e = Expr::Int((d << 16 | (o & 0xffff)).to_string());
            } else if is_stack(&c.arguments[0]) || own && local(&c.arguments[1]) {
                let value = Box::new(c.arguments.swap_remove(1));
                *e = Expr::Cast { to: "void far *".into(), value };
            }
        },
        &mut |_| {},
    );
}

/// Result and parameter types of a function of the system or of the C library.
fn signature(p: &Program, name: &str) -> Option<(String, Vec<String>)> {
    if p.format == "NE" {
        return crate::win16::signature(name);
    }
    libc::signature(name, p.bits, p.format == "PE" || p.format == "COFF")
}

fn is_weak_type(ty: &str) -> bool {
    ty.is_empty() || ty == "unknown" || ty.starts_with("undefined")
}

fn infer_expr_type(e: &Expr, var_types: &BTreeMap<&str, &str>, fn_returns: &BTreeMap<String, String>) -> Option<String> {
    match e {
        Expr::Text(_) => Some("char *".into()),
        Expr::Bool(_) => Some("bool".into()),
        Expr::Real(_) => Some("double".into()),
        Expr::Var(v) => var_types.get(v.as_str()).filter(|t| !is_weak_type(t)).map(|t| (*t).to_string()),
        Expr::Cast { to, .. } if !is_weak_type(to) => Some(to.clone()),
        Expr::Call(c) => match &c.target {
            Target::Function(n) | Target::Import(n) => fn_returns.get(n).filter(|t| !is_weak_type(t) && *t != "void").cloned(),
            _ => None,
        },
        _ => None,
    }
}

/// Two-pass call-graph signature refinement for stripped functions with `unknown`/`undefined*` types.
/// Pass 1 propagates concrete callee return types upward to callers that return callee results.
/// Pass 2 propagates unanimous concrete call-site argument types downward to stripped callees.
fn refine_callgraph_signatures(m: &mut Model) {
    if m.functions.is_empty() {
        return;
    }
    // Pass 1: Return-type propagation (fixed-point, up to 3 iterations).
    for _ in 0..3 {
        let mut fn_returns: BTreeMap<String, String> = BTreeMap::new();
        for imp in &m.imports {
            if let Some(r) = &imp.returns {
                if !is_weak_type(r) {
                    fn_returns.insert(imp.name.clone(), r.clone());
                }
            }
        }
        for f in &m.functions {
            if !is_weak_type(&f.returns) {
                fn_returns.insert(f.name.clone(), f.returns.clone());
            }
        }
        let mut changed = false;
        for f in &mut m.functions {
            if f.declared.is_some() || !is_weak_type(&f.returns) || f.body.is_empty() {
                continue;
            }
            let var_types: BTreeMap<&str, &str> = f
                .parameters
                .iter()
                .chain(&f.locals)
                .map(|v| (v.name.as_str(), v.ty.as_str()))
                .collect();
            let mut inferred: BTreeSet<String> = BTreeSet::new();
            fn collect_returns(
                stmts: &[Stmt],
                var_types: &BTreeMap<&str, &str>,
                fn_returns: &BTreeMap<String, String>,
                out: &mut BTreeSet<String>,
            ) {
                for s in stmts {
                    match s {
                        Stmt::Return(Some(e)) => {
                            if let Some(t) = infer_expr_type(e, var_types, fn_returns) {
                                out.insert(t);
                            }
                        }
                        Stmt::If { then, otherwise, .. } => {
                            collect_returns(then, var_types, fn_returns, out);
                            collect_returns(otherwise, var_types, fn_returns, out);
                        }
                        Stmt::While { body, .. } | Stmt::DoWhile { body, .. } => {
                            collect_returns(body, var_types, fn_returns, out);
                        }
                        Stmt::Switch { cases, .. } => {
                            for c in cases {
                                collect_returns(&c.body, var_types, fn_returns, out);
                            }
                        }
                        _ => {}
                    }
                }
            }
            collect_returns(&f.body, &var_types, &fn_returns, &mut inferred);
            if inferred.len() == 1 {
                f.returns = inferred.into_iter().next().unwrap();
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    // Pass 2: Unanimous call-site parameter type propagation into stripped callees.
    let fn_returns: BTreeMap<String, String> = m
        .functions
        .iter()
        .filter(|f| !is_weak_type(&f.returns))
        .map(|f| (f.name.clone(), f.returns.clone()))
        .collect();
    let mut arg_votes: BTreeMap<(String, usize), BTreeSet<String>> = BTreeMap::new();
    for caller in &m.functions {
        if caller.body.is_empty() {
            continue;
        }
        let var_types: BTreeMap<&str, &str> = caller
            .parameters
            .iter()
            .chain(&caller.locals)
            .map(|v| (v.name.as_str(), v.ty.as_str()))
            .collect();
        walk_ref(
            &caller.body,
            &mut |_| {},
            &mut |c| {
                if let Target::Function(callee) = &c.target {
                    for (idx, arg) in c.arguments.iter().enumerate() {
                        if let Some(ty) = infer_expr_type(arg, &var_types, &fn_returns) {
                            arg_votes.entry((callee.clone(), idx)).or_default().insert(ty);
                        }
                    }
                }
            },
        );
    }
    for f in &mut m.functions {
        if f.declared.is_some() {
            continue;
        }
        for (idx, param) in f.parameters.iter_mut().enumerate() {
            if is_weak_type(&param.ty) {
                if let Some(votes) = arg_votes.get(&(f.name.clone(), idx)) {
                    if votes.len() == 1 {
                        param.ty = votes.iter().next().unwrap().clone();
                    }
                }
            }
        }
    }
}

/// Follow forwarding stubs (PLT entries, ARM/Thumb veneers) to their final target.
fn resolve_thunk(thunks: &BTreeMap<u64, u64>, mut a: u64) -> u64 {
    for _ in 0..16 {
        match thunks.get(&a) {
            Some(&t) if t != a => a = t,
            _ => break,
        }
    }
    a
}

/// Addresses at which linkers put import stubs.
fn stub_candidates(p: &Program) -> Vec<u64> {
    let mut v = Vec::new();
    for s in &p.sections {
        let step = match (s.name.as_str(), p.arch.as_str()) {
            (".plt.got", _) => 8,
            (".plt" | ".plt.sec" | ".iplt" | ".MIPS.stubs", "arm") => 4,
            (".plt" | ".plt.sec" | ".iplt" | ".MIPS.stubs", _) => 16,
            ("__stubs", "x86_64" | "x86") => 6,
            ("__stubs" | "__auth_stubs", _) => 4,
            _ => continue,
        };
        // The size is only a claim. There is no stub where the file holds no code.
        v.extend((0..s.size / step).map_while(|i| s.addr.checked_add(i * step).filter(|&a| p.bytes(a, 4).is_some())));
    }
    v
}

fn discover(p: &Program, info: &DebugInfo, o: &Options, d: &mut Discovery, m: &mut Model) -> Result<()> {
    let externals: BTreeMap<u64, usize> = p.imports.iter().enumerate().map(|(i, x)| (x.addr, i)).collect();
    let mut pool = match Pool::new(o.job.clone(), p, info, o.jobs, o.timeout) {
        Ok(p) => p,
        Err(e) => bail!("{e:#}"),
    };
    let show = !o.quiet && std::io::stderr().is_terminal();
    let report = |n: usize, of: usize| {
        if show && (n % 16 == 0 || n == of) {
            eprint!("\r{n}/{of} functions ");
            let _ = std::io::stderr().flush();
        }
    };

    let t = stats::phase("import stubs");
    // Import stubs first: callers need to know which of them never return.
    let mut candidates = stub_candidates(p);
    candidates.extend(&p.stubs);
    d.thunks.extend(&p.aliases);
    d.known.extend(p.aliases.keys());
    let of_stub = |a: u64| {
        if p.mapped {
            thumb_at(p, a)
        } else {
            p.thumb.get(&a).copied().or_else(|| {
                if p.format != "ELF" {
                    return None;
                }
                // GNU ld, gold and lld prepend `bx pc` (0x4778) + padding (`nop`/`b #-6`) to inline Thumb PLT entries.
                let thumb_plt = p.arch == "arm"
                    && p.read(a, 2) == Some(0x4778)
                    && matches!(p.read(a + 2, 2), Some(0x46c0 | 0xbf00 | 0xe7fd | 0x0000));
                Some(thumb_plt)
            })
        }
    };
    pool.tell(candidates.iter().map(|&a| Known { addr: a, noreturn: false, thumb: of_stub(a), like: None, declare: None }));
    for out in pool.run(&candidates, true, &|_| ()) {
        if out.thunk && out.calls.len() == 1 && externals.contains_key(&out.calls[0].0) {
            d.thunks.insert(out.addr, out.calls[0].0);
            if out.noreturn {
                d.noreturn.insert(out.addr);
            }
        }
    }
    pool.tell(d.thunks.iter().map(|(&a, t)| Known { addr: a, noreturn: d.noreturn.contains(&a), thumb: None, like: externals.get(t).copied(), declare: None }));
    d.known.extend(d.thunks.keys());

    drop(t);
    let t = stats::phase("decompile");
    let wanted: Option<BTreeSet<u64>> = (!o.only.is_empty()).then(|| {
        let by_name = |n: &str| p.seeds.iter().filter(|s| s.1.name.as_deref() == Some(n)).map(|s| *s.0).collect::<Vec<_>>();
        o.only
            .iter()
            .flat_map(|w| match by_name(w) {
                v if !v.is_empty() => v,
                _ => crate::parse_number(w.trim_start_matches("fn_")).ok().or(u64::from_str_radix(w.trim_start_matches("fn_"), 16).ok()).into_iter().collect(),
            })
            .collect()
    });
    if let Some(w) = &wanted {
        if w.is_empty() {
            bail!("no function matches {}", o.only.join(", "));
        }
    }

    let mut pending: BTreeSet<u64> = match &wanted {
        Some(w) => w.iter().copied().filter(|a| p.is_code(*a)).collect(),
        None => p.seeds.keys().copied().filter(|a| !d.thunks.contains_key(a)).collect(),
    };
    d.known.extend(p.seeds.keys());
    d.known.extend(&pending);
    pool.tell(d.known.iter().map(|&a| Known { addr: a, noreturn: false, thumb: p.thumb.get(&a).copied(), like: None, declare: None }));
    let extra_types: BTreeSet<String> =
        info.types.iter().filter(|t| crate::debug::is_c_ident(&t.name)).map(|t| t.name.clone()).collect();
    let mut limited = false;
    let mut weak_done = false;
    let mut callees_done = false;
    let entry_set: BTreeSet<u64> = p.entries.iter().copied().collect();
    if wanted.is_none() && o.max_functions == usize::MAX {
        // Streaming work-stealing discovery: newly discovered callees start immediately without
        // waiting for the slowest function in a batch. Fixed-point tracking of noreturn callees
        // and jump targets keeps the final IR independent of worker completion order.
        let mut completed_count = 0usize;
        // Who depends on a function that does not return, or on a jump target being a function,
        // and when the workers were told. A reading that is older than such a fact is repeated.
        #[derive(Default)]
        struct Dependence {
            told: BTreeMap<u64, usize>,
            readers: BTreeMap<u64, BTreeSet<u64>>,
        }
        impl Dependence {
            fn outdated(&self, on: u64, knew: usize) -> bool {
                self.told.get(&on).is_some_and(|&at| at >= knew)
            }
        }
        let (mut ends, mut starts) = (Dependence::default(), Dependence::default());
        let run_stream = |pool: &mut Pool,
                          d: &mut Discovery,
                          initial: Vec<u64>,
                          check_entries: bool,
                          completed_count: &mut usize,
                          ends: &mut Dependence,
                          starts: &mut Dependence| {
            let mut facts = pool.facts();
            let mut queued: BTreeSet<u64> = initial.iter().copied().collect();
            let mut modes = Dependence::default();
            pool.run_streaming(initial, |out| {
                queued.remove(&out.addr);
                *completed_count += 1;
                report(*completed_count, *completed_count + queued.len());
                let mut fresh: BTreeMap<u64, Option<bool>> = BTreeMap::new();
                let mut now_noreturn = BTreeSet::new();
                if out.thunk && out.calls.len() == 1 && (externals.contains_key(&out.calls[0].0) || p.seeds.get(&out.addr).is_none_or(|s| s.name.is_none())) {
                    d.thunks.insert(out.addr, out.calls[0].0);
                } else if modes.told.contains_key(&out.addr) {
                    d.thunks.remove(&out.addr);
                }
                // What the workers were told they keep, so a reading in an instruction set that may be wrong has to wait.
                let doubtful = (!d.settled && d.guessed.contains(&out.addr)) || modes.outdated(out.addr, out.knew);
                for &(t, thumb) in out.calls.iter().filter(|_| !(doubtful && misread(&out))) {
                    let t = p.aliases.get(&t).copied().unwrap_or(t);
                    if !d.known.contains(&t) && p.is_code(t) {
                        fresh.entry(t).or_insert(thumb);
                    }
                }
                if out.noreturn && out.error.is_none() && !doubtful && d.noreturn.insert(out.addr) {
                    now_noreturn.insert(out.addr);
                    now_noreturn.extend(p.aliases.iter().filter(|a| *a.1 == out.addr).map(|a| *a.0));
                }
                let corrected = d.corrected(&out);
                let addr = out.addr;
                let mut out = out;
                let lifted = out.lifted.take().or_else(|| clift::lift_with_types(&out.code, &extra_types).ok());
                d.done.insert(addr, Found { out, lifted });
                if check_entries && entry_set.contains(&addr) {
                    for (a, thumb) in code_pointers(d.done.get(&addr), p) {
                        if !d.known.contains(&a) {
                            fresh.entry(a).or_insert(thumb);
                        }
                    }
                }
                let mut new_known: Vec<Known> = fresh
                    .iter()
                    .map(|(&a, &t)| {
                        let mode = t.or(thumb_at(p, a));
                        if let Some(on) = mode {
                            d.mode.insert(a, on);
                        }
                        Known { addr: a, noreturn: false, thumb: mode, like: None, declare: None }
                    })
                    .collect();
                new_known.extend(now_noreturn.iter().map(|&a| Known { addr: a, noreturn: true, thumb: None, like: None, declare: None }));
                d.known.extend(fresh.keys());
                let mut more = Vec::new();
                for &a in fresh.keys() {
                    if queued.insert(a) {
                        more.push(a);
                    }
                }
                for (i, k) in new_known.iter().enumerate() {
                    let at = if k.noreturn { &mut ends.told } else { &mut starts.told };
                    at.entry(k.addr).or_insert(facts + i);
                }
                facts += new_known.len();
                // Only the function itself has to be read again when its instruction set was corrected.
                for (a, on) in corrected {
                    modes.told.insert(a, facts);
                    facts += 1;
                    new_known.push(Known { addr: a, noreturn: false, thumb: Some(on), like: None, declare: None });
                    if d.done.contains_key(&a) && queued.insert(a) {
                        more.push(a);
                    }
                }
                let f = &d.done[&addr];
                let named: Vec<u64> = f.out.lookups.iter().copied().chain(code_pointers(Some(f), p).into_iter().map(|c| c.0)).filter(|j| *j != addr).collect();
                f.out.lookups.iter().for_each(|a| _ = ends.readers.entry(*a).or_default().insert(addr));
                named.iter().for_each(|a| _ = starts.readers.entry(*a).or_default().insert(addr));
                // Readings that were made without a fact that came up since, this one included.
                let late = modes.outdated(addr, f.out.knew)
                    || f.out.lookups.iter().any(|a| ends.outdated(*a, f.out.knew))
                    || named.iter().any(|a| starts.outdated(*a, f.out.knew));
                let mut again: BTreeSet<u64> = late.then_some(addr).into_iter().collect();
                let older = |a: &&u64| d.done.get(a).is_some_and(|f| f.out.knew < facts);
                again.extend(now_noreturn.iter().filter_map(|a| ends.readers.get(a)).flatten().filter(older));
                again.extend(fresh.keys().filter_map(|a| starts.readers.get(a)).flatten().filter(older));
                more.extend(again.into_iter().filter(|a| queued.insert(*a)));
                (more, new_known)
            });
        };

        let initial_all: Vec<u64> = std::mem::take(&mut pending).into_iter().collect();
        // Everything a reading depends on apart from what the analysis itself finds out, which is
        // the same every time. A finished reading can then be used again as it is.
        if let Some(dir) = &o.fn_cache_dir {
            let mut job = o.job.clone();
            (job.path, job.pdb, job.dsym, job.svd, job.snapshot, job.measure) = (String::new(), None, None, None, None, false);
            let context = crate::sha256(&serde_json::to_vec(&(env!("CARGO_PKG_VERSION"), &job, &p.language, &p.compiler, info))?);
            pool.use_cache(dir.clone(), context);
        }
        let retry_stream = |pool: &mut Pool,
                            d: &mut Discovery,
                            check_entries: bool,
                            completed_count: &mut usize,
                            ends: &mut Dependence,
                            starts: &mut Dependence| {
            let (mut more, new_fns, new_nr) = retry_guessed_arm(pool, p, d, &extra_types);
            // A reading made from here on knows them, so they count as the last fact before it.
            let now = pool.facts().saturating_sub(1);
            for a in &new_fns {
                starts.told.entry(*a).or_insert(now);
            }
            for a in &new_nr {
                ends.told.entry(*a).or_insert(now);
            }
            more.extend(&new_fns);
            more.extend(
                new_fns
                    .iter()
                    .filter_map(|a| starts.readers.get(a))
                    .chain(new_nr.iter().filter_map(|a| ends.readers.get(a)))
                    .flatten()
                    .copied(),
            );
            more.sort_unstable();
            more.dedup();
            if !more.is_empty() {
                run_stream(pool, d, more, check_entries, completed_count, ends, starts);
            }
        };
        if !initial_all.is_empty() {
            run_stream(&mut pool, d, initial_all, true, &mut completed_count, &mut ends, &mut starts);
            retry_stream(&mut pool, d, true, &mut completed_count, &mut ends, &mut starts);
        }
        // One pass for weak code pointers (callbacks, vtables) after direct reachability finishes.
        let mut covered: Vec<(u64, u64)> = Vec::new();
        for f in d.done.values() {
            let size = p.seeds.get(&f.out.addr).and_then(|s| s.size).unwrap_or(0);
            let end = f.out.end.max(f.out.addr.saturating_add(size)).max(covered.last().map_or(0, |c| c.1));
            covered.push((f.out.addr, end));
        }
        let inside = |a: u64| {
            let i = covered.partition_point(|c| c.0 <= a);
            i > 0 && a < covered[i - 1].1
        };
        let mut weak: BTreeSet<u64> = p.pointers.iter().copied().filter(|a| p.is_code(*a)).collect();
        let mut thumb: BTreeMap<u64, Option<bool>> = BTreeMap::new();
        for (a, known) in d.done.values().flat_map(|f| code_pointers(Some(f), p)) {
            weak.insert(a);
            if known.is_some() {
                thumb.insert(a, known);
            }
        }
        let thumb = |a: u64| {
            if let Some(t) = thumb.get(&a).copied().flatten() {
                return Some(t);
            }
            if let Some(&t) = p.thumb.get(&a) {
                return Some(t);
            }
            if p.arch == "arm" && p.format == "ELF" && !p.mapped && p.pointers.contains(&a) {
                return Some(false);
            }
            thumb_at(p, a)
        };
        let weak_fresh: Vec<u64> = weak.into_iter().filter(|a| !d.known.contains(a) && !inside(*a)).collect();
        if !weak_fresh.is_empty() {
            starts.told.extend(weak_fresh.iter().enumerate().map(|(i, a)| (*a, pool.facts() + i)));
            let weak_known: Vec<Known> = weak_fresh
                .iter()
                .map(|&a| {
                    let mode = thumb(a);
                    if let Some(on) = mode {
                        d.mode.insert(a, on);
                    }
                    if p.arch == "arm" && p.format == "ELF" && !p.mapped && !p.thumb.contains_key(&a) {
                        d.guessed.insert(a);
                    }
                    Known { addr: a, noreturn: false, thumb: mode, like: None, declare: None }
                })
                .collect();
            pool.tell(weak_known);
            d.known.extend(&weak_fresh);
            d.settled = false;
            let mut init_more: BTreeSet<u64> = weak_fresh.iter().filter_map(|a| starts.readers.get(a)).flatten().copied().collect();
            init_more.extend(weak_fresh);
            let init_more: Vec<u64> = init_more.into_iter().collect();
            run_stream(&mut pool, d, init_more, false, &mut completed_count, &mut ends, &mut starts);
            retry_stream(&mut pool, d, false, &mut completed_count, &mut ends, &mut starts);
        }
        pool.store(d.done.values().map(|f| &f.out));
    } else {
    // Bounded wave discovery when `--function` or `--max-functions` constrains the subset.
    for _ in 0..64 {
        if d.done.len() + pending.len() > o.max_functions {
            let keep = o.max_functions.saturating_sub(d.done.len());
            pending = pending.into_iter().filter(|a| !d.done.contains_key(a)).take(keep).collect();
            limited = true;
        }
        let batch: Vec<u64> = pending.iter().copied().collect();
        let of = batch.len();
        let outs = pool.run(&batch, false, &|n| report(n, of));
        pending.clear();

        let mut fresh: BTreeMap<u64, Option<bool>> = BTreeMap::new();
        let mut now_noreturn = BTreeSet::new();
        let mut now_mode: BTreeMap<u64, bool> = BTreeMap::new();
        for out in outs {
            now_mode.extend(d.corrected(&out));
            let doubtful = d.guessed.contains(&out.addr) && misread(&out);
            if out.thunk && out.calls.len() == 1 && (externals.contains_key(&out.calls[0].0) || p.seeds.get(&out.addr).is_none_or(|s| s.name.is_none())) {
                d.thunks.insert(out.addr, out.calls[0].0);
            }
            for &(t, thumb) in out.calls.iter().filter(|_| !doubtful) {
                let t = p.aliases.get(&t).copied().unwrap_or(t);
                if !d.known.contains(&t) && p.is_code(t) {
                    fresh.entry(t).or_insert(thumb);
                }
            }
            if out.noreturn && out.error.is_none() && !doubtful && d.noreturn.insert(out.addr) {
                now_noreturn.insert(out.addr);
                now_noreturn.extend(p.aliases.iter().filter(|a| *a.1 == out.addr).map(|a| *a.0));
            }
            let mut out = out;
            let lifted = out.lifted.take().or_else(|| clift::lift_with_types(&out.code, &extra_types).ok());
            d.done.insert(out.addr, Found { out, lifted });
        }
        // `main` is only passed as a pointer to the C runtime's start routine.
        for &e in &p.entries {
            for (a, thumb) in code_pointers(d.done.get(&e), p) {
                if !d.known.contains(&a) {
                    fresh.entry(a).or_insert(thumb);
                }
            }
        }
        if fresh.is_empty() && now_noreturn.is_empty() && now_mode.is_empty() && !weak_done {
            // Pointers into code that no known function covers: callbacks and method tables.
            weak_done = true;
            // Start and largest end so far, as functions can enclose others.
            let mut covered: Vec<(u64, u64)> = Vec::new();
            for f in d.done.values() {
                let size = p.seeds.get(&f.out.addr).and_then(|s| s.size).unwrap_or(0);
                let end = f.out.end.max(f.out.addr.saturating_add(size)).max(covered.last().map_or(0, |c| c.1));
                covered.push((f.out.addr, end));
            }
            let inside = |a: u64| {
                let i = covered.partition_point(|c| c.0 <= a);
                i > 0 && a < covered[i - 1].1
            };
            let mut weak: BTreeMap<u64, Option<bool>> = p.pointers.iter().copied().filter(|a| p.is_code(*a)).map(|a| (a, None)).collect();
            for (a, thumb) in d.done.values().flat_map(|f| code_pointers(Some(f), p)) {
                let known = weak.entry(a).or_default();
                *known = known.or(thumb);
            }
            for (a, thumb) in weak {
                if !d.known.contains(&a) && !inside(a) {
                    let thumb = thumb.or_else(|| {
                        if p.arch == "arm" && p.format == "ELF" && !p.mapped && !p.thumb.contains_key(&a) && p.pointers.contains(&a) {
                            Some(false)
                        } else {
                            None
                        }
                    });
                    if p.arch == "arm" && p.format == "ELF" && !p.mapped && !p.thumb.contains_key(&a) {
                        d.guessed.insert(a);
                    }
                    fresh.insert(a, thumb);
                }
            }
        }
        let fresh_known: Vec<Known> = fresh
            .iter()
            .map(|(&a, &t)| {
                let mode = t.or(thumb_at(p, a));
                if let Some(on) = mode {
                    d.mode.insert(a, on);
                }
                Known { addr: a, noreturn: false, thumb: mode, like: None, declare: None }
            })
            .collect();
        pool.tell(fresh_known);
        pool.tell(now_mode.iter().map(|(&a, &t)| Known { addr: a, noreturn: false, thumb: Some(t), like: None, declare: None }));
        pending.extend(now_mode.keys().filter(|a| d.done.contains_key(a)));
        pool.tell(now_noreturn.iter().map(|&a| Known { addr: a, noreturn: true, thumb: None, like: None, declare: None }));
        d.known.extend(fresh.keys());
        // Functions that were read with outdated knowledge are read again.
        for f in d.done.values() {
            let again = f.out.lookups.iter().any(|a| now_noreturn.contains(a) || fresh.contains_key(a));
            if again {
                pending.insert(f.out.addr);
            }
        }
        if wanted.is_none() && !limited {
            pending.extend(fresh.keys());
        }
        if let (true, Some(w)) = (!callees_done, &wanted) {
            // What the selected functions call decides on arguments and results.
            callees_done = true;
            let calls = w.iter().filter_map(|a| d.done.get(a)).flat_map(|f| f.out.calls.iter().map(|c| c.0));
            let calls = calls.map(|t| p.aliases.get(&t).copied().unwrap_or(t));
            pending.extend(calls.filter(|t| p.is_code(*t) && !d.done.contains_key(t) && !d.thunks.contains_key(t)));
        }
        if pending.is_empty() {
            // The selected functions may call others now.
            pending.extend(retry_guessed_arm(&mut pool, p, d, &extra_types).0);
            if !pending.is_empty() {
                callees_done = false;
                continue;
            }
            if weak_done || limited || wanted.is_some() {
                break;
            }
            weak_done = false;
        }
    }
    }
    drop(t);
    let t = stats::phase("repair signatures");
    repair_signatures(&mut pool, info, p, d);
    drop(t);
    if show {
        eprint!("\r                              \r");
    }
    if limited {
        m.diagnostics.push(format!("stopped after {} functions (--max-functions)", o.max_functions));
    }
    if wanted.is_some() {
        m.diagnostics.push("only the functions selected with --function were analysed".into());
    }

    if let Some(w) = &wanted {
        d.done.retain(|a, _| w.contains(a));
        return Ok(());
    }
    // A pointer to something that does not decode, and that no proper function calls, is data.
    let broken = |f: &Found| f.out.error.is_some() || f.out.warnings.iter().any(|w| w.contains("ad instruction"));
    let called: BTreeSet<u64> = d.done.values().filter(|f| !broken(f)).flat_map(|f| f.out.calls.iter().map(|c| c.0)).collect();
    let before = d.done.len();
    d.done.retain(|a, f| p.seeds.contains_key(a) || called.contains(a) || !broken(f));
    if d.done.len() < before {
        m.diagnostics.push(format!("{} addresses that looked like functions hold data", before - d.done.len()));
    }

    // Drop functions that were only called from code that turned out to be unreachable.
    let mut live: BTreeSet<u64> = BTreeSet::new();
    let mut work: Vec<u64> = p.seeds.keys().copied().chain(p.pointers.iter().copied()).collect();
    while let Some(a) = work.pop() {
        if !live.insert(a) {
            continue;
        }
        if let Some(f) = d.done.get(&a) {
            work.extend(f.out.calls.iter().map(|c| c.0));
            work.extend(code_pointers(Some(f), p).into_iter().map(|c| c.0));
        }
        if let Some(&t) = d.thunks.get(&a) {
            work.push(t);
        }
    }
    d.done.retain(|a, _| live.contains(a));
    Ok(())
}

/// The decompiler reads one function at a time. What it could not know then follows from the
/// other side of the call: a result that callers use is returned, a call passes the parameters
/// the callee reads, and a function that ends in a jump to another returns what that one returns.
fn repair_signatures(pool: &mut Pool, info: &DebugInfo, p: &Program, d: &mut Discovery) {
    let externals: BTreeMap<u64, &str> = p.imports.iter().map(|i| (i.addr, i.name.as_str())).collect();
    let extra_types: BTreeSet<String> =
        info.types.iter().filter(|t| crate::debug::is_c_ident(&t.name)).map(|t| t.name.clone()).collect();
    // Calls that were read again already; whatever they lack now cannot be found.
    let mut tried: BTreeSet<(u64, u64)> = BTreeSet::new();
    // The same for calls that passed too much, with the number of parameters they were read against.
    let mut trimmed: BTreeSet<(u64, u64, usize)> = BTreeSet::new();
    // The very large functions wait until nothing changes among the rest, and are then read once
    // with everything that was learned.
    let mut postponed: BTreeSet<u64> = BTreeSet::new();
    // From the bottom of the call graph upwards, one level per round.
    for round in 0..16 {
        // By callee: caller, address called, arguments, and how many come before the leftover ones.
        let mut sites: BTreeMap<u64, Vec<(u64, u64, usize, usize)>> = BTreeMap::new();
        let mut used: BTreeSet<u64> = BTreeSet::new();
        for (&caller, f) in &d.done {
            let Some(l) = &f.lifted else { continue };
            let resolve = |c: &Call| {
                let Target::Function(n) = &c.target else { return None };
                let at = function_address(n)?;
                Some((at, resolve_thunk(&d.thunks, at)))
            };
            let mut changed = BTreeSet::new();
            assigned(&l.body, &mut changed);
            // The caller's own parameter in the same position, never touched: a register that nobody
            // loaded for this call looks exactly like that.
            let leftover = |i: usize, e: &Expr| {
                let mut e = e;
                while let Expr::Cast { value, .. } = e {
                    e = value;
                }
                matches!(e, Expr::Var(n) if l.parameters.get(i).is_some_and(|p| p.name == *n) && !changed.contains(n.as_str()))
            };
            walk_ref(
                &l.body,
                &mut |e| {
                    if let Expr::Call(c) = e {
                        used.extend(resolve(c).map(|r| r.1));
                    }
                },
                &mut |c| {
                    if let Some((at, callee)) = resolve(c) {
                        let own = c.arguments.iter().enumerate().rposition(|(i, a)| !leftover(i, a)).map_or(0, |i| i + 1);
                        sites.entry(callee).or_default().push((caller, at, c.arguments.len(), own));
                    }
                },
            );
        }
        // A function with variable arguments saves all argument registers, whether the caller set
        // them or not (on x86-64 the register AL tells). Holding its callers to that list would make
        // them, and everything that calls them, take and pass six and more parameters.
        // The same goes for code that saves all registers, as exception handling does: it reads every
        // argument register, and not one caller has put anything into the last of them.
        let registers = match p.arch.as_str() {
            "x86_64" if p.format != "PE" && p.format != "COFF" => 6,
            "aarch64" => 8,
            _ => usize::MAX,
        };
        let saves_registers = |callee: u64| {
            d.done.get(&callee).and_then(|f| f.lifted.as_ref()).is_some_and(|l| {
                l.parameters.len() >= 14
                    || l.locals.iter().any(|v| v.name == "in_AL")
                    || l.parameters.len() >= registers && sites.get(&callee).is_some_and(|calls| calls.iter().all(|c| c.3 < registers))
            })
        };
        let short = |callee: u64| -> Vec<u64> {
            if saves_registers(callee) {
                return Vec::new();
            }
            let Some(l) = d.done.get(&callee).and_then(|f| f.lifted.as_ref()).filter(|_| !info.functions.contains_key(&callee)) else { return Vec::new() };
            let calls = sites.get(&callee).into_iter().flatten();
            calls.filter(|c| c.2 < l.parameters.len() && c.0 != callee && !tried.contains(&(c.0, callee))).map(|c| c.0).collect()
        };
        // Calls that pass on registers which the callee, whose code is completely known, never reads.
        let long = |callee: u64| -> Vec<u64> {
            let Some(f) = d.done.get(&callee).filter(|f| f.out.error.is_none() && !info.functions.contains_key(&callee) && !f.out.warnings.iter().any(|w| PARTIAL.iter().any(|p| w.contains(p)))) else {
                return Vec::new();
            };
            let Some(n) = f.lifted.as_ref().map(|l| l.parameters.len()) else { return Vec::new() };
            let calls = sites.get(&callee).into_iter().flatten();
            calls.filter(|c| c.2 > n && c.3 <= n && c.0 != callee && !info.functions.contains_key(&c.0) && !trimmed.contains(&(c.0, callee, n))).map(|c| c.0).collect()
        };
        // A function that is nothing but a jump may get there through a register.
        let ends = |f: &Found| -> Vec<u64> {
            if f.out.tails.is_empty() && f.out.thunk { f.out.calls.iter().map(|c| c.0).collect() } else { f.out.tails.clone() }
        };
        // The parameters of these are not final: arguments they only pass on are still missing.
        let open: BTreeSet<u64> = d.done.keys().flat_map(|&a| short(a).into_iter().chain(long(a))).collect();
        let result = |f: &Found| -> Option<String> {
            let types: BTreeSet<String> = ends(f)
                .iter()
                .map(|t| {
                    let t = p.aliases.get(t).copied().unwrap_or(*t);
                    let t = resolve_thunk(&d.thunks, t);
                    let text = match externals.get(&t) {
                        Some(n) => crate::libc::prototype(crate::libc::bare(n), t, p.bits, p.format == "PE" || p.format == "COFF"),
                        None => d.done.get(&t).and_then(|g| header(&g.out.code, t)),
                    };
                    text.and_then(|h| result_type(&h)).unwrap_or_default()
                })
                .collect();
            (types.len() == 1).then(|| types.into_iter().next()).flatten().filter(|t| !t.is_empty())
        };
        let (mut asked, mut cut) = (Vec::new(), Vec::new());
        let mut declare = Vec::new();
        let mut again: BTreeSet<u64> = BTreeSet::new();
        for (callee, f) in d.done.iter().filter(|(a, _)| !info.functions.contains_key(a) && !open.contains(a) && !saves_registers(**a)) {
            let calls: &[(u64, u64, usize, usize)] = sites.get(callee).map_or(&[], |v| v);
            let (Some(l), Some(header)) = (&f.lifted, header(&f.out.code, *callee)) else { continue };
            let returns = (l.returns == "void" && !f.out.noreturn)
                .then(|| if ends(f).is_empty() { used.contains(callee).then(|| format!("xunknown{}", (p.bits / 8).max(1))) } else { result(f) })
                .flatten();
            let (short, long) = (short(*callee), long(*callee));
            if returns.is_none() && short.is_empty() && long.is_empty() {
                continue;
            }
            let most = calls.iter().map(|c| c.2.min(c.3.max(l.parameters.len()))).max().unwrap_or(0);
            if l.parameters.is_empty() && most > 0 {
                continue;
            }
            let header = match (&returns, header.strip_prefix("void ")) {
                (None, _) => header,
                (Some(ty), Some(rest)) if !rest.starts_with('*') => {
                    again.insert(*callee);
                    again.extend(calls.iter().map(|c| c.0));
                    format!("{ty} {rest}")
                }
                _ => continue,
            };
            asked.extend(short.iter().map(|c| (*c, *callee)));
            again.extend(short);
            cut.extend(long.iter().map(|c| (*c, *callee, l.parameters.len())));
            again.extend(long);
            let header = wide_parameters(&header, most > l.parameters.len());
            let own = format!("fn_{callee:x}(");
            for at in calls.iter().map(|c| c.1).chain([*callee]).collect::<BTreeSet<u64>>() {
                let text = format!("extern {};", header.replacen(&own, &format!("fn_{at:x}("), 1));
                declare.push(Known { addr: at, noreturn: d.noreturn.contains(&at), thumb: None, like: None, declare: Some(text) });
            }
        }
        postponed.extend(again.iter().copied().filter(|a| d.done.get(a).is_some_and(|f| f.out.instructions > crate::engine::LARGE)));
        again.retain(|a| !postponed.contains(a));
        if again.is_empty() || round == 15 {
            again.append(&mut postponed);
        }
        if again.is_empty() {
            return;
        }
        tried.extend(asked);
        trimmed.extend(cut);
        pool.tell(declare.into_iter());
        let again: Vec<u64> = again.into_iter().collect();
        stats::count("readings to repair signatures", again.len() as u64);
        for mut out in pool.run(&again, false, &|_| ()) {
            // More warnings mean that the declarations confused the decompiler.
            if out.error.is_none() && d.done.get(&out.addr).is_none_or(|f| out.warnings.len() <= f.out.warnings.len()) {
                let lifted = out.lifted.take().or_else(|| clift::lift_with_types(&out.code, &extra_types).ok());
                d.done.insert(out.addr, Found { out, lifted });
            }
        }
    }
}

/// Variables that some statement gives a new value, or whose address is taken.
fn assigned<'a>(body: &'a [Stmt], out: &mut BTreeSet<&'a str>) {
    for s in body {
        match s {
            Stmt::Assign { target: Expr::Var(n), .. } => _ = out.insert(n),
            Stmt::If { then, otherwise, .. } => {
                assigned(then, out);
                assigned(otherwise, out);
            }
            Stmt::While { body, .. } | Stmt::DoWhile { body, .. } => assigned(body, out),
            Stmt::Switch { cases, .. } => cases.iter().for_each(|c| assigned(&c.body, out)),
            _ => {}
        }
    }
}

/// The type in front of a function's name, if it is a value and needs no other declaration.
fn result_type(header: &str) -> Option<String> {
    let ty = header.trim_start_matches("extern ").split("fn_").next()?.trim();
    if ty.ends_with('*') {
        return Some("void *".into());
    }
    let base = ty.trim_end_matches(|c: char| c.is_ascii_digit());
    ["int", "uint", "xunknown", "float", "bool", "char", "wchar"].contains(&base).then(|| ty.to_string())
}
/// How much of a parameter a function looks at says little about what is passed, so small types
/// become whole words. Some callers may pass more than the callee was found to read.
fn wide_parameters(header: &str, more: bool) -> String {
    let Some((name, list)) = header.split_once('(') else { return header.to_string() };
    let small = ["char", "bool", "int1", "int2", "uint1", "uint2", "xunknown1", "xunknown2", "wchar2"];
    let mut list: Vec<String> = list
        .trim_end_matches(')')
        .split(',')
        .map(|p| match p.trim().split_once(' ') {
            Some((ty, v)) if small.contains(&ty) && !v.contains('*') => format!("xunknown4 {v}"),
            _ => p.trim().to_string(),
        })
        .collect();
    if more {
        list.push("...".into());
    }
    format!("{name}({})", list.join(","))
}

/// The first line of the decompiled function: `int4 fn_1000(xunknown8 param_1)`.
fn header(code: &str, addr: u64) -> Option<String> {
    let at = code.find(&format!("fn_{addr:x}("))?;
    let start = code[..at].rfind('\n').map_or(0, |i| i + 1);
    let end = at + code[at..].find("\n{")?;
    Some(code[start..end].split_whitespace().collect::<Vec<_>>().join(" ")).filter(|h| !h.contains("/*"))
}

/// Constants in a function that are addresses of code. On ARM, the lowest bit stands for Thumb code;
/// without it, that may be a pointer to ARM code or the bit may have been removed before.
fn code_pointers(f: Option<&Found>, p: &Program) -> Vec<(u64, Option<bool>)> {
    let mut v = Vec::new();
    if let Some(l) = f.and_then(|f| f.lifted.as_ref()) {
        if p.kind == "raw_code" {
            return v; // small addresses are indistinguishable from numbers
        }
        let mask = if p.arch == "arm" { !1 } else { !0 };
        let align = if matches!(p.arch.as_str(), "aarch64" | "mips" | "powerpc" | "powerpc64" | "sparc" | "loongarch64") { 3 } else { 0 };
        let mut check = |a: u64| {
            if a >= 0x1000 && a & align == 0 && p.is_code(a & mask) {
                v.push((a & mask, (a & !mask != 0).then_some(true)));
            }
        };
        walk_ref(
            &l.body,
            &mut |e| match e {
                Expr::Int(n) => check(n.parse().unwrap_or(0)),
                Expr::Var(n) => check(ram_address(n).or(function_address(n)).unwrap_or(0)),
                _ => {}
            },
            &mut |_| {},
        );
    }
    v.sort_unstable_by_key(|c| (c.0, c.1.is_none()));
    v.dedup_by_key(|c| c.0);
    v
}

fn function_address(name: &str) -> Option<u64> {
    let name = name.trim_start_matches('_');
    let h = name.strip_prefix("fn_").or(name.strip_prefix("func_0x"))?;
    u64::from_str_radix(h, 16).ok()
}

/// The decompiler names a global after its type and address: `uRam00404028`. The descriptions of some
/// small processors write the name of their memory in capitals: `uRAM0308`.
fn ram_address(name: &str) -> Option<u64> {
    let i = name.find("Ram").or_else(|| name.find("RAM"))?;
    let (prefix, digits) = (&name[..i], &name[i + 3..]);
    let ok = prefix.len() <= 8 && prefix.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') && digits.len() >= 4;
    if ok { u64::from_str_radix(digits, 16).ok() } else { None }
}

/// True when bytes at `a` look like a 4- or 8-byte stride table rather than a standalone text:
/// aligned, padded with 2+ zero bytes to the stride, and repeated across the following slots.
fn looks_like_table(p: &Program, a: u64, byte_len: usize) -> bool {
    for stride in [4usize, 8usize] {
        if a % stride as u64 != 0 || byte_len + 2 > stride {
            continue;
        }
        let Some(b) = p.bytes(a, stride * 4) else { continue };
        if !b[byte_len..stride].iter().all(|&x| x == 0) {
            continue;
        }
        let pad = if stride == 8 { 4 } else { 2 };
        let small_int_slot = |k: usize| {
            let s = &b[k * stride..(k + 1) * stride];
            s.iter().any(|&x| x != 0) && s[stride - pad..].iter().all(|&x| x == 0)
        };
        if small_int_slot(1) && small_int_slot(2) {
            return true;
        }
        let fixed_str_slot = |k: usize| {
            let s = &b[k * stride..(k + 1) * stride];
            let Some(z) = s.iter().position(|&x| x == 0) else { return false };
            z > 0 && s[z..].iter().all(|&x| x == 0) && s[..z].iter().all(|&c| (0x20..0x7f).contains(&c))
        };
        if fixed_str_slot(1) && fixed_str_slot(2) && fixed_str_slot(3) {
            return true;
        }
    }
    false
}

struct Resolver<'a> {
    p: &'a Program,
    info: &'a DebugInfo,
    functions: &'a BTreeMap<u64, String>,
    imports: BTreeMap<u64, String>,
    thunks: &'a BTreeMap<u64, u64>,
    slots: BTreeMap<u64, &'a str>,
    named_addrs: BTreeMap<&'a str, u64>,
    records: BTreeMap<&'a str, &'a TypeDef>,
}

fn ptr_of(ty: &str) -> String {
    if ty.ends_with('*') { format!("{ty}*") } else { format!("{ty} *") }
}

/// `pointer + off`, counted in bytes.
fn byte_offset(pointer: Expr, off: u64) -> Expr {
    let left = Box::new(Expr::Cast { to: "char *".into(), value: Box::new(pointer) });
    Expr::Binary { op: "+", left, right: Box::new(Expr::Int(off.to_string())) }
}

/// `&name`, or `(char *)&name + off`. `bytes`: something gets added to the result.
fn addr_expr(name: String, off: u64, bytes: bool) -> Expr {
    let base = Expr::AddressOf(Box::new(Expr::Global(name)));
    if off > 0 {
        byte_offset(base, off)
    } else if bytes {
        Expr::Cast { to: "char *".into(), value: Box::new(base) }
    } else {
        base
    }
}

fn deref_as(ty: &str, pointer: Expr) -> Expr {
    Expr::Deref(Box::new(Expr::Cast { to: ptr_of(ty), value: Box::new(pointer) }))
}

fn typed_deref(ty: &str, name: String, off: u64) -> Expr {
    deref_as(ty, addr_expr(name, off, false))
}

/// The global and the offset in bytes that a pointer made by [`addr_expr`] leads to.
fn global_ptr_off(p: &Expr) -> Option<(String, u64)> {
    match p {
        Expr::AddressOf(g) => match &**g {
            Expr::Global(n) => Some((n.clone(), 0)),
            _ => None,
        },
        Expr::Binary { op: "+", left, right } => match (&**left, &**right) {
            (Expr::Cast { to, value }, Expr::Int(o)) if to == "char *" => Some((global_ptr_off(value)?.0, o.parse().ok()?)),
            _ => None,
        },
        _ => None,
    }
}

/// An access to part of a global, or to more than it holds, as a dereference of that width.
/// `seen` gets the name of the global, the offset and the type.
fn widen_part(e: &mut Expr, seen: &mut Vec<(String, u64, String)>) {
    let Expr::Part { base, offset, size } = e else { return };
    let (ty, offset) = (format!("undefined{size}"), u64::from(*offset));
    let whole = match &**base {
        Expr::Global(n) => Some((n.clone(), 0)),
        Expr::Deref(d) => match &**d {
            Expr::Cast { value, .. } => global_ptr_off(value),
            _ => None,
        },
        _ => None,
    };
    if let Some((name, at)) = whole {
        let off = at.saturating_add(offset);
        seen.push((name.clone(), off, ty.clone()));
        *e = typed_deref(&ty, name, off);
        return;
    }
    let mut root = &**base;
    while let Expr::Field { base: b, arrow: false, .. } | Expr::Index { base: b, .. } = root {
        root = b;
    }
    if matches!(root, Expr::Global(_)) {
        let field = Expr::AddressOf(base.clone());
        *e = deref_as(&ty, if offset == 0 { field } else { byte_offset(field, offset) });
    }
}

/// One name for all spellings of an integer type, with the words in any order as compilers write them.
fn norm_c_type(ty: &str, long_is_64: bool) -> &str {
    let ty = ty.trim().trim_start_matches("const ").trim_start_matches("volatile ").trim();
    let (mut unsigned, mut signed, mut longs, mut short, mut char, mut int) = (false, false, 0, false, false, false);
    for word in ty.split_whitespace() {
        match word {
            "unsigned" => unsigned = true,
            "signed" => signed = true,
            "long" => longs += 1,
            "short" => short = true,
            "char" => char = true,
            "int" => int = true,
            _ => return ty,
        }
    }
    let bits = match longs {
        _ if char && (signed || unsigned) => 8,
        _ if char => return ty,
        0 if short => 16,
        0 if int || signed || unsigned => 32,
        0 => return ty,
        1 if !long_is_64 => 32,
        _ => 64,
    };
    match (bits, unsigned) {
        (8, false) => "int8_t",
        (8, true) => "uint8_t",
        (16, false) => "int16_t",
        (16, true) => "uint16_t",
        (32, false) => "int32_t",
        (32, true) => "uint32_t",
        (_, false) => "int64_t",
        (_, true) => "uint64_t",
    }
}

/// The type to declare where accesses disagree: a floating-point type before a pointer, an integer, a
/// character and an unknown type; then the one seen most often; then the first by name.
fn choose_scalar_type(counts: &BTreeMap<String, usize>, types: &crate::lower::Types) -> String {
    use crate::lower::Kind;
    let rank = |t: &str| match types.kind(t) {
        Kind::Real => 4,
        Kind::Pointer => 3,
        _ if t.starts_with("undefined") || t.starts_with("xunknown") => 0,
        _ if matches!(t, "bool" | "char") => 1,
        _ => 2,
    };
    counts
        .iter()
        .filter(|(t, _)| !t.is_empty() && *t != "unknown")
        .max_by_key(|(t, n)| (rank(t), **n, std::cmp::Reverse(t.as_str())))
        .map_or_else(|| "unknown".into(), |(t, _)| t.clone())
}

/// Turns `*(T *)&g` into `g` where that means the same: all of the variable, with the declared type.
/// An unknown type of the same width counts as the same, except for a floating-point variable.
/// `declared`: type and size by name.
fn shorten_globals(f: &mut Function, declared: &BTreeMap<String, (String, u64)>, types: &crate::lower::Types, long_is_64: bool) {
    let known = |n: &str| declared.get(n).filter(|(t, _)| !t.is_empty() && t != "unknown");
    for g in f.globals.iter_mut().filter(|g| g.ty == "unknown") {
        if let Some((ty, _)) = known(&g.name) {
            g.ty.clone_from(ty);
        }
    }
    let short = |e: &Expr| {
        let Expr::Deref(pointer) = e else { return None };
        let Expr::Cast { to, value } = &**pointer else { return None };
        let (name, 0) = global_ptr_off(value)? else { return None };
        let (ty, object_size) = known(&name)?;
        if crate::lower::is_array(ty) || ty.starts_with("struct ") || ty.starts_with("union ") {
            return None;
        }
        let access = crate::lower::pointee(to)?;
        let (access, ty) = (norm_c_type(&access, long_is_64), norm_c_type(ty, long_is_64));
        let size = types.size(access)?;
        let same = access == ty || access.starts_with("undefined") && !access.ends_with('*') && !matches!(types.kind(ty), crate::lower::Kind::Real);
        (same && types.size(ty) == Some(size) && (*object_size == 0 || *object_size == size)).then_some(name)
    };
    let mut shorten = |e: &mut Expr| {
        if let Some(name) = short(e) {
            *e = Expr::Global(name);
        }
    };
    crate::ir::walk(&mut f.body, &mut shorten, &mut |_| {});
}

enum Callee {
    Function(String),
    Import(String),
}

impl Resolver<'_> {
    fn callee(&self, a: u64) -> Callee {
        let a = resolve_thunk(self.thunks, a);
        if let Some(n) = self.imports.get(&a) {
            return Callee::Import(n.clone());
        }
        Callee::Function(self.functions.get(&a).cloned().unwrap_or_else(|| format!("fn_{a:x}")))
    }

    fn text(&self, a: u64, min: usize) -> Option<String> {
        self.p.segment_at(a)?;
        // Programs of 16-bit Windows have their texts next to the variables. The address says what the
        // text is at the start.
        if self.p.is_writable(a) && self.p.format != "NE" || self.p.is_code(a) {
            return None;
        }
        // Must begin at the start of a string, not in the middle of one.
        let before = a.checked_sub(1).and_then(|b| self.p.bytes(b, 1)).map_or(0, |b| b[0]);
        if !(0x20..0x7f).contains(&before) {
            if let Some(s) = self.p.string_at(a, min) {
                return Some(s);
            }
        }
        if (self.p.format == "PE" || self.p.format == "COFF") && a & 1 == 0 {
            let prev_u16 = a.checked_sub(2).and_then(|b| self.p.read(b, 2)).unwrap_or(0);
            if !(0x20..0x7f).contains(&prev_u16) {
                if let Some(s) = self.p.wide_string_at(a, min.max(3)) {
                    return Some(s);
                }
            }
        }
        None
    }

    /// Extra checks that apply only to newly accepted texts (shorter than 4 characters or below 0x1000).
    fn short_text_ok(&self, a: u64, t: &str, allow_short: bool) -> bool {
        let before = a.checked_sub(1).and_then(|b| self.p.bytes(b, 1)).map_or(0, |b| b[0]);
        allow_short
            && self.p.can_hold_text(a)
            && !matches!(before, b'\n' | b'\t' | b'\r')
            && !looks_like_table(self.p, a, t.len())
    }

    /// The variable at this address: name, start, offset in it and size. One without a size covers only its start.
    fn lookup_global(&self, a: u64) -> Option<(&str, u64, u64, u64)> {
        let (&s, (n, size)) = self.p.objects.range(..=a).next_back()?;
        (s == a || a - s < *size).then_some((n.as_str(), s, a - s, *size))
    }

    /// Like [`Self::lookup_global`], with a name made from the address where there is none.
    fn name_global(&self, a: u64, addresses: &mut BTreeMap<String, u64>) -> (String, u64) {
        let (name, start, off) = self.lookup_global(a).map_or_else(|| (format!("data_{a:x}"), a, 0), |(n, s, o, _)| (n.to_string(), s, o));
        addresses.entry(name.clone()).or_insert(start);
        (name, off)
    }

    /// `&name.field` for a structure from debug information, if a field starts at this offset.
    fn field_addr(&self, name: &str, start: u64, off: u64) -> Option<Expr> {
        let (mut ty, mut at, mut rest) = (self.info.globals.get(&start)?.ty.as_str(), Expr::Global(name.into()), off);
        for _ in 0..8 {
            let record = ty.trim().trim_start_matches("const ").trim_start_matches("struct ").trim();
            let fields = &self.records.get(record).filter(|t| t.kind == "struct")?.fields;
            let f = fields.iter().filter(|f| f.offset <= rest).max_by_key(|f| f.offset)?;
            at = Expr::Field { base: Box::new(at), field: f.name.clone(), arrow: false };
            rest -= f.offset;
            if rest == 0 {
                return Some(Expr::AddressOf(Box::new(at)));
            }
            ty = f.ty.as_str();
        }
        None
    }

    fn global_addr(&self, a: u64, bytes: bool, addresses: &mut BTreeMap<String, u64>) -> Expr {
        let (name, off) = self.name_global(a, addresses);
        match self.field_addr(&name, a - off, off).filter(|_| off > 0) {
            Some(f) if bytes => Expr::Cast { to: "char *".into(), value: Box::new(f) },
            Some(f) => f,
            None => addr_expr(name, off, bytes),
        }
    }

    /// Reading or writing the variable at `a` as a `ty`, always with the width. [`shorten_globals`] makes it short again.
    fn global_access(&self, a: u64, ty: &str, addresses: &mut BTreeMap<String, u64>, accesses: &mut Vec<(String, u64, String)>) -> Expr {
        let (name, off) = self.name_global(a, addresses);
        // Values of 16 bytes come as `undefined1[16]`.
        if let Some(n) = ty.strip_prefix("undefined1[").and_then(|s| s.strip_suffix(']')).filter(|s| s.bytes().all(|b| b.is_ascii_digit())) {
            let wide = format!("undefined{n}");
            accesses.push((name.clone(), off, wide.clone()));
            return typed_deref(&wide, name, off);
        }
        accesses.push((name.clone(), off, ty.to_string()));
        if crate::lower::is_array(ty) {
            let element = crate::lower::pointee(ty).unwrap_or_else(|| "undefined1".into());
            Expr::Cast { to: ptr_of(&element), value: Box::new(addr_expr(name, off, false)) }
        } else if ty.is_empty() || ty == "unknown" {
            Expr::Global(name)
        } else {
            typed_deref(ty, name, off)
        }
    }
    /// The number `a` as the address of a variable, if it is one. `is_addr`, `is_num`: what the code computes
    /// it as. `used`: the addresses of variables this function uses.
    fn data_address(
        &self, a: u64, is_addr: bool, is_num: bool, place: AddrPlace, used: &BTreeSet<u64>, addresses: &mut BTreeMap<String, u64>,
    ) -> Option<Expr> {
        let uses = |from: u64, to: u64| used.range(from..to).next().is_some();
        let known = self.lookup_global(a).filter(|g| g.3 > 0);
        // The end of an array is often the start of the next variable. Loops compare with the end.
        let ends_here = self.p.objects.range(..a).next_back().filter(|(s, (_, size))| *size > 0 && s.checked_add(*size) == Some(a));
        let end = ends_here.filter(|(s, _)| (place.compared || known.is_none()) && uses(**s, a));
        let sign = if is_addr && !is_num {
            true
        } else if self.p.pic {
            // `table.field[i]` adds the offset of the field to the address, and the code never has the sum without `i`.
            place.bytes && (!is_num || place.pointer) && known.is_some_and(|(_, s, _, size)| uses(s, s.saturating_add(size)))
        } else {
            // A program for a fixed address has its addresses as plain numbers.
            a >= 0x1000 && match known {
                Some((_, _, off, _)) => off == 0 || place.pointer,
                None => end.is_some() || place.pointer && !place.bytes,
            }
        };
        if sign {
            if let Some((s, (name, size))) = end {
                addresses.entry(name.clone()).or_insert(*s);
                return Some(addr_expr(name.clone(), *size, true));
            }
            return Some(self.global_addr(a, place.bytes, addresses));
        }
        // `array[i - 1]` likewise, which starts in front of the array.
        if !self.p.pic || is_num || !place.bytes || !place.pointer {
            return None;
        }
        let (s, _) = used.range(a..a.saturating_add(0x100)).find_map(|s| self.p.objects.get_key_value(s))?;
        let left = Box::new(self.global_addr(*s, true, addresses));
        Some(Expr::Binary { op: "-", left, right: Box::new(Expr::Int((s - a).to_string())) })
    }

    #[allow(clippy::too_many_arguments)]
    fn fix(&self, e: &mut Expr, vars: &BTreeSet<&str>, ram_types: &BTreeMap<String, String>, addresses: &mut BTreeMap<String, u64>,
        accesses: &mut Vec<(String, u64, String)>, tables: &mut BTreeSet<u64>, used_addrs: &BTreeSet<u64>,
        computed_addrs: &[u64], computed_nums: &[u64], allow_short: bool, place: AddrPlace) -> bool {
        let is_addr_fn = |a: u64| {
            computed_addrs.binary_search(&a).is_ok()
                || (self.p.arch == "arm" && computed_addrs.binary_search(&(a | 1)).is_ok())
        };
        let is_num_fn = |a: u64| {
            computed_nums.binary_search(&a).is_ok()
                || (self.p.arch == "arm" && computed_nums.binary_search(&(a | 1)).is_ok())
        };
        let new = match e {
            Expr::Var(n) if vars.contains(n.as_str()) => return false,
            Expr::Var(n) => {
                if let Some(a) = function_address(n) {
                    if self.p.pic && is_num_fn(a) && !is_addr_fn(a) {
                        Expr::Int(a.to_string())
                    } else {
                        match self.callee(a) {
                            Callee::Function(f) | Callee::Import(f) => Expr::Function(f),
                        }
                    }
                } else if let Some(a) = n.strip_prefix("slot_").and_then(|h| u64::from_str_radix(h, 16).ok()) {
                    let i = self.p.imports.iter().find(|i| i.slots.contains(&a));
                    Expr::Function(i.map_or(n.clone(), |i| i.name.clone()))
                } else if let Some(a) = ram_address(n) {
                    match self.slots.get(&a) {
                        Some(i) => Expr::Function(i.to_string()),
                        None => {
                            let ty = ram_types.get(n).map_or("unknown", String::as_str);
                            self.global_access(a, ty, addresses, accesses)
                        }
                    }
                } else {
                    if let Some(&ba) = self.named_addrs.get(n.as_str()) {
                        addresses.entry(n.clone()).or_insert(ba);
                    }
                    Expr::Global(n.clone())
                }
            }
            Expr::AddressOf(v) => match &**v {
                Expr::Var(n) => {
                    if let Some(a) = function_address(n) {
                        if self.p.pic && is_num_fn(a) && !is_addr_fn(a) {
                            Expr::Int(a.to_string())
                        } else {
                            return false;
                        }
                    } else if let Some(a) = ram_address(n) {
                        if let Some(t) = self.text(a, 4).or_else(|| self.text(a, 1)).filter(|t| {
                            let below = a < 0x1000 || t.chars().count() < 4;
                            !below || self.short_text_ok(a, t, allow_short)
                        }) {
                            Expr::Text(t)
                        } else if self.slots.contains_key(&a) {
                            return false;
                        } else {
                            self.global_addr(a, place.bytes, addresses)
                        }
                    } else {
                        return false;
                    }
                }
                _ => return false,
            },
            Expr::Int(n) if self.p.kind != "raw_code" => {
                let Ok(raw) = n.parse::<u64>() else { return false };
                tables.extend(self.p.table_near(raw));
                let mut a = raw;
                if a >= 0x1000 && self.p.arch == "arm" && a & 1 == 1 && self.functions.contains_key(&(a - 1)) {
                    a -= 1; // the low bit selects the Thumb instruction set
                }
                let is_addr = computed_addrs.binary_search(&a).is_ok() || computed_addrs.binary_search(&raw).is_ok();
                let is_num = computed_nums.binary_search(&a).is_ok() || computed_nums.binary_search(&raw).is_ok();
                if let Some(t) = self.text(a, 4).or_else(|| self.text(a, 1)) {
                    let below = a < 0x1000 || t.chars().count() < 4;
                    let is_text = if below {
                        is_addr && !is_num && self.short_text_ok(a, &t, allow_short)
                    } else if self.p.pic {
                        !is_num || (is_addr && allow_short)
                    } else {
                        true
                    };
                    if is_text { Expr::Text(t) } else { return false }
                } else if a >= 0x1000 && (self.functions.contains_key(&a) || self.imports.contains_key(&a)) {
                    if self.p.pic && is_num && !is_addr {
                        return false;
                    }
                    match self.callee(a) {
                        Callee::Function(f) | Callee::Import(f) => Expr::Function(f),
                    }
                } else if place.possible && self.p.can_hold_global(a) && !self.slots.contains_key(&a) {
                    match self.data_address(a, is_addr, is_num, place, used_addrs, addresses) {
                        Some(new) => new,
                        None => return false,
                    }
                } else {
                    return false;
                }
            }
            _ => return false,
        };
        *e = new;
        true
    }
}

pub fn demangle_name(name: &str) -> Option<String> {
    demangle(name)
}

/// Functions that share a name carry their address behind it, which is not part of the symbol.
fn demangle_at(name: &str, addr: u64) -> Option<String> {
    demangle(name.strip_suffix(&format!("_{addr:x}")).unwrap_or(name))
}

/// Whether a mangled symbol name itself fixes the function's signature:
/// `"symbol"` when both return type and parameters are encoded (MSVC functions, Itanium function
/// templates and conversion operators), `"symbol_parameters"` when only parameters are encoded
/// (ordinary Itanium C++ functions and C++ constructors/destructors), or `None`.
pub fn signature_from_symbol(name: &str) -> Option<&'static str> {
    let bare = name.split('@').next().unwrap_or(name);
    if rustc_demangle::try_demangle(bare).is_ok() {
        return None;
    }
    if bare.starts_with('?') {
        if name.len() > 4096 {
            return None;
        }
        // Reject vtables, string literals, RTTI and other non-function special symbols.
        if bare.starts_with("??_7") || bare.starts_with("??_8") || bare.starts_with("??_C") || bare.starts_with("??_R") {
            return None;
        }
        let parsed = msvc_demangler::parse(name).ok()?;
        let is_fn = matches!(
            parsed.symbol_type,
            msvc_demangler::Type::MemberFunction(..) | msvc_demangler::Type::NonMemberFunction(..)
        );
        if !is_fn {
            return None;
        }
        // MSVC encodes return types on all functions except constructors and destructors (`@`).
        let no_return_type = bare.starts_with("??0") || bare.starts_with("??1") || bare.starts_with("??$?0");
        return Some(if no_return_type { "symbol_parameters" } else { "symbol" });
    }
    let itanium = bare.strip_prefix('_').filter(|b| b.starts_with("_Z")).unwrap_or(bare);
    if itanium.starts_with("_Z") && !itanium.contains('.') {
        let sym = cpp_demangle::Symbol::new(itanium).ok()?;
        let full = sym.demangle().ok()?;
        let no_params = sym.demangle_with_options(&cpp_demangle::DemangleOptions::new().no_params()).ok()?;
        if full == no_params {
            return None;
        }
        let no_ret = sym.demangle_with_options(&cpp_demangle::DemangleOptions::new().no_params().no_return_type()).ok()?;
        let has_return = no_params != no_ret;
        let unqualified = no_ret.rsplit("::").next().unwrap_or(&no_ret);
        let is_conv_op = unqualified.strip_prefix("operator ").is_some_and(|rest| {
            !matches!(rest, "new" | "new[]" | "delete" | "delete[]" | "co_await") && !rest.starts_with("\"\"")
        });
        return Some(if has_return || is_conv_op { "symbol" } else { "symbol_parameters" });
    }
    None
}

fn demangle(name: &str) -> Option<String> {
    let bare = name.split('@').next().unwrap_or(name);
    let clean = |s: String| (s != name).then_some(s);
    if let Ok(d) = rustc_demangle::try_demangle(bare) {
        return clean(format!("{d:#}"));
    }
    if bare.starts_with('?') {
        // Compilers replace longer names with a hash. The demangler has no limit of its own for
        // the nesting, and needs a time that grows with the square of it.
        if name.len() > 4096 {
            return None;
        }
        return msvc_demangler::demangle(name, msvc_demangler::DemangleFlags::llvm()).ok().and_then(clean);
    }
    let itanium = bare.strip_prefix('_').filter(|b| b.starts_with("_Z")).unwrap_or(bare);
    if itanium.starts_with("_Z") || itanium.starts_with("Z") && name.starts_with("_Z") {
        return cpp_demangle::Symbol::new(itanium).ok().and_then(|s| s.demangle().ok()).and_then(clean);
    }
    None
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

/// Text in read-only data, apart from what the functions already quote.
fn strings(p: &Program, quoted: &BTreeSet<&str>) -> Vec<StringRef> {
    let mut out = Vec::new();
    let mut seen_addrs = BTreeSet::new();
    // Windows and Qt have texts of 16-bit characters.
    let wide = p.format == "PE" || p.format == "COFF" || p.libraries.iter().any(|l| l.contains("Qt"));
    for s in p.sections.iter().filter(|s| s.size > 0 && p.is_table(s.addr)) {
        let Some(b) = p.bytes(s.addr, s.size as usize) else { continue };
        let mut start = 0;
        for end in (0..b.len()).filter(|&i| b[i] == 0) {
            // The text starts after the last byte that cannot be part of it.
            let from = (start..end).rev().find(|&i| b[i] < 0x20 && !b"\t\n\r".contains(&b[i])).map_or(start, |i| i + 1);
            let addr = s.addr + from as u64;
            if let Some(value) = p.string_at(addr, 4).filter(|t| !quoted.contains(t.as_str())) {
                if seen_addrs.insert(addr) {
                    out.push(StringRef { address: addr, value });
                }
            }
            start = end + 1;
        }
        if wide {
            // Also scan 2-byte aligned UTF-16LE strings in read-only data.
            let align_off = (s.addr & 1) as usize;
            let mut i = align_off;
            while i + 1 < b.len() {
                let mut j = i;
                while j + 1 < b.len() {
                    let u = if p.big { u16::from_be_bytes([b[j], b[j + 1]]) } else { u16::from_le_bytes([b[j], b[j + 1]]) };
                    if u == 0 {
                        break;
                    }
                    if u > 0x7e || (u < 0x20 && !matches!(u as u8, b'\t' | b'\n' | b'\r')) {
                        j = i;
                        break;
                    }
                    j += 2;
                }
                let chars = (j - i) / 2;
                if chars >= 4 && j + 1 < b.len() && b[j] == 0 && b[j + 1] == 0 {
                    let addr = s.addr + i as u64;
                    if let Some(value) = p.wide_string_at(addr, 4).filter(|t| !quoted.contains(t.as_str())) {
                        if seen_addrs.insert(addr) {
                            out.push(StringRef { address: addr, value });
                        }
                    }
                    i = j + 2;
                } else {
                    i += 2;
                }
            }
        }
    }
    out.sort_by(|a, b| (a.address, &a.value).cmp(&(b.address, &b.value)));
    out
}

/// Read-only data at the given addresses, for the tables an algorithm depends on.
fn constants(p: &Program, at: &BTreeSet<u64>) -> Vec<Constant> {
    const SHOWN: u64 = 4096;
    let mut out = Vec::new();
    for &a in at {
        let Some(s) = p.sections.iter().find(|s| s.mapped && a >= s.addr && a - s.addr < s.size) else { continue };
        let next = at.range(a + 1..).next().copied().unwrap_or(u64::MAX);
        let size = next.min(s.addr + s.size) - a;
        let Some(b) = p.bytes(a, size.min(SHOWN) as usize) else { continue };
        out.push(Constant { address: a, size, bytes: hex(b) });
    }
    out
}

/// C runtime routines that are handed `main`, and the position of that argument.
const START: &[(&str, usize)] = &[("__libc_start_main", 0), ("__uClibc_main", 0), ("__libc_start1", 4), ("__libc_start1_gcrt", 4), ("__libc_init", 2)];

/// True only when every indirect call in `body` (at least one) targets a plain function pointer
/// rather than a computed jump-table address (including through a local variable).
fn is_simple_indirect_tail_call(body: &[Stmt]) -> bool {
    let expr_computed = |e: &Expr| -> bool {
        let mut bad = false;
        walk_expr_ref(
            e,
            &mut |x| match x {
                Expr::Binary { op: "*" | "<<", .. } | Expr::Raw(_) => bad = true,
                Expr::Index { index, .. } if !matches!(**index, Expr::Int(_)) => bad = true,
                _ => {}
            },
            &mut |_| {},
        );
        bad
    };
    let mut computed_vars = BTreeSet::new();
    let collect_assigns = |stmts: &[Stmt]| {
        fn visit(stmts: &[Stmt], out: &mut Vec<(String, Expr)>) {
            for s in stmts {
                match s {
                    Stmt::Assign { target: Expr::Var(v), value } => out.push((v.clone(), value.clone())),
                    Stmt::If { then, otherwise, .. } => {
                        visit(then, out);
                        visit(otherwise, out);
                    }
                    Stmt::While { body, .. } | Stmt::DoWhile { body, .. } => visit(body, out),
                    Stmt::Switch { cases, .. } => cases.iter().for_each(|c| visit(&c.body, out)),
                    _ => {}
                }
            }
        }
        let mut assigns = Vec::new();
        visit(stmts, &mut assigns);
        assigns
    };
    let assigns = collect_assigns(body);
    for (v, val) in &assigns {
        if expr_computed(val) {
            computed_vars.insert(v.clone());
        }
    }
    // Propagate computed-ness across simple variable copies.
    for _ in 0..4 {
        let before = computed_vars.len();
        for (v, val) in &assigns {
            let mut uses_computed = false;
            walk_expr_ref(val, &mut |x| {
                if let Expr::Var(n) = x {
                    if computed_vars.contains(n) {
                        uses_computed = true;
                    }
                }
            }, &mut |_| {});
            if uses_computed {
                computed_vars.insert(v.clone());
            }
        }
        if computed_vars.len() == before {
            break;
        }
    }
    let mut saw_pointer = false;
    let mut computed = false;
    walk_ref(body, &mut |_| {}, &mut |c| {
        if let Target::Pointer(t) = &c.target {
            saw_pointer = true;
            if expr_computed(t) {
                computed = true;
            }
            walk_expr_ref(
                t,
                &mut |x| {
                    if let Expr::Var(n) = x {
                        if computed_vars.contains(n) {
                            computed = true;
                        }
                    }
                },
                &mut |_| {},
            );
        }
    });
    saw_pointer && !computed
}

/// One line instead of hundreds for blocks that constant conditions make unreachable.
fn tidy(warnings: &mut Vec<String>) {
    let n = warnings.iter().filter(|w| w.contains("Removing unreachable block")).count();
    warnings.retain(|w| !w.contains("Removing unreachable block"));
    for w in warnings.iter_mut() {
        *w = w.trim_start_matches("WARNING: ").to_string();
    }
    if n > 0 {
        warnings.push(format!("{n} blocks that can never run were left out"));
    }
}

/// Remarks about the decompiler's own naming and about facts the model states elsewhere.
const NOISE: &[&str] = &["Globals starting with '_'", "Subroutine does not return", "Switch is manually overridden"];

const PARTIAL: &[&str] = &["Bad instruction", "jumptable", "Unimplemented", "Truncating", "too many", "Unable to", "Heritage"];

fn rtti_bases(p: &Program, rtti_addr: u64, ptr: usize, rtti_names: &BTreeMap<u64, String>) -> Vec<String> {
    let mut bases = Vec::new();
    let ptr_u = ptr as u64;
    // Itanium __si_class_type_info: { vptr, __type_name, __base_type } -> base RTTI at +2*ptr.
    if let Some(base_ptr) = p.read(rtti_addr.saturating_add(2 * ptr_u), ptr) {
        if base_ptr != 0 && base_ptr != rtti_addr {
            if let Some(bname) = rtti_names.get(&base_ptr) {
                bases.push(bname.clone());
                return bases;
            }
        }
    }
    // Itanium __vmi_class_type_info: { vptr, __type_name, uint32 flags, uint32 base_count, __base_class_type_info[] }
    // where each __base_class_type_info is { const __class_type_info *__base_type, long __offset_flags } (2*ptr).
    if let Some(count) = p.read(rtti_addr.saturating_add(2 * ptr_u + 4), 4) {
        if (1..=16).contains(&count) {
            let array_base = rtti_addr.saturating_add(2 * ptr_u + 8);
            let mut found = Vec::with_capacity(count as usize);
            let mut all_valid = true;
            for k in 0..count {
                let entry_addr = array_base.saturating_add(k * 2 * ptr_u);
                if let Some(bp) = p.read(entry_addr, ptr) {
                    if bp != 0 && bp != rtti_addr {
                        if let Some(bname) = rtti_names.get(&bp) {
                            found.push(bname.clone());
                            continue;
                        }
                    }
                }
                all_valid = false;
                break;
            }
            if all_valid && !found.is_empty() {
                return found;
            }
        }
    }
    bases
}

fn scan_vtables(p: &mut Program) -> Vec<(String, u64, Vec<u64>, Vec<String>)> {
    let ptr = (p.bits / 8).max(4) as usize;
    let mut rtti_names: BTreeMap<u64, String> = BTreeMap::new();
    let mut rtti_by_suffix: BTreeMap<String, u64> = BTreeMap::new();
    for (&addr, (name, _)) in &p.objects {
        if let Some(suffix) = name.strip_prefix("_ZTI").or_else(|| name.strip_prefix("__ZTI")) {
            let clean = demangle(name)
                .map(|d| d.strip_prefix("typeinfo for ").unwrap_or(&d).to_string())
                .unwrap_or_else(|| name.clone());
            rtti_names.insert(addr, clean);
            rtti_by_suffix.insert(suffix.to_string(), addr);
        }
    }
    let mut found = Vec::new();
    let candidates: Vec<(u64, String, u64)> = p
        .objects
        .iter()
        .filter_map(|(&addr, (name, size))| {
            let is_itanium = name.starts_with("_ZTV") || name.starts_with("__ZTV");
            let is_msvc = name.starts_with("??_7");
            (is_itanium || is_msvc).then(|| (addr, name.clone(), *size))
        })
        .collect();
    for (addr, raw, size) in candidates {
        let is_itanium = raw.starts_with("_ZTV") || raw.starts_with("__ZTV");
        let class = demangle(&raw)
            .map(|d| {
                let s = d
                    .strip_prefix("vtable for ")
                    .or_else(|| d.strip_suffix("::`vftable'"))
                    .or_else(|| d.strip_suffix("::'vftable'"))
                    .unwrap_or(&d);
                s.strip_prefix("const ").unwrap_or(s).to_string()
            })
            .unwrap_or_else(|| raw.clone());
        let bases = if is_itanium {
            let rtti_ptr = p
                .read(addr.saturating_add(ptr as u64), ptr)
                .filter(|&a| a != 0 && rtti_names.contains_key(&a))
                .or_else(|| {
                    raw.strip_prefix("_ZTV")
                        .or_else(|| raw.strip_prefix("__ZTV"))
                        .and_then(|suf| rtti_by_suffix.get(suf).copied())
                });
            rtti_ptr.map(|a| rtti_bases(p, a, ptr, &rtti_names)).unwrap_or_default()
        } else {
            Vec::new()
        };
        let start = if is_itanium { addr.saturating_add((2 * ptr) as u64) } else { addr };
        let limit = if size > 0 { addr.saturating_add(size) } else { start.saturating_add((64 * ptr) as u64) };
        let mut methods = Vec::new();
        let mut cur = start;
        while cur.saturating_add(ptr as u64) <= limit && methods.len() < 128 {
            let Some(target) = p.read(cur, ptr) else { break };
            let code_target = if p.arch == "arm" { target & !1 } else { target };
            if target == 0 || !p.is_code(code_target) {
                break;
            }
            p.seed(target, None, None, "vtable");
            methods.push(code_target);
            cur = cur.saturating_add(ptr as u64);
        }
        if !methods.is_empty() {
            found.push((class, addr, methods, bases));
        }
    }
    found
}

fn is_runtime_boilerplate(name: &str) -> bool {
    const EXACT: &[&str] = &[
        "_start",
        "start",
        "_init",
        "_fini",
        "deregister_tm_clones",
        "register_tm_clones",
        "__do_global_dtors_aux",
        "__do_global_ctors_aux",
        "frame_dummy",
        "__libc_csu_init",
        "__libc_csu_fini",
        "call_weak_fn",
        "mainCRTStartup",
        "wmainCRTStartup",
        "WinMainCRTStartup",
        "wWinMainCRTStartup",
        "_DllMainCRTStartup",
        "__tmainCRTStartup",
        "__security_check_cookie",
        "__security_init_cookie",
        "__report_gsfailure",
        "__chkstk",
        "___chkstk_ms",
        "_pei386_runtime_relocator",
        "__gcc_register_frame",
        "__gcc_deregister_frame",
        "_gnu_exception_handler",
        "atexit",
        "__cxa_atexit",
        "__wasm_call_ctors",
        "__wasm_call_dtors",
    ];
    if EXACT.contains(&name) {
        return true;
    }
    const PREFIXES: &[&str] = &[
        "__scrt_",
        "_RTC_",
        "__GSHandlerCheck",
        "__mingw_",
        "__dyn_tls_",
        "__x86.get_pc_thunk.",
        "__crt_",
        "__vcrt_",
    ];
    PREFIXES.iter().any(|p| name.starts_with(p))
}

fn classify_static_pattern(f: &Function) -> Option<&'static str> {
    if f.entry_point
        && f.name != "main"
        && f.uses.iter().any(|u| matches!(u.as_str(), "__libc_start_main" | "__uClibc_main" | "__libc_start1"))
    {
        return Some("crt:start");
    }
    if !f.name.starts_with("fn_") || f.declared.is_some() || f.recovery != "complete" || f.body.is_empty() {
        return None;
    }
    if f.size <= 96 && f.uses.iter().any(|u| u == "__cxa_finalize") {
        return Some("crt:global_dtors");
    }
    if !f.calls.is_empty() || !f.uses.is_empty() || f.calls_through_pointers {
        return None;
    }
    let mut has_loop = false;
    let mut deref_stores = 0usize;
    let mut deref_loads = 0usize;
    let mut byte_derefs = 0usize;
    let mut compares_zero = false;
    let mut has_bitshift_or_xor = false;
    fn inspect_stmts(
        stmts: &[Stmt],
        has_loop: &mut bool,
        deref_stores: &mut usize,
        deref_loads: &mut usize,
        byte_derefs: &mut usize,
        compares_zero: &mut bool,
        has_bitshift_or_xor: &mut bool,
    ) {
        for s in stmts {
            match s {
                Stmt::While { body, condition } | Stmt::DoWhile { body, condition } => {
                    *has_loop = true;
                    inspect_expr(condition, deref_loads, byte_derefs, compares_zero, has_bitshift_or_xor);
                    inspect_stmts(body, has_loop, deref_stores, deref_loads, byte_derefs, compares_zero, has_bitshift_or_xor);
                }
                Stmt::If { condition, then, otherwise } => {
                    inspect_expr(condition, deref_loads, byte_derefs, compares_zero, has_bitshift_or_xor);
                    inspect_stmts(then, has_loop, deref_stores, deref_loads, byte_derefs, compares_zero, has_bitshift_or_xor);
                    inspect_stmts(otherwise, has_loop, deref_stores, deref_loads, byte_derefs, compares_zero, has_bitshift_or_xor);
                }
                Stmt::Assign { target, value } => {
                    if matches!(target, Expr::Deref(_) | Expr::Index { .. }) {
                        *deref_stores += 1;
                    }
                    inspect_expr(value, deref_loads, byte_derefs, compares_zero, has_bitshift_or_xor);
                }
                Stmt::Return(Some(e)) => {
                    inspect_expr(e, deref_loads, byte_derefs, compares_zero, has_bitshift_or_xor);
                }
                _ => {}
            }
        }
    }
    fn inspect_expr(
        e: &Expr,
        deref_loads: &mut usize,
        byte_derefs: &mut usize,
        compares_zero: &mut bool,
        has_bitshift_or_xor: &mut bool,
    ) {
        walk_expr_ref(
            e,
            &mut |x| match x {
                Expr::Deref(inner) => {
                    *deref_loads += 1;
                    if let Expr::Cast { to, .. } = &**inner {
                        if to.contains("char") || to.contains("int8") || to.contains("byte") {
                            *byte_derefs += 1;
                        }
                    }
                }
                Expr::Index { .. } => *deref_loads += 1,
                Expr::Binary { op: "==" | "!=", left, right } => {
                    if matches!(&**left, Expr::Int(v) if v == "0") || matches!(&**right, Expr::Int(v) if v == "0") {
                        *compares_zero = true;
                    }
                }
                Expr::Binary { op: "^" | "<<" | ">>", .. } => *has_bitshift_or_xor = true,
                _ => {}
            },
            &mut |_| {},
        );
    }
    inspect_stmts(&f.body, &mut has_loop, &mut deref_stores, &mut deref_loads, &mut byte_derefs, &mut compares_zero, &mut has_bitshift_or_xor);
    if !has_loop || has_bitshift_or_xor {
        return None;
    }
    let is_int_ret = !matches!(f.returns.as_str(), "void" | "float" | "double");
    let first_is_ptr = f.parameters.first().is_some_and(|p| p.ty.contains('*'));
    if f.parameters.len() == 1 && first_is_ptr && is_int_ret && deref_stores == 0 && deref_loads >= 1 && compares_zero && f.size <= 128 {
        return Some("libc:strlen");
    }
    if f.parameters.len() == 3 && first_is_ptr && deref_stores >= 1 && deref_loads == 0 && f.size <= 192 {
        return Some("libc:memset");
    }
    if f.parameters.len() == 3 && first_is_ptr && deref_stores >= 1 && deref_loads >= 1 && !compares_zero && f.size <= 256 {
        return Some("libc:memcpy");
    }
    if f.parameters.len() == 2 && first_is_ptr && is_int_ret && deref_stores == 0 && deref_loads >= 2 && (byte_derefs >= 1 || compares_zero) && f.size <= 192 {
        return Some("libc:strcmp");
    }
    None
}

fn filter_runtime_functions(m: &mut Model) {
    let before = m.functions.len();
    m.functions.retain(|f| {
        let crt_pattern = f.recognized.as_deref().is_some_and(|r| r.starts_with("crt:"));
        !is_runtime_boilerplate(&f.name) && !crt_pattern
    });
    let removed = before.saturating_sub(m.functions.len());
    if removed > 0 {
        m.diagnostics.push(format!("omitted {removed} runtime/CRT boilerplate functions (--skip-runtime)"));
    }
}

fn assemble(p: &Program, info: &DebugInfo, o: &Options, mut d: Discovery, m: &mut Model, vtable_slots: &[(String, u64, Vec<u64>, Vec<String>)]) {
    // `main` as handed to the C runtime.
    let mut main = None;
    let ext: BTreeMap<u64, &str> = p.imports.iter().map(|i| (i.addr, i.name.as_str())).collect();
    for e in &p.entries {
        let Some(l) = d.done.get(e).and_then(|f| f.lifted.as_ref()) else { continue };
        walk_ref(&l.body, &mut |_| {}, &mut |c| {
            let Target::Function(n) = &c.target else { return };
            let a = function_address(n).map(|a| resolve_thunk(&d.thunks, a));
            let start = a.and_then(|a| ext.get(&a)).copied().unwrap_or("");
            let Some(&(_, position)) = START.iter().find(|s| s.0 == start) else { return };
            // 64-bit PowerPC passes a structure that holds the pointer.
            let (position, inside) = if p.arch == "powerpc64" { (5, true) } else { (position, false) };
            {
                main = match c.arguments.get(position) {
                    Some(Expr::Int(v)) => v.parse().ok(),
                    Some(Expr::Var(v)) => function_address(v).or(ram_address(v)),
                    Some(Expr::AddressOf(v)) => match &**v {
                        Expr::Var(v) => ram_address(v),
                        _ => None,
                    },
                    Some(Expr::Cast { value, .. }) => match &**value {
                        Expr::Int(v) => v.parse().ok(),
                        _ => None,
                    },
                    _ => None,
                }
                .and_then(|a: u64| if inside { p.read(a + 8, 8) } else { Some(a) })
                .map(|a: u64| if p.arch == "arm" { a & !1 } else { a });
            }
        });
    }

    // Stubs are described by what they lead to, unless the program names them itself.
    let forwards: BTreeSet<u64> = d.thunks.keys().copied().collect();
    let addrs: BTreeSet<u64> = d.done.keys().copied().filter(|a| !forwards.contains(a)).collect();
    let import_names: BTreeSet<&str> = p.imports.iter().map(|i| i.name.as_str()).collect();
    let named = p.seeds.keys().copied().chain(addrs.iter().copied()).collect::<BTreeSet<u64>>();
    let functions = image::unique_names(named.into_iter().filter(|a| !forwards.contains(a)).map(|a| {
        let own = p.seeds.get(&a).and_then(|s| s.name.clone());
        let n = match own {
            // A static wrapper may share its name with an import.
            Some(n) if import_names.contains(n.as_str()) => format!("{n}_{a:x}"),
            Some(n) => n,
            None if Some(a) == main => "main".into(),
            None if p.entries.contains(&a) => if p.entries.len() == 1 { "entry".into() } else { format!("entry_{a:x}") },
            None => format!("fn_{a:x}"),
        };
        (a, n)
    }));
    let r = Resolver {
        p,
        info,
        functions: &functions,
        imports: p.imports.iter().map(|i| (i.addr, i.name.clone())).collect(),
        thunks: &d.thunks,
        slots: p.imports.iter().flat_map(|i| i.slots.iter().map(|s| (*s, i.name.as_str()))).collect(),
        named_addrs: p.objects.iter().map(|(&a, (n, _))| (n.as_str(), a)).chain(info.globals.iter().map(|(&a, g)| (g.name.as_str(), a))).collect(),
        records: info.types.iter().map(|t| (t.name.as_str(), t)).collect(),
    };

    let exported: BTreeSet<u64> = p.exports.iter().map(|e| if p.arch == "arm" { e.addr & !1 } else { e.addr }).collect();
    let mut arity: BTreeMap<String, usize> = BTreeMap::new();
    let mut global_obs: BTreeMap<String, (bool, BTreeMap<String, usize>)> = BTreeMap::new();
    let mut tables: BTreeSet<u64> = BTreeSet::new();
    let extra_types: BTreeSet<String> =
        info.types.iter().filter(|t| crate::debug::is_c_ident(&t.name)).map(|t| t.name.clone()).collect();
    let type_sizes: BTreeMap<String, u64> = info.types.iter().map(|t| (t.name.clone(), t.size)).collect();
    let field_map = crate::lower::build_field_map(&info.types);
    let ptr_bytes = (p.bits as u64 / 8).max(1);
    let long_is_64 = p.bits == 64 && p.format != "PE" && p.format != "COFF";
    let mut returned: BTreeMap<String, String> = BTreeMap::new();
    for i in &p.imports {
        if let Some((ret, _)) = signature(p, &i.name) {
            returned.insert(i.name.clone(), ret);
        }
    }
    for (&a, found) in &d.done {
        if let (Some(name), Some(l)) = (functions.get(&a), found.lifted.as_ref()) {
            returned.insert(name.clone(), l.returns.clone());
        }
    }
    // Variables in memories of their own, by address in that memory.
    let mut places: BTreeMap<String, u64> = BTreeMap::new();
    let mut addresses: BTreeMap<String, u64> = BTreeMap::new();
    for (&addr, (name, _)) in &p.objects {
        addresses.entry(name.clone()).or_insert(addr);
    }
    for (&addr, g) in &info.globals {
        addresses.entry(g.name.clone()).or_insert(addr);
    }
    struct AssembledFn {
        func: Function,
        arity: BTreeMap<String, usize>,
        obs: BTreeMap<String, (bool, BTreeMap<String, usize>)>,
        tables: BTreeSet<u64>,
        addresses: BTreeMap<String, u64>,
        places: Vec<(String, u64)>,
        map: Option<CodeMap>,
    }
    let build_one = |a: u64, f: Found| -> AssembledFn {
        let mut out = f.out;
        let mut body = Vec::new();
        let (mut returns, mut parameters, mut locals, mut raw) = ("unknown".to_string(), Vec::new(), Vec::new(), 0);
        if let Some(l) = f.lifted {
            (returns, parameters, locals, raw, body) = (l.returns, l.parameters, l.locals, l.raw, l.body);
        } else if out.error.is_none() {
            out.error = Some("the decompiler output could not be read".into());
        }
        // The value of the global pointer register is a convention, not part of the algorithm.
        fn strip_register_inits(stmts: &mut Vec<Stmt>, registers: &[(&str, u64)]) {
            stmts.retain(|s| !matches!(s, Stmt::Assign { target: Expr::Var(n) | Expr::Global(n), value: Expr::Int(_) } if registers.iter().any(|r| r.0 == n)));
            for s in stmts {
                match s {
                    Stmt::If { then, otherwise, .. } => {
                        strip_register_inits(then, registers);
                        strip_register_inits(otherwise, registers);
                    }
                    Stmt::While { body, .. } | Stmt::DoWhile { body, .. } => strip_register_inits(body, registers),
                    Stmt::Switch { cases, .. } => cases.iter_mut().for_each(|c| strip_register_inits(&mut c.body, registers)),
                    _ => {}
                }
            }
        }
        strip_register_inits(&mut body, &p.registers);
        if p.format == "NE" {
            far_pointers(&mut body, p);
        }
        let map = o.job.locate.then(|| {
            let line = clift::take_lines(&mut body);
            let mut statements: Vec<(u64, u32)> =
                out.lines.iter().filter_map(|(l, at)| Some((*line.get(l)?, at))).flat_map(|(n, at)| at.iter().map(move |a| (*a, n))).collect();
            statements.sort_unstable();
            statements.dedup();
            let ranges = std::mem::take(&mut out.ranges);
            let code = |r: &(u64, u64)| Some((r.0, p.bytes(r.0, usize::try_from(r.1.checked_sub(r.0)?).ok()?)?));
            let fused = ranges.iter().filter_map(code).flat_map(|(at, b)| crate::bottlenecks::fused(&p.arch, p.big, b).into_iter().map(move |i| at + i as u64)).collect();
            CodeMap { function: a, ranges, statements, fused }
        });
        let vars: BTreeSet<&str> = parameters.iter().chain(&locals).map(|v: &Variable| v.name.as_str()).collect();
        let mut ram_types: BTreeMap<String, String> = BTreeMap::new();
        for v in clift::globals_with_types(&out.globals, &extra_types) {
            ram_types.entry(v.name).or_insert(v.ty);
        }
        let accessed = ram_types.keys().filter_map(|n| ram_address(n).or_else(|| r.named_addrs.get(n.as_str()).copied()));
        let used_addrs: BTreeSet<u64> =
            out.addrs.iter().copied().chain(out.nums.iter().copied().filter(|_| !p.pic)).chain(accessed).collect();
        let (mut calls, mut uses, mut strings) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
        let mut local_arity: BTreeMap<String, usize> = BTreeMap::new();
        let mut local_tables: BTreeSet<u64> = BTreeSet::new();
        let mut local_addresses: BTreeMap<String, u64> = BTreeMap::new();
        let mut local_accesses: Vec<(String, u64, String)> = Vec::new();
        let computed_addrs = &out.addrs;
        let computed_nums = &out.nums;
        crate::ir::walk_with(
            &mut body,
            &mut |e, allow_short, place| {
                let skip = r.fix(
                    e, &vars, &ram_types, &mut local_addresses, &mut local_accesses, &mut local_tables, &used_addrs, computed_addrs, computed_nums,
                    allow_short, place,
                );
                if let Expr::Text(t) = e {
                    strings.insert(t.clone());
                }
                skip
            },
            &mut |c| {
                let Target::Function(n) = &c.target else { return };
                c.target = match function_address(n) {
                    Some(a) => match r.callee(a) {
                        Callee::Function(n) => {
                            calls.insert(n.clone());
                            Target::Function(n)
                        }
                        Callee::Import(n) => {
                            let k = local_arity.entry(n.clone()).or_default();
                            *k = (*k).max(c.arguments.len());
                            uses.insert(n.clone());
                            if p.format == "NE" && crate::win16::is_reversed(&n) {
                                c.arguments.reverse();
                            }
                            Target::Import(n)
                        }
                    },
                    None if vars.contains(n.as_str()) => Target::Pointer(Box::new(Expr::Var(n.clone()))),
                    None => Target::Primitive(n.clone()),
                };
            },
        );
        crate::ir::walk(&mut body, &mut |e| widen_part(e, &mut local_accesses), &mut |_| {});
        let ctx_types = crate::lower::Types { vars: BTreeMap::new(), pointer: ptr_bytes, sizes: &type_sizes, returns: &returned, fields: Some(&field_map) };
        let mut touched_set = BTreeSet::new();
        walk_ref(
            &body,
            &mut |e| {
                if let Expr::Global(n) = e {
                    touched_set.insert(n.clone());
                }
            },
            &mut |_| {},
        );
        // A parameter or local that is called like a global used here gets another name.
        let mut used_names: BTreeSet<String> = parameters.iter().chain(&locals).map(|v| v.name.clone()).chain(touched_set.iter().cloned()).collect();
        let mut renames: BTreeMap<String, String> = BTreeMap::new();
        for v in parameters.iter_mut().chain(locals.iter_mut()).filter(|v| touched_set.contains(&v.name)) {
            let new = (1usize..).map(|k| format!("{}_{k}", v.name)).find(|c| used_names.insert(c.clone())).unwrap();
            renames.insert(std::mem::replace(&mut v.name, new.clone()), new);
        }
        if !renames.is_empty() {
            crate::ir::walk(
                &mut body,
                &mut |e| {
                    if let Expr::Var(n) = e {
                        if let Some(new) = renames.get(n) {
                            n.clone_from(new);
                        }
                    }
                },
                &mut |_| {},
            );
        }
        // By name: whether it is used in parts, and how often with which type.
        let mut local_obs: BTreeMap<String, (bool, BTreeMap<String, usize>)> = touched_set.iter().map(|n| (n.clone(), Default::default())).collect();
        for (n, off, ty) in local_accesses {
            let (parts, types) = local_obs.entry(n).or_default();
            *parts |= off > 0 || crate::lower::is_array(&ty);
            if !ty.is_empty() && ty != "unknown" {
                *types.entry(ty).or_default() += 1;
            }
        }
        let mut touched: Vec<Variable> = Vec::new();
        for name in touched_set {
            let (_, types) = local_obs.entry(name.clone()).or_default();
            if let Some(ty) = ram_types.get(&name).filter(|t| types.is_empty() && !t.is_empty() && *t != "unknown") {
                types.insert(ty.clone(), 1);
            }
            touched.push(Variable { ty: choose_scalar_type(types, &ctx_types), name });
        }
        let known = parameters.iter().chain(&locals).chain(&touched).map(|v| (v.name.clone(), v.ty.clone())).collect();
        crate::lower::settle_unsigned(
            &mut body,
            &crate::lower::Types { vars: known, pointer: ptr_bytes, sizes: &type_sizes, returns: &returned, fields: Some(&field_map) },
        );
        let mut warnings = out.warnings;
        tidy(&mut warnings);
        warnings.retain(|w| !NOISE.iter().any(|n| w.contains(n)));
        if is_simple_indirect_tail_call(&body) {
            warnings.retain(|w| !w.contains("Could not recover jumptable") && !w.contains("Treating indirect jump as call"));
        }
        if raw > 0 {
            warnings.push(format!("{raw} fragments could not be interpreted and are kept as text"));
        }
        let recovery = if out.error.is_some() {
            "failed"
        } else if raw > 0 || warnings.iter().any(|w| PARTIAL.iter().any(|p| w.contains(p))) {
            "partial"
        } else {
            "complete"
        };
        warnings.extend(out.error);
        let name = functions[&a].clone();
        let seed = p.seeds.get(&a);
        let sym_name = name.strip_suffix(&format!("_{a:x}")).unwrap_or(&name);
        let signature_from = info
            .functions
            .get(&a)
            .map(|f| f.signature_from)
            .filter(|from| *from != "guessed")
            .or_else(|| signature_from_symbol(sym_name))
            .unwrap_or("guessed");
        let mut func = Function {
            demangled: demangle_at(&name, a),
            source: info.functions.get(&a).and_then(|f| f.source.clone()),
            recognized: None,
            name,
            address: a,
            size: seed.and_then(|s| s.size).unwrap_or(out.end.saturating_sub(a)),
            instructions: out.instructions,
            cyclomatic_complexity: out.decisions + 1,
            found_by: seed.map_or("call_or_pointer", |s| s.source),
            entry_point: p.entries.contains(&a),
            exported: exported.contains(&a),
            never_returns: out.noreturn,
            recovery,
            warnings,
            returns,
            parameters,
            signature_from,
            declared: info.functions.get(&a).filter(|f| f.signature_from != "guessed").map(|f| f.declared.clone()),
            locals: if o.interface_only { Vec::new() } else { locals },
            globals: if o.interface_only { Vec::new() } else { touched },
            calls: calls.into_iter().collect(),
            uses: uses.into_iter().collect(),
            calls_through_pointers: out.indirect > 0,
            strings: strings.into_iter().collect(),
            body: if o.interface_only { Vec::new() } else { body },
        };
        func.recognized = classify_static_pattern(&func).map(String::from);
        AssembledFn { func, arity: local_arity, obs: local_obs, tables: local_tables, addresses: local_addresses, places: out.places.clone(), map }
    };

    let items: Vec<(u64, Found)> = addrs.into_iter().map(|a| (a, d.done.remove(&a).unwrap())).collect();
    let n_threads = if items.len() >= 16 && o.jobs > 1 { o.jobs.min(items.len() / 8).clamp(1, 8) } else { 1 };
    let assembled: Vec<AssembledFn> = if n_threads == 1 {
        items.into_iter().map(|(a, f)| build_one(a, f)).collect()
    } else {
        let mut buckets: Vec<Vec<(u64, Found)>> = (0..n_threads).map(|_| Vec::new()).collect();
        let chunk = items.len().div_ceil(n_threads);
        for (idx, item) in items.into_iter().enumerate() {
            buckets[(idx / chunk).min(n_threads - 1)].push(item);
        }
        let build_ref = &build_one;
        std::thread::scope(|s| {
            let handles: Vec<_> = buckets
                .into_iter()
                .map(|bucket| s.spawn(move || bucket.into_iter().map(|(a, f)| build_ref(a, f)).collect::<Vec<_>>()))
                .collect();
            let mut all = Vec::new();
            for h in handles {
                all.extend(h.join().expect("assemble worker"));
            }
            all
        })
    };
    for part in assembled {
        m.functions.push(part.func);
        m.code_map.extend(part.map);
        for (k, v) in part.arity {
            let e = arity.entry(k).or_default();
            *e = (*e).max(v);
        }
        for (gname, (agg, counts)) in part.obs {
            let ge = global_obs.entry(gname).or_default();
            ge.0 |= agg;
            for (ty, n) in counts {
                *ge.1.entry(ty).or_default() += n;
            }
        }
        tables.extend(part.tables);
        for (k, v) in part.addresses {
            addresses.entry(k).or_insert(v);
        }
        places.extend(part.places);
    }
    let failed = m.functions.iter().filter(|f| f.recovery == "failed").count();
    let partial = m.functions.iter().filter(|f| f.recovery == "partial").count();
    if failed + partial > 0 {
        m.diagnostics.push(format!("of {} functions, {partial} were recovered partially and {failed} not at all", m.functions.len()));
    }
    if o.interface_only {
        m.diagnostics.push("function bodies were left out (--detail interface)".into());
    }

    m.constants = constants(p, &tables);
    if !m.functions.is_empty() {
        let quoted = m.functions.iter().flat_map(|f| f.strings.iter().map(|s| s.as_str())).collect();
        m.strings = strings(p, &quoted);
    }
    let base_types =
        crate::lower::Types { vars: BTreeMap::new(), pointer: ptr_bytes, sizes: &type_sizes, returns: &BTreeMap::new(), fields: Some(&field_map) };
    let width = |ty: &str| base_types.size(norm_c_type(ty, long_is_64));
    let mut declared: BTreeMap<String, (String, u64)> = BTreeMap::new();
    m.globals.clear();
    for (name, (parts, seen)) in global_obs {
        let known_addr = addresses.get(&name).copied();
        let address = known_addr.or_else(|| places.get(name.trim_start_matches('_')).copied()).unwrap_or(0);
        let object_size = known_addr.and_then(|a| p.objects.get(&a).map(|o| o.1)).unwrap_or(0);
        let debug = known_addr.and_then(|a| info.globals.get(&a));
        let widths: BTreeSet<Option<u64>> = seen.keys().map(|t| width(t)).collect();
        let whole = !parts && widths.len() == 1 && widths.iter().flatten().any(|w| object_size == 0 || *w == object_size);
        let ty = match debug.filter(|d| !d.ty.is_empty() && d.ty != "?" && d.ty != "function") {
            Some(d) => d.ty.clone(),
            None if whole => choose_scalar_type(&seen, &base_types),
            None if object_size > 0 => format!("undefined1[{object_size}]"),
            None => "unknown".into(),
        };
        let size = Some(object_size).filter(|s| *s > 0).or_else(|| debug.map(|d| d.size).filter(|s| *s > 0)).or_else(|| width(&ty));
        let bytes = known_addr.and_then(|a| p.bytes(a, size.unwrap_or(1).clamp(1, 256) as usize)).filter(|b| b.iter().any(|x| *x != 0));
        declared.insert(name.clone(), (ty.clone(), object_size));
        m.globals.push(GlobalVariable { name, address, ty, initial: bytes.map(hex) });
    }
    for f in &mut m.functions {
        shorten_globals(f, &declared, &base_types, long_is_64);
    }
    const KNOWN_DATA_IMPORTS: &[&str] = &["stdin", "stdout", "stderr", "__stdinp", "__stdoutp", "__stderrp", "environ", "optarg", "optind", "opterr", "optopt", "__progname"];
    let called_imports: BTreeSet<&str> = m.functions.iter().flat_map(|f| f.uses.iter().map(String::as_str)).collect();
    let signature = |n: &str| signature(p, n);
    m.imports = p
        .imports
        .iter()
        .map(|i| {
            let is_data = (i.is_data || KNOWN_DATA_IMPORTS.contains(&libc::bare(&i.name))) && !called_imports.contains(i.name.as_str());
            Import {
                returns: (!is_data).then(|| signature(&i.name).map(|s| s.0)).flatten(),
                parameters: if is_data { Vec::new() } else { signature(&i.name).map(|s| s.1).unwrap_or_default() },
                library: i.library.clone(),
                demangled: demangle(&i.name),
                arity: (!is_data).then(|| arity.get(&i.name).copied().map(|n| n.max(libc::parameters(&i.name).unwrap_or(0)))).flatten(),
                kind: if is_data { "data" } else { "function" },
                name: i.name.clone(),
            }
        })
        .collect();
    let described: BTreeSet<u64> = m.functions.iter().map(|f| f.address).collect();
    m.exports = p
        .exports
        .iter()
        .map(|e| {
            let a = if p.arch == "arm" { e.addr & !1 } else { e.addr };
            Export {
                name: e.name.clone(),
                address: e.addr,
                kind: if e.is_code { "function" } else { "data" },
                function: functions.get(&a).filter(|_| e.is_code && described.contains(&a)).cloned(),
            }
        })
        .collect();
    m.vtables = vtable_slots
        .iter()
        .map(|(class, addr, slots, bases)| Vtable {
            class: class.clone(),
            address: *addr,
            bases: bases.clone(),
            methods: slots
                .iter()
                .map(|a| functions.get(a).cloned().unwrap_or_else(|| format!("fn_{a:x}")))
                .collect(),
        })
        .collect();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn global_names() {
        assert_eq!(ram_address("xRam0000000000404028"), Some(0x404028));
        assert_eq!(ram_address("_uRam00404028"), Some(0x404028));
        assert_eq!(ram_address("FreeRamBytes"), None);
        assert_eq!(ram_address("iRAM0304"), Some(0x304));
        assert_eq!(ram_address("SRAM_BASE"), None);
        assert_eq!(ram_address("SRAM1234"), None);
        assert_eq!(function_address("fn_401000"), Some(0x401000));
    }

    #[test]
    fn declarations() {
        let code = "\n/* note */\nint4 fn_10(char param_1,char *param_2)\n\n{\n  return 0;\n}\n";
        let h = header(code, 0x10).unwrap();
        assert_eq!(h, "int4 fn_10(char param_1,char *param_2)");
        assert_eq!(wide_parameters(&h, false), "int4 fn_10(xunknown4 param_1,char *param_2)");
        assert_eq!(wide_parameters(&h, true), "int4 fn_10(xunknown4 param_1,char *param_2,...)");
        assert_eq!(header(code, 0x11), None);
    }

    #[test]
    fn stubs_are_only_where_there_is_code() {
        let section = |name: &str, addr, size| image::Section { name: name.into(), addr, size, kind: "code", write: false, exec: true, entropy: 0.0, mapped: true };
        let p = Program {
            arch: "x86_64".into(),
            segments: vec![image::Segment { addr: 0x1000, size: 1 << 50, data: vec![0x90; 0x40], write: false, exec: true }],
            sections: vec![section(".plt", 0x1010, 1 << 50), section("__stubs", 1 << 60, u64::MAX)],
            ..Default::default()
        };
        assert_eq!(stub_candidates(&p), [0x1010, 0x1020, 0x1030]);
    }

    #[test]
    fn demangling() {
        assert_eq!(demangle("_ZN3foo3barEv").unwrap(), "foo::bar()");
        assert_eq!(demangle("_ZN4core3fmt9Formatter3pad17h0123456789abcdefE").unwrap(), "core::fmt::Formatter::pad");
        assert!(demangle("printf").is_none());
        assert_eq!(demangle_at("_ZN3foo3barEv.isra.0_4010f0", 0x4010f0), demangle("_ZN3foo3barEv.isra.0"));
        assert_eq!(demangle_at("_ZN3foo3barEv_4010f0", 0x4010f0).unwrap(), "foo::bar()");
        let pointers = |n: usize| format!("?x@@3{}HEA", "PEA".repeat(n));
        assert_eq!(demangle(&pointers(3)).unwrap(), "int ***x");
        assert!(demangle(&pointers(100)).is_some());
        assert!(demangle(&pointers(1_000_000)).is_none());
    }

    #[test]
    fn indirect_tail_call_filter_preserves_real_jumptable_failures() {
        // Empty body (dropped switch): must NOT suppress jumptable warnings.
        assert!(!is_simple_indirect_tail_call(&[]));
        // Indirect call via local computed from a jump table: must NOT suppress.
        let computed = clift::lift("void f(int8 i)\n{\n code *p;\n p = *(code **)(0x4000 + i * 8);\n (*p)();\n}\n").unwrap().body;
        assert!(!is_simple_indirect_tail_call(&computed));
        // Plain tail call through a function pointer parameter: safe to suppress.
        let plain = clift::lift("void f(code *cb)\n{\n (*cb)();\n}\n").unwrap().body;
        assert!(is_simple_indirect_tail_call(&plain));
    }

    #[test]
    fn rodata_strings_preserve_tabs_and_newlines() {
        let mut p = Program {
            format: "ELF".into(),
            segments: vec![image::Segment {
                addr: 0x2000,
                size: 16,
                data: b"line1\n\tline2\0\0\0\0".to_vec(),
                write: false,
                exec: false,
            }],
            sections: vec![image::Section {
                name: ".rodata".into(),
                addr: 0x2000,
                size: 16,
                kind: "strings",
                write: false,
                exec: false,
                entropy: 0.0,
                mapped: true,
            }],
            ..Default::default()
        };
        let _ = &mut p;
        let found = strings(&p, &BTreeSet::new());
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].address, 0x2000);
        assert_eq!(found[0].value, "line1\n\tline2");
    }

    #[test]
    fn itanium_rtti_single_and_multiple_inheritance_recovery() {
        // Synthetic 64-bit program with:
        // code at 0x1000 (method at 0x1000)
        // rodata at 0x2000:
        //   0x2000: _ZTI4Base (24 bytes)
        //   0x2020: _ZTI5Mixin (24 bytes)
        //   0x2040: _ZTI6Single (__si_class_type_info: base at +16 = 0x2000)
        //   0x2080: _ZTI5Multi  (__vmi_class_type_info: count=2 at +20, bases at +24=0x2000, +40=0x2020)
        //   0x2100: _ZTV6Single (rtti at +8 = 0x2040, slot0 at +16 = 0x1000)
        //   0x2140: _ZTV5Multi  (rtti at +8 = 0x2080, slot0 at +16 = 0x1000)
        let mut ro = vec![0u8; 0x200];
        ro[0x40 + 16..0x40 + 24].copy_from_slice(&0x2000u64.to_le_bytes());
        ro[0x80 + 20..0x80 + 24].copy_from_slice(&2u32.to_le_bytes());
        ro[0x80 + 24..0x80 + 32].copy_from_slice(&0x2000u64.to_le_bytes());
        ro[0x80 + 40..0x80 + 48].copy_from_slice(&0x2020u64.to_le_bytes());
        ro[0x100 + 8..0x100 + 16].copy_from_slice(&0x2040u64.to_le_bytes());
        ro[0x100 + 16..0x100 + 24].copy_from_slice(&0x1000u64.to_le_bytes());
        ro[0x140 + 8..0x140 + 16].copy_from_slice(&0x2080u64.to_le_bytes());
        ro[0x140 + 16..0x140 + 24].copy_from_slice(&0x1000u64.to_le_bytes());

        let mut p = Program {
            format: "ELF".into(),
            arch: "x86_64".into(),
            bits: 64,
            segments: vec![
                image::Segment { addr: 0x1000, size: 16, data: vec![0xc3; 16], write: false, exec: true },
                image::Segment { addr: 0x2000, size: ro.len() as u64, data: ro, write: false, exec: false },
            ],
            ..Default::default()
        };
        p.objects.insert(0x2000, ("_ZTI4Base".into(), 24));
        p.objects.insert(0x2020, ("_ZTI5Mixin".into(), 24));
        p.objects.insert(0x2040, ("_ZTI6Single".into(), 24));
        p.objects.insert(0x2080, ("_ZTI5Multi".into(), 56));
        p.objects.insert(0x2100, ("_ZTV6Single".into(), 24));
        p.objects.insert(0x2140, ("_ZTV5Multi".into(), 24));

        let vts = scan_vtables(&mut p);
        let single = vts.iter().find(|v| v.0 == "Single").expect("Single vtable");
        assert_eq!(single.3, vec!["Base".to_string()]);
        let multi = vts.iter().find(|v| v.0 == "Multi").expect("Multi vtable");
        assert_eq!(multi.3, vec!["Base".to_string(), "Mixin".to_string()]);
    }

    #[test]
    fn static_pattern_recognizes_strlen_and_memset() {
        let l_strlen = clift::lift("int8 fn_1000(char *p)\n{\n int8 n;\n n = 0;\n while (*(char *)(p + n) != 0) {\n  n = n + 1;\n }\n return n;\n}\n").unwrap();
        let f_strlen = Function {
            name: "fn_1000".into(),
            demangled: None,
            source: None,
            recognized: None,
            address: 0x1000,
            size: 32,
            instructions: 8,
            cyclomatic_complexity: 2,
            found_by: "call_or_pointer",
            entry_point: false,
            exported: false,
            never_returns: false,
            recovery: "complete",
            warnings: Vec::new(),
            returns: l_strlen.returns,
            parameters: l_strlen.parameters,
            signature_from: "guessed",
            declared: None,
            locals: l_strlen.locals,
            globals: Vec::new(),
            calls: Vec::new(),
            uses: Vec::new(),
            calls_through_pointers: false,
            strings: Vec::new(),
            body: l_strlen.body,
        };
        assert_eq!(classify_static_pattern(&f_strlen), Some("libc:strlen"));

        let l_memset = clift::lift("void * fn_2000(char *dst, int4 val, int8 n)\n{\n int8 i;\n i = 0;\n while (i < n) {\n  *(char *)(dst + i) = (char)val;\n  i = i + 1;\n }\n return dst;\n}\n").unwrap();
        let f_memset = Function {
            name: "fn_2000".into(),
            demangled: None,
            source: None,
            recognized: None,
            address: 0x2000,
            size: 40,
            instructions: 10,
            cyclomatic_complexity: 2,
            found_by: "call_or_pointer",
            entry_point: false,
            exported: false,
            never_returns: false,
            recovery: "complete",
            warnings: Vec::new(),
            returns: l_memset.returns,
            parameters: l_memset.parameters,
            signature_from: "guessed",
            declared: None,
            locals: l_memset.locals,
            globals: Vec::new(),
            calls: Vec::new(),
            uses: Vec::new(),
            calls_through_pointers: false,
            strings: Vec::new(),
            body: l_memset.body,
        };
        assert_eq!(classify_static_pattern(&f_memset), Some("libc:memset"));
    }

    #[test]
    fn symbol_signature_provenance_matches_abi_guarantees() {
        // Ordinary Itanium C++ functions encode parameters only, never return type.
        assert_eq!(signature_from_symbol("_Z3addii"), Some("symbol_parameters"));
        assert_eq!(signature_from_symbol("_Z3foov"), Some("symbol_parameters"));
        assert_eq!(signature_from_symbol("_ZN6Widget7computeEi"), Some("symbol_parameters"));
        assert_eq!(signature_from_symbol("_ZN3BoxIiE3getEi"), Some("symbol_parameters"));
        assert_eq!(signature_from_symbol("_Z3fooPFiiE"), Some("symbol_parameters"));
        assert_eq!(signature_from_symbol("_ZN3FooC1Ei"), Some("symbol_parameters"));
        assert_eq!(signature_from_symbol("_ZN3FooD1Ev"), Some("symbol_parameters"));
        assert_eq!(signature_from_symbol("_Znwm"), Some("symbol_parameters"));
        assert_eq!(signature_from_symbol("_ZdlPv"), Some("symbol_parameters"));
        assert_eq!(signature_from_symbol("__Z3addii"), Some("symbol_parameters"));
        assert_eq!(signature_from_symbol("_Z3addii@@VERS_1"), Some("symbol_parameters"));
        // Itanium function templates and conversion operators encode return type too.
        assert_eq!(signature_from_symbol("_Z2idIiET_S0_"), Some("symbol"));
        assert_eq!(signature_from_symbol("_ZN3Foo3barIiEET_S1_"), Some("symbol"));
        assert_eq!(signature_from_symbol("_ZN3FoocviEv"), Some("symbol"));
        assert_eq!(signature_from_symbol("__Z2idIiET_S0_"), Some("symbol"));
        // Itanium non-functions and compiler clones do not fix a function ABI signature.
        assert_eq!(signature_from_symbol("_ZN3Foo3varE"), None);
        assert_eq!(signature_from_symbol("_ZTV3Foo"), None);
        assert_eq!(signature_from_symbol("_ZTI3Foo"), None);
        assert_eq!(signature_from_symbol("_Z3addii.isra.0"), None);
        assert_eq!(signature_from_symbol("_Z3addii.constprop.0"), None);
        assert_eq!(signature_from_symbol("_Z3addii.cold"), None);
        // MSVC C++ functions encode both return type and parameters; ctors/dtors encode parameters.
        assert_eq!(signature_from_symbol("?add@@YAHHH@Z"), Some("symbol"));
        assert_eq!(signature_from_symbol("?compute@Widget@@QEAAHH@Z"), Some("symbol"));
        assert_eq!(signature_from_symbol("??$id@H@@YAHH@Z"), Some("symbol"));
        assert_eq!(signature_from_symbol("??BFoo@@QEBAHXZ"), Some("symbol"));
        assert_eq!(signature_from_symbol("??0Widget@@QEAA@H@Z"), Some("symbol_parameters"));
        assert_eq!(signature_from_symbol("??1Widget@@UEAA@XZ"), Some("symbol_parameters"));
        // MSVC non-functions (globals, function-pointer variables, vtables) are not function signatures.
        assert_eq!(signature_from_symbol("?g_count@@3HA"), None);
        assert_eq!(signature_from_symbol("?g_fn@@3P6AHH@ZA"), None);
        assert_eq!(signature_from_symbol("??_7Widget@@6B@"), None);
        // Rust, Go, plain C, and stdcall byte-count decorations do not fix parameter types or return type.
        assert_eq!(signature_from_symbol("_ZN3foo3bar17h0123456789abcdefE"), None);
        assert_eq!(signature_from_symbol("_RNvCs1234_3foo3bar"), None);
        assert_eq!(signature_from_symbol("main.add"), None);
        assert_eq!(signature_from_symbol("same"), None);
        assert_eq!(signature_from_symbol("strlen"), None);
        assert_eq!(signature_from_symbol("_foo@8"), None);
    }
}
