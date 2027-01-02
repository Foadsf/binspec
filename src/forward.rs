//! What a function that only passes its parameters on does not show itself: the signature of an import
//! that other callers in the file prove, the object of a C++ virtual call, and a note where the file
//! has no answer.

use crate::analyze::{assigned, function_address, ram_address, resolve_thunk, Discovery};
use crate::debug::DebugInfo;
use crate::engine::Known;
use crate::image::Program;
use crate::ir::{Call, Expr, Stmt, Target, Variable};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ArgKind {
    Int,
    /// An `int32_t` that was not widened: for a 64-bit parameter the compiler would have done that.
    Int4,
    /// A constant, or nothing that the caller computed.
    AnyInt,
    Float4,
    Float8,
    /// A constant: `1.0` is written the same way for both widths.
    Float,
}

impl ArgKind {
    fn is_float(self) -> bool {
        matches!(self, ArgKind::Float4 | ArgKind::Float8 | ArgKind::Float)
    }

    /// The kind that both can be.
    fn meet(self, other: ArgKind) -> Option<ArgKind> {
        match (self, other) {
            (a, b) if a == b => Some(a),
            (ArgKind::Float, b) if b.is_float() => Some(b),
            (a, ArgKind::Float) if a.is_float() => Some(a),
            (ArgKind::AnyInt, b) if !b.is_float() => Some(b),
            (a, ArgKind::AnyInt) if !a.is_float() => Some(a),
            (a, b) if !a.is_float() && !b.is_float() => Some(ArgKind::Int),
            _ => None,
        }
    }
}

fn unknown_type(bytes: u32) -> &'static str {
    match bytes {
        8 => "xunknown8",
        4 => "xunknown4",
        2 => "xunknown2",
        _ => "xunknown1",
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
struct RetSpec {
    float: bool,
    bytes: u32,
}

impl RetSpec {
    fn ghidra_type(self) -> &'static str {
        match (self.float, self.bytes) {
            (true, 4) => "float4",
            (true, _) => "float8",
            (false, n) => unknown_type(n),
        }
    }
}

/// How a caller uses a result, and whether that shows more than how many bytes it looked at.
type RetHint = Option<(RetSpec, bool)>;

/// The arguments of one call.
struct Passed {
    /// Those that the caller loaded, and what comes before them.
    loaded: Vec<ArgKind>,
    /// The same with what was in the registers behind them, which may be arguments or not.
    all: Vec<ArgKind>,
}

#[derive(Default)]
struct ImportObs {
    has_format: bool,
    /// `(caller, call_target_addr, arg_count)` for every call site to this import.
    sites: Vec<(u64, u64, usize)>,
    passed: Vec<Passed>,
    /// Whether any call site had an untypeable loaded argument (e.g. 16-byte vector / struct).
    arg_uncertain: bool,
    /// Callers that use the result, by its type, and whether one of them shows more than a width.
    results: BTreeMap<RetSpec, (BTreeSet<u64>, bool)>,
    /// Whether any value-using call site had an uncertain return type.
    ret_uncertain: bool,
}

pub(crate) struct ImportState {
    declared: BTreeSet<u64>,
    asked: BTreeSet<(u64, u64)>,
    pub(crate) returns: BTreeMap<u64, String>,
}

impl ImportState {
    pub(crate) fn new() -> Self {
        Self { declared: BTreeSet::new(), asked: BTreeSet::new(), returns: BTreeMap::new() }
    }

    pub(crate) fn declared_set(&self) -> BTreeSet<u64> {
        self.declared.clone()
    }

    pub(crate) fn step(
        &mut self,
        p: &Program,
        info: &DebugInfo,
        d: &Discovery,
        declare: &mut Vec<Known>,
        again: &mut BTreeSet<u64>,
    ) {
        let windows = p.format == "PE" || p.format == "COFF";
        if p.bits < 32 || p.format == "NE" || (windows && p.bits == 32) || (p.arch == "arm" && !p.hard_float) {
            return;
        }

        let externals: BTreeMap<u64, &str> = p.imports.iter().filter(|i| !i.is_data).map(|i| (i.addr, i.name.as_str())).collect();
        if externals.is_empty() {
            return;
        }

        let word = (p.bits / 8).max(1);
        let win64 = windows && p.bits == 64;
        let max_args = match (p.arch.as_str(), windows) {
            ("x86_64", true) => 4,
            ("x86_64", false) => 6,
            ("aarch64" | "riscv64" | "riscv32", _) => 8,
            ("arm", _) => 6,
            _ => 4,
        };

        let mut obs: BTreeMap<u64, ImportObs> = BTreeMap::new();
        for (&caller, f) in &d.done {
            let Some(l) = &f.lifted else { continue };
            let mut changed = BTreeSet::new();
            assigned(&l.body, &mut changed);
            let mut var_types: BTreeMap<&str, &str> = BTreeMap::new();
            for v in l.parameters.iter().chain(&l.locals) {
                var_types.insert(v.name.as_str(), v.ty.as_str());
            }
            let leftover = |i: usize, e: &Expr| -> bool {
                let mut e = e;
                while let Expr::Cast { value, .. } = e {
                    e = value;
                }
                matches!(e, Expr::Var(n) if l.parameters.get(i).is_some_and(|p| p.name == *n) && !changed.contains(n.as_str()))
            };
            let ctx = CollectCtx {
                p,
                d,
                externals: &externals,
                var_types: &var_types,
                ret_ty: &l.returns,
                leftover: &leftover,
                caller,
                word,
                win64,
            };
            collect_stmts(&l.body, &ctx, &mut obs);
        }

        for (&imp, o) in &obs {
            if self.declared.contains(&imp) || info.functions.contains_key(&imp) {
                continue;
            }
            let Some(&name) = externals.get(&imp) else { continue };
            if name.contains("guard_dispatch_icall") || name.contains("guard_check_icall") {
                continue;
            }
            if crate::libc::prototype(crate::libc::bare(name), imp, p.bits, windows).is_some()
                || crate::libc::format_spec(name).is_some()
            {
                continue;
            }

            let agreed_args = consensus_args(o, max_args, word, win64);
            let agreed_ret = (!d.noreturn.contains(&imp)).then(|| consensus_ret(o, word)).flatten();

            if agreed_args.is_none() && agreed_ret.is_none() {
                continue;
            }
            if let Some(r) = agreed_ret {
                self.returns.insert(imp, r.ghidra_type().to_string());
            }

            let Some(args) = agreed_args else {
                // Result-only consensus: `repair_signatures` uses `self.returns` for tail-callers.
                continue;
            };

            let type_of = |k: ArgKind| match k {
                ArgKind::Int | ArgKind::AnyInt => unknown_type(word),
                ArgKind::Int4 => unknown_type(4),
                ArgKind::Float4 => "float4",
                ArgKind::Float8 | ArgKind::Float => "float8",
            };
            let parts: Vec<String> = args.iter().enumerate().map(|(i, &k)| format!("{} a{i}", type_of(k))).collect();
            // `/*out*/` tells bs_declare that nothing is known about the result.
            let (prefix, ret_ty) = match agreed_ret {
                Some(r) => ("extern ", r.ghidra_type()),
                None => ("extern /*out*/ ", "void"),
            };

            let mut targets = BTreeSet::new();
            targets.insert(imp);
            let mut reread = Vec::new();
            for &(caller, at, argc) in &o.sites {
                targets.insert(at);
                if argc < args.len() && !info.functions.contains_key(&caller) && self.asked.insert((caller, imp)) {
                    reread.push(caller);
                }
            }
            if reread.is_empty() && agreed_ret.is_none() {
                continue;
            }
            self.declared.insert(imp);
            for at in targets {
                let text = format!("{prefix}{ret_ty} fn_{at:x}({});", parts.join(","));
                declare.push(Known { addr: at, noreturn: d.noreturn.contains(&at), thumb: None, like: None, declare: Some(text) });
            }
            again.extend(reread);
        }
    }
}

struct CollectCtx<'a> {
    p: &'a Program,
    d: &'a Discovery,
    externals: &'a BTreeMap<u64, &'a str>,
    var_types: &'a BTreeMap<&'a str, &'a str>,
    ret_ty: &'a str,
    leftover: &'a dyn Fn(usize, &Expr) -> bool,
    caller: u64,
    word: u32,
    win64: bool,
}

fn collect_stmts(stmts: &[Stmt], ctx: &CollectCtx<'_>, obs: &mut BTreeMap<u64, ImportObs>) {
    for s in stmts {
        match s {
            Stmt::Call(c) => {
                for a in &c.arguments {
                    collect_expr(a, None, ctx, obs);
                }
                record_call(c, false, None, ctx, obs);
            }
            Stmt::Assign { target, value } => {
                collect_expr(target, None, ctx, obs);
                let hint = expr_type_hint(target, ctx);
                collect_expr(value, hint, ctx, obs);
            }
            // What a function returns that only hands on a result is a guess from that very call.
            Stmt::Return(Some(e)) => {
                let hint = parse_ret_spec(ctx.ret_ty, ctx.word).map(|(r, _)| (r, false));
                collect_expr(e, hint, ctx, obs);
            }
            Stmt::If { condition, then, otherwise } => {
                collect_expr(condition, None, ctx, obs);
                collect_stmts(then, ctx, obs);
                collect_stmts(otherwise, ctx, obs);
            }
            Stmt::While { condition, body } | Stmt::DoWhile { body, condition } => {
                collect_expr(condition, None, ctx, obs);
                collect_stmts(body, ctx, obs);
            }
            Stmt::Switch { value, cases } => {
                collect_expr(value, None, ctx, obs);
                for c in cases {
                    for v in &c.values {
                        collect_expr(v, None, ctx, obs);
                    }
                    collect_stmts(&c.body, ctx, obs);
                }
            }
            _ => {}
        }
    }
}

fn collect_expr(e: &Expr, ret_hint: RetHint, ctx: &CollectCtx<'_>, obs: &mut BTreeMap<u64, ImportObs>) {
    match e {
        Expr::Call(c) => {
            for a in &c.arguments {
                collect_expr(a, None, ctx, obs);
            }
            record_call(c, true, ret_hint, ctx, obs);
        }
        Expr::Cast { to, value } => {
            let hint = parse_ret_spec(to, ctx.word).or(ret_hint);
            collect_expr(value, hint, ctx, obs);
        }
        Expr::Unary { value, .. } | Expr::Deref(value) | Expr::AddressOf(value) => {
            collect_expr(value, None, ctx, obs);
        }
        Expr::Binary { left, right, .. } => {
            collect_expr(left, None, ctx, obs);
            collect_expr(right, None, ctx, obs);
        }
        Expr::Index { base, index } => {
            collect_expr(base, None, ctx, obs);
            collect_expr(index, None, ctx, obs);
        }
        Expr::Field { base, .. } | Expr::Part { base, .. } => {
            collect_expr(base, None, ctx, obs);
        }
        Expr::Choose { condition, then, otherwise } => {
            collect_expr(condition, None, ctx, obs);
            collect_expr(then, ret_hint, ctx, obs);
            collect_expr(otherwise, ret_hint, ctx, obs);
        }
        Expr::After { first, value } => {
            collect_stmts(first, ctx, obs);
            collect_expr(value, ret_hint, ctx, obs);
        }
        _ => {}
    }
}

fn record_call(c: &Call, value_used: bool, ret_hint: RetHint, ctx: &CollectCtx<'_>, obs: &mut BTreeMap<u64, ImportObs>) {
    let Target::Function(n) = &c.target else { return };
    let Some(at) = function_address(n) else { return };
    let callee = resolve_thunk(&ctx.d.thunks, at);
    if !ctx.externals.contains_key(&callee) {
        return;
    }
    let entry = obs.entry(callee).or_default();
    entry.sites.push((ctx.caller, at, c.arguments.len()));
    if c.arguments.iter().any(|a| has_percent_string(a, ctx.p)) {
        entry.has_format = true;
    }
    if value_used {
        match ret_hint {
            Some((r, strong)) => {
                let seen = entry.results.entry(r).or_default();
                seen.0.insert(ctx.caller);
                seen.1 |= strong;
            }
            None => entry.ret_uncertain = true,
        }
    }

    // Separate loaded arguments from leftover caller parameters, respecting separate int/float pools.
    let mut kinds: Vec<(bool, Option<ArgKind>)> = Vec::with_capacity(c.arguments.len());
    for (i, a) in c.arguments.iter().enumerate() {
        kinds.push(((ctx.leftover)(i, a), expr_arg_kind(a, ctx)));
    }
    let mut last_loaded_int: Option<usize> = None;
    let mut last_loaded_flt: Option<usize> = None;
    let mut last_loaded_any: Option<usize> = None;
    for (i, &(is_left, k)) in kinds.iter().enumerate() {
        if !is_left {
            last_loaded_any = Some(i);
            match k {
                Some(k) if k.is_float() => last_loaded_flt = Some(i),
                Some(_) => last_loaded_int = Some(i),
                None => {}
            }
        }
    }
    if last_loaded_any.is_none() {
        return; // Purely leftover arguments: no evidence loaded by this caller.
    }
    let mut loaded = Vec::new();
    for (i, &(is_left, k)) in kinds.iter().enumerate() {
        let keep = if !is_left {
            true
        } else if ctx.win64 {
            last_loaded_any.is_some_and(|m| i < m)
        } else {
            match k {
                Some(k) if k.is_float() => last_loaded_flt.is_some_and(|m| i < m),
                Some(_) => last_loaded_int.is_some_and(|m| i < m),
                None => false,
            }
        };
        if keep {
            match k {
                Some(kind) if is_left && !kind.is_float() => loaded.push(ArgKind::AnyInt),
                Some(kind) => loaded.push(kind),
                None => {
                    entry.arg_uncertain = true;
                    return;
                }
            }
        }
    }
    if !loaded.is_empty() {
        entry.passed.push(Passed { loaded, all: kinds.iter().filter_map(|k| k.1).collect() });
    }
}

/// Arguments in floating-point and in integer registers; each kind has its own registers, except on 64-bit Windows.
fn pools(list: &[ArgKind]) -> (Vec<ArgKind>, Vec<ArgKind>) {
    list.iter().partition(|k| k.is_float())
}

/// The arguments that no call in the file contradicts. Every call passes at least what its caller
/// loaded, and at most what is in the registers; the longest list has to fit all of them.
fn consensus_args(o: &ImportObs, max_args: usize, word: u32, positional: bool) -> Option<Vec<ArgKind>> {
    if o.has_format || o.arg_uncertain {
        return None;
    }
    let mut args = o.passed.iter().map(|s| &s.loaded).max_by_key(|l| l.len())?.clone();
    if args.len() > max_args {
        return None;
    }
    for s in &o.passed {
        if positional {
            if s.all.len() < args.len() {
                return None;
            }
            for (a, b) in args.iter_mut().zip(&s.loaded) {
                *a = a.meet(*b)?;
            }
            continue;
        }
        let ((floats, ints), (all_floats, all_ints)) = (pools(&s.loaded), pools(&s.all));
        let (want_floats, want_ints) = pools(&args);
        let fits = |own: &[ArgKind], want: &[ArgKind], all: &[ArgKind]| own.len() <= want.len() && want.len() <= all.len();
        if !fits(&floats, &want_floats, &all_floats) || !fits(&ints, &want_ints, &all_ints) {
            return None;
        }
        for (a, b) in args.iter_mut().filter(|a| a.is_float()).zip(&floats) {
            *a = a.meet(*b)?;
        }
        for (a, b) in args.iter_mut().filter(|a| !a.is_float()).zip(&ints) {
            *a = a.meet(*b)?;
        }
    }
    // Only constants: float or double, nobody knows.
    if args.contains(&ArgKind::Float) {
        return None;
    }
    // On 32-bit targets a 64-bit integer occupies two registers (with even alignment on ARM), so two
    // or more integer arguments at an unprototyped call cannot distinguish 64-bit from 32-bit pairs.
    if word < 8 && pools(&args).1.len() >= 2 {
        return None;
    }
    Some(args)
}

/// The type of a result that all callers use the same way. One caller is enough if it shows a
/// floating-point number, or uses a whole register as something. Otherwise it may just have cut
/// off what it did not need, as `(int)strlen(s)` does, and a second one has to agree.
fn consensus_ret(o: &ImportObs, word: u32) -> Option<RetSpec> {
    if o.ret_uncertain || o.results.len() != 1 {
        return None;
    }
    let (r, (callers, strong)) = o.results.first_key_value()?;
    (r.float || *strong && r.bytes >= word || callers.len() >= 2).then_some(*r)
}

fn has_percent_string(e: &Expr, p: &Program) -> bool {
    match e {
        Expr::Text(s) => s.contains('%'),
        Expr::Cast { value, .. } | Expr::AddressOf(value) => has_percent_string(value, p),
        Expr::Var(n) | Expr::Global(n) => {
            ram_address(n).is_some_and(|a| {
                p.string_at(a, 1).is_some_and(|s| s.contains('%'))
                    || p.wide_string_at(a, 1).is_some_and(|s| s.contains('%'))
            })
        }
        Expr::Int(s) => {
            s.parse::<u64>().ok().is_some_and(|a| {
                p.string_at(a, 1).is_some_and(|t| t.contains('%'))
                    || p.wide_string_at(a, 1).is_some_and(|t| t.contains('%'))
            })
        }
        _ => false,
    }
}

fn expr_type_hint(e: &Expr, ctx: &CollectCtx<'_>) -> RetHint {
    match e {
        Expr::Var(n) => ctx.var_types.get(n.as_str()).and_then(|t| parse_ret_spec(t, ctx.word)),
        Expr::Cast { to, .. } => parse_ret_spec(to, ctx.word),
        _ => None,
    }
}

fn parse_ret_spec(ty: &str, word: u32) -> RetHint {
    let t = ty.trim();
    if t.is_empty() || t == "void" || t == "unknown" || t.contains('[') {
        return None;
    }
    if t == "float" {
        return Some((RetSpec { float: true, bytes: 4 }, true));
    }
    if t == "double" {
        return Some((RetSpec { float: true, bytes: 8 }, true));
    }
    if t.ends_with('*') {
        return Some((RetSpec { float: false, bytes: word }, true));
    }
    let bytes = match t {
        "int8_t" | "uint8_t" | "char" | "bool" | "undefined1" => 1,
        "int16_t" | "uint16_t" | "undefined2" => 2,
        "int32_t" | "uint32_t" | "undefined4" => 4,
        "int64_t" | "uint64_t" | "undefined8" => 8,
        _ => return None,
    };
    Some((RetSpec { float: false, bytes }, !t.starts_with("undefined")))
}

fn type_to_arg_kind(ty: &str) -> Option<ArgKind> {
    let t = ty.trim();
    if t.is_empty() || t == "void" || t == "unknown" || t.contains('[') || t.contains("16") {
        return None;
    }
    if t == "float" {
        return Some(ArgKind::Float4);
    }
    if t == "double" {
        return Some(ArgKind::Float8);
    }
    if t == "int32_t" {
        return Some(ArgKind::Int4);
    }
    if t.ends_with('*')
        || matches!(
            t,
            "int8_t" | "uint8_t" | "int16_t" | "uint16_t" | "uint32_t" | "int64_t" | "uint64_t"
                | "char" | "bool" | "undefined1" | "undefined2" | "undefined4" | "undefined8"
        )
    {
        return Some(ArgKind::Int);
    }
    None
}

fn expr_arg_kind(e: &Expr, ctx: &CollectCtx<'_>) -> Option<ArgKind> {
    match e {
        Expr::Real(_) => Some(ArgKind::Float),
        Expr::Int(_) => Some(ArgKind::AnyInt),
        Expr::Text(_) | Expr::Bool(_) | Expr::AddressOf(_) | Expr::Function(_) => Some(ArgKind::Int),
        Expr::Var(n) | Expr::Global(n) => ctx.var_types.get(n.as_str()).map_or_else(|| global_kind(n), |t| type_to_arg_kind(t)),
        Expr::Cast { to, .. } => type_to_arg_kind(to),
        Expr::Unary { op, value } => {
            if *op == "-" { expr_arg_kind(value, ctx) } else { Some(ArgKind::Int) }
        }
        Expr::Binary { op, left, right } => {
            if matches!(*op, "+" | "-" | "*" | "/") {
                let lk = expr_arg_kind(left, ctx);
                let rk = expr_arg_kind(right, ctx);
                match (lk, rk) {
                    (Some(l), Some(r)) if l.is_float() && r.is_float() => return l.meet(r),
                    (Some(k), _) | (_, Some(k)) if k.is_float() => return Some(k),
                    (Some(l), Some(r)) => return l.meet(r),
                    _ => {}
                }
            }
            Some(ArgKind::Int)
        }
        Expr::Deref(inner) => {
            if let Expr::Cast { to, .. } = &**inner {
                if let Some(pointee) = to.trim().strip_suffix('*') {
                    return type_to_arg_kind(pointee);
                }
            }
            match &**inner {
                Expr::Var(n) | Expr::Global(n) => match ctx.var_types.get(n.as_str()) {
                    Some(t) => t.trim().strip_suffix('*').and_then(type_to_arg_kind),
                    None => n.strip_prefix('p').and_then(global_kind),
                },
                _ => None,
            }
        }
        Expr::Call(c) => {
            if let Target::Function(n) = &c.target {
                if let Some(a) = function_address(n) {
                    let t = resolve_thunk(&ctx.d.thunks, a);
                    if let Some(f) = ctx.d.done.get(&t).and_then(|f| f.lifted.as_ref()) {
                        return type_to_arg_kind(&f.returns);
                    }
                }
            }
            None
        }
        _ => None,
    }
}

/// The decompiler names a global after its type: `uRam00012340`, `pcRam00012340`, `fRam00012340`.
fn global_kind(name: &str) -> Option<ArgKind> {
    ram_address(name)?;
    match name.as_bytes()[0] {
        b'i' | b'u' | b'x' | b'p' | b'c' | b'b' => Some(ArgKind::Int),
        b'f' => Some(ArgKind::Float),
        _ => None,
    }
}

/// True when the program carries C++ ABI markers (vtable/typeinfo/runtime symbols or C++ stdlib).
fn is_cpp(p: &Program) -> bool {
    let mark = |n: &str| {
        let n = n.strip_prefix('_').filter(|_| p.format == "Mach-O").unwrap_or(n);
        n.starts_with("_ZTV") || n.starts_with("_ZTI") || (n.starts_with("__cxa_") && n != "__cxa_finalize")
    };
    p.libraries.iter().any(|l| l.contains("libstdc++") || l.contains("libc++"))
        || p.imports.iter().any(|i| mark(&i.name))
        || p.exports.iter().any(|e| mark(&e.name))
        || p.seeds.values().any(|s| s.name.as_deref().is_some_and(mark))
        || p.objects.values().any(|(n, _)| mark(n))
}

/// Whether the program is C++ that passes the object in the first argument register. This looks at all
/// symbols, so ask once for a file and not for each function.
pub(crate) fn has_virtual_calls(p: &Program) -> bool {
    let windows = p.format == "PE" || p.format == "COFF";
    p.bits >= 32 && p.format != "NE" && !(windows && p.bits == 32) && is_cpp(p)
}

/// Recover the implicit `this` argument in C++ virtual calls `(**(code **)(*param_1 + off))()`
/// when `param_1` is untouched since entry and no prior call has clobbered the first argument register.
pub(crate) fn recover_vcall_this(parameters: &[Variable], body: &mut [Stmt]) {
    let Some(p0) = parameters.first() else { return };
    if matches!(p0.ty.trim(), "float" | "double" | "long double") {
        return;
    }
    let mut changed = BTreeSet::new();
    assigned(body, &mut changed);
    if changed.contains(p0.name.as_str()) {
        return;
    }
    let mut defs: BTreeMap<String, Expr> = BTreeMap::new();
    let mut seen_call = false;
    patch_vcall_stmts(body, &p0.name, &mut defs, &mut seen_call);
}

fn patch_vcall_stmts(stmts: &mut [Stmt], p0: &str, defs: &mut BTreeMap<String, Expr>, seen_call: &mut bool) {
    for s in stmts {
        if *seen_call {
            return;
        }
        match s {
            Stmt::Call(c) => {
                for a in &mut c.arguments {
                    patch_vcall_expr(a, p0, defs, seen_call);
                }
                if !*seen_call {
                    try_add_this(c, p0, defs);
                }
                *seen_call = true;
            }
            Stmt::Assign { target, value } => {
                patch_vcall_expr(value, p0, defs, seen_call);
                if !*seen_call {
                    if let Expr::Var(n) = target {
                        defs.insert(n.clone(), value.clone());
                    }
                }
            }
            Stmt::Return(Some(e)) => patch_vcall_expr(e, p0, defs, seen_call),
            Stmt::If { condition, then, otherwise } => {
                patch_vcall_expr(condition, p0, defs, seen_call);
                if *seen_call {
                    return;
                }
                let mut s1 = false;
                let mut d1 = defs.clone();
                patch_vcall_stmts(then, p0, &mut d1, &mut s1);
                let mut s2 = false;
                let mut d2 = defs.clone();
                patch_vcall_stmts(otherwise, p0, &mut d2, &mut s2);
                *seen_call = s1 || s2;
            }
            Stmt::While { condition, .. } | Stmt::DoWhile { condition, .. } => {
                patch_vcall_expr(condition, p0, defs, seen_call);
                *seen_call = true;
            }
            Stmt::Switch { value, cases } => {
                patch_vcall_expr(value, p0, defs, seen_call);
                if *seen_call {
                    return;
                }
                let mut any = false;
                for c in cases {
                    let mut sc = false;
                    let mut dc = defs.clone();
                    patch_vcall_stmts(&mut c.body, p0, &mut dc, &mut sc);
                    any |= sc;
                }
                *seen_call = any;
            }
            _ => {}
        }
    }
}

fn patch_vcall_expr(e: &mut Expr, p0: &str, defs: &BTreeMap<String, Expr>, seen_call: &mut bool) {
    if *seen_call {
        return;
    }
    match e {
        Expr::Call(c) => {
            for a in &mut c.arguments {
                patch_vcall_expr(a, p0, defs, seen_call);
            }
            if !*seen_call {
                try_add_this(c, p0, defs);
            }
            *seen_call = true;
        }
        Expr::Cast { value, .. } | Expr::Unary { value, .. } | Expr::Deref(value) | Expr::AddressOf(value) => {
            patch_vcall_expr(value, p0, defs, seen_call);
        }
        Expr::Binary { left, right, .. } => {
            patch_vcall_expr(left, p0, defs, seen_call);
            patch_vcall_expr(right, p0, defs, seen_call);
        }
        Expr::Index { base, index } => {
            patch_vcall_expr(base, p0, defs, seen_call);
            patch_vcall_expr(index, p0, defs, seen_call);
        }
        Expr::Field { base, .. } | Expr::Part { base, .. } => patch_vcall_expr(base, p0, defs, seen_call),
        Expr::Choose { condition, then, otherwise } => {
            patch_vcall_expr(condition, p0, defs, seen_call);
            if *seen_call {
                return;
            }
            let (mut s1, mut s2) = (false, false);
            patch_vcall_expr(then, p0, defs, &mut s1);
            patch_vcall_expr(otherwise, p0, defs, &mut s2);
            *seen_call = s1 || s2;
        }
        Expr::After { first, value } => {
            let mut d = defs.clone();
            patch_vcall_stmts(first, p0, &mut d, seen_call);
            patch_vcall_expr(value, p0, &d, seen_call);
        }
        _ => {}
    }
}

fn try_add_this(c: &mut Call, p0: &str, defs: &BTreeMap<String, Expr>) {
    if !c.arguments.is_empty() {
        return;
    }
    let Target::Pointer(target) = &c.target else { return };
    if is_vtable_slot(target, p0, defs, 0) {
        c.arguments.push(Expr::Var(p0.to_string()));
    }
}

fn peel_casts<'a>(mut e: &'a Expr, defs: &'a BTreeMap<String, Expr>, depth: usize) -> &'a Expr {
    let mut d = depth;
    loop {
        match e {
            Expr::Cast { value, .. } => e = value,
            Expr::Var(n) if d < 4 => match defs.get(n) {
                Some(rhs) => {
                    e = rhs;
                    d += 1;
                }
                None => return e,
            },
            _ => return e,
        }
    }
}

/// True when `e` loads a function pointer from `*(vptr + const_offset)` where `vptr = *p0` (offset 0).
fn is_vtable_slot(e: &Expr, p0: &str, defs: &BTreeMap<String, Expr>, depth: usize) -> bool {
    let e = peel_casts(e, defs, depth);
    let Expr::Deref(slot_addr) = e else { return false };
    let slot_addr = peel_casts(slot_addr, defs, depth + 1);
    let vptr = match slot_addr {
        Expr::Binary { op: "+", left, right } if matches!(right.as_ref(), Expr::Int(_)) => left.as_ref(),
        Expr::Binary { op: "+", left, right } if matches!(left.as_ref(), Expr::Int(_)) => right.as_ref(),
        other => other,
    };
    let vptr = peel_casts(vptr, defs, depth + 1);
    let Expr::Deref(obj) = vptr else { return false };
    matches!(peel_casts(obj, defs, depth + 1), Expr::Var(n) if n == p0)
}

/// First reachable zero-argument call to an unknown import (`Some(Some(name))`) or function pointer
/// (`Some(None)`) on a straight-line path from entry before any call or branch.
pub(crate) fn unknown_call_target(body: &[Stmt], known_imports: &BTreeSet<&str>) -> Option<Option<String>> {
    let mut seen_call = false;
    find_unknown_stmts(body, known_imports, &mut seen_call)
}

fn find_unknown_stmts(stmts: &[Stmt], known_imports: &BTreeSet<&str>, seen_call: &mut bool) -> Option<Option<String>> {
    for s in stmts {
        if *seen_call {
            return None;
        }
        match s {
            Stmt::Call(c) => {
                for a in &c.arguments {
                    if let Some(hit) = find_unknown_expr(a, known_imports, seen_call) {
                        return Some(hit);
                    }
                }
                if !*seen_call {
                    *seen_call = true;
                    if let Some(hit) = check_unknown_call(c, known_imports) {
                        return Some(hit);
                    }
                }
                return None;
            }
            Stmt::Assign { target, value } => {
                if let Some(hit) = find_unknown_expr(target, known_imports, seen_call) {
                    return Some(hit);
                }
                if let Some(hit) = find_unknown_expr(value, known_imports, seen_call) {
                    return Some(hit);
                }
            }
            Stmt::Return(Some(e)) => {
                if let Some(hit) = find_unknown_expr(e, known_imports, seen_call) {
                    return Some(hit);
                }
            }
            Stmt::If { condition, .. } | Stmt::While { condition, .. } | Stmt::DoWhile { condition, .. } => {
                if let Some(hit) = find_unknown_expr(condition, known_imports, seen_call) {
                    return Some(hit);
                }
                *seen_call = true;
                return None;
            }
            Stmt::Switch { value, .. } => {
                if let Some(hit) = find_unknown_expr(value, known_imports, seen_call) {
                    return Some(hit);
                }
                *seen_call = true;
                return None;
            }
            _ => {}
        }
    }
    None
}

fn find_unknown_expr(e: &Expr, known_imports: &BTreeSet<&str>, seen_call: &mut bool) -> Option<Option<String>> {
    if *seen_call {
        return None;
    }
    match e {
        Expr::Call(c) => {
            for a in &c.arguments {
                if let Some(hit) = find_unknown_expr(a, known_imports, seen_call) {
                    return Some(hit);
                }
            }
            if !*seen_call {
                *seen_call = true;
                if let Some(hit) = check_unknown_call(c, known_imports) {
                    return Some(hit);
                }
            }
            None
        }
        Expr::Cast { value, .. } | Expr::Unary { value, .. } | Expr::Deref(value) | Expr::AddressOf(value) => {
            find_unknown_expr(value, known_imports, seen_call)
        }
        Expr::Binary { left, right, .. } => find_unknown_expr(left, known_imports, seen_call)
            .or_else(|| find_unknown_expr(right, known_imports, seen_call)),
        Expr::Index { base, index } => find_unknown_expr(base, known_imports, seen_call)
            .or_else(|| find_unknown_expr(index, known_imports, seen_call)),
        Expr::Field { base, .. } | Expr::Part { base, .. } => find_unknown_expr(base, known_imports, seen_call),
        Expr::Choose { condition, .. } => {
            if let Some(hit) = find_unknown_expr(condition, known_imports, seen_call) {
                return Some(hit);
            }
            *seen_call = true;
            None
        }
        Expr::After { first, value } => find_unknown_stmts(first, known_imports, seen_call)
            .or_else(|| find_unknown_expr(value, known_imports, seen_call)),
        _ => None,
    }
}

fn check_unknown_call(c: &Call, known_imports: &BTreeSet<&str>) -> Option<Option<String>> {
    if !c.arguments.is_empty() {
        return None;
    }
    match &c.target {
        Target::Import(name) if !known_imports.contains(name.as_str()) => Some(Some(name.clone())),
        Target::Pointer(_) => Some(None),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clift;

    fn dummy_program(cpp: bool) -> Program {
        Program {
            format: "ELF".into(),
            arch: "x86_64".into(),
            bits: 64,
            libraries: if cpp { vec!["libstdc++.so.6".into()] } else { Vec::new() },
            ..Default::default()
        }
    }

    fn calls(list: &[(&[ArgKind], &[ArgKind])]) -> ImportObs {
        let passed = list.iter().map(|(loaded, rest)| Passed { loaded: loaded.to_vec(), all: [*loaded, *rest].concat() }).collect();
        ImportObs { passed, ..Default::default() }
    }

    #[test]
    fn arguments_of_an_import_need_all_callers() {
        use ArgKind::*;
        let agreed = |list: &[(&[ArgKind], &[ArgKind])]| consensus_args(&calls(list), 6, 8, false);
        assert_eq!(agreed(&[(&[Int, Int], &[])]), Some(vec![Int, Int]));
        // The first caller loaded one argument and had its own parameters in the next registers.
        assert_eq!(agreed(&[(&[Int], &[Int, Int]), (&[Int, Int, Int], &[])]), Some(vec![Int, Int, Int]));
        // One argument here and three there: nobody knows which is right.
        assert_eq!(agreed(&[(&[Int], &[]), (&[Int, Int, Int], &[])]), None);
        assert_eq!(agreed(&[(&[Int], &[]), (&[Float8], &[])]), None);
        // An int32_t stays one, until somebody passes more.
        assert_eq!(agreed(&[(&[Int4, AnyInt], &[]), (&[Int4, Int], &[])]), Some(vec![Int4, Int]));
        assert_eq!(agreed(&[(&[Int4], &[]), (&[Int], &[])]), Some(vec![Int]));
        // 1.0 may be a float or a double, until another caller shows it.
        assert_eq!(agreed(&[(&[Float], &[])]), None);
        assert_eq!(agreed(&[(&[Float, Int], &[]), (&[Float4, Int], &[])]), Some(vec![Float4, Int]));
        assert_eq!(agreed(&[(&[Float4], &[]), (&[Float8], &[])]), None);
        // On 64-bit Windows the position counts, whatever its kind.
        assert_eq!(consensus_args(&calls(&[(&[Int, Float8], &[]), (&[Float8, Int], &[])]), 4, 8, true), None);
        // On 32-bit processors, two registers may be one 64-bit number.
        assert_eq!(consensus_args(&calls(&[(&[Int, Int], &[])]), 6, 4, false), None);
        assert_eq!(consensus_args(&calls(&[(&[Float8, Int], &[])]), 6, 4, false), Some(vec![Float8, Int]));
    }

    #[test]
    fn a_narrow_result_needs_two_callers() {
        let seen = |list: &[(bool, u32, u64, bool)]| {
            let mut o = ImportObs::default();
            for &(float, bytes, caller, strong) in list {
                let s = o.results.entry(RetSpec { float, bytes }).or_default();
                s.0.insert(caller);
                s.1 |= strong;
            }
            consensus_ret(&o, 8).map(RetSpec::ghidra_type)
        };
        assert_eq!(seen(&[(false, 8, 1, true)]), Some("xunknown8"));
        assert_eq!(seen(&[(true, 4, 1, true)]), Some("float4"));
        // (int)strlen(s) looks like this.
        assert_eq!(seen(&[(false, 4, 1, true)]), None);
        assert_eq!(seen(&[(false, 4, 1, true), (false, 4, 2, false)]), Some("xunknown4"));
        // A caller that only hands the result on.
        assert_eq!(seen(&[(false, 8, 1, false)]), None);
        assert_eq!(seen(&[(false, 8, 1, true), (false, 4, 2, true)]), None);
    }

    #[test]
    fn vcall_this_recovery_only_in_cpp() {
        let code = "int4 fn_1000(int8 *param_1)\n{\n  int4 iVar1;\n  iVar1 = (**(code **)(*param_1 + 24))();\n  return iVar1 + 1;\n}\n";
        let mut l = clift::lift(code).unwrap();
        recover_vcall_this(&l.parameters, &mut l.body);
        assert_eq!(crate::emit::c::simple(&l.body[0]), "iVar1 = (**(code **)(*param_1 + 24))(param_1)");

        // Plain C has no virtual calls.
        assert!(has_virtual_calls(&dummy_program(true)) && !has_virtual_calls(&dummy_program(false)));

        // Hidden return pointer (sret in param_1, object in param_2): untouched.
        let sret_code = "void fn_1010(int8 *param_1, int8 *param_2)\n{\n  (**(code **)(*param_2 + 24))();\n  return;\n}\n";
        let mut sret = clift::lift(sret_code).unwrap();
        recover_vcall_this(&sret.parameters, &mut sret.body);
        assert_eq!(crate::emit::c::simple(&sret.body[0]), "(**(code **)(*param_2 + 24))()");

        // Prior call clobbers argument registers: untouched.
        let after_code = "void fn_1020(int8 *param_1)\n{\n  helper();\n  (**(code **)(*param_1 + 8))();\n  return;\n}\n";
        let mut after = clift::lift(after_code).unwrap();
        recover_vcall_this(&after.parameters, &mut after.body);
        assert_eq!(crate::emit::c::simple(&after.body[1]), "(**(code **)(*param_1 + 8))()");
    }
}
