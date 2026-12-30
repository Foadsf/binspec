//! Finds code that wastes time or loses precision, in the recovered algorithms alone.
//!
//! Every rule describes a pattern that is slow or inexact for a reason that can be stated. None of
//! them proves that it matters: how often the code runs is only known to a profiler, and which
//! precision is needed only to the author. So the rules rather miss something than cry wolf.

use crate::clift::UNSIGNED;
use crate::emit::c::{expr as text, simple};
use crate::ir::*;
use crate::libc;
use crate::lower::{build_field_map, is_array, Kind, Types};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

/// Identifier, name, what it costs, and what to do about it.
pub struct Rule {
    pub id: &'static str,
    pub name: &'static str,
    pub concern: &'static str,
    pub severity: &'static str,
    pub advice: &'static str,
}

const fn rule(id: &'static str, name: &'static str, concern: &'static str, severity: &'static str, advice: &'static str) -> Rule {
    Rule { id, name, concern, severity, advice }
}

const T: &str = "time";
const P: &str = "precision";

pub const RULES: &[Rule] = &[
    rule("BSTIME001", "RepeatedLength", T, "warning", "measure the length once before the loop, or keep it up to date in it"),
    rule("BSTIME002", "RepeatedCalculation", T, "warning", "calculate it once before the loop"),
    rule("BSTIME003", "RepeatedAppend", T, "warning", "remember where the text ends and copy to that place"),
    rule("BSTIME004", "AllocationPerRound", T, "note", "keep one block and use it again"),
    rule("BSTIME005", "TinyTransfers", T, "warning", "collect the data in a buffer and transfer it in large pieces"),
    rule("BSTIME006", "FlushPerRound", T, "note", "flush once after the loop, unless every piece has to be safe by itself"),
    rule("BSTIME007", "RepeatedDivision", T, "note", "for floating point, multiply by the reciprocal if the last bit does not matter; for integers, use a power of two or a precomputed multiplier"),
    rule("BSNUM001", "RoundingAccumulates", P, "warning", "add up in double, or with Kahan's compensation"),
    rule("BSNUM002", "InexactStep", P, "warning", "count the steps in an integer and multiply: start + i * step"),
    rule("BSNUM003", "FractionLost", P, "warning", "convert to floating point before dividing, if the fraction matters"),
    rule("BSNUM004", "DivisionBeforeMultiplication", P, "warning", "multiply first, in a type that is wide enough"),
    rule("BSNUM005", "FloatEquality", P, "note", "compare the distance with a tolerance that fits the size of the numbers"),
    rule("BSNUM006", "Cancellation", P, "note", "use the function that is made for it, see the message"),
    rule("BSNUM007", "NarrowedInBetween", P, "note", "keep the value in between in double"),
    rule("BSNUM008", "WideIntegerToFloat", P, "note", "convert to double, which is exact up to 2^53"),
    rule("BSNUM009", "FusedMultiplyAdd", P, "note", "where results have to be the same on all computers, compile with -ffp-contract=off"),
];

pub fn by_id(id: &str) -> &'static Rule {
    RULES.iter().find(|r| r.id == id).expect("a known rule")
}

#[derive(Serialize, Debug, Clone)]
pub struct Finding {
    pub rule: &'static str,
    pub name: &'static str,
    /// "time" or "precision"
    pub concern: &'static str,
    /// "warning", or "note" for what is often intended
    pub severity: &'static str,
    pub function: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub demangled: Option<String>,
    #[serde(serialize_with = "hex")]
    pub function_address: u64,
    /// First instruction of the statement, or of the function if that is not known.
    #[serde(serialize_with = "hex")]
    pub address: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub statement: String,
    /// How many loops of its function it is in.
    pub loop_depth: usize,
    pub message: String,
    pub advice: &'static str,
    /// Parts of the measured cost, in percent; only with a profile.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub statement_total: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function_total: Option<f64>,
    /// The function was not recovered completely, so this can be wrong.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub uncertain: bool,
    /// Position of the statement, see [`statement`].
    #[serde(skip)]
    pub position: u32,
}

fn hex<S: serde::Serializer>(v: &u64, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&format!("{v:#x}"))
}

/// Library name without the marks of versions, checked variants and symbol tables.
fn plain(name: &str) -> &str {
    let n = libc::bare(name);
    if n.starts_with("_Z") {
        return n;
    }
    let n = n.trim_start_matches('_');
    n.strip_suffix("_chk").unwrap_or(n)
}

fn uncast(mut e: &Expr) -> &Expr {
    while let Expr::Cast { value, .. } = e {
        e = value;
    }
    e
}

fn int_value(e: &Expr) -> Option<i128> {
    match uncast(e) {
        Expr::Int(n) => n.parse().ok(),
        Expr::Unary { op: "-", value } => int_value(value).map(|v| -v),
        _ => None,
    }
}

fn real_value(e: &Expr) -> Option<f64> {
    match uncast(e) {
        Expr::Real(r) => r.parse().ok(),
        _ => None,
    }
}

/// The parts of a sum, and whether they are added or subtracted.
fn summands<'a>(e: &'a Expr, plus: bool, out: &mut Vec<(&'a Expr, bool)>) {
    match uncast(e) {
        Expr::Binary { op: op @ ("+" | "-"), left, right } => {
            summands(left, plus, out);
            summands(right, plus == (*op == "+"), out);
        }
        e => out.push((e, plus)),
    }
}

/// Quarters, halves and whole numbers add up without rounding for a long time; tenths do not.
fn exact(v: f64) -> bool {
    !v.is_finite() || (v * 1_048_576.0).fract() == 0.0
}

/// A loop and what changes in it.
struct Loop<'a> {
    changed: BTreeSet<&'a str>,
    /// Contains another loop.
    outer: bool,
    freed: BTreeSet<&'a str>,
    /// Pointers that something gets which can write there, other than to append.
    filled: BTreeSet<&'a str>,
    /// Pointers to where a zero is written.
    cleared: BTreeSet<&'a str>,
    /// Variables that are used in other ways than as an array or to read from.
    mentioned: BTreeSet<&'a str>,
}

/// Whether a block ends by leaving the loop around it.
fn leaves(body: &[Stmt], switch: bool) -> bool {
    match body.last() {
        Some(Stmt::Return(_) | Stmt::Goto(_)) => true,
        Some(Stmt::Break) => !switch,
        _ => false,
    }
}

/// The statements of a loop that can run in every round.
fn repeated<'a>(body: &'a [Stmt], out: &mut Vec<&'a Stmt>) {
    for s in body {
        out.push(s);
        for b in lists(s) {
            if matches!(s, Stmt::While { .. } | Stmt::DoWhile { .. }) || !leaves(b, matches!(s, Stmt::Switch { .. })) {
                repeated(b, out);
            }
        }
    }
}

/// The variable that an address is calculated from.
fn pointer(e: &Expr) -> Option<&str> {
    match uncast(e) {
        Expr::Var(n) | Expr::Global(n) => Some(n),
        Expr::AddressOf(v) => match uncast(v) {
            Expr::Index { base, .. } | Expr::Field { base, .. } | Expr::Part { base, .. } | Expr::Deref(base) => pointer(base),
            v => pointer(v),
        },
        Expr::Binary { op: "+" | "-", left, right } => pointer(left).or_else(|| pointer(right)),
        _ => None,
    }
}

/// How many of its first arguments a library function may write to; all for unknown ones.
fn written(name: Option<&str>) -> usize {
    match name {
        Some(
            "strlen" | "wcslen" | "lstrlenA" | "lstrlenW" | "strcmp" | "strncmp" | "strcasecmp" | "strncasecmp" | "stricmp" | "strcoll" | "wcscmp" | "memcmp" | "bcmp" | "strchr"
            | "strrchr" | "strstr" | "strspn" | "strcspn" | "strpbrk" | "memchr" | "wcschr" | "strdup" | "strndup" | "printf" | "fprintf" | "puts" | "fputs" | "fwrite" | "write"
            | "send" | "putchar" | "fputc" | "putc" | "atoi" | "atol" | "atof" | "strtol" | "strtoul" | "strtod" | "toupper" | "tolower" | "free" | "strcat" | "strncat" | "wcscat"
            | "lstrcatA" | "lstrcatW",
        ) => 0,
        Some("strcpy" | "strncpy" | "wcscpy" | "memcpy" | "memmove" | "memset" | "sprintf" | "snprintf" | "vsnprintf" | "fgets") => 1,
        _ => usize::MAX,
    }
}

/// All assignments below, those inside of expressions included.
fn assignments<'a>(body: &'a [Stmt], on: &mut dyn FnMut(&'a Expr, &'a Expr)) {
    fn in_expr<'a>(e: &'a Expr, on: &mut dyn FnMut(&'a Expr, &'a Expr)) {
        if let Expr::After { first, .. } = e {
            assignments(first, on);
        }
        children(e).into_iter().for_each(|c| in_expr(c, on));
    }
    for s in body {
        if let Stmt::Assign { target, value } = s {
            on(target, value);
        }
        expressions(s).into_iter().for_each(|e| in_expr(e, on));
        lists(s).into_iter().for_each(|b| assignments(b, on));
    }
}

/// The expressions of a statement, without those of the statements inside of it.
fn expressions(s: &Stmt) -> Vec<&Expr> {
    match s {
        Stmt::Assign { target, value } => vec![target, value],
        Stmt::Call(c) => call_parts(c),
        Stmt::If { condition, .. } | Stmt::While { condition, .. } | Stmt::DoWhile { condition, .. } => vec![condition],
        Stmt::Switch { value, .. } => vec![value],
        Stmt::Return(Some(e)) => vec![e],
        _ => Vec::new(),
    }
}

fn call_parts(c: &Call) -> Vec<&Expr> {
    let pointer = match &c.target {
        Target::Pointer(p) => Some(&**p),
        _ => None,
    };
    pointer.into_iter().chain(&c.arguments).collect()
}

/// The expressions directly inside of one, without those in its statements.
fn children(e: &Expr) -> Vec<&Expr> {
    match e {
        Expr::Unary { value, .. } | Expr::Cast { value, .. } | Expr::After { value, .. } => vec![value],
        Expr::Deref(v) | Expr::AddressOf(v) => vec![v],
        Expr::Field { base, .. } | Expr::Part { base, .. } => vec![base],
        Expr::Binary { left, right, .. } => vec![left, right],
        Expr::Index { base, index } => vec![base, index],
        Expr::Choose { condition, then, otherwise } => vec![condition, then, otherwise],
        Expr::Call(c) => call_parts(c),
        _ => Vec::new(),
    }
}

struct Checker<'a> {
    f: &'a Function,
    types: Types<'a>,
    /// Library functions by the name they have here, also those recognised without a name.
    known: &'a BTreeMap<&'a str, &'a str>,
    /// Values of variables that get exactly one in the whole function, apart from literals: a
    /// division on ARM gives zero when dividing by zero, which becomes a second assignment.
    single: BTreeMap<&'a str, &'a Expr>,
    /// Variables whose address is used, so that a call can change them.
    shared: BTreeSet<&'a str>,
    loops: Vec<Loop<'a>>,
    /// In a block that ends by leaving the innermost loop, so that it runs only once.
    leaving: bool,
    position: u32,
    current: Option<&'a Stmt>,
    found: Vec<Finding>,
}

impl<'a> Checker<'a> {
    fn library(&self, c: &'a Call) -> Option<&'a str> {
        match &c.target {
            Target::Import(n) => Some(plain(n)),
            Target::Function(n) => Some(self.known.get(n.as_str()).copied().unwrap_or_else(|| plain(n))),
            _ => None,
        }
    }

    fn report(&mut self, id: &str, message: String) {
        let r = by_id(id);
        if self.found.iter().any(|f| f.rule == r.id && f.position == self.position) {
            return;
        }
        self.found.push(Finding {
            rule: r.id,
            name: r.name,
            concern: r.concern,
            severity: r.severity,
            function: self.f.name.clone(),
            demangled: self.f.demangled.clone(),
            function_address: self.f.address,
            address: self.f.address,
            source: None,
            statement: self.current.map(simple).unwrap_or_default(),
            loop_depth: self.loops.len(),
            message,
            advice: r.advice,
            statement_total: None,
            function_total: None,
            uncertain: self.f.recovery != "complete",
            position: self.position,
        });
    }

    /// Bits of a floating-point value; nothing for all others. Literals have none of their own.
    fn float(&self, e: &Expr) -> Option<u64> {
        match e {
            Expr::Real(_) => None,
            Expr::Unary { op: "-", value } => self.float(value),
            Expr::Binary { op: "+" | "-" | "*" | "/", left, right } => match (self.float(left), self.float(right)) {
                (Some(l), Some(r)) => Some(l.max(r)),
                (l, r) => l.or(r),
            },
            Expr::Call(c) => match &c.target {
                Target::Primitive(n) if matches!(n.as_str(), "ABS" | "SQRT" | "CEIL" | "FLOOR" | "ROUND" | "TRUNC") => c.arguments.first().and_then(|a| self.float(a)),
                _ => self.float_type(&self.types.of(e)),
            },
            _ => self.float_type(&self.types.of(e)),
        }
    }

    fn float_type(&self, ty: &str) -> Option<u64> {
        (self.types.kind(ty) == Kind::Real).then(|| self.types.size(ty)).flatten().map(|n| n * 8)
    }

    fn integer(&self, e: &Expr) -> bool {
        let ty = self.types.of(e);
        ty != "unknown" && matches!(self.types.kind(&ty), Kind::Signed | Kind::Unsigned)
    }

    /// The calculation behind a variable that has only one value.
    fn origin(&self, e: &'a Expr) -> &'a Expr {
        let mut e = uncast(e);
        for _ in 0..4 {
            match e {
                Expr::Var(n) if self.single.contains_key(n.as_str()) => e = uncast(self.single[n.as_str()]),
                _ => break,
            }
        }
        e
    }

    /// Has the same value in every round of the innermost loop, for certain.
    fn fixed(&self, e: &Expr) -> bool {
        let Some(l) = self.loops.last() else { return false };
        match e {
            Expr::Var(n) => {
                let array = self.types.vars.get(n).is_some_and(|t| is_array(t));
                array || !l.changed.contains(n.as_str()) && !self.shared.contains(n.as_str())
            }
            Expr::Int(_) | Expr::Real(_) | Expr::Text(_) | Expr::Bool(_) | Expr::Function(_) => true,
            Expr::AddressOf(v) => matches!(**v, Expr::Var(_) | Expr::Global(_)),
            Expr::Unary { value, .. } | Expr::Cast { value, .. } => self.fixed(value),
            Expr::Binary { left, right, .. } => self.fixed(left) && self.fixed(right),
            // Memory can change without being named.
            _ => false,
        }
    }

    fn list(&mut self, body: &'a [Stmt]) {
        for s in body {
            self.current = Some(s);
            let before = self.leaving;
            self.leaving |= matches!(s, Stmt::Return(_));
            let inner = match s {
                Stmt::While { condition, body } | Stmt::DoWhile { body, condition } => Some(self.enter(condition, body)),
                _ => None,
            };
            let looping = inner.is_some();
            self.leaving &= !looping;
            self.loops.extend(inner);
            if let Stmt::Assign { target, value } = s {
                self.assign(target, value);
            }
            if let Stmt::Call(c) = s {
                self.call(c);
            }
            for e in expressions(s) {
                self.expr(e, false);
            }
            self.position += 1;
            let around = self.leaving && !looping;
            for b in lists(s) {
                self.leaving = around || !looping && leaves(b, matches!(s, Stmt::Switch { .. }));
                self.list(b);
            }
            if looping {
                self.loops.pop();
            }
            self.leaving = before;
        }
    }

    fn enter(&self, condition: &'a Expr, body: &'a [Stmt]) -> Loop<'a> {
        let mut l = Loop { changed: BTreeSet::new(), outer: false, freed: BTreeSet::new(), filled: BTreeSet::new(), cleared: BTreeSet::new(), mentioned: BTreeSet::new() };
        let mut on = |t: &'a Expr, v: &'a Expr| {
            if let (Expr::Deref(p) | Expr::Index { base: p, .. }, Some(0)) = (t, int_value(v)) {
                l.cleared.extend(pointer(p));
            }
            // out = strcat(out, part) leaves `out` where it is.
            if let Expr::Call(c) = uncast(v) {
                let same = matches!(self.library(c), Some("strcat" | "strncat" | "wcscat" | "lstrcatA" | "lstrcatW" | "strcpy" | "strncpy" | "wcscpy" | "memcpy" | "memmove" | "memset"));
                if same && c.arguments.first().map(uncast) == Some(uncast(t)) {
                    return;
                }
            }
            if let Expr::Var(n) | Expr::Global(n) = t {
                l.changed.insert(n.as_str());
            } else if let Expr::Part { base, .. } | Expr::Field { base, arrow: false, .. } = t {
                if let Expr::Var(n) | Expr::Global(n) = &**base {
                    l.changed.insert(n.as_str());
                }
            }
        };
        assignments(body, &mut on);
        if let Expr::After { first, .. } = condition {
            assignments(first, &mut on);
        }
        l.outer = contains_loop(body);
        let mut seen = |c: &'a Call| {
            l.filled.extend(c.arguments.iter().take(written(self.library(c))).filter_map(pointer));
        };
        calls(body, &mut seen);
        in_expression(condition, &mut seen);
        self.mentions(condition, &mut l.mentioned);
        let mut every = Vec::new();
        repeated(body, &mut every);
        let mut freed = |c: &'a Call| {
            let which = match self.library(c) {
                Some("free" | "cfree" | "_ZdlPv" | "_ZdlPvm" | "_ZdaPv" | "_ZdaPvm") => 0,
                Some("HeapFree") => 2,
                _ => return,
            };
            if let Some(Expr::Var(n)) = c.arguments.get(which).map(uncast) {
                l.freed.insert(n.as_str());
            }
        };
        for s in &every {
            if let Stmt::Call(c) = s {
                freed(c);
            }
            expressions(s).into_iter().for_each(|e| in_expression(e, &mut freed));
        }
        self.mentions_in(body, &mut l.mentioned);
        l
    }

    fn mentions_in(&self, body: &'a [Stmt], out: &mut BTreeSet<&'a str>) {
        for s in body {
            match s {
                Stmt::Call(c) => self.mentions_of(c, out),
                s => expressions(s).into_iter().for_each(|e| self.mentions(e, out)),
            }
            lists(s).into_iter().for_each(|b| self.mentions_in(b, out));
        }
    }

    fn mentions_of(&self, c: &'a Call, out: &mut BTreeSet<&'a str>) {
        let written = written(self.library(c));
        for (i, a) in c.arguments.iter().enumerate() {
            if i < written || !matches!(uncast(a), Expr::Var(_)) {
                self.mentions(a, out);
            }
        }
    }

    fn mentions(&self, e: &'a Expr, out: &mut BTreeSet<&'a str>) {
        match e {
            Expr::Var(n) => _ = out.insert(n),
            Expr::Index { base, index } if matches!(**base, Expr::Var(_)) => self.mentions(index, out),
            Expr::Call(c) => self.mentions_of(c, out),
            _ => {
                if let Expr::After { first, .. } = e {
                    self.mentions_in(first, out);
                }
                children(e).into_iter().for_each(|c| self.mentions(c, out));
            }
        }
    }

    fn assign(&mut self, target: &'a Expr, value: &'a Expr) {
        let Some(l) = self.loops.last().filter(|_| !self.leaving) else { return };
        if let (Expr::Var(n), Expr::Call(c)) = (target, uncast(value)) {
            let allocates = matches!(self.library(c), Some("malloc" | "calloc" | "HeapAlloc" | "_Znwm" | "_Znam"));
            // Another size every time is harder to avoid.
            let steady = c.arguments.iter().all(|a| self.fixed(a));
            if allocates && steady && l.freed.contains(n.as_str()) {
                let what = self.library(c).unwrap_or("").replace("_Znwm", "new").replace("_Znam", "new[]");
                self.report("BSTIME004", format!("{what} gets a block that is given back in the same round"));
            }
        }
        // Without type information, a number in a vector register is a part of the register.
        let place = match target {
            Expr::Part { base, .. } => &**base,
            t => t,
        };
        if !matches!(place, Expr::Var(_) | Expr::Global(_)) {
            return;
        }
        let name = text(target);
        // sum = (float)((double)sum + x), or several at once: sum = sum + x + y + z
        let mut terms = Vec::new();
        summands(value, true, &mut terms);
        let own = |e: &Expr| uncast(e) == target;
        if terms.len() < 2 || terms.iter().filter(|t| own(t.0)).count() != 1 || terms.iter().any(|t| own(t.0) && !t.1) {
            return;
        }
        let Some(added) = terms.iter().map(|t| t.0).filter(|t| !own(t)).max_by_key(|t| real_value(t).is_none()) else { return };
        let untyped = |t: String| t == "unknown" || t.starts_with("undefined");
        let Some(bits) = self.float(target).or_else(|| self.float(added).filter(|_| untyped(self.types.of(target)))) else { return };
        match (real_value(added), bits) {
            (Some(v), _) if exact(v) => {}
            (Some(v), _) => {
                self.report("BSNUM002", format!("{name} grows by {} every round, which has no exact binary form; the error grows with it", v.abs()));
            }
            (None, 32) if int_value(added).is_none() => {
                self.report("BSNUM001", format!("{name} adds up in 32 bits, about 7 digits; small numbers get lost once the sum is large"));
            }
            _ => {}
        }
    }

    fn call(&mut self, c: &'a Call) {
        self.logarithm(c);
        let (Some(name), Some(l)) = (self.library(c), self.loops.last().filter(|_| !self.leaving)) else { return };
        let root = c.arguments.first().and_then(pointer);
        // An array can also be filled through another pointer to it.
        let array = |n: &str| self.types.vars.get(n).is_some_and(|t| is_array(t));
        let refilled = root.is_some_and(|n| l.filled.contains(n) || array(n) && l.mentioned.contains(n));
        let restarted = refilled || root.is_some_and(|n| l.cleared.contains(n));
        let first = c.arguments.first();
        let fixed = !c.arguments.is_empty() && c.arguments.iter().all(|a| self.fixed(a));
        let length = |i: usize| c.arguments.get(i).and_then(int_value).filter(|n| (1..=16).contains(n));
        let bytes = |n: i128| if n == 1 { "1 byte".to_string() } else { format!("{n} bytes") };
        match name {
            "strlen" | "wcslen" | "lstrlenA" | "lstrlenW" if fixed && !refilled => {
                self.report("BSTIME001", format!("{name} reads the same text from its start in every round"));
            }
            "sqrt" | "sqrtf" | "cbrt" | "sin" | "sinf" | "cos" | "cosf" | "tan" | "tanf" | "asin" | "acos" | "atan" | "atan2" | "exp" | "expf" | "exp2"
            | "log" | "logf" | "log2" | "log10" | "pow" | "powf" | "hypot"
                if fixed =>
            {
                self.report("BSTIME002", format!("{name} is called with the same arguments in every round"));
            }
            "strcat" | "wcscat" | "strncat" | "lstrcatA" | "lstrcatW" if first.is_some_and(|a| self.fixed(a)) && !restarted => {
                self.report("BSTIME003", format!("{name} searches for the end of a text that gets longer with every round"));
            }
            "read" | "write" | "recv" | "send" | "ReadFile" | "WriteFile" => {
                if let Some(n) = length(2) {
                    self.report("BSTIME005", format!("{name} asks the system to transfer only {} at a time", bytes(n)));
                }
            }
            "fflush" | "fsync" | "fdatasync" | "msync" | "FlushFileBuffers" => {
                self.report("BSTIME006", format!("{name} waits for the data to be passed on in every round"));
            }
            _ => {}
        }
    }

    /// `address`: the value is used to find a place in memory.
    fn expr(&mut self, e: &'a Expr, address: bool) {
        match e {
            Expr::Call(c) => self.call(c),
            Expr::After { first, .. } => {
                for s in first {
                    match s {
                        Stmt::Assign { target, value } => self.assign(target, value),
                        Stmt::Call(c) => self.call(c),
                        _ => {}
                    }
                    for inner in expressions(s) {
                        self.expr(inner, false);
                    }
                }
            }
            Expr::Cast { to, value } => self.cast(to, value),
            Expr::Binary { op, left, right } => self.binary(op, left, right, address),
            _ => {}
        }
        let address = match e {
            Expr::Deref(_) | Expr::Index { .. } | Expr::AddressOf(_) => true,
            Expr::Cast { to, .. } => address || self.types.kind(to) == Kind::Pointer,
            Expr::Call(_) => false,
            Expr::Binary { .. } => address || self.types.kind(&self.types.of(e)) == Kind::Pointer,
            _ => address,
        };
        for c in children(e) {
            self.expr(c, address);
        }
    }

    fn cast(&mut self, to: &str, value: &'a Expr) {
        if self.float_type(to).is_none() {
            return;
        }
        let from = self.origin(value);
        if let Expr::Binary { op: "/", left, right } = from {
            if self.integer(from) && int_value(right).is_none_or(|v| v.abs() > 1) && self.integer(left) {
                self.report("BSNUM003", "an integer division drops the fraction before the result becomes a floating-point number".into());
                // Whole days or pages are often what is wanted.
                if let (Some(f), Some(_)) = (self.found.last_mut().filter(|f| f.rule == "BSNUM003" && f.position == self.position), int_value(right)) {
                    f.severity = "note";
                }
            }
        }
    }

    /// `(float)ticks - start`: in a sum the lost digits are as large as the result can be. In a
    /// ratio they do not matter.
    fn widened(&mut self, e: &'a Expr) {
        let e = match e {
            Expr::Var(n) => self.single.get(n.as_str()).copied().unwrap_or(e),
            e => e,
        };
        let Expr::Cast { to, value } = e else { return };
        let ty = self.types.of(uncast(value));
        if self.float_type(to) == Some(32) && matches!(ty.as_str(), "int64_t" | "uint64_t") && int_value(value).is_none() {
            self.report("BSNUM008", "a 64-bit integer becomes a 32-bit floating-point number, which is exact up to 16777216 only, and is then added or subtracted".into());
        }
    }

    fn binary(&mut self, op: &'static str, left: &'a Expr, right: &'a Expr, address: bool) {
        match op {
            "/" | "%" => {
                let steady = matches!(uncast(right), Expr::Var(_)) && self.fixed(right) && !self.fixed(left);
                let innermost = self.loops.last().is_some_and(|l| !l.outer);
                // The decompiler writes the x87 remainder as a division by hand.
                let real = self.float(right);
                if steady && innermost && !self.leaving && real != Some(80) && (real.is_some() || self.integer(right)) {
                    self.report("BSTIME007", format!("divides by {} in every round, which stays the same; a division takes several times as long as a multiplication", simple(&Stmt::Return(Some(right.clone()))).trim_start_matches("return ")));
                }
            }
            "*" if !address => {
                for (a, b) in [(left, right), (right, left)] {
                    let units = int_value(b).is_some_and(|v| matches!(v, 60 | 100 | 180 | 360 | 1000 | 3600 | 10_000 | 1_000_000 | 1_000_000_000));
                    if let (true, Expr::Binary { op: "/", left: n, right: d }) = (units, self.origin(a)) {
                        if self.integer(n) && int_value(d).is_none_or(|d| int_value(b).is_some_and(|b| d != 0 && b % d != 0)) {
                            self.report("BSNUM004", "an integer is divided first and multiplied afterwards, so the remainder is lost and the error multiplied".into());
                        }
                    }
                }
            }
            "==" | "!=" => {
                let literal = real_value(left).or(real_value(right));
                let floats = self.float(left).is_some() || self.float(right).is_some();
                let zero = int_value(left).or(int_value(right)).is_some();
                // `x == (double)(long)x` asks whether it is a whole number, `x != x` whether it is one at all.
                let whole = [left, right].into_iter().any(|e| matches!(e, Expr::Cast { value, .. } if self.integer(value)));
                if floats && !whole && !zero && uncast(left) != uncast(right) && literal.is_none_or(|v| !exact(v)) {
                    self.report("BSNUM005", format!("compares two calculated numbers with {op}; rounding can make equal results differ"));
                }
            }
            "+" | "-" => {
                self.cancellation(op, left, right);
                // `x + x` is how large unsigned integers are converted.
                if left != right {
                    self.widened(left);
                    self.widened(right);
                }
                self.narrowed(left);
                self.narrowed(right);
            }
            _ => {}
        }
        if matches!(op, "*" | "/") {
            self.narrowed(left);
            self.narrowed(right);
        }
    }

    fn cancellation(&mut self, op: &str, left: &'a Expr, right: &'a Expr) {
        let one = |e: &Expr, v: f64| real_value(e) == Some(v) || int_value(e) == Some(v as i128) && v.fract() == 0.0;
        let function = |c: &Self, e: &'a Expr| match c.origin(e) {
            Expr::Call(call) => c.library(call).map(|n| n.trim_end_matches('f')),
            _ => None,
        };
        let minus_one = op == "-" && one(right, 1.0) || op == "+" && one(right, -1.0);
        if minus_one && function(self, left) == Some("exp") {
            self.report("BSNUM006", "exp(x) - 1 loses nearly all digits when x is close to zero; expm1(x) does not".into());
        } else if op == "-" && one(left, 1.0) && function(self, right) == Some("cos") {
            self.report("BSNUM006", "1 - cos(x) loses nearly all digits when x is close to zero; 2 * sin(x / 2)^2 does not".into());
        } else if op == "-" && function(self, left) == Some("sqrt") && function(self, right) == Some("sqrt") {
            self.report("BSNUM006", "sqrt(a) - sqrt(b) loses digits when a and b are close; (a - b) / (sqrt(a) + sqrt(b)) does not".into());
        }
    }

    /// `(double)(float)(a * b) + c`, also with a variable in between.
    fn narrowed(&mut self, e: &'a Expr) {
        let Expr::Cast { to, value } = e else { return };
        if self.float_type(to).is_none_or(|b| b < 64) || self.float(value) != Some(32) {
            return;
        }
        let from = match &**value {
            Expr::Var(n) => self.single.get(n.as_str()).copied(),
            e => Some(e),
        };
        if let Some(Expr::Cast { to, value }) = from {
            if self.float_type(to) == Some(32) && self.float(value) == Some(64) && matches!(self.origin(value), Expr::Binary { .. } | Expr::Call(_)) {
                self.report("BSNUM007", "a double becomes a float and then a double again, which drops 29 of its 53 bits".into());
            }
        }
    }

    /// The logarithm of `1 + x`; the sum is inside of the call.
    fn logarithm(&mut self, c: &'a Call) {
        let one = |e: &Expr| real_value(e) == Some(1.0);
        if let (Some("log" | "logf"), Some(a)) = (self.library(c), c.arguments.first()) {
            if matches!(self.origin(a), Expr::Binary { op: "+", left, right } if one(left) || one(right)) {
                self.report("BSNUM006", "log(1 + x) loses nearly all digits when x is close to zero; log1p(x) does not".into());
            }
        }
    }
}

/// The lists of statements directly inside of a statement.
fn lists(s: &Stmt) -> Vec<&[Stmt]> {
    match s {
        Stmt::If { then, otherwise, .. } => vec![then, otherwise],
        Stmt::While { body, .. } | Stmt::DoWhile { body, .. } => vec![body],
        Stmt::Switch { cases, .. } => cases.iter().map(|c| c.body.as_slice()).collect(),
        _ => Vec::new(),
    }
}

fn contains_loop(body: &[Stmt]) -> bool {
    body.iter().any(|s| matches!(s, Stmt::While { .. } | Stmt::DoWhile { .. }) || lists(s).into_iter().any(contains_loop))
}

fn in_expression<'a>(e: &'a Expr, on: &mut dyn FnMut(&'a Call)) {
    match e {
        Expr::Call(c) => on(c),
        Expr::After { first, .. } => calls(first, on),
        _ => {}
    }
    children(e).into_iter().for_each(|c| in_expression(c, on));
}

fn calls<'a>(body: &'a [Stmt], on: &mut dyn FnMut(&'a Call)) {
    for s in body {
        if let Stmt::Call(c) = s {
            on(c);
        }
        expressions(s).into_iter().for_each(|e| in_expression(e, on));
        lists(s).into_iter().for_each(|b| calls(b, on));
    }
}

/// How many loops every statement is in, by its position.
pub fn loop_depths(body: &[Stmt]) -> Vec<usize> {
    fn list(body: &[Stmt], depth: usize, out: &mut Vec<usize>) {
        for s in body {
            let inner = depth + usize::from(matches!(s, Stmt::While { .. } | Stmt::DoWhile { .. }));
            out.push(inner);
            lists(s).into_iter().for_each(|b| list(b, inner, out));
        }
    }
    let mut out = Vec::new();
    list(body, 0, &mut out);
    out
}

/// Where `code` multiplies and adds in one instruction, for processors on which compilers do so without being asked.
pub fn fused(arch: &str, big: bool, code: &[u8]) -> Vec<usize> {
    let word = |i: usize| {
        let b: [u8; 4] = code.get(i..i + 4)?.try_into().ok()?;
        Some(if big && arch == "powerpc64" { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) })
    };
    let (mut found, mut i) = (Vec::new(), 0);
    while i < code.len() {
        // RISC-V has instructions of two bytes, which end in anything but 11.
        if arch.starts_with("riscv") && code[i] & 3 != 3 {
            i += 2;
            continue;
        }
        let Some(w) = word(i) else { break };
        let is_one = match arch {
            // Three operands; vectors; one element of a vector.
            "aarch64" => w >> 24 == 0x1f || w & 0xbf20_fc00 == 0x0e20_cc00 || w & 0xbf80_b400 == 0x0f80_1000 || w & 0xff80_b400 == 0x5f80_1000,
            "riscv32" | "riscv64" => matches!(w & 0x7f, 0x43 | 0x47 | 0x4b | 0x4f),
            // The second one: registers for vectors.
            "powerpc64" => matches!(w >> 26, 59 | 63) && w >> 1 & 31 >= 28 || w >> 26 == 60 && w >> 3 & 7 == 1,
            _ => return found,
        };
        if is_one {
            found.push(i);
        }
        i += 4;
    }
    found
}

/// Everything the rules find, by address.
pub fn find(m: &Model) -> Vec<Finding> {
    let sizes: BTreeMap<String, u64> = m.types.iter().map(|t| (t.name.clone(), t.size)).collect();
    let fields = build_field_map(&m.types);
    let mut returns: BTreeMap<String, String> = m.imports.iter().filter_map(|i| Some((i.name.clone(), i.returns.clone()?))).collect();
    returns.extend(m.functions.iter().map(|f| (f.name.clone(), f.returns.clone())));
    let known: BTreeMap<&str, &str> =
        m.functions.iter().filter_map(|f| Some((f.name.as_str(), f.recognized.as_deref()?.strip_prefix("libc:")?))).collect();
    let mut out = Vec::new();
    for f in m.functions.iter().filter(|f| !f.body.is_empty()) {
        let vars = f.globals.iter().chain(&f.locals).chain(&f.parameters).map(|v| (v.name.clone(), if v.ty == UNSIGNED { "uint32_t".into() } else { v.ty.clone() }));
        let types = Types { vars: vars.collect(), pointer: u64::from(m.bits / 8), sizes: &sizes, returns: &returns, fields: Some(&fields) };
        let mut values: BTreeMap<&str, Vec<&Expr>> = BTreeMap::new();
        assignments(&f.body, &mut |t, v| {
            if let Expr::Var(n) = t {
                values.entry(n).or_default().push(v);
            }
        });
        let mut shared = BTreeSet::new();
        fn addressed<'a>(e: &'a Expr, out: &mut BTreeSet<&'a str>) {
            if let Expr::AddressOf(v) = e {
                if let Expr::Var(n) = uncast(v) {
                    out.insert(n);
                }
            }
            children(e).into_iter().for_each(|c| addressed(c, out));
        }
        fn all<'a>(body: &'a [Stmt], out: &mut BTreeSet<&'a str>) {
            for s in body {
                expressions(s).into_iter().for_each(|e| addressed(e, out));
                lists(s).into_iter().for_each(|b| all(b, out));
            }
        }
        all(&f.body, &mut shared);
        let parameters: BTreeSet<&str> = f.parameters.iter().map(|p| p.name.as_str()).collect();
        let single = values.into_iter().filter_map(|(n, v)| {
            let mut calculated = v.into_iter().filter(|e| int_value(e).is_none() && real_value(e).is_none());
            let one = calculated.next().filter(|_| calculated.next().is_none() && !parameters.contains(n) && !shared.contains(n))?;
            Some((n, one))
        });
        let single = single.collect();
        let mut c = Checker { f, types, known: &known, single, shared, loops: Vec::new(), leaving: false, position: 0, current: None, found: Vec::new() };
        c.list(&f.body);
        let map = m.code_map.binary_search_by_key(&f.address, |c| c.function).ok().map(|i| &m.code_map[i]);
        for mut found in c.found {
            let first = map.and_then(|map| map.statements.iter().filter(|s| s.1 == found.position).map(|s| s.0).min());
            found.address = first.unwrap_or(f.address);
            out.push(found);
        }
    }
    // Nearly every function that calculates has one, so this is said once.
    let users: Vec<(&Function, &CodeMap)> = m.functions.iter().filter_map(|f| {
        let i = m.code_map.binary_search_by_key(&f.address, |c| c.function).ok()?;
        Some((f, &m.code_map[i])).filter(|(_, c)| !c.fused.is_empty())
    }).collect();
    if let Some((f, c)) = users.iter().max_by_key(|(f, c)| (c.fused.len(), std::cmp::Reverse(f.address))) {
        let r = by_id("BSNUM009");
        let at = c.fused[0];
        let position = c.statements.iter().rfind(|s| s.0 <= at).map_or(0, |s| s.1);
        out.push(Finding {
            rule: r.id,
            name: r.name,
            concern: r.concern,
            severity: r.severity,
            function: f.name.clone(),
            demangled: f.demangled.clone(),
            function_address: f.address,
            address: at,
            source: None,
            statement: statement(&f.body, position).map(simple).unwrap_or_default(),
            loop_depth: 0,
            message: format!(
                "{} instructions in {} functions, most of them in this one, multiply and add with a single rounding; the same source rounds twice on an ordinary x86-64, so the last digits can differ",
                users.iter().map(|u| u.1.fused.len()).sum::<usize>(),
                users.len()
            ),
            advice: r.advice,
            statement_total: None,
            function_total: None,
            uncertain: false,
            position,
        });
    }
    // Code that several functions share is one place; it belongs to the closest one before it.
    let mut closest: BTreeMap<(u64, &str), u64> = BTreeMap::new();
    for f in out.iter().filter(|f| f.address != f.function_address) {
        let c = closest.entry((f.address, f.rule)).or_insert(f.function_address);
        *c = std::cmp::max_by_key(*c, f.function_address, |a| (*a <= f.address, *a));
    }
    out.retain(|f| closest.get(&(f.address, f.rule)).is_none_or(|c| *c == f.function_address));
    out.sort_by(|a, b| (a.address, a.rule, a.position).cmp(&(b.address, b.rule, b.position)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The rules that apply to the body of a function in the decompiler's own notation.
    fn rules(head: &str, body: &str) -> Vec<&'static str> {
        let l = crate::clift::lift(&format!("{head}\n{{\n{body}\n}}\n")).unwrap();
        assert_eq!(l.raw, 0);
        let mut m = crate::analyze::empty_model();
        m.bits = 64;
        for n in ["exp", "log", "cos", "sqrt"] {
            m.imports.push(Import { library: None, name: n.into(), kind: "function", demangled: None, returns: Some("double".into()), parameters: Vec::new(), arity: None });
        }
        let f = serde_json::json!({"name": "f", "address": "0x1000", "size": 1, "instructions": 1, "cyclomatic_complexity": 1, "found_by": "symbol", "recovery": "complete", "returns": l.returns});
        let mut f: Function = serde_json::from_value(f).unwrap();
        (f.parameters, f.locals, f.body) = (l.parameters, l.locals, l.body);
        m.functions.push(f);
        let mut r: Vec<&str> = find(&m).into_iter().map(|f| f.rule).collect();
        r.sort_unstable();
        r
    }

    const NONE: [&str; 0] = [];

    // The numbers are those of clang.
    #[test]
    fn fused_instructions_are_told_apart() {
        let words = |arch: &str, big: bool, w: &[u32]| {
            let code: Vec<u8> = w.iter().flat_map(|w| if big { w.to_be_bytes() } else { w.to_le_bytes() }).collect();
            fused(arch, big, &code)
        };
        // fmadd d0, d1, d2, d0; fnmsub s0, s1, s2, s0; fmla v0.2d, v1.2d, v2.2d; fmls v0.4s, v1.4s, v2.s[1]; fmla d0, d1, v2.d[1]
        assert_eq!(words("aarch64", false, &[0x1f42_0020, 0x1f22_8020, 0x4e62_cc20, 0x4fa2_5020, 0x5fc2_1820]), [0, 4, 8, 12, 16]);
        // fmul d0, d1, d2; fadd d0, d0, d1; fmul v0.2d, v1.2d, v2.2d; fadd v0.2d, v1.2d, v2.2d; fmul v0.4s, v1.4s, v2.s[1]; ret
        assert_eq!(words("aarch64", false, &[0x1e62_0820, 0x1e61_2800, 0x6e62_dc20, 0x4e62_d420, 0x4fa2_9020, 0xd65f_03c0]), [0usize; 0]);
        // c.nop; fmadd.d fa0, fa1, fa2, fa0; fmul.d fa0, fa1, fa2
        assert_eq!(fused("riscv64", false, &[1, 0, 0x43, 0xf5, 0xc5, 0x52, 0x53, 0xf5, 0xc5, 0x12]), [2]);
        // fmadd 1, 2, 3, 1; xsmaddadp 1, 2, 3; fmul 1, 2, 3; fadd 1, 1, 2; xsmuldp 1, 2, 3
        for big in [false, true] {
            assert_eq!(words("powerpc64", big, &[0xfc22_08fa, 0xf022_1908, 0xfc22_00f2, 0xfc21_102a, 0xf022_1980]), [0, 4]);
        }
        assert_eq!(words("x86_64", false, &[0x1f42_0020]), [0usize; 0]);
    }

    #[test]
    fn work_that_a_loop_repeats() {
        let head = "void f(char *s,char *t,int8 n)";
        assert_eq!(rules(head, " uint8 i;\n uint8 u;\n i = 0;\n while( true ) {\n  u = strlen(s);\n  if (u <= i) break;\n  s[i] = 'x';\n  i = i + 1;\n }"), ["BSTIME001"]);
        // The text is another one in every round.
        assert_eq!(rules(head, " uint8 u;\n do {\n  u = strlen(s);\n  s = s + u + 1;\n } while (*s != '\\0');"), NONE);
        // It gets new contents every time.
        assert_eq!(rules(head, " char *p;\n while (p = fgets(s,100,t), p != (char *)0x0) {\n  n = strlen(s);\n  use(n);\n }"), NONE);
        assert_eq!(rules(head, " do {\n  strcpy(s,\"a\");\n  strcat(s,t);\n  puts(s);\n  n = n + -1;\n } while (n != 0);"), NONE);
        assert_eq!(rules(head, " do {\n  *s = '\\0';\n  strcat(s,t);\n  puts(s);\n  n = n + -1;\n } while (n != 0);"), NONE);
        assert_eq!(rules(head, " char b [16];\n do {\n  n = strlen(b);\n  use(n);\n } while (n != 0);"), ["BSTIME001"]);
        assert_eq!(rules(head, " char *p;\n char b [16];\n do {\n  p = b;\n  *p = *t;\n  n = strlen(b);\n  use(n);\n } while (n != 0);"), NONE);
        // Once is not too often.
        assert_eq!(rules(head, " uint8 u;\n u = strlen(s);\n do {\n  u = u - 1;\n } while (u != 0);"), NONE);
        assert_eq!(rules(head, " do {\n  strcat(s,t);\n  n = n + -1;\n } while (n != 0);"), ["BSTIME003"]);
        assert_eq!(rules(head, " do {\n  s = strcat(s,t);\n  n = n + -1;\n } while (n != 0);"), ["BSTIME003"]);
        assert_eq!(rules(head, " do {\n  s = strcat(t,s);\n  n = n + -1;\n } while (n != 0);"), ["BSTIME003"]);
        assert_eq!(rules(head, " do {\n  strcat(s,t);\n  s = s + 100;\n } while (*s != '\\0');"), NONE);
        assert_eq!(rules(head, " do {\n  write(1,s,1);\n  s = s + 1;\n } while (*s != '\\0');"), ["BSTIME005"]);
        assert_eq!(rules(head, " do {\n  write(1,s,0x1000);\n  s = s + 0x1000;\n } while (*s != '\\0');"), NONE);
    }

    #[test]
    fn blocks_that_live_for_one_round() {
        let head = "void f(int8 n)";
        assert_eq!(rules(head, " void *p;\n do {\n  p = malloc(100);\n  use(p);\n  free(p);\n  n = n + -1;\n } while (n != 0);"), ["BSTIME004"]);
        assert_eq!(rules(head, " void *p;\n do {\n  p = malloc(100);\n  use(p);\n  n = n + -1;\n } while (n != 0);"), NONE);
        assert_eq!(rules(head, " void *p;\n do {\n  p = malloc(n);\n  use(p);\n  free(p);\n  n = n + -1;\n } while (n != 0);"), NONE);
        // Given back only when something went wrong.
        assert_eq!(rules(head, " void *p;\n do {\n  p = malloc(100);\n  if (n == 7) {\n   free(p);\n   return;\n  }\n  keep(p);\n  n = n + -1;\n } while (n != 0);"), NONE);
    }

    #[test]
    fn divisions_by_what_stays_the_same() {
        let head = "void f(float8 *v,int8 n,float8 d)";
        assert_eq!(rules(head, " do {\n  *v = *v / d;\n  v = v + 1;\n  n = n + -1;\n } while (n != 0);"), ["BSTIME007"]);
        assert_eq!(rules(head, " do {\n  *v = *v / d;\n  d = d * 2.0;\n  v = v + 1;\n  n = n + -1;\n } while (n != 0);"), NONE);
        assert_eq!(rules(head, " *v = *v / d;"), NONE);
        // The last round is not every round.
        let last = "uint8 f(char *s,uint8 n)";
        assert_eq!(rules(last, " uint8 h;\n h = 0;\n while( true ) {\n  if (*s == '\\0') {\n   return h % n;\n  }\n  h = h * 31 + (uint8)(uint1)*s;\n  s = s + 1;\n }"), NONE);
        assert_eq!(rules(last, " uint8 h;\n h = 0;\n do {\n  h = (h * 31 + (uint8)(uint1)*s) % n;\n  s = s + 1;\n } while (*s != '\\0');\n return h;"), ["BSTIME007"]);
    }

    #[test]
    fn sums_that_lose_digits() {
        let sum = |ty: &str| rules(&format!("{ty} f({ty} *v,int8 n)"), &format!(" {ty} s;\n s = 0.0;\n do {{\n  s = s + *v;\n  v = v + 1;\n  n = n + -1;\n }} while (n != 0);\n return s;"));
        assert_eq!(sum("float4"), ["BSNUM001"]);
        assert_eq!(sum("float8"), NONE);
        let several = " float4 s;\n s = 0.0;\n do {\n  s = s + *v + v[1] + v[2];\n  v = v + 3;\n  n = n + -3;\n } while (n != 0);\n return s;";
        assert_eq!(rules("float4 f(float4 *v,int8 n)", several), ["BSNUM001"]);
        let part = " xunknown16 s;\n do {\n  s._0_4_ = s._0_4_ + *v;\n  v = v + 1;\n  n = n + -1;\n } while (n != 0);\n return s._0_4_;";
        assert_eq!(rules("xunknown4 f(float4 *v,int8 n)", part), ["BSNUM001"]);
        assert_eq!(rules("xunknown4 f(int4 *v,int8 n)", part), NONE);
        let step = |by: &str| rules("float8 f(float8 end)", &format!(" float8 t;\n t = 0.0;\n do {{\n  use(t);\n  t = t + {by};\n }} while (t < end);\n return t;"));
        assert_eq!(step("0.1"), ["BSNUM002"]);
        assert_eq!(step("0.25"), NONE);
        assert_eq!(step("1.0"), NONE);
    }

    #[test]
    fn integers_that_lose_their_fraction() {
        assert_eq!(rules("float8 f(int4 a,int4 b)", " return (float8)(a / b);"), ["BSNUM003"]);
        assert_eq!(rules("float8 f(int4 a,int4 b)", " int4 q;\n q = a / b;\n return (float8)q;"), ["BSNUM003"]);
        assert_eq!(rules("float8 f(int4 a,int4 b)", " int4 q;\n q = 0;\n if (b != 0) {\n  q = a / b;\n }\n return (float8)q;"), ["BSNUM003"]);
        assert_eq!(rules("float8 f(int4 a,int4 b)", " return (float8)a / (float8)b;"), NONE);
        assert_eq!(rules("int4 f(int4 a,int4 b)", " return (a / b) * 100;"), ["BSNUM004"]);
        assert_eq!(rules("int4 f(int4 a,int4 b)", " return (a * 100) / b;"), NONE);
        // Rounds down to a multiple, which is what this is for.
        assert_eq!(rules("int4 f(int4 a)", " return a - (a / 100) * 100;"), NONE);
        assert_eq!(rules("float4 f(int8 a,float4 b)", " return (float4)a - b;"), ["BSNUM008"]);
        assert_eq!(rules("float4 f(uint8 a)", " float4 b;\n b = (float4)(a >> 1);\n return b + b;"), NONE);
        assert_eq!(rules("bool f(uint8 a,float4 b)", " return (float4)a < b * 0.75;"), NONE);
        assert_eq!(rules("float8 f(int8 a)", " return (float8)a;"), NONE);
    }

    #[test]
    fn comparisons_and_cancellation() {
        assert_eq!(rules("bool f(float8 a,float8 b)", " return a == b;"), ["BSNUM005"]);
        assert_eq!(rules("bool f(float8 a)", " return a == 0.1;"), ["BSNUM005"]);
        for fine in ["a == 0.0", "a != a", "a == 0.5", "a < 0.1", "a == (float8)(int8)a"] {
            assert_eq!(rules("bool f(float8 a)", &format!(" return {fine};")), NONE, "{fine}");
        }
        assert_eq!(rules("float8 f(float8 x)", " float8 y;\n y = exp(x);\n return y + -1.0;"), ["BSNUM006"]);
        assert_eq!(rules("float8 f(float8 x)", " return log(x + 1.0);"), ["BSNUM006"]);
        assert_eq!(rules("float8 f(float8 x)", " return 1.0 - cos(x);"), ["BSNUM006"]);
        assert_eq!(rules("float8 f(float8 x)", " return exp(x) - 2.0;"), NONE);
        assert_eq!(rules("float8 f(float8 x,float8 y)", " float4 z;\n z = (float4)(x * y);\n return (float8)z * x;"), ["BSNUM007"]);
        assert_eq!(rules("float8 f(float4 x,float8 y)", " return (float8)x * y;"), NONE);
    }

    #[test]
    fn every_rule_is_complete() {
        let ids: BTreeSet<&str> = RULES.iter().map(|r| r.id).collect();
        assert_eq!(ids.len(), RULES.len());
        assert!(RULES.iter().all(|r| matches!(r.severity, "warning" | "note") && r.id.starts_with(if r.concern == T { "BSTIME" } else { "BSNUM" }) && !r.advice.is_empty()));
    }
}
