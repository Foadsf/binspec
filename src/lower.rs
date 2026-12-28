//! Turns recovered C-like statements into forms modelling languages can express: expressions
//! without side effects, returns only at the end where possible, and a control-flow graph
//! for everything that jumps.

use crate::clift::{before_continue, UNSIGNED};
use crate::ir::*;
use std::collections::BTreeMap;

/// `(record_name, field_name) -> (c99_field_type, byte_offset)`
pub type FieldMap = BTreeMap<(String, String), (String, u64)>;

/// Build a lookup table of struct/union fields and byte offsets from debug `TypeDef`s.
pub fn build_field_map(types: &[TypeDef]) -> FieldMap {
    let mut map = FieldMap::new();
    for t in types {
        if matches!(t.kind, "struct" | "union") {
            for f in &t.fields {
                let norm_ty = normalize_field_type(&f.ty);
                map.entry((t.name.clone(), f.name.clone())).or_insert((norm_ty, f.offset));
            }
        }
    }
    map
}

fn normalize_field_type(ty: &str) -> String {
    let t = ty.trim();
    let t = t.strip_prefix("const ").unwrap_or(t).trim();
    match t {
        "int" | "signed int" => "int32_t".into(),
        "unsigned int" | "unsigned" => "uint32_t".into(),
        "short" | "short int" => "int16_t".into(),
        "unsigned short" => "uint16_t".into(),
        "signed char" => "int8_t".into(),
        "unsigned char" => "uint8_t".into(),
        "long long" => "int64_t".into(),
        "unsigned long long" => "uint64_t".into(),
        other => crate::clift::c99(other),
    }
}

/// What is known about the types in one function.
pub struct Types<'a> {
    pub vars: BTreeMap<String, String>,
    /// Bytes in a pointer.
    pub pointer: u64,
    pub sizes: &'a BTreeMap<String, u64>,
    /// Result types of functions and imports.
    pub returns: &'a BTreeMap<String, String>,
    /// Optional struct/union field types and offsets from debug info.
    pub fields: Option<&'a FieldMap>,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind {
    Bool,
    Real,
    Signed,
    Unsigned,
    Pointer,
}

/// The type a pointer or array leads to: `char *[4]` -> `char *`, `int32_t *` -> `int32_t`.
pub fn pointee(ty: &str) -> Option<String> {
    if let Some((base, rest)) = ty.split_once(" (*") {
        let rest = rest.trim_start_matches('*').strip_prefix(')')?;
        return Some(format!("{base}{rest}"));
    }
    if let Some(i) = ty.find('[') {
        let j = ty[i..].find(']')? + i;
        return Some(format!("{}{}", &ty[..i], &ty[j + 1..]).trim_end().to_string());
    }
    ty.strip_suffix('*').map(|t| t.trim_end().to_string())
}

pub fn is_array(ty: &str) -> bool {
    ty.contains('[') && !ty.contains("(*")
}

impl Types<'_> {
    pub fn size(&self, ty: &str) -> Option<u64> {
        if ty.contains("(*") || ty.ends_with('*') {
            return Some(self.pointer);
        }
        if let Some(i) = ty.find('[') {
            let dims: Vec<&str> = ty[i..].split(['[', ']']).filter(|s| !s.is_empty()).collect();
            if dims.is_empty() {
                return None;
            }
            let n = dims.into_iter().map(|s| s.parse::<u64>().ok()).product::<Option<u64>>()?;
            return n.checked_mul(self.size(ty[..i].trim_end())?);
        }
        if let Some(&n) = self.sizes.get(ty) {
            return Some(n);
        }
        match ty {
            "bool" | "char" | "void" | "code" | "undefined" => return Some(1),
            "float" | UNSIGNED => return Some(4),
            "double" => return Some(8),
            _ => {}
        }
        let bare = ty.strip_suffix("_t").unwrap_or(ty);
        let digits = bare.trim_start_matches(|c: char| !c.is_ascii_digit());
        let n: u64 = digits.parse().ok()?;
        match &bare[..bare.len() - digits.len()] {
            "int" | "uint" | "char" | "float" if ty.ends_with("_t") || n >= 80 => Some(n / 8),
            "int" | "uint" | "float" | "undefined" | "xunknown" | "unkbyte" | "unkuint" | "unkint" | "unkfloat" | "wchar" => Some(n),
            _ => None,
        }
    }

    pub fn kind(&self, ty: &str) -> Kind {
        match ty {
            "bool" => Kind::Bool,
            _ if ty.ends_with('*') || ty.contains(['[', '(']) => Kind::Pointer,
            _ if ty.starts_with("float") || ty.starts_with("double") || ty.starts_with("unkfloat") => Kind::Real,
            _ if ty.starts_with("int") || ty == "char" => Kind::Signed,
            _ => Kind::Unsigned,
        }
    }

    /// C computes with at least 32 bits.
    fn promoted(&self, ty: String) -> String {
        let small = !matches!(self.kind(&ty), Kind::Pointer | Kind::Real) && self.size(&ty).is_some_and(|n| n < 4);
        if small {
            "int32_t".into()
        } else {
            ty
        }
    }

    pub fn field_info(&self, base: &Expr, field: &str, arrow: bool) -> Option<(&str, u64)> {
        let fields = self.fields?;
        let base_ty = self.of(base);
        let record_ty = if arrow { pointee(&base_ty)? } else { base_ty };
        let clean = record_ty.trim().trim_start_matches("const ").trim_start_matches("struct ").trim_start_matches("union ").trim();
        fields.get(&(clean.to_string(), field.to_string())).map(|(ty, off)| (ty.as_str(), *off))
    }

    pub fn of(&self, e: &Expr) -> String {
        match e {
            Expr::Var(n) | Expr::Global(n) => self.vars.get(n).cloned().unwrap_or_else(|| "unknown".into()),
            Expr::Function(_) => "code *".into(),
            Expr::Int(_) => "int32_t".into(),
            Expr::Real(_) => "double".into(),
            Expr::Text(_) => "char *".into(),
            Expr::Bool(_) => "bool".into(),
            Expr::Unary { op: "!", .. } => "bool".into(),
            Expr::Unary { value, .. } => self.promoted(self.of(value)),
            Expr::Binary { op, left, right } => match *op {
                "==" | "!=" | "<" | "<=" | ">" | ">=" | "&&" | "||" => "bool".into(),
                "<<" | ">>" => self.promoted(self.of(left)),
                _ => {
                    let (l, r) = (self.of(left), self.of(right));
                    let rank = |t: &str| match self.kind(t) {
                        Kind::Pointer => 4,
                        Kind::Real => 3,
                        _ => 0,
                    };
                    let pointers = rank(&l) == 4 && rank(&r) == 4;
                    if pointers && *op == "-" {
                        return format!("int{}_t", self.pointer * 8);
                    }
                    if rank(&l) != rank(&r) {
                        return if rank(&l) > rank(&r) { l } else { r };
                    }
                    // Literals take the type of the other side.
                    self.promoted(match (&**left, &**right) {
                        (_, Expr::Int(_)) => l,
                        (Expr::Int(_), _) => r,
                        _ if self.size(&r) > self.size(&l) => r,
                        _ if self.size(&r) == self.size(&l) && self.kind(&r) == Kind::Unsigned => r,
                        _ => l,
                    })
                }
            },
            Expr::Call(c) => match &c.target {
                Target::Function(n) | Target::Import(n) => self.returns.get(n).cloned().unwrap_or_else(|| "unknown".into()),
                _ => "unknown".into(),
            },
            Expr::Deref(v) => pointee(&self.of(v)).unwrap_or_else(|| "unknown".into()),
            Expr::Index { base, .. } => pointee(&self.of(base)).unwrap_or_else(|| "unknown".into()),
            Expr::AddressOf(v) => match self.of(v) {
                t if is_array(&t) => pointee(&t).map_or(t, |p| format!("{p} *")),
                t if t.ends_with('*') => format!("{t}*"),
                t => format!("{t} *"),
            },
            Expr::Cast { to, .. } => to.clone(),
            Expr::Part { size, .. } => format!("undefined{size}"),
            Expr::Choose { then, .. } => self.of(then),
            Expr::After { value, .. } => self.of(value),
            Expr::Field { base, field, arrow } => self.field_info(base, field, *arrow).map_or_else(|| "unknown".into(), |(ty, _)| ty.to_string()),
            Expr::Raw(_) => "unknown".into(),
        }
    }
}

/// `x - 1U < 6` -> `(uint32_t)x - 1 < 6`: says at the variable what the suffix says at the literal.
pub fn settle_unsigned(body: &mut [Stmt], types: &Types) {
    let literal = |e: &Expr| match e {
        Expr::Cast { to, value } if to == UNSIGNED => Some((**value).clone()),
        _ => None,
    };
    let convert = |e: &Expr| {
        let ty = types.of(e);
        let size = types.size(&ty).unwrap_or(4);
        match types.kind(&ty) {
            Kind::Pointer | Kind::Real => e.clone(),
            Kind::Unsigned if size >= 4 => e.clone(),
            _ => Expr::Cast { to: format!("uint{}_t", size.max(4) * 8), value: Box::new(e.clone()) },
        }
    };
    let on_expr = &mut |e: &mut Expr| {
        if let Expr::Binary { op, left, right } = e {
            let shift = matches!(*op, "<<" | ">>");
            if let Some(v) = literal(right) {
                **right = v;
                if !shift {
                    **left = convert(left);
                }
            }
            if let Some(v) = literal(left) {
                if shift || matches!(**right, Expr::Int(_)) {
                    **left = Expr::Cast { to: "uint32_t".into(), value: Box::new(v) };
                } else {
                    **left = v;
                    **right = convert(right);
                }
            }
        } else if let Expr::Unary { op: "-" | "~", value } = e {
            if let Some(v) = literal(value) {
                **value = Expr::Cast { to: "uint32_t".into(), value: Box::new(v) };
            }
        } else if let Some(v) = literal(e) {
            *e = v;
        }
    };
    walk(body, on_expr, &mut |_| {});
}

/// Decompiler operators that are written like calls but only compute a value.
pub fn is_pure(name: &str) -> bool {
    const PREFIX: &[&str] = &["CONCAT", "SUB", "SEXT", "ZEXT", "CARRY", "SCARRY", "SBORROW", "POPCOUNT", "LZCOUNT"];
    const EXACT: &[&str] = &["NAN", "ABS", "SQRT", "CEIL", "FLOOR", "ROUND", "TRUNC", "INT2FLOAT", "FLOAT2FLOAT"];
    PREFIX.iter().any(|p| name.strip_prefix(p).is_some_and(|r| r.bytes().all(|b| b.is_ascii_digit()))) || EXACT.contains(&name)
}

fn negate(e: Expr) -> Expr {
    match e {
        Expr::Unary { op: "!", value } => *value,
        e => Expr::Unary { op: "!", value: Box::new(e) },
    }
}

/// Moves side effects out of expressions. Afterwards a call only occurs as a statement or as
/// the value of an assignment or return, possibly converted by casts.
struct Purify<'a, 't> {
    types: &'a mut Types<'t>,
    temps: Vec<Variable>,
    next_temp: usize,
}

impl Purify<'_, '_> {
    fn temp(&mut self, ty: String) -> Expr {
        loop {
            self.next_temp += 1;
            let name = format!("t{}", self.next_temp);
            if !self.types.vars.contains_key(&name) {
                self.types.vars.insert(name.clone(), ty.clone());
                self.temps.push(Variable { name: name.clone(), ty });
                return Expr::Var(name);
            }
        }
    }

    fn boxed(&mut self, e: &Expr, out: &mut Vec<Stmt>) -> Box<Expr> {
        Box::new(self.expr(e, out))
    }

    fn call(&mut self, c: &Call, out: &mut Vec<Stmt>) -> Call {
        let target = match &c.target {
            Target::Pointer(p) => Target::Pointer(self.boxed(p, out)),
            t => t.clone(),
        };
        Call { target, arguments: c.arguments.iter().map(|a| self.expr(a, out)).collect() }
    }

    /// The value of a statement may be one call, possibly under casts.
    fn value(&mut self, e: &Expr, out: &mut Vec<Stmt>) -> Expr {
        match e {
            Expr::Call(c) => Expr::Call(Box::new(self.call(c, out))),
            Expr::Cast { to, value } => Expr::Cast { to: to.clone(), value: Box::new(self.value(value, out)) },
            e => self.expr(e, out),
        }
    }

    fn expr(&mut self, e: &Expr, out: &mut Vec<Stmt>) -> Expr {
        match e {
            Expr::Call(c) => {
                let c = self.call(c, out);
                if matches!(&c.target, Target::Primitive(n) if is_pure(n)) {
                    return Expr::Call(Box::new(c));
                }
                let value = Expr::Call(Box::new(c));
                let t = self.temp(self.types.of(&value));
                out.push(Stmt::Assign { target: t.clone(), value });
                t
            }
            Expr::After { first, value } => {
                self.stmts(first, out);
                self.expr(value, out)
            }
            Expr::Binary { op: op @ ("&&" | "||"), left, right } => {
                let l = self.expr(left, out);
                let mut pre = Vec::new();
                let r = self.expr(right, &mut pre);
                if pre.is_empty() {
                    return Expr::Binary { op, left: Box::new(l), right: Box::new(r) };
                }
                let t = self.temp("bool".into());
                out.push(Stmt::Assign { target: t.clone(), value: l });
                pre.push(Stmt::Assign { target: t.clone(), value: r });
                let condition = if *op == "&&" { t.clone() } else { negate(t.clone()) };
                out.push(Stmt::If { condition, then: pre, otherwise: Vec::new() });
                t
            }
            Expr::Choose { condition, then, otherwise } => {
                let condition = self.boxed(condition, out);
                let (mut a, mut b) = (Vec::new(), Vec::new());
                let (then, otherwise) = (self.boxed(then, &mut a), self.boxed(otherwise, &mut b));
                if a.is_empty() && b.is_empty() {
                    return Expr::Choose { condition, then, otherwise };
                }
                let t = self.temp(self.types.of(&then));
                a.push(Stmt::Assign { target: t.clone(), value: *then });
                b.push(Stmt::Assign { target: t.clone(), value: *otherwise });
                out.push(Stmt::If { condition: *condition, then: a, otherwise: b });
                t
            }
            Expr::Unary { op, value } => Expr::Unary { op, value: self.boxed(value, out) },
            Expr::Binary { op, left, right } => {
                let left = self.boxed(left, out);
                Expr::Binary { op, left, right: self.boxed(right, out) }
            }
            Expr::Deref(v) => Expr::Deref(self.boxed(v, out)),
            Expr::AddressOf(v) => Expr::AddressOf(self.boxed(v, out)),
            Expr::Index { base, index } => {
                let base = self.boxed(base, out);
                Expr::Index { base, index: self.boxed(index, out) }
            }
            Expr::Field { base, field, arrow } => Expr::Field { base: self.boxed(base, out), field: field.clone(), arrow: *arrow },
            Expr::Part { base, offset, size } => Expr::Part { base: self.boxed(base, out), offset: *offset, size: *size },
            Expr::Cast { to, value } => Expr::Cast { to: to.clone(), value: self.boxed(value, out) },
            e => e.clone(),
        }
    }

    fn list(&mut self, body: &[Stmt]) -> Vec<Stmt> {
        let mut out = Vec::new();
        self.stmts(body, &mut out);
        out
    }

    fn stmts(&mut self, body: &[Stmt], out: &mut Vec<Stmt>) {
        for s in body {
            match s {
                Stmt::Assign { target, value } => {
                    let value = self.value(value, out);
                    let target = self.expr(target, out);
                    out.push(Stmt::Assign { target, value });
                }
                Stmt::Call(c) => {
                    let c = self.call(c, out);
                    out.push(Stmt::Call(c));
                }
                Stmt::Return(Some(e)) => {
                    let e = self.value(e, out);
                    out.push(Stmt::Return(Some(e)));
                }
                Stmt::If { condition, then, otherwise } => {
                    let condition = self.expr(condition, out);
                    let then = self.list(then);
                    out.push(Stmt::If { condition, then, otherwise: self.list(otherwise) });
                }
                Stmt::While { condition, body } => {
                    let mut pre = Vec::new();
                    let c = self.expr(condition, &mut pre);
                    let body = self.list(body);
                    if pre.is_empty() {
                        out.push(Stmt::While { condition: c, body });
                    } else {
                        pre.push(Stmt::If { condition: negate(c), then: vec![Stmt::Break], otherwise: Vec::new() });
                        pre.extend(body);
                        out.push(Stmt::While { condition: Expr::Bool(true), body: pre });
                    }
                }
                Stmt::DoWhile { body, condition } => {
                    let mut body = self.list(body);
                    let mut pre = Vec::new();
                    let condition = self.expr(condition, &mut pre);
                    before_continue(&mut body, &pre);
                    body.extend(pre);
                    out.push(Stmt::DoWhile { body, condition });
                }
                Stmt::Switch { value, cases } => {
                    let value = self.expr(value, out);
                    let cases =
                        cases.iter().map(|c| Case { values: c.values.clone(), body: self.list(&c.body), falls_through: c.falls_through }).collect();
                    out.push(Stmt::Switch { value, cases });
                }
                s => out.push(s.clone()),
            }
        }
    }
}

/// Side-effect free form of a function body, with the temporaries it introduces.
pub fn purify(body: &[Stmt], types: &mut Types) -> (Vec<Variable>, Vec<Stmt>) {
    let mut p = Purify { types, temps: Vec::new(), next_temp: 0 };
    let out = p.list(body);
    (p.temps, out)
}

/// `if (c) { ...; return; } rest` -> `if (c) { ...; return; } else { rest }`, for code whose
/// end is the end of the function. Nothing is duplicated.
pub fn nest_returns(body: Vec<Stmt>) -> Vec<Stmt> {
    let mut out = Vec::new();
    let mut it = body.into_iter();
    while let Some(s) = it.next() {
        match s {
            Stmt::If { condition, then, otherwise } => {
                let rest: Vec<Stmt> = it.collect();
                let (a, b) = (returns(&then), returns(&otherwise));
                let labels = rest.iter().any(|s| matches!(s, Stmt::Label(_)));
                if !labels && !rest.is_empty() && (a || b) {
                    let join = |mut x: Vec<Stmt>, done: bool, rest: &[Stmt]| {
                        if !done {
                            x.extend_from_slice(rest);
                        }
                        nest_returns(x)
                    };
                    let (then, otherwise) = (join(then, a, &rest), join(otherwise, b, &rest));
                    out.push(Stmt::If { condition, then, otherwise });
                    return out;
                }
                if rest.is_empty() {
                    out.push(Stmt::If { condition, then: nest_returns(then), otherwise: nest_returns(otherwise) });
                    return out;
                }
                out.push(Stmt::If { condition, then, otherwise });
                out.extend(nest_returns(rest));
                return out;
            }
            Stmt::Return(v) => {
                out.push(Stmt::Return(v));
                // Without labels nothing can reach what follows.
                let rest: Vec<Stmt> = it.collect();
                if rest.iter().any(|s| matches!(s, Stmt::Label(_))) {
                    out.extend(rest);
                }
                return out;
            }
            s => out.push(s),
        }
    }
    out
}

fn returns(body: &[Stmt]) -> bool {
    match body.last() {
        Some(Stmt::Return(_)) => true,
        Some(Stmt::If { then, otherwise, .. }) => returns(then) && returns(otherwise),
        _ => false,
    }
}

/// Can the body be written with nested blocks only, without any jump?
pub fn is_structured(body: &[Stmt], at_end: bool) -> bool {
    body.iter().enumerate().all(|(i, s)| {
        let end = at_end && i + 1 == body.len();
        match s {
            Stmt::Return(_) => end,
            Stmt::Break | Stmt::Continue | Stmt::Goto(_) | Stmt::Label(_) => false,
            Stmt::If { then, otherwise, .. } => is_structured(then, end) && is_structured(otherwise, end),
            Stmt::While { body, .. } | Stmt::DoWhile { body, .. } => is_structured(body, false),
            Stmt::Switch { cases, .. } => cases.iter().all(|c| !c.falls_through && is_structured(&c.body, end)),
            _ => true,
        }
    })
}

pub fn depth(body: &[Stmt]) -> usize {
    let nested = |s: &Stmt| match s {
        // A chain of `else if` stays on one level.
        Stmt::If { then, otherwise, .. } if matches!(otherwise[..], [Stmt::If { .. }]) => (1 + depth(then)).max(depth(otherwise)),
        Stmt::If { then, otherwise, .. } => 1 + depth(then).max(depth(otherwise)),
        Stmt::While { body, .. } | Stmt::DoWhile { body, .. } => 1 + depth(body),
        Stmt::Switch { cases, .. } => 1 + cases.iter().map(|c| depth(&c.body)).max().unwrap_or(0),
        _ => 0,
    };
    body.iter().map(nested).max().unwrap_or(0)
}

#[derive(Debug, Clone, PartialEq)]
pub enum Node {
    /// Statements without control flow; may end with `Return`.
    Block(Vec<Stmt>),
    /// Two-way decision; the edges are guarded by `True` and `False`.
    Decision(Expr),
    Switch(Expr),
    /// Joins paths, does nothing.
    Merge,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Guard {
    Always,
    True,
    False,
    Values(Vec<Expr>),
    /// None of the values of the sibling edges.
    Otherwise,
}

#[derive(Debug, Default)]
pub struct Graph {
    pub nodes: Vec<Node>,
    /// Outgoing edges per node.
    pub edges: Vec<Vec<(Guard, usize)>>,
    pub start: usize,
}

const END: usize = 0;

struct Builder<'a> {
    nodes: Vec<Node>,
    edges: Vec<Vec<(Guard, usize)>>,
    labels: BTreeMap<&'a str, usize>,
}

impl<'a> Builder<'a> {
    fn node(&mut self, n: Node, edges: Vec<(Guard, usize)>) -> usize {
        self.nodes.push(n);
        self.edges.push(edges);
        self.nodes.len() - 1
    }

    fn collect_labels(&mut self, body: &'a [Stmt]) {
        for s in body {
            match s {
                Stmt::Label(l) => {
                    let n = self.node(Node::Merge, Vec::new());
                    self.labels.insert(l, n);
                }
                Stmt::If { then, otherwise, .. } => {
                    self.collect_labels(then);
                    self.collect_labels(otherwise);
                }
                Stmt::While { body, .. } | Stmt::DoWhile { body, .. } => self.collect_labels(body),
                Stmt::Switch { cases, .. } => cases.iter().for_each(|c| self.collect_labels(&c.body)),
                _ => {}
            }
        }
    }

    /// Adds the nodes for `body`, which continues at `next`, and returns where it starts.
    fn seq(&mut self, body: &'a [Stmt], next: usize, on_break: usize, on_continue: usize) -> usize {
        let mut cur = next;
        for s in body.iter().rev() {
            cur = match s {
                Stmt::Break => on_break,
                Stmt::Continue => on_continue,
                Stmt::Goto(l) => self.labels.get(l.as_str()).copied().unwrap_or(END),
                Stmt::Label(l) => {
                    let n = self.labels[l.as_str()];
                    self.edges[n] = vec![(Guard::Always, cur)];
                    n
                }
                Stmt::Return(_) => self.node(Node::Block(vec![s.clone()]), Vec::new()),
                Stmt::If { condition, then, otherwise } => {
                    let a = self.seq(then, cur, on_break, on_continue);
                    let b = self.seq(otherwise, cur, on_break, on_continue);
                    self.node(Node::Decision(condition.clone()), vec![(Guard::True, a), (Guard::False, b)])
                }
                Stmt::While { condition, body } => {
                    let head = self.node(Node::Merge, Vec::new());
                    let first = self.seq(body, head, cur, head);
                    if *condition == Expr::Bool(true) {
                        self.edges[head] = vec![(Guard::Always, first)];
                    } else {
                        self.nodes[head] = Node::Decision(condition.clone());
                        self.edges[head] = vec![(Guard::True, first), (Guard::False, cur)];
                    }
                    head
                }
                Stmt::DoWhile { body, condition } => {
                    let test = self.node(Node::Decision(condition.clone()), Vec::new());
                    let first = self.seq(body, test, cur, test);
                    self.edges[test] = vec![(Guard::True, first), (Guard::False, cur)];
                    first
                }
                Stmt::Switch { value, cases } => {
                    let mut edges = Vec::new();
                    let mut following = cur;
                    let mut default = cur;
                    for c in cases.iter().rev() {
                        let after = if c.falls_through { following } else { cur };
                        let entry = self.seq(&c.body, after, cur, on_continue);
                        if c.values.is_empty() {
                            default = entry;
                        } else {
                            edges.push((Guard::Values(c.values.clone()), entry));
                        }
                        following = entry;
                    }
                    edges.reverse();
                    edges.push((Guard::Otherwise, default));
                    self.node(Node::Switch(value.clone()), edges)
                }
                s => self.node(Node::Block(vec![s.clone()]), vec![(Guard::Always, cur)]),
            };
        }
        cur
    }
}

/// The control-flow graph of a function, numbered in the order a reader meets the nodes.
/// Node paths that simply follow each other are joined into blocks.
pub fn graph(body: &[Stmt]) -> Graph {
    let mut b = Builder { nodes: vec![Node::Block(vec![Stmt::Return(None)])], edges: vec![Vec::new()], labels: BTreeMap::new() };
    b.collect_labels(body);
    let start = b.seq(body, END, END, END);
    let Builder { nodes, edges, .. } = b;

    // Skip nodes that do nothing. Cycles of such nodes, `for (;;);`, stay as they are.
    let resolve = |mut n: usize| {
        for _ in 0..nodes.len() {
            match (&nodes[n], &edges[n][..]) {
                (Node::Merge, [(Guard::Always, t)]) if *t != n => n = *t,
                _ => break,
            }
        }
        n
    };
    let start = resolve(start);
    let mut incoming = vec![0usize; nodes.len()];
    let mut order = Vec::new();
    let mut seen = vec![false; nodes.len()];
    let mut stack = vec![start];
    incoming[start] += 1;
    while let Some(n) = stack.pop() {
        if std::mem::replace(&mut seen[n], true) {
            continue;
        }
        order.push(n);
        for (_, t) in edges[n].iter().rev() {
            let t = resolve(*t);
            incoming[t] += 1;
            stack.push(t);
        }
    }

    let mut id = vec![usize::MAX; nodes.len()];
    let mut absorbed = vec![false; nodes.len()];
    let mut g = Graph::default();
    let mut tails = Vec::new();
    for &n in &order {
        if absorbed[n] {
            continue;
        }
        id[n] = g.nodes.len();
        let mut tail = n;
        let mut node = nodes[n].clone();
        while let Node::Block(list) = &mut node {
            let [(Guard::Always, t)] = edges[tail][..] else { break };
            let t = resolve(t);
            let Node::Block(more) = &nodes[t] else { break };
            if incoming[t] != 1 || id[t] != usize::MAX {
                break;
            }
            list.extend(more.iter().cloned());
            absorbed[t] = true;
            tail = t;
        }
        g.nodes.push(node);
        tails.push(tail);
    }
    g.edges = tails.iter().map(|&t| edges[t].iter().map(|(guard, x)| (guard.clone(), id[resolve(*x)])).collect()).collect();
    g.start = id[start];
    g
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::emit::c::simple;

    fn lift(code: &str) -> Vec<Stmt> {
        crate::clift::lift(&format!("void f(void)\n{{\n{code}\n}}\n")).unwrap().body
    }

    fn pure(code: &str) -> Vec<Stmt> {
        let (sizes, returns) = (BTreeMap::new(), BTreeMap::new());
        purify(&lift(code), &mut Types { vars: BTreeMap::new(), pointer: 8, sizes: &sizes, returns: &returns, fields: None }).1
    }

    #[test]
    fn sizes_and_pointees() {
        let sizes = BTreeMap::from([("node".to_string(), 24)]);
        let returns = BTreeMap::new();
        let t = Types { vars: BTreeMap::new(), pointer: 4, sizes: &sizes, returns: &returns, fields: None };
        for (ty, n) in [
            ("uint32_t", 4),
            ("undefined8", 8),
            ("char *", 4),
            ("int16_t[3]", 6),
            ("node", 24),
            ("float80", 10),
            ("undefined1 (*)[16]", 4),
            ("char16_t", 2),
        ] {
            assert_eq!(t.size(ty), Some(n), "{ty}");
        }
        assert_eq!(pointee("undefined1 (*)[16]").as_deref(), Some("undefined1[16]"));
        assert_eq!(pointee("char *[4]").as_deref(), Some("char *"));
        assert_eq!(pointee("char **").as_deref(), Some("char *"));
        assert_eq!(pointee("int32_t"), None);
    }

    #[test]
    fn unsigned_literals_make_the_operation_unsigned() {
        let (sizes, returns) = (BTreeMap::new(), BTreeMap::new());
        let vars = BTreeMap::from([("i".to_string(), "int32_t".to_string()), ("u".into(), "uint32_t".into()), ("l".into(), "int64_t".into())]);
        let t = Types { vars, pointer: 8, sizes: &sizes, returns: &returns, fields: None };
        for (code, want) in [
            ("x = i - 1U < 6;", "x = (uint32_t)i - 1 < 6"),
            ("x = u - 1U < 6;", "x = u - 1 < 6"),
            ("x = 5U < l;", "x = 5 < (uint64_t)l"),
            ("x = 1U << i;", "x = (uint32_t)1 << i"),
            ("x = i >> 3U;", "x = i >> 3"),
            ("x = 7U;", "x = 7"),
            ("x = 0x900000002U >> i;", "x = (uint64_t)0x900000002 >> i"),
            ("x = -1L << i;", "x = -((int64_t)1) << i"),
        ] {
            let mut b = lift(code);
            settle_unsigned(&mut b, &t);
            assert_eq!(simple(&b[0]), want);
        }
    }

    #[test]
    fn calls_leave_conditions_in_order() {
        let b = pure("if (a && g(1) == 2) x = 1;");
        // t2 = a; if (t2) { t1 = g(1); t2 = t1 == 2; } if (t2) ...
        assert!(matches!(&b[0], Stmt::Assign { target: Expr::Var(t), value: Expr::Var(a) } if t == "t2" && a == "a"));
        let Stmt::If { then, .. } = &b[1] else { panic!("{b:?}") };
        assert_eq!(then.iter().map(simple).collect::<Vec<_>>(), ["t1 = g(1)", "t2 = t1 == 2"]);
        assert!(matches!(&b[2], Stmt::If { condition: Expr::Var(t), .. } if t == "t2"));
    }

    #[test]
    fn loop_conditions_are_evaluated_every_time() {
        let b = pure("while (g(1) != 0) { h(); }");
        let Stmt::While { condition: Expr::Bool(true), body } = &b[0] else { panic!("{b:?}") };
        assert!(matches!(&body[1], Stmt::If { then, .. } if then[..] == [Stmt::Break]));
        let b = pure("do { if (a) continue; h(); } while (g(1) != 0);");
        let Stmt::DoWhile { body, .. } = &b[0] else { panic!("{b:?}") };
        let Stmt::If { then, .. } = &body[0] else { panic!("{b:?}") };
        assert_eq!(then.len(), 2);
    }

    #[test]
    fn early_returns_become_branches() {
        let b = nest_returns(lift("if (a) { return; } x = 1; if (b) { y = 1; } else { return; } z = 1;"));
        assert!(is_structured(&b, true));
        assert_eq!(b.len(), 1);
        assert!(!is_structured(&nest_returns(lift("while (a) { if (b) return; }")), true));
    }

    /// Runs a graph with a condition oracle and returns the statements it passes.
    fn trace(g: &Graph, mut answers: Vec<bool>) -> Vec<String> {
        let (mut n, mut out) = (g.start, Vec::new());
        answers.reverse();
        for _ in 0..100 {
            if let Node::Block(b) = &g.nodes[n] {
                out.extend(b.iter().map(simple));
            }
            let want = |a: bool| if a { Guard::True } else { Guard::False };
            n = match &g.edges[n][..] {
                [] => return out,
                [(Guard::Always, t)] => *t,
                e => {
                    let w = want(answers.pop().unwrap());
                    e.iter().find(|e| e.0 == w).unwrap().1
                }
            };
        }
        panic!("no end")
    }

    #[test]
    fn jumps_reach_their_targets() {
        let g = graph(&lift("while (a) { x = 1; if (b) break; if (c) goto out; x = 2; } x = 3; out: x = 4;"));
        assert_eq!(trace(&g, vec![true, true]), ["x = 1", "x = 3", "x = 4", "return"]);
        assert_eq!(trace(&g, vec![true, false, true]), ["x = 1", "x = 4", "return"]);
        assert_eq!(trace(&g, vec![true, false, false, false]), ["x = 1", "x = 2", "x = 3", "x = 4", "return"]);
    }

    #[test]
    fn switch_falls_through() {
        let g = graph(&lift("switch (v) { case 1: x = 1; case 2: x = 2; break; default: x = 3; }"));
        let Node::Switch(_) = &g.nodes[g.start] else { panic!() };
        let follow = |mut n: usize| {
            let mut out = Vec::new();
            loop {
                if let Node::Block(b) = &g.nodes[n] {
                    out.extend(b.iter().map(simple));
                }
                match g.edges[n].first() {
                    Some(e) => n = e.1,
                    None => return out,
                }
            }
        };
        let e = &g.edges[g.start];
        assert_eq!(follow(e[0].1), ["x = 1", "x = 2", "return"]);
        assert_eq!(follow(e[1].1), ["x = 2", "return"]);
        assert_eq!((e[2].0.clone(), follow(e[2].1)), (Guard::Otherwise, vec!["x = 3".to_string(), "return".into()]));
    }

    #[test]
    fn endless_loops_do_not_hang() {
        let g = graph(&lift("do { } while (true);"));
        assert_eq!(g.edges[g.start], [(Guard::Always, g.start)]);
    }

    #[test]
    fn unsized_arrays_and_unknown_structs_have_no_guessed_size() {
        let (sizes, returns) = (BTreeMap::new(), BTreeMap::new());
        let t = Types { vars: BTreeMap::new(), pointer: 8, sizes: &sizes, returns: &returns, fields: None };
        assert_eq!(t.size("int32_t[]"), None);
        assert_eq!(t.size("sha256"), None);
        assert_eq!(t.size("int32_t[2][3]"), Some(24));
    }

    #[test]
    fn unary_unsigned_literals_stay_unsigned() {
        let (sizes, returns) = (BTreeMap::new(), BTreeMap::new());
        let vars = BTreeMap::from([("i".to_string(), "int32_t".to_string())]);
        let t = Types { vars, pointer: 8, sizes: &sizes, returns: &returns, fields: None };
        let mut b = lift("x = i < -1U;");
        settle_unsigned(&mut b, &t);
        assert_eq!(simple(&b[0]), "x = i < -((uint32_t)1)");
    }

    #[test]
    fn purify_temp_avoids_existing_variable_names() {
        let (sizes, returns) = (BTreeMap::new(), BTreeMap::new());
        let vars = BTreeMap::from([("t1".to_string(), "int32_t".to_string()), ("t2".to_string(), "int32_t".to_string())]);
        let mut t = Types { vars, pointer: 8, sizes: &sizes, returns: &returns, fields: None };
        let (temps, _) = purify(&lift("if (a && g(1) == 2) t1 = 1;"), &mut t);
        assert!(temps.iter().all(|v| v.name != "t1" && v.name != "t2"), "{temps:?}");
    }

    #[test]
    fn field_type_and_offset_resolution() {
        let typedefs = vec![TypeDef {
            name: "Point".into(),
            kind: "struct",
            size: 16,
            fields: vec![
                Field { name: "x".into(), ty: "int".into(), offset: 0 },
                Field { name: "y".into(), ty: "int".into(), offset: 4 },
                Field { name: "next".into(), ty: "struct Point *".into(), offset: 8 },
            ],
            values: Vec::new(),
        }];
        let fmap = build_field_map(&typedefs);
        let (sizes, returns) = (BTreeMap::from([("Point".into(), 16)]), BTreeMap::new());
        let vars = BTreeMap::from([("pt".into(), "Point *".into())]);
        let t = Types { vars, pointer: 8, sizes: &sizes, returns: &returns, fields: Some(&fmap) };
        let y_expr = Expr::Field { base: Box::new(Expr::Var("pt".into())), field: "y".into(), arrow: true };
        assert_eq!(t.of(&y_expr), "int32_t");
        assert_eq!(t.field_info(&Expr::Var("pt".into()), "y", true), Some(("int32_t", 4)));
        assert_eq!(t.field_info(&Expr::Var("pt".into()), "next", true), Some(("Point *", 8)));
    }
}
