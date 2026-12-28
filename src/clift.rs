//! Parses the decompiler's C-like output into the statement tree of `ir`.

use crate::ir::{Call, Case, Expr, Stmt, Target, Variable};
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use tree_sitter::{Node, Parser};

thread_local! {
    static C_PARSER: RefCell<Option<Parser>> = const { RefCell::new(None) };
}

fn parse_c(src: &str) -> Result<tree_sitter::Tree> {
    C_PARSER.with(|cell| {
        let mut slot = cell.borrow_mut();
        if slot.is_none() {
            let mut p = Parser::new();
            p.set_language(&tree_sitter_c::LANGUAGE.into())?;
            *slot = Some(p);
        }
        slot.as_mut().unwrap().parse(src, None).ok_or_else(|| anyhow!("C parser gave up"))
    })
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Lifted {
    pub returns: String,
    pub parameters: Vec<Variable>,
    pub locals: Vec<Variable>,
    pub body: Vec<Stmt>,
    /// Pieces of text that could not be interpreted.
    pub raw: usize,
}

/// The decompiler's own type names and their C99 spelling.
const TYPES: &[(&str, &str)] = &[
    ("uint1", "uint8_t"),
    ("uint2", "uint16_t"),
    ("uint4", "uint32_t"),
    ("uint8", "uint64_t"),
    ("uint16", "uint128_t"),
    ("int1", "int8_t"),
    ("int2", "int16_t"),
    ("int4", "int32_t"),
    ("int8", "int64_t"),
    ("int16", "int128_t"),
    ("float4", "float"),
    ("float8", "double"),
    ("float10", "float80"),
    ("float16", "float128"),
    ("xunknown1", "undefined1"),
    ("xunknown2", "undefined2"),
    ("xunknown4", "undefined4"),
    ("xunknown8", "undefined8"),
    ("wchar2", "char16_t"),
    ("wchar4", "char32_t"),
    ("bool", "bool"),
    ("char", "char"),
    ("void", "void"),
    ("code", "code"),
];

/// Type of a literal such as `1U`, until `lower::settle_unsigned` finds out its size.
pub const UNSIGNED: &str = "unsigned";

/// The C99 spelling of one of the decompiler's own types, or a pointer to one.
pub fn c_type(id: &str) -> String {
    let (base, rest) = id.split_at(id.find(' ').unwrap_or(id.len()));
    TYPES.iter().find(|t| t.0 == base).map_or_else(|| id.to_string(), |t| format!("{}{rest}", t.1))
}

fn type_name(id: &str) -> bool {
    if TYPES.iter().any(|t| t.0 == id) {
        return !matches!(id, "bool" | "char" | "void");
    }
    ["unkbyte", "unkuint", "unkint", "unkfloat", "xunknown", "uint", "int", "float"]
        .iter()
        .any(|p| id.strip_prefix(p).is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit())))
}

/// `x: }` is not C before C23: a label needs a statement.
fn end_labels(src: &str) -> String {
    let mut out = String::with_capacity(src.len() + 16);
    let mut lines = src.lines().peekable();
    while let Some(l) = lines.next() {
        out.push_str(l);
        let label =
            l.trim().strip_suffix(':').is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') && n != "default");
        if label && lines.peek().is_some_and(|n| n.trim_start().starts_with('}')) {
            out.push(';');
        }
        out.push('\n');
    }
    out
}

/// C cannot be parsed without knowing which names are types: `(T)-x` is a cast or a
/// subtraction. Writing every type as `struct T` removes the ambiguity.
fn mark_types(src: &str, extra: &std::collections::BTreeSet<String>) -> String {
    let b = src.as_bytes();
    let mut out = String::with_capacity(src.len() + src.len() / 4);
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        let start = i;
        if c == b'/' && b.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(b.len());
        } else if c == b'/' && b.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
        } else if c == b'"' || c == b'\'' {
            i += 1;
            while i < b.len() && b[i] != c {
                i += if b[i] == b'\\' { 2 } else { 1 };
            }
            i = (i + 1).min(b.len());
        } else if c.is_ascii_alphabetic() || c == b'_' {
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            let ident = &src[start..i];
            let prev = src[..start].trim_end();
            let already_tagged = prev.ends_with("struct") || prev.ends_with("union") || prev.ends_with("enum");
            let next_non_ws = src[i..].bytes().find(|x| !x.is_ascii_whitespace());
            let is_type = type_name(ident) || (extra.contains(ident) && next_non_ws != Some(b'('));
            if is_type && !src[..start].ends_with(['.', '>']) && !already_tagged {
                out.push_str("struct ");
            }
        } else if c.is_ascii_digit() {
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'.') {
                i += 1;
            }
        } else {
            i += 1;
            while i < b.len() && !src.is_char_boundary(i) {
                i += 1;
            }
        }
        out.push_str(&src[start..i]);
    }
    out
}

/// `struct uint4 *` -> `uint32_t *`
fn plain_type(text: &str) -> String {
    let mut words: Vec<String> = Vec::new();
    for w in text.split_whitespace().filter(|w| *w != "struct") {
        let stars = w.trim_start_matches(|c| c != '*');
        let name = w.trim_end_matches('*');
        if !name.is_empty() {
            words.push(TYPES.iter().find(|t| t.0 == name).map_or(name, |t| t.1).to_string());
        }
        if !stars.is_empty() {
            match words.last_mut() {
                Some(l) if l.ends_with('*') => l.push_str(stars),
                _ => words.push(stars.to_string()),
            }
        }
    }
    words.join(" ")
}

struct Ctx<'a> {
    src: &'a str,
    locals: Vec<Variable>,
    raw: usize,
}

pub fn lift(code: &str) -> Result<Lifted> {
    lift_with_types(code, &std::collections::BTreeSet::new())
}

pub fn lift_with_types(code: &str, extra: &std::collections::BTreeSet<String>) -> Result<Lifted> {
    let src = mark_types(&end_labels(code), extra);
    let tree = parse_c(&src)?;
    let mut cur = tree.root_node().walk();
    let def = tree
        .root_node()
        .named_children(&mut cur)
        .find(|n| n.kind() == "function_definition")
        .ok_or_else(|| anyhow!("no function in decompiler output"))?;
    let mut c = Ctx { src: &src, locals: Vec::new(), raw: 0 };
    let base = def.child_by_field_name("type").map(|t| c.text(t)).unwrap_or_default();
    let mut parameters = Vec::new();
    let mut returns = plain_type(&base);
    let mut d = def.child_by_field_name("declarator");
    while let Some(n) = d {
        match n.kind() {
            "pointer_declarator" => returns.push_str(if returns.ends_with('*') { "*" } else { " *" }),
            "function_declarator" => {
                if let Some(ps) = n.child_by_field_name("parameters") {
                    let mut k = ps.walk();
                    for p in ps.named_children(&mut k).filter(|p| p.kind() == "parameter_declaration") {
                        if let Some(v) = c.variable(p, p.child_by_field_name("declarator")) {
                            parameters.push(v);
                        }
                    }
                }
                break;
            }
            _ => {}
        }
        d = n.child_by_field_name("declarator");
    }
    let mut body = Vec::new();
    if let Some(b) = def.child_by_field_name("body") {
        c.block(b, &mut body);
    }
    Ok(Lifted { returns, parameters, locals: c.locals, body, raw: c.raw })
}

/// Marks what a line of the decompiler's text became. A label stands in front of a statement; a
/// call stands around a condition, because no label fits before `else if` or `} while`.
const MARK: &str = "line_at_";

/// Like [`lift_with_types`], and marks the given lines for [`take_lines`].
pub fn lift_with_lines(code: &str, extra: &std::collections::BTreeSet<String>, lines: &[(u32, Vec<u64>)]) -> Result<Lifted> {
    if lines.is_empty() {
        return lift_with_types(code, extra);
    }
    match lift_with_types(&mark_lines(code, lines), extra) {
        Ok(l) if l.raw == 0 => Ok(l),
        // The marks must not make anything worse.
        marked => lift_with_types(code, extra).map(|plain| marked.ok().filter(|l| l.raw == plain.raw).unwrap_or(plain)),
    }
}

fn mark_lines(code: &str, lines: &[(u32, Vec<u64>)]) -> String {
    let wanted: std::collections::BTreeSet<usize> = lines.iter().map(|l| l.0 as usize).collect();
    let mut out = String::with_capacity(code.len() + 16 * lines.len());
    let mut inside = false;
    for (i, line) in code.lines().enumerate() {
        let text = line.trim_start();
        let after = text.trim_start_matches(['}', ' ']);
        let after = after.strip_prefix("else ").unwrap_or(after).trim_start();
        let keyword = ["if", "while", "switch", "for"].into_iter().find(|k| after.strip_prefix(k).is_some_and(|r| r.trim_start().starts_with('(')));
        let nothing = ["}", "else", "case ", "default:", "do ", "break;", "continue;"].iter().any(|s| text.starts_with(s));
        if !inside || !wanted.contains(&i) {
            out.push_str(line);
        } else if let Some(k) = keyword {
            match condition(after, k == "for").filter(|c| !matches!(after[c.clone()].trim(), "" | "true")) {
                Some(c) => {
                    out.push_str(&line[..line.len() - after.len()]);
                    out.push_str(&format!("{}{MARK}{i}(({})){}", &after[..c.start], &after[c.clone()], &after[c.end..]));
                }
                None => out.push_str(line),
            }
        } else if nothing {
            out.push_str(line);
        } else {
            out.push_str(&format!("{MARK}{i}: {text}"));
        }
        inside |= line.trim_end() == "{";
        out.push('\n');
    }
    out
}

/// Where the condition is in `if (...)`, or in `for (...; ...; ...)`.
fn condition(text: &str, second: bool) -> Option<std::ops::Range<usize>> {
    let b = text.as_bytes();
    let mut i = text.find('(')?;
    let (mut start, mut depth, mut parts) = (i + 1, 0, 0);
    while i < b.len() {
        match b[i] {
            b'(' => depth += 1,
            b')' => depth -= 1,
            q @ (b'"' | b'\'') => {
                i += 1;
                while i < b.len() && b[i] != q {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
            }
            b';' if second && depth == 1 => {
                parts += 1;
                if parts == 2 {
                    return Some(start..i);
                }
                start = i + 1;
            }
            _ => {}
        }
        if depth == 0 {
            return (!second).then_some(start..i);
        }
        i += 1;
    }
    None
}

/// Takes the marks out again. Returns the statement that each marked line became, by its position
/// in the body as `ir::statement` counts.
pub fn take_lines(body: &mut Vec<Stmt>) -> std::collections::BTreeMap<u32, u32> {
    type Lines = std::collections::BTreeMap<u32, u32>;
    fn line(name: &str) -> Option<u32> {
        name.strip_prefix(MARK)?.parse().ok()
    }
    fn unwrap(e: &mut Expr, n: u32, out: &mut Lines) {
        let Expr::Call(c) = e else { return };
        let Target::Function(name) = &c.target else { return };
        let Some(l) = line(name) else { return };
        if let Some(inner) = c.arguments.pop() {
            out.insert(l, n);
            *e = inner;
        }
    }
    fn list(body: &mut Vec<Stmt>, next: &mut u32, out: &mut Lines) {
        let mut waiting = Vec::new();
        for mut s in std::mem::take(body) {
            if let Stmt::Label(name) = &s {
                if let Some(l) = line(name) {
                    waiting.push(l);
                    continue;
                }
            }
            let n = *next;
            *next += 1;
            out.extend(waiting.drain(..).map(|l| (l, n)));
            match &mut s {
                Stmt::If { condition, then, otherwise } => {
                    unwrap(condition, n, out);
                    list(then, next, out);
                    list(otherwise, next, out);
                }
                Stmt::While { condition, body } | Stmt::DoWhile { body, condition } => {
                    unwrap(condition, n, out);
                    list(body, next, out);
                }
                Stmt::Switch { value, cases } => {
                    unwrap(value, n, out);
                    cases.iter_mut().for_each(|c| list(&mut c.body, next, out));
                }
                _ => {}
            }
            body.push(s);
        }
    }
    let mut out = Lines::new();
    list(body, &mut 0, &mut out);
    out
}

/// Variable declarations outside of a function.
pub fn globals(code: &str) -> Vec<Variable> {
    globals_with_types(code, &std::collections::BTreeSet::new())
}

pub fn globals_with_types(code: &str, extra: &std::collections::BTreeSet<String>) -> Vec<Variable> {
    let src = mark_types(code, extra);
    let Ok(tree) = parse_c(&src) else { return Vec::new() };
    let c = Ctx { src: &src, locals: Vec::new(), raw: 0 };
    let declarations = kids(tree.root_node()).into_iter().filter(|n| n.kind() == "declaration");
    declarations.filter_map(|n| c.variable(n, n.child_by_field_name("declarator"))).collect()
}

/// The usual C name of one of the decompiler's basic types.
pub fn c99(name: &str) -> String {
    plain_type(name)
}

fn kids<'t>(n: Node<'t>) -> Vec<Node<'t>> {
    let mut c = n.walk();
    n.named_children(&mut c).filter(|k| k.kind() != "comment").collect()
}

fn unparen(mut n: Node) -> Node {
    while n.kind() == "parenthesized_expression" {
        match kids(n).first() {
            Some(&k) => n = k,
            None => break,
        }
    }
    n
}

fn int(text: &str) -> Option<String> {
    let t = text.trim_end_matches(['u', 'U', 'l', 'L']);
    let v = match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        Some(h) => u128::from_str_radix(h, 16).ok()?,
        None => t.parse().ok()?,
    };
    Some(v.to_string())
}

/// An integer literal. Its suffix decides how the operator around it computes.
fn literal(t: &str) -> Option<Expr> {
    let v = int(t)?;
    let suffix = t[t.trim_end_matches(['u', 'U', 'l', 'L']).len()..].to_ascii_lowercase();
    let wide = suffix.contains('l') || v.parse::<u128>().is_ok_and(|v| v > u32::MAX as u128);
    let to = match (suffix.contains('u'), wide) {
        (true, true) => "uint64_t",
        (true, false) => UNSIGNED,
        (false, true) if suffix.contains('l') => "int64_t",
        _ => return Some(Expr::Int(v)),
    };
    Some(Expr::Cast { to: to.into(), value: Box::new(Expr::Int(v)) })
}

fn unescape(body: &str) -> String {
    let mut out = Vec::new();
    let mut it = body.chars().peekable();
    let mut buf = [0u8; 4];
    while let Some(c) = it.next() {
        if c != '\\' {
            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            continue;
        }
        match it.next() {
            Some('n') => out.push(b'\n'),
            Some('t') => out.push(b'\t'),
            Some('r') => out.push(b'\r'),
            Some('a') => out.push(7),
            Some('b') => out.push(8),
            Some('v') => out.push(11),
            Some('f') => out.push(12),
            Some('x') => {
                let mut v = 0u32;
                while let Some(d) = it.peek().and_then(|c| c.to_digit(16)) {
                    v = v << 4 | d;
                    it.next();
                }
                match char::from_u32(v) {
                    Some(c) if v > 0xff => out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes()),
                    _ => out.push(v as u8),
                }
            }
            Some(d @ '0'..='7') => {
                let mut v = d.to_digit(8).unwrap();
                for _ in 0..2 {
                    if let Some(n) = it.peek().and_then(|c| c.to_digit(8)) {
                        v = v * 8 + n;
                        it.next();
                    }
                }
                out.push(v as u8);
            }
            Some(o) => out.extend_from_slice(o.encode_utf8(&mut buf).as_bytes()),
            None => {}
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `continue` in a `for` loop still runs the update step.
pub fn before_continue(body: &mut Vec<Stmt>, update: &[Stmt]) {
    let mut i = 0;
    while i < body.len() {
        match &mut body[i] {
            Stmt::Continue => {
                body.splice(i..i, update.iter().cloned());
                i += update.len();
            }
            Stmt::If { then, otherwise, .. } => {
                before_continue(then, update);
                before_continue(otherwise, update);
            }
            Stmt::Switch { cases, .. } => cases.iter_mut().for_each(|c| before_continue(&mut c.body, update)),
            _ => {}
        }
        i += 1;
    }
}

/// Does control never reach the end of this list?
pub fn diverges(body: &[Stmt]) -> bool {
    match body.last() {
        Some(Stmt::Return(_) | Stmt::Break | Stmt::Continue | Stmt::Goto(_)) => true,
        Some(Stmt::If { then, otherwise, .. }) => diverges(then) && diverges(otherwise),
        _ => false,
    }
}

impl Ctx<'_> {
    fn text(&self, n: Node) -> String {
        self.src[n.byte_range()].trim().to_string()
    }

    fn raw_text(&mut self, n: Node) -> String {
        self.raw += 1;
        self.text(n).replace("struct ", "")
    }

    fn variable(&self, decl: Node, declarator: Option<Node>) -> Option<Variable> {
        let mut ty = plain_type(&self.text(decl.child_by_field_name("type")?));
        let mut dims: Vec<String> = Vec::new();
        let mut to_array = String::new();
        let mut d = declarator?;
        loop {
            match d.kind() {
                "pointer_declarator" if !dims.is_empty() => to_array.push('*'),
                "pointer_declarator" => ty.push_str(if ty.ends_with('*') { "*" } else { " *" }),
                "array_declarator" => {
                    let n = d.child_by_field_name("size").map(|s| self.text(s)).unwrap_or_default();
                    dims.push(format!("[{}]", int(&n).unwrap_or(n)));
                }
                // `T (*)[4]` is a pointer to an array, `T *[4]` an array of pointers.
                "identifier" => {
                    dims.reverse();
                    let suffix: String = dims.concat();
                    let full = if !to_array.is_empty() { format!("{ty} ({to_array}){suffix}") } else { ty + &suffix };
                    return Some(Variable { name: self.text(d), ty: full });
                }
                "init_declarator" | "parenthesized_declarator" | "function_declarator" => {}
                _ => return None,
            }
            d = d.child_by_field_name("declarator").or_else(|| kids(d).first().copied())?;
        }
    }

    fn block(&mut self, n: Node, out: &mut Vec<Stmt>) {
        if n.kind() != "compound_statement" {
            return self.stmt(n, out);
        }
        for k in kids(n) {
            self.stmt(k, out);
        }
    }

    fn body(&mut self, n: Option<Node>) -> Vec<Stmt> {
        let mut v = Vec::new();
        if let Some(n) = n {
            self.block(n, &mut v);
        }
        v
    }

    fn field(&mut self, n: Node, name: &str) -> Expr {
        match n.child_by_field_name(name) {
            Some(k) => self.expr(k),
            None => Expr::Raw(self.raw_text(n)),
        }
    }

    fn stmt(&mut self, n: Node, out: &mut Vec<Stmt>) {
        match n.kind() {
            "compound_statement" => self.block(n, out),
            "declaration" => {
                for d in kids(n) {
                    if Some(d) == n.child_by_field_name("type") {
                        continue;
                    }
                    if let Some(v) = self.variable(n, Some(d)) {
                        if let Some(init) = d.child_by_field_name("value") {
                            let value = self.expr(init);
                            out.push(Stmt::Assign { target: Expr::Var(v.name.clone()), value });
                        }
                        self.locals.push(v);
                    }
                }
            }
            "expression_statement" => {
                if let Some(&e) = kids(n).first() {
                    self.effect(e, out);
                }
            }
            "if_statement" => {
                let condition = self.field(n, "condition");
                let then = self.body(n.child_by_field_name("consequence"));
                let otherwise = match n.child_by_field_name("alternative") {
                    Some(a) => self.body(kids(a).first().copied()),
                    None => Vec::new(),
                };
                out.push(Stmt::If { condition, then, otherwise });
            }
            "while_statement" => {
                let condition = self.field(n, "condition");
                let body = self.body(n.child_by_field_name("body"));
                out.push(Stmt::While { condition, body });
            }
            "do_statement" => {
                let body = self.body(n.child_by_field_name("body"));
                let condition = self.field(n, "condition");
                if condition == Expr::Bool(true) {
                    out.push(Stmt::While { condition, body });
                } else {
                    out.push(Stmt::DoWhile { body, condition });
                }
            }
            "for_statement" => {
                if let Some(i) = n.child_by_field_name("initializer") {
                    if i.kind() == "declaration" {
                        self.stmt(i, out);
                    } else {
                        self.effect(i, out);
                    }
                }
                let condition = n.child_by_field_name("condition").map_or(Expr::Bool(true), |c| self.expr(c));
                let mut body = self.body(n.child_by_field_name("body"));
                let mut update = Vec::new();
                if let Some(u) = n.child_by_field_name("update") {
                    self.effect(u, &mut update);
                }
                before_continue(&mut body, &update);
                if !diverges(&body) {
                    body.extend(update);
                }
                out.push(Stmt::While { condition, body });
            }
            "switch_statement" => {
                let value = self.field(n, "condition");
                let cases = n.child_by_field_name("body").map(|b| self.cases(b)).unwrap_or_default();
                out.push(Stmt::Switch { value, cases });
            }
            "return_statement" => {
                let v = kids(n).first().map(|&e| self.expr(e));
                out.push(Stmt::Return(v));
            }
            "break_statement" => out.push(Stmt::Break),
            "continue_statement" => out.push(Stmt::Continue),
            "goto_statement" => {
                let l = n.child_by_field_name("label").map(|l| self.text(l)).unwrap_or_default();
                out.push(Stmt::Goto(l));
            }
            "labeled_statement" => {
                let l = n.child_by_field_name("label");
                if let Some(l) = l {
                    out.push(Stmt::Label(self.text(l)));
                }
                for k in kids(n) {
                    if Some(k) != l {
                        self.stmt(k, out);
                    }
                }
            }
            _ => {
                let t = self.raw_text(n);
                out.push(Stmt::Raw(t));
            }
        }
    }

    fn cases(&mut self, body: Node) -> Vec<Case> {
        let mut cases: Vec<Case> = Vec::new();
        for k in kids(body) {
            if k.kind() != "case_statement" {
                // Declarations or labels between cases belong to the case before them.
                if let Some(mut c) = cases.pop() {
                    self.stmt(k, &mut c.body);
                    cases.push(c);
                }
                continue;
            }
            let value = k.child_by_field_name("value");
            let values = value.map(|v| vec![self.expr(v)]).unwrap_or_default();
            let mut b = Vec::new();
            for s in kids(k) {
                if Some(s) != value {
                    self.stmt(s, &mut b);
                }
            }
            cases.push(Case { values, body: b, falls_through: false });
        }
        // Merge `case 1: case 2:` and record genuine fall-through.
        let mut out: Vec<Case> = Vec::new();
        let mut pending: Vec<Expr> = Vec::new();
        let n = cases.len();
        for (i, mut c) in cases.into_iter().enumerate() {
            let default = c.values.is_empty();
            if c.body.is_empty() && i + 1 < n && !default {
                pending.append(&mut c.values);
                continue;
            }
            if default && !pending.is_empty() {
                pending.clear(); // these values behave like the default
            }
            pending.append(&mut c.values);
            c.values = std::mem::take(&mut pending);
            if c.body.last() == Some(&Stmt::Break) {
                c.body.pop();
            } else {
                c.falls_through = i + 1 < n && !diverges(&c.body);
            }
            out.push(c);
        }
        out
    }

    /// An expression evaluated for its side effects.
    fn effect(&mut self, n: Node, out: &mut Vec<Stmt>) {
        let n = unparen(n);
        match n.kind() {
            "assignment_expression" => {
                let target = self.field(n, "left");
                let mut value = self.field(n, "right");
                let op = n.child_by_field_name("operator").map(|o| self.text(o)).unwrap_or_default();
                if let Some(op) = op.strip_suffix('=').and_then(binary_op) {
                    value = Expr::Binary { op, left: Box::new(target.clone()), right: Box::new(value) };
                }
                out.push(Stmt::Assign { target, value });
            }
            "update_expression" => {
                let target = self.field(n, "argument");
                let op = if self.text(n).contains("++") { "+" } else { "-" };
                let value = Expr::Binary { op, left: Box::new(target.clone()), right: Box::new(Expr::Int("1".into())) };
                out.push(Stmt::Assign { target, value });
            }
            "comma_expression" => {
                for k in kids(n) {
                    self.effect(k, out);
                }
            }
            _ => match self.expr(n) {
                Expr::Call(c) => out.push(Stmt::Call(*c)),
                Expr::After { mut first, value } => {
                    out.append(&mut first);
                    if let Expr::Call(c) = *value {
                        out.push(Stmt::Call(*c));
                    }
                }
                Expr::Raw(t) => out.push(Stmt::Raw(t)),
                _ => {} // a value nobody uses
            },
        }
    }

    fn expr(&mut self, n: Node) -> Expr {
        let n = unparen(n);
        if n.is_error() || n.is_missing() {
            return Expr::Raw(self.raw_text(n));
        }
        match n.kind() {
            "identifier" => match self.text(n).as_str() {
                "true" => Expr::Bool(true),
                "false" => Expr::Bool(false),
                "NAN" | "INFINITY" => Expr::Real(self.text(n)),
                "NULL" => Expr::Int("0".into()),
                t => Expr::Var(t.to_string()),
            },
            "true" => Expr::Bool(true),
            "false" => Expr::Bool(false),
            "null" => Expr::Int("0".into()),
            "number_literal" => {
                let t = self.text(n);
                match t.strip_prefix('-').map(literal) {
                    Some(Some(v)) => Expr::Unary { op: "-", value: Box::new(v) },
                    _ => literal(&t).unwrap_or_else(|| Expr::Real(t.trim_end_matches(['f', 'F', 'l', 'L']).to_string())),
                }
            }
            "string_literal" => {
                let t = self.text(n);
                let inner = t.trim_start_matches(['L', 'u', 'U', '8']);
                Expr::Text(unescape(inner.strip_prefix('"').and_then(|s| s.strip_suffix('"')).unwrap_or(inner)))
            }
            "concatenated_string" => {
                let mut joined = String::new();
                for k in kids(n) {
                    let t = self.text(k);
                    let inner = t.trim_start_matches(['L', 'u', 'U', '8']);
                    joined.push_str(&unescape(inner.strip_prefix('"').and_then(|s| s.strip_suffix('"')).unwrap_or(inner)));
                }
                Expr::Text(joined)
            }
            "char_literal" => {
                let t = self.text(n);
                let body = t.trim_start_matches(['L', 'u', 'U']);
                let body = body.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')).unwrap_or(body);
                let v = if let Some(h) = body.strip_prefix("\\x") {
                    u32::from_str_radix(h, 16).unwrap_or(0)
                } else if let Some(rest) = body.strip_prefix('\\').filter(|r| r.starts_with(|c: char| ('0'..='7').contains(&c))) {
                    let oct: String = rest.chars().take(3).take_while(|c| ('0'..='7').contains(c)).collect();
                    u32::from_str_radix(&oct, 8).unwrap_or(0)
                } else {
                    unescape(body).chars().next().map_or(0, |c| c as u32)
                };
                Expr::Int(v.to_string())
            }
            "binary_expression" => {
                let op = n.child_by_field_name("operator").map(|o| self.text(o)).unwrap_or_default();
                let left = Box::new(self.field(n, "left"));
                let right = Box::new(self.field(n, "right"));
                match binary_op(&op) {
                    Some(op) => Expr::Binary { op, left, right },
                    None => Expr::Raw(self.raw_text(n)),
                }
            }
            "unary_expression" => {
                let op = n.child_by_field_name("operator").map(|o| self.text(o)).unwrap_or_default();
                let value = self.field(n, "argument");
                match (op.as_str(), value) {
                    ("-", Expr::Real(r)) if !r.starts_with('-') => Expr::Real(format!("-{r}")),
                    ("+", v) => v,
                    ("-", v) => Expr::Unary { op: "-", value: Box::new(v) },
                    ("!", v) => Expr::Unary { op: "!", value: Box::new(v) },
                    ("~", v) => Expr::Unary { op: "~", value: Box::new(v) },
                    _ => Expr::Raw(self.raw_text(n)),
                }
            }
            "pointer_expression" => {
                let v = self.field(n, "argument");
                if self.text(n).starts_with('*') {
                    match v {
                        Expr::AddressOf(x) => *x,
                        v => Expr::Deref(Box::new(v)),
                    }
                } else {
                    Expr::AddressOf(Box::new(v))
                }
            }
            "subscript_expression" => {
                let base = Box::new(self.field(n, "argument"));
                let index = match n.child_by_field_name("index") {
                    Some(i) => self.expr(i),
                    None => {
                        match kids(n).get(1).and_then(|s| if s.kind() == "subscript_argument_list" { kids(*s).first().copied() } else { Some(*s) }) {
                            Some(i) => self.expr(i),
                            None => Expr::Raw(self.raw_text(n)),
                        }
                    }
                };
                Expr::Index { base, index: Box::new(index) }
            }
            "field_expression" => {
                let base = Box::new(self.field(n, "argument"));
                let field = n.child_by_field_name("field").map(|f| self.text(f)).unwrap_or_default();
                if let Some((o, s)) = part(&field) {
                    return Expr::Part { base, offset: o, size: s };
                }
                let arrow = n.child_by_field_name("operator").is_some_and(|o| self.text(o) == "->");
                Expr::Field { base, field, arrow }
            }
            "cast_expression" => {
                let to = n.child_by_field_name("type").map(|t| plain_type(&self.text(t))).unwrap_or_default();
                Expr::Cast { to, value: Box::new(self.field(n, "value")) }
            }
            "conditional_expression" => Expr::Choose {
                condition: Box::new(self.field(n, "condition")),
                then: Box::new(self.field(n, "consequence")),
                otherwise: Box::new(self.field(n, "alternative")),
            },
            "call_expression" => {
                let mut arguments = Vec::new();
                if let Some(a) = n.child_by_field_name("arguments") {
                    for k in kids(a) {
                        arguments.push(self.expr(k));
                    }
                }
                let target = match self.field(n, "function") {
                    Expr::Var(name) => Target::Function(name),
                    Expr::Deref(p) => Target::Pointer(p),
                    p => Target::Pointer(Box::new(p)),
                };
                Expr::Call(Box::new(Call { target, arguments }))
            }
            "comma_expression" => {
                let mut first = Vec::new();
                if let Some(l) = n.child_by_field_name("left") {
                    self.effect(l, &mut first);
                }
                let value = Box::new(self.field(n, "right"));
                Expr::After { first, value }
            }
            "assignment_expression" | "update_expression" => {
                let text = self.text(n);
                let postfix = n.kind() == "update_expression" && (text.ends_with("++") || text.ends_with("--"));
                let mut first = Vec::new();
                self.effect(n, &mut first);
                let value = match first.last() {
                    Some(Stmt::Assign { target, .. }) if postfix => Expr::Binary {
                        op: if text.ends_with("++") { "-" } else { "+" },
                        left: Box::new(target.clone()),
                        right: Box::new(Expr::Int("1".into())),
                    },
                    Some(Stmt::Assign { target, .. }) => target.clone(),
                    _ => Expr::Raw(self.raw_text(n)),
                };
                Expr::After { first, value: Box::new(value) }
            }
            _ => Expr::Raw(self.raw_text(n)),
        }
    }
}

/// `_4_2_` selects two bytes at offset four.
fn part(field: &str) -> Option<(u32, u32)> {
    let (o, s) = field.strip_prefix('_')?.strip_suffix('_')?.split_once('_')?;
    Some((o.parse().ok()?, s.parse().ok()?))
}

fn binary_op(op: &str) -> Option<&'static str> {
    const OPS: &[&str] = &["+", "-", "*", "/", "%", "==", "!=", "<", "<=", ">", ">=", "&&", "||", "&", "|", "^", "<<", ">>"];
    OPS.iter().find(|o| **o == op).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(code: &str) -> Vec<Stmt> {
        let l = lift(&format!("void f(void)\n{{\n{code}\n}}\n")).unwrap();
        assert_eq!(l.raw, 0, "{:?}", l.body);
        l.body
    }

    #[test]
    fn casts_are_not_arithmetic() {
        for (code, inner) in [("(int4)-x", "Unary"), ("(int4)(x)", "Var"), ("(uint8)*x", "Deref"), ("(xunknown8)&x", "AddressOf")] {
            match &body(&format!("y = {code};"))[0] {
                Stmt::Assign { value: Expr::Cast { value, .. }, .. } => assert!(format!("{value:?}").starts_with(inner)),
                o => panic!("{code}: {o:?}"),
            }
        }
    }

    #[test]
    fn signature_and_locals() {
        let l = lift("uint4 * fn_1000(code *param_1,xunknown4 param_2)\n{\n uint1 auStack_18 [16];\n char *pcVar1;\n return pcVar1;\n}").unwrap();
        assert_eq!(l.returns, "uint32_t *");
        assert_eq!(l.parameters[0], Variable { name: "param_1".into(), ty: "code *".into() });
        assert_eq!(l.parameters[1].ty, "undefined4");
        assert_eq!(l.locals[0].ty, "uint8_t[16]");
        assert_eq!(l.locals[1].ty, "char *");
    }

    #[test]
    fn labels_at_the_end_of_a_block() {
        let l =
            lift("void fn_1(int4 a)\n{\n do {\n  if (a == 1) goto joined_r0x01;\n  g();\njoined_r0x01:\n } while (a != 0);\n return;\n}\n").unwrap();
        assert_eq!(l.raw, 0);
        assert!(matches!(&l.body[0], Stmt::DoWhile { .. }), "{:?}", l.body);
    }

    #[test]
    fn for_update_runs_before_continue() {
        let b = body("for (i = 0; i < 4; i = i + 1) { if (i == 2) continue; g(i); }");
        let Stmt::While { body, .. } = &b[1] else { panic!() };
        let Stmt::If { then, .. } = &body[0] else { panic!() };
        assert!(matches!(then[..], [Stmt::Assign { .. }, Stmt::Continue]));
        assert!(matches!(body.last(), Some(Stmt::Assign { .. })));
    }

    #[test]
    fn marked_lines_find_their_statements() {
        let code = "void f(int4 a)\n\n{\n int4 i;\n \n for (i = 0; g(\";)\") < a; i = i + 1) {\n  if (a == 1) {\n   h(1);\n  }\n  else if ((i = k(2), i != 0)) {\n   h(3);\n  }\n  else {\n   do {\n    a = a + -1;\n   } while (m(a) != 0);\n  }\n }\n switch(a) {\n case 1:\n case 2:\n  h(4);\n  break;\n default:\n  goto LAB_1;\n }\n while( true ) {\n  h(5);\n  if (a == 9) break;\n }\nLAB_1:\n return;\n}\n";
        let lines: Vec<(u32, Vec<u64>)> = (5..code.lines().count() as u32).map(|l| (l, vec![l as u64])).collect();
        let none = Default::default();
        let plain = lift(code).unwrap();
        let mut marked = lift_with_lines(code, &none, &lines).unwrap();
        assert_ne!(marked.body, plain.body);
        let found = take_lines(&mut marked.body);
        assert_eq!(marked.body, plain.body);
        assert_eq!((marked.raw, marked.locals), (0, plain.locals));
        for (text, statement) in [
            ("for (", "while (g(\";)\") < a)"),
            ("h(1)", "h(1)"),
            ("else if", "if ((i = k(2), i) != 0)"),
            ("h(3)", "h(3)"),
            ("} while", "while (m(a) != 0)"),
            ("switch", "switch (a)"),
            ("h(4)", "h(4)"),
            ("goto", "goto LAB_1"),
            ("h(5)", "h(5)"),
            ("if (a == 9)", "if (a == 9)"),
            ("return", "return"),
        ] {
            let l = code.lines().position(|l| l.trim_start().starts_with(text)).unwrap() as u32;
            let got = crate::ir::statement(&marked.body, found[&l]).map(crate::emit::c::simple).unwrap();
            if text == "else if" {
                assert!(got.starts_with("if (") && got.contains("k(2)"), "{got}");
            } else {
                assert_eq!(got, statement, "{text}");
            }
        }
        assert!(crate::ir::statement(&marked.body, 1000).is_none());
    }

    #[test]
    fn switch_cases() {
        let b = body("switch(x) { case 1: case 2: a(); break; case 3: b(); case 4: return; default: c(); }");
        let Stmt::Switch { cases, .. } = &b[0] else { panic!() };
        assert_eq!(cases.iter().map(|c| c.values.len()).collect::<Vec<_>>(), [2, 1, 1, 0]);
        assert_eq!(cases.iter().map(|c| c.falls_through).collect::<Vec<_>>(), [false, true, false, false]);
    }

    #[test]
    fn strings_keep_type_names_and_escapes() {
        let b = body("puts(\"int4 \\\"q\\\"\\n\");");
        let Stmt::Call(c) = &b[0] else { panic!() };
        assert_eq!(c.arguments[0], Expr::Text("int4 \"q\"\n".into()));
    }

    #[test]
    fn comments_with_quotes_do_not_break_type_marking() {
        let b = body("/* WARNING: don't lose casts */\n y = (int4)-x;");
        assert!(
            matches!(&b[0], Stmt::Assign { value: Expr::Cast { to, value }, .. } if to == "int32_t" && matches!(**value, Expr::Unary { op: "-", .. }))
        );
    }

    #[test]
    fn indented_labels_before_closing_brace() {
        let l = lift("void fn_1(int4 a)\n{\n if (a) {\n  goto done_lbl;\n  done_lbl:\n }\n return;\n}\n").unwrap();
        assert_eq!(l.raw, 0, "{:?}", l.body);
    }

    #[test]
    fn multidimensional_arrays_keep_dimension_order() {
        let l = lift("void fn_1(void)\n{\n int4 grid[2][3];\n return;\n}\n").unwrap();
        assert_eq!(l.locals[0].ty, "int32_t[2][3]");
    }

    #[test]
    fn postfix_and_prefix_updates_differ() {
        let b = body("a = i++; b = ++j;");
        match &b[0] {
            Stmt::Assign { value: Expr::After { first, value }, .. } => {
                assert_eq!(first.len(), 1);
                assert!(matches!(**value, Expr::Binary { op: "-", .. }), "{value:?}");
            }
            o => panic!("{o:?}"),
        }
        match &b[1] {
            Stmt::Assign { value: Expr::After { first, value }, .. } => {
                assert_eq!(first.len(), 1);
                assert_eq!(**value, Expr::Var("j".into()));
            }
            o => panic!("{o:?}"),
        }
    }

    #[test]
    fn concatenated_strings_octal_chars_and_uppercase_hex() {
        let b = body("puts(\"foo\" \"bar\"); x = '\\200'; y = 0X1A;");
        let Stmt::Call(c) = &b[0] else { panic!() };
        assert_eq!(c.arguments[0], Expr::Text("foobar".into()));
        assert_eq!(b[1], Stmt::Assign { target: Expr::Var("x".into()), value: Expr::Int("128".into()) });
        assert_eq!(b[2], Stmt::Assign { target: Expr::Var("y".into()), value: Expr::Int("26".into()) });
    }
}
