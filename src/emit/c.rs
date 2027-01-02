//! C-like pseudocode, and the expression printer the diagrams use for their labels.

use crate::ir::*;
use std::fmt::Write;

fn precedence(op: &str) -> u8 {
    match op {
        "*" | "/" | "%" => 10,
        "+" | "-" => 9,
        "<<" | ">>" => 8,
        "<" | "<=" | ">" | ">=" => 7,
        "==" | "!=" => 6,
        "&" => 5,
        "^" => 4,
        "|" => 3,
        "&&" => 2,
        _ => 1,
    }
}

pub fn quote(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(o, "\\x{:02x}", c as u32);
            }
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// Large numbers are nearly always addresses, masks or magic constants.
fn number(n: &str) -> String {
    match n.parse::<u128>() {
        Ok(v) if v >= 1024 => format!("{v:#x}"),
        _ => n.to_string(),
    }
}

fn ioctl_arg(e: &Expr, min: u8, layout: crate::ioctl::Layout) -> String {
    match e {
        Expr::Choose { condition, then, otherwise } => {
            let t = format!("{} ? {} : {}", expr_at(condition, 1, Some(layout)), ioctl_arg(then, 0, layout), ioctl_arg(otherwise, 0, layout));
            if min > 0 { format!("({t})") } else { t }
        }
        Expr::Cast { to, value } if crate::ioctl::wide_cast(to) && crate::ioctl::request_value(e).is_none() => {
            let t = format!("({to}){}", ioctl_arg(value, 11, layout));
            if min > 11 { format!("({t})") } else { t }
        }
        _ => match crate::ioctl::request_value(e).and_then(|r| crate::ioctl::decode(r, layout)) {
            Some(d) => format!("{} /* {} */", expr_at(e, min, Some(layout)), d.comment()),
            None => expr_at(e, min, Some(layout)),
        },
    }
}

pub fn call(c: &Call) -> String {
    call_with(c, None)
}

fn call_with(c: &Call, layout: Option<crate::ioctl::Layout>) -> String {
    let target = match &c.target {
        Target::Function(n) | Target::Import(n) | Target::Primitive(n) => n.clone(),
        Target::Pointer(p) => format!("(*{})", expr_at(p, 11, layout)),
    };
    let decode = match &c.target {
        Target::Import(n) if crate::ioctl::is_ioctl(n) => layout,
        _ => None,
    };
    let args: Vec<String> = c
        .arguments
        .iter()
        .enumerate()
        .map(|(i, a)| match decode {
            Some(l) if i == 1 => ioctl_arg(a, 0, l),
            _ => expr_at(a, 0, layout),
        })
        .collect();
    format!("{target}({})", args.join(", "))
}

pub fn expr(e: &Expr) -> String {
    expr_at(e, 0, None)
}

fn expr_at(e: &Expr, min: u8, layout: Option<crate::ioctl::Layout>) -> String {
    let (level, text) = match e {
        Expr::Var(n) | Expr::Global(n) | Expr::Function(n) | Expr::Real(n) => (20, n.clone()),
        Expr::Int(n) => (20, number(n)),
        Expr::Text(t) => (20, quote(t)),
        Expr::Bool(b) => (20, b.to_string()),
        Expr::Unary { op, value } => (11, format!("{op}{}", expr_at(value, 12, layout))),
        Expr::Deref(v) => (11, format!("*{}", expr_at(v, 11, layout))),
        Expr::AddressOf(v) => (11, format!("&{}", expr_at(v, 11, layout))),
        Expr::Cast { to, value } => (11, format!("({to}){}", expr_at(value, 11, layout))),
        Expr::Binary { op, left, right } => {
            let p = precedence(op);
            (p, format!("{} {op} {}", expr_at(left, p, layout), expr_at(right, p + 1, layout)))
        }
        Expr::Call(c) => (20, call_with(c, layout)),
        Expr::Index { base, index } => (20, format!("{}[{}]", expr_at(base, 12, layout), expr_at(index, 0, layout))),
        Expr::Field { base, field, arrow } => (20, format!("{}{}{field}", expr_at(base, 12, layout), if *arrow { "->" } else { "." })),
        Expr::Part { base, offset, size } => (20, format!("bytes({}, {offset}, {size})", expr_at(base, 0, layout))),
        Expr::Choose { condition, then, otherwise } => {
            (0, format!("{} ? {} : {}", expr_at(condition, 1, layout), expr_at(then, 0, layout), expr_at(otherwise, 0, layout)))
        }
        Expr::After { first, value } => {
            let mut s: Vec<String> = first.iter().map(|st| simple_with(st, layout)).collect();
            s.push(expr_at(value, 0, layout));
            (20, format!("({})", s.join(", ")))
        }
        Expr::Raw(t) => (20, t.clone()),
    };
    if level < min { format!("({text})") } else { text }
}

/// A statement without nested blocks, on one line and without a semicolon.
pub fn simple(s: &Stmt) -> String {
    simple_with(s, None)
}

pub fn simple_for(m: &Model, s: &Stmt) -> String {
    simple_with(s, crate::ioctl::Layout::for_model(m))
}

fn simple_with(s: &Stmt, layout: Option<crate::ioctl::Layout>) -> String {
    match s {
        Stmt::Assign { target, value } => format!("{} = {}", expr_at(target, 0, layout), expr_at(value, 0, layout)),
        Stmt::Call(c) => call_with(c, layout),
        Stmt::Return(Some(e)) => format!("return {}", expr_at(e, 0, layout)),
        Stmt::Return(None) => "return".into(),
        Stmt::Break => "break".into(),
        Stmt::Continue => "continue".into(),
        Stmt::Goto(l) => format!("goto {l}"),
        Stmt::Label(l) => format!("{l}:"),
        Stmt::Raw(t) => t.clone(),
        Stmt::If { condition, .. } => format!("if ({})", expr_at(condition, 0, layout)),
        Stmt::While { condition, .. } | Stmt::DoWhile { condition, .. } => format!("while ({})", expr_at(condition, 0, layout)),
        Stmt::Switch { value, .. } => format!("switch ({})", expr_at(value, 0, layout)),
    }
}

fn block(body: &[Stmt], depth: usize, layout: Option<crate::ioctl::Layout>, o: &mut String) {
    let pad = "    ".repeat(depth);
    for s in body {
        match s {
            Stmt::If { condition, then, otherwise } => {
                let _ = writeln!(o, "{pad}if ({}) {{", expr_at(condition, 0, layout));
                block(then, depth + 1, layout, o);
                if !otherwise.is_empty() {
                    let _ = writeln!(o, "{pad}}} else {{");
                    block(otherwise, depth + 1, layout, o);
                }
                let _ = writeln!(o, "{pad}}}");
            }
            Stmt::While { condition, body } => {
                let _ = writeln!(o, "{pad}while ({}) {{", expr_at(condition, 0, layout));
                block(body, depth + 1, layout, o);
                let _ = writeln!(o, "{pad}}}");
            }
            Stmt::DoWhile { body, condition } => {
                let _ = writeln!(o, "{pad}do {{");
                block(body, depth + 1, layout, o);
                let _ = writeln!(o, "{pad}}} while ({});", expr_at(condition, 0, layout));
            }
            Stmt::Switch { value, cases } => {
                let _ = writeln!(o, "{pad}switch ({}) {{", expr_at(value, 0, layout));
                for c in cases {
                    if c.values.is_empty() {
                        let _ = writeln!(o, "{pad}default:");
                    }
                    for v in &c.values {
                        let _ = writeln!(o, "{pad}case {}:", expr_at(v, 0, layout));
                    }
                    block(&c.body, depth + 1, layout, o);
                    if !c.falls_through && !crate::clift::diverges(&c.body) {
                        let _ = writeln!(o, "{pad}    break;");
                    }
                }
                let _ = writeln!(o, "{pad}}}");
            }
            Stmt::Label(l) => {
                let _ = writeln!(o, "{l}:;");
            }
            s => {
                let _ = writeln!(o, "{pad}{};", simple_with(s, layout));
            }
        }
    }
}

/// `int32_t[4]` and `name` -> `int32_t name[4]`
pub fn declare(v: &Variable) -> String {
    if let Some((base, rest)) = v.ty.split_once(" (*") {
        let stars = 1 + rest.bytes().take_while(|b| *b == b'*').count();
        return format!("{base} ({}{}{}", "*".repeat(stars), v.name, &rest[stars - 1..]);
    }
    match v.ty.find('[') {
        Some(i) => format!("{} {}{}", &v.ty[..i], v.name, &v.ty[i..]),
        None if v.ty.ends_with('*') => format!("{}{}", v.ty, v.name),
        None => format!("{} {}", v.ty, v.name),
    }
}

pub fn signature(f: &Function) -> String {
    let ps: Vec<String> = f.parameters.iter().map(declare).collect();
    let ps = if ps.is_empty() { "void".to_string() } else { ps.join(", ") };
    declare(&Variable { name: format!("{}({ps})", f.name), ty: f.returns.clone() })
}

pub fn function_body(f: &Function) -> String {
    function_body_with(f, None)
}

pub fn function_body_for(m: &Model, f: &Function) -> String {
    function_body_with(f, crate::ioctl::Layout::for_model(m))
}

fn function_body_with(f: &Function, layout: Option<crate::ioctl::Layout>) -> String {
    let mut o = String::new();
    if f.body.is_empty() {
        let _ = writeln!(o, "{};", signature(f));
        return o;
    }
    let _ = writeln!(o, "{}\n{{", signature(f));
    for l in &f.locals {
        let _ = writeln!(o, "    {};", declare(l));
    }
    block(&f.body, 1, layout, &mut o);
    let _ = writeln!(o, "}}");
    o
}

/// Declares the global variables that these functions use, by address.
fn declare_globals(m: &Model, functions: &[Function]) -> String {
    let mut o = String::new();
    if matches!(m.format.as_str(), "JVM Class" | "JVM JAR" | ".NET PE/CLR" | "WebAssembly") {
        return o;
    }
    let mut used = std::collections::BTreeSet::new();
    for f in functions {
        walk_ref(
            &f.body,
            &mut |e| {
                if let Expr::Global(n) = e {
                    used.insert(n.clone());
                }
            },
            &mut |_| {},
        );
    }
    // Ghidra calls a register without a variable `register0x00000010`.
    let declared = |g: &&GlobalVariable| used.contains(&g.name) && !g.name.starts_with("register0x");
    let mut globals: Vec<&GlobalVariable> = m.globals.iter().filter(declared).collect();
    globals.sort_by_key(|g| (g.address, &g.name));
    for g in globals {
        let ty = if g.ty.is_empty() || g.ty == "unknown" { "undefined1[]" } else { g.ty.as_str() };
        let _ = writeln!(o, "extern {}; // {:#x}", declare(&Variable { name: g.name.clone(), ty: ty.into() }), g.address);
    }
    o
}

/// Which function every slot of the virtual tables holds. Only tables with a function of this output, so
/// that one function does not come with the tables of the whole program.
fn virtual_tables(m: &Model) -> String {
    let shown: std::collections::BTreeSet<&str> = m.functions.iter().map(|f| f.name.as_str()).collect();
    let mut rows = vec![["class".to_string(), "offset".into(), "slot".into(), "function".into()]];
    for t in m.vtables.iter().filter(|t| t.parts.iter().flat_map(|p| &p.slots).any(|s| shown.contains(s.function.as_str()))) {
        for p in &t.parts {
            let class = p.base.as_ref().map_or_else(|| t.class.clone(), |b| format!("{} ({b})", t.class));
            rows.extend(p.slots.iter().map(|s| [class.clone(), p.offset_to_top.to_string(), s.slot.to_string(), s.function.clone()]));
        }
    }
    let mut o = String::new();
    if rows.len() > 1 {
        let width = |i: usize| rows.iter().map(|r| r[i].len()).max().unwrap_or(0);
        let (a, b, c) = (width(0), width(1), width(2));
        o += "\n// Virtual tables\n";
        for [class, offset, slot, function] in &rows {
            let _ = writeln!(o, "// {class:<a$}  {offset:<b$}  {slot:<c$}  {function}");
        }
    }
    o
}

/// One function, with the globals it uses.
pub fn render_function(m: &Model, f: &Function) -> String {
    let globals = declare_globals(m, std::slice::from_ref(f));
    let gap = if globals.is_empty() { "" } else { "\n" };
    format!("{globals}{gap}{}", function_body_for(m, f))
}

pub fn render(m: &Model) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "// {}\n// SHA-256 {}\n// Pseudocode recovered by {}; it is not meant to be compiled.", m.title(), m.sha256, m.generator);
    for d in &m.diagnostics {
        let _ = writeln!(o, "// Note: {d}");
    }
    for t in &m.types {
        if t.kind == "enum" {
            let _ = writeln!(o, "\nenum {} {{", t.name);
            for (n, v) in &t.values {
                let _ = writeln!(o, "    {n} = {v},");
            }
        } else {
            let _ = writeln!(o, "\n{} {} {{ // {} bytes", t.kind, t.name, t.size);
            for f in &t.fields {
                let _ = writeln!(o, "    {}; // offset {}", declare(&Variable { name: f.name.clone(), ty: f.ty.clone() }), f.offset);
            }
        }
        let _ = writeln!(o, "}};");
    }
    let globals = declare_globals(m, &m.functions);
    if !globals.is_empty() {
        let _ = write!(o, "\n{globals}");
    }
    o += &virtual_tables(m);
    let layout = crate::ioctl::Layout::for_model(m);
    for f in &m.functions {
        let _ = writeln!(o, "\n// {:#x}, {} bytes, recovery: {}", f.address, f.size, f.recovery);
        if let Some(d) = &f.demangled {
            let _ = writeln!(o, "// {d}");
        }
        for w in &f.warnings {
            let _ = writeln!(o, "// Warning: {w}");
        }
        if f.parameters_may_be_missing {
            // The first call is the one that the note is about.
            let what = match crate::forward::unknown_call_target(&f.body, &Default::default()) {
                Some(Some(name)) => format!("the call of {name}"),
                Some(None) => "the call through a pointer".into(),
                None => "its first call".into(),
            };
            let _ = writeln!(o, "// Parameters may be missing, here and in {what}: nothing in this file shows what it takes.");
        }
        if f.body.is_empty() {
            let _ = writeln!(o, "{};", signature(f));
            continue;
        }
        let _ = writeln!(o, "{}\n{{", signature(f));
        for l in &f.locals {
            let _ = writeln!(o, "    {};", declare(l));
        }
        block(&f.body, 1, layout, &mut o);
        let _ = writeln!(o, "}}");
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parentheses_only_where_needed() {
        let l = crate::clift::lift("void f(void)\n{\n x = (a + b) * c - (d - e);\n y = -(a + 1) & ~b;\n z = *(int4 *)(p + 4);\n}").unwrap();
        let s: Vec<String> = l.body.iter().map(simple).collect();
        assert_eq!(s, ["x = (a + b) * c - (d - e)", "y = -(a + 1) & ~b", "z = *(int32_t *)(p + 4)"]);
    }
}
