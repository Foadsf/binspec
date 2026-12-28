//! PlantUML: component, class and call diagrams, and one activity diagram per function.

use super::c;
use crate::clift::diverges;
use crate::ir::*;
use std::collections::BTreeMap;
use std::fmt::Write;

/// Diagrams with more edges than this are of no use to a reader and take Graphviz minutes.
const MAX_EDGES: usize = 500;

/// Text that PlantUML shows literally.
fn text(s: &str) -> String {
    let mut o = String::new();
    let mut last = ' ';
    for c in s.chars() {
        match c {
            '\\' => o.push_str("<U+005C>"),
            '\n' => o.push(' '),
            // Creole markup: **bold**, //italic//, __underline__, <tags>, [[links]], ~escapes...
            '*' | '/' | '_' | '-' | '"' | '[' | '{' | '~' | '.' | '=' | '#' if c == last => {
                let _ = write!(o, "<U+{:04X}>", c as u32);
                last = ' ';
                continue;
            }
            '<' | '~' | '|' | ';' | '%' | '$' | '!' | '@' | '\'' => {
                let _ = write!(o, "<U+{:04X}>", c as u32);
            }
            c if c.is_control() => o.push(' '),
            c => o.push(c),
        }
        last = c;
    }
    o
}

/// Text inside the parentheses of a condition, with balanced parentheses.
fn condition(e: &Expr) -> String {
    let s = clip(&text(&c::expr(e)));
    let mut depth = 0usize;
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '(' => {
                depth += 1;
                out.push(ch);
            }
            ')' if depth > 0 => {
                depth -= 1;
                out.push(ch);
            }
            ')' => out.push_str("<U+0029>"),
            _ => out.push(ch),
        }
    }
    for _ in 0..depth {
        out.push(')');
    }
    out
}

fn clip(s: &str) -> String {
    if s.chars().count() <= 400 {
        return s.to_string();
    }
    // Never cut an escape in half.
    let t: String = s.chars().take(400).collect();
    let end = t.rfind("<U+").filter(|&i| !t[i..].contains('>')).unwrap_or(t.len());
    format!("{} ...", &t[..end])
}

fn action(s: &str, pad: &str, o: &mut String) {
    let _ = writeln!(o, "{pad}:{};", clip(&text(s)));
}

fn jump(s: &str, pad: &str, o: &mut String) {
    let _ = writeln!(o, "{pad}#LightYellow:{};\n{pad}detach", text(s));
}

#[derive(Clone, Copy, PartialEq)]
enum Inside {
    Nothing,
    Loop,
    Switch,
}

fn activity(body: &[Stmt], inside: Inside, depth: usize, o: &mut String) {
    let pad = "  ".repeat(depth);
    for s in body {
        match s {
            Stmt::If { condition: c, then, otherwise } => {
                let _ = writeln!(o, "{pad}if ({}) then (yes)", condition(c));
                activity(then, inside, depth + 1, o);
                if !otherwise.is_empty() {
                    let _ = writeln!(o, "{pad}else (no)");
                    activity(otherwise, inside, depth + 1, o);
                }
                let _ = writeln!(o, "{pad}endif");
            }
            Stmt::While { condition: c, body } => {
                let _ = writeln!(o, "{pad}while ({}) is (yes)", condition(c));
                activity(body, Inside::Loop, depth + 1, o);
                let _ = writeln!(o, "{pad}endwhile (no)");
            }
            Stmt::DoWhile { body, condition: c } => {
                let _ = writeln!(o, "{pad}repeat");
                if body.is_empty() {
                    let _ = writeln!(o, "{pad}  :do nothing;");
                }
                activity(body, Inside::Loop, depth + 1, o);
                let _ = writeln!(o, "{pad}repeat while ({}) is (yes) not (no)", condition(c));
            }
            Stmt::Switch { value, cases } => {
                let _ = writeln!(o, "{pad}switch ({})", condition(value));
                for c in cases {
                    let v: Vec<String> = c.values.iter().map(c::expr).collect();
                    let _ = writeln!(o, "{pad}case ({})", if v.is_empty() { "default".into() } else { clip(&text(&v.join(", "))) });
                    if c.body.is_empty() && !c.falls_through {
                        let _ = writeln!(o, "{pad}  :do nothing;");
                    }
                    activity(&c.body, Inside::Switch, depth + 1, o);
                    if c.falls_through && !diverges(&c.body) {
                        jump("continue with the next case", &format!("{pad}  "), o);
                    }
                }
                if cases.is_empty() {
                    let _ = writeln!(o, "{pad}case (default)\n{pad}  :do nothing;");
                }
                let _ = writeln!(o, "{pad}endswitch");
            }
            Stmt::Return(_) => {
                action(&c::simple(s), &pad, o);
                let _ = writeln!(o, "{pad}stop");
            }
            Stmt::Break if inside == Inside::Loop => {
                let _ = writeln!(o, "{pad}break");
            }
            Stmt::Break => jump(if inside == Inside::Switch { "leave the switch" } else { "break" }, &pad, o),
            Stmt::Continue => jump("next iteration", &pad, o),
            Stmt::Goto(l) => jump(&format!("go to {l}"), &pad, o),
            Stmt::Label(l) => {
                let _ = writeln!(o, "{pad}#LightYellow:{}:;", text(l));
            }
            s => action(&c::simple(s), &pad, o),
        }
    }
}

fn start(o: &mut String, name: &str, title: &str) {
    let safe: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' }).take(80).collect();
    let _ = writeln!(o, "@startuml {safe}\ntitle {}", clip(&text(title)));
}

fn member(v: &str) -> String {
    text(v).replace(['{', '}'], " ")
}

/// Levels of a hierarchy within a class; PlantUML drops leading spaces.
fn level(depth: usize) -> String {
    if depth == 0 {
        String::new()
    } else {
        format!("{} ", "..".repeat(depth))
    }
}

fn ui_events(events: &[UiEvent], depth: usize, o: &mut String) {
    for ev in events {
        if let Some(h) = &ev.handler {
            let _ = writeln!(o, "  {{method}} {}on_{} -> {}()", level(depth), member(&ev.trigger), member(h));
        }
    }
}

fn ui_widgets(widgets: &[UiWidget], depth: usize, o: &mut String) {
    for w in widgets {
        let lbl = w.label.as_deref().unwrap_or(&w.id);
        let _ = writeln!(o, "  {{field}} {}[{}] {}", level(depth), member(&w.role), member(lbl));
        ui_events(&w.events, depth, o);
        ui_widgets(&w.children, depth + 1, o);
    }
}

fn ui_menu(items: &[UiMenuItem], depth: usize, o: &mut String) {
    for it in items.iter().filter(|i| !i.separator) {
        let keys = it.shortcut.as_ref().map_or(String::new(), |k| format!(" [{}]", member(k)));
        let handler = it.handler.as_ref().map_or(String::new(), |h| format!(" -> {}()", member(h)));
        let _ = writeln!(o, "  {{field}} {}{}{keys}{handler}", level(depth), member(&it.label));
        ui_menu(&it.children, depth + 1, o);
    }
}

pub fn render(m: &Model) -> String {
    let mut o = format!("' {}\n' SHA-256 {}\n' Generated by {}\n", m.title(), m.sha256, m.generator);
    for d in &m.diagnostics {
        let _ = writeln!(o, "' Note: {}", d.replace('\n', " "));
    }
    let mut libraries: BTreeMap<&str, Vec<&Import>> = m.libraries.iter().map(|l| (l.as_str(), Vec::new())).collect();
    for i in &m.imports {
        libraries.entry(i.library.as_deref().unwrap_or("External")).or_default().push(i);
    }

    let _ = writeln!(o);
    start(&mut o, "architecture", &m.title());
    if let Some(d) = &m.data {
        let _ = writeln!(o, "artifact \"File, {} bytes\" as file {{", m.size);
        for (i, r) in d.regions.iter().enumerate() {
            let _ = writeln!(o, "  rectangle \"{}\\n{:#x}, {} bytes\\nentropy {:.2}\" as r{i}", text(&r.class), r.offset, r.size, r.entropy);
        }
        for (i, s) in d.signatures.iter().enumerate() {
            let _ = writeln!(o, "  file \"{}\\nat {:#x}\" as s{i}", text(&s.format), s.offset);
        }
        let _ = writeln!(o, "}}\n@enduml");
        return o;
    }
    if m.kind == "archive" {
        let _ = writeln!(o, "package \"archive\" {{");
        for (i, x) in m.members.iter().enumerate() {
            let _ = writeln!(o, "  artifact \"{}\\n{} bytes\" as a{i}", text(&x.name), x.size);
        }
        let _ = writeln!(o, "}}\n@enduml");
        return o;
    }
    let _ = writeln!(o, "component \"Program\\n{} functions\" as program", m.functions.len());
    let _ = writeln!(o, "note bottom of program\n  |= section |= address |= bytes |= access |");
    for s in &m.sections {
        let access = format!("r{}{}", if s.writable { "w" } else { "-" }, if s.executable { "x" } else { "-" });
        let _ = writeln!(o, "  | {} | {:#x} | {} | {access} |", text(&s.name), s.address, s.size);
    }
    let _ = writeln!(o, "end note");
    for (i, (l, list)) in libraries.iter().enumerate() {
        let funcs = list.iter().filter(|x| x.kind != "data").count();
        let data = list.len() - funcs;
        let label = match (funcs, data) {
            (f, 0) => format!("uses {f} functions"),
            (0, d) => format!("uses {d} data symbols"),
            (f, d) => format!("uses {f} functions, {d} data"),
        };
        let _ = writeln!(o, "component \"{}\" as l{i}\nprogram ..> l{i} : {label}", text(l));
    }
    let exports: Vec<&Export> = m.exports.iter().filter(|e| e.kind == "function").collect();
    if !exports.is_empty() {
        let _ = writeln!(o, "interface \"exports\\n{} functions\" as exports\nprogram - exports", exports.len());
    }
    let _ = writeln!(o, "@enduml\n");

    start(&mut o, "interfaces", "Functions and data");
    let _ = writeln!(o, "hide empty members\nclass Program {{");
    for g in &m.globals {
        let _ = writeln!(o, "  {{field}} -{} : {}", member(&g.name), member(&g.ty));
    }
    for f in &m.functions {
        let ps: Vec<String> = f.parameters.iter().map(|p| format!("{} : {}", member(&p.name), member(&p.ty))).collect();
        let _ = writeln!(
            o,
            "  {{method}} {}{}({}) : {}",
            if f.exported || f.entry_point { "+" } else { "-" },
            member(&f.name),
            ps.join(", "),
            member(&f.returns)
        );
    }
    let _ = writeln!(o, "}}");
    for (i, (l, list)) in libraries.iter().enumerate().filter(|l| !l.1 .1.is_empty()) {
        let _ = writeln!(o, "interface \"{}\" as l{i} {{", text(l));
        for x in list {
            if x.kind == "data" {
                let _ = writeln!(o, "  {{field}} +{}", member(&x.name));
            } else {
                let ps: Vec<String> = x.parameters.iter().map(|p| member(p)).collect();
                let r = x.returns.as_ref().map_or(String::new(), |r| format!(" : {}", member(r)));
                let _ = writeln!(o, "  {{method}} +{}({}){r}", member(&x.name), ps.join(", "));
            }
        }
        let _ = writeln!(o, "}}\nProgram ..> l{i} : <<use>>");
    }
    let ids: BTreeMap<&str, usize> = m.types.iter().enumerate().map(|(i, t)| (t.name.as_str(), i)).collect();
    for (i, t) in m.types.iter().enumerate() {
        if t.kind == "enum" {
            let _ = writeln!(o, "enum \"{}\" as t{i} {{", text(&t.name));
            for (n, v) in &t.values {
                let _ = writeln!(o, "  {{field}} {} = {v}", member(n));
            }
        } else {
            let _ = writeln!(o, "class \"{}\" as t{i} <<{}>> {{", text(&t.name), t.kind);
            for f in &t.fields {
                let _ = writeln!(o, "  {{field}} {} : {} at {}", member(&f.name), member(&f.ty), f.offset);
            }
        }
        let _ = writeln!(o, "}}");
        for f in &t.fields {
            let mut base = f.ty.split(['*', '[', '(']).next().unwrap_or("").trim();
            loop {
                let next = base
                    .strip_prefix("const ")
                    .or_else(|| base.strip_prefix("volatile "))
                    .or_else(|| base.strip_prefix("struct "))
                    .or_else(|| base.strip_prefix("union "))
                    .or_else(|| base.strip_prefix("enum "));
                match next {
                    Some(rest) => base = rest.trim_start(),
                    None => break,
                }
            }
            if let Some(j) = ids.get(base) {
                let _ = writeln!(o, "t{i} {} t{j} : {}", if f.ty.contains('*') { "-->" } else { "*--" }, text(&f.name));
            }
        }
    }
    let vt_ids: BTreeMap<&str, usize> = m.vtables.iter().enumerate().map(|(i, vt)| (vt.class.as_str(), i)).collect();
    for (i, vt) in m.vtables.iter().enumerate() {
        let _ = writeln!(o, "class \"vtable: {}\" as vt{i} <<vtable>> {{", text(&vt.class));
        for (slot, meth) in vt.methods.iter().enumerate() {
            let _ = writeln!(o, "  {{method}} [{slot}] {}()", member(meth));
        }
        let _ = writeln!(o, "}}");
        if let Some(j) = ids.get(vt.class.as_str()) {
            let _ = writeln!(o, "t{j} ..> vt{i} : vtable");
        }
        for base in &vt.bases {
            if let Some(&b) = vt_ids.get(base.as_str()) {
                let _ = writeln!(o, "vt{b} <|-- vt{i}");
            }
            if let (Some(&b), Some(&d)) = (ids.get(base.as_str()), ids.get(vt.class.as_str())) {
                let _ = writeln!(o, "t{b} <|-- t{d}");
            }
        }
    }
    let _ = writeln!(o, "@enduml");

    let edges: usize = m.functions.iter().map(|f| f.calls.len()).sum();
    if edges > MAX_EDGES {
        let _ = writeln!(o, "\n' The call graph has {edges} edges and is left out; --format mermaid contains it.");
    } else if edges > 0 {
        let _ = writeln!(o);
        start(&mut o, "calls", "Call graph");
        let ids: BTreeMap<&str, usize> = m.functions.iter().enumerate().map(|(i, f)| (f.name.as_str(), i)).collect();
        for (i, f) in m.functions.iter().enumerate() {
            let _ = writeln!(o, "rectangle \"{}\" as f{i}", text(&f.name));
        }
        for (i, f) in m.functions.iter().enumerate() {
            for j in f.calls.iter().filter_map(|n| ids.get(n.as_str())) {
                let _ = writeln!(o, "f{i} --> f{j}");
            }
        }
        let _ = writeln!(o, "@enduml");
    }

    for f in m.functions.iter().filter(|f| !f.body.is_empty()) {
        let _ = writeln!(o);
        start(&mut o, &format!("function_{}_{:x}", f.name, f.address), &c::signature(f));
        let _ = writeln!(o, "start");
        activity(&f.body, Inside::Nothing, 0, &mut o);
        if !diverges(&f.body) {
            let _ = writeln!(o, "stop");
        }
        let _ = writeln!(o, "@enduml");
    }
    if let Some(ui) = &m.ui {
        if !ui.views.is_empty() {
            let _ = writeln!(o);
            start(&mut o, "ui_architecture", &format!("UI / UX ({}: {})", ui.kind, ui.frameworks.join(", ")));
            for (i, v) in ui.views.iter().enumerate() {
                let _ = writeln!(o, "class \"{}\" as uv{i} <<{}>> {{", text(v.title.as_deref().unwrap_or(&v.name)), text(&v.kind));
                ui_events(&v.events, 0, &mut o);
                ui_widgets(&v.widgets, 0, &mut o);
                let _ = writeln!(o, "}}");
            }
            for (i, menu) in ui.menus.iter().enumerate() {
                let _ = writeln!(o, "class \"{}\" as um{i} <<menu>> {{", text(&menu.name));
                ui_menu(&menu.items, 0, &mut o);
                let _ = writeln!(o, "}}");
                if let Some(v) = ui.views.iter().position(|v| menu.view.as_ref() == Some(&v.id)) {
                    let _ = writeln!(o, "uv{v} --> um{i}");
                }
            }
            let _ = writeln!(o, "@enduml");
        }
        if !ui.transitions.is_empty() {
            let _ = writeln!(o);
            start(&mut o, "ux_flow", "UX Navigation Flow");
            let mut sids: BTreeMap<&str, usize> = BTreeMap::new();
            for tr in &ui.transitions {
                for end in [tr.from_view.as_str(), tr.to_view.as_str()] {
                    if !sids.contains_key(end) {
                        let id = sids.len();
                        sids.insert(end, id);
                        let _ = writeln!(o, "state \"{}\" as ux{id}", text(end));
                    }
                }
            }
            for tr in &ui.transitions {
                let a = sids[tr.from_view.as_str()];
                let b = sids[tr.to_view.as_str()];
                let _ = writeln!(o, "ux{a} --> ux{b} : {}", text(&tr.trigger));
            }
            let _ = writeln!(o, "@enduml");
        }
    }
    if let Some(s) = &m.surfaces {
        if !s.scripting_engines.is_empty() || !s.ipc_protocols.is_empty() || !s.network_endpoints.is_empty() {
            let _ = writeln!(o);
            start(&mut o, "surfaces", &format!("Application Surfaces ({} / {})", s.fabric, s.ui_observability));
            let _ = writeln!(o, "component \"Application\" as app");
            for (i, eng) in s.scripting_engines.iter().enumerate() {
                let _ = writeln!(o, "component \"Scripting: {}\" as scr{i}", text(&eng.language));
                let _ = writeln!(o, "app --> scr{i} : embeds");
            }
            for (i, ipc) in s.ipc_protocols.iter().enumerate() {
                let _ = writeln!(o, "interface \"{}\" as ipc{i}", text(&ipc.protocol));
                let _ = writeln!(o, "app -- ipc{i}");
            }
            for (i, ep) in s.network_endpoints.iter().take(16).enumerate() {
                let lbl = format!("{} {}{}", ep.method, ep.host.as_deref().unwrap_or(""), ep.path);
                let _ = writeln!(o, "cloud \"{}\" as ep{i}", clip(&text(&lbl)));
                let _ = writeln!(o, "app --> ep{i}");
            }
            let _ = writeln!(o, "@enduml");
        }
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn struct_relationships_link_c_tagged_types() {
        let mut m = crate::analyze::empty_model();
        m.kind = "executable".into();
        m.types.push(TypeDef {
            name: "node".into(),
            kind: "struct",
            size: 24,
            fields: vec![Field { name: "next".into(), ty: "struct node *".into(), offset: 0 }],
            values: Vec::new(),
        });
        let out = render(&m);
        assert!(out.contains("t0 --> t0 : next"), "{out}");
    }

    #[test]
    fn clipped_condition_balances_parentheses() {
        let nested = (0..120).fold("a".to_string(), |acc, _| format!("({acc} + 1)"));
        let l = crate::clift::lift(&format!("void f(int4 a)\n{{\n if ({nested}) return;\n}}\n")).unwrap();
        let Stmt::If { condition: cond, .. } = &l.body[0] else { panic!() };
        let rendered = condition(cond);
        assert_eq!(rendered.chars().filter(|&c| c == '(').count(), rendered.chars().filter(|&c| c == ')').count(), "{rendered}");
    }
}
