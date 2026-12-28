//! Graphviz DOT emitter for call graphs, library boundaries, globals, and C++ vtables.

use crate::ir::Model;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            c => out.push(c),
        }
    }
    out
}

pub fn render(m: &Model) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "// {} (SHA-256 {})", m.title(), &m.sha256[..m.sha256.len().min(16)]);
    let _ = writeln!(o, "digraph binspec {{");
    let _ = writeln!(o, "  rankdir=LR;");
    let _ = writeln!(o, "  graph [fontname=\"Helvetica\", fontsize=11, pad=0.3];");
    let _ = writeln!(o, "  node [fontname=\"Helvetica\", fontsize=10, style=filled];");
    let _ = writeln!(o, "  edge [fontname=\"Helvetica\", fontsize=9];");

    let mut fn_ids: BTreeMap<&str, String> = BTreeMap::new();
    let mut imp_ids: BTreeMap<&str, String> = BTreeMap::new();
    let mut glob_ids: BTreeMap<&str, String> = BTreeMap::new();

    let _ = writeln!(o, "  subgraph cluster_program {{");
    let _ = writeln!(o, "    label=\"{}\";", escape(&m.title()));
    let _ = writeln!(o, "    style=rounded;");
    let _ = writeln!(o, "    color=\"#123a63\";");

    for (idx, f) in m.functions.iter().enumerate() {
        let id = format!("f{idx}");
        let label = format!("{}\\n{:#x} (cc={}, {}i)", f.name, f.address, f.cyclomatic_complexity, f.instructions);
        let fill = match f.recovery {
            "complete" => "#e8f1fa",
            "partial" => "#fff4dc",
            _ => "#fde4e4",
        };
        let border = if f.entry_point { "#0c7a6b" } else { "#2f5d8a" };
        let peripheries = if f.entry_point || f.exported { 2 } else { 1 };
        let _ =
            writeln!(o, "    {id} [label=\"{}\", shape=box, fillcolor=\"{fill}\", color=\"{border}\", peripheries={peripheries}];", escape(&label));
        fn_ids.insert(f.name.as_str(), id);
    }

    for (idx, g) in m.globals.iter().enumerate() {
        let id = format!("g{idx}");
        let label = format!("{}\\n{}", g.name, g.ty);
        let _ = writeln!(o, "    {id} [label=\"{}\", shape=ellipse, fillcolor=\"#f4f6f8\", color=\"#5b6e82\"];", escape(&label));
        glob_ids.insert(g.name.as_str(), id);
    }

    for (idx, vt) in m.vtables.iter().enumerate() {
        let id = format!("v{idx}");
        let label = format!("vtable: {}\\n{:#x}", vt.class, vt.address);
        let _ = writeln!(o, "    {id} [label=\"{}\", shape=component, fillcolor=\"#eef7f5\", color=\"#0c7a6b\"];", escape(&label));
    }
    let _ = writeln!(o, "  }}");

    let mut by_lib: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (idx, imp) in m.imports.iter().enumerate() {
        let lib = imp.library.as_deref().unwrap_or("external");
        by_lib.entry(lib).or_default().push(idx);
    }
    for (cidx, (lib, indices)) in by_lib.into_iter().enumerate() {
        let _ = writeln!(o, "  subgraph cluster_lib_{cidx} {{");
        let _ = writeln!(o, "    label=\"{}\";", escape(lib));
        let _ = writeln!(o, "    style=dashed;");
        let _ = writeln!(o, "    color=\"#5b6e82\";");
        for idx in indices {
            let imp = &m.imports[idx];
            let id = format!("i{idx}");
            let shape = if imp.kind == "data" { "cylinder" } else { "box" };
            let fill = if imp.kind == "data" { "#f7efe6" } else { "#f2f4f7" };
            let _ = writeln!(o, "    {id} [label=\"{}\", shape={shape}, fillcolor=\"{fill}\", color=\"#5b6e82\"];", escape(&imp.name));
            imp_ids.insert(imp.name.as_str(), id);
        }
        let _ = writeln!(o, "  }}");
    }

    // Call edges and global data-flow edges.
    for f in &m.functions {
        let Some(from) = fn_ids.get(f.name.as_str()) else { continue };
        for callee in &f.calls {
            if let Some(to) = fn_ids.get(callee.as_str()) {
                let _ = writeln!(o, "  {from} -> {to} [color=\"#123a63\"];");
            }
        }
        for imp in &f.uses {
            if let Some(to) = imp_ids.get(imp.as_str()) {
                let _ = writeln!(o, "  {from} -> {to} [color=\"#2f5d8a\", style=dashed];");
            }
        }
        let mut seen_g = BTreeSet::new();
        for g in &f.globals {
            if seen_g.insert(g.name.as_str()) {
                if let Some(to) = glob_ids.get(g.name.as_str()) {
                    let _ = writeln!(o, "  {from} -> {to} [color=\"#b86e18\", style=dotted];");
                }
            }
        }
    }

    for (idx, vt) in m.vtables.iter().enumerate() {
        let from = format!("v{idx}");
        for (slot, meth) in vt.methods.iter().enumerate() {
            if let Some(to) = fn_ids.get(meth.as_str()) {
                let _ = writeln!(o, "  {from} -> {to} [label=\"[{slot}]\", color=\"#0c7a6b\", style=dashed];");
            }
        }
    }

    let _ = writeln!(o, "}}");
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::*;

    #[test]
    fn dot_renders_functions_imports_and_vtables() {
        let mut m = crate::analyze::empty_model();
        m.format = "ELF".into();
        m.kind = "executable".into();
        m.architecture = "x86_64".into();
        m.sha256 = "0123456789abcdef0123456789abcdef".into();
        m.imports.push(Import {
            library: Some("libc.so.6".into()),
            name: "puts".into(),
            kind: "function",
            demangled: None,
            returns: Some("int32_t".into()),
            parameters: vec!["char *".into()],
            arity: Some(1),
        });
        m.imports.push(Import {
            library: Some("libc.so.6".into()),
            name: "stderr".into(),
            kind: "data",
            demangled: None,
            returns: None,
            parameters: Vec::new(),
            arity: None,
        });
        m.functions.push(Function {
            name: "main".into(),
            demangled: None,
            source: None,
            recognized: None,
            address: 0x1000,
            size: 32,
            instructions: 8,
            cyclomatic_complexity: 2,
            found_by: "symbol",
            entry_point: true,
            exported: false,
            never_returns: false,
            recovery: "complete",
            warnings: Vec::new(),
            returns: "int32_t".into(),
            parameters: Vec::new(),
            declared: None,
            locals: Vec::new(),
            globals: Vec::new(),
            calls: Vec::new(),
            uses: vec!["puts".into()],
            calls_through_pointers: false,
            strings: Vec::new(),
            body: Vec::new(),
        });
        m.vtables.push(Vtable {
            class: "Shape".into(),
            address: 0x4000,
            bases: Vec::new(),
            methods: vec!["main".into()],
            unit: None,
            instance_size: None,
            named_methods: Vec::new(),
        });
        let out = render(&m);
        assert!(out.starts_with("// ELF executable (x86_64)"));
        assert!(out.contains("digraph binspec {"));
        assert!(out.contains("shape=cylinder"));
        assert!(out.contains("f0 -> i0"));
        assert!(out.contains("v0 -> f0"));
    }
}
