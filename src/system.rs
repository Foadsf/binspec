//! Multi-binary system linking (`binspec app --link liba.so --link libb.so`).
//!
//! Resolves cross-module imports to exports across a set of binaries and emits a unified
//! system architecture specification in SysML v2, Graphviz DOT, HTML, or JSON.

use crate::emit::sysml::quote;
use crate::ir::Model;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

pub const SYSTEM_SCHEMA: &str = "binspec-system/1";

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SystemModel {
    pub schema: String,
    pub generator: String,
    pub modules: Vec<ModuleSummary>,
    pub links: Vec<SymbolLink>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unresolved: Vec<UnresolvedImport>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ModuleSummary {
    pub name: String,
    pub sha256: String,
    pub format: String,
    pub kind: String,
    pub architecture: String,
    pub bits: u32,
    pub functions: usize,
    pub imports: usize,
    pub exports: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub libraries: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SymbolLink {
    pub from_module: String,
    pub to_module: String,
    pub symbol: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub library_hint: Option<String>,
    pub export_address: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub callers: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct UnresolvedImport {
    pub module: String,
    pub symbol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub library: Option<String>,
    pub kind: String,
}

fn lib_matches_module(lib: &str, module: &str) -> bool {
    let l = lib.rsplit(['/', '\\']).next().unwrap_or(lib).to_ascii_lowercase();
    let m = module.rsplit(['/', '\\']).next().unwrap_or(module).to_ascii_lowercase();
    l == m
        || l.starts_with(&format!("{m}."))
        || m.starts_with(&format!("{l}."))
        || l.strip_suffix(".dll").is_some_and(|s| s == m.strip_suffix(".dll").unwrap_or(&m))
}

/// Link a set of `(module_name, Model)` binaries by resolving imports against exports.
pub fn link_models(named: &[(String, &Model)]) -> SystemModel {
    let modules: Vec<ModuleSummary> = named
        .iter()
        .map(|(name, m)| ModuleSummary {
            name: name.clone(),
            sha256: m.sha256.clone(),
            format: m.format.clone(),
            kind: m.kind.clone(),
            architecture: m.architecture.clone(),
            bits: m.bits,
            functions: m.functions.len(),
            imports: m.imports.len(),
            exports: m.exports.len(),
            libraries: m.libraries.clone(),
        })
        .collect();

    // symbol_name -> list of (module_idx, export_addr, kind)
    let mut export_index: BTreeMap<&str, Vec<(usize, u64, &str)>> = BTreeMap::new();
    for (idx, (_, m)) in named.iter().enumerate() {
        for ex in &m.exports {
            export_index.entry(ex.name.as_str()).or_default().push((idx, ex.address, ex.kind));
        }
    }

    let mut links = Vec::new();
    let mut unresolved = Vec::new();

    for (from_idx, (from_name, m)) in named.iter().enumerate() {
        // Pre-index callers by imported symbol name.
        let mut callers_by_sym: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for f in &m.functions {
            for u in &f.uses {
                callers_by_sym.entry(u.as_str()).or_default().insert(f.name.as_str());
            }
        }
        for imp in &m.imports {
            let candidates = export_index
                .get(imp.name.as_str())
                .map(|v| v.iter().copied().filter(|(idx, _, _)| *idx != from_idx).collect::<Vec<_>>())
                .unwrap_or_default();
            let chosen = if let Some(lib) = imp.library.as_deref() {
                candidates
                    .iter()
                    .copied()
                    .find(|(idx, _, _)| lib_matches_module(lib, &named[*idx].0))
                    .or_else(|| candidates.first().copied())
            } else {
                candidates.first().copied()
            };
            if let Some((to_idx, addr, ekind)) = chosen {
                let callers = callers_by_sym
                    .get(imp.name.as_str())
                    .map(|s| s.iter().map(|&c| c.to_string()).collect())
                    .unwrap_or_default();
                links.push(SymbolLink {
                    from_module: from_name.clone(),
                    to_module: named[to_idx].0.clone(),
                    symbol: imp.name.clone(),
                    kind: ekind.to_string(),
                    library_hint: imp.library.clone(),
                    export_address: format!("{addr:#x}"),
                    callers,
                });
            } else {
                unresolved.push(UnresolvedImport {
                    module: from_name.clone(),
                    symbol: imp.name.clone(),
                    library: imp.library.clone(),
                    kind: imp.kind.to_string(),
                });
            }
        }
    }

    links.sort_by(|a, b| (&a.from_module, &a.to_module, &a.symbol).cmp(&(&b.from_module, &b.to_module, &b.symbol)));
    unresolved.sort_by(|a, b| (&a.module, &a.library, &a.symbol).cmp(&(&b.module, &b.library, &b.symbol)));

    SystemModel {
        schema: SYSTEM_SCHEMA.into(),
        generator: format!("binspec {}", env!("CARGO_PKG_VERSION")),
        modules,
        links,
        unresolved,
    }
}

fn sysml_str(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if c.is_control() => o.push(' '),
            c => o.push(c),
        }
    }
    o + "\""
}

/// Emit a strict SysML v2 multi-binary system architecture package.
pub fn render_sysml(sys: &SystemModel) -> String {
    let count = |n: usize, noun: &str| format!("{n} {noun}{}", if n == 1 { "" } else { "s" });
    let mut o = String::new();
    let _ = writeln!(o, "package {} {{", quote("binspec system"));
    let _ = writeln!(
        o,
        "    doc /* Multi-binary system specification: {}, {}, {}. Generated by {}. */",
        count(sys.modules.len(), "module"),
        count(sys.links.len(), "resolved cross-module link"),
        count(sys.unresolved.len(), "unresolved import"),
        sys.generator
    );
    let _ = writeln!(o, "    private import ScalarValues::*;\n");

    let mut mod_ids: BTreeMap<&str, String> = BTreeMap::new();
    for (i, m) in sys.modules.iter().enumerate() {
        mod_ids.insert(m.name.as_str(), format!("Module_{}", i + 1));
    }

    // Group resolved links by (from, to) pair.
    let mut pair_syms: BTreeMap<(&str, &str), Vec<&SymbolLink>> = BTreeMap::new();
    let mut provided_by: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for l in &sys.links {
        pair_syms.entry((l.from_module.as_str(), l.to_module.as_str())).or_default().push(l);
        provided_by.entry(l.to_module.as_str()).or_default().insert(l.symbol.as_str());
    }

    for (i, m) in sys.modules.iter().enumerate() {
        let def_name = &mod_ids[m.name.as_str()];
        let _ = writeln!(o, "    package {} {{", quote(&format!("{} exports", m.name)));
        let syms = provided_by.get(m.name.as_str());
        if let Some(syms) = syms {
            for sym in syms {
                let _ = writeln!(o, "        action def {};", quote(sym));
            }
        }
        let _ = writeln!(o, "        port def Provided {{");
        if let Some(syms) = syms {
            for sym in syms {
                let _ = writeln!(o, "            ref action {} : {};", quote(&format!("call {sym}")), quote(sym));
            }
        }
        let _ = writeln!(o, "        }}");
        let _ = writeln!(o, "    }}");

        let _ = writeln!(o, "    part def {def_name} {{");
        let _ = writeln!(o, "        doc /* {} ({} {}, {}, {} bits, SHA-256 {}). */", m.name, m.format, m.kind, m.architecture, m.bits, &m.sha256[..m.sha256.len().min(12)]);
        let _ = writeln!(o, "        attribute moduleName : String = {};", sysml_str(&m.name));
        let _ = writeln!(o, "        attribute functionCount : Integer = {};", m.functions);
        let _ = writeln!(o, "        port provides : {}::Provided;", quote(&format!("{} exports", m.name)));
        for (j, other) in sys.modules.iter().enumerate() {
            if i != j && pair_syms.contains_key(&(m.name.as_str(), other.name.as_str())) {
                let _ = writeln!(
                    o,
                    "        port {} : ~{}::Provided;",
                    quote(&format!("uses {}", other.name)),
                    quote(&format!("{} exports", other.name))
                );
            }
        }
        let _ = writeln!(o, "    }}\n");
    }

    let _ = writeln!(o, "    part def LinkedSystem {{");
    for (i, m) in sys.modules.iter().enumerate() {
        let def_name = &mod_ids[m.name.as_str()];
        let _ = writeln!(o, "        part {} : {def_name};", format!("m{}", i + 1));
    }
    let idx_of: BTreeMap<&str, usize> = sys.modules.iter().enumerate().map(|(i, m)| (m.name.as_str(), i + 1)).collect();
    for ((from, to), syms) in &pair_syms {
        let fi = idx_of[from];
        let ti = idx_of[to];
        let _ = writeln!(
            o,
            "        connect m{fi}.{} to m{ti}.provides {{ doc /* {} */ }}",
            quote(&format!("uses {to}")),
            count(syms.len(), "linked symbol")
        );
    }
    let _ = writeln!(o, "    }}");
    let _ = writeln!(o, "}}");
    o
}

/// Emit a Graphviz DOT graph of linked modules and cross-module symbol dependencies.
pub fn render_dot(sys: &SystemModel) -> String {
    let mut o = format!("// binspec multi-binary system ({} modules, {} links)\n", sys.modules.len(), sys.links.len());
    let _ = writeln!(o, "digraph binspec_system {{");
    let _ = writeln!(o, "  rankdir=LR;");
    let _ = writeln!(o, "  node [fontname=\"Helvetica\", fontsize=10, shape=box, style=\"rounded,filled\", fillcolor=\"#eef3f8\"];");
    let _ = writeln!(o, "  edge [fontname=\"Helvetica\", fontsize=9];");
    let mut ids: BTreeMap<&str, usize> = BTreeMap::new();
    for (i, m) in sys.modules.iter().enumerate() {
        ids.insert(m.name.as_str(), i);
        let label = format!("{}\\n{} {} ({})\\n{} fns / {} exports", m.name, m.format, m.kind, m.architecture, m.functions, m.exports);
        let _ = writeln!(o, "  m{i} [label=\"{}\"];", label.replace('"', "\\\""));
    }
    let mut edges: BTreeMap<(usize, usize), Vec<&str>> = BTreeMap::new();
    for l in &sys.links {
        if let (Some(&a), Some(&b)) = (ids.get(l.from_module.as_str()), ids.get(l.to_module.as_str())) {
            edges.entry((a, b)).or_default().push(l.symbol.as_str());
        }
    }
    for ((a, b), syms) in edges {
        let preview = if syms.len() <= 4 {
            syms.join(", ")
        } else {
            format!("{}, ... ({} total)", syms[..3].join(", "), syms.len())
        };
        let _ = writeln!(o, "  m{a} -> m{b} [label=\"{}\"];", preview.replace('"', "\\\""));
    }
    let _ = writeln!(o, "}}");
    o
}

fn esc_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Emit a self-contained HTML report for a linked multi-binary system.
pub fn render_html(sys: &SystemModel) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "<!DOCTYPE html>\n<html lang=\"en\">\n<head><meta charset=\"utf-8\"><title>binspec system link</title>");
    let _ = writeln!(
        o,
        "<style>body{{font-family:system-ui,sans-serif;margin:0;background:#f5f7fa;color:#182430}}header{{background:#123a63;color:#fff;padding:16px 24px}}main{{padding:16px 24px}}table{{width:100%;border-collapse:collapse;background:#fff;margin-bottom:20px}}th,td{{padding:8px 10px;border:1px solid #d8e1eb;text-align:left}}th{{background:#eef3f8;color:#123a63}}code{{font-family:ui-monospace,Consolas,monospace}}</style></head><body>"
    );
    let _ = writeln!(
        o,
        "<header><h1>binspec multi-binary system</h1><div>{} modules | {} resolved links | {} unresolved external imports</div></header><main>",
        sys.modules.len(),
        sys.links.len(),
        sys.unresolved.len()
    );
    let _ = writeln!(o, "<h2>Modules</h2><table><thead><tr><th>Module</th><th>Format</th><th>Kind</th><th>Arch</th><th>Functions</th><th>Imports</th><th>Exports</th></tr></thead><tbody>");
    for m in &sys.modules {
        let _ = writeln!(
            o,
            "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{} ({}-bit)</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc_html(&m.name),
            esc_html(&m.format),
            esc_html(&m.kind),
            esc_html(&m.architecture),
            m.bits,
            m.functions,
            m.imports,
            m.exports
        );
    }
    let _ = writeln!(o, "</tbody></table><h2>Resolved Cross-Module Links ({})</h2><table><thead><tr><th>From</th><th>To</th><th>Symbol</th><th>Kind</th><th>Export Addr</th><th>Callers</th></tr></thead><tbody>", sys.links.len());
    for l in &sys.links {
        let _ = writeln!(
            o,
            "<tr><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td><td>{}</td><td><code>{}</code></td><td><code>{}</code></td></tr>",
            esc_html(&l.from_module),
            esc_html(&l.to_module),
            esc_html(&l.symbol),
            esc_html(&l.kind),
            esc_html(&l.export_address),
            esc_html(&l.callers.join(", "))
        );
    }
    let _ = writeln!(o, "</tbody></table></main></body></html>");
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{Export, Import};

    #[test]
    fn links_imports_to_companion_exports_and_renders_all_formats() {
        let mut app = crate::analyze::empty_model();
        app.format = "ELF".into();
        app.kind = "executable".into();
        app.architecture = "x86_64".into();
        app.bits = 64;
        app.sha256 = "111111111111".into();
        app.imports.push(Import {
            library: Some("libmath.so.1".into()),
            name: "fast_crc".into(),
            kind: "function",
            demangled: None,
            returns: Some("uint32_t".into()),
            parameters: vec!["void *".into()],
            arity: Some(1),
        });
        app.imports.push(Import {
            library: Some("libc.so.6".into()),
            name: "puts".into(),
            kind: "function",
            demangled: None,
            returns: Some("int32_t".into()),
            parameters: vec!["char *".into()],
            arity: Some(1),
        });

        let mut lib = crate::analyze::empty_model();
        lib.format = "ELF".into();
        lib.kind = "shared_library".into();
        lib.architecture = "x86_64".into();
        lib.bits = 64;
        lib.sha256 = "222222222222".into();
        lib.exports.push(Export {
            name: "fast_crc".into(),
            address: 0x1200,
            kind: "function",
            function: Some("fast_crc".into()),
        });

        let sys = link_models(&[("app".into(), &app), ("libmath.so".into(), &lib)]);
        assert_eq!(sys.links.len(), 1);
        assert_eq!(sys.links[0].from_module, "app");
        assert_eq!(sys.links[0].to_module, "libmath.so");
        assert_eq!(sys.links[0].symbol, "fast_crc");
        assert_eq!(sys.unresolved.len(), 1);
        assert_eq!(sys.unresolved[0].symbol, "puts");

        let sysml = render_sysml(&sys);
        assert!(
            sysml.contains("2 modules, 1 resolved cross-module link, 1 unresolved import."),
            "{sysml}"
        );
        assert!(sysml.contains("/* 1 linked symbol */"), "{sysml}");
        let standalone = render_sysml(&link_models(&[("app".into(), &app)]));
        assert!(
            standalone.contains("1 module, 0 resolved cross-module links, 2 unresolved imports."),
            "{standalone}"
        );
        assert!(sysml.contains("part def LinkedSystem"), "{sysml}");
        assert!(sysml.contains("connect m1.'uses libmath.so' to m2.provides"), "{sysml}");
        let dot = render_dot(&sys);
        assert!(dot.contains("m0 -> m1 [label=\"fast_crc\"]"), "{dot}");
        let html = render_html(&sys);
        assert!(html.contains("fast_crc") && html.contains("libmath.so"), "{html}");
    }
}
