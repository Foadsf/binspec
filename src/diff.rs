//! Semantic diff between two recovered `Model` specifications.
//!
//! Compares metadata, libraries, sections, imports, exports, data types, globals, and functions
//! (matching by symbol name, stripped structural identity, or address) and produces deterministic
//! JSON or Markdown output.

use crate::emit::c;
use crate::ir::{Declared, Function, Model, Variable};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

pub const DIFF_SCHEMA: &str = "binspec-diff/1";

#[derive(Serialize)]
pub struct Diff {
    pub schema: &'static str,
    pub generator: String,
    pub identical: bool,
    /// True when the diff contains breaking ABI, API, type-layout, UI, or CLI/IPC removals/changes.
    pub breaking: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub breaking_changes: Vec<BreakingChange>,
    /// Exported function signature changes where at least one side was guessed (not counted as breaking).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub guessed_signature_changes: Vec<GuessedSignatureChange>,
    pub before: Summary,
    pub after: Summary,
    pub libraries: ListDiff<String>,
    pub sections: ChangeSet<String, SectionChange>,
    pub imports: ChangeSet<String, ImportChange>,
    pub exports: ChangeSet<String, ExportChange>,
    pub types: ChangeSet<String, TypeChange>,
    pub globals: ChangeSet<String, GlobalChange>,
    pub functions: FunctionDiff,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui: Option<UiDiff>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub surfaces: Option<SurfaceDiff>,
}

#[derive(Serialize)]
pub struct BreakingChange {
    pub category: &'static str,
    pub target: String,
    pub detail: String,
}

#[derive(Serialize)]
pub struct GuessedSignatureChange {
    pub target: String,
    pub before: String,
    pub after: String,
    pub before_from: &'static str,
    pub after_from: &'static str,
    pub detail: String,
}

#[derive(Serialize, Default)]
pub struct SurfaceDiff {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cli_flags_added: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cli_flags_removed: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ipc_added: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ipc_removed: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub endpoints_added: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub endpoints_removed: Vec<String>,
}

#[derive(Serialize, Default)]
pub struct UiDiff {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind_before: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind_after: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub views_added: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub views_removed: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub shortcuts_added: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub shortcuts_removed: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub menus_added: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub menus_removed: Vec<String>,
}

#[derive(Serialize)]
pub struct Summary {
    pub sha256: String,
    pub size: u64,
    pub kind: String,
    pub format: String,
    pub os: String,
    pub architecture: String,
    pub bits: u32,
    pub endianness: &'static str,
    pub stripped: bool,
    pub functions: usize,
    pub imports: usize,
    pub exports: usize,
    pub types: usize,
    pub globals: usize,
}

#[derive(Serialize, Default)]
pub struct ListDiff<T> {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub added: Vec<T>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub removed: Vec<T>,
}

#[derive(Serialize)]
pub struct ChangeSet<A, C> {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub added: Vec<A>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub removed: Vec<A>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub changed: Vec<C>,
}

impl<A, C> Default for ChangeSet<A, C> {
    fn default() -> Self {
        Self { added: Vec::new(), removed: Vec::new(), changed: Vec::new() }
    }
}

#[derive(Serialize)]
pub struct SectionChange {
    pub name: String,
    pub size_before: u64,
    pub size_after: u64,
    pub writable_before: bool,
    pub writable_after: bool,
    pub executable_before: bool,
    pub executable_after: bool,
    pub entropy_before: f64,
    pub entropy_after: f64,
}

#[derive(Serialize)]
pub struct ImportChange {
    pub name: String,
    pub kind_before: &'static str,
    pub kind_after: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub library_before: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub library_after: Option<String>,
}

#[derive(Serialize)]
pub struct ExportChange {
    pub name: String,
    pub kind_before: &'static str,
    pub kind_after: &'static str,
}

#[derive(Serialize)]
pub struct TypeChange {
    pub name: String,
    pub kind_before: &'static str,
    pub kind_after: &'static str,
    pub size_before: u64,
    pub size_after: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fields_added: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fields_removed: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub values_added: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub values_removed: Vec<String>,
}

#[derive(Serialize)]
pub struct GlobalChange {
    pub name: String,
    pub type_before: String,
    pub type_after: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initial_before: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initial_after: Option<String>,
}

#[derive(Serialize)]
pub struct FunctionEntry {
    pub name: String,
    pub address: String,
    pub signature: String,
}

#[derive(Serialize)]
pub struct FunctionChange {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before_name: Option<String>,
    pub before_address: String,
    pub after_address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_before: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_after: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_from_before: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_from_after: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery_before: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery_after: Option<&'static str>,
    pub complexity_before: u64,
    pub complexity_after: u64,
    pub instructions_before: u64,
    pub instructions_after: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub calls_added: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub calls_removed: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub uses_added: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub uses_removed: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub strings_added: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub strings_removed: Vec<String>,
    pub body_changed: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub pseudocode_diff: Vec<String>,
}

#[derive(Serialize, Default)]
pub struct FunctionDiff {
    pub unchanged: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub added: Vec<FunctionEntry>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub removed: Vec<FunctionEntry>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub changed: Vec<FunctionChange>,
}

fn summary(m: &Model) -> Summary {
    Summary {
        sha256: m.sha256.clone(),
        size: m.size,
        kind: m.kind.clone(),
        format: m.format.clone(),
        os: m.os.clone(),
        architecture: m.architecture.clone(),
        bits: m.bits,
        endianness: m.endianness,
        stripped: m.stripped,
        functions: m.functions.len(),
        imports: m.imports.len(),
        exports: m.exports.len(),
        types: m.types.len(),
        globals: m.globals.len(),
    }
}

fn diff_sets(before: &BTreeSet<String>, after: &BTreeSet<String>) -> (Vec<String>, Vec<String>) {
    (after.difference(before).cloned().collect(), before.difference(after).cloned().collect())
}

fn is_synthetic(name: &str) -> bool {
    name.starts_with("fn_") && name[3..].bytes().all(|b| b.is_ascii_hexdigit())
}

/// Replace synthetic hex addresses (`fn_401000`, `data_404020`, `0x401234`) so structural
/// matching survives section/layout shifts across stripped builds.
fn normalize_line(line: &str) -> String {
    let b = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'0' && i + 2 < b.len() && (b[i + 1] == b'x' || b[i + 1] == b'X') {
            let mut j = i + 2;
            while j < b.len() && b[j].is_ascii_hexdigit() {
                j += 1;
            }
            if j - (i + 2) >= 4 {
                out.push_str("0xADDR");
                i = j;
                continue;
            }
        }
        if b[i].is_ascii_alphabetic() || b[i] == b'_' {
            let start = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            let tok = &line[start..i];
            if let Some(rest) = tok.strip_prefix("fn_") {
                if !rest.is_empty() && rest.bytes().all(|c| c.is_ascii_hexdigit()) {
                    out.push_str("fn_ADDR");
                    continue;
                }
            } else if let Some(rest) = tok.strip_prefix("data_") {
                if !rest.is_empty() && rest.bytes().all(|c| c.is_ascii_hexdigit()) {
                    out.push_str("data_ADDR");
                    continue;
                }
            }
            out.push_str(tok);
            continue;
        }
        out.push(b[i] as char);
        i += 1;
    }
    out
}

/// The body with every global written out, `*(T *)&g` instead of `g`. Whether a global can be short depends
/// on its declaration, and thus on other functions, which must not make this one count as changed.
/// `declared`: the types of the globals in the program.
fn canonical_body(f: &Function, declared: &BTreeMap<&str, &str>) -> String {
    use crate::ir::Expr;
    let known = |t: &&str| !t.is_empty() && *t != "unknown";
    let here: BTreeMap<&str, &str> = f.globals.iter().map(|v| (v.name.as_str(), v.ty.as_str())).filter(|(_, t)| known(t)).collect();
    let full = |n: &String| {
        let ty = here.get(n.as_str()).or_else(|| declared.get(n.as_str()).filter(|t| known(t)))?;
        if crate::lower::is_array(ty) || ty.starts_with("struct ") || ty.starts_with("union ") {
            return None;
        }
        let to = if ty.ends_with('*') { format!("{ty}*") } else { format!("{ty} *") };
        let address = Expr::AddressOf(Box::new(Expr::Global(n.clone())));
        Some(Expr::Deref(Box::new(Expr::Cast { to, value: Box::new(address) })))
    };
    let mut f = f.clone();
    let mut visit = |e: &mut Expr, _: bool, _: crate::ir::AddrPlace| match e {
        // The name of the variable itself, not its value.
        Expr::AddressOf(v) => matches!(**v, Expr::Global(_)),
        Expr::Global(n) => match full(n) {
            Some(new) => {
                *e = new;
                true
            }
            None => false,
        },
        _ => false,
    };
    crate::ir::walk_with(&mut f.body, &mut visit, &mut |_| {});
    c::function_body(&f)
}

/// Normalised fingerprint of a function body for matching moved functions across stripped builds.
fn structural_key(f: &Function, declared: &BTreeMap<&str, &str>) -> String {
    let body = canonical_body(f, declared);
    let mut lines: Vec<String> = body.lines().skip(1).map(normalize_line).collect();
    if lines.is_empty() {
        lines.push(normalize_line(&body));
    }
    format!("{}|{}|{}|{}", f.returns, f.parameters.len(), f.uses.join(","), lines.join("\n"))
}

/// Feature bag for approximate similarity matching of shifted/modified stripped functions.
fn similarity_tokens(f: &Function) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for u in &f.uses {
        set.insert(format!("use:{u}"));
    }
    for s in &f.strings {
        set.insert(format!("str:{s}"));
    }
    for c in &f.calls {
        if !is_synthetic(c) {
            set.insert(format!("call:{c}"));
        }
    }
    let body = c::function_body(f);
    for l in body.lines().skip(1) {
        let t = normalize_line(l.trim());
        if t.len() > 2 && t != "{" && t != "}" {
            set.insert(format!("line:{t}"));
        }
    }
    set
}

fn jaccard(a: &BTreeSet<String>, b: &BTreeSet<String>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 0.0;
    }
    let inter = a.intersection(b).count() as f64;
    let union = (a.len() + b.len()) as f64 - inter;
    if union == 0.0 { 0.0 } else { inter / union }
}

/// Whether return type and parameters were read and not guessed. A C++ name fixes them too, but not the types that are shown.
fn is_known(from: &str) -> bool {
    matches!(from, "dwarf" | "pdb" | "wasm" | "jvm" | "dotnet")
}

fn same_types(ret_a: &str, params_a: &[Variable], ret_b: &str, params_b: &[Variable], same: impl Fn(&str, &str) -> bool) -> bool {
    same(ret_a, ret_b) && params_a.len() == params_b.len() && params_a.iter().zip(params_b).all(|(x, y)| same(&x.ty, &y.ty))
}

fn declared_signature(d: &Declared) -> String {
    let ps: Vec<String> = d.parameters.iter().map(c::declare).collect();
    let ps = if ps.is_empty() { "void".to_string() } else { ps.join(", ") };
    c::declare(&Variable { name: format!("{}({ps})", d.name), ty: d.returns.clone() })
}

/// The words of a type in one spelling for all compilers: gcc writes `long int` where clang writes `long`.
/// The flag says that the type is complete in itself, so that another one is a different type; a typedef may be the same one.
fn type_words(ty: &str, long_is_64: bool) -> (Vec<&str>, bool) {
    const PLAIN: [&str; 13] = ["void", "bool", "char", "short", "int", "long", "float", "double", "signed", "unsigned", "char8_t", "char16_t", "char32_t"];
    let marks: Vec<&str> = ty.matches(['*', '&']).collect();
    let mut words: Vec<&str> = ty.split(|c: char| c.is_whitespace() || matches!(c, '*' | '&')).filter(|w| !w.is_empty() && *w != "const").collect();
    let tagged = matches!(words.first(), Some(&("struct" | "union" | "enum")));
    let plain = words.iter().all(|w| *w == "_Bool" || PLAIN.contains(w));
    if plain {
        words.iter_mut().filter(|w| **w == "_Bool").for_each(|w| *w = "bool");
        if !words.contains(&"char") {
            words.retain(|w| *w != "signed");
        }
        if words.len() > 1 {
            words.retain(|w| *w != "int");
        }
        if words.is_empty() {
            words.push("int");
        }
        words.sort_unstable();
        if long_is_64 {
            words.dedup();
        }
    }
    words.extend(marks);
    (words, tagged || plain)
}

fn how_known(from: &str) -> String {
    match from {
        "symbol" => "fixed by the C++ name, the types shown are guessed".into(),
        "symbol_parameters" => "parameters fixed by the C++ name, the types shown are guessed".into(),
        "guessed" => "guessed from the code".into(),
        _ => format!("known from {from}"),
    }
}
pub fn compare(a: &Model, b: &Model) -> Diff {
    let libs_a: BTreeSet<String> = a.libraries.iter().cloned().collect();
    let libs_b: BTreeSet<String> = b.libraries.iter().cloned().collect();
    let (libs_added, libs_removed) = diff_sets(&libs_a, &libs_b);
    let libraries = ListDiff { added: libs_added, removed: libs_removed };

    // Sections by name.
    let mut sections = ChangeSet::default();
    let sec_a: BTreeMap<&str, &crate::ir::Section> = a.sections.iter().map(|s| (s.name.as_str(), s)).collect();
    let sec_b: BTreeMap<&str, &crate::ir::Section> = b.sections.iter().map(|s| (s.name.as_str(), s)).collect();
    for (&name, &sa) in &sec_a {
        match sec_b.get(name) {
            None => sections.removed.push(name.to_string()),
            Some(&sb) => {
                if sa.size != sb.size || sa.writable != sb.writable || sa.executable != sb.executable || (sa.entropy - sb.entropy).abs() >= 0.05 {
                    sections.changed.push(SectionChange {
                        name: name.to_string(),
                        size_before: sa.size,
                        size_after: sb.size,
                        writable_before: sa.writable,
                        writable_after: sb.writable,
                        executable_before: sa.executable,
                        executable_after: sb.executable,
                        entropy_before: sa.entropy,
                        entropy_after: sb.entropy,
                    });
                }
            }
        }
    }
    for &name in sec_b.keys() {
        if !sec_a.contains_key(name) {
            sections.added.push(name.to_string());
        }
    }

    // Imports by name.
    let mut imports = ChangeSet::default();
    let imp_a: BTreeMap<&str, &crate::ir::Import> = a.imports.iter().map(|i| (i.name.as_str(), i)).collect();
    let imp_b: BTreeMap<&str, &crate::ir::Import> = b.imports.iter().map(|i| (i.name.as_str(), i)).collect();
    for (&name, &ia) in &imp_a {
        match imp_b.get(name) {
            None => imports.removed.push(name.to_string()),
            Some(&ib) => {
                if ia.kind != ib.kind || ia.library != ib.library {
                    imports.changed.push(ImportChange {
                        name: name.to_string(),
                        kind_before: ia.kind,
                        kind_after: ib.kind,
                        library_before: ia.library.clone(),
                        library_after: ib.library.clone(),
                    });
                }
            }
        }
    }
    for &name in imp_b.keys() {
        if !imp_a.contains_key(name) {
            imports.added.push(name.to_string());
        }
    }

    // Exports by name.
    let mut exports = ChangeSet::default();
    let exp_a: BTreeMap<&str, &crate::ir::Export> = a.exports.iter().map(|e| (e.name.as_str(), e)).collect();
    let exp_b: BTreeMap<&str, &crate::ir::Export> = b.exports.iter().map(|e| (e.name.as_str(), e)).collect();
    for (&name, &ea) in &exp_a {
        match exp_b.get(name) {
            None => exports.removed.push(name.to_string()),
            Some(&eb) => {
                if ea.kind != eb.kind {
                    exports.changed.push(ExportChange { name: name.to_string(), kind_before: ea.kind, kind_after: eb.kind });
                }
            }
        }
    }
    for &name in exp_b.keys() {
        if !exp_a.contains_key(name) {
            exports.added.push(name.to_string());
        }
    }

    // Types by name.
    let mut types = ChangeSet::default();
    let ty_a: BTreeMap<&str, &crate::ir::TypeDef> = a.types.iter().map(|t| (t.name.as_str(), t)).collect();
    let ty_b: BTreeMap<&str, &crate::ir::TypeDef> = b.types.iter().map(|t| (t.name.as_str(), t)).collect();
    for (&name, &ta) in &ty_a {
        match ty_b.get(name) {
            None => types.removed.push(name.to_string()),
            Some(&tb) => {
                let fa: BTreeSet<String> = ta.fields.iter().map(|f| format!("{}: {} @{}", f.name, f.ty, f.offset)).collect();
                let fb: BTreeSet<String> = tb.fields.iter().map(|f| format!("{}: {} @{}", f.name, f.ty, f.offset)).collect();
                let (fields_added, fields_removed) = diff_sets(&fa, &fb);
                let va: BTreeSet<String> = ta.values.iter().map(|(k, v)| format!("{k}={v}")).collect();
                let vb: BTreeSet<String> = tb.values.iter().map(|(k, v)| format!("{k}={v}")).collect();
                let (values_added, values_removed) = diff_sets(&va, &vb);
                if ta.kind != tb.kind
                    || ta.size != tb.size
                    || !fields_added.is_empty()
                    || !fields_removed.is_empty()
                    || !values_added.is_empty()
                    || !values_removed.is_empty()
                {
                    types.changed.push(TypeChange {
                        name: name.to_string(),
                        kind_before: ta.kind,
                        kind_after: tb.kind,
                        size_before: ta.size,
                        size_after: tb.size,
                        fields_added,
                        fields_removed,
                        values_added,
                        values_removed,
                    });
                }
            }
        }
    }
    for &name in ty_b.keys() {
        if !ty_a.contains_key(name) {
            types.added.push(name.to_string());
        }
    }

    // Globals by name.
    let mut globals = ChangeSet::default();
    let g_a: BTreeMap<&str, &crate::ir::GlobalVariable> = a.globals.iter().map(|g| (g.name.as_str(), g)).collect();
    let g_b: BTreeMap<&str, &crate::ir::GlobalVariable> = b.globals.iter().map(|g| (g.name.as_str(), g)).collect();
    for (&name, &ga) in &g_a {
        match g_b.get(name) {
            None => globals.removed.push(name.to_string()),
            Some(&gb) => {
                if ga.ty != gb.ty || ga.initial != gb.initial {
                    globals.changed.push(GlobalChange {
                        name: name.to_string(),
                        type_before: ga.ty.clone(),
                        type_after: gb.ty.clone(),
                        initial_before: ga.initial.clone(),
                        initial_after: gb.initial.clone(),
                    });
                }
            }
        }
    }
    for &name in g_b.keys() {
        if !g_a.contains_key(name) {
            globals.added.push(name.to_string());
        }
    }

    // Functions: 1) non-synthetic symbol name match, 2) unique structural match for stripped, 3) address match.
    let mut used_a = vec![false; a.functions.len()];
    let mut used_b = vec![false; b.functions.len()];
    let mut pairs: Vec<(usize, usize)> = Vec::new();

    let named_b: BTreeMap<&str, usize> = b
        .functions
        .iter()
        .enumerate()
        .filter(|(_, f)| !is_synthetic(&f.name))
        .map(|(i, f)| (f.name.as_str(), i))
        .collect();
    for (i, fa) in a.functions.iter().enumerate() {
        if !is_synthetic(&fa.name) {
            if let Some(&j) = named_b.get(fa.name.as_str()) {
                used_a[i] = true;
                used_b[j] = true;
                pairs.push((i, j));
            }
        }
    }

    let g_types_a: BTreeMap<&str, &str> = a.globals.iter().map(|g| (g.name.as_str(), g.ty.as_str())).collect();
    let g_types_b: BTreeMap<&str, &str> = b.globals.iter().map(|g| (g.name.as_str(), g.ty.as_str())).collect();
    // Structural match for remaining stripped (synthetic) functions when unique on both sides.
    let mut struct_a: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut struct_b: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (i, f) in a.functions.iter().enumerate().filter(|(i, f)| !used_a[*i] && is_synthetic(&f.name)) {
        struct_a.entry(structural_key(f, &g_types_a)).or_default().push(i);
    }
    for (j, f) in b.functions.iter().enumerate().filter(|(j, f)| !used_b[*j] && is_synthetic(&f.name)) {
        struct_b.entry(structural_key(f, &g_types_b)).or_default().push(j);
    }
    for (k, ia) in struct_a {
        if ia.len() == 1 {
            if let Some(jb) = struct_b.get(&k) {
                if jb.len() == 1 {
                    used_a[ia[0]] = true;
                    used_b[jb[0]] = true;
                    pairs.push((ia[0], jb[0]));
                }
            }
        }
    }

    // Similarity match for remaining stripped functions (handles moved + slightly edited functions).
    let rem_a: Vec<usize> = a.functions.iter().enumerate().filter(|(i, f)| !used_a[*i] && is_synthetic(&f.name)).map(|(i, _)| i).collect();
    let rem_b: Vec<usize> = b.functions.iter().enumerate().filter(|(j, f)| !used_b[*j] && is_synthetic(&f.name)).map(|(j, _)| j).collect();
    if !rem_a.is_empty() && !rem_b.is_empty() && rem_a.len().saturating_mul(rem_b.len()) <= 250_000 {
        let toks_a: Vec<BTreeSet<String>> = rem_a.iter().map(|&i| similarity_tokens(&a.functions[i])).collect();
        let toks_b: Vec<BTreeSet<String>> = rem_b.iter().map(|&j| similarity_tokens(&b.functions[j])).collect();
        let mut best_for_a: Vec<Option<(usize, f64)>> = vec![None; rem_a.len()];
        let mut best_for_b: Vec<Option<(usize, f64)>> = vec![None; rem_b.len()];
        for (ia, &fi) in rem_a.iter().enumerate() {
            if toks_a[ia].len() < 3 {
                continue;
            }
            for (ib, &fj) in rem_b.iter().enumerate() {
                if toks_b[ib].len() < 3 || a.functions[fi].parameters.len() != b.functions[fj].parameters.len() {
                    continue;
                }
                let score = jaccard(&toks_a[ia], &toks_b[ib]);
                if score >= 0.70 {
                    if best_for_a[ia].is_none_or(|(_, s)| score > s) {
                        best_for_a[ia] = Some((ib, score));
                    }
                    if best_for_b[ib].is_none_or(|(_, s)| score > s) {
                        best_for_b[ib] = Some((ia, score));
                    }
                }
            }
        }
        for (ia, best) in best_for_a.into_iter().enumerate() {
            if let Some((ib, _)) = best {
                if best_for_b[ib].is_some_and(|(back, _)| back == ia) {
                    let (fi, fj) = (rem_a[ia], rem_b[ib]);
                    used_a[fi] = true;
                    used_b[fj] = true;
                    pairs.push((fi, fj));
                }
            }
        }
    }

    // Fallback: match remaining stripped functions by exact address.
    let addr_b: BTreeMap<u64, usize> = b
        .functions
        .iter()
        .enumerate()
        .filter(|(j, f)| !used_b[*j] && is_synthetic(&f.name))
        .map(|(j, f)| (f.address, j))
        .collect();
    for (i, fa) in a.functions.iter().enumerate() {
        if !used_a[i] && is_synthetic(&fa.name) {
            if let Some(&j) = addr_b.get(&fa.address) {
                used_a[i] = true;
                used_b[j] = true;
                pairs.push((i, j));
            }
        }
    }

    pairs.sort_by(|&(ia, _), &(ib, _)| (a.functions[ia].name.as_str(), a.functions[ia].address).cmp(&(a.functions[ib].name.as_str(), a.functions[ib].address)));

    let mut functions = FunctionDiff::default();
    let mut signature_breaks: Vec<BreakingChange> = Vec::new();
    let mut guessed_signature_changes: Vec<GuessedSignatureChange> = Vec::new();
    for (i, j) in pairs {
        let (fa, fb) = (&a.functions[i], &b.functions[j]);
        let sig_a = c::signature(fa);
        let sig_b = c::signature(fb);
        let code_a = c::function_body_for(a, fa);
        let code_b = c::function_body_for(b, fb);
        let calls_a: BTreeSet<String> = fa.calls.iter().cloned().collect();
        let calls_b: BTreeSet<String> = fb.calls.iter().cloned().collect();
        let (calls_added, calls_removed) = diff_sets(&calls_a, &calls_b);
        let uses_a: BTreeSet<String> = fa.uses.iter().cloned().collect();
        let uses_b: BTreeSet<String> = fb.uses.iter().cloned().collect();
        let (uses_added, uses_removed) = diff_sets(&uses_a, &uses_b);
        let str_a: BTreeSet<String> = fa.strings.iter().cloned().collect();
        let str_b: BTreeSet<String> = fb.strings.iter().cloned().collect();
        let (strings_added, strings_removed) = diff_sets(&str_a, &str_b);

        // What debug information declares, where that says more than the recovered types.
        let mut declared_change: Option<(String, String)> = None;
        if fa.exported && fa.name == fb.name {
            let recovered_changed = !same_types(&fa.returns, &fa.parameters, &fb.returns, &fb.parameters, |x, y| x == y);
            let mut guess = |before: &str, after: &str, detail: String| {
                let (target, before, after) = (fb.name.clone(), before.to_string(), after.to_string());
                guessed_signature_changes.push(GuessedSignatureChange { target, before, after, before_from: fa.signature_from, after_from: fb.signature_from, detail });
            };
            let mut breaking = |before: &str, after: &str| {
                signature_breaks.push(BreakingChange { category: "exported_signature_changed", target: fb.name.clone(), detail: format!("{before} -> {after}") });
            };
            match (&fa.declared, &fb.declared) {
                _ if !is_known(fa.signature_from) || !is_known(fb.signature_from) => {
                    if recovered_changed {
                        let (x, y) = (how_known(fa.signature_from), how_known(fb.signature_from));
                        guess(&sig_a, &sig_b, if x == y { x } else { format!("before: {x}; after: {y}") });
                    }
                }
                (Some(da), Some(db)) => {
                    let long_is_64 = a.bits == 64 && b.bits == 64 && a.format != "PE" && b.format != "PE";
                    let same = |x: &str, y: &str| type_words(x, long_is_64).0 == type_words(y, long_is_64).0;
                    if same_types(&da.returns, &da.parameters, &db.returns, &db.parameters, same) {
                        if recovered_changed {
                            guess(&sig_a, &sig_b, "the declaration is the same; the types shown are guessed from the code".into());
                        }
                    } else if recovered_changed {
                        breaking(&sig_a, &sig_b);
                    } else {
                        let (x, y) = (declared_signature(da), declared_signature(db));
                        // Two names, at least one of them a typedef, can stand for one type.
                        let maybe_same = |x: &str, y: &str| same(x, y) || !type_words(x, long_is_64).1 || !type_words(y, long_is_64).1;
                        if same_types(&da.returns, &da.parameters, &db.returns, &db.parameters, maybe_same) {
                            guess(&x, &y, "other type names in the declaration; the recovered types are the same".into());
                        } else {
                            breaking(&x, &y);
                        }
                        declared_change = Some((x, y));
                    }
                }
                _ if recovered_changed => breaking(&sig_a, &sig_b),
                _ => {}
            }
        }
        // Ignore signature line when comparing body text of renamed stripped functions, and expand
        // shortened globals so another function changing a global's type does not mark this one changed.
        let canon_a = canonical_body(fa, &g_types_a);
        let canon_b = canonical_body(fb, &g_types_b);
        let body_a: Vec<&str> = canon_a.lines().skip(1).collect();
        let body_b: Vec<&str> = canon_b.lines().skip(1).collect();
        let body_changed = body_a != body_b;
        let sig_changed = fa.returns != fb.returns || fa.parameters != fb.parameters || declared_change.is_some();
        let rec_changed = fa.recovery != fb.recovery;
        let changed = sig_changed
            || rec_changed
            || body_changed
            || !calls_added.is_empty()
            || !calls_removed.is_empty()
            || !uses_added.is_empty()
            || !uses_removed.is_empty()
            || !strings_added.is_empty()
            || !strings_removed.is_empty();
        if !changed {
            functions.unchanged += 1;
            continue;
        }
        let pseudocode_diff = if body_changed || sig_changed {
            let la: Vec<&str> = code_a.lines().collect();
            let lb: Vec<&str> = code_b.lines().collect();
            line_diff(&la, &lb, 2)
        } else {
            Vec::new()
        };
        let (sb, sa) = match declared_change {
            Some((x, y)) => (Some(x), Some(y)),
            None => (sig_changed.then_some(sig_a), sig_changed.then_some(sig_b)),
        };
        functions.changed.push(FunctionChange {
            name: fb.name.clone(),
            before_name: (fa.name != fb.name).then(|| fa.name.clone()),
            before_address: format!("{:#x}", fa.address),
            after_address: format!("{:#x}", fb.address),
            signature_before: sb,
            signature_after: sa,
            signature_from_before: sig_changed.then_some(fa.signature_from),
            signature_from_after: sig_changed.then_some(fb.signature_from),
            recovery_before: rec_changed.then_some(fa.recovery),
            recovery_after: rec_changed.then_some(fb.recovery),
            complexity_before: fa.cyclomatic_complexity,
            complexity_after: fb.cyclomatic_complexity,
            instructions_before: fa.instructions,
            instructions_after: fb.instructions,
            calls_added,
            calls_removed,
            uses_added,
            uses_removed,
            strings_added,
            strings_removed,
            body_changed,
            pseudocode_diff,
        });
    }
    for (i, f) in a.functions.iter().enumerate() {
        if !used_a[i] {
            functions.removed.push(FunctionEntry { name: f.name.clone(), address: format!("{:#x}", f.address), signature: c::signature(f) });
        }
    }
    for (j, f) in b.functions.iter().enumerate() {
        if !used_b[j] {
            functions.added.push(FunctionEntry { name: f.name.clone(), address: format!("{:#x}", f.address), signature: c::signature(f) });
        }
    }
    functions.added.sort_by(|x, y| (&x.name, &x.address).cmp(&(&y.name, &y.address)));
    functions.removed.sort_by(|x, y| (&x.name, &x.address).cmp(&(&y.name, &y.address)));

    let ui_diff = if a.ui.is_some() || b.ui.is_some() {
        let va: BTreeSet<String> = a.ui.iter().flat_map(|u| u.views.iter().map(|v| v.name.clone())).collect();
        let vb: BTreeSet<String> = b.ui.iter().flat_map(|u| u.views.iter().map(|v| v.name.clone())).collect();
        let (views_added, views_removed) = diff_sets(&va, &vb);
        let sa: BTreeSet<String> = a.ui.iter().flat_map(|u| u.shortcuts.iter().map(|s| s.keys.clone())).collect();
        let sb: BTreeSet<String> = b.ui.iter().flat_map(|u| u.shortcuts.iter().map(|s| s.keys.clone())).collect();
        let (shortcuts_added, shortcuts_removed) = diff_sets(&sa, &sb);
        let ma: BTreeSet<String> = a.ui.iter().flat_map(|u| u.menus.iter().map(|m| m.name.clone())).collect();
        let mb: BTreeSet<String> = b.ui.iter().flat_map(|u| u.menus.iter().map(|m| m.name.clone())).collect();
        let (menus_added, menus_removed) = diff_sets(&ma, &mb);
        let kb = a.ui.as_ref().map(|u| u.kind.clone());
        let ka = b.ui.as_ref().map(|u| u.kind.clone());
        if kb != ka
            || !views_added.is_empty()
            || !views_removed.is_empty()
            || !shortcuts_added.is_empty()
            || !shortcuts_removed.is_empty()
            || !menus_added.is_empty()
            || !menus_removed.is_empty()
        {
            Some(UiDiff {
                kind_before: kb,
                kind_after: ka,
                views_added,
                views_removed,
                shortcuts_added,
                shortcuts_removed,
                menus_added,
                menus_removed,
            })
        } else {
            None
        }
    } else {
        None
    };

    let surface_diff = if a.surfaces.is_some() || b.surfaces.is_some() {
        let fa: BTreeSet<String> = a
            .surfaces
            .iter()
            .filter_map(|s| s.cli.as_ref())
            .flat_map(|c| c.flags.iter().cloned())
            .collect();
        let fb: BTreeSet<String> = b
            .surfaces
            .iter()
            .filter_map(|s| s.cli.as_ref())
            .flat_map(|c| c.flags.iter().cloned())
            .collect();
        let (cli_flags_added, cli_flags_removed) = diff_sets(&fa, &fb);
        let ia: BTreeSet<String> = a.surfaces.iter().flat_map(|s| s.ipc_protocols.iter().map(|i| i.protocol.clone())).collect();
        let ib: BTreeSet<String> = b.surfaces.iter().flat_map(|s| s.ipc_protocols.iter().map(|i| i.protocol.clone())).collect();
        let (ipc_added, ipc_removed) = diff_sets(&ia, &ib);
        let ea: BTreeSet<String> = a
            .surfaces
            .iter()
            .flat_map(|s| s.network_endpoints.iter().map(|e| format!("{} {}{}", e.method, e.host.as_deref().unwrap_or(""), e.path)))
            .collect();
        let eb: BTreeSet<String> = b
            .surfaces
            .iter()
            .flat_map(|s| s.network_endpoints.iter().map(|e| format!("{} {}{}", e.method, e.host.as_deref().unwrap_or(""), e.path)))
            .collect();
        let (endpoints_added, endpoints_removed) = diff_sets(&ea, &eb);
        if !cli_flags_added.is_empty()
            || !cli_flags_removed.is_empty()
            || !ipc_added.is_empty()
            || !ipc_removed.is_empty()
            || !endpoints_added.is_empty()
            || !endpoints_removed.is_empty()
        {
            Some(SurfaceDiff {
                cli_flags_added,
                cli_flags_removed,
                ipc_added,
                ipc_removed,
                endpoints_added,
                endpoints_removed,
            })
        } else {
            None
        }
    } else {
        None
    };

    // Classify breaking ABI, API, type-layout, UI, and CLI/IPC changes.
    let mut breaking_changes = Vec::new();
    for ex in &exports.removed {
        breaking_changes.push(BreakingChange { category: "export_removed", target: ex.clone(), detail: "exported symbol removed".into() });
    }
    for ex in &exports.changed {
        breaking_changes.push(BreakingChange {
            category: "export_kind_changed",
            target: ex.name.clone(),
            detail: format!("kind changed {} -> {}", ex.kind_before, ex.kind_after),
        });
    }
    breaking_changes.extend(signature_breaks);
    for t in &types.removed {
        breaking_changes.push(BreakingChange { category: "type_removed", target: t.clone(), detail: "type definition removed".into() });
    }
    for tc in &types.changed {
        if tc.size_before != tc.size_after {
            breaking_changes.push(BreakingChange {
                category: "type_size_changed",
                target: tc.name.clone(),
                detail: format!("size {}B -> {}B", tc.size_before, tc.size_after),
            });
        }
        for f in &tc.fields_removed {
            breaking_changes.push(BreakingChange {
                category: "type_field_removed",
                target: format!("{}.{f}", tc.name),
                detail: "struct/union field removed".into(),
            });
        }
        for v in &tc.values_removed {
            breaking_changes.push(BreakingChange {
                category: "enum_value_removed",
                target: format!("{}.{v}", tc.name),
                detail: "enum value removed".into(),
            });
        }
    }
    if let Some(u) = &ui_diff {
        for v in &u.views_removed {
            breaking_changes.push(BreakingChange { category: "ui_view_removed", target: v.clone(), detail: "UI view removed".into() });
        }
        for m in &u.menus_removed {
            breaking_changes.push(BreakingChange { category: "ui_menu_removed", target: m.clone(), detail: "UI menu removed".into() });
        }
        for s in &u.shortcuts_removed {
            breaking_changes.push(BreakingChange { category: "ui_shortcut_removed", target: s.clone(), detail: "UI keyboard shortcut removed".into() });
        }
    }
    if let Some(sd) = &surface_diff {
        for fl in &sd.cli_flags_removed {
            breaking_changes.push(BreakingChange { category: "cli_flag_removed", target: fl.clone(), detail: "CLI flag removed".into() });
        }
        for ipc in &sd.ipc_removed {
            breaking_changes.push(BreakingChange { category: "ipc_removed", target: ipc.clone(), detail: "IPC protocol removed".into() });
        }
        for ep in &sd.endpoints_removed {
            breaking_changes.push(BreakingChange { category: "endpoint_removed", target: ep.clone(), detail: "network endpoint removed".into() });
        }
    }
    let breaking = !breaking_changes.is_empty();

    let identical = libraries.added.is_empty()
        && libraries.removed.is_empty()
        && sections.added.is_empty()
        && sections.removed.is_empty()
        && sections.changed.is_empty()
        && imports.added.is_empty()
        && imports.removed.is_empty()
        && imports.changed.is_empty()
        && exports.added.is_empty()
        && exports.removed.is_empty()
        && exports.changed.is_empty()
        && types.added.is_empty()
        && types.removed.is_empty()
        && types.changed.is_empty()
        && globals.added.is_empty()
        && globals.removed.is_empty()
        && globals.changed.is_empty()
        && functions.added.is_empty()
        && functions.removed.is_empty()
        && functions.changed.is_empty()
        && ui_diff.is_none()
        && surface_diff.is_none();

    Diff {
        schema: DIFF_SCHEMA,
        generator: format!("binspec {}", env!("CARGO_PKG_VERSION")),
        identical,
        breaking,
        breaking_changes,
        guessed_signature_changes,
        before: summary(a),
        after: summary(b),
        libraries,
        sections,
        imports,
        exports,
        types,
        globals,
        functions,
        ui: ui_diff,
        surfaces: surface_diff,
    }
}

/// Compact context-filtered Myers O((N+M)D) line diff.
fn line_diff(a: &[&str], b: &[&str], context: usize) -> Vec<String> {
    let (n, m) = (a.len(), b.len());
    let max_d = (n + m).min(2000);
    let offset = max_d as isize;
    let width = 2 * max_d + 1;
    let mut v = vec![0usize; width];
    let mut trace: Vec<Vec<usize>> = Vec::new();
    let mut found_d = None;
    'outer: for d in 0..=max_d {
        trace.push(v.clone());
        let d_i = d as isize;
        let mut k = -d_i;
        while k <= d_i {
            let idx = (k + offset) as usize;
            let mut x = if k == -d_i || (k != d_i && v[idx - 1] < v[idx + 1]) { v[idx + 1] } else { v[idx - 1] + 1 };
            let mut y = (x as isize - k) as usize;
            while x < n && y < m && a[x] == b[y] {
                x += 1;
                y += 1;
            }
            v[idx] = x;
            if x >= n && y >= m {
                found_d = Some(d);
                break 'outer;
            }
            k += 2;
        }
    }
    let Some(final_d) = found_d else {
        return vec![format!("@@ diff omitted ({} vs {} lines, edit distance > {max_d}) @@", a.len(), b.len())];
    };
    let mut ops: Vec<(char, &str)> = Vec::new();
    let (mut x, mut y) = (n as isize, m as isize);
    for d in (1..=final_d).rev() {
        let prev = &trace[d];
        let d_i = d as isize;
        let k = x - y;
        let idx = (k + offset) as usize;
        let prev_k = if k == -d_i || (k != d_i && prev[idx - 1] < prev[idx + 1]) { k + 1 } else { k - 1 };
        let prev_x = prev[(prev_k + offset) as usize] as isize;
        let prev_y = prev_x - prev_k;
        while x > prev_x && y > prev_y {
            x -= 1;
            y -= 1;
            ops.push((' ', a[x as usize]));
        }
        if x == prev_x {
            y -= 1;
            ops.push(('+', b[y as usize]));
        } else {
            x -= 1;
            ops.push(('-', a[x as usize]));
        }
    }
    while x > 0 && y > 0 {
        x -= 1;
        y -= 1;
        ops.push((' ', a[x as usize]));
    }
    ops.reverse();
    let mut keep = vec![false; ops.len()];
    for (idx, (tag, _)) in ops.iter().enumerate() {
        if *tag != ' ' {
            let lo = idx.saturating_sub(context);
            let hi = (idx + context + 1).min(ops.len());
            for k in &mut keep[lo..hi] {
                *k = true;
            }
        }
    }
    let mut out = Vec::new();
    let mut skipped = false;
    for (idx, (tag, line)) in ops.into_iter().enumerate() {
        if keep[idx] {
            if skipped && !out.is_empty() {
                out.push("...".into());
            }
            skipped = false;
            out.push(format!("{tag}{line}"));
        } else {
            skipped = true;
        }
    }
    out
}

pub fn render_markdown(d: &Diff) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "# binspec semantic diff\n");
    let _ = writeln!(
        o,
        "| Property | Before | After |\n|---|---|---|\n| SHA-256 | `{}` | `{}` |\n| Format / Arch | {} {} ({}) | {} {} ({}) |\n| Size (bytes) | {} | {} |\n| Functions | {} | {} |\n| Imports / Exports | {} / {} | {} / {} |\n| Types / Globals | {} / {} | {} / {} |\n",
        &d.before.sha256[..d.before.sha256.len().min(16)],
        &d.after.sha256[..d.after.sha256.len().min(16)],
        d.before.format,
        d.before.kind,
        d.before.architecture,
        d.after.format,
        d.after.kind,
        d.after.architecture,
        d.before.size,
        d.after.size,
        d.before.functions,
        d.after.functions,
        d.before.imports,
        d.before.exports,
        d.after.imports,
        d.after.exports,
        d.before.types,
        d.before.globals,
        d.after.types,
        d.after.globals,
    );
    if d.identical {
        let _ = writeln!(o, "No semantic differences detected ({} functions unchanged).", d.functions.unchanged);
        return o;
    }
    if d.breaking {
        let _ = writeln!(o, "## Breaking Changes ({})", d.breaking_changes.len());
        for bc in &d.breaking_changes {
            let _ = writeln!(o, "- **{}** `{}`: {}", bc.category, bc.target, bc.detail);
        }
        let _ = writeln!(o);
    }
    if !d.guessed_signature_changes.is_empty() {
        let _ = writeln!(o, "## Guessed Signature Changes (not breaking) ({})", d.guessed_signature_changes.len());
        for gc in &d.guessed_signature_changes {
            let _ = writeln!(o, "- `{}`: `{}` -> `{}` ({} -> {}; {})", gc.target, gc.before, gc.after, gc.before_from, gc.after_from, gc.detail);
        }
        let _ = writeln!(o);
    }
    if !d.libraries.added.is_empty() || !d.libraries.removed.is_empty() {
        let _ = writeln!(o, "## Libraries");
        for l in &d.libraries.added {
            let _ = writeln!(o, "- + `{l}`");
        }
        for l in &d.libraries.removed {
            let _ = writeln!(o, "- - `{l}`");
        }
        let _ = writeln!(o);
    }
    if !d.imports.added.is_empty() || !d.imports.removed.is_empty() || !d.imports.changed.is_empty() {
        let _ = writeln!(o, "## Imports");
        for x in &d.imports.added {
            let _ = writeln!(o, "- + `{x}`");
        }
        for x in &d.imports.removed {
            let _ = writeln!(o, "- - `{x}`");
        }
        for c in &d.imports.changed {
            let _ = writeln!(o, "- ~ `{}`: kind {} -> {}", c.name, c.kind_before, c.kind_after);
        }
        let _ = writeln!(o);
    }
    if !d.exports.added.is_empty() || !d.exports.removed.is_empty() || !d.exports.changed.is_empty() {
        let _ = writeln!(o, "## Exports");
        for x in &d.exports.added {
            let _ = writeln!(o, "- + `{x}`");
        }
        for x in &d.exports.removed {
            let _ = writeln!(o, "- - `{x}`");
        }
        for c in &d.exports.changed {
            let _ = writeln!(o, "- ~ `{}`: kind {} -> {}", c.name, c.kind_before, c.kind_after);
        }
        let _ = writeln!(o);
    }
    if !d.types.added.is_empty() || !d.types.removed.is_empty() || !d.types.changed.is_empty() {
        let _ = writeln!(o, "## Types");
        for x in &d.types.added {
            let _ = writeln!(o, "- + `{x}`");
        }
        for x in &d.types.removed {
            let _ = writeln!(o, "- - `{x}`");
        }
        for c in &d.types.changed {
            let _ = writeln!(o, "- ~ `{}` ({} {}B -> {} {}B)", c.name, c.kind_before, c.size_before, c.kind_after, c.size_after);
        }
        let _ = writeln!(o);
    }
    if !d.globals.added.is_empty() || !d.globals.removed.is_empty() || !d.globals.changed.is_empty() {
        let _ = writeln!(o, "## Globals");
        for x in &d.globals.added {
            let _ = writeln!(o, "- + `{x}`");
        }
        for x in &d.globals.removed {
            let _ = writeln!(o, "- - `{x}`");
        }
        for c in &d.globals.changed {
            let _ = writeln!(o, "- ~ `{}`: `{}` -> `{}`", c.name, c.type_before, c.type_after);
        }
        let _ = writeln!(o);
    }
    if let Some(ui) = &d.ui {
        let _ = writeln!(o, "## UI / UX");
        if ui.kind_before != ui.kind_after {
            let _ = writeln!(
                o,
                "- ~ Kind: `{}` -> `{}`",
                ui.kind_before.as_deref().unwrap_or("none"),
                ui.kind_after.as_deref().unwrap_or("none")
            );
        }
        for v in &ui.views_added {
            let _ = writeln!(o, "- + View `{v}`");
        }
        for v in &ui.views_removed {
            let _ = writeln!(o, "- - View `{v}`");
        }
        for s in &ui.shortcuts_added {
            let _ = writeln!(o, "- + Shortcut `{s}`");
        }
        for s in &ui.shortcuts_removed {
            let _ = writeln!(o, "- - Shortcut `{s}`");
        }
        let _ = writeln!(o);
    }
    let _ = writeln!(
        o,
        "## Functions ({} added, {} removed, {} changed, {} unchanged)\n",
        d.functions.added.len(),
        d.functions.removed.len(),
        d.functions.changed.len(),
        d.functions.unchanged
    );
    for f in &d.functions.added {
        let _ = writeln!(o, "- + `{}` ({}): `{}`", f.name, f.address, f.signature);
    }
    for f in &d.functions.removed {
        let _ = writeln!(o, "- - `{}` ({}): `{}`", f.name, f.address, f.signature);
    }
    for c in &d.functions.changed {
        let _ = writeln!(o, "\n### `{}` ({} -> {})", c.name, c.before_address, c.after_address);
        if let (Some(sb), Some(sa)) = (&c.signature_before, &c.signature_after) {
            let src = match (c.signature_from_before, c.signature_from_after) {
                (Some(fb), Some(fa)) => format!(" ({fb} -> {fa})"),
                _ => String::new(),
            };
            let _ = writeln!(o, "- Signature: `{sb}` -> `{sa}`{src}");
        }
        if c.complexity_before != c.complexity_after || c.instructions_before != c.instructions_after {
            let _ = writeln!(
                o,
                "- Complexity: {} -> {}, instructions: {} -> {}",
                c.complexity_before, c.complexity_after, c.instructions_before, c.instructions_after
            );
        }
        if !c.calls_added.is_empty() || !c.calls_removed.is_empty() {
            let _ = writeln!(o, "- Calls: +[{}] -[{}]", c.calls_added.join(", "), c.calls_removed.join(", "));
        }
        if !c.uses_added.is_empty() || !c.uses_removed.is_empty() {
            let _ = writeln!(o, "- Imports used: +[{}] -[{}]", c.uses_added.join(", "), c.uses_removed.join(", "));
        }
        if !c.strings_added.is_empty() || !c.strings_removed.is_empty() {
            let _ = writeln!(o, "- Strings: +[{}] -[{}]", c.strings_added.join(", "), c.strings_removed.join(", "));
        }
        if !c.pseudocode_diff.is_empty() {
            let _ = writeln!(o, "\n```diff");
            for l in &c.pseudocode_diff {
                let _ = writeln!(o, "{l}");
            }
            let _ = writeln!(o, "```");
        }
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyze::empty_model;
    use crate::ir::{Expr, Stmt, Variable};

    fn make_fn(name: &str, addr: u64, ret: &str, body: Vec<Stmt>) -> Function {
        Function {
            name: name.into(),
            demangled: None,
            source: None,
            recognized: None,
            address: addr,
            size: 16,
            instructions: 4,
            cyclomatic_complexity: 1,
            found_by: "symbol",
            entry_point: false,
            exported: true,
            never_returns: false,
            recovery: "complete",
            warnings: Vec::new(),
            returns: ret.into(),
            parameters: vec![Variable { name: "x".into(), ty: "int32_t".into() }],
            signature_from: "guessed",
            parameters_may_be_missing: false,
            declared: None,
            locals: Vec::new(),
            globals: Vec::new(),
            calls: Vec::new(),
            uses: Vec::new(),
            calls_through_pointers: false,
            strings: Vec::new(),
            body,
        }
    }

    #[test]
    fn identical_models_report_no_diff() {
        let mut m = empty_model();
        m.functions.push(make_fn("foo", 0x1000, "int32_t", vec![Stmt::Return(Some(Expr::Var("x".into())))]));
        let d = compare(&m, &m);
        assert!(d.identical);
        assert_eq!(d.functions.unchanged, 1);
        assert!(render_markdown(&d).contains("No semantic differences"));
        let mut m2 = m.clone();
        m2.functions[0].parameters_may_be_missing = true;
        assert!(compare(&m, &m2).identical);
    }

    #[test]
    fn detects_added_removed_changed_and_moved_stripped_functions() {
        let mut a = empty_model();
        a.functions.push(make_fn("foo", 0x1000, "int32_t", vec![Stmt::Return(Some(Expr::Int("1".into())))]));
        a.functions.push(make_fn("old_only", 0x1100, "void", vec![Stmt::Return(None)]));
        a.functions.push(make_fn("fn_2000", 0x2000, "int32_t", vec![Stmt::Return(Some(Expr::Int("42".into())))]));

        let mut b = empty_model();
        b.functions.push(make_fn("foo", 0x1020, "int32_t", vec![Stmt::Return(Some(Expr::Int("2".into())))]));
        b.functions.push(make_fn("new_only", 0x1200, "void", vec![Stmt::Return(None)]));
        b.functions.push(make_fn("fn_3000", 0x3000, "int32_t", vec![Stmt::Return(Some(Expr::Int("42".into())))]));

        let d = compare(&a, &b);
        assert!(!d.identical);
        // fn_2000 moved to fn_3000 with identical body -> matched as unchanged!
        assert_eq!(d.functions.unchanged, 1);
        assert_eq!(d.functions.added.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), ["new_only"]);
        assert_eq!(d.functions.removed.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), ["old_only"]);
        assert_eq!(d.functions.changed.len(), 1);
        assert_eq!(d.functions.changed[0].name, "foo");
        assert!(d.functions.changed[0].body_changed);
        assert!(d.functions.changed[0].pseudocode_diff.iter().any(|l| l.contains("-    return 1;")));
        assert!(d.functions.changed[0].pseudocode_diff.iter().any(|l| l.contains("+    return 2;")));
    }

    #[test]
    fn normalized_structural_and_similarity_match_shifted_stripped_functions() {
        // Stripped function moves AND its global/callee addresses shift between builds.
        let mut a = empty_model();
        let mut fa = make_fn(
            "fn_401000",
            0x401000,
            "int32_t",
            vec![
                Stmt::Assign { target: Expr::Global("data_404010".into()), value: Expr::Var("x".into()) },
                Stmt::Call(crate::ir::Call { target: crate::ir::Target::Function("fn_401200".into()), arguments: vec![Expr::Var("x".into())] }),
                Stmt::Return(Some(Expr::Global("data_404010".into()))),
            ],
        );
        fa.uses = vec!["puts".into()];
        a.functions.push(fa);

        let mut b = empty_model();
        let mut fb = make_fn(
            "fn_402000",
            0x402000,
            "int32_t",
            vec![
                Stmt::Assign { target: Expr::Global("data_405090".into()), value: Expr::Var("x".into()) },
                Stmt::Call(crate::ir::Call { target: crate::ir::Target::Function("fn_402300".into()), arguments: vec![Expr::Var("x".into())] }),
                Stmt::Return(Some(Expr::Global("data_405090".into()))),
            ],
        );
        fb.uses = vec!["puts".into()];
        b.functions.push(fb);

        let d = compare(&a, &b);
        assert!(d.functions.added.is_empty(), "should match moved stripped function despite shifted addresses");
        assert!(d.functions.removed.is_empty());
        assert_eq!(d.functions.changed.len(), 1);
        assert_eq!(d.functions.changed[0].before_name.as_deref(), Some("fn_401000"));
        assert_eq!(d.functions.changed[0].name, "fn_402000");
    }

    #[test]
    fn breaking_signature_requires_both_sides_known() {
        // 1. Both guessed: NOT breaking, listed in guessed_signature_changes and Markdown.
        let mut a = empty_model();
        let mut fa = make_fn("same", 0x1000, "void", Vec::new());
        fa.parameters.clear();
        a.functions.push(fa);
        let mut b = empty_model();
        let mut fb = make_fn("same", 0x1000, "int32_t", Vec::new());
        fb.parameters.clear();
        b.functions.push(fb);
        let d = compare(&a, &b);
        assert!(!d.breaking);
        assert!(d.breaking_changes.is_empty());
        assert_eq!(d.guessed_signature_changes.len(), 1);
        assert_eq!(d.guessed_signature_changes[0].before_from, "guessed");
        assert_eq!(d.guessed_signature_changes[0].after_from, "guessed");
        let md = render_markdown(&d);
        assert!(md.contains("Guessed Signature Changes (not breaking)") && md.contains("guessed -> guessed"), "{md}");

        // 2. One side known (dwarf), one side guessed: NOT breaking, explicitly stated.
        a.functions[0].signature_from = "dwarf";
        a.functions[0].declared = Some(crate::ir::Declared { name: "same".into(), returns: "void".into(), parameters: Vec::new(), locals: Vec::new(), inlined: Vec::new() });
        let d = compare(&a, &b);
        assert!(!d.breaking);
        assert_eq!(d.guessed_signature_changes.len(), 1);
        assert_eq!(d.guessed_signature_changes[0].before_from, "dwarf");
        assert_eq!(d.guessed_signature_changes[0].after_from, "guessed");
        assert!(d.guessed_signature_changes[0].detail.contains("before: known from dwarf; after: guessed"), "{}", d.guessed_signature_changes[0].detail);

        // 3. Both sides known (dwarf) with different declared signature: BREAKING.
        b.functions[0].signature_from = "dwarf";
        b.functions[0].declared = Some(crate::ir::Declared {
            name: "same".into(),
            returns: "int".into(),
            parameters: vec![Variable { name: "extra".into(), ty: "int".into() }],
            locals: Vec::new(),
            inlined: Vec::new(),
        });
        b.functions[0].parameters.push(Variable { name: "extra".into(), ty: "int32_t".into() });
        let d = compare(&a, &b);
        assert!(d.breaking);
        assert_eq!(d.breaking_changes.len(), 1);
        assert_eq!(d.breaking_changes[0].category, "exported_signature_changed");
        assert!(d.guessed_signature_changes.is_empty());

        // 4. Both sides known (dwarf) with IDENTICAL declared signature (e.g. by-value struct where decompiler guessed differently): NOT breaking.
        let mut s1 = empty_model();
        let mut fs1 = make_fn("take_pair", 0x1000, "int32_t", Vec::new());
        fs1.signature_from = "dwarf";
        fs1.parameters = vec![Variable { name: "param_1".into(), ty: "uint64_t".into() }];
        fs1.declared = Some(crate::ir::Declared {
            name: "take_pair".into(),
            returns: "int".into(),
            parameters: vec![Variable { name: "p".into(), ty: "struct Pair".into() }],
            locals: Vec::new(),
            inlined: Vec::new(),
        });
        s1.functions.push(fs1);
        let mut s2 = s1.clone();
        s2.functions[0].parameters = vec![
            Variable { name: "param_1".into(), ty: "int32_t".into() },
            Variable { name: "param_2".into(), ty: "int32_t".into() },
        ];
        let d = compare(&s1, &s2);
        assert!(!d.breaking);
        assert_eq!(d.guessed_signature_changes.len(), 1);

        // 5. Same Itanium C++ symbol (symbol_parameters) or MSVC symbol (symbol) with different decompiler guess: NOT breaking.
        let mut c1 = empty_model();
        let mut fc1 = make_fn("_Z3fooii", 0x1000, "void", Vec::new());
        fc1.signature_from = "symbol_parameters";
        c1.functions.push(fc1);
        let mut c2 = c1.clone();
        c2.functions[0].returns = "int32_t".into();
        let d = compare(&c1, &c2);
        assert!(!d.breaking);
        assert_eq!(d.guessed_signature_changes.len(), 1);
        assert!(d.guessed_signature_changes[0].detail.contains("parameters fixed by the C++ name"));

        // 6. Another name for what may be the same type is listed; other types are breaking, also where the recovered ones are equal.
        let declare = |ty: &str| {
            let mut m = empty_model();
            m.bits = 64;
            let mut f = make_fn("conv", 0x1000, "int64_t", Vec::new());
            f.signature_from = "dwarf";
            f.declared = Some(Declared { name: "conv".into(), returns: ty.into(), parameters: Vec::new(), locals: Vec::new(), inlined: Vec::new() });
            m.functions.push(f);
            m
        };
        for (before, after, breaks, listed) in [
            ("long int", "long", false, 0),
            ("long long unsigned int", "unsigned long", false, 0),
            ("const char *", "char *", false, 0),
            ("long", "my_long", false, 1),
            ("struct S *", "struct T *", true, 0),
            ("int", "unsigned int", true, 0),
            ("char", "signed char", true, 0),
            ("int *", "int * *", true, 0),
        ] {
            let d = compare(&declare(before), &declare(after));
            assert_eq!((d.breaking, d.guessed_signature_changes.len()), (breaks, listed), "{before} -> {after}");
            assert_eq!(d.identical, !breaks && listed == 0, "{before} -> {after}");
        }

        // 7. Both Wasm (typed bytecode): changed signature IS breaking.
        let mut w1 = empty_model();
        let mut fw1 = make_fn("add", 0x10, "int32_t", Vec::new());
        fw1.signature_from = "wasm";
        w1.functions.push(fw1);
        let mut w2 = w1.clone();
        w2.functions[0].parameters.push(Variable { name: "y".into(), ty: "int32_t".into() });
        let d = compare(&w1, &w2);
        assert!(d.breaking);
        assert_eq!(d.breaking_changes[0].category, "exported_signature_changed");
    }

    #[test]
    fn global_short_vs_full_form_does_not_flag_unchanged_function() {
        let deref_g = |ty: &str| Expr::Deref(Box::new(Expr::Cast {
            to: format!("{ty} *"),
            value: Box::new(Expr::AddressOf(Box::new(Expr::Global("mixed".into())))),
        }));
        let mut a = empty_model();
        a.globals.push(crate::ir::GlobalVariable { name: "mixed".into(), address: 0x4000, ty: "uint32_t".into(), initial: None });
        let mut fa = make_fn("reader", 0x1000, "uint32_t", vec![Stmt::Return(Some(Expr::Global("mixed".into())))]);
        fa.globals.push(Variable { name: "mixed".into(), ty: "undefined4".into() });
        a.functions.push(fa);

        // Another function started accessing `mixed` as a narrower type, so `mixed` is now `undefined1[4]`
        // and `reader` prints `*(undefined4 *)&mixed` instead of plain `mixed`.
        let mut b = empty_model();
        b.globals.push(crate::ir::GlobalVariable { name: "mixed".into(), address: 0x4000, ty: "undefined1[4]".into(), initial: None });
        let mut fb = make_fn("reader", 0x1000, "uint32_t", vec![Stmt::Return(Some(deref_g("undefined4")))]);
        fb.globals.push(Variable { name: "mixed".into(), ty: "undefined4".into() });
        b.functions.push(fb);

        let d = compare(&a, &b);
        assert!(d.functions.changed.is_empty(), "unchanged function flagged: {:?}", d.functions.changed.iter().map(|c| &c.pseudocode_diff).collect::<Vec<_>>());
        assert_eq!(d.functions.unchanged, 1);

        // A real change in `reader` itself (e.g., signedness change) must still be reported.
        let mut c = b.clone();
        c.functions[0].body = vec![Stmt::Return(Some(deref_g("int32_t")))];
        c.functions[0].globals = vec![Variable { name: "mixed".into(), ty: "int32_t".into() }];
        let d2 = compare(&a, &c);
        assert_eq!(d2.functions.changed.len(), 1);
    }
}
