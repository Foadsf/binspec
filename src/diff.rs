//! Semantic diff between two recovered `Model` specifications.
//!
//! Compares metadata, libraries, sections, imports, exports, data types, globals, and functions
//! (matching by symbol name, stripped structural identity, or address) and produces deterministic
//! JSON or Markdown output.

use crate::emit::c;
use crate::ir::{Function, Model};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

pub const DIFF_SCHEMA: &str = "binspec-diff/1";

#[derive(Serialize)]
pub struct Diff {
    pub schema: &'static str,
    pub generator: String,
    pub identical: bool,
    pub before: Summary,
    pub after: Summary,
    pub libraries: ListDiff<String>,
    pub sections: ChangeSet<String, SectionChange>,
    pub imports: ChangeSet<String, ImportChange>,
    pub exports: ChangeSet<String, ExportChange>,
    pub types: ChangeSet<String, TypeChange>,
    pub globals: ChangeSet<String, GlobalChange>,
    pub functions: FunctionDiff,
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

/// Normalised fingerprint of a function body for matching moved functions across stripped builds.
fn structural_key(f: &Function) -> String {
    let body = c::function_body(f);
    let mut lines: Vec<&str> = body.lines().skip(1).collect();
    if lines.is_empty() {
        lines.push(&body);
    }
    format!("{}|{}|{}|{}", f.returns, f.parameters.len(), f.uses.join(","), lines.join("\n"))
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

    // Structural match for remaining stripped (synthetic) functions when unique on both sides.
    let mut struct_a: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut struct_b: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (i, f) in a.functions.iter().enumerate().filter(|(i, f)| !used_a[*i] && is_synthetic(&f.name)) {
        struct_a.entry(structural_key(f)).or_default().push(i);
    }
    for (j, f) in b.functions.iter().enumerate().filter(|(j, f)| !used_b[*j] && is_synthetic(&f.name)) {
        struct_b.entry(structural_key(f)).or_default().push(j);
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
    for (i, j) in pairs {
        let (fa, fb) = (&a.functions[i], &b.functions[j]);
        let sig_a = c::signature(fa);
        let sig_b = c::signature(fb);
        let code_a = c::function_body(fa);
        let code_b = c::function_body(fb);
        let calls_a: BTreeSet<String> = fa.calls.iter().cloned().collect();
        let calls_b: BTreeSet<String> = fb.calls.iter().cloned().collect();
        let (calls_added, calls_removed) = diff_sets(&calls_a, &calls_b);
        let uses_a: BTreeSet<String> = fa.uses.iter().cloned().collect();
        let uses_b: BTreeSet<String> = fb.uses.iter().cloned().collect();
        let (uses_added, uses_removed) = diff_sets(&uses_a, &uses_b);
        let str_a: BTreeSet<String> = fa.strings.iter().cloned().collect();
        let str_b: BTreeSet<String> = fb.strings.iter().cloned().collect();
        let (strings_added, strings_removed) = diff_sets(&str_a, &str_b);

        // Ignore signature line when comparing body text of renamed stripped functions.
        let body_a: Vec<&str> = code_a.lines().skip(1).collect();
        let body_b: Vec<&str> = code_b.lines().skip(1).collect();
        let body_changed = body_a != body_b;
        let sig_changed = fa.returns != fb.returns || fa.parameters != fb.parameters;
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
        functions.changed.push(FunctionChange {
            name: fb.name.clone(),
            before_name: (fa.name != fb.name).then(|| fa.name.clone()),
            before_address: format!("{:#x}", fa.address),
            after_address: format!("{:#x}", fb.address),
            signature_before: sig_changed.then_some(sig_a),
            signature_after: sig_changed.then_some(sig_b),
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
        && functions.changed.is_empty();

    Diff {
        schema: DIFF_SCHEMA,
        generator: format!("binspec {}", env!("CARGO_PKG_VERSION")),
        identical,
        before: summary(a),
        after: summary(b),
        libraries,
        sections,
        imports,
        exports,
        types,
        globals,
        functions,
    }
}

/// Compact context-filtered LCS line diff (bounded to stay fast on large functions).
fn line_diff(a: &[&str], b: &[&str], context: usize) -> Vec<String> {
    if a.len().saturating_mul(b.len()) > 250_000 {
        return vec![format!("@@ diff omitted ({} vs {} lines) @@", a.len(), b.len())];
    }
    let (n, m) = (a.len(), b.len());
    let mut dp = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if a[i] == b[j] { dp[i + 1][j + 1] + 1 } else { dp[i + 1][j].max(dp[i][j + 1]) };
        }
    }
    let mut ops: Vec<(char, &str)> = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if a[i] == b[j] {
            ops.push((' ', a[i]));
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            ops.push(('-', a[i]));
            i += 1;
        } else {
            ops.push(('+', b[j]));
            j += 1;
        }
    }
    while i < n {
        ops.push(('-', a[i]));
        i += 1;
    }
    while j < m {
        ops.push(('+', b[j]));
        j += 1;
    }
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
            let _ = writeln!(o, "- Signature: `{sb}` -> `{sa}`");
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
}
