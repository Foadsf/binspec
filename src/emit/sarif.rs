//! SARIF v2.1.0 emitter for binary analysis diagnostics and semantic binary diffs.

use crate::diff::Diff;
use crate::ir::Model;
use serde::Serialize;

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const SARIF_VERSION: &str = "2.1.0";

#[derive(Serialize)]
struct SarifLog {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: Vec<SarifRun>,
}

#[derive(Serialize)]
struct SarifRun {
    tool: SarifTool,
    results: Vec<SarifResult>,
}

#[derive(Serialize)]
struct SarifTool {
    driver: SarifDriver,
}

#[derive(Serialize)]
struct SarifDriver {
    name: &'static str,
    version: &'static str,
    #[serde(rename = "informationUri")]
    information_uri: &'static str,
    rules: Vec<SarifRule>,
}

#[derive(Serialize)]
struct SarifRule {
    id: &'static str,
    name: &'static str,
    #[serde(rename = "shortDescription")]
    short_description: SarifText,
}

#[derive(Serialize)]
struct SarifText {
    text: String,
}

#[derive(Serialize)]
struct SarifResult {
    #[serde(rename = "ruleId")]
    rule_id: &'static str,
    level: &'static str,
    message: SarifText,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    locations: Vec<SarifLocation>,
}

#[derive(Serialize)]
struct SarifLocation {
    #[serde(rename = "logicalLocations")]
    logical_locations: Vec<SarifLogicalLocation>,
}

#[derive(Serialize)]
struct SarifLogicalLocation {
    name: String,
    #[serde(rename = "fullyQualifiedName")]
    fully_qualified_name: String,
    kind: &'static str,
}

fn rule(id: &'static str, name: &'static str, desc: &str) -> SarifRule {
    SarifRule { id, name, short_description: SarifText { text: desc.into() } }
}

fn logical(name: &str, fqn: String, kind: &'static str) -> Vec<SarifLocation> {
    vec![SarifLocation {
        logical_locations: vec![SarifLogicalLocation { name: name.into(), fully_qualified_name: fqn, kind }],
    }]
}

pub fn render_model(m: &Model) -> String {
    let mut results = Vec::new();
    for d in &m.diagnostics {
        let level = if d.contains("packed") || d.contains("encrypted") || d.contains("UPX") { "warning" } else { "note" };
        results.push(SarifResult {
            rule_id: "BS004",
            level,
            message: SarifText { text: d.clone() },
            locations: logical(&m.title(), format!("{}#{}", m.title(), &m.sha256[..m.sha256.len().min(16)]), "module"),
        });
    }
    for f in &m.functions {
        let fqn = format!("{}@{:#x}", f.name, f.address);
        if f.recovery == "failed" {
            let reason = if f.warnings.is_empty() { "recovery failed".into() } else { f.warnings.join("; ") };
            results.push(SarifResult {
                rule_id: "BS001",
                level: "error",
                message: SarifText { text: format!("Function '{}' at {:#x} failed decompilation: {reason}", f.name, f.address) },
                locations: logical(&f.name, fqn.clone(), "function"),
            });
        } else if f.recovery == "partial" {
            let reason = if f.warnings.is_empty() { "partial recovery".into() } else { f.warnings.join("; ") };
            results.push(SarifResult {
                rule_id: "BS002",
                level: "warning",
                message: SarifText { text: format!("Function '{}' at {:#x} recovered partially: {reason}", f.name, f.address) },
                locations: logical(&f.name, fqn.clone(), "function"),
            });
        }
        if f.calls_through_pointers {
            results.push(SarifResult {
                rule_id: "BS003",
                level: "note",
                message: SarifText { text: format!("Function '{}' at {:#x} performs indirect calls through function pointers", f.name, f.address) },
                locations: logical(&f.name, fqn, "function"),
            });
        }
    }
    if let Some(sec) = &m.security {
        for sf in &sec.findings {
            let rid: &'static str = match sf.rule_id.as_str() {
                "BSSEC001" => "BSSEC001",
                "BSSEC002" => "BSSEC002",
                "BSSEC003" => "BSSEC003",
                "BSSEC004" => "BSSEC004",
                "BSSEC005" => "BSSEC005",
                "BSSEC007" => "BSSEC007",
                "BSSEC008" => "BSSEC008",
                _ => "BSSEC006",
            };
            let lvl: &'static str = match sf.severity.as_str() {
                "error" => "error",
                "warning" => "warning",
                _ => "note",
            };
            let name = sf.function.as_deref().unwrap_or(&sf.category);
            let fqn = sf.location.clone().unwrap_or_else(|| format!("security::{name}"));
            let kind = if sf.function.is_some() { "function" } else { "module" };
            results.push(SarifResult {
                rule_id: rid,
                level: lvl,
                message: SarifText { text: sf.message.clone() },
                locations: logical(name, fqn, kind),
            });
        }
    }
    let log = SarifLog {
        schema: SARIF_SCHEMA,
        version: SARIF_VERSION,
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "binspec",
                    version: env!("CARGO_PKG_VERSION"),
                    information_uri: "https://github.com/Foadsf/binspec",
                    rules: vec![
                        rule("BS001", "FailedFunctionRecovery", "Function could not be decompiled."),
                        rule("BS002", "PartialFunctionRecovery", "Function was only partially recovered; inspect warnings."),
                        rule("BS003", "IndirectPointerCall", "Function invokes dynamic targets through function pointers."),
                        rule("BS004", "BinaryDiagnostic", "Binary-level analysis diagnostic or packing indicator."),
                        rule("BSSEC001", "FormatStringSink", "Non-constant format string passed to printf-family function."),
                        rule("BSSEC002", "UnboundedBufferCopy", "Unbounded string/memory copy routine called."),
                        rule("BSSEC003", "CommandInjectionSink", "Non-constant command passed to shell/process execution routine."),
                        rule("BSSEC004", "HardcodedSecret", "Credential or API token pattern detected in binary strings."),
                        rule("BSSEC005", "WritableExecutableSection", "Binary contains a writable and executable (RWX) section."),
                        rule("BSSEC006", "MissingBinaryHardening", "Binary lacks standard exploit mitigation (NX/DEP or PIE/ASLR)."),
                        rule("BSSEC007", "UncheckedAllocation", "Memory is used without checking whether there was any left."),
                        rule("BSSEC008", "ReplaceableFunctions", "A library calls its own functions by name, so others can replace them."),
                    ],
                },
            },
            results,
        }],
    };
    serde_json::to_string_pretty(&log).expect("SARIF serialization") + "\n"
}

/// Slow and imprecise code, with the measured cost if there is one.
pub fn render_bottlenecks(r: &crate::profile::Report) -> String {
    let results = r
        .findings
        .iter()
        .map(|f| {
            let source = f.source.as_ref().map(|s| format!(" ({s})")).unwrap_or_default();
            let measured = f.function_total.map(|t| format!(" Measured: {t:.1} % of the cost is in this function.")).unwrap_or_default();
            SarifResult {
                rule_id: f.rule,
                level: f.severity,
                message: SarifText { text: format!("{} at {:#x}{source}: {}. Better: {}.{measured}", f.statement, f.address, f.message, f.advice) },
                locations: logical(&f.function, format!("{}@{:#x}", f.function, f.function_address), "function"),
            }
        })
        .collect();
    let log = SarifLog {
        schema: SARIF_SCHEMA,
        version: SARIF_VERSION,
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "binspec",
                    version: env!("CARGO_PKG_VERSION"),
                    information_uri: "https://github.com/Foadsf/binspec",
                    rules: crate::bottlenecks::RULES.iter().map(|r| rule(r.id, r.name, &format!("May cost {}. Better: {}.", r.concern, r.advice))).collect(),
                },
            },
            results,
        }],
    };
    serde_json::to_string_pretty(&log).expect("SARIF serialization") + "\n"
}

pub fn render_diff(d: &Diff) -> String {
    let mut results = Vec::new();
    for lib in &d.libraries.added {
        results.push(SarifResult {
            rule_id: "BSDIFF003",
            level: "warning",
            message: SarifText { text: format!("New shared library dependency added: {lib}") },
            locations: logical(lib, format!("library::{lib}"), "module"),
        });
    }
    for imp in &d.imports.added {
        results.push(SarifResult {
            rule_id: "BSDIFF003",
            level: "warning",
            message: SarifText { text: format!("New external import added: {imp}") },
            locations: logical(imp, format!("import::{imp}"), "function"),
        });
    }
    for f in &d.functions.changed {
        let mut details = Vec::new();
        if f.signature_before.is_some() {
            let note = match (f.signature_from_before, f.signature_from_after) {
                (Some(fb), Some(fa)) => format!("signature changed ({fb} -> {fa})"),
                _ => "signature changed".to_string(),
            };
            details.push(note);
        }
        if f.body_changed {
            details.push("body changed".to_string());
        }
        if !f.uses_added.is_empty() {
            details.push(format!("added imports: {}", f.uses_added.join(", ")));
        }
        if !f.calls_added.is_empty() {
            details.push(format!("added calls: {}", f.calls_added.join(", ")));
        }
        let msg = if details.is_empty() {
            format!("Function '{}' changed between {} and {}", f.name, f.before_address, f.after_address)
        } else {
            format!("Function '{}' ({} -> {}): {}", f.name, f.before_address, f.after_address, details.join("; "))
        };
        results.push(SarifResult {
            rule_id: "BSDIFF001",
            level: "warning",
            message: SarifText { text: msg },
            locations: logical(&f.name, format!("{}@{}", f.name, f.after_address), "function"),
        });
    }
    for f in &d.functions.added {
        results.push(SarifResult {
            rule_id: "BSDIFF002",
            level: "note",
            message: SarifText { text: format!("Function '{}' added at {} ({})", f.name, f.address, f.signature) },
            locations: logical(&f.name, format!("{}@{}", f.name, f.address), "function"),
        });
    }
    for f in &d.functions.removed {
        results.push(SarifResult {
            rule_id: "BSDIFF002",
            level: "note",
            message: SarifText { text: format!("Function '{}' removed (was at {})", f.name, f.address) },
            locations: logical(&f.name, format!("{}@{}", f.name, f.address), "function"),
        });
    }
    for e in &d.exports.added {
        results.push(SarifResult {
            rule_id: "BSDIFF004",
            level: "note",
            message: SarifText { text: format!("Export added: {e}") },
            locations: logical(e, format!("export::{e}"), "function"),
        });
    }
    for e in &d.exports.removed {
        results.push(SarifResult {
            rule_id: "BSDIFF004",
            level: "warning",
            message: SarifText { text: format!("Export removed: {e}") },
            locations: logical(e, format!("export::{e}"), "function"),
        });
    }
    for t in &d.types.changed {
        results.push(SarifResult {
            rule_id: "BSDIFF004",
            level: "warning",
            message: SarifText { text: format!("Type '{}' layout changed ({} -> {} bytes)", t.name, t.size_before, t.size_after) },
            locations: logical(&t.name, format!("type::{}", t.name), "type"),
        });
    }
    for g in &d.guessed_signature_changes {
        results.push(SarifResult {
            rule_id: "BSDIFF005",
            level: "note",
            message: SarifText {
                text: format!("Guessed signature change on export '{}' (not breaking): {} -> {} ({} -> {}; {})", g.target, g.before, g.after, g.before_from, g.after_from, g.detail),
            },
            locations: logical(&g.target, format!("export::{}", g.target), "function"),
        });
    }
    let log = SarifLog {
        schema: SARIF_SCHEMA,
        version: SARIF_VERSION,
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "binspec",
                    version: env!("CARGO_PKG_VERSION"),
                    information_uri: "https://github.com/Foadsf/binspec",
                    rules: vec![
                        rule("BSDIFF001", "ChangedFunction", "Function signature, calls, or algorithm changed."),
                        rule("BSDIFF002", "AddedOrRemovedFunction", "Function was added or removed between builds."),
                        rule("BSDIFF003", "ImportSurfaceChange", "Binary added new shared libraries or external imports."),
                        rule("BSDIFF004", "InterfaceOrTypeChange", "Exported interface or debug type layout changed."),
                        rule("BSDIFF005", "GuessedSignatureChange", "Exported function signature changed where at least one side was guessed (not counted as breaking)."),
                    ],
                },
            },
            results,
        }],
    };
    serde_json::to_string_pretty(&log).expect("SARIF serialization") + "\n"
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::*;

    #[test]
    fn sarif_model_and_diff_emit_valid_v2_1_0() {
        let mut m = crate::analyze::empty_model();
        m.format = "ELF".into();
        m.kind = "executable".into();
        m.architecture = "x86_64".into();
        m.sha256 = "abcdef0123456789".into();
        m.functions.push(Function {
            name: "dispatch".into(),
            demangled: None,
            source: None,
            recognized: None,
            address: 0x2000,
            size: 16,
            instructions: 4,
            cyclomatic_complexity: 1,
            found_by: "symbol",
            entry_point: false,
            exported: false,
            never_returns: false,
            recovery: "partial",
            warnings: vec!["unmodelled".into()],
            returns: "void".into(),
            parameters: Vec::new(),
            signature_from: "guessed",
            parameters_may_be_missing: false,
            declared: None,
            locals: Vec::new(),
            globals: Vec::new(),
            calls: Vec::new(),
            uses: Vec::new(),
            calls_through_pointers: true,
            strings: Vec::new(),
            body: Vec::new(),
        });
        let s = render_model(&m);
        let v: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert_eq!(v["version"], "2.1.0");
        let results = v["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0]["ruleId"], "BS002");
        assert_eq!(results[1]["ruleId"], "BS003");

        let d = crate::diff::compare(&crate::analyze::empty_model(), &m);
        let ds = render_diff(&d);
        let dv: serde_json::Value = serde_json::from_str(&ds).unwrap();
        assert_eq!(dv["version"], "2.1.0");
        assert_eq!(dv["runs"][0]["results"][0]["ruleId"], "BSDIFF002");
    }
}
