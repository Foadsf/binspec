//! Built-in Model Context Protocol (MCP) stdio JSON-RPC 2.0 server (`binspec --mcp`).
//!
//! Lets AI agents and IDE clients inspect large binaries incrementally without dumping
//! multi-megabyte full specifications into context.

use crate::ir::Model;
use crate::{analyze, cache, diff, emit, engine, sha256};
use anyhow::{anyhow, Context, Result};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Size and time of change of the files a model was made from.
type Stamp = [Option<(u64, std::time::SystemTime)>; 4];

#[derive(Default)]
pub struct ServerState {
    cache: HashMap<(String, Option<String>, Option<String>, Option<String>, bool, bool, bool), (Stamp, Model)>,
    disk_cache: Option<PathBuf>,
}

impl ServerState {
    pub fn with_disk_cache(dir: Option<PathBuf>) -> Self {
        Self { cache: HashMap::new(), disk_cache: dir }
    }

    #[allow(clippy::too_many_arguments)]
    fn load_model(
        &mut self,
        path: &str,
        pdb: Option<&str>,
        dsym: Option<&str>,
        svd: Option<&str>,
        skip_runtime: bool,
        bundle: bool,
        redact_secrets: bool,
    ) -> Result<&Model> {
        let key = (
            path.to_string(),
            pdb.map(String::from),
            dsym.map(String::from),
            svd.map(String::from),
            skip_runtime,
            bundle,
            redact_secrets,
        );
        // The usual reason for a second question is that the program was built again.
        let stamp: Stamp = [Some(path), pdb, dsym, svd].map(|f| std::fs::metadata(f?).and_then(|m| Ok((m.len(), m.modified()?))).ok());
        if self.cache.get(&key).is_none_or(|(at, _)| *at != stamp) {
            let bin = Path::new(path);
            let data = std::fs::read(bin).with_context(|| format!("cannot read '{path}'"))?;
            let bin_sha = sha256(&data);
            let disk_key = self.disk_cache.as_ref().map(|_| {
                cache::CacheKey {
                    binary_sha256: &bin_sha,
                    pdb_sha256: pdb.map(Path::new).and_then(cache::file_sha256),
                    dsym_sha256: dsym.map(Path::new).and_then(cache::file_sha256),
                    svd_sha256: svd.map(Path::new).and_then(cache::file_sha256),
                    arch: None,
                    base: 0,
                    entries: &[],
                    slice: None,
                    member: None,
                    max_insns: 100_000,
                    max_functions: usize::MAX,
                    only: &[],
                    interface_only: false,
                    data_only: false,
                    skip_runtime,
                    scan_prologues: false,
                    bundle,
                    redact_secrets,
                    ui_capture_sha256: None,
                    har_sha256: None,
                    locate: false,
                }
                .digest()
            });
            if let (Some(dir), Some(dk)) = (&self.disk_cache, &disk_key) {
                if let Some(hit) = cache::get(dir, dk) {
                    self.cache.insert(key.clone(), (stamp, hit));
                    return Ok(&self.cache[&key].1);
                }
            }
            let full = std::path::absolute(bin)?;
            let full_str = full.to_str().context("path is not valid Unicode")?.to_string();
            let pdb_abs = pdb
                .map(|p| std::path::absolute(Path::new(p))?.to_str().map(String::from).context("pdb path is not valid Unicode"))
                .transpose()?;
            let dsym_abs = dsym
                .map(|p| std::path::absolute(Path::new(p))?.to_str().map(String::from).context("dsym path is not valid Unicode"))
                .transpose()?;
            let svd_abs = svd
                .map(|p| std::path::absolute(Path::new(p))?.to_str().map(String::from).context("svd path is not valid Unicode"))
                .transpose()?;
            let cores = std::thread::available_parallelism().map_or(1, |n| n.get()).min(16);
            let opts = analyze::Options {
                job: engine::Job {
                    path: full_str,
                    pdb: pdb_abs,
                    dsym: dsym_abs,
                    svd: svd_abs,
                    snapshot: None,
                    in_process: false,
                    sha256: bin_sha,
                    arch: None,
                    base: 0,
                    entries: Vec::new(),
                    slice: None,
                    member: None,
                    scan_prologues: false,
                    max_insns: 100_000,
                    measure: false,
                    locate: false,
                },
                jobs: cores.max(1),
                timeout: Duration::from_secs(120),
                max_functions: usize::MAX,
                only: Vec::new(),
                interface_only: false,
                data_only: false,
                skip_runtime,
                bundle,
                fn_cache_dir: self.disk_cache.clone(),
                quiet: true,
            };
            let mut m = analyze::analyze(&data, &opts)?;
            if redact_secrets {
                let _ = crate::redact::redact_model(&mut m);
            }
            if let (Some(dir), Some(dk)) = (&self.disk_cache, &disk_key) {
                let _ = cache::put(dir, dk, &m);
            }
            self.cache.insert(key.clone(), (stamp, m));
        }
        Ok(&self.cache[&key].1)
    }
}

fn tool_list() -> Value {
    json!({
        "tools": [
            {
                "name": "analyze_binary",
                "description": "Analyse a binary file and return architectural summary (format, arch, OS, sections, libraries, imports, exports, function/recovery counts, diagnostics).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Path to binary file" },
                        "pdb": { "type": "string", "description": "Optional PDB file path" },
                        "dsym": { "type": "string", "description": "Optional Mach-O dSYM path" },
                        "skip_runtime": { "type": "boolean", "description": "Omit standard CRT/runtime boilerplate" }
                    },
                    "required": ["path"]
                }
            },
            {
                "name": "list_functions",
                "description": "List recovered functions in a binary with optional substring filter and pagination.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" },
                        "pdb": { "type": "string" },
                        "dsym": { "type": "string" },
                        "filter": { "type": "string", "description": "Case-insensitive substring match on function name" },
                        "skip_runtime": { "type": "boolean" },
                        "offset": { "type": "integer", "minimum": 0 },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 500 }
                    },
                    "required": ["path"]
                }
            },
            {
                "name": "decompile_function",
                "description": "Return recovered C pseudocode, SysML v2, Mermaid CFG, or JSON for a single function by name or hex address.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" },
                        "function": { "type": "string", "description": "Function name or hex address" },
                        "format": { "type": "string", "enum": ["c", "json", "mermaid", "sysml"], "default": "c" },
                        "pdb": { "type": "string" },
                        "dsym": { "type": "string" }
                    },
                    "required": ["path", "function"]
                }
            },
            {
                "name": "inspect_types",
                "description": "Return recovered DWARF/PDB structs, unions, enums, global variables, and C++ vtables for a binary.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" },
                        "pdb": { "type": "string" },
                        "dsym": { "type": "string" }
                    },
                    "required": ["path"]
                }
            },
            {
                "name": "inspect_ui",
                "description": "Extract TUI/GUI views, widgets, menus, keyboard shortcuts, events, and UX transitions from a binary in JSON, UI-XML, Slint, or QML.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" },
                        "format": { "type": "string", "enum": ["json", "ui-xml", "slint", "qml"], "default": "json" },
                        "bundle": { "type": "boolean", "description": "Inspect sibling bundle files (AppxManifest, Electron ASAR, .ui/.qml)" },
                        "redact_secrets": { "type": "boolean" },
                        "pdb": { "type": "string" },
                        "dsym": { "type": "string" }
                    },
                    "required": ["path"]
                }
            },
            {
                "name": "inspect_surfaces",
                "description": "Discover application fabric, 3-valued UI observability, CLI flags, embedded scripting engines, plugin loaders/paths, IPC protocols, and network endpoints.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" },
                        "bundle": { "type": "boolean", "description": "Inspect sibling bundle files beside the binary" },
                        "redact_secrets": { "type": "boolean" }
                    },
                    "required": ["path"]
                }
            },
            {
                "name": "inspect_security",
                "description": "Return binary hardening posture (PIE, NX, RELRO, canary, CFG, RWX), AST security sink findings, detected crypto constants, certificates, and embedded Protobuf schemas.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" },
                        "redact_secrets": { "type": "boolean" }
                    },
                    "required": ["path"]
                }
            },
            {
                "name": "diff_binaries",
                "description": "Compare two binaries semantically and return Markdown, JSON, or SARIF v2.1.0 diff.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "before": { "type": "string", "description": "Path to baseline binary" },
                        "after": { "type": "string", "description": "Path to updated binary" },
                        "format": { "type": "string", "enum": ["markdown", "json", "sarif"], "default": "markdown" },
                        "before_pdb": { "type": "string" },
                        "after_pdb": { "type": "string" }
                    },
                    "required": ["before", "after"]
                }
            }
        ]
    })
}

fn call_tool(state: &mut ServerState, name: &str, args: &Value) -> Result<String> {
    let str_arg = |k: &str| args.get(k).and_then(Value::as_str);
    let bool_arg = |k: &str| args.get(k).and_then(Value::as_bool).unwrap_or(false);
    match name {
        "analyze_binary" => {
            let path = str_arg("path").ok_or_else(|| anyhow!("missing 'path'"))?;
            let m = state.load_model(path, str_arg("pdb"), str_arg("dsym"), str_arg("svd"), bool_arg("skip_runtime"), false, false)?;
            let complete = m.functions.iter().filter(|f| f.recovery == "complete").count();
            let partial = m.functions.iter().filter(|f| f.recovery == "partial").count();
            let failed = m.functions.iter().filter(|f| f.recovery == "failed").count();
            Ok(serde_json::to_string_pretty(&json!({
                "title": m.title(),
                "sha256": m.sha256,
                "size": m.size,
                "format": m.format,
                "kind": m.kind,
                "os": m.os,
                "architecture": m.architecture,
                "bits": m.bits,
                "stripped": m.stripped,
                "libraries": m.libraries,
                "sections": m.sections.len(),
                "imports": m.imports.len(),
                "exports": m.exports.len(),
                "types": m.types.len(),
                "globals": m.globals.len(),
                "vtables": m.vtables.len(),
                "functions": { "total": m.functions.len(), "complete": complete, "partial": partial, "failed": failed },
                "diagnostics": m.diagnostics,
            }))?)
        }
        "list_functions" => {
            let path = str_arg("path").ok_or_else(|| anyhow!("missing 'path'"))?;
            let m = state.load_model(path, str_arg("pdb"), str_arg("dsym"), str_arg("svd"), bool_arg("skip_runtime"), false, false)?;
            let filter = str_arg("filter").map(|s| s.to_ascii_lowercase());
            let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
            let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100).clamp(1, 500) as usize;
            let matching: Vec<_> = m
                .functions
                .iter()
                .filter(|f| {
                    filter.as_deref().is_none_or(|q| {
                        f.name.to_ascii_lowercase().contains(q)
                            || f.demangled.as_deref().is_some_and(|d| d.to_ascii_lowercase().contains(q))
                    })
                })
                .collect();
            let total = matching.len();
            let page: Vec<Value> = matching
                .into_iter()
                .skip(offset)
                .take(limit)
                .map(|f| {
                    json!({
                        "name": f.name,
                        "demangled": f.demangled,
                        "source": f.source,
                        "recognized": f.recognized,
                        "address": format!("{:#x}", f.address),
                        "size": f.size,
                        "instructions": f.instructions,
                        "complexity": f.cyclomatic_complexity,
                        "recovery": f.recovery,
                        "calls": f.calls.len(),
                        "uses": f.uses.len(),
                    })
                })
                .collect();
            Ok(serde_json::to_string_pretty(&json!({ "total": total, "offset": offset, "functions": page }))?)
        }
        "decompile_function" => {
            let path = str_arg("path").ok_or_else(|| anyhow!("missing 'path'"))?;
            let query = str_arg("function").ok_or_else(|| anyhow!("missing 'function'"))?;
            let fmt = str_arg("format").unwrap_or("c");
            let m = state.load_model(path, str_arg("pdb"), str_arg("dsym"), str_arg("svd"), false, false, false)?;
            let addr_q = crate::parse_number(query.trim_start_matches("fn_")).ok();
            let func = m
                .functions
                .iter()
                .find(|f| f.name == query || addr_q == Some(f.address))
                .ok_or_else(|| anyhow!("no function matching '{query}'"))?;
            match fmt {
                "c" => Ok(emit::c::render_function(&m, func)),
                "json" => Ok(serde_json::to_string_pretty(func)?),
                "mermaid" => {
                    let mut single = analyze::empty_model();
                    single.format = m.format.clone();
                    single.kind = m.kind.clone();
                    single.architecture = m.architecture.clone();
                    single.bits = m.bits;
                    single.endianness = m.endianness;
                    single.functions.push(func.clone());
                    Ok(emit::mermaid::render(&single))
                }
                "sysml" => {
                    let mut single = analyze::empty_model();
                    single.format = m.format.clone();
                    single.kind = m.kind.clone();
                    single.os = m.os.clone();
                    single.architecture = m.architecture.clone();
                    single.bits = m.bits;
                    single.endianness = m.endianness;
                    single.types = m.types.clone();
                    single.functions.push(func.clone());
                    Ok(emit::sysml::render(&single))
                }
                other => Err(anyhow!("unsupported format '{other}'")),
            }
        }
        "inspect_types" => {
            let path = str_arg("path").ok_or_else(|| anyhow!("missing 'path'"))?;
            let m = state.load_model(path, str_arg("pdb"), str_arg("dsym"), str_arg("svd"), false, false, false)?;
            Ok(serde_json::to_string_pretty(&json!({
                "types": m.types,
                "globals": m.globals,
                "vtables": m.vtables,
            }))?)
        }
        "inspect_ui" => {
            let path = str_arg("path").ok_or_else(|| anyhow!("missing 'path'"))?;
            let fmt = str_arg("format").unwrap_or("json");
            let m = state.load_model(
                path,
                str_arg("pdb"),
                str_arg("dsym"),
                str_arg("svd"),
                false,
                bool_arg("bundle"),
                bool_arg("redact_secrets"),
            )?;
            match fmt {
                "ui-xml" => Ok(emit::ui_xml::render(m)),
                "slint" => Ok(emit::slint::render(m)),
                "qml" => Ok(emit::qml::render(m)),
                "json" => Ok(serde_json::to_string_pretty(&m.ui)?),
                other => Err(anyhow!("unsupported UI format '{other}'")),
            }
        }
        "inspect_surfaces" => {
            let path = str_arg("path").ok_or_else(|| anyhow!("missing 'path'"))?;
            let m = state.load_model(path, None, None, None, false, bool_arg("bundle"), bool_arg("redact_secrets"))?;
            Ok(serde_json::to_string_pretty(&m.surfaces)?)
        }
        "inspect_security" => {
            let path = str_arg("path").ok_or_else(|| anyhow!("missing 'path'"))?;
            let m = state.load_model(path, None, None, None, false, false, bool_arg("redact_secrets"))?;
            Ok(serde_json::to_string_pretty(&json!({
                "security": m.security,
                "protocols": m.protocols,
            }))?)
        }
        "diff_binaries" => {
            let before = str_arg("before").ok_or_else(|| anyhow!("missing 'before'"))?;
            let after = str_arg("after").ok_or_else(|| anyhow!("missing 'after'"))?;
            let fmt = str_arg("format").unwrap_or("markdown");
            let a = state.load_model(before, str_arg("before_pdb"), None, None, false, false, false)?.clone();
            let b = state.load_model(after, str_arg("after_pdb"), None, None, false, false, false)?;
            let d = diff::compare(&a, b);
            match fmt {
                "json" => Ok(serde_json::to_string_pretty(&d)?),
                "sarif" => Ok(emit::sarif::render_diff(&d)),
                _ => Ok(diff::render_markdown(&d)),
            }
        }
        other => Err(anyhow!("unknown tool '{other}'")),
    }
}

/// Process a single JSON-RPC 2.0 request line and return an optional JSON response line.
pub fn handle_message(state: &mut ServerState, line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let req: Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(e) => {
            return Some(json!({ "jsonrpc": "2.0", "id": Value::Null, "error": { "code": -32700, "message": format!("parse error: {e}") } }).to_string());
        }
    };
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    if id.is_none() {
        // Notification (e.g. notifications/initialized): no response.
        return None;
    }
    let id = id.unwrap();
    let resp = match method {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "binspec", "version": env!("CARGO_PKG_VERSION") }
            }
        }),
        "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
        "tools/list" => json!({ "jsonrpc": "2.0", "id": id, "result": tool_list() }),
        "tools/call" => {
            let params = req.get("params").cloned().unwrap_or(Value::Null);
            let tname = params.get("name").and_then(Value::as_str).unwrap_or("");
            let targs = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            match call_tool(state, tname, &targs) {
                Ok(text) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "content": [{ "type": "text", "text": text }] }
                }),
                Err(e) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "isError": true, "content": [{ "type": "text", "text": format!("{e:#}") }] }
                }),
            }
        }
        other => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("method not found: {other}") }
        }),
    };
    Some(resp.to_string())
}

/// Run the stdio JSON-RPC MCP server loop until EOF.
pub fn serve_stdio() -> Result<()> {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    let mut state = ServerState::with_disk_cache(cache::default_dir());
    for line in stdin.lock().lines() {
        let line = line?;
        if let Some(reply) = handle_message(&mut state, &line) {
            writeln!(stdout, "{reply}")?;
            stdout.flush()?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_changed_file_is_read_again() {
        let file = std::env::temp_dir().join(format!("binspec_mcp_{}", std::process::id()));
        let mut st = ServerState::default();
        let mut size = |data: &[u8]| {
            std::fs::write(&file, data).unwrap();
            let text = call_tool(&mut st, "analyze_binary", &json!({ "path": file.to_str().unwrap() })).unwrap();
            serde_json::from_str::<Value>(&text).unwrap()["size"].as_u64().unwrap()
        };
        assert_eq!((size(&[7; 300]), size(&[7; 300]), size(&[7; 400])), (300, 300, 400));
        assert_eq!(st.cache.len(), 1, "the model of the old file is gone");
        std::fs::remove_file(&file).unwrap();
    }

    #[test]
    fn mcp_handshake_and_tools_list() {
        let mut st = ServerState::default();
        let init = handle_message(&mut st, r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#).unwrap();
        let v: Value = serde_json::from_str(&init).unwrap();
        assert_eq!(v["result"]["serverInfo"]["name"], "binspec");
        assert!(handle_message(&mut st, r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).is_none());
        let list = handle_message(&mut st, r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#).unwrap();
        let lv: Value = serde_json::from_str(&list).unwrap();
        let tools = lv["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 8);
        assert!(tools.iter().any(|t| t["name"] == "decompile_function"));
        assert!(tools.iter().any(|t| t["name"] == "inspect_ui"));
        assert!(tools.iter().any(|t| t["name"] == "inspect_surfaces"));
        assert!(tools.iter().any(|t| t["name"] == "inspect_security"));
    }
}
