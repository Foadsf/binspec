//! Static programmatic, CLI, scripting, plugin, IPC, and network surface discovery,
//! plus authoritative fabric classification and three-valued UI observability.

use crate::ir::{AppSurfaces, CliSurface, IpcSurface, Model, NetworkEndpoint, ScriptingEngine};
use crate::ui::bundle::{pe_subsystem, BundleScanResult};
use std::collections::{BTreeMap, BTreeSet};

const NOTABLE_CLI_FLAGS: &[&str] = &[
    "--headless",
    "--batch",
    "--batch-mode",
    "--script",
    "--eval",
    "--exec",
    "--execute",
    "--command",
    "--cmd",
    "--remote-debugging-port",
    "--inspect",
    "--inspect-brk",
    "--listen",
    "--port",
    "--socket",
    "--rpc",
    "--json",
    "--nogui",
    "--no-gui",
    "--stdio",
    "--lsp",
    "--dap",
    "--mcp",
    "--console",
    "--no-window",
    "--daemon",
    "--server",
    "--automation",
];

const PLUGIN_LOADERS: &[&str] = &[
    "dlopen",
    "dlsym",
    "LoadLibraryA",
    "LoadLibraryW",
    "LoadLibraryExA",
    "LoadLibraryExW",
    "g_module_open",
    "QPluginLoader",
    "_ZN13QPluginLoader4loadEv",
    "lt_dlopen",
];

const INTERPRETER_SYMS: &[(&str, &[&str])] = &[
    (
        "python",
        &[
            "PyRun_SimpleString",
            "PyRun_SimpleStringFlags",
            "PyRun_String",
            "PyRun_StringFlags",
            "Py_Initialize",
            "Py_InitializeEx",
            "PyImport_ImportModule",
            "PyGILState_Ensure",
        ],
    ),
    (
        "lua",
        &[
            "luaL_loadstring",
            "luaL_dostring",
            "lua_pcallk",
            "lua_pcall",
            "luaL_newstate",
            "lua_newstate",
            "luaJIT_setmode",
        ],
    ),
    ("tcl", &["Tcl_Eval", "Tcl_EvalEx", "Tcl_EvalFile", "Tcl_CreateInterp", "Tcl_EvalObjEx"]),
    (
        "javascript",
        &[
            "JS_Eval",
            "JS_NewRuntime",
            "JS_NewContext",
            "duk_eval_raw",
            "duk_peval",
            "duk_create_heap",
            "JSEvaluateScript",
            "JSGlobalContextCreate",
            "v8::Script::Compile",
            "node::Start",
        ],
    ),
    ("ruby", &["rb_eval_string", "rb_eval_string_protect", "ruby_init"]),
    ("guile", &["scm_c_eval_string", "scm_shell", "scm_init_guile"]),
    ("jvm", &["JNI_CreateJavaVM", "JNI_GetCreatedJavaVMs"]),
    ("dotnet", &["coreclr_execute_assembly", "hostfxr_main", "mono_jit_exec", "mono_runtime_invoke"]),
];

fn all_strings(m: &Model) -> BTreeSet<&str> {
    let mut set = BTreeSet::new();
    for s in &m.strings {
        set.insert(s.value.as_str());
    }
    for f in &m.functions {
        for s in &f.strings {
            set.insert(s.as_str());
        }
    }
    if let Some(d) = &m.data {
        for s in &d.strings {
            set.insert(s.value.as_str());
        }
    }
    set
}

fn all_symbols(m: &Model) -> BTreeSet<String> {
    let mut syms = BTreeSet::new();
    for i in &m.imports {
        let base = i.name.split('@').next().unwrap_or(&i.name);
        syms.insert(base.to_string());
        if let Some(stripped) = base.strip_prefix('_') {
            syms.insert(stripped.to_string());
        }
        if let Some(d) = &i.demangled {
            syms.insert(d.clone());
        }
    }
    for e in &m.exports {
        syms.insert(e.name.clone());
        if let Some(stripped) = e.name.strip_prefix('_') {
            syms.insert(stripped.to_string());
        }
    }
    for f in &m.functions {
        syms.insert(f.name.clone());
        if let Some(d) = &f.demangled {
            syms.insert(d.clone());
        }
    }
    syms
}

fn scan_cli_flags(s: &str, flags: &mut BTreeSet<String>) {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i + 3 < bytes.len() {
        if bytes[i] == b'-' && bytes[i + 1] == b'-' && bytes[i + 2].is_ascii_lowercase() {
            let prev_ok = i == 0 || !matches!(bytes[i - 1], b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-');
            if prev_ok {
                let mut j = i + 2;
                while j < bytes.len() && (bytes[j].is_ascii_lowercase() || bytes[j].is_ascii_digit() || bytes[j] == b'-') && j - i <= 36 {
                    j += 1;
                }
                let next_ok = j == bytes.len() || !matches!(bytes[j], b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-');
                if next_ok && j - i >= 4 {
                    let fl = &s[i..j];
                    if !fl.starts_with("--webkit-") && !fl.starts_with("--moz-") && !fl.starts_with("--ms-") && !fl.ends_with('-') {
                        flags.insert(fl.to_string());
                    }
                }
                i = j;
                continue;
            }
        }
        i += 1;
    }
}

fn looks_like_plugin_path(s: &str) -> bool {
    if s.len() < 6 || s.len() > 160 || s.contains("://") || s.contains('\n') || s.contains(' ') {
        return false;
    }
    let low = s.to_ascii_lowercase();
    // Texts without an end marker run into each other: "response/scripts" and "comctl32" are two.
    ["/plugin", "\\plugin", "/plug-in", "/extension", "\\extension", "/addon", "/add-on", "/scripts"].iter().any(|word| {
        low.match_indices(word).any(|(at, _)| {
            let rest = &low[at + word.len()..];
            !rest.strip_prefix('s').unwrap_or(rest).starts_with(|c: char| c.is_ascii_alphanumeric())
        })
    })
}

fn scan_exit_codes(s: &str, out: &mut BTreeMap<i32, String>) {
    for line in s.lines() {
        let t = line.trim();
        let Some((lhs, rhs)) = t.split_once(':').or_else(|| t.split_once(" - ")).or_else(|| t.split_once(" = ")) else {
            continue;
        };
        let lhs_t = lhs.trim();
        let rhs_t = rhs.trim();
        if rhs_t.len() < 3 || rhs_t.len() > 100 {
            continue;
        }
        if let Ok(code) = lhs_t.parse::<i32>() {
            if (0..=127).contains(&code)
                && (s.contains("EXIT") || s.contains("exit") || s.contains("Exit") || s.contains("status"))
            {
                out.entry(code).or_insert_with(|| rhs_t.to_string());
            }
        }
    }
}

fn parse_static_url(s: &str) -> Option<(Option<String>, String)> {
    let scheme_pos = s.find("https://").or_else(|| s.find("http://")).or_else(|| s.find("wss://")).or_else(|| s.find("ws://"))?;
    let rest = &s[scheme_pos..];
    let after_scheme = rest.split_once("://")?.1;
    let end = after_scheme
        .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']' | '}'))
        .unwrap_or(after_scheme.len());
    let clean = &after_scheme[..end];
    if clean.len() < 4 || clean.contains("example.com") || clean.contains("w3.org") || clean.contains("schemas.") || clean.contains("xmlns") {
        return None;
    }
    let (authority, path) = match clean.find('/') {
        Some(p) => (&clean[..p], &clean[p..]),
        None => (clean, "/"),
    };
    let host = authority.rsplit('@').next().unwrap_or(authority);
    if !host.contains('.') && !host.starts_with("localhost") && !host.starts_with("127.0.0.1") {
        return None;
    }
    let path_only = path.split('?').next().unwrap_or(path);
    Some((Some(host.to_string()), path_only.to_string()))
}

fn lib_matches_interpreter(lib_base_low: &str) -> Option<&'static str> {
    if lib_base_low.starts_with("libpython") || (lib_base_low.starts_with("python") && lib_base_low.ends_with(".dll")) {
        Some("python")
    } else if lib_base_low.contains("lua") && (lib_base_low.ends_with(".so") || lib_base_low.contains(".so.") || lib_base_low.ends_with(".dll") || lib_base_low.ends_with(".dylib")) {
        Some("lua")
    } else if lib_base_low.starts_with("libtcl") || lib_base_low.starts_with("tcl8") || lib_base_low.starts_with("tcl9") {
        Some("tcl")
    } else if lib_base_low.contains("quickjs") || lib_base_low.contains("duktape") || lib_base_low.contains("libnode") || lib_base_low.contains("javascriptcore") || lib_base_low.contains("libv8") {
        Some("javascript")
    } else if lib_base_low.starts_with("libruby") || lib_base_low.starts_with("ruby") && lib_base_low.ends_with(".dll") {
        Some("ruby")
    } else if lib_base_low == "jvm.dll" || lib_base_low == "libjvm.so" || lib_base_low == "libjvm.dylib" {
        Some("jvm")
    } else if lib_base_low.contains("coreclr") || lib_base_low.contains("hostfxr") || lib_base_low.contains("libmono") || lib_base_low.contains("monosgen") {
        Some("dotnet")
    } else {
        None
    }
}

/// Discover programmatic, CLI, scripting, plugin, IPC, and network surfaces, plus
/// authoritative fabric and three-valued UI observability.
/// Returns `None` for minimal non-UI CLI binaries that expose no notable surface metadata
/// (preserving compact output for simple C fixtures).
pub fn discover(data: &[u8], m: &Model, bundle: Option<&BundleScanResult>) -> Option<AppSurfaces> {
    discover_with(data, m, bundle, None)
}

pub(crate) fn discover_with(data: &[u8], m: &Model, bundle: Option<&BundleScanResult>, hidden: Option<&str>) -> Option<AppSurfaces> {
    let subsys = pe_subsystem(data);
    let syms = all_symbols(m);
    let strings = all_strings(m);

    // 1. Embedded scripting engines
    let mut engines_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (lang, sigs) in INTERPRETER_SYMS {
        for sig in *sigs {
            if syms.contains(*sig) {
                engines_map.entry((*lang).into()).or_default().insert((*sig).into());
            }
        }
    }
    for lib in &m.libraries {
        let base = lib.rsplit(['/', '\\']).next().unwrap_or(lib);
        if let Some(lang) = lib_matches_interpreter(&base.to_ascii_lowercase()) {
            engines_map.entry(lang.into()).or_default().insert(base.to_string());
        }
    }
    if crate::dotnet::is_dotnet_pe(data) {
        engines_map.entry("dotnet".into()).or_default().insert("CLR_METADATA_BSJB".into());
    }
    let scripting_engines: Vec<ScriptingEngine> = engines_map
        .into_iter()
        .map(|(language, ev)| ScriptingEngine { language, evidence: ev.into_iter().collect() })
        .collect();

    // 2. Plugin loaders & plugin paths
    let plugin_loaders: Vec<String> = PLUGIN_LOADERS
        .iter()
        .filter(|s| syms.contains(**s))
        .map(|s| (*s).to_string())
        .collect();
    let mut plugin_paths = BTreeSet::new();

    // 3. CLI flags, exit codes, IPC protocols, and static network endpoints
    let mut cli_flags = BTreeSet::new();
    let mut exit_codes = BTreeMap::new();
    let mut ipc_set: BTreeSet<(String, String)> = BTreeSet::new();
    let mut net_set: BTreeSet<(String, Option<String>, String)> = BTreeSet::new();

    // A program can name these things because it looks for them, so the text counts only where the
    // program is able to do what it would stand for.
    let links_to = |names: &[&str]| m.libraries.iter().any(|l| names.iter().any(|n| l.to_ascii_lowercase().contains(n)));
    let windows = m.format.contains("PE") || m.os == "windows";
    let has_windows = matches!(subsys, Some("windows_gui" | "windows_ce_gui")) || links_to(&["user32", "win32u", "comctl32", "webview2"]);
    let has_network = !windows || has_windows || links_to(&["ws2_32", "wsock32", "winhttp", "wininet", "urlmon", "curl", "websocket"]);
    let has_webview2_marker = windows && has_windows && strings.iter().any(|s| s.contains("WRY_WEBVIEW") || s.contains("Chrome_WidgetWin_0") || s.contains("WebView2Loader"));
    let has_http_api = syms.iter().any(|s| {
        matches!(
            s.as_str(),
            "curl_easy_setopt" | "WinHttpOpen" | "InternetOpenA" | "InternetOpenW" | "SSL_connect" | "connect" | "send" | "fetch"
        )
    });

    for s in &strings {
        if s.contains("--") {
            scan_cli_flags(s, &mut cli_flags);
        }
        if looks_like_plugin_path(s) && plugin_paths.len() < 20 {
            plugin_paths.insert((*s).to_string());
        } else if plugin_paths.len() < 20 && (s.contains('/') || s.contains('\\')) {
            for tok in s.split_whitespace() {
                let clean = tok.trim_matches(|c| matches!(c, '"' | '\'' | ',' | ';'));
                if looks_like_plugin_path(clean) && plugin_paths.len() < 20 {
                    plugin_paths.insert(clean.to_string());
                }
            }
        }
        if s.contains(':') || s.contains(" - ") || s.contains(" = ") {
            scan_exit_codes(s, &mut exit_codes);
        }
        let low = s.to_ascii_lowercase();
        if has_network && low.contains("remote-debugging-port") {
            ipc_set.insert(("cdp".into(), "string --remote-debugging-port".into()));
        }
        if !windows && low.contains("org.gtk.actions") {
            ipc_set.insert(("gactions".into(), "string org.gtk.Actions".into()));
        }
        if !windows && low.contains("org.freedesktop.dbus") {
            ipc_set.insert(("dbus".into(), "string org.freedesktop.DBus".into()));
        }
        if low.contains("xml-rpc") || low.contains("xmlrpc") {
            ipc_set.insert(("xml-rpc".into(), "string XML-RPC".into()));
        }
        if low.contains("json-rpc") || low.contains("jsonrpc") {
            ipc_set.insert(("json-rpc".into(), "string JSON-RPC".into()));
        }
        if let Some(pos) = s.find(r"\\.\pipe\") {
            let rest = &s[pos..];
            let end = rest.find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';')).unwrap_or(rest.len());
            ipc_set.insert(("named-pipe".into(), format!("pipe {}", &rest[..end])));
        }
        for sock_pfx in ["/tmp/", "/var/run/", "/run/"] {
            if let Some(pos) = s.find(sock_pfx) {
                let rest = &s[pos..];
                let end = rest.find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';')).unwrap_or(rest.len());
                let cand = &rest[..end];
                if cand.ends_with(".sock") {
                    ipc_set.insert(("unix-socket".into(), format!("socket {cand}")));
                }
            }
        }
        if has_webview2_marker && (s.contains("WRY_WEBVIEW") || s.contains("Chrome_WidgetWin_0") || s.contains("WebView2Loader")) {
            ipc_set.insert(("webview2-cdp".into(), "WebView2 host class / loader".into()));
        }
        if has_http_api || s.contains("/api/") || s.contains("/v1/") || s.contains("/graphql") {
            if let Some((host, path)) = parse_static_url(s) {
                net_set.insert(("GET".into(), host, path));
            }
        }
    }
    if syms.contains("CoRegisterClassObject") || syms.contains("OleInitialize") || syms.contains("CoCreateInstance") {
        ipc_set.insert(("com".into(), "COM symbol (CoRegisterClassObject / CoCreateInstance)".into()));
    }
    if let Some(b) = bundle {
        for ipc in &b.ipc_protocols {
            ipc_set.insert((ipc.protocol.clone(), ipc.evidence.clone()));
        }
    }

    let notable_flags: Vec<String> = cli_flags
        .iter()
        .filter(|f| NOTABLE_CLI_FLAGS.contains(&f.as_str()))
        .cloned()
        .collect();
    let execution_aliases = bundle.map(|b| b.execution_aliases.clone()).unwrap_or_default();
    let cli_siblings = bundle.map(|b| b.cli_siblings.clone()).unwrap_or_default();
    let cli = if !cli_flags.is_empty() || !exit_codes.is_empty() || !execution_aliases.is_empty() || !cli_siblings.is_empty() {
        Some(CliSurface {
            flags: cli_flags.into_iter().take(200).collect(),
            notable_flags,
            subcommands: Vec::new(),
            exit_codes,
            execution_aliases,
            cli_siblings,
        })
    } else {
        None
    };

    let ipc_protocols: Vec<IpcSurface> = ipc_set
        .into_iter()
        .map(|(protocol, evidence)| IpcSurface { protocol, evidence })
        .collect();
    let network_endpoints: Vec<NetworkEndpoint> = net_set
        .into_iter()
        .take(64)
        .map(|(method, host, path)| NetworkEndpoint {
            method,
            host,
            path,
            source: "static_strings".into(),
            auth_headers: Vec::new(),
            request_shape: None,
            response_shape: None,
        })
        .collect();

    // 4. Authoritative fabric & app model
    let app_model = bundle.and_then(|b| b.app_model.clone()).or_else(|| {
        if has_webview2_marker {
            Some("chromium".into())
        } else if let Some(ui) = &m.ui {
            if ui.frameworks.iter().any(|f| f == "Electron") {
                Some("electron".into())
            } else if ui.frameworks.iter().any(|f| f == "WinUI3" || f == "WinUI/XBF") {
                Some("winui3".into())
            } else if ui.frameworks.iter().any(|f| f == "Qt" || f == "Qt/QML") {
                Some("qt".into())
            } else if ui.frameworks.iter().any(|f| f == "GTK") {
                Some("gtk".into())
            } else if ui.frameworks.iter().any(|f| f == "Android") {
                Some("android".into())
            } else if ui.frameworks.iter().any(|f| f == "Cocoa/AppKit" || f == "UIKit") {
                Some("apple".into())
            } else if ui.frameworks.iter().any(|f| f == "Win32") {
                Some("win32".into())
            } else {
                None
            }
        } else {
            None
        }
    });
    let app_model_evidence = bundle.and_then(|b| b.app_model_evidence.clone()).or_else(|| {
        if has_webview2_marker {
            Some("WRY_WEBVIEW / Chrome_WidgetWin_0 / WebView2Loader marker".into())
        } else {
            None
        }
    });

    let fabric = if let Some(ui) = &m.ui {
        ui.kind.clone()
    } else if subsys == Some("windows_gui") || subsys == Some("windows_ce_gui") {
        "gui".into()
    } else if bundle.and_then(|b| b.desktop_terminal) == Some(false) {
        "gui".into()
    } else if m.kind == "shared_library" {
        "library".into()
    } else if m.kind == "raw_code" {
        "firmware".into()
    } else if m.kind == "data" {
        "data".into()
    } else if subsys == Some("windows_cui") || m.kind == "executable" {
        "cli".into()
    } else {
        "unknown".into()
    };

    // 5. Three-valued UI observability (never conflate opaque GUI with "no UI")
    let is_packed = m.sections.iter().any(|s| s.executable && s.size >= 4096 && s.entropy > 7.2)
        || m.diagnostics.iter().any(|d| d.contains("packed with UPX") || d.contains("may be packed"));
    let has_ui = m.ui.as_ref().is_some_and(|u| !u.views.is_empty() || !u.menus.is_empty() || !u.shortcuts.is_empty());
    let mut obs_reasons = Vec::new();
    if is_packed {
        obs_reasons.push("packed_high_entropy: executable section entropy > 7.2 or UPX packer detected".into());
    }
    if let Some(reason) = hidden.filter(|_| !has_ui) {
        obs_reasons.push(format!("packed_high_entropy: {reason}"));
    }
    if has_webview2_marker {
        obs_reasons.push("webview2_host: UI rendered inside Chromium child window; use CDP or --ui-capture".into());
    }
    if let Some(b) = bundle {
        obs_reasons.extend(b.observability_notes.clone());
    }
    if let Some(ui) = &m.ui {
        obs_reasons.extend(ui.observability_notes.clone());
    }
    obs_reasons.sort();
    obs_reasons.dedup();

    let ui_observability = match &m.ui {
        Some(ui) if !ui.views.is_empty() || !ui.menus.is_empty() || !ui.shortcuts.is_empty() => {
            if !obs_reasons.is_empty() || ui.observability == "partial" {
                "partial"
            } else {
                "observed"
            }
        }
        Some(_) => "partial",
        None => {
            if fabric == "gui" || is_packed || hidden.is_some() || has_webview2_marker || matches!(app_model.as_deref(), Some("chromium" | "electron" | "winui3" | "uwp")) {
                if obs_reasons.is_empty() && fabric == "gui" {
                    obs_reasons.push("gui_subsystem_no_static_ui: GUI binary has no statically recovered widgets (runtime/GPU-drawn or packed)".into());
                }
                "opaque_runtime"
            } else {
                "none_confirmed"
            }
        }
    };

    let bundle_artifacts = bundle.map(|b| b.bundle_artifacts.clone()).unwrap_or_default();

    // Only emit `surfaces: Some(...)` when there is substantive surface/observability data
    // (keeps trivial non-UI CLI test models compact and unchanged).
    let has_signal = m.ui.is_some()
        || cli.is_some()
        || !scripting_engines.is_empty()
        || !plugin_loaders.is_empty()
        || !plugin_paths.is_empty()
        || !ipc_protocols.is_empty()
        || !network_endpoints.is_empty()
        || !bundle_artifacts.is_empty()
        || ui_observability != "none_confirmed";

    if !has_signal {
        return None;
    }

    Some(AppSurfaces {
        fabric,
        pe_subsystem: subsys.map(String::from),
        app_model,
        app_model_evidence,
        ui_observability: ui_observability.into(),
        ui_observability_reasons: obs_reasons,
        cli,
        scripting_engines,
        plugin_loaders,
        plugin_paths: plugin_paths.into_iter().collect(),
        ipc_protocols,
        network_endpoints,
        bundle_artifacts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{Import, StringRef};

    #[test]
    fn discovers_cli_scripting_plugins_ipc_and_opaque_gui_observability() {
        let mut m = crate::analyze::empty_model();
        m.format = "PE".into();
        m.kind = "executable".into();
        m.imports.push(Import {
            library: Some("python312.dll".into()),
            name: "PyRun_SimpleString".into(),
            kind: "function",
            demangled: None,
            returns: None,
            parameters: Vec::new(),
            arity: None,
        });
        m.imports.push(Import {
            library: Some("kernel32.dll".into()),
            name: "LoadLibraryW".into(),
            kind: "function",
            demangled: None,
            returns: None,
            parameters: Vec::new(),
            arity: None,
        });
        m.strings.push(StringRef { address: 0x1000, value: "Usage: app --headless --json --remote-debugging-port 9222".into() });
        m.strings.push(StringRef { address: 0x1040, value: r"C:\ProgramData\MyApp\plugins".into() });
        m.strings.push(StringRef { address: 0x1080, value: "WRY_WEBVIEW".into() });
        m.strings.push(StringRef { address: 0x10c0, value: "https://api.myapp.io/v1/projects".into() });

        // PE with WINDOWS_GUI subsystem and NO static widgets -> opaque_runtime!
        let mut pe = vec![0u8; 0x120];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x80 + 24..0x80 + 26].copy_from_slice(&0x20bu16.to_le_bytes());
        pe[0x80 + 24 + 68..0x80 + 24 + 70].copy_from_slice(&2u16.to_le_bytes());

        let s = discover(&pe, &m, None).expect("surfaces discovered");
        assert_eq!(s.fabric, "gui");
        assert_eq!(s.pe_subsystem.as_deref(), Some("windows_gui"));
        assert_eq!(s.ui_observability, "opaque_runtime");
        assert!(s.ui_observability_reasons.iter().any(|r| r.contains("webview2_host")));
        assert!(s.scripting_engines.iter().any(|e| e.language == "python"));
        assert!(s.plugin_loaders.contains(&"LoadLibraryW".to_string()));
        assert!(s.plugin_paths.iter().any(|p| p.contains("plugins")));
        assert!(s.ipc_protocols.iter().any(|i| i.protocol == "cdp"));
        assert!(s.ipc_protocols.iter().any(|i| i.protocol == "webview2-cdp"));
        let cli = s.cli.as_ref().unwrap();
        assert!(cli.notable_flags.contains(&"--headless".to_string()));
        assert!(cli.notable_flags.contains(&"--json".to_string()));
        assert!(s.network_endpoints.iter().any(|e| e.host.as_deref() == Some("api.myapp.io") && e.path == "/v1/projects"));
    }

    #[test]
    fn plugin_paths_are_whole_names() {
        for yes in ["/usr/lib/app/plugins", r"C:\ProgramData\MyApp\Plugins\", "lib/plugin.so", "share/scripts/run.lua", "/opt/x/plug-ins/a", "ext/extension_1"] {
            assert!(looks_like_plugin_path(yes), "{yes}");
        }
        for no in ["response/scriptscomctl32winformsSimpleId", "/usr/lib/plugged", "https://a.b/plugins/", "plugins"] {
            assert!(!looks_like_plugin_path(no), "{no}");
        }
    }

    #[test]
    fn a_program_that_looks_for_frameworks_does_not_use_them() {
        let mut m = crate::analyze::empty_model();
        (m.format, m.os, m.kind) = ("PE".into(), "windows".into(), "executable".into());
        m.libraries = vec!["KERNEL32.dll".into(), "ntdll.dll".into()];
        let known = "WRY_WEBVIEWChrome_WidgetWin_0WebView2Loader--remote-debugging-portorg.gtk.Actionsorg.freedesktop.DBus";
        m.strings.push(StringRef { address: 0x1000, value: known.into() });
        let mut pe = vec![0u8; 0x120];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes());
        pe[0xdc..0xde].copy_from_slice(&3u16.to_le_bytes()); // console
        pe.extend_from_slice(b"BSJB.bamlMSBAMLXBF\0 more");

        m.ui = crate::ui::extract(&pe, &m);
        assert!(m.ui.is_none());
        let looks = discover(&pe, &m, None);
        if let Some(s) = &looks {
            assert_eq!(s.fabric, "cli");
            assert_eq!(s.ui_observability, "none_confirmed");
            assert!(s.app_model.is_none() && s.scripting_engines.is_empty() && s.ipc_protocols.is_empty());
        }
        // The same text in a program that opens windows is evidence.
        m.libraries.push("USER32.dll".into());
        assert_eq!(discover(&pe, &m, None).unwrap().app_model.as_deref(), Some("chromium"));
    }
}