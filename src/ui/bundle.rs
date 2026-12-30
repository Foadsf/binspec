//! Beside-the-binary bundle, manifest, PE subsystem, Electron ASAR, and `.desktop` extraction.
//!
//! Incorporates the measured lessons from `appsurface.py` / `surfacekit.py`:
//! - PE `OptionalHeader.Subsystem` (`WINDOWS_GUI` = 2 vs `WINDOWS_CUI` = 3) establishes fabric.
//! - Only `resources/app.asar` / `resources/electron.asar` identifies Electron; `icudtl.dat` or
//!   `chrome_100_percent.pak` alone indicates generic Chromium (CEF / WebView2 / QtWebEngine).
//! - `AppxManifest.xml` distinguishes `winui3`, `packaged-win32` (`Windows.FullTrustApplication`),
//!   and `uwp` (`Windows.Universal`), and declares `<AppExecutionAlias>` CLI entry points.

use crate::ir::{IpcSurface, UiMenu, UiMenuItem, UiStyle, UiView, UiWidget};
use crate::ui::markup;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Default)]
pub struct BundleScanResult {
    pub app_model: Option<String>,
    pub app_model_evidence: Option<String>,
    pub desktop_terminal: Option<bool>,
    pub frameworks: BTreeSet<String>,
    pub views: Vec<UiView>,
    pub menus: Vec<UiMenu>,
    pub events: Vec<crate::ir::UiEvent>,
    pub styles: Vec<UiStyle>,
    pub ipc_protocols: Vec<IpcSurface>,
    pub execution_aliases: Vec<String>,
    pub cli_siblings: Vec<String>,
    pub bundle_artifacts: Vec<String>,
    pub observability_notes: Vec<String>,
}

/// Read PE optional header `Subsystem` directly from raw binary bytes.
pub fn pe_subsystem(data: &[u8]) -> Option<&'static str> {
    if data.len() < 0x40 || &data[0..2] != b"MZ" {
        return None;
    }
    let pe_off = u32::from_le_bytes(data.get(0x3c..0x40)?.try_into().ok()?) as usize;
    if data.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
        return None;
    }
    let opt = pe_off + 24;
    let magic = u16::from_le_bytes(data.get(opt..opt + 2)?.try_into().ok()?);
    if magic != 0x10b && magic != 0x20b {
        return None;
    }
    let subsys = u16::from_le_bytes(data.get(opt + 68..opt + 70)?.try_into().ok()?);
    Some(match subsys {
        1 => "native",
        2 => "windows_gui",
        3 => "windows_cui",
        5 => "os2_cui",
        7 => "posix_cui",
        9 => "windows_ce_gui",
        10 => "efi_application",
        11 => "efi_boot_service_driver",
        12 => "efi_runtime_driver",
        14 => "xbox",
        16 => "windows_boot_application",
        _ => "other",
    })
}

/// Pure-Rust Electron ASAR (`resources/app.asar`) parser.
///
/// Format: Chromium Pickle framing:
/// - `[0..4]` u32le pickle payload size (usually 4)
/// - `[4..8]` u32le header pickle size
/// - `[8..12]` u32le header payload size
/// - `[12..16]` u32le JSON string length `json_len`
/// - `[16..16+json_len]` UTF-8 JSON file tree (`{ "files": { ... } }`)
/// - File payloads start at `8 + header_pickle_size`.
pub fn extract_asar(data: &[u8], out: &mut BundleScanResult) -> bool {
    if data.len() < 20 {
        return false;
    }
    let header_pickle_size = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as usize;
    let json_len = u32::from_le_bytes([data[12], data[13], data[14], data[15]]) as usize;
    // Without additions that could wrap around in the 32-bit builds.
    if json_len < 2 || json_len > data.len() - 16 || header_pickle_size > data.len() - 8 {
        return false;
    }
    let Ok(json_str) = std::str::from_utf8(&data[16..16 + json_len]) else { return false };
    let Ok(tree) = serde_json::from_str::<Value>(json_str) else { return false };
    let base_off = 8 + header_pickle_size;
    let mut files: Vec<(String, usize, usize)> = Vec::new();

    fn walk_tree(node: &Value, prefix: &str, out_files: &mut Vec<(String, usize, usize)>) {
        let Some(map) = node.get("files").and_then(Value::as_object) else { return };
        for (name, entry) in map {
            let path = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
            if entry.get("files").is_some() {
                walk_tree(entry, &path, out_files);
            } else if let (Some(off_s), Some(sz)) = (entry.get("offset").and_then(Value::as_str), entry.get("size").and_then(Value::as_u64)) {
                if let Ok(off) = off_s.parse::<usize>() {
                    out_files.push((path, off, sz as usize));
                }
            }
        }
    }
    walk_tree(&tree, "", &mut files);
    if files.is_empty() {
        return false;
    }

    out.frameworks.insert("Electron".into());
    for (fpath, off, sz) in files.into_iter().take(256) {
        if sz == 0 || sz > 512 * 1024 {
            continue;
        }
        let start = base_off.saturating_add(off);
        let Some(slice) = data.get(start..start.saturating_add(sz)) else { continue };
        let low = fpath.to_ascii_lowercase();
        if low.ends_with(".html") || low.ends_with(".htm") || low.ends_with(".xml") || low.ends_with(".qml") {
            let mk = markup::extract_embedded_markup(slice, &[], &[]);
            out.frameworks.extend(mk.frameworks);
            out.views.extend(mk.views);
            out.menus.extend(mk.menus);
            out.events.extend(mk.events);
            out.styles.extend(mk.styles);
        } else if low.ends_with(".js") || low.ends_with(".cjs") || low.ends_with(".mjs") {
            if let Ok(js) = std::str::from_utf8(slice) {
                extract_electron_js_hints(&fpath, js, out);
            }
        }
    }
    true
}

/// At most `most` bytes from the start of a text, without half a letter at the end.
fn start_of(s: &str, most: usize) -> &str {
    let mut end = s.len().min(most);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn extract_electron_js_hints(fpath: &str, js: &str, out: &mut BundleScanResult) {
    // 1. `ipcMain.handle('channel', ...)` / `ipcMain.on('channel', ...)`
    for pat in ["ipcMain.handle(", "ipcMain.on(", "ipcRenderer.invoke(", "ipcRenderer.send("] {
        let mut rest = js;
        while let Some(pos) = rest.find(pat) {
            let after = rest[pos + pat.len()..].trim_start();
            let q = after.as_bytes().first().copied().unwrap_or(0);
            if q == b'\'' || q == b'"' {
                if let Some(end) = after[1..].find(q as char) {
                    let chan = &after[1..1 + end];
                    if !chan.is_empty() && chan.len() <= 80 {
                        out.ipc_protocols.push(IpcSurface {
                            protocol: "electron-ipc".into(),
                            evidence: format!("{pat}'{chan}') in {fpath}"),
                        });
                    }
                }
            }
            rest = &rest[pos + pat.len()..];
        }
    }

    // 2. `Menu.buildFromTemplate([... { label: 'File', accelerator: 'CmdOrCtrl+S' } ...])`
    if let Some(pos) = js.find("buildFromTemplate(") {
        let slice = start_of(&js[pos..], 4096);
        let mut items = Vec::new();
        let mut scan = slice;
        while let Some(lpos) = scan.find("label:") {
            let after = scan[lpos + 6..].trim_start();
            let q = after.as_bytes().first().copied().unwrap_or(0);
            if q == b'\'' || q == b'"' {
                if let Some(end) = after[1..].find(q as char) {
                    let lbl = after[1..1 + end].to_string();
                    let next_chunk = start_of(&after[1 + end..], 120);
                    let acc = next_chunk.find("accelerator:").and_then(|ap| {
                        let a = next_chunk[ap + 12..].trim_start();
                        let aq = a.as_bytes().first().copied()?;
                        if aq == b'\'' || aq == b'"' {
                            let ae = a[1..].find(aq as char)?;
                            Some(a[1..1 + ae].to_string())
                        } else {
                            None
                        }
                    });
                    items.push(UiMenuItem {
                        mnemonic: None,
                        traits: Vec::new(),
                        label: lbl,
                        command_id: None,
                        shortcut: acc,
                        handler: None,
                        separator: false,
                        children: Vec::new(),
                    });
                }
            }
            scan = &scan[lpos + 6..];
        }
        if !items.is_empty() {
            out.menus.push(UiMenu {
                id: format!("electron_menu_{}", fpath.replace(['/', '.'], "_")),
                name: format!("Electron Menu ({fpath})"),
                source: "electron_asar".into(),
                items,
            });
        }
    }

    // 3. `new BrowserWindow({ title: '...', width: ..., height: ... })`
    if js.contains("new BrowserWindow(") {
        let title = js.find("title:").and_then(|tp| {
            let a = js[tp + 6..].trim_start();
            let q = a.as_bytes().first().copied()?;
            if q == b'\'' || q == b'"' {
                let e = a[1..].find(q as char)?;
                Some(a[1..1 + e].to_string())
            } else {
                None
            }
        });
        if out.views.is_empty() {
            out.views.push(UiView {
                id: format!("electron_win_{}", fpath.replace(['/', '.'], "_")),
                name: title.clone().unwrap_or_else(|| "BrowserWindow".into()),
                title,
                kind: "window".into(),
                source: "electron_asar".into(),
                framework: Some("Electron".into()),
                builder_function: None,
                bounds: None,
                widgets: vec![UiWidget {
                    id: "electron_webcontents".into(),
                    role: "canvas".into(),
                    framework_class: Some("BrowserWindow".into()),
                    label: Some(fpath.to_string()),
                    resource_id: None,
                    bounds: None,
                    properties: BTreeMap::new(),
                    events: Vec::new(),
                    children: Vec::new(),
                }],
            });
        }
    }
}

/// Parse an MSIX/AppX `AppxManifest.xml` for app model lifecycle (`winui3`, `packaged-win32`, `uwp`)
/// and `<AppExecutionAlias Alias="...">` CLI entry points.
pub fn parse_appx_manifest(xml: &str, out: &mut BundleScanResult) {
    let has_winappsdk = xml.contains("WindowsAppRuntime");
    let has_full_trust = xml.contains("Windows.FullTrustApplication");
    let has_universal = xml.contains("Windows.Universal");

    if out.app_model.is_none() {
        if has_winappsdk {
            out.app_model = Some("winui3".into());
            out.app_model_evidence = Some("AppxManifest.xml PackageDependency Microsoft.WindowsAppRuntime".into());
            out.frameworks.insert("WinUI3".into());
        } else if has_full_trust {
            out.app_model = Some("packaged-win32".into());
            out.app_model_evidence = Some("AppxManifest.xml EntryPoint Windows.FullTrustApplication".into());
        } else if has_universal {
            out.app_model = Some("uwp".into());
            out.app_model_evidence = Some("AppxManifest.xml TargetDeviceFamily Windows.Universal".into());
            out.frameworks.insert("UWP".into());
        }
    }

    // Extract `<uap*:ExecutionAlias Alias="wt.exe"/>` (case-tolerant on attribute)
    let mut rest = xml;
    while let Some(pos) = rest.find("ExecutionAlias") {
        let end = rest[pos..].find('>').unwrap_or(rest.len() - pos);
        let tag = &rest[pos..pos + end];
        for attr in ["Alias=\"", "alias=\"", "Alias='", "alias='"] {
            if let Some(ap) = tag.find(attr) {
                let q = attr.chars().last().unwrap();
                let val_start = ap + attr.len();
                if let Some(ve) = tag[val_start..].find(q) {
                    let alias = tag[val_start..val_start + ve].trim();
                    if !alias.is_empty() && !out.execution_aliases.contains(&alias.to_string()) {
                        out.execution_aliases.push(alias.to_string());
                    }
                }
            }
        }
        rest = &rest[pos + end..];
    }
}

/// Scan the directory tree beside `binary_path` for framework markers, `AppxManifest.xml`,
/// `resources/app.asar`, sibling declarative UI files, CLI siblings, and `.desktop` launchers.
pub fn scan_bundle(binary_path: &Path) -> BundleScanResult {
    let mut out = BundleScanResult::default();
    let Some(parent) = binary_path.parent() else { return out };
    let mut dirs: Vec<PathBuf> = vec![parent.to_path_buf()];
    if let Some(p2) = parent.parent() {
        dirs.push(p2.to_path_buf());
        if let Some(p3) = p2.parent() {
            dirs.push(p3.to_path_buf());
        }
    }

    // 1. Ordered framework markers beside the binary (only app.asar names Electron; icudtl/pak = generic Chromium).
    const MODEL_FILES: &[(&str, &[&str])] = &[
        ("electron", &["resources/app.asar", "resources/electron.asar"]),
        ("gtk", &["libgtk-3-0.dll", "libgtk-4-1.dll", "libgdk-3-0.dll"]),
        ("qt", &["Qt6Widgets.dll", "Qt5Widgets.dll", "Qt6Core.dll", "Qt5Core.dll"]),
        ("winui3", &["Microsoft.UI.Xaml.dll", "Microsoft.WindowsAppRuntime.Bootstrap.dll"]),
        ("wpf", &["PresentationFramework.dll", "PresentationCore.dll"]),
        ("winforms", &["System.Windows.Forms.dll"]),
        ("chromium", &["chrome_100_percent.pak", "icudtl.dat", "LICENSES.chromium.html"]),
    ];

    for (model, markers) in MODEL_FILES {
        'outer: for d in dirs.iter().take(2) {
            for marker in *markers {
                let cand = d.join(marker);
                if cand.is_file() {
                    if out.app_model.is_none() {
                        out.app_model = Some((*model).into());
                        out.app_model_evidence = Some(format!("{marker} beside binary"));
                    }
                    out.bundle_artifacts.push(marker.to_string());
                    if *model == "electron" {
                        if let Ok(bytes) = std::fs::read(&cand) {
                            extract_asar(&bytes, &mut out);
                        }
                    } else if *model == "chromium" {
                        out.observability_notes.push(format!(
                            "chromium_embedder: {marker} indicates embedded Chromium (CEF/WebView2/QtWebEngine); inspect via CDP"
                        ));
                    }
                    break 'outer;
                }
            }
        }
    }

    // 2. AppxManifest.xml up to 3 levels up
    for d in &dirs {
        let mf = d.join("AppxManifest.xml");
        if mf.is_file() {
            if let Ok(xml) = std::fs::read_to_string(&mf) {
                out.bundle_artifacts.push("AppxManifest.xml".into());
                parse_appx_manifest(&xml, &mut out);
                break;
            }
        }
    }

    // 3. Sibling CLI companion binaries (`*-cli`, `*_cli`, `*-console`, `*-headless`, `*-nw`)
    if let Some(stem) = binary_path.file_stem().and_then(|s| s.to_str()) {
        let ext = binary_path.extension().and_then(|s| s.to_str());
        for suf in ["-cli", "_cli", "cli", "-console", "-headless", "-nw"] {
            let name = match ext {
                Some(e) => format!("{stem}{suf}.{e}"),
                None => format!("{stem}{suf}"),
            };
            let cand = parent.join(&name);
            if cand.is_file() && cand != binary_path {
                out.cli_siblings.push(name);
            }
        }
    }

    // 4. Sibling declarative UI files (`*.ui`, `*.qml`, `*.glade`, `*.xaml`, `*.desktop`) in parent & parent/ui & parent/resources
    let ui_dirs = [parent.to_path_buf(), parent.join("ui"), parent.join("resources")];
    let mut ui_files_read = 0usize;
    for dir in ui_dirs {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        let mut entries: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
        entries.sort();
        for p in entries {
            if ui_files_read >= 24 {
                break;
            }
            if !p.is_file() || p == binary_path {
                continue;
            }
            let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase();
            let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("").to_string();
            if ext == "desktop" {
                if let Ok(txt) = std::fs::read_to_string(&p) {
                    out.bundle_artifacts.push(fname);
                    for line in txt.lines() {
                        if let Some(val) = line.strip_prefix("Terminal=") {
                            out.desktop_terminal = Some(val.trim().eq_ignore_ascii_case("true"));
                        }
                    }
                }
            } else if matches!(ext.as_str(), "ui" | "qml" | "glade" | "xaml" | "xib" | "storyboard") {
                if let Ok(bytes) = std::fs::read(&p) {
                    if bytes.len() <= 512 * 1024 {
                        ui_files_read += 1;
                        out.bundle_artifacts.push(fname);
                        let mk = markup::extract_embedded_markup(&bytes, &[], &[]);
                        out.frameworks.extend(mk.frameworks);
                        out.views.extend(mk.views);
                        out.menus.extend(mk.menus);
                        out.events.extend(mk.events);
                        out.styles.extend(mk.styles);
                    }
                }
            } else if ext == "xbf" {
                if let Ok(bytes) = std::fs::read(&p) {
                    if bytes.len() <= 512 * 1024 {
                        ui_files_read += 1;
                        out.bundle_artifacts.push(fname);
                        let c = crate::ui::containers::extract_containers(&bytes);
                        out.frameworks.extend(c.frameworks);
                        out.views.extend(c.views);
                        out.observability_notes.extend(c.observability_notes);
                    }
                }
            }
        }
    }

    out.bundle_artifacts.sort();
    out.bundle_artifacts.dedup();
    out.execution_aliases.sort();
    out.execution_aliases.dedup();
    out.cli_siblings.sort();
    out.cli_siblings.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pe_subsystem_appx_manifest_and_electron_asar() {
        // Minimal synthetic PE header with Subsystem = 2 (WINDOWS_GUI)
        let mut pe = vec![0u8; 0x120];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x80 + 24..0x80 + 26].copy_from_slice(&0x20bu16.to_le_bytes()); // PE32+
        pe[0x80 + 24 + 68..0x80 + 24 + 70].copy_from_slice(&2u16.to_le_bytes()); // WINDOWS_GUI
        assert_eq!(pe_subsystem(&pe), Some("windows_gui"));

        // AppxManifest with FullTrustApplication + AppExecutionAlias
        let mf = r#"<Package><Dependencies><PackageDependency Name="Microsoft.WindowsAppRuntime.1.5"/></Dependencies>
        <Applications><Application EntryPoint="Windows.FullTrustApplication">
        <Extensions><uap5:Extension><uap5:AppExecutionAlias><desktop:ExecutionAlias Alias="wt.exe"/></uap5:AppExecutionAlias></uap5:Extension></Extensions>
        </Application></Applications></Package>"#;
        let mut res = BundleScanResult::default();
        parse_appx_manifest(mf, &mut res);
        assert_eq!(res.app_model.as_deref(), Some("winui3"));
        assert_eq!(res.execution_aliases, vec!["wt.exe".to_string()]);

        // Synthetic Electron ASAR archive containing index.html + main.js
        let html = b"<!DOCTYPE html><html><head><title>Electron Studio</title></head><body><button id=\"go\">Build</button></body></html>";
        let js = b"const win = new BrowserWindow({ title: 'Studio' }); ipcMain.handle('project:save', () => {}); Menu.buildFromTemplate([{ label: 'Save', accelerator: 'CmdOrCtrl+S' }]);";
        let tree = serde_json::json!({
            "files": {
                "index.html": { "size": html.len(), "offset": "0" },
                "main.js": { "size": js.len(), "offset": html.len().to_string() }
            }
        });
        let json_bytes = serde_json::to_vec(&tree).unwrap();
        let aligned_json_len = (json_bytes.len() + 3) & !3;
        let header_payload_size = 4 + aligned_json_len;
        let header_pickle_size = 4 + header_payload_size;
        let mut asar = Vec::new();
        asar.extend_from_slice(&4u32.to_le_bytes());
        asar.extend_from_slice(&(header_pickle_size as u32).to_le_bytes());
        asar.extend_from_slice(&(header_payload_size as u32).to_le_bytes());
        asar.extend_from_slice(&(json_bytes.len() as u32).to_le_bytes());
        asar.extend_from_slice(&json_bytes);
        asar.resize(16 + aligned_json_len, 0);
        asar.extend_from_slice(html);
        asar.extend_from_slice(js);

        let mut ares = BundleScanResult::default();
        assert!(extract_asar(&asar, &mut ares));
        assert!(ares.frameworks.contains("Electron"));
        assert!(ares.views.iter().any(|v| v.title.as_deref() == Some("Electron Studio")));
        assert!(ares.menus.iter().any(|m| m.items.iter().any(|i| i.label == "Save" && i.shortcut.as_deref() == Some("CmdOrCtrl+S"))));
        assert!(ares.ipc_protocols.iter().any(|i| i.protocol == "electron-ipc" && i.evidence.contains("project:save")));
    }

    #[test]
    fn long_menus_are_not_cut_inside_a_letter() {
        // Letters of two bytes: with one of the two starts, the cut is inside one.
        for (near, far) in [("", ""), ("a", ""), ("", "a"), ("a", "a")] {
            let js = format!(
                "Menu.buildFromTemplate([{{ label: 'Файл', accelerator: 'Ctrl+F', tip: '{near}{}' }}, {{ label: 'Правка', tip: '{far}{}' }}]);",
                "я".repeat(100),
                "я".repeat(3000)
            );
            let mut res = BundleScanResult::default();
            extract_electron_js_hints("main.js", &js, &mut res);
            let found: Vec<_> = res.menus[0].items.iter().map(|i| (i.label.as_str(), i.shortcut.as_deref())).collect();
            assert_eq!(found, [("Файл", Some("Ctrl+F")), ("Правка", None)]);
        }
    }
}
