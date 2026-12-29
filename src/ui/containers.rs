//! Pure-Rust binary UI container decoders:
//! - Qt RCC (`qres` binary resource files & embedded zlib-compressed `.ui`/`.qml` payloads)
//! - Apple binary `NIBArchive` (`.nib` compiled Interface Builder objects, classes, labels)
//! - Android APK & Binary AXML (`RES_XML_TYPE = 0x0003` chunk decoder for `AndroidManifest.xml` & `res/layout/*.xml`)
//! - Windows WinUI XBF (`XBF\0`) and .NET WPF BAML (`BSJB` / `.baml`) detection & string/control recovery

use crate::ir::{UiEvent, UiMenu, UiStyle, UiView, UiWidget};
use crate::ui::markup::{self, MarkupUiResult};
use std::collections::{BTreeMap, BTreeSet};

const MAX_DECOMPRESS_BYTES: usize = 2 * 1024 * 1024;
const MAX_CONTAINER_ENTRIES: usize = 256;

#[derive(Default)]
pub struct ContainerUiResult {
    pub frameworks: BTreeSet<String>,
    pub views: Vec<UiView>,
    pub menus: Vec<UiMenu>,
    pub events: Vec<UiEvent>,
    pub styles: Vec<UiStyle>,
    pub observability_notes: Vec<String>,
    pub partial_only: bool,
}

fn r16le(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}
fn r32le(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}
fn r32be(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

fn merge_markup(dst: &mut ContainerUiResult, mk: MarkupUiResult) {
    dst.frameworks.extend(mk.frameworks);
    dst.views.extend(mk.views);
    dst.menus.extend(mk.menus);
    dst.events.extend(mk.events);
    dst.styles.extend(mk.styles);
}

/// Extract UI models from binary UI containers embedded in or comprising `data`.
pub fn extract_containers(data: &[u8]) -> ContainerUiResult {
    let mut out = ContainerUiResult::default();
    if data.len() < 12 {
        return out;
    }

    // 1. Android APK (ZIP with AndroidManifest.xml or res/layout/*.xml) or standalone binary AXML
    if data.starts_with(b"PK\x03\x04") {
        extract_apk_zip(data, &mut out);
    } else if r16le(data, 0) == Some(0x0003) && r16le(data, 2) == Some(0x0008) {
        if let Some(v) = decode_axml(data, "android_layout") {
            out.frameworks.insert("Android".into());
            out.views.push(v);
        }
    }

    // 2. Qt RCC (`qres` standalone container or embedded zlib-compressed Qt `.ui`/`.qml` blobs)
    if data.starts_with(b"qres") {
        extract_qres_container(data, &mut out);
    } else {
        extract_embedded_zlib_markup(data, &mut out);
    }

    // 3. Apple binary NIBArchive (`NIBArchive` magic standalone or embedded)
    extract_nib_archives(data, &mut out);

    // 4. Windows WinUI XBF (`XBF\0`) and .NET WPF BAML detection + string/control recovery
    extract_xbf_and_baml(data, &mut out);

    out
}

// ---------------------------------------------------------------------------
// 1. Android APK (ZIP) & Binary AXML (`RES_XML_TYPE = 0x0003`)
// ---------------------------------------------------------------------------

fn extract_apk_zip(data: &[u8], out: &mut ContainerUiResult) {
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos + 30 <= data.len() && count < MAX_CONTAINER_ENTRIES {
        if data.get(pos..pos + 4) != Some(b"PK\x03\x04") {
            break;
        }
        let method = r16le(data, pos + 8).unwrap_or(0);
        let comp_sz = r32le(data, pos + 18).unwrap_or(0) as usize;
        let name_len = r16le(data, pos + 26).unwrap_or(0) as usize;
        let extra_len = r16le(data, pos + 28).unwrap_or(0) as usize;
        let name_start = pos + 30;
        let Some(name_bytes) = data.get(name_start..name_start.saturating_add(name_len)) else { break };
        let name = String::from_utf8_lossy(name_bytes).to_string();
        let data_start = name_start.saturating_add(name_len).saturating_add(extra_len);
        let Some(payload) = data.get(data_start..data_start.saturating_add(comp_sz)) else { break };
        pos = data_start.saturating_add(comp_sz);
        count += 1;

        let want = name == "AndroidManifest.xml"
            || (name.starts_with("res/layout") && name.ends_with(".xml"))
            || (name.starts_with("res/menu") && name.ends_with(".xml"))
            || name.ends_with(".html")
            || name.ends_with(".qml")
            || name.ends_with(".ui");
        if !want || comp_sz == 0 || comp_sz > MAX_DECOMPRESS_BYTES {
            continue;
        }
        let decoded = match method {
            0 => Some(payload.to_vec()),
            8 => miniz_oxide::inflate::decompress_to_vec_with_limit(payload, MAX_DECOMPRESS_BYTES).ok(),
            _ => None,
        };
        let Some(raw) = decoded else { continue };
        if r16le(&raw, 0) == Some(0x0003) {
            let stem = name.rsplit('/').next().unwrap_or(&name).trim_end_matches(".xml");
            if let Some(v) = decode_axml(&raw, stem) {
                out.frameworks.insert("Android".into());
                out.views.push(v);
            }
        } else {
            let mk = markup::extract_embedded_markup(&raw, &[], &[]);
            if !mk.views.is_empty() || !mk.menus.is_empty() {
                merge_markup(out, mk);
            }
        }
    }
}

fn decode_axml_string_pool(chunk: &[u8]) -> Vec<String> {
    let mut strings = Vec::new();
    let Some(str_count) = r32le(chunk, 8).map(|v| v as usize) else { return strings };
    let flags = r32le(chunk, 16).unwrap_or(0);
    let Some(strings_start) = r32le(chunk, 20).map(|v| v as usize) else { return strings };
    let is_utf8 = (flags & (1 << 8)) != 0;
    let offsets_base = 28usize;
    let limit = str_count.min(16_384);
    for i in 0..limit {
        let Some(rel) = r32le(chunk, offsets_base + i * 4).map(|v| v as usize) else { break };
        let Some(mut p) = strings_start.checked_add(rel) else {
            strings.push(String::new());
            continue;
        };
        if p >= chunk.len() {
            strings.push(String::new());
            continue;
        }
        if is_utf8 {
            // Length in UTF-16 code units (1 or 2 bytes), then length in UTF-8 bytes (1 or 2 bytes)
            let c1 = chunk[p];
            p += if (c1 & 0x80) != 0 { 2 } else { 1 };
            if p >= chunk.len() {
                strings.push(String::new());
                continue;
            }
            let b1 = chunk[p];
            let byte_len = if (b1 & 0x80) != 0 {
                let b2 = *chunk.get(p + 1).unwrap_or(&0) as usize;
                p += 2;
                (((b1 & 0x7f) as usize) << 8) | b2
            } else {
                p += 1;
                b1 as usize
            };
            let s = chunk
                .get(p..p.saturating_add(byte_len).min(chunk.len()))
                .map(|sl| String::from_utf8_lossy(sl).to_string())
                .unwrap_or_default();
            strings.push(s);
        } else {
            let Some(u1) = r16le(chunk, p) else {
                strings.push(String::new());
                continue;
            };
            let char_len = if (u1 & 0x8000) != 0 {
                let u2 = r16le(chunk, p + 2).unwrap_or(0) as usize;
                p += 4;
                (((u1 & 0x7fff) as usize) << 16) | u2
            } else {
                p += 2;
                u1 as usize
            };
            let byte_len = char_len.saturating_mul(2);
            let units: Vec<u16> = chunk
                .get(p..p.saturating_add(byte_len).min(chunk.len()))
                .map(|sl| sl.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect())
                .unwrap_or_default();
            strings.push(String::from_utf16_lossy(&units));
        }
    }
    strings
}

fn android_widget_role(tag: &str) -> &'static str {
    let bare = tag.rsplit('.').next().unwrap_or(tag);
    match bare {
        "Button" | "ImageButton" | "MaterialButton" | "FloatingActionButton" => "button",
        "CheckBox" | "Switch" | "ToggleButton" => "checkbox",
        "RadioButton" => "radio",
        "EditText" | "TextInputEditText" | "AutoCompleteTextView" => "text_input",
        "TextView" => "label",
        "ListView" | "RecyclerView" => "list",
        "Spinner" => "combo",
        "SeekBar" => "slider",
        "ProgressBar" => "progress",
        "TabLayout" | "TabHost" => "tab",
        "Toolbar" | "ActionBar" => "toolbar",
        "ImageView" => "image",
        "WebView" => "canvas",
        "ScrollView" | "NestedScrollView" => "scrollbar",
        "LinearLayout" | "RelativeLayout" | "ConstraintLayout" | "FrameLayout" | "CoordinatorLayout" => "box",
        "GridLayout" | "TableLayout" => "grid",
        "menu" => "menu",
        "item" => "menu_item",
        "activity" | "manifest" => "window",
        _ => "custom",
    }
}

pub fn decode_axml(data: &[u8], view_name: &str) -> Option<UiView> {
    if r16le(data, 0) != Some(0x0003) {
        return None;
    }
    let header_sz = r16le(data, 2)? as usize;
    let total_sz = (r32le(data, 4)? as usize).min(data.len());
    let mut pos = header_sz;
    let mut pool: Vec<String> = Vec::new();
    let mut stack: Vec<UiWidget> = Vec::new();
    let mut roots: Vec<UiWidget> = Vec::new();
    let mut seq = 0usize;
    let mut view_title: Option<String> = None;

    while pos + 8 <= total_sz {
        let ctype = r16le(data, pos)?;
        let chdr = r16le(data, pos + 2)? as usize;
        let csz = r32le(data, pos + 4)? as usize;
        if csz < 8 || pos.saturating_add(csz) > total_sz {
            break;
        }
        let chunk = &data[pos..pos + csz];
        match ctype {
            0x0001 => {
                // RES_STRING_POOL_TYPE
                pool = decode_axml_string_pool(chunk);
            }
            0x0102 => {
                // RES_XML_START_ELEMENT_TYPE
                if chdr + 20 <= chunk.len() {
                    let name_idx = r32le(chunk, chdr + 4).unwrap_or(u32::MAX) as usize;
                    let attr_start = r16le(chunk, chdr + 8).unwrap_or(20) as usize;
                    let attr_size = r16le(chunk, chdr + 10).unwrap_or(20).max(20) as usize;
                    let attr_count = r16le(chunk, chdr + 12).unwrap_or(0) as usize;
                    let tag = pool.get(name_idx).cloned().unwrap_or_else(|| "View".into());

                    let mut label: Option<String> = None;
                    let mut id: Option<String> = None;
                    let mut on_click: Option<String> = None;
                    let mut props = BTreeMap::new();

                    let base = chdr + attr_start;
                    for a in 0..attr_count.min(64) {
                        let off = base + a * attr_size;
                        if off + 20 > chunk.len() {
                            break;
                        }
                        let aname_idx = r32le(chunk, off + 4).unwrap_or(u32::MAX) as usize;
                        let raw_val_idx = r32le(chunk, off + 8).unwrap_or(u32::MAX) as usize;
                        let vtype = chunk[off + 15];
                        let vdata = r32le(chunk, off + 16).unwrap_or(0);
                        let aname = pool.get(aname_idx).map(String::as_str).unwrap_or("");
                        let val = if raw_val_idx < pool.len() {
                            Some(pool[raw_val_idx].clone())
                        } else if vtype == 0x03 && (vdata as usize) < pool.len() {
                            Some(pool[vdata as usize].clone())
                        } else if vtype == 0x10 || vtype == 0x11 {
                            Some(format!("{vdata}"))
                        } else if vtype == 0x12 {
                            Some(if vdata != 0 { "true" } else { "false" }.into())
                        } else {
                            None
                        };
                        if let Some(v) = val {
                            match aname {
                                "text" | "title" | "label" | "hint" => {
                                    if label.is_none() && !v.is_empty() {
                                        label = Some(v.clone());
                                    }
                                    if (tag == "activity" || tag == "application") && aname == "label" {
                                        view_title = Some(v);
                                    }
                                }
                                "id" | "name" => {
                                    if id.is_none() && !v.is_empty() {
                                        id = Some(v);
                                    }
                                }
                                "onClick" => on_click = Some(v),
                                "" => {}
                                k => {
                                    props.insert(k.to_string(), v);
                                }
                            }
                        }
                    }

                    seq += 1;
                    let wid = id.clone().unwrap_or_else(|| format!("axml_{seq}"));
                    let mut events = Vec::new();
                    if let Some(h) = on_click {
                        events.push(UiEvent {
                            widget_id: Some(wid.clone()),
                            trigger: "click".into(),
                            command_id: None,
                            handler: Some(h),
                            source_function: None,
                        });
                    }
                    stack.push(UiWidget {
                        id: wid,
                        role: android_widget_role(&tag).into(),
                        framework_class: Some(tag),
                        label,
                        resource_id: id,
                        bounds: None,
                        properties: props,
                        events,
                        children: Vec::new(),
                    });
                }
            }
            0x0103 => {
                // RES_XML_END_ELEMENT_TYPE
                if let Some(w) = stack.pop() {
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(w);
                    } else {
                        roots.push(w);
                    }
                }
            }
            _ => {}
        }
        pos += csz;
    }
    while let Some(w) = stack.pop() {
        if let Some(parent) = stack.last_mut() {
            parent.children.push(w);
        } else {
            roots.push(w);
        }
    }
    if roots.is_empty() {
        return None;
    }
    Some(UiView {
        id: format!("android_{view_name}"),
        name: view_title.clone().unwrap_or_else(|| view_name.to_string()),
        title: view_title,
        kind: if view_name == "AndroidManifest" { "window" } else { "page" }.into(),
        source: "android_axml".into(),
        framework: Some("Android".into()),
        builder_function: None,
        bounds: None,
        widgets: roots,
    })
}

// ---------------------------------------------------------------------------
// 2. Qt RCC (`qres` binary container + embedded zlib Qt `.ui`/`.qml` payloads)
// ---------------------------------------------------------------------------

fn extract_qres_container(data: &[u8], out: &mut ContainerUiResult) {
    // qres header: magic(4) version(u32be) tree_off(u32be) data_off(u32be) names_off(u32be)
    let Some(version) = r32be(data, 4) else { return };
    if !(1..=3).contains(&version) {
        return;
    }
    let Some(data_off) = r32be(data, 12).map(|v| v as usize) else { return };
    let Some(names_off) = r32be(data, 16).map(|v| v as usize) else { return };
    if data_off >= data.len() || names_off > data.len() {
        return;
    }
    // Walk data_off..names_off (or end): each payload is `u32be length` followed by `length` bytes
    // (zlib-compressed when Qt compressed it: `u32be uncompressed_len` + `0x78 ...`, or raw UTF-8).
    let end = if names_off > data_off { names_off } else { data.len() };
    let mut pos = data_off;
    let mut entries = 0usize;
    while pos + 4 <= end && entries < MAX_CONTAINER_ENTRIES {
        let Some(len) = r32be(data, pos).map(|v| v as usize) else { break };
        pos += 4;
        if len == 0 || pos.saturating_add(len) > end {
            break;
        }
        let payload = &data[pos..pos + len];
        pos += len;
        entries += 1;

        let decoded = if payload.len() > 6 && payload[4] == 0x78 && matches!(payload[5], 0x01 | 0x5e | 0x9c | 0xda) {
            miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(&payload[4..], MAX_DECOMPRESS_BYTES).ok()
        } else {
            Some(payload.to_vec())
        };
        if let Some(raw) = decoded {
            let mk = markup::extract_embedded_markup(&raw, &[], &[]);
            if !mk.views.is_empty() || !mk.menus.is_empty() || !mk.frameworks.is_empty() {
                out.frameworks.insert("Qt".into());
                merge_markup(out, mk);
            }
        }
    }
}

fn extract_embedded_zlib_markup(data: &[u8], out: &mut ContainerUiResult) {
    // Only scan binaries up to 32 MiB to keep analysis fast on huge stripped binaries.
    if data.len() > 32 * 1024 * 1024 {
        return;
    }
    // Look for Qt RCC `qCompress` framing (`u32be uncomp_len` in 32..=512 KiB immediately followed
    // by a valid zlib header `0x78 0x9c`/`0x78 0xda`/`0x78 0x01`) or standalone `qres` magic.
    if let Some(qpos) = memchr::memmem::find(data, b"qres") {
        if qpos > 0 {
            extract_qres_container(&data[qpos..], out);
        }
    }
    let mut i = 4usize;
    let mut hits = 0usize;
    while i + 8 < data.len() && hits < 32 {
        if data[i] == 0x78 && matches!(data[i + 1], 0x01 | 0x5e | 0x9c | 0xda) {
            let uncomp = r32be(data, i - 4).unwrap_or(0) as usize;
            if (32..=512 * 1024).contains(&uncomp) {
                let window = &data[i..data.len().min(i + uncomp + 1024)];
                if let Ok(raw) = miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(window, uncomp.saturating_add(64)) {
                    if raw.len() == uncomp {
                        let mk = markup::extract_embedded_markup(&raw, &[], &[]);
                        if !mk.views.is_empty() || !mk.menus.is_empty() {
                            out.frameworks.insert("Qt".into());
                            merge_markup(out, mk);
                            hits += 1;
                            i += 16;
                            continue;
                        }
                    }
                }
            }
        }
        i += 1;
    }
}

// ---------------------------------------------------------------------------
// 3. Apple Binary `NIBArchive`
// ---------------------------------------------------------------------------

fn read_nib_varint(b: &[u8], pos: &mut usize) -> Option<usize> {
    let mut val = 0usize;
    let mut shift = 0u32;
    for _ in 0..8 {
        let byte = *b.get(*pos)?;
        *pos += 1;
        val |= ((byte & 0x7f) as usize) << shift;
        if (byte & 0x80) != 0 {
            return Some(val);
        }
        shift += 7;
    }
    None
}

fn cocoa_role(cls: &str) -> Option<&'static str> {
    Some(match cls {
        "NSWindow" | "NSPanel" | "UIWindow" | "UIViewController" | "NSViewController" => "window",
        "NSButton" | "UIButton" | "NSButtonCell" => "button",
        "NSTextField" | "NSSecureTextField" | "UITextField" => "text_input",
        "NSTextView" | "UITextView" => "textarea",
        "UILabel" => "label",
        "NSPopUpButton" | "NSComboBox" => "combo",
        "NSSlider" | "UISlider" => "slider",
        "NSProgressIndicator" | "UIProgressView" => "progress",
        "NSTableView" | "UITableView" => "table",
        "NSOutlineView" => "tree",
        "NSTabView" | "UITabBar" => "tab",
        "NSMenu" => "menu",
        "NSMenuItem" => "menu_item",
        "NSToolbar" | "UIToolbar" => "toolbar",
        "NSBox" | "NSView" | "UIView" | "UIStackView" | "NSStackView" => "box",
        "NSImageView" | "UIImageView" => "image",
        "WKWebView" | "UIWebView" => "canvas",
        "UISwitch" => "checkbox",
        _ => return None,
    })
}

fn extract_nib_archives(data: &[u8], out: &mut ContainerUiResult) {
    let magic = b"NIBArchive";
    let mut start = 0usize;
    let mut idx = 0usize;
    while idx < 8 {
        let Some(rel) = memchr::memmem::find(&data[start..], magic) else { break };
        let base = start + rel;
        let slice = &data[base..];
        if slice.len() >= 50 {
            if let Some(view) = decode_nib_archive(slice, idx) {
                let is_uikit = view.widgets.iter().any(|w| w.framework_class.as_deref().is_some_and(|c| c.starts_with("UI")));
                out.frameworks.insert(if is_uikit { "UIKit" } else { "Cocoa/AppKit" }.into());
                out.views.push(view);
                idx += 1;
            }
        }
        start = base + magic.len();
    }
}

pub fn decode_nib_archive(b: &[u8], idx: usize) -> Option<UiView> {
    if !b.starts_with(b"NIBArchive") || b.len() < 50 {
        return None;
    }
    let class_count = r32le(b, 42)? as usize;
    let class_off = r32le(b, 46)? as usize;
    if class_count == 0 || class_count > 4096 || class_off >= b.len() {
        return None;
    }
    let mut pos = class_off;
    let mut classes: Vec<String> = Vec::new();
    for _ in 0..class_count {
        let Some(name_len) = read_nib_varint(b, &mut pos) else { break };
        let Some(extra_cnt) = read_nib_varint(b, &mut pos) else { break };
        pos = pos.saturating_add(extra_cnt.saturating_mul(4));
        let Some(raw) = b.get(pos..pos.saturating_add(name_len)) else { break };
        pos = pos.saturating_add(name_len);
        let name = String::from_utf8_lossy(raw).trim_end_matches('\0').to_string();
        if !name.is_empty() {
            classes.push(name);
        }
    }

    // Also pull printable strings from the values table (offset at byte 38) for labels/titles.
    let vals_off = r32le(b, 38).unwrap_or(0) as usize;
    let vals_end = class_off.min(b.len());
    let mut labels = Vec::new();
    if vals_off > 50 && vals_off < vals_end {
        let mut run = Vec::new();
        for &byte in &b[vals_off..vals_end] {
            if (0x20..=0x7e).contains(&byte) {
                run.push(byte);
            } else {
                if run.len() >= 2 && run.len() <= 80 {
                    if let Ok(s) = std::str::from_utf8(&run) {
                        let t = s.trim();
                        if !t.is_empty() && !t.starts_with("NS") && !t.starts_with("UI") && !t.starts_with("IB") {
                            labels.push(t.to_string());
                        }
                    }
                }
                run.clear();
            }
        }
    }

    let mut widgets = Vec::new();
    let mut label_iter = labels.into_iter();
    for (i, cls) in classes.iter().enumerate() {
        if let Some(role) = cocoa_role(cls) {
            widgets.push(UiWidget {
                id: format!("nib_{idx}_{i}"),
                role: role.into(),
                framework_class: Some(cls.clone()),
                label: label_iter.next(),
                resource_id: None,
                bounds: None,
                properties: BTreeMap::new(),
                events: Vec::new(),
                children: Vec::new(),
            });
        }
    }
    if widgets.is_empty() {
        return None;
    }
    let fw = if classes.iter().any(|c| c.starts_with("UI")) { "UIKit" } else { "Cocoa/AppKit" };
    Some(UiView {
        id: format!("nib_archive_{idx}"),
        name: format!("NibArchive_{idx}"),
        title: None,
        kind: "window".into(),
        source: "apple_nib".into(),
        framework: Some(fw.into()),
        builder_function: None,
        bounds: None,
        widgets,
    })
}

// ---------------------------------------------------------------------------
// 4. Windows WinUI XBF (`XBF\0`) and .NET WPF BAML
// ---------------------------------------------------------------------------

fn extract_utf16le_tokens(b: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 6 <= b.len() && out.len() < 512 {
        if (0x20..=0x7e).contains(&b[i]) && b[i + 1] == 0 {
            let mut s = String::new();
            let mut j = i;
            while j + 1 < b.len() && (0x20..=0x7e).contains(&b[j]) && b[j + 1] == 0 && s.len() < 120 {
                s.push(b[j] as char);
                j += 2;
            }
            if s.len() >= 3 {
                out.push(s);
            }
            i = j;
        } else {
            i += 1;
        }
    }
    out
}

fn xaml_control_role(name: &str) -> Option<&'static str> {
    Some(match name {
        "Window" | "Page" | "UserControl" | "ContentDialog" | "NavigationView" => "window",
        "Button" | "ToggleButton" | "HyperlinkButton" | "AppBarButton" => "button",
        "CheckBox" | "ToggleSwitch" => "checkbox",
        "RadioButton" => "radio",
        "TextBox" | "PasswordBox" | "RichEditBox" | "AutoSuggestBox" => "text_input",
        "TextBlock" | "Label" => "label",
        "ListView" | "ListBox" => "list",
        "DataGrid" | "GridView" => "table",
        "TreeView" => "tree",
        "ComboBox" => "combo",
        "Slider" => "slider",
        "ProgressBar" | "ProgressRing" => "progress",
        "TabView" | "TabControl" => "tab",
        "MenuBar" | "MenuFlyout" => "menu",
        "MenuFlyoutItem" | "MenuItem" => "menu_item",
        "CommandBar" | "ToolBar" => "toolbar",
        "Canvas" | "WebView2" => "canvas",
        "StackPanel" | "Grid" | "Border" | "DockPanel" => "box",
        _ => return None,
    })
}

fn extract_xbf_and_baml(data: &[u8], out: &mut ContainerUiResult) {
    // WinUI / UWP XBF binary XAML (`XBF\0`)
    // The magic alone also occurs in programs that look for it, so the version must follow it.
    let is_xbf = |at: usize| matches!(r32le(data, at + 4), Some(1 | 2)) && r32le(data, at + 8).is_some_and(|minor| minor <= 16);
    if let Some(pos) = memchr::memmem::find_iter(data, b"XBF\0").find(|&at| is_xbf(at)) {
        let slice = &data[pos..data.len().min(pos + 256 * 1024)];
        let tokens = extract_utf16le_tokens(slice);
        let mut widgets = Vec::new();
        let mut seen = BTreeSet::new();
        for tok in &tokens {
            if let Some(role) = xaml_control_role(tok) {
                if seen.insert(tok.clone()) {
                    widgets.push(UiWidget {
                        id: format!("xbf_{}", widgets.len() + 1),
                        role: role.into(),
                        framework_class: Some(tok.clone()),
                        label: Some(tok.clone()),
                        resource_id: None,
                        bounds: None,
                        properties: BTreeMap::new(),
                        events: Vec::new(),
                        children: Vec::new(),
                    });
                }
            }
        }
        out.frameworks.insert("WinUI/XBF".into());
        out.observability_notes.push("compiled_xaml_xbf: binary XBF XAML payload recovered partially (control types/tokens)".into());
        out.partial_only = true;
        if !widgets.is_empty() {
            out.views.push(UiView {
                id: "xbf_view_1".into(),
                name: "CompiledXBF".into(),
                title: None,
                kind: "page".into(),
                source: "winui_xbf".into(),
                framework: Some("WinUI/XBF".into()),
                builder_function: None,
                bounds: None,
                widgets,
            });
        }
    }

    // .NET WPF BAML: the length-prefixed UTF-16 signature, or `.baml` resource names in a CLR PE
    // Here too the versions of the reader, updater and writer must follow, as major and minor number.
    let is_baml = |at: usize| (0..3).all(|i| r32le(data, at + 16 + 4 * i).is_some_and(|v| v & 0xffff == 0 && (1..=0x100).contains(&(v >> 16))));
    let has_baml = memchr::memmem::find_iter(data, b"\x0c\0\0\0M\0S\0B\0A\0M\0L\0").any(is_baml)
        || (memchr::memmem::find(data, b".baml").is_some() && crate::dotnet::is_dotnet_pe(data));
    if has_baml {
        out.frameworks.insert("WPF/BAML".into());
        out.observability_notes.push("compiled_xaml_baml: .NET compiled BAML resource detected (partial static recovery)".into());
        out.partial_only = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn baml_is_more_than_its_signature() {
        let signature = b"\x0c\0\0\0M\0S\0B\0A\0M\0L\0";
        let found = |data: &[u8]| extract_containers(data).frameworks.contains("WPF/BAML");
        // A program that looks for the signature has it between other constants.
        assert!(!found(&[signature.as_slice(), b".baml and other text that follows"].concat()));
        assert!(!found(signature));
        assert!(found(&[signature.as_slice(), &[0, 0, 0x60, 0].repeat(3), &[1; 16]].concat()));
    }

    fn build_minimal_axml() -> Vec<u8> {
        // Minimal valid RES_XML_TYPE with UTF-8 string pool + LinearLayout -> Button(text="Launch", onClick="doLaunch")
        let strs = ["LinearLayout", "Button", "text", "Launch", "onClick", "doLaunch"];
        let mut pool_data = Vec::new();
        let mut offsets = Vec::new();
        for s in &strs {
            offsets.push(pool_data.len() as u32);
            pool_data.push(s.len() as u8);
            pool_data.push(s.len() as u8);
            pool_data.extend_from_slice(s.as_bytes());
            pool_data.push(0);
        }
        while pool_data.len() % 4 != 0 {
            pool_data.push(0);
        }
        let strings_start = 28 + strs.len() * 4;
        let pool_size = strings_start + pool_data.len();
        let mut sp = Vec::new();
        sp.extend_from_slice(&0x0001u16.to_le_bytes());
        sp.extend_from_slice(&28u16.to_le_bytes());
        sp.extend_from_slice(&(pool_size as u32).to_le_bytes());
        sp.extend_from_slice(&(strs.len() as u32).to_le_bytes());
        sp.extend_from_slice(&0u32.to_le_bytes()); // styleCount
        sp.extend_from_slice(&(1u32 << 8).to_le_bytes()); // UTF8_FLAG
        sp.extend_from_slice(&(strings_start as u32).to_le_bytes());
        sp.extend_from_slice(&0u32.to_le_bytes()); // stylesStart
        for off in offsets {
            sp.extend_from_slice(&off.to_le_bytes());
        }
        sp.extend_from_slice(&pool_data);

        let start_elem = |name_idx: u32, attrs: &[(u32, u32)]| -> Vec<u8> {
            let mut c = Vec::new();
            let sz = 16 + 20 + attrs.len() * 20;
            c.extend_from_slice(&0x0102u16.to_le_bytes());
            c.extend_from_slice(&16u16.to_le_bytes());
            c.extend_from_slice(&(sz as u32).to_le_bytes());
            c.extend_from_slice(&1u32.to_le_bytes()); // line
            c.extend_from_slice(&u32::MAX.to_le_bytes()); // comment
            c.extend_from_slice(&u32::MAX.to_le_bytes()); // ns
            c.extend_from_slice(&name_idx.to_le_bytes());
            c.extend_from_slice(&20u16.to_le_bytes()); // attrStart
            c.extend_from_slice(&20u16.to_le_bytes()); // attrSize
            c.extend_from_slice(&(attrs.len() as u16).to_le_bytes());
            c.extend_from_slice(&0u16.to_le_bytes());
            c.extend_from_slice(&0u16.to_le_bytes());
            c.extend_from_slice(&0u16.to_le_bytes());
            for &(an, av) in attrs {
                c.extend_from_slice(&u32::MAX.to_le_bytes()); // ns
                c.extend_from_slice(&an.to_le_bytes());
                c.extend_from_slice(&av.to_le_bytes()); // rawValue
                c.extend_from_slice(&8u16.to_le_bytes()); // typedValue.size
                c.push(0); // res0
                c.push(0x03); // TYPE_STRING
                c.extend_from_slice(&av.to_le_bytes());
            }
            c
        };
        let end_elem = |name_idx: u32| -> Vec<u8> {
            let mut c = Vec::new();
            c.extend_from_slice(&0x0103u16.to_le_bytes());
            c.extend_from_slice(&16u16.to_le_bytes());
            c.extend_from_slice(&24u32.to_le_bytes());
            c.extend_from_slice(&1u32.to_le_bytes());
            c.extend_from_slice(&u32::MAX.to_le_bytes());
            c.extend_from_slice(&u32::MAX.to_le_bytes());
            c.extend_from_slice(&name_idx.to_le_bytes());
            c
        };

        let mut body = Vec::new();
        body.extend_from_slice(&sp);
        body.extend_from_slice(&start_elem(0, &[]));
        body.extend_from_slice(&start_elem(1, &[(2, 3), (4, 5)]));
        body.extend_from_slice(&end_elem(1));
        body.extend_from_slice(&end_elem(0));

        let mut out = Vec::new();
        out.extend_from_slice(&0x0003u16.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        out.extend_from_slice(&((8 + body.len()) as u32).to_le_bytes());
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn decodes_android_axml_qt_qres_and_nib_archive() {
        let axml = build_minimal_axml();
        let res = extract_containers(&axml);
        assert!(res.frameworks.contains("Android"));
        assert_eq!(res.views.len(), 1);
        assert_eq!(res.views[0].widgets[0].children[0].role, "button");
        assert_eq!(res.views[0].widgets[0].children[0].label.as_deref(), Some("Launch"));
        assert_eq!(res.views[0].widgets[0].children[0].events[0].handler.as_deref(), Some("doLaunch"));

        // Qt qres with zlib-compressed QML payload
        let qml = b"import QtQuick 2.15\nApplicationWindow { title: \"RCC App\"; Button { text: \"Go\" } }";
        let compressed = miniz_oxide::deflate::compress_to_vec_zlib(qml, 6);
        let mut payload = (qml.len() as u32).to_be_bytes().to_vec();
        payload.extend_from_slice(&compressed);
        let mut qres = b"qres".to_vec();
        qres.extend_from_slice(&2u32.to_be_bytes()); // version
        qres.extend_from_slice(&20u32.to_be_bytes()); // tree_off
        qres.extend_from_slice(&20u32.to_be_bytes()); // data_off
        let names_off = 20 + 4 + payload.len();
        qres.extend_from_slice(&(names_off as u32).to_be_bytes());
        qres.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        qres.extend_from_slice(&payload);
        let qres_out = extract_containers(&qres);
        assert!(qres_out.frameworks.contains("Qt"));
        assert!(qres_out.views.iter().any(|v| v.title.as_deref() == Some("RCC App")));

        // Apple NIBArchive
        let mut nib = b"NIBArchive".to_vec();
        nib.extend_from_slice(&[0u8; 28]); // up to offset 38
        nib.extend_from_slice(&50u32.to_le_bytes()); // vals_off (38..42)
        nib.extend_from_slice(&2u32.to_le_bytes()); // class_count (42..46)
        nib.extend_from_slice(&64u32.to_le_bytes()); // class_off (46..50)
        nib.extend_from_slice(b"Settings\0Save\0"); // 14 bytes -> offset 64
        // class 0: NSWindow (len 8, extra 0)
        nib.push(0x80 | 9); // "NSWindow\0"
        nib.push(0x80 | 0);
        nib.extend_from_slice(b"NSWindow\0");
        // class 1: NSButton
        nib.push(0x80 | 9);
        nib.push(0x80 | 0);
        nib.extend_from_slice(b"NSButton\0");
        let nib_out = extract_containers(&nib);
        assert!(nib_out.frameworks.contains("Cocoa/AppKit"));
        assert_eq!(nib_out.views.len(), 1);
        assert_eq!(nib_out.views[0].widgets.len(), 2);
        assert_eq!(nib_out.views[0].widgets[1].role, "button");
    }
}
