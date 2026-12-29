//! Windows PE `.rsrc` resource extractor for Win32 UI templates:
//! `RT_DIALOG` (5), `RT_MENU` (4), `RT_ACCELERATOR` (9), `RT_HTML` (23), and `RT_RCDATA` (10).

use crate::ir::{UiMenu, UiMenuItem, UiRect, UiShortcut, UiStyle, UiView, UiWidget};
use crate::resources::{Raw, ResId};
use object::{Object, ObjectSection};
use std::collections::BTreeMap;

const RT_MENU: u32 = 4;
const RT_DIALOG: u32 = 5;
const RT_ACCELERATOR: u32 = 9;
const RT_RCDATA: u32 = 10;
const RT_HTML: u32 = 23;

#[derive(Default)]
pub struct PeUiResult {
    pub views: Vec<UiView>,
    pub menus: Vec<UiMenu>,
    pub shortcuts: Vec<UiShortcut>,
    pub styles: Vec<UiStyle>,
    pub raw_html: Vec<String>,
    pub raw_rcdata: Vec<Vec<u8>>,
}

fn read_u16_le(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}

fn read_i16_le(b: &[u8], off: usize) -> Option<i16> {
    Some(i16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}

fn read_u32_le(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

fn read_utf16_len_prefixed(rsrc: &[u8], off: usize) -> Option<String> {
    let chars = read_u16_le(rsrc, off)? as usize;
    let mut u16s = Vec::with_capacity(chars.min(256));
    for i in 0..chars.min(256) {
        u16s.push(read_u16_le(rsrc, off + 2 + i * 2)?);
    }
    Some(String::from_utf16_lossy(&u16s))
}

/// Read a NUL-terminated UTF-16LE string and advance `pos` past the terminator.
fn read_wstr(b: &[u8], pos: &mut usize) -> Option<String> {
    let mut out = Vec::new();
    while *pos + 2 <= b.len() {
        let ch = read_u16_le(b, *pos)?;
        *pos += 2;
        if ch == 0 {
            return Some(String::from_utf16_lossy(&out));
        }
        if out.len() < 1024 {
            out.push(ch);
        }
    }
    None
}

/// Read a Win32 dialog `sz_Or_Ord` field: `0x0000` => empty, `0xFFFF <ord>` => ordinal, else UTF-16LE string.
pub enum SzOrOrd {
    Empty,
    Ord(u16),
    Str(String),
}

fn read_sz_or_ord(b: &[u8], pos: &mut usize) -> Option<SzOrOrd> {
    let first = read_u16_le(b, *pos)?;
    if first == 0 {
        *pos += 2;
        Some(SzOrOrd::Empty)
    } else if first == 0xffff {
        let ord = read_u16_le(b, *pos + 2)?;
        *pos += 4;
        Some(SzOrOrd::Ord(ord))
    } else {
        Some(SzOrOrd::Str(read_wstr(b, pos)?))
    }
}

fn align4(pos: &mut usize) {
    *pos = (*pos + 3) & !3;
}

/// Strip Win32 `&` mnemonic prefix while preserving `&&` as literal `&`.
pub fn strip_mnemonic(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '&' {
            if chars.peek() == Some(&'&') {
                chars.next();
                out.push('&');
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// The key a label marks with `&`.
pub fn mnemonic(s: &str) -> Option<String> {
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '&' {
            match chars.next() {
                Some('&') => {}
                k => return k.map(|k| k.to_uppercase().collect()),
            }
        }
    }
    None
}

/// The `.rsrc` section of a PE file, and where it is loaded.
fn section(data: &[u8]) -> Option<(&[u8], u32)> {
    let f = object::File::parse(data).ok()?;
    if !matches!(f.format(), object::BinaryFormat::Pe) {
        return None;
    }
    let s = f.section_by_name(".rsrc")?;
    Some((s.data().ok()?, s.address().saturating_sub(f.relative_address_base()) as u32))
}

/// All resources of a PE file.
pub fn entries(data: &[u8]) -> Vec<Raw<'_>> {
    let mut out = Vec::new();
    if let Some((rsrc, rva)) = section(data) {
        walk_dir(rsrc, rva, 0, &mut Vec::new(), &mut out, 0);
    }
    out.into_iter().map(|(kind, name, data)| Raw { kind, name, data }).collect()
}

/// Extract UI resources from a PE binary's `.rsrc` section.
pub fn extract_pe_resources(data: &[u8]) -> PeUiResult {
    let mut res = PeUiResult::default();
    if let Some((rsrc, rva)) = section(data) {
        parse_rsrc_section(rsrc, rva, &mut res);
    }
    res
}

/// Parse a raw `.rsrc` section buffer (also directly unit-testable without a full PE wrapper).
pub fn parse_rsrc_section(rsrc: &[u8], rsrc_rva: u32, out: &mut PeUiResult) {
    let mut entries: Vec<(ResId, ResId, &[u8])> = Vec::new();
    walk_dir(rsrc, rsrc_rva, 0, &mut Vec::new(), &mut entries, 0);
    for (type_id, name_id, payload) in entries {
        let ResId::Id(tid) = type_id else { continue };
        match tid {
            RT_DIALOG => {
                if let Some((view, style)) = parse_dialog_template(payload, &name_id.label()) {
                    out.views.push(view);
                    if let Some(st) = style {
                        out.styles.push(st);
                    }
                }
            }
            RT_MENU => {
                if let Some(menu) = parse_menu_template(payload, &name_id.label()) {
                    out.menus.push(menu);
                }
            }
            RT_ACCELERATOR => {
                parse_accelerator_table(payload, &mut out.shortcuts);
            }
            RT_HTML => {
                if let Ok(s) = std::str::from_utf8(payload) {
                    if !s.trim().is_empty() {
                        out.raw_html.push(s.to_string());
                    }
                }
            }
            RT_RCDATA => {
                if payload.len() >= 16 && payload.len() <= 2 * 1024 * 1024 {
                    out.raw_rcdata.push(payload.to_vec());
                }
            }
            _ => {}
        }
    }
}

fn walk_dir<'a>(
    rsrc: &'a [u8],
    rsrc_rva: u32,
    dir_off: usize,
    path: &mut Vec<ResId>,
    out: &mut Vec<(ResId, ResId, &'a [u8])>,
    depth: usize,
) {
    if depth > 4 || out.len() >= 2048 || dir_off + 16 > rsrc.len() {
        return;
    }
    let named = read_u16_le(rsrc, dir_off + 12).unwrap_or(0) as usize;
    let ided = read_u16_le(rsrc, dir_off + 14).unwrap_or(0) as usize;
    let total = named.saturating_add(ided).min(1024);
    for i in 0..total {
        let eoff = dir_off + 16 + i * 8;
        let (Some(name_or_id), Some(data_or_sub)) = (read_u32_le(rsrc, eoff), read_u32_le(rsrc, eoff + 4)) else {
            break;
        };
        let key = if name_or_id & 0x8000_0000 != 0 {
            let soff = (name_or_id & 0x7fff_ffff) as usize;
            ResId::Name(read_utf16_len_prefixed(rsrc, soff).unwrap_or_else(|| format!("res_{soff:x}")))
        } else {
            ResId::Id(name_or_id)
        };
        path.push(key);
        if data_or_sub & 0x8000_0000 != 0 {
            let sub = (data_or_sub & 0x7fff_ffff) as usize;
            walk_dir(rsrc, rsrc_rva, sub, path, out, depth + 1);
        } else {
            let doff = data_or_sub as usize;
            if let (Some(data_rva), Some(size)) = (read_u32_le(rsrc, doff), read_u32_le(rsrc, doff + 4)) {
                if let Some(rel) = data_rva.checked_sub(rsrc_rva) {
                    let start = rel as usize;
                    let end = start.saturating_add(size as usize);
                    if let Some(slice) = rsrc.get(start..end) {
                        if path.len() >= 2 {
                            out.push((path[0].clone(), path[1].clone(), slice));
                        }
                    }
                }
            }
        }
        path.pop();
    }
}

fn classify_win32_control(class: &SzOrOrd, style: u32) -> (&'static str, String, BTreeMap<String, String>) {
    let mut props = BTreeMap::new();
    match class {
        SzOrOrd::Ord(0x0080) => {
            // Button class
            let bs = style & 0x0f;
            match bs {
                0x02 | 0x03 | 0x05 | 0x06 => ("checkbox", "Button".into(), props),
                0x04 | 0x09 => ("radio", "Button".into(), props),
                0x07 => ("group", "Button".into(), props),
                0x0b => {
                    props.insert("owner_drawn".into(), "true".into());
                    ("button", "Button".into(), props)
                }
                0x01 => {
                    props.insert("default".into(), "true".into());
                    ("button", "Button".into(), props)
                }
                _ => ("button", "Button".into(), props),
            }
        }
        SzOrOrd::Ord(0x0081) => {
            if style & 0x0020 != 0 {
                props.insert("password".into(), "true".into());
            }
            if style & 0x0800 != 0 {
                props.insert("readonly".into(), "true".into());
            }
            let role = if style & 0x0004 != 0 { "textarea" } else { "text_input" };
            (role, "Edit".into(), props)
        }
        SzOrOrd::Ord(0x0082) => {
            let role = match style & 0x1f {
                0x03 | 0x0e => "image",
                0x04..=0x09 => "box",
                s => {
                    if let Some(a) = [(1, "center"), (2, "right")].iter().find(|a| a.0 == s) {
                        props.insert("align".into(), a.1.into());
                    }
                    "label"
                }
            };
            (role, "Static".into(), props)
        }
        SzOrOrd::Ord(0x0083) => {
            for (bit, name) in [(0x0002, "sorted"), (0x0008, "multiple"), (0x0030, "owner_drawn"), (0x0800, "extended_selection")] {
                if style & bit != 0 {
                    props.insert(name.into(), "true".into());
                }
            }
            ("list", "ListBox".into(), props)
        }
        SzOrOrd::Ord(0x0084) => {
            props.insert("orientation".into(), if style & 1 != 0 { "vertical" } else { "horizontal" }.into());
            ("scrollbar", "ScrollBar".into(), props)
        }
        SzOrOrd::Ord(0x0085) => {
            let kind = match style & 3 {
                1 => "simple",
                2 => "dropdown",
                _ => "dropdown_list",
            };
            props.insert("variant".into(), kind.into());
            if style & 0x0100 != 0 {
                props.insert("sorted".into(), "true".into());
            }
            ("combo", "ComboBox".into(), props)
        }
        SzOrOrd::Str(s) => {
            let low = s.to_ascii_lowercase();
            let role = if low.contains("button") {
                "button"
            } else if low.contains("edit") || low.contains("scintilla") {
                if low.contains("rich") { "textarea" } else { "text_input" }
            } else if low.contains("static") || low.contains("label") {
                "label"
            } else if low.contains("listview") {
                "table"
            } else if low.contains("treeview") {
                "tree"
            } else if low.contains("tabcontrol") {
                "tab"
            } else if low.contains("progress") {
                "progress"
            } else if low.contains("trackbar") || low.contains("slider") {
                "slider"
            } else if low.contains("statusbar") {
                "status_bar"
            } else if low.contains("toolbar") {
                "toolbar"
            } else if low.contains("combobox") {
                "combo"
            } else if low.contains("listbox") {
                "list"
            } else if low.contains("syslink") {
                "link"
            } else {
                "custom"
            };
            (role, s.clone(), props)
        }
        _ => ("custom", "Unknown".into(), props),
    }
}

/// A control of a dialog template, of 16-bit or 32-bit Windows.
pub fn control(dialog: &str, index: usize, class: &SzOrOrd, caption: &SzOrOrd, style: u32, id: u32, bounds: UiRect) -> UiWidget {
    let (role, class, mut properties) = classify_win32_control(class, style);
    let (label, key) = match caption {
        SzOrOrd::Str(s) if !s.is_empty() => (Some(strip_mnemonic(s)), mnemonic(s)),
        SzOrOrd::Ord(o) => (Some(format!("#{o}")), None),
        _ => (None, None),
    };
    properties.extend(key.filter(|_| style & 0x80 == 0 || role != "label").map(|k| ("mnemonic".to_string(), k)));
    for (set, bit, name) in [(false, 0x1000_0000, "hidden"), (true, 0x0800_0000, "disabled"), (true, 0x0002_0000, "starts_group")] {
        if (style & bit != 0) == set {
            properties.insert(name.into(), "true".into());
        }
    }
    UiWidget {
        id: format!("dlg_{dialog}_ctrl_{}", index + 1),
        role: role.into(),
        framework_class: Some(class),
        label,
        resource_id: (id & 0xffff != 0xffff).then(|| id.to_string()),
        bounds: Some(bounds),
        properties,
        events: Vec::new(),
        children: Vec::new(),
    }
}

/// Parse Win32 `DLGTEMPLATE` or `DLGTEMPLATEEX` into a `UiView` (+ optional font `UiStyle`).
pub fn parse_dialog_template(b: &[u8], res_name: &str) -> Option<(UiView, Option<UiStyle>)> {
    if b.len() < 18 {
        return None;
    }
    let is_ex = read_u16_le(b, 0) == Some(1) && read_u16_le(b, 2) == Some(0xffff);
    let (style, cdit, x, y, cx, cy, mut pos) = if is_ex {
        if b.len() < 26 {
            return None;
        }
        let style = read_u32_le(b, 12)?;
        let cdit = read_u16_le(b, 16)? as usize;
        let x = read_i16_le(b, 18)? as i32;
        let y = read_i16_le(b, 20)? as i32;
        let cx = read_i16_le(b, 22)? as i32;
        let cy = read_i16_le(b, 24)? as i32;
        (style, cdit, x, y, cx, cy, 26usize)
    } else {
        let style = read_u32_le(b, 0)?;
        let cdit = read_u16_le(b, 8)? as usize;
        let x = read_i16_le(b, 10)? as i32;
        let y = read_i16_le(b, 12)? as i32;
        let cx = read_i16_le(b, 14)? as i32;
        let cy = read_i16_le(b, 16)? as i32;
        (style, cdit, x, y, cx, cy, 18usize)
    };
    let _menu = read_sz_or_ord(b, &mut pos)?;
    let _wclass = read_sz_or_ord(b, &mut pos)?;
    let title = read_wstr(b, &mut pos)?;
    let mut font_style = None;
    // DS_SETFONT (0x40) or DS_SHELLFONT (0x48)
    if style & 0x40 != 0 {
        let pt = read_u16_le(b, pos)?;
        pos += 2;
        if is_ex {
            // weight (2), italic (1), charset (1)
            pos = pos.saturating_add(4);
        }
        if let Some(face) = read_wstr(b, &mut pos) {
            if !face.is_empty() {
                let mut attrs = BTreeMap::new();
                attrs.insert("font_family".into(), face);
                attrs.insert("font_size_pt".into(), pt.to_string());
                font_style = Some(UiStyle {
                    name: format!("dialog_{res_name}_font"),
                    kind: "font".into(),
                    attributes: attrs,
                });
            }
        }
    }

    let mut widgets = Vec::new();
    for idx in 0..cdit.min(512) {
        align4(&mut pos);
        let (istyle, ix, iy, icx, icy, ctrl_id) = if is_ex {
            if pos + 24 > b.len() {
                break;
            }
            let st = read_u32_le(b, pos + 8)?;
            let ix = read_i16_le(b, pos + 12)? as i32;
            let iy = read_i16_le(b, pos + 14)? as i32;
            let icx = read_i16_le(b, pos + 16)? as i32;
            let icy = read_i16_le(b, pos + 18)? as i32;
            let cid = read_u32_le(b, pos + 20)?;
            pos += 24;
            (st, ix, iy, icx, icy, cid)
        } else {
            if pos + 18 > b.len() {
                break;
            }
            let st = read_u32_le(b, pos)?;
            let ix = read_i16_le(b, pos + 8)? as i32;
            let iy = read_i16_le(b, pos + 10)? as i32;
            let icx = read_i16_le(b, pos + 12)? as i32;
            let icy = read_i16_le(b, pos + 14)? as i32;
            let cid = read_u16_le(b, pos + 16)? as u32;
            pos += 18;
            (st, ix, iy, icx, icy, cid)
        };
        let Some(cls) = read_sz_or_ord(b, &mut pos) else { break };
        let Some(caption) = read_sz_or_ord(b, &mut pos) else { break };
        let extra = read_u16_le(b, pos).unwrap_or(0) as usize;
        pos = pos.saturating_add(2 + extra);

        let bounds = UiRect { x: ix, y: iy, width: icx, height: icy, units: "dlu".into() };
        widgets.push(control(res_name, idx, &cls, &caption, istyle, ctrl_id, bounds));
    }

    let name = if !title.is_empty() { title.clone() } else { format!("Dialog_{res_name}") };
    Some((
        UiView {
            id: format!("dialog_{res_name}"),
            name,
            title: (!title.is_empty()).then_some(title),
            kind: "dialog".into(),
            source: "pe_resource".into(),
            framework: Some("Win32".into()),
            builder_function: None,
            bounds: Some(UiRect { x, y, width: cx, height: cy, units: "dlu".into() }),
            widgets,
        },
        font_style,
    ))
}

/// Parse Win32 `MENUHEADER` (v0) or `MENUEX_TEMPLATE_HEADER` (v1) into a `UiMenu`.
pub fn parse_menu_template(b: &[u8], res_name: &str) -> Option<UiMenu> {
    if b.len() < 4 {
        return None;
    }
    let version = read_u16_le(b, 0)?;
    let offset = read_u16_le(b, 2)? as usize;
    let mut pos = 4usize.saturating_add(offset);
    let items = if version == 0 {
        parse_menu_items_v0(b, &mut pos, 0)
    } else if version == 1 {
        // MENUEX_TEMPLATE_HEADER has a 4-byte dwHelpId after version+offset.
        pos = pos.saturating_add(4);
        parse_menu_items_v1(b, &mut pos, 0)
    } else {
        return None;
    };
    if items.is_empty() {
        return None;
    }
    Some(UiMenu {
        id: format!("menu_{res_name}"),
        name: format!("Menu_{res_name}"),
        source: "pe_resource".into(),
        items,
    })
}

fn split_menu_label(raw: &str) -> (String, Option<String>) {
    if let Some((l, sc)) = raw.split_once('\t') {
        (strip_mnemonic(l.trim()), (!sc.trim().is_empty()).then(|| sc.trim().to_string()))
    } else {
        (strip_mnemonic(raw.trim()), None)
    }
}

/// An item of a menu template, of 16-bit or 32-bit Windows.
pub fn menu_item(raw: &str, flags: u16, id: Option<u16>, children: Vec<UiMenuItem>) -> UiMenuItem {
    // Some programs have the flag for a separator where the number of the command belongs.
    let separator = flags & 0x0800 != 0 || (raw.is_empty() && matches!(id, Some(0 | 0x0800)));
    // Text behind `\\a` is aligned to the right.
    let (label, shortcut) = split_menu_label(&raw.replace('\u{8}', "\t"));
    let traits = [(0x01, "grayed"), (0x02, "disabled"), (0x08, "checked"), (0x20, "column_with_line"), (0x40, "column"), (0x4000, "help")];
    UiMenuItem {
        label: if separator { "---".into() } else { label },
        mnemonic: mnemonic(raw),
        traits: traits.iter().filter(|t| flags & t.0 != 0).map(|t| t.1.to_string()).collect(),
        command_id: id.filter(|&id| id != 0).map(|id| id.to_string()),
        shortcut,
        handler: None,
        separator,
        children,
    }
}

fn parse_menu_items_v0(b: &[u8], pos: &mut usize, depth: usize) -> Vec<UiMenuItem> {
    if depth > 8 {
        return Vec::new();
    }
    let mut items = Vec::new();
    while *pos + 2 <= b.len() && items.len() < 256 {
        let Some(flags) = read_u16_le(b, *pos) else { break };
        *pos += 2;
        let is_popup = flags & 0x0010 != 0;
        let is_end = flags & 0x0080 != 0;
        let cmd_id = if is_popup {
            None
        } else {
            let Some(id) = read_u16_le(b, *pos) else { break };
            *pos += 2;
            Some(id)
        };
        let Some(raw) = read_wstr(b, pos) else { break };
        let children = if is_popup { parse_menu_items_v0(b, pos, depth + 1) } else { Vec::new() };
        items.push(menu_item(&raw, flags, cmd_id, children));
        if is_end {
            break;
        }
    }
    items
}

fn parse_menu_items_v1(b: &[u8], pos: &mut usize, depth: usize) -> Vec<UiMenuItem> {
    if depth > 8 {
        return Vec::new();
    }
    let mut items = Vec::new();
    while items.len() < 256 {
        align4(pos);
        if *pos + 14 > b.len() {
            break;
        }
        let Some(mtype) = read_u32_le(b, *pos) else { break };
        let Some(id) = read_u32_le(b, *pos + 8) else { break };
        let Some(res_info) = read_u16_le(b, *pos + 12) else { break };
        *pos += 14;
        let Some(raw) = read_wstr(b, pos) else { break };
        let is_popup = res_info & 0x0001 != 0;
        let is_end = res_info & 0x0080 != 0;
        let is_sep = (mtype & 0x0800 != 0) || (raw.is_empty() && id == 0);
        if is_popup {
            align4(pos);
            *pos = pos.saturating_add(4); // dwHelpId
        }
        let (label, shortcut) = split_menu_label(&raw);
        let children = if is_popup { parse_menu_items_v1(b, pos, depth + 1) } else { Vec::new() };
        items.push(UiMenuItem {
            mnemonic: mnemonic(&raw),
            traits: Vec::new(),
            label: if is_sep { "---".into() } else { label },
            command_id: (id != 0).then(|| id.to_string()),
            shortcut,
            handler: None,
            separator: is_sep,
            children,
        });
        if is_end {
            break;
        }
    }
    items
}

fn vk_name(key: u16, virt: bool) -> String {
    if !virt {
        if (0x20..=0x7e).contains(&key) {
            return (key as u8 as char).to_string();
        }
        return format!("0x{key:02x}");
    }
    match key {
        0x08 => "Backspace".into(),
        0x09 => "Tab".into(),
        0x0d => "Enter".into(),
        0x1b => "Escape".into(),
        0x20 => "Space".into(),
        0x21 => "PageUp".into(),
        0x22 => "PageDown".into(),
        0x23 => "End".into(),
        0x24 => "Home".into(),
        0x25 => "Left".into(),
        0x26 => "Up".into(),
        0x27 => "Right".into(),
        0x28 => "Down".into(),
        0x2d => "Insert".into(),
        0x2e => "Delete".into(),
        0x30..=0x39 | 0x41..=0x5a => (key as u8 as char).to_string(),
        0x70..=0x87 => format!("F{}", key - 0x6f),
        0x03 => "Break".into(),
        0x13 => "Pause".into(),
        0x2c => "PrintScreen".into(),
        0x60..=0x69 => format!("Num{}", key - 0x60),
        0x6a => "Num*".into(),
        0x6b => "Num+".into(),
        0x6d => "Num-".into(),
        0x6e => "Num.".into(),
        0x6f => "Num/".into(),
        0xba => ";".into(),
        0xbb => "=".into(),
        0xbc => ",".into(),
        0xbd => "-".into(),
        0xbe => ".".into(),
        0xbf => "/".into(),
        0xc0 => "`".into(),
        0xdb => "[".into(),
        0xdc => "\\".into(),
        0xdd => "]".into(),
        0xde => "'".into(),
        _ => format!("VK_{key:#x}"),
    }
}

/// An entry of an accelerator table, of 16-bit or 32-bit Windows.
pub fn accelerator(flags: u16, key: u16, command: u16) -> UiShortcut {
    let mut parts = Vec::new();
    for (bit, name) in [(0x08, "Ctrl"), (0x10, "Alt"), (0x04, "Shift")] {
        if flags & bit != 0 {
            parts.push(name.to_string());
        }
    }
    // Without the flag for virtual keys, `^A` arrives as the character 1.
    if flags & 0x01 == 0 && (1..0x1b).contains(&key) && !matches!(key, 8 | 13) {
        parts.push("Ctrl".into());
        parts.push(((key as u8 + 0x40) as char).to_string());
    } else {
        // Backspace and Enter have the same number as a key and as a character.
        parts.push(vk_name(key, flags & 0x01 != 0 || matches!(key, 8 | 13)));
    }
    UiShortcut { keys: parts.join("+"), command_id: Some(command.to_string()), action: None, handler: None, view: None }
}

/// Parse Win32 `RT_ACCELERATOR` (8-byte `ACCELTABLEENTRY` table).
pub fn parse_accelerator_table(b: &[u8], out: &mut Vec<UiShortcut>) {
    let mut pos = 0;
    while pos + 8 <= b.len() && out.len() < 512 {
        let Some(flags) = read_u16_le(b, pos) else { break };
        let Some(key) = read_u16_le(b, pos + 2) else { break };
        let Some(cmd) = read_u16_le(b, pos + 4) else { break };
        pos += 8;
        out.push(accelerator(flags, key, cmd));
        if flags & 0x80 != 0 {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_wstr(buf: &mut Vec<u8>, s: &str) {
        for u in s.encode_utf16() {
            buf.extend_from_slice(&u.to_le_bytes());
        }
        buf.extend_from_slice(&0u16.to_le_bytes());
    }

    #[test]
    fn parses_win32_dialog_menu_and_accelerator() {
        // Build a classic DLGTEMPLATE with 2 controls: Static label + Default PushButton OK.
        let mut dlg = Vec::new();
        dlg.extend_from_slice(&0x80c8_0040u32.to_le_bytes()); // DS_SETFONT
        dlg.extend_from_slice(&0u32.to_le_bytes()); // dwExtendedStyle
        dlg.extend_from_slice(&2u16.to_le_bytes()); // cdit
        dlg.extend_from_slice(&10i16.to_le_bytes()); // x
        dlg.extend_from_slice(&20i16.to_le_bytes()); // y
        dlg.extend_from_slice(&200i16.to_le_bytes()); // cx
        dlg.extend_from_slice(&100i16.to_le_bytes()); // cy
        dlg.extend_from_slice(&0u16.to_le_bytes()); // no menu
        dlg.extend_from_slice(&0u16.to_le_bytes()); // default class
        push_wstr(&mut dlg, "Settings");
        dlg.extend_from_slice(&9u16.to_le_bytes()); // 9pt
        push_wstr(&mut dlg, "Segoe UI");
        // Control 1: Static label
        while dlg.len() % 4 != 0 {
            dlg.push(0);
        }
        dlg.extend_from_slice(&0x5000_0000u32.to_le_bytes());
        dlg.extend_from_slice(&0u32.to_le_bytes());
        dlg.extend_from_slice(&8i16.to_le_bytes());
        dlg.extend_from_slice(&8i16.to_le_bytes());
        dlg.extend_from_slice(&80i16.to_le_bytes());
        dlg.extend_from_slice(&12i16.to_le_bytes());
        dlg.extend_from_slice(&100u16.to_le_bytes()); // id=100
        dlg.extend_from_slice(&[0xff, 0xff, 0x82, 0x00]); // Static
        push_wstr(&mut dlg, "Host:");
        dlg.extend_from_slice(&0u16.to_le_bytes());
        // Control 2: Default PushButton "OK" (id=1)
        while dlg.len() % 4 != 0 {
            dlg.push(0);
        }
        dlg.extend_from_slice(&0x5001_0001u32.to_le_bytes()); // BS_DEFPUSHBUTTON
        dlg.extend_from_slice(&0u32.to_le_bytes());
        dlg.extend_from_slice(&130i16.to_le_bytes());
        dlg.extend_from_slice(&76i16.to_le_bytes());
        dlg.extend_from_slice(&50i16.to_le_bytes());
        dlg.extend_from_slice(&14i16.to_le_bytes());
        dlg.extend_from_slice(&1u16.to_le_bytes()); // IDOK
        dlg.extend_from_slice(&[0xff, 0xff, 0x80, 0x00]); // Button
        push_wstr(&mut dlg, "&OK");
        dlg.extend_from_slice(&0u16.to_le_bytes());

        let (view, style) = parse_dialog_template(&dlg, "101").expect("dialog parsed");
        assert_eq!(view.title.as_deref(), Some("Settings"));
        assert_eq!(view.widgets.len(), 2);
        assert_eq!(view.widgets[0].role, "label");
        assert_eq!(view.widgets[0].label.as_deref(), Some("Host:"));
        assert_eq!(view.widgets[1].role, "button");
        assert_eq!(view.widgets[1].label.as_deref(), Some("OK"));
        assert_eq!(view.widgets[1].resource_id.as_deref(), Some("1"));
        assert_eq!(style.unwrap().attributes.get("font_family").map(String::as_str), Some("Segoe UI"));

        // Classic RT_MENU with File -> Save (Ctrl+S, id 40001)
        let mut menu = vec![0, 0, 0, 0];
        menu.extend_from_slice(&0x0090u16.to_le_bytes()); // MF_POPUP | MF_END
        push_wstr(&mut menu, "&File");
        menu.extend_from_slice(&0x0080u16.to_le_bytes()); // MF_END
        menu.extend_from_slice(&40001u16.to_le_bytes());
        push_wstr(&mut menu, "&Save\tCtrl+S");
        let m = parse_menu_template(&menu, "102").expect("menu parsed");
        assert_eq!(m.items.len(), 1);
        assert_eq!(m.items[0].label, "File");
        assert_eq!(m.items[0].children[0].label, "Save");
        assert_eq!(m.items[0].children[0].shortcut.as_deref(), Some("Ctrl+S"));
        assert_eq!(m.items[0].children[0].command_id.as_deref(), Some("40001"));

        // RT_ACCELERATOR: Ctrl+S -> 40001
        let mut acc = Vec::new();
        acc.extend_from_slice(&0x0089u16.to_le_bytes()); // FVIRTKEY | FCONTROL | last
        acc.extend_from_slice(&(b'S' as u16).to_le_bytes());
        acc.extend_from_slice(&40001u16.to_le_bytes());
        acc.extend_from_slice(&0u16.to_le_bytes());
        let mut shortcuts = Vec::new();
        parse_accelerator_table(&acc, &mut shortcuts);
        assert_eq!(shortcuts.len(), 1);
        assert_eq!(shortcuts[0].keys, "Ctrl+S");
        assert_eq!(shortcuts[0].command_id.as_deref(), Some("40001"));
    }
}
