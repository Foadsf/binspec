//! User interface templates of 16-bit Windows programs. They hold the same things as those of PE
//! files, with 8-bit characters and shorter fields.

use super::pe_rsrc::{accelerator, control, menu_item, PeUiResult, SzOrOrd};
use crate::dos::{ansi, header, u16_at, u32_at};
use crate::ir::{UiMenu, UiMenuItem, UiRect, UiStyle, UiView};
use crate::resources::{Raw, ResId};
use std::collections::BTreeMap;

/// The resources of an NE file; none for any other file.
pub fn entries(data: &[u8]) -> Vec<Raw<'_>> {
    let mut out = Vec::new();
    let Some(ne) = header(data, b"NE") else { return out };
    let (Some(table), Some(end)) = (u16_at(data, ne + 0x24), u16_at(data, ne + 0x26)) else { return out };
    if table == end {
        return out;
    }
    let table = ne + table as usize;
    let Some(shift) = u16_at(data, table).filter(|s| *s < 16) else { return out };
    let name = |v: u16| {
        if v & 0x8000 != 0 {
            ResId::Id(v as u32 & 0x7fff)
        } else {
            let at = table + v as usize;
            let n = data.get(at).copied().unwrap_or(0) as usize;
            ResId::Name(ansi(data.get(at + 1..at + 1 + n).unwrap_or(&[])))
        }
    };
    let mut at = table + 2;
    while let (Some(kind), Some(count)) = (u16_at(data, at).filter(|k| *k != 0), u16_at(data, at + 2)) {
        at += 8;
        for _ in 0..count {
            let (Some(from), Some(len), Some(id)) = (u16_at(data, at), u16_at(data, at + 2), u16_at(data, at + 6)) else { return out };
            at += 12;
            let from = (from as usize) << shift;
            let len = (len as usize) << shift;
            // The length is rounded up, and may go beyond the end of the file.
            if let Some(d) = data.get(from..data.len().min(from + len)) {
                out.push(Raw { kind: name(kind), name: name(id), data: d });
            }
            if out.len() >= 65536 {
                return out;
            }
        }
    }
    out
}

pub fn extract(data: &[u8]) -> PeUiResult {
    let mut out = PeUiResult::default();
    for r in entries(data) {
        let ResId::Id(kind) = r.kind else { continue };
        let name = r.name.label();
        match kind {
            4 => out.menus.extend(menu(r.data, &name)),
            5 => {
                if let Some((view, style)) = dialog(r.data, &name) {
                    out.views.push(view);
                    out.styles.extend(style);
                }
            }
            9 => {
                for e in r.data.chunks_exact(5) {
                    out.shortcuts.push(accelerator(e[0] as u16, u16::from_le_bytes([e[1], e[2]]), u16::from_le_bytes([e[3], e[4]])));
                    if e[0] & 0x80 != 0 {
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    out
}

fn text(b: &[u8], at: &mut usize) -> Option<String> {
    let n = b.get(*at..)?.iter().position(|&c| c == 0)?;
    let s = ansi(&b[*at..*at + n]);
    *at += n + 1;
    Some(s)
}

fn text_or_number(b: &[u8], at: &mut usize) -> Option<SzOrOrd> {
    Some(match *b.get(*at)? {
        0 => {
            *at += 1;
            SzOrOrd::Empty
        }
        0xff => {
            *at += 3;
            SzOrOrd::Ord(u16_at(b, *at - 2)?)
        }
        _ => SzOrOrd::Str(text(b, at)?),
    })
}

fn rect(b: &[u8], at: usize) -> Option<UiRect> {
    let v = |i: usize| u16_at(b, at + 2 * i).map(|v| v as i16 as i32);
    Some(UiRect { x: v(0)?, y: v(1)?, width: v(2)?, height: v(3)?, units: "dlu".into() })
}

fn dialog(b: &[u8], name: &str) -> Option<(UiView, Option<UiStyle>)> {
    let style = u32_at(b, 0)?;
    let count = *b.get(4)?;
    let bounds = rect(b, 5)?;
    let mut at = 13;
    let _menu = text_or_number(b, &mut at)?;
    let _class = text(b, &mut at)?;
    let title = text(b, &mut at)?;
    let mut font = None;
    if style & 0x40 != 0 {
        let size = u16_at(b, at)?;
        at += 2;
        let face = text(b, &mut at)?;
        let attributes = BTreeMap::from([("font_family".to_string(), face), ("font_size_pt".to_string(), size.to_string())]);
        font = Some(UiStyle { name: format!("dialog_{name}_font"), kind: "font".into(), attributes });
    }
    let mut widgets = Vec::new();
    for i in 0..count {
        let Some(bounds) = rect(b, at) else { break };
        let (Some(id), Some(style)) = (u16_at(b, at + 8), u32_at(b, at + 10)) else { break };
        at += 14;
        let class = match b.get(at) {
            Some(&c) if c & 0x80 != 0 => {
                at += 1;
                SzOrOrd::Ord(c as u16)
            }
            _ => match text(b, &mut at) {
                Some(c) => SzOrOrd::Str(c),
                None => break,
            },
        };
        let Some(caption) = text_or_number(b, &mut at) else { break };
        at += 1 + b.get(at).copied().unwrap_or(0) as usize;
        widgets.push(control(name, i as usize, &class, &caption, style, id as u32, bounds));
    }
    let view = UiView {
        id: format!("dialog_{name}"),
        name: if title.is_empty() { format!("Dialog_{name}") } else { title.clone() },
        title: (!title.is_empty()).then_some(title),
        kind: "dialog".into(),
        source: "ne_resource".into(),
        framework: Some("Win16".into()),
        builder_function: None,
        bounds: Some(bounds),
        widgets,
    };
    Some((view, font))
}

fn menu(b: &[u8], name: &str) -> Option<UiMenu> {
    // Windows 1 and 2 have no header, but no program for them is an NE file with version 3 menus.
    let mut at = 4 + u16_at(b, 2)? as usize;
    let items = menu_items(b, &mut at, 0);
    (!items.is_empty()).then(|| UiMenu { id: format!("menu_{name}"), name: format!("Menu_{name}"), source: "ne_resource".into(), items })
}

fn menu_items(b: &[u8], at: &mut usize, depth: usize) -> Vec<UiMenuItem> {
    let mut items = Vec::new();
    while depth < 8 && items.len() < 256 {
        let Some(flags) = u16_at(b, *at) else { break };
        *at += 2;
        let mut id = None;
        if flags & 0x10 == 0 {
            id = u16_at(b, *at);
            *at += 2;
        }
        let Some(raw) = text(b, at) else { break };
        let children = if flags & 0x10 != 0 { menu_items(b, at, depth + 1) } else { Vec::new() };
        items.push(menu_item(&raw, flags, id, children));
        if flags & 0x80 != 0 {
            break;
        }
    }
    items
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_menus_dialogs_and_keys_with_8_bit_text() {
        let mut m = vec![0, 0, 0, 0];
        m.extend([0x90, 0]);
        m.extend(b"&File\0");
        m.extend([0, 0, 10, 0]);
        m.extend(b"&Open...\tCtrl+O\0");
        m.extend([0, 0, 0, 0, 0]);
        m.extend([0x89, 0, 11, 0]);
        m.extend(b"E&xit\0");
        let menu = menu(&m, "1").unwrap();
        assert_eq!(menu.items.len(), 1);
        let file = &menu.items[0];
        assert_eq!((file.label.as_str(), file.mnemonic.as_deref(), file.children.len()), ("File", Some("F"), 3));
        let (open, line, exit) = (&file.children[0], &file.children[1], &file.children[2]);
        assert_eq!((open.label.as_str(), open.shortcut.as_deref(), open.command_id.as_deref()), ("Open...", Some("Ctrl+O"), Some("10")));
        assert!(line.separator);
        assert_eq!((exit.mnemonic.as_deref(), exit.traits.as_slice()), (Some("X"), &["grayed".to_string(), "checked".to_string()][..]));

        let mut d = 0x90c8_0040u32.to_le_bytes().to_vec();
        d.push(2);
        d.extend([10, 0, 20, 0, 100, 0, 50, 0]);
        d.extend(b"\0\0Go To\0");
        d.extend([8, 0]);
        d.extend(b"Helv\0");
        d.extend([5, 0, 5, 0, 40, 0, 8, 0, 0xff, 0xff]);
        d.extend(0x5000_0000u32.to_le_bytes());
        d.push(0x82);
        d.extend(b"&Line:\0\0");
        d.extend([50, 0, 5, 0, 30, 0, 12, 0, 1, 0]);
        d.extend(0x5001_0001u32.to_le_bytes());
        d.push(0x80);
        d.extend(b"OK\0\0");
        let (v, font) = dialog(&d, "7").unwrap();
        assert_eq!((v.title.as_deref(), v.widgets.len()), (Some("Go To"), 2));
        assert_eq!(font.unwrap().attributes["font_family"], "Helv");
        assert_eq!((v.widgets[0].role.as_str(), v.widgets[0].label.as_deref()), ("label", Some("Line:")));
        assert_eq!((v.widgets[1].role.as_str(), v.widgets[1].properties.get("default").map(String::as_str)), ("button", Some("true")));
        // Whatever is cut off, there is no panic.
        for n in 0..d.len() {
            let _ = dialog(&d[..n], "7");
        }
        for n in 0..m.len() {
            let _ = super::menu(&m[..n], "1");
        }
    }
}
