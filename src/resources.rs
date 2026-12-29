//! What a Windows program carries besides its code: texts, icons, pointers, pictures, versions.
//! Also writes them as files that other programs open.

use crate::dos::{ansi, u16_at, u32_at};
use crate::ir::Resource;
use crate::ui::{ne_rsrc, pe_rsrc};
use anyhow::{Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ResId {
    Id(u32),
    Name(String),
}

impl ResId {
    pub fn label(&self) -> String {
        match self {
            ResId::Id(id) => id.to_string(),
            ResId::Name(s) => s.clone(),
        }
    }
}

/// One resource as it lies in the file.
pub struct Raw<'a> {
    pub kind: ResId,
    pub name: ResId,
    pub data: &'a [u8],
}

const NAMES: &[(u32, &str)] = &[
    (1, "cursor"), (2, "bitmap"), (3, "icon"), (4, "menu"), (5, "dialog"), (6, "string"), (7, "fontdir"), (8, "font"), (9, "accelerator"),
    (10, "rcdata"), (11, "messagetable"), (12, "cursor_group"), (14, "icon_group"), (15, "nametable"), (16, "version"), (17, "dlginclude"),
    (19, "plugplay"), (20, "vxd"), (21, "animated_cursor"), (22, "animated_icon"), (23, "html"), (24, "manifest"),
];
const MOST: usize = 20_000;

fn kind_name(id: &ResId) -> String {
    match id {
        ResId::Id(n) => NAMES.iter().find(|k| k.0 == *n).map_or_else(|| format!("type_{n}"), |k| k.1.to_string()),
        ResId::Name(n) => n.clone(),
    }
}

/// All resources, and whether their texts have 16 bits per character.
fn raw(data: &[u8]) -> (Vec<Raw<'_>>, bool) {
    let ne = ne_rsrc::entries(data);
    if ne.is_empty() { (pe_rsrc::entries(data), true) } else { (ne, false) }
}

/// The texts of a block of 16 with the numbers they are loaded by.
fn strings(r: &Raw, wide: bool) -> Vec<(u32, String)> {
    let ResId::Id(block) = r.name else { return Vec::new() };
    let mut out = Vec::new();
    let mut at = 0;
    for i in 0..16 {
        let text = if wide {
            let Some(n) = u16_at(r.data, at).map(usize::from) else { break };
            let Some(b) = r.data.get(at + 2..at + 2 + 2 * n) else { break };
            at += 2 + 2 * n;
            String::from_utf16_lossy(&b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>())
        } else {
            let Some(&n) = r.data.get(at) else { break };
            let Some(b) = r.data.get(at + 1..at + 1 + n as usize) else { break };
            at += 1 + n as usize;
            ansi(b)
        };
        if !text.is_empty() {
            out.push((block.saturating_sub(1).saturating_mul(16).saturating_add(i), text));
        }
    }
    out
}

/// Width, height and bits per pixel of a picture without a file header.
fn picture(d: &[u8]) -> Option<(u32, u32, u32)> {
    match u32_at(d, 0)? {
        12 => Some((u16_at(d, 4)? as u32, u16_at(d, 6)? as u32, u16_at(d, 8)? as u32 * u16_at(d, 10)? as u32)),
        40.. => Some((u32_at(d, 4)?, (u32_at(d, 8)? as i32).unsigned_abs(), u16_at(d, 12)? as u32 * u16_at(d, 14)? as u32)),
        _ => None,
    }
}

fn version(d: &[u8]) -> Option<String> {
    let at = d.windows(4).position(|w| w == [0xbd, 0x04, 0xef, 0xfe])?;
    let (high, low) = (u32_at(d, at + 8)?, u32_at(d, at + 12)?);
    Some(format!("{}.{}.{}.{}", high >> 16, high & 0xffff, low >> 16, low & 0xffff))
}

struct Member {
    width: u32,
    height: u32,
    bits: u32,
    id: u32,
}

fn group(d: &[u8], cursor: bool) -> Vec<Member> {
    let n = u16_at(d, 4).unwrap_or(0) as usize;
    d.get(6..)
        .unwrap_or(&[])
        .chunks_exact(14)
        .take(n)
        .map(|e| {
            let word = |o: usize| u16::from_le_bytes([e[o], e[o + 1]]) as u32;
            let whole = |b: u8| if b == 0 { 256 } else { b as u32 };
            let (width, height) = if cursor { (word(0), word(2) / 2) } else { (whole(e[0]), whole(e[1])) };
            let colours = (e[2] as u32).checked_ilog2().filter(|_| !cursor).unwrap_or(1);
            Member { width, height, bits: (word(4) * word(6)).max(colours), id: word(12) }
        })
        .collect()
}

fn sizes(members: &[Member]) -> String {
    members.iter().map(|m| format!("{}x{}, {} bit", m.width, m.height, m.bits)).collect::<Vec<_>>().join("; ")
}

/// Menus, dialogs and keys are described with the user interface, and are only counted here by the
/// size of their data.
pub fn list(data: &[u8]) -> Vec<Resource> {
    let (raws, wide) = raw(data);
    let mut out = Vec::new();
    for r in &raws {
        if out.len() >= MOST {
            break;
        }
        let size = r.data.len() as u64;
        let mut push = |name: String, size: u64, value: Option<String>| out.push(Resource { kind: kind_name(&r.kind), name, size, value });
        match r.kind {
            ResId::Id(6) => {
                for (id, text) in strings(r, wide) {
                    push(id.to_string(), text.len() as u64, Some(text));
                }
            }
            // The groups say what these are.
            ResId::Id(1 | 3) if raws.iter().any(|g| matches!(g.kind, ResId::Id(12 | 14))) => {}
            ResId::Id(k @ (12 | 14)) => push(r.name.label(), size, Some(sizes(&group(r.data, k == 12)))),
            ResId::Id(2) => push(r.name.label(), size, picture(r.data).map(|p| format!("{}x{}, {} bit", p.0, p.1, p.2))),
            ResId::Id(16) => push(r.name.label(), size, version(r.data)),
            _ => push(r.name.label(), size, None),
        }
    }
    out
}

fn bitmap_file(d: &[u8]) -> Option<Vec<u8>> {
    let (_, _, bits) = picture(d)?;
    let header = u32_at(d, 0)? as usize;
    let used = if header >= 40 { u32_at(d, 32)? as usize } else { 0 };
    let colours = if bits > 8 {
        used
    } else if used == 0 {
        1 << bits
    } else {
        used.min(256)
    };
    let masks = if header == 40 && u32_at(d, 16) == Some(3) { 12 } else { 0 };
    let start = 14 + header + colours * if header == 12 { 3 } else { 4 } + masks;
    let mut f = b"BM".to_vec();
    f.extend((14 + d.len() as u32).to_le_bytes());
    f.extend([0; 4]);
    f.extend((start as u32).to_le_bytes());
    f.extend(d);
    Some(f)
}

/// An `.ico` or `.cur` file with the pictures of a group.
fn icon_file(d: &[u8], cursor: bool, pictures: &BTreeMap<u32, &[u8]>) -> Option<Vec<u8>> {
    let members: Vec<(Member, &[u8])> = group(d, cursor).into_iter().filter_map(|m| pictures.get(&m.id).map(|p| (m, *p))).collect();
    if members.is_empty() {
        return None;
    }
    let mut f = vec![0, 0, if cursor { 2 } else { 1 }, 0];
    f.extend((members.len() as u16).to_le_bytes());
    let mut at = 6 + 16 * members.len();
    for (m, p) in &members {
        // The data of a pointer starts with its hot spot.
        let skip = if cursor { 4 } else { 0 };
        let colours = if m.bits < 8 { 1u8 << m.bits } else { 0 };
        f.extend([m.width as u8, m.height as u8, colours, 0]);
        match cursor {
            true => f.extend(p.get(..4)?),
            false => f.extend([1, 0, m.bits as u8, 0]),
        }
        f.extend(((p.len() - skip) as u32).to_le_bytes());
        f.extend((at as u32).to_le_bytes());
        at += p.len() - skip;
    }
    for (_, p) in &members {
        f.extend(p.get(if cursor { 4 } else { 0 }..)?);
    }
    Some(f)
}

/// Write everything into a directory. Returns the number of files.
pub fn export(data: &[u8], dir: &Path) -> Result<usize> {
    let (raws, wide) = raw(data);
    std::fs::create_dir_all(dir).with_context(|| format!("cannot create '{}'", dir.display()))?;
    let of = |kind: u32| -> BTreeMap<u32, &[u8]> {
        raws.iter().filter(|r| r.kind == ResId::Id(kind)).filter_map(|r| if let ResId::Id(i) = r.name { Some((i, r.data)) } else { None }).collect()
    };
    let (cursors, icons) = (of(1), of(3));
    let mut texts = String::new();
    let mut used = BTreeSet::new();
    let mut save = |stem: String, extension: &str, bytes: &[u8]| -> Result<()> {
        // Names come from the file and must not lead out of the directory.
        let clean: String = stem.chars().take(80).map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') { c } else { '_' }).collect();
        let name = (1..)
            .map(|i| if i == 1 { format!("{clean}.{extension}") } else { format!("{clean}-{i}.{extension}") })
            .find(|n| !used.contains(&n.to_ascii_lowercase()))
            .unwrap();
        used.insert(name.to_ascii_lowercase());
        let path = dir.join(name);
        std::fs::write(&path, bytes).with_context(|| format!("cannot write '{}'", path.display()))
    };
    let mut files = 0;
    for r in &raws {
        let stem = format!("{}-{}", kind_name(&r.kind), r.name.label());
        let (extension, bytes) = match r.kind {
            ResId::Id(1 | 3) => continue,
            ResId::Id(6) => {
                for (id, t) in strings(r, wide) {
                    texts += &format!("{id}\t{}\n", t.replace('\\', "\\\\").replace('\n', "\\n").replace('\r', "\\r").replace('\t', "\\t"));
                }
                continue;
            }
            ResId::Id(2) => ("bmp", bitmap_file(r.data)),
            ResId::Id(12) => ("cur", icon_file(r.data, true, &cursors)),
            ResId::Id(14) => ("ico", icon_file(r.data, false, &icons)),
            ResId::Id(8) => ("fnt", None),
            ResId::Id(23) => ("html", None),
            ResId::Id(24) => ("xml", None),
            _ => ("bin", None),
        };
        save(stem, extension, bytes.as_deref().unwrap_or(r.data))?;
        files += 1;
    }
    if !texts.is_empty() {
        save("strings".into(), "txt", texts.as_bytes())?;
        files += 1;
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dib(size: u32) -> Vec<u8> {
        let mut d = Vec::new();
        for v in [40u32, size, size * 2] {
            d.extend(v.to_le_bytes());
        }
        d.extend([1, 0, 4, 0]);
        d.resize(40 + 64 + 8, 7);
        d[16..40].fill(0);
        d
    }

    #[test]
    fn pictures_get_the_headers_of_files() {
        let d = dib(16);
        let f = bitmap_file(&d).unwrap();
        assert_eq!((&f[..2], u32_at(&f, 2), u32_at(&f, 10)), (&b"BM"[..], Some(14 + d.len() as u32), Some(14 + 40 + 64)));

        let mut g = vec![0, 0, 1, 0, 1, 0];
        g.extend([16, 16, 16, 0, 1, 0, 4, 0]);
        g.extend((d.len() as u32).to_le_bytes());
        g.extend([5, 0]);
        let pictures = BTreeMap::from([(5, d.as_slice())]);
        let f = icon_file(&g, false, &pictures).unwrap();
        assert_eq!((u32_at(&f, 14), u32_at(&f, 18), &f[22..]), (Some(d.len() as u32), Some(22), d.as_slice()));
        assert_eq!(sizes(&group(&g, false)), "16x16, 4 bit");
        assert!(icon_file(&g, false, &BTreeMap::new()).is_none());
    }

    #[test]
    fn texts_are_numbered_from_their_block() {
        let mut d = vec![0; 3];
        d.extend(b"\x02Hi");
        let r = Raw { kind: ResId::Id(6), name: ResId::Id(2), data: &d };
        assert_eq!(strings(&r, false), [(19, "Hi".to_string())]);
        let w = [0, 0, 1, 0, b'A', 0];
        let r = Raw { kind: ResId::Id(6), name: ResId::Id(1), data: &w };
        assert_eq!(strings(&r, true), [(1, "A".to_string())]);
        assert_eq!(version(&[&[0xbd, 4, 0xef, 0xfe][..], &[0, 0, 1, 0, 10, 0, 3, 0, 103, 0, 0, 0]].concat()).as_deref(), Some("3.10.0.103"));
    }
}
