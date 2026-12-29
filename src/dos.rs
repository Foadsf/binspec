//! The programs of DOS and 16-bit Windows: `MZ`, `NE` (new executable) and `LE` (linear
//! executable, here the virtual device drivers of Windows 3 and 9x).

use crate::blob::entropy;
use crate::image::{Import, LoadOptions, Program, Section, Segment};
use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, BTreeSet};

/// Ghidra's convention: the first segment has selector 0x1000, and selectors are 8 apart.
const FIRST_SELECTOR: u64 = 0x1000;

pub fn u16_at(d: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(o..o.checked_add(2)?)?.try_into().ok()?))
}

pub fn u32_at(d: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(o..o.checked_add(4)?)?.try_into().ok()?))
}

/// Windows-1252, the character set of Western versions of Windows.
pub fn ansi(b: &[u8]) -> String {
    const HIGH: [char; 32] = [
        '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8d}', 'Ž', '\u{8f}', '\u{90}', '‘', '’', '“', '”', '•', '–',
        '—', '˜', '™', 'š', '›', 'œ', '\u{9d}', 'ž', 'Ÿ',
    ];
    b.iter().map(|&c| if (0x80..0xa0).contains(&c) { HIGH[c as usize - 0x80] } else { c as char }).collect()
}

fn pascal_string(d: &[u8], o: usize) -> Option<&[u8]> {
    d.get(o + 1..o + 1 + *d.get(o)? as usize)
}

/// Where the header after the DOS part starts, if it has this signature.
pub fn header(data: &[u8], signature: &[u8; 2]) -> Option<usize> {
    if !data.starts_with(b"MZ") {
        return None;
    }
    let at = u32_at(data, 0x3c)? as usize;
    (at >= 0x40 && data.get(at..at.checked_add(2)?)? == signature).then_some(at)
}

/// `None` if the file is none of these.
pub fn load(data: &[u8], specs: &crate::specs::Specs, o: &LoadOptions) -> Option<Result<Program>> {
    let r = if let Some(at) = header(data, b"NE") {
        ne(data, at)
    } else if let Some(at) = header(data, b"LE") {
        le(data, at)
    } else if data.starts_with(b"MZ") && data.len() >= 0x1c {
        mz(data)
    } else {
        return None;
    };
    Some(r.and_then(|mut p| {
        if let Some(l) = &p.language {
            p.compiler = specs.compiler(l, if p.format == "LE" { "windows" } else { "default" })?.to_string();
        }
        for &e in o.entries {
            p.seed(e, None, None, "user_entry");
            p.entries.push(e);
        }
        if o.scan_prologues {
            crate::image::scan_prologues(&mut p);
        }
        p.entries.sort_unstable();
        p.entries.dedup();
        p.libraries.sort();
        p.libraries.dedup();
        Ok(p)
    }))
}

struct NeSegment {
    data: Vec<u8>,
    /// Relocation records, 8 bytes each.
    fixups: Vec<[u8; 8]>,
    code: bool,
    read_only: bool,
    size: u64,
}

fn ne_segments(data: &[u8], ne: usize) -> Result<Vec<NeSegment>> {
    let cut = "truncated NE header";
    let count = u16_at(data, ne + 0x1c).context(cut)? as usize;
    let table = ne + u16_at(data, ne + 0x22).context(cut)? as usize;
    let shift = u16_at(data, ne + 0x32).context(cut)?;
    // Zero stands for the usual sectors of 512 bytes.
    let shift = if shift == 0 { 9 } else { shift.min(15) };
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let word = |k: usize| u16_at(data, table + 8 * i + 2 * k).context("truncated segment table");
        let (sector, len, flags, alloc) = (word(0)? as usize, word(1)? as usize, word(2)?, word(3)? as u64);
        let len = if sector == 0 {
            0
        } else if len == 0 {
            0x10000
        } else {
            len
        };
        let from = sector << shift;
        let body = data.get(from..data.len().min(from + len)).unwrap_or(&[]);
        let mut fixups = Vec::new();
        if flags & 0x100 != 0 {
            let n = u16_at(data, from + len).unwrap_or(0) as usize;
            let records = data.get(from + len + 2..).unwrap_or(&[]);
            fixups.extend(records.chunks_exact(8).take(n).map(|r| <[u8; 8]>::try_from(r).unwrap()));
        }
        let alloc = if alloc == 0 { 0x10000 } else { alloc };
        out.push(NeSegment { data: body.to_vec(), fixups, code: flags & 1 == 0, read_only: flags & 0x80 != 0, size: alloc.max(len as u64) });
    }
    Ok(out)
}

/// Names and the ordinals they belong to. The first entry is about the module itself.
fn ne_names(data: &[u8], mut at: usize) -> Vec<(String, u16)> {
    let mut out = Vec::new();
    while let Some(n) = pascal_string(data, at).filter(|n| !n.is_empty()) {
        let Some(ordinal) = u16_at(data, at + 1 + n.len()) else { break };
        out.push((ansi(n), ordinal));
        at += 3 + n.len();
    }
    out
}

/// Entry points by ordinal: segment, offset, and whether others may call it.
fn ne_entries(data: &[u8], ne: usize) -> BTreeMap<u16, (u8, u16, bool)> {
    let mut out = BTreeMap::new();
    let (Some(at), Some(len)) = (u16_at(data, ne + 4), u16_at(data, ne + 6)) else { return out };
    let mut at = ne + at as usize;
    let end = at + len as usize;
    let mut ordinal = 1u16;
    while at + 1 < end.min(data.len()) {
        let (count, kind) = (data[at], data[at + 1]);
        at += 2;
        if count == 0 {
            break;
        }
        for _ in 0..count {
            let entry = match kind {
                0 => None,
                0xff => {
                    let Some(e) = data.get(at..at + 6) else { return out };
                    at += 6;
                    Some((e[3], u16::from_le_bytes([e[4], e[5]]), e[0] & 1 != 0))
                }
                segment => {
                    let Some(e) = data.get(at..at + 3) else { return out };
                    at += 3;
                    Some((segment, u16::from_le_bytes([e[1], e[2]]), e[0] & 1 != 0))
                }
            };
            out.extend(entry.map(|e| (ordinal, e)));
            let Some(next) = ordinal.checked_add(1) else { return out };
            ordinal = next;
        }
    }
    out
}

/// The name of a module, as others refer to it.
pub fn module_name(data: &[u8]) -> Option<String> {
    let ne = header(data, b"NE")?;
    ne_names(data, ne + u16_at(data, ne + 0x26)? as usize).into_iter().next().map(|n| n.0)
}

fn selector(segment: usize) -> u64 {
    FIRST_SELECTOR + 8 * segment as u64
}

fn linear(segment: usize) -> u64 {
    selector(segment) << 16
}

fn section(name: String, s: &Segment, kind: &'static str) -> Section {
    Section { name, addr: s.addr, size: s.size, kind, write: s.write, exec: s.exec, entropy: entropy(&s.data), mapped: true }
}

fn ne(data: &[u8], ne: usize) -> Result<Program> {
    let word = |o: usize| u16_at(data, ne + o).context("truncated NE header");
    let flags = word(0x0c)?;
    let segments = ne_segments(data, ne)?;
    if segments.len() > 0xff {
        bail!("an NE file cannot have {} segments", segments.len());
    }
    let resident = ne_names(data, ne + word(0x26)? as usize);
    let others = ne_names(data, u32_at(data, ne + 0x2c).context("truncated NE header")? as usize);
    let entries = ne_entries(data, ne);
    let os = match data.get(ne + 0x36) {
        Some(1) => "os2",
        Some(3) => "dos",
        _ => "windows",
    };
    let mut p = Program {
        format: "NE".into(),
        kind: if flags & 0x8000 != 0 { "shared_library" } else { "executable" },
        os: os.into(),
        arch: "x86-16".into(),
        bits: 16,
        language: Some("x86:LE:16:Protected Mode".into()),
        stripped: true,
        ..Default::default()
    };
    if let Some((module, _)) = resident.first() {
        let about = others.first().map(|d| d.0.trim()).filter(|d| !d.is_empty()).map(|d| format!(", described as \"{d}\"")).unwrap_or_default();
        let version = match (data.get(ne + 0x3f), data.get(ne + 0x3e)) {
            (Some(&major), Some(&minor)) if major != 0 && os == "windows" => format!(", for Windows {major}.{minor:02}"),
            _ => String::new(),
        };
        p.notes.push(format!("16-bit module {module}{about}{version}"));
    }

    let automatic = word(0x0e)? as usize;
    let room = word(0x10)? as u64 + word(0x12)? as u64;
    for (i, s) in segments.iter().enumerate() {
        // Heap and stack share the automatic data segment with the variables.
        let size = if i + 1 == automatic { (s.size + room).min(0x10000) } else { s.size };
        p.segments.push(Segment { addr: linear(i), size, data: s.data.clone(), write: !s.code && !s.read_only, exec: s.code });
    }
    for (i, s) in p.segments.iter().enumerate() {
        let kind = if s.exec {
            "code"
        } else if s.write {
            "data"
        } else {
            "read_only_data"
        };
        p.sections.push(section(format!("seg{}", i + 1), s, kind));
    }
    if (1..=segments.len()).contains(&automatic) {
        p.registers.push(("DS", selector(automatic - 1)));
    }

    let names: BTreeMap<u16, String> = others.iter().skip(1).chain(resident.iter().skip(1)).map(|(n, o)| (*o, n.clone())).collect();
    let place = |segment: u8, offset: u16| -> Option<u64> {
        let i = (segment as usize).checked_sub(1).filter(|i| *i < segments.len())?;
        Some(linear(i) + offset as u64)
    };
    for (ordinal, &(segment, offset, exported)) in &entries {
        let Some(a) = place(segment, offset) else { continue };
        let name = names.get(ordinal).cloned();
        let is_code = p.is_code(a);
        if exported || name.is_some() {
            p.exports.push(crate::image::Export { name: name.clone().unwrap_or_else(|| format!("ordinal_{ordinal}")), addr: a, is_code });
        }
        p.seed(a, name, None, "entry_table");
    }
    if let Some(e) = place(word(0x16)? as u8, word(0x14)?) {
        p.seed(e, None, None, "entry_point");
        if p.is_code(e) {
            p.entries.push(e);
        }
    }

    // What the loader fills in.
    let modules: Vec<String> = (0..word(0x1e)? as usize)
        .map_while(|i| {
            let o = u16_at(data, ne + u16_at(data, ne + 0x28)? as usize + 2 * i)? as usize;
            Some(ansi(pascal_string(data, ne + u16_at(data, ne + 0x2a)? as usize + o)?))
        })
        .collect();
    p.libraries = modules.clone();
    let imported = |r: &[u8; 8]| -> Option<(String, String)> {
        let module = modules.get((u16::from_le_bytes([r[4], r[5]]) as usize).checked_sub(1)?)?;
        let which = u16::from_le_bytes([r[6], r[7]]);
        let name = if r[1] & 3 == 1 {
            crate::win16::name(module, which).map_or_else(|| format!("{module}_{which}"), String::from)
        } else {
            ansi(pascal_string(data, ne + u16_at(data, ne + 0x2a)? as usize + which as usize)?)
        };
        Some((module.clone(), name))
    };
    let wanted: BTreeSet<(String, String)> =
        segments.iter().flat_map(|s| &s.fixups).filter(|r| matches!(r[1] & 3, 1 | 2)).filter_map(imported).collect();
    let stand_ins = linear(segments.len());
    p.imports = wanted
        .into_iter()
        .take(0x1000)
        .enumerate()
        .map(|(i, (library, name))| Import { library: Some(library), name, is_data: false, slots: Vec::new(), addr: stand_ins + 16 * i as u64 })
        .collect();
    let import_at: BTreeMap<(String, String), u64> =
        p.imports.iter().map(|i| ((i.library.clone().unwrap_or_default(), i.name.clone()), i.addr)).collect();

    let (mut lost, mut data_imports) = (0, BTreeSet::new());
    for (i, s) in segments.iter().enumerate() {
        for r in &s.fixups {
            let (source, kind, at) = (r[0] & 0x0f, r[1], u16::from_le_bytes([r[2], r[3]]));
            let mut constant = None;
            let target = match kind & 3 {
                0 if r[4] == 0xff => entries.get(&u16::from_le_bytes([r[6], r[7]])).and_then(|e| place(e.0, e.1)),
                0 => place(r[4], u16::from_le_bytes([r[6], r[7]])),
                // Instructions for the emulator of the arithmetic processor; the file has the real ones.
                3 => continue,
                _ => imported(r).and_then(|k| {
                    constant = crate::win16::constant(&k.0, &k.1);
                    import_at.get(&k).copied()
                }),
            };
            let Some(target) = target else {
                lost += 1;
                continue;
            };
            let (value, n) = match (source, constant) {
                (0, Some(c)) => (c & 0xff, 1),
                (_, Some(c)) => (c, 2),
                (0, None) => (target & 0xff, 1),
                (2, None) => (target >> 16, 2),
                (3, None) => (target, 4),
                (5, None) => (target & 0xffff, 2),
                _ => {
                    lost += 1;
                    continue;
                }
            };
            let base = linear(i);
            if kind & 4 != 0 {
                let a = base + at as u64;
                let old = p.read(a, n).unwrap_or(0);
                p.write(a, old.wrapping_add(value), n);
                continue;
            }
            // The places that need the same value are linked with each other.
            let (mut at, mut seen) = (at, BTreeSet::new());
            while seen.insert(at) {
                let a = base + at as u64;
                let Some(next) = p.read(a, 2) else {
                    lost += 1;
                    break;
                };
                p.write(a, value, n);
                let call = s.code && at > 0 && matches!(s.data.get(at as usize - 1), Some(0x9a | 0xea));
                if source == 3 && !call && target < stand_ins && p.is_code(target) {
                    p.pointers.insert(target);
                    p.seed(target, None, None, "pointer");
                }
                if source != 3 && target >= stand_ins {
                    data_imports.insert(target);
                }
                if next == 0xffff {
                    break;
                }
                at = next as u16;
            }
        }
    }
    for i in &mut p.imports {
        // Only its segment or its offset is used, and nothing says that it is a function.
        i.is_data = crate::win16::constant(i.library.as_deref().unwrap_or(""), &i.name).is_some()
            || data_imports.contains(&i.addr) && crate::win16::is_value(i.library.as_deref().unwrap_or(""), &i.name);
    }
    if lost > 0 {
        p.notes.push(format!("{lost} relocations could not be applied"));
    }
    if p.segments.iter().all(|s| s.data.is_empty()) {
        // Fonts and other files that hold nothing but resources.
        p.language = None;
        p.arch = "none".into();
    }
    Ok(p)
}

/// Segment 0x1000, for the same reason as above. DOS chooses another one.
const LOADED: u64 = 0x1000;

fn mz(data: &[u8]) -> Result<Program> {
    let word = |o: usize| u16_at(data, o).map(u64::from).context("truncated MZ header");
    let (last, pages, relocations, paragraphs) = (word(2)?, word(4)?, word(6)?, word(8)?);
    let end = if last == 0 { pages * 512 } else { (pages * 512).saturating_sub(512 - last.min(512)) } as usize;
    let start = paragraphs as usize * 16;
    let end = end.min(data.len());
    let image = data.get(start..end).context("the MZ header does not fit the file")?;
    let (extra, ss, ip, cs, table) = (word(0x0a)?, word(0x0e)?, word(0x14)?, word(0x16)?, word(0x18)? as usize);
    let size = image.len() as u64 + extra * 16;
    let base = LOADED * 16;
    let mut p = Program {
        format: "MZ".into(),
        kind: "executable",
        os: "dos".into(),
        arch: "x86-16".into(),
        bits: 16,
        language: Some("x86:LE:16:Real Mode".into()),
        stripped: true,
        ..Default::default()
    };
    p.segments.push(Segment { addr: base, size, data: image.to_vec(), write: true, exec: true });
    p.sections.push(section("image".into(), &p.segments[0], "code"));
    let mut lost = 0;
    for i in 0..relocations as usize {
        let (Some(offset), Some(segment)) = (u16_at(data, table + 4 * i), u16_at(data, table + 4 * i + 2)) else {
            lost += 1;
            continue;
        };
        let a = base + segment as u64 * 16 + offset as u64;
        match p.read(a, 2) {
            Some(v) => p.write(a, (v + LOADED) & 0xffff, 2),
            None => lost += 1,
        }
    }
    if lost > 0 {
        p.notes.push(format!("{lost} relocations could not be applied"));
    }
    // Segments are 16 bit numbers that wrap around.
    let entry = ((cs + LOADED) & 0xffff) * 16 + ip;
    p.seed(entry, None, None, "entry_point");
    if p.is_code(entry) {
        p.entries.push(entry);
    }
    p.notes.push(format!(
        "DOS program; described as if loaded at segment {LOADED:#x}, with the stack at {:04x}:{:04x}. Code and data are not told apart",
        (ss + LOADED) & 0xffff,
        word(0x10)?
    ));
    if data.len() > end + 512 {
        p.notes.push(format!("{} bytes follow the program in the file and are not described", data.len() - end));
    }
    Ok(p)
}

fn le(data: &[u8], le: usize) -> Result<Program> {
    let cut = "truncated LE header";
    let long = |o: usize| u32_at(data, le + o).map(|v| v as usize).context(cut);
    let (flags, page, last, pages) = (long(0x10)?, long(0x28)?, long(0x2c)?, long(0x14)?);
    if !(1..=0x10000).contains(&page) || pages > data.len() {
        bail!("damaged LE header");
    }
    let objects = long(0x44)?;
    let table = le + long(0x40)?;
    let driver = u16_at(data, le + 0x0a) == Some(4);
    let mut p = Program {
        format: "LE".into(),
        kind: if driver || flags & 0x8000 != 0 { "shared_library" } else { "executable" },
        os: if driver { "windows" } else { "dos" }.into(),
        arch: "x86".into(),
        bits: 32,
        language: Some("x86:LE:32:default".into()),
        stripped: true,
        ..Default::default()
    };
    let entry_of = |i: usize| -> Result<[u32; 5]> {
        let mut v = [0; 5];
        for (k, v) in v.iter_mut().enumerate() {
            *v = u32_at(data, table + 24 * i + 4 * k).context("truncated object table")?;
        }
        Ok(v)
    };
    // Where every page of the file ends up.
    let mut at_page: BTreeMap<usize, u64> = BTreeMap::new();
    let mut bases = Vec::new();
    let mut next = 0x1_0000u64;
    for i in 0..objects.min(256) {
        let [size, preferred, oflags, first, count] = entry_of(i)?;
        let end = preferred as u64 + size as u64;
        let free = preferred >= 0x1_0000 && p.segments.iter().all(|s: &Segment| end <= s.addr || s.addr + s.size <= preferred as u64);
        let base = if free { preferred as u64 } else { next };
        next = next.max((base + size as u64 + 0x1_ffff) & !0xffff);
        bases.push(base);
        let mut bytes = Vec::new();
        for k in 0..count as usize {
            let map = le + long(0x48)? + 4 * (first as usize + k).saturating_sub(1);
            let Some(m) = data.get(map..map + 4) else { break };
            let number = (m[0] as usize) << 16 | (m[1] as usize) << 8 | m[2] as usize;
            at_page.insert(first as usize + k, base + bytes.len() as u64);
            let have = if number == pages { last } else { page };
            let from = long(0x80)? + number.saturating_sub(1) * page;
            let held = if number == 0 || m[3] == 3 { &[][..] } else { data.get(from..data.len().min(from + have)).unwrap_or(&[]) };
            bytes.extend_from_slice(held);
            bytes.resize((k + 1) * page, 0);
            if bytes.len() > data.len() + 0x10_0000 {
                bail!("the object table claims more pages than there are");
            }
        }
        bytes.truncate(size as usize);
        p.segments.push(Segment { addr: base, size: size as u64, data: bytes, write: oflags & 2 != 0, exec: oflags & 4 != 0 });
    }
    for (i, s) in p.segments.iter().enumerate() {
        let wide = entry_of(i)?[2] & 0x2000 != 0;
        let name = format!("obj{}{}", i + 1, if wide { "" } else { "_16bit" });
        p.sections.push(section(name, s, if s.exec { "code" } else { "data" }));
    }
    let names = {
        let mut n = ne_names(data, le + long(0x58)?);
        n.extend(ne_names(data, long(0x88)?).into_iter().skip(1));
        n
    };
    if let Some(n) = names.first() {
        p.notes.push(if driver { format!("virtual device driver {}", n.0) } else { format!("module {}", n.0) });
    }

    let mut entries: BTreeMap<u16, u64> = BTreeMap::new();
    let mut at = le + long(0x5c)?;
    let mut ordinal = 1u16;
    while let Some(&count) = data.get(at).filter(|c| **c != 0) {
        let Some(&kind) = data.get(at + 1) else { break };
        let object = u16_at(data, at + 2).unwrap_or(0) as usize;
        let width = match kind & 0x7f {
            0 => 0,
            1 => 3,
            2 | 4 => 5,
            3 => 5,
            _ => break,
        };
        at += if width == 0 { 2 } else { 4 };
        for _ in 0..count {
            let offset = match width {
                3 => u16_at(data, at + 1).map(u64::from),
                5 => u32_at(data, at + 1).map(u64::from),
                _ => None,
            };
            if let (Some(o), Some(b)) = (offset, object.checked_sub(1).and_then(|i| bases.get(i))) {
                entries.insert(ordinal, b + o);
            }
            at += width;
            ordinal = ordinal.saturating_add(1);
        }
    }
    let mut lost = le_fixups(data, le, &mut p, &bases, &at_page, &entries)?;

    let block = if driver { entries.get(&1).copied() } else { None };
    for (n, o) in names.iter().skip(1) {
        let Some(&a) = entries.get(o) else { continue };
        // Drivers keep the table that describes them among their code.
        let is_code = p.is_code(a) && Some(a) != block && !n.ends_with("_DDB");
        p.exports.push(crate::image::Export { name: n.clone(), addr: a, is_code });
        if is_code {
            p.seed(a, Some(n.clone()), None, "entry_table");
        }
    }
    if let Some(b) = long(0x18)?.checked_sub(1).and_then(|i| bases.get(i)) {
        let e = b + long(0x1c)? as u64;
        if !driver {
            p.seed(e, None, None, "entry_point");
            p.entries.push(e);
        }
    }
    if driver {
        if let Some(block) = block {
            device(&mut p, block);
        }
        services(&mut p);
    }
    lost += (objects > 256) as usize;
    if lost > 0 {
        p.notes.push(format!("{lost} relocations could not be applied"));
    }
    Ok(p)
}

fn le_fixups(data: &[u8], le: usize, p: &mut Program, bases: &[u64], at_page: &BTreeMap<usize, u64>, entries: &BTreeMap<u16, u64>) -> Result<usize> {
    let long = |o: usize| u32_at(data, le + o).map(|v| v as usize).context("truncated LE header");
    let (index, records) = (le + long(0x68)?, le + long(0x6c)?);
    let mut lost = 0;
    for (&number, &base) in at_page {
        let (Some(from), Some(to)) = (u32_at(data, index + 4 * (number - 1)), u32_at(data, index + 4 * number)) else { continue };
        let Some(r) = data.get(records + from as usize..records + (to as usize).max(from as usize)) else { continue };
        let mut o = 0;
        // Ends with the records of this page, or where they cannot be read.
        let mut one = || -> Option<bool> {
            let (source, flags) = (*r.get(o)?, *r.get(o + 1)?);
            o += 2;
            let mut places = Vec::new();
            let list = if source & 0x20 != 0 {
                o += 1;
                Some(r[o - 1] as usize)
            } else {
                places.push(u16_at(r, o)? as i16);
                o += 2;
                None
            };
            let mut number = |wide: bool| -> Option<u64> {
                let v = if wide { u16_at(r, o)? as u64 } else { *r.get(o)? as u64 };
                o += if wide { 2 } else { 1 };
                Some(v)
            };
            let first = number(flags & 0x40 != 0)?;
            let target = match flags & 3 {
                0 => {
                    let b = (first as usize).checked_sub(1).and_then(|i| bases.get(i)).copied();
                    let offset = if source & 0x0f == 2 {
                        0
                    } else if flags & 0x10 != 0 {
                        o += 4;
                        u32_at(r, o - 4)? as u64
                    } else {
                        number(true)?
                    };
                    b.map(|b| b + offset)
                }
                3 => entries.get(&(first as u16)).copied(),
                _ => {
                    o += if flags & 0x10 != 0 { 4 } else if flags & 0x80 != 0 { 1 } else { 2 };
                    None
                }
            };
            if flags & 4 != 0 {
                o += if flags & 0x20 != 0 { 4 } else { 2 };
            }
            for _ in 0..list.unwrap_or(0) {
                places.push(u16_at(r, o)? as i16);
                o += 2;
            }
            let Some(target) = target else { return Some(false) };
            let mut good = true;
            for at in places {
                let a = base.wrapping_add(at as i64 as u64);
                match source & 0x0f {
                    7 => {
                        p.write(a, target, 4);
                        if p.is_code(target) {
                            p.pointers.insert(target);
                        }
                    }
                    8 => p.write(a, target.wrapping_sub(a + 4) & 0xffff_ffff, 4),
                    5 => p.write(a, target & 0xffff, 2),
                    0 => p.write(a, target & 0xff, 1),
                    _ => good = false,
                }
            }
            Some(good)
        };
        while let Some(good) = one() {
            lost += !good as usize;
        }
    }
    Ok(lost)
}

/// The table that tells the virtual machine manager what a driver offers.
fn device(p: &mut Program, block: u64) {
    let name: String = p.bytes(block + 12, 8).map(|n| ansi(n).trim().to_string()).unwrap_or_default();
    if name.is_empty() || !name.bytes().all(|c| c.is_ascii_graphic()) {
        return;
    }
    p.objects.insert(block, (format!("{name}_DDB"), 0x38));
    let id = p.read(block + 6, 2).unwrap_or(0);
    p.notes.push(format!("device {name} has identifier {id:#06x}"));
    for (at, what) in [(0x18, "Control"), (0x1c, "V86_API"), (0x20, "PM_API")] {
        if let Some(a) = p.read(block + at, 4).filter(|&a| p.is_code(a)) {
            p.seed(a, Some(format!("{name}_{what}")), None, "device_block");
            if at == 0x18 {
                p.entries.push(a);
            }
        }
    }
    let (Some(table), Some(n)) = (p.read(block + 0x30, 4), p.read(block + 0x34, 4)) else { return };
    for i in 0..n.min(0x400) {
        if let Some(a) = p.read(table + 4 * i, 4).filter(|&a| p.is_code(a)) {
            p.seed(a, Some(format!("{name}_Service_{i:02x}")), None, "device_block");
        }
    }
}

/// Drivers call each other with `int 20h` and four bytes of data, which the manager replaces by a
/// call the first time. Do the same, so that the data is not read as code.
fn services(p: &mut Program) {
    const DEVICES: &[(u16, &str)] = &[
        (0x01, "VMM"), (0x02, "DEBUG"), (0x03, "VPICD"), (0x04, "VDMAD"), (0x05, "VTD"), (0x06, "V86MMGR"), (0x07, "PAGESWAP"), (0x08, "PARITY"),
        (0x09, "REBOOT"), (0x0a, "VDD"), (0x0b, "VSD"), (0x0c, "VMD"), (0x0d, "VKD"), (0x0e, "VCD"), (0x0f, "VPD"), (0x10, "BLOCKDEV"),
        (0x11, "VMCPD"), (0x12, "EBIOS"), (0x13, "BIOSXLAT"), (0x14, "VNETBIOS"), (0x15, "DOSMGR"), (0x16, "WINLOAD"), (0x17, "SHELL"),
        (0x18, "VMPOLL"), (0x19, "VPROD"), (0x1a, "DOSNET"), (0x1b, "VFD"), (0x1c, "VDD2"), (0x1d, "WINDEBUG"), (0x1e, "TSRLOAD"),
        (0x1f, "BIOSHOOK"), (0x20, "INT13"), (0x21, "PAGEFILE"), (0x22, "SCSI"),
    ];
    let mut found: Vec<(u64, u16, u16)> = Vec::new();
    for s in p.segments.iter().filter(|s| s.exec) {
        let mut i = 0;
        while let Some(w) = s.data.get(i..i + 6) {
            let (service, device) = (u16::from_le_bytes([w[2], w[3]]), u16::from_le_bytes([w[4], w[5]]));
            let known = device != 0 && (device <= 0x22 || device & 0x7fff >= 0x100 && device < 0x4000);
            if w[0] == 0xcd && w[1] == 0x20 && known && service & 0x7fff < 0x400 {
                found.push((s.addr + i as u64, device, service));
                i += 6;
            } else {
                i += 1;
            }
        }
    }
    let wanted: BTreeSet<(u16, u16)> = found.iter().map(|f| (f.1, f.2 & 0x7fff)).collect();
    let top = p.segments.iter().map(|s| s.addr + s.size).max().unwrap_or(0);
    let base = (top | 0xffff) + 0x1_0001;
    let mut at = BTreeMap::new();
    for (i, &(device, service)) in wanted.iter().enumerate() {
        let library = DEVICES.iter().find(|d| d.0 == device).map_or_else(|| format!("VxD_{device:04x}"), |d| d.1.to_string());
        let addr = base + 16 * i as u64;
        at.insert((device, service), addr);
        p.libraries.push(library.clone());
        p.imports.push(Import { name: format!("{library}_Service_{service:02x}"), library: Some(library), is_data: false, slots: Vec::new(), addr });
    }
    for (a, device, service) in found {
        // The highest bit asks for a jump instead of a call.
        let target = at[&(device, service & 0x7fff)];
        p.write(a, if service & 0x8000 != 0 { 0xe9 } else { 0xe8 }, 1);
        p.write(a + 1, target.wrapping_sub(a + 5) & 0xffff_ffff, 4);
        p.write(a + 5, 0x90, 1);
    }
}
