//! The virtual tables of C++ classes, as gcc and clang lay them out (Itanium C++ ABI, section 2.5) and as
//! Visual C++ does.
//!
//! A `_ZTV` symbol holds one table for the class and one for every base that lies elsewhere in its objects.
//! Each of these parts consists of offsets for virtual bases, the offset to the start of the object, the type
//! information (0 without RTTI) and the functions, which begin at the address that objects point to.

use crate::analyze::demangle_name;
use crate::image::Program;
use std::collections::{BTreeMap, BTreeSet};

pub struct Table {
    pub class: String,
    pub address: u64,
    pub bases: Vec<String>,
    /// Visual C++ has a symbol for every part, which then is the only one here.
    pub msvc: bool,
    pub parts: Vec<Part>,
}

pub struct Part {
    /// Of the first slot.
    pub address: u64,
    pub offset_to_top: i64,
    /// The base class that this part stands for, where the file proves it.
    pub base: Option<String>,
    /// The functions by position. A position without a function is left out.
    pub slots: Vec<(usize, Slot)>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Slot {
    /// Without the bit that tells Thumb code.
    Code(u64),
    Import(String),
}

#[derive(Clone, PartialEq, Eq)]
enum Type {
    At(u64),
    Import(String),
}

/// What one word of a table can be.
enum Word {
    /// With the value as it is in the file.
    Function(u64, Slot),
    Type(Type),
    Zero,
    Number(i64),
}

/// A part before its base is known. `start`: the word where its slots begin.
struct Found {
    start: usize,
    offset_to_top: i64,
    of: Option<Type>,
    slots: Vec<(usize, u64, Slot)>,
}

/// A direct base class from type information.
struct Base {
    type_at: u64,
    name: String,
    /// Where in the object, or for a virtual base, where in the table that is told.
    offset: i64,
    is_virtual: bool,
}

const MAX_WORDS: u64 = 2048;
const MAX_OFFSET: i64 = 1 << 24;

/// The part of a symbol behind `_ZTV` and the like. On macOS there is one more underscore.
fn special<'a>(name: &'a str, kind: &str) -> Option<&'a str> {
    name.strip_prefix(kind).or_else(|| name.strip_prefix('_')?.strip_prefix(kind))
}

fn type_name(symbol: &str) -> String {
    demangle_name(symbol).map_or_else(|| symbol.to_string(), |d| d.strip_prefix("typeinfo for ").unwrap_or(&d).to_string())
}

struct Reader<'a> {
    p: &'a Program,
    /// Bytes of a pointer.
    ptr: u64,
    /// The names of classes by the address of their type information.
    types: BTreeMap<u64, String>,
    import_slots: BTreeMap<u64, (&'a str, bool)>,
    import_addrs: BTreeMap<u64, (&'a str, bool)>,
}

impl<'a> Reader<'a> {
    fn new(p: &'a Program) -> Self {
        let own = p.objects.iter().map(|(&a, (n, _))| (a, n));
        let imported = p.imports.iter().filter(|i| i.addr != 0).map(|i| (i.addr, &i.name));
        Reader {
            p,
            ptr: u64::from(p.bits / 8).max(4),
            types: imported.chain(own).filter(|(_, n)| special(n, "_ZTI").is_some()).map(|(a, n)| (a, type_name(n))).collect(),
            import_slots: p.imports.iter().flat_map(|i| i.slots.iter().map(|&s| (s, (i.name.as_str(), i.is_data)))).collect(),
            import_addrs: p.imports.iter().filter(|i| i.addr != 0).map(|i| (i.addr, (i.name.as_str(), i.is_data))).collect(),
        }
    }

    fn pointer(&self, a: u64) -> Option<u64> {
        self.p.read(a, self.ptr as usize)
    }

    fn number(&self, a: u64) -> Option<i64> {
        self.pointer(a).map(|v| if self.ptr == 4 { i64::from(v as u32 as i32) } else { v as i64 })
    }

    fn relocated(&self, a: u64) -> bool {
        let r = &self.p.reloc_slots;
        let i = r.partition_point(|r| r.0 <= a);
        i > 0 && a - r[i - 1].0 < r[i - 1].1
    }

    /// How many words belong to the object at `a`. Its size is a claim of the file.
    fn word_count(&self, a: u64, size: u64) -> u64 {
        let Some(segment) = self.p.segment_at(a) else { return 0 };
        let mut end = segment.addr.saturating_add(segment.data.len() as u64);
        for s in self.p.sections.iter().filter(|s| s.mapped && a >= s.addr && a - s.addr < s.size) {
            end = end.min(s.addr.saturating_add(s.size));
        }
        if let Some((&next, _)) = self.p.objects.range(a.saturating_add(1)..).next() {
            end = end.min(next);
        }
        if size > 0 {
            end = end.min(a.saturating_add(size));
        }
        (end.saturating_sub(a) / self.ptr).min(MAX_WORDS)
    }

    /// Type information has a pointer to the name of the class as its second word.
    fn looks_like_type(&self, a: u64) -> bool {
        let name = self.pointer(a.saturating_add(self.ptr));
        a >= 0x1000 && self.p.can_hold_text(a) && name.is_some_and(|n| self.p.can_hold_text(n) && self.p.string_at(n, 2).is_some())
    }

    /// The words of a table up to the first that cannot belong to one.
    fn words(&self, at: u64, size: u64) -> Vec<Word> {
        let places = || (0..self.word_count(at, size)).map(|i| at + i * self.ptr);
        // Where the loader fills in all addresses, a word that it leaves alone is a number.
        let loader = self.p.format == "ELF"
            && (self.p.pic || self.p.kind == "relocatable_object")
            && places().any(|a| self.relocated(a) || self.import_slots.contains_key(&a));
        places().map_while(|a| self.word(a, loader)).collect()
    }

    fn word(&self, a: u64, loader: bool) -> Option<Word> {
        let value = self.pointer(a)?;
        let relocated = self.relocated(a);
        let by_address = || self.import_addrs.get(&value).filter(|_| relocated);
        if let Some(&(name, is_data)) = self.import_slots.get(&a).or_else(by_address) {
            return if special(name, "_ZTI").is_some() {
                Some(Word::Type(Type::Import(name.to_string())))
            } else {
                (!is_data).then(|| Word::Function(value, Slot::Import(name.to_string())))
            };
        }
        if value == 0 {
            return (!relocated).then_some(Word::Zero);
        }
        if relocated || !loader {
            let code = if self.p.arch == "arm" { value & !1 } else { value };
            if self.p.is_code(code) {
                return Some(Word::Function(value, Slot::Code(code)));
            }
            if self.types.contains_key(&value) || relocated && self.p.segment_at(value).is_some() || !relocated && self.looks_like_type(value) {
                return Some(Word::Type(Type::At(value)));
            }
        }
        let number = self.number(a).filter(|n| !relocated && n.unsigned_abs() <= MAX_OFFSET as u64)?;
        Some(Word::Number(number))
    }

    /// The parts of a table. `starts`: words known to be the first slot of a part, from a `_ZTT` symbol.
    fn parts(words: &[Word], starts: &BTreeSet<usize>) -> Vec<Found> {
        let offset_before = |start: usize| match words.get(start.checked_sub(2)?)? {
            Word::Zero => Some(0),
            Word::Number(n) => Some(*n),
            _ => None,
        };
        let with_types = words.iter().any(|w| matches!(w, Word::Type(_)));
        let (heads, end) = if with_types { Self::heads_by_type(words, offset_before) } else { Self::heads_by_numbers(words, starts) };
        let mut parts = Vec::new();
        for (i, &start) in heads.iter().enumerate() {
            let Some(offset_to_top) = offset_before(start) else { continue };
            // The first part is at the start of the object, and no base lies in front of it.
            if offset_to_top > 0 {
                continue;
            }
            let of = match &words[start - 1] {
                Word::Type(t) => Some(t.clone()),
                _ => None,
            };
            let until = heads.get(i + 1).map_or(end, |next| next - 2);
            let mut slots = Vec::new();
            for (at, w) in words.iter().enumerate().take(until).skip(start) {
                match w {
                    Word::Function(value, slot) => slots.push((at - start, *value, slot.clone())),
                    Word::Zero => {}
                    // The offsets that belong to the next part.
                    _ => break,
                }
            }
            parts.push(Found { start, offset_to_top, of, slots });
        }
        parts
    }

    /// Every part names the type of the class, behind its offset to the top. Also gives the end of the table.
    fn heads_by_type(words: &[Word], offset_before: impl Fn(usize) -> Option<i64>) -> (Vec<usize>, usize) {
        let (mut heads, mut class) = (Vec::new(), None);
        for (i, w) in words.iter().enumerate() {
            let Word::Type(t) = w else { continue };
            let fits = match (offset_before(i + 1), class) {
                (Some(0), None) => true,
                (Some(n), Some(c)) => n < 0 && c == t,
                _ => false,
            };
            if !fits {
                return (heads, i.saturating_sub(1));
            }
            class = Some(t);
            heads.push(i + 1);
        }
        (heads, words.len())
    }

    /// Without types, a part begins behind a negative offset and a 0. Also gives the end of the table.
    fn heads_by_numbers(words: &[Word], starts: &BTreeSet<usize>) -> (Vec<usize>, usize) {
        let functions: Vec<usize> = words.iter().enumerate().filter(|(_, w)| matches!(w, Word::Function(..))).map(|(i, _)| i).collect();
        let Some(&first) = functions.first() else { return (Vec::new(), 0) };
        let mut heads = starts.clone();
        // The last number between two places, if it is the offset to the top of a part.
        let last_number = |from: usize, to: usize| (from..to).rev().find_map(|i| if let Word::Number(n) = words[i] { Some((i, n)) } else { None });
        let head_behind = |(i, n): (usize, i64), to: usize| (n < 0 && i + 2 <= to && matches!(words[i + 1], Word::Zero)).then_some(i + 2);

        let known = starts.range(..=first).next_back().copied();
        match last_number(known.unwrap_or(0), first) {
            Some(n) if n.1 < 0 => match head_behind(n, first) {
                Some(head) => _ = heads.insert(head),
                None => return (Vec::new(), 0),
            },
            // More than two zeros can be offsets of virtual bases, or empty slots: of pure methods in static
            // programs and of destructors in abstract classes. Rather no slots than wrong numbers.
            n if known.is_none() => {
                let from = n.map_or(0, |(i, _)| i + 1);
                if first < from + 2 {
                    return (Vec::new(), 0);
                }
                if first == from + 2 {
                    heads.insert(first);
                }
            }
            _ => {}
        }
        for pair in functions.windows(2) {
            let Some(n) = last_number(pair[0] + 1, pair[1]) else { continue };
            match head_behind(n, pair[1]) {
                Some(head) => _ = heads.insert(head),
                None => {
                    heads.retain(|&h| h <= pair[0]);
                    return (heads.into_iter().collect(), pair[0] + 1);
                }
            }
        }
        (heads.into_iter().collect(), words.len())
    }

    /// Where the parts of the table at `at` begin, as `_ZTT` lists them for the constructors.
    fn starts(&self, words: &[Word], at: u64, list: Option<&(u64, u64)>) -> BTreeSet<usize> {
        let Some(&(list, size)) = list else { return BTreeSet::new() };
        let values = (0..self.word_count(list, size)).filter_map(|i| self.pointer(list + i * self.ptr));
        values
            .filter_map(|v| v.checked_sub(at))
            .filter(|off| off % self.ptr == 0 && *off >= 2 * self.ptr && *off <= words.len() as u64 * self.ptr)
            .map(|off| (off / self.ptr) as usize)
            .filter(|&i| matches!(words[i - 1], Word::Zero) && matches!(words[i - 2], Word::Zero | Word::Number(_)))
            .collect()
    }

    /// The direct bases in `__si_class_type_info` or `__vmi_class_type_info`. None, if one is unknown.
    fn bases(&self, type_at: u64) -> Vec<Base> {
        let base = |at: u64, offset: i64, is_virtual: bool| {
            let type_at = self.pointer(at).filter(|&t| t != 0 && t != type_at)?;
            Some(Base { type_at, name: self.types.get(&type_at)?.clone(), offset, is_virtual })
        };
        // Both begin with a table and the name. The first goes on with the only base, at offset 0.
        let rest = type_at.saturating_add(2 * self.ptr);
        if let Some(b) = base(rest, 0, false) {
            return vec![b];
        }
        // The second has flags, a count, and for each base its type with the offset and flags in one word.
        let Some(count) = self.p.read(rest.saturating_add(4), 4).filter(|c| (1..=32).contains(c)) else { return Vec::new() };
        let entries = (0..count).map(|i| {
            let at = rest.saturating_add(8 + i * 2 * self.ptr);
            let how = self.number(at.saturating_add(self.ptr))?;
            base(at, how >> 8, how & 1 != 0)
        });
        entries.collect::<Option<Vec<_>>>().unwrap_or_default()
    }

    /// Names the base class at each offset in the object, as the type information has it. `starts`: the
    /// address of the first slot by offset to the top. The offsets of virtual bases are in front of it.
    fn bases_by_offset(&self, type_at: u64, starts: &BTreeMap<i64, u64>) -> BTreeMap<i64, String> {
        let mut found: BTreeMap<i64, BTreeSet<String>> = BTreeMap::new();
        let mut seen = BTreeSet::from([(type_at, 0)]);
        let mut queue = std::collections::VecDeque::from([(type_at, 0i64)]);
        while let Some((t, at)) = queue.pop_front() {
            for b in self.bases(t) {
                let offset = if b.is_virtual {
                    starts.get(&-at).and_then(|s| self.number(s.checked_add_signed(b.offset)?))
                } else {
                    Some(b.offset)
                };
                let Some(offset) = offset.and_then(|o| at.checked_add(o)).filter(|o| (0..=MAX_OFFSET).contains(o)) else { continue };
                // A base at the start of another one shares its part.
                if offset != at {
                    found.entry(offset).or_default().insert(b.name);
                }
                if seen.len() < 64 && seen.insert((b.type_at, offset)) {
                    queue.push_back((b.type_at, offset));
                }
            }
        }
        found.into_iter().filter(|(_, names)| names.len() == 1).filter_map(|(o, names)| Some((-o, names.into_iter().next()?))).collect()
    }
}

/// Without type information: a class of this file whose own table is the only one that fits the part. It has
/// as many slots, and the same function in each that the derived class did not override.
fn bases_by_contents(p: &Program, tables: &mut [Table]) {
    let len = |p: &Part| p.slots.last().map_or(0, |s| s.0 + 1);
    // In a part for a base, the functions of the derived class are thunks, which find the whole object first.
    let overridden = |s: &Slot| {
        let name = match s {
            Slot::Import(n) => Some(n.as_str()),
            Slot::Code(a) => p.seeds.get(a).and_then(|s| s.name.as_deref()),
        };
        name.is_some_and(|n| ["_ZTh", "_ZTv", "_ZTc"].iter().any(|k| special(n, k).is_some()) || n.contains("__cxa_"))
    };
    let mut owners: BTreeMap<(usize, usize, &Slot), BTreeSet<usize>> = BTreeMap::new();
    for (i, t) in tables.iter().enumerate().filter(|(_, t)| !t.msvc) {
        for p in t.parts.iter().filter(|p| p.offset_to_top == 0) {
            for (at, slot) in &p.slots {
                owners.entry((len(p), *at, slot)).or_default().insert(i);
            }
        }
    }
    let mut names = Vec::new();
    for (i, t) in tables.iter().enumerate() {
        for (k, p) in t.parts.iter().enumerate().filter(|(_, p)| p.offset_to_top < 0 && p.base.is_none()) {
            let inherited = p.slots.iter().filter(|(_, slot)| !overridden(slot));
            let fits = inherited.map(|(at, slot)| owners.get(&(len(p), *at, slot)).cloned().unwrap_or_default()).reduce(|a, b| &a & &b);
            if let Some((1, Some(&b))) = fits.as_ref().map(|f| (f.len(), f.first())) {
                if b != i {
                    names.push((i, k, tables[b].class.clone()));
                }
            }
        }
    }
    for (i, k, name) in names {
        tables[i].parts[k].base = Some(name);
    }
}

/// Finds all tables that have a symbol, and seeds the functions in them.
pub fn scan(p: &mut Program) -> Vec<Table> {
    let (tables, functions) = read(p);
    for value in functions {
        p.seed(value, None, None, "vtable");
        if p.arch == "arm" {
            p.thumb.entry(value & !1).or_insert(value & 1 != 0);
        }
    }
    tables
}

fn read(p: &Program) -> (Vec<Table>, Vec<u64>) {
    let r = Reader::new(p);
    let (mut tables, mut functions, mut complete) = (Vec::new(), Vec::new(), true);
    let (mut lists, mut partial, mut types) = (BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
    for (&at, (name, size)) in &p.objects {
        if let Some(class) = special(name, "_ZTT") {
            lists.insert(class, (at, *size));
        } else if let Some(class) = special(name, "_ZTI") {
            types.insert(class, at);
        } else if let Some(rest) = special(name, "_ZTC") {
            // The table of a base while an object is under construction. It is no table of a class, but can
            // have functions that no other table has.
            partial.insert(rest, name);
            functions.extend(r.words(at, *size).iter().filter_map(|w| if let Word::Function(v, Slot::Code(_)) = w { Some(*v) } else { None }));
        }
    }
    for (&address, (name, size)) in &p.objects {
        let mangled = special(name, "_ZTV");
        if mangled.is_none() && !name.starts_with("??_7") {
            continue;
        }
        let class = demangle_name(name).map_or_else(
            || name.clone(),
            |d| {
                let plain = d.strip_prefix("vtable for ").or_else(|| d.strip_suffix("::`vftable'")).or_else(|| d.strip_suffix("::'vftable'"));
                let plain = plain.unwrap_or(&d);
                plain.strip_prefix("const ").unwrap_or(plain).to_string()
            },
        );
        let Some(mangled) = mangled else {
            let size = if *size > 0 { *size } else { 64 * r.ptr };
            let values = (0..(size / r.ptr).min(128)).map_while(|i| r.pointer(address.checked_add(i * r.ptr)?));
            let code = |v: u64| if p.arch == "arm" { v & !1 } else { v };
            let values: Vec<u64> = values.take_while(|&v| v != 0 && p.is_code(code(v))).collect();
            if !values.is_empty() {
                let slots = values.iter().map(|&v| Slot::Code(code(v))).enumerate().collect();
                functions.extend(values);
                let parts = vec![Part { address, offset_to_top: 0, base: None, slots }];
                tables.push(Table { class, address, bases: Vec::new(), msvc: true, parts });
            }
            continue;
        };
        let words = r.words(address, *size);
        let found = Reader::parts(&words, &r.starts(&words, address, lists.get(mangled)));
        // Functions in front of the first part that was found belong to one whose start is not known.
        let first = words.iter().position(|w| matches!(w, Word::Function(..)));
        complete &= first.is_none_or(|i| found.first().is_some_and(|f| f.start <= i));
        if found.iter().all(|f| f.slots.is_empty()) {
            continue;
        }
        let place = |f: &Found| address + f.start as u64 * r.ptr;
        let named = found.iter().find_map(|f| match f.of {
            Some(Type::At(a)) if r.types.contains_key(&a) => Some(a),
            _ => None,
        });
        let type_at = named.or_else(|| types.get(mangled).copied());
        let bases = type_at.map(|t| r.bases(t).into_iter().map(|b| b.name).collect()).unwrap_or_default();
        let by_offset = type_at.map(|t| r.bases_by_offset(t, &found.iter().map(|f| (f.offset_to_top, place(f))).collect())).unwrap_or_default();
        // `_ZTC<class><offset>_<base>`. A base that has a base itself can have two of them, which says nothing.
        let under_construction = |offset: i64| {
            let prefix = format!("{mangled}{}_", offset.unsigned_abs());
            let mut all = partial.range(prefix.as_str()..).take_while(|(rest, _)| rest.starts_with(&prefix));
            let (Some((_, symbol)), None) = (all.next(), all.next()) else { return None };
            let text = demangle_name(symbol)?;
            Some(text.strip_prefix("construction vtable for ")?.strip_suffix(&format!("-in-{class}"))?.to_string())
        };
        let mut parts = Vec::new();
        for f in found {
            let base = by_offset.get(&f.offset_to_top).cloned().or_else(|| under_construction(f.offset_to_top));
            let base = base.filter(|_| f.offset_to_top < 0);
            functions.extend(f.slots.iter().filter(|s| matches!(s.2, Slot::Code(_))).map(|s| s.1));
            parts.push(Part { address: place(&f), offset_to_top: f.offset_to_top, base, slots: f.slots.into_iter().map(|(i, _, s)| (i, s)).collect() });
        }
        tables.push(Table { class, address, bases, msvc: false, parts });
    }
    if complete {
        bases_by_contents(p, &mut tables);
    }
    (tables, functions)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image;

    #[test]
    fn itanium_rtti_single_and_multiple_inheritance_recovery() {
        // Synthetic 64-bit program with:
        // code at 0x1000 (method at 0x1000)
        // rodata at 0x2000:
        //   0x2000: _ZTI4Base (24 bytes)
        //   0x2020: _ZTI5Mixin (24 bytes)
        //   0x2040: _ZTI6Single (__si_class_type_info: base at +16 = 0x2000)
        //   0x2080: _ZTI5Multi  (__vmi_class_type_info: count=2 at +20, bases at +24=0x2000, +40=0x2020)
        //   0x2100: _ZTV6Single (rtti at +8 = 0x2040, slot0 at +16 = 0x1000)
        //   0x2140: _ZTV5Multi  (rtti at +8 = 0x2080, slot0 at +16 = 0x1000)
        let mut ro = vec![0u8; 0x200];
        ro[0x40 + 16..0x40 + 24].copy_from_slice(&0x2000u64.to_le_bytes());
        ro[0x80 + 20..0x80 + 24].copy_from_slice(&2u32.to_le_bytes());
        ro[0x80 + 24..0x80 + 32].copy_from_slice(&0x2000u64.to_le_bytes());
        ro[0x80 + 40..0x80 + 48].copy_from_slice(&0x2020u64.to_le_bytes());
        ro[0x100 + 8..0x100 + 16].copy_from_slice(&0x2040u64.to_le_bytes());
        ro[0x100 + 16..0x100 + 24].copy_from_slice(&0x1000u64.to_le_bytes());
        ro[0x140 + 8..0x140 + 16].copy_from_slice(&0x2080u64.to_le_bytes());
        ro[0x140 + 16..0x140 + 24].copy_from_slice(&0x1000u64.to_le_bytes());

        let mut p = Program {
            format: "ELF".into(),
            arch: "x86_64".into(),
            bits: 64,
            segments: vec![
                image::Segment { addr: 0x1000, size: 16, data: vec![0xc3; 16], write: false, exec: true },
                image::Segment { addr: 0x2000, size: ro.len() as u64, data: ro, write: false, exec: false },
            ],
            ..Default::default()
        };
        p.objects.insert(0x2000, ("_ZTI4Base".into(), 24));
        p.objects.insert(0x2020, ("_ZTI5Mixin".into(), 24));
        p.objects.insert(0x2040, ("_ZTI6Single".into(), 24));
        p.objects.insert(0x2080, ("_ZTI5Multi".into(), 56));
        p.objects.insert(0x2100, ("_ZTV6Single".into(), 24));
        p.objects.insert(0x2140, ("_ZTV5Multi".into(), 24));

        let vts = scan(&mut p);
        let single = vts.iter().find(|v| v.class == "Single").expect("Single vtable");
        assert_eq!(single.bases, vec!["Base".to_string()]);
        let multi = vts.iter().find(|v| v.class == "Multi").expect("Multi vtable");
        assert_eq!(multi.bases, vec!["Base".to_string(), "Mixin".to_string()]);
    }

    #[test]
    fn slots_without_a_known_number_are_left_out() {
        let mut ro = vec![0u8; 0x100];
        // Three zeros, then a function: an offset of a virtual base and slot 0, or an empty slot 0 and slot 1?
        ro[0x18..0x20].copy_from_slice(&0x1000u64.to_le_bytes());
        // The part behind it is beyond doubt.
        ro[0x20..0x28].copy_from_slice(&(-8i64).to_le_bytes());
        ro[0x30..0x38].copy_from_slice(&0x1010u64.to_le_bytes());
        let code = image::Segment { addr: 0x1000, size: 0x20, data: vec![0xc3; 0x20], write: false, exec: true };
        let data = image::Segment { addr: 0x2000, size: 0x100, data: ro, write: false, exec: false };
        let mut p = Program { format: "ELF".into(), arch: "x86_64".into(), bits: 64, segments: vec![code, data], ..Default::default() };
        p.objects.insert(0x2000, ("_ZTV1X".into(), 0x38));
        let parts = |p: &mut Program| scan(p).remove(0).parts.into_iter().map(|p| (p.offset_to_top, p.slots)).collect::<Vec<_>>();
        let second = (-8, vec![(0, Slot::Code(0x1010))]);
        assert_eq!(parts(&mut p), vec![second.clone()]);
        // The list for the constructors tells where the slots begin.
        p.segments[1].data[0x40..0x48].copy_from_slice(&0x2018u64.to_le_bytes());
        p.objects.insert(0x2040, ("_ZTT1X".into(), 8));
        assert_eq!(parts(&mut p), vec![(0, vec![(0, Slot::Code(0x1000))]), second]);
    }

    #[test]
    fn vtables_null_slots_big_endian_arm_thumb_msvc_and_negative_controls() {
        // 1. Null (0) method slots preserve slot numbers in both primary and secondary parts without RTTI.
        let mut ro = vec![0u8; 0x200];
        // Random data at 0x2080 (64 bytes)
        for (k, b) in ro[0x80..0xc0].iter_mut().enumerate() {
            *b = (k as u8).wrapping_mul(73).wrapping_add(0x5a);
        }
        let mut put64 = |off: usize, v: u64| ro[off..off + 8].copy_from_slice(&v.to_le_bytes());
        // _ZTV4Gaps at 0x2000 (11 qwords = 88 bytes):
        //   0: 0 (ott=0), 1: 0 (no rtti), 2: 0x1000 (slot 0), 3 and 4: 0 (slots 1 and 2), 5: 0x1010 (slot 3)
        //   6: -16 (ott=-16), 7: 0 (no rtti), 8: 0 (null slot 0), 9: 0x1020 (slot 1), 10: 0x1030 (slot 2)
        put64(0x10, 0x1000);
        put64(0x28, 0x1010);
        put64(0x30, (-16i64) as u64);
        put64(0x48, 0x1020);
        put64(0x50, 0x1030);
        // MSVC vtable ??_7Box@@6B@ at 0x2100 (2 qwords: 0x1000, 0x1010)
        put64(0x100, 0x1000);
        put64(0x108, 0x1010);

        let mut p = Program {
            format: "ELF".into(),
            arch: "x86_64".into(),
            bits: 64,
            pic: true,
            segments: vec![
                image::Segment { addr: 0x1000, size: 0x80, data: vec![0xc3; 0x80], write: false, exec: true },
                image::Segment { addr: 0x2000, size: ro.len() as u64, data: ro, write: false, exec: false },
            ],
            reloc_slots: vec![(0x2010, 8), (0x2028, 8), (0x2048, 16)],
            ..Default::default()
        };
        // False huge size on _ZTV4Gaps (claims 0x100000 bytes, runs into random data at 0x2080).
        p.objects.insert(0x2000, ("_ZTV4Gaps".into(), 0x10_0000));
        // Random data table symbol.
        p.objects.insert(0x2080, ("_ZTV4Rand".into(), 64));
        // Symbol at the end of the segment (only 8 bytes left < 2 pointers) and one past EOF with u64::MAX size.
        p.objects.insert(0x21f8, ("_ZTV3Eof".into(), 64));
        p.objects.insert(0x2200, ("_ZTV4Past".into(), u64::MAX));
        // MSVC vtable must stay flat with parts empty.
        p.objects.insert(0x2100, ("??_7Box@@6B@".into(), 16));

        let vts = scan(&mut p);
        assert!(vts.iter().all(|v| !matches!(v.class.as_str(), "Rand" | "Eof" | "Past")), "unexpected bogus vtables");
        let gaps = vts.iter().find(|v| v.class == "Gaps").expect("Gaps vtable");
        assert_eq!(gaps.parts.len(), 2);
        assert_eq!(gaps.parts[0].offset_to_top, 0);
        assert_eq!(gaps.parts[0].slots, vec![(0, Slot::Code(0x1000)), (3, Slot::Code(0x1010))]);
        assert_eq!(gaps.parts[1].offset_to_top, -16);
        assert_eq!(gaps.parts[1].slots, vec![(1, Slot::Code(0x1020)), (2, Slot::Code(0x1030))]);
        let msvc = vts.iter().find(|v| v.class == "Box").expect("MSVC Box vtable");
        assert!(msvc.msvc);
        assert_eq!(msvc.parts[0].slots, vec![(0, Slot::Code(0x1000)), (1, Slot::Code(0x1010))]);

        // 2. 32-bit big-endian vtable with virtual base + RTTI.
        let mut be = vec![0u8; 0x100];
        let mut put32be = |off: usize, v: u32| be[off..off + 4].copy_from_slice(&v.to_be_bytes());
        // _ZTI1B at 0x2000 (8 bytes), _ZTI1D at 0x2010 (__vmi_class_type_info: count=1, base=0x2000, virtual at -12 => (-12<<8)|3).
        put32be(0x10 + 12, 1);
        put32be(0x10 + 16, 0x2000);
        put32be(0x10 + 20, ((-12i32) << 8 | 3) as u32);
        // _ZTV1D at 0x2040 (9 words = 36 bytes):
        //   0: vbase_offset(+8), 1: ott(0), 2: rtti(0x2010), 3: 0x1000
        //   4: vcall(-8), 5: ott(-8), 6: rtti(0x2010), 7: 0x1010, 8: 0x1020
        put32be(0x40, 8);
        put32be(0x48, 0x2010);
        put32be(0x4c, 0x1000);
        put32be(0x50, (-8i32) as u32);
        put32be(0x54, (-8i32) as u32);
        put32be(0x58, 0x2010);
        put32be(0x5c, 0x1010);
        put32be(0x60, 0x1020);
        let mut p_be = Program {
            format: "ELF".into(),
            arch: "mips".into(),
            bits: 32,
            big: true,
            segments: vec![
                image::Segment { addr: 0x1000, size: 0x40, data: vec![0; 0x40], write: false, exec: true },
                image::Segment { addr: 0x2000, size: be.len() as u64, data: be, write: false, exec: false },
            ],
            ..Default::default()
        };
        p_be.objects.insert(0x2000, ("_ZTI1B".into(), 8));
        p_be.objects.insert(0x2010, ("_ZTI1D".into(), 24));
        p_be.objects.insert(0x2040, ("_ZTV1D".into(), 36));
        let vts_be = scan(&mut p_be);
        let d = vts_be.iter().find(|v| v.class == "D").expect("BE D vtable");
        assert_eq!(d.bases, vec!["B".to_string()]);
        assert_eq!(d.parts.len(), 2);
        assert_eq!(d.parts[0].offset_to_top, 0);
        assert_eq!(d.parts[0].slots, vec![(0, Slot::Code(0x1000))]);
        assert_eq!(d.parts[1].offset_to_top, -8);
        assert_eq!(d.parts[1].base.as_deref(), Some("B"));
        assert_eq!(d.parts[1].slots, vec![(0, Slot::Code(0x1010)), (1, Slot::Code(0x1020))]);

        // 3. 32-bit ARM Thumb bit: bit 0 cleared in slot target and recorded in p.thumb.
        let mut arm_ro = vec![0u8; 0x40];
        arm_ro[8..12].copy_from_slice(&0x1001u32.to_le_bytes()); // Thumb
        arm_ro[12..16].copy_from_slice(&0x1010u32.to_le_bytes()); // ARM
        let mut p_arm = Program {
            format: "ELF".into(),
            arch: "arm".into(),
            bits: 32,
            segments: vec![
                image::Segment { addr: 0x1000, size: 0x40, data: vec![0; 0x40], write: false, exec: true },
                image::Segment { addr: 0x2000, size: arm_ro.len() as u64, data: arm_ro, write: false, exec: false },
            ],
            ..Default::default()
        };
        p_arm.objects.insert(0x2000, ("_ZTV3Arm".into(), 16));
        let vts_arm = scan(&mut p_arm);
        let arm = vts_arm.iter().find(|v| v.class == "Arm").expect("ARM vtable");
        assert_eq!(arm.parts[0].slots, vec![(0, Slot::Code(0x1000)), (1, Slot::Code(0x1010))]);
        assert_eq!(p_arm.thumb.get(&0x1000), Some(&true));
        assert_eq!(p_arm.thumb.get(&0x1010), Some(&false));
    }
}
