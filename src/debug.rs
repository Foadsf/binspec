//! Names, signatures and data types from debug information (DWARF inside the file, or a PDB).

use crate::image::{LoadOptions, Program};
use crate::ir::{Declared, Field, TypeDef, Variable};
use anyhow::{Context, Result};
use gimli::{AttributeValue, DwTag, EndianSlice, RunTimeEndian, UnitOffset};
use object::{Object, ObjectSection};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub struct DebugInfo {
    pub functions: BTreeMap<u64, DebugFn>,
    pub types: Vec<TypeDef>,
}

pub struct DebugFn {
    pub declared: Declared,
    /// Return and parameter types in the decompiler's dialect; `None` when one does not fit.
    simple: Option<(String, Vec<String>)>,
}

impl DebugFn {
    pub fn declaration(&self, addr: u64, _bits: u32) -> Option<String> {
        let (ret, params) = self.simple.as_ref()?;
        let mut used = BTreeSet::new();
        let args: Vec<String> = params
            .iter()
            .zip(&self.declared.parameters)
            .enumerate()
            .map(|(i, (t, v))| {
                let ok = !v.name.is_empty()
                    && v.name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    && !v.name.as_bytes()[0].is_ascii_digit()
                    && !RESERVED.contains(&v.name.as_str());
                let name = if ok && used.insert(v.name.clone()) { v.name.clone() } else { format!("param_{}", i + 1) };
                format!("{t} {name}")
            })
            .collect();
        let args = if args.is_empty() { "void".to_string() } else { args.join(",") };
        Some(format!("extern {ret} fn_{addr:x}({args});"))
    }
}

const RESERVED: &[&str] = &[
    "auto", "bool", "break", "case", "char", "code", "const", "continue", "default", "do", "double", "else", "enum", "extern",
    "float", "for", "goto", "if", "inline", "int", "long", "register", "return", "short", "signed", "sizeof", "static",
    "struct", "switch", "typedef", "union", "unsigned", "void", "volatile", "while", "true", "false",
];

type R<'a> = EndianSlice<'a, RunTimeEndian>;
type Unit<'a> = gimli::Unit<R<'a>>;

pub fn read(data: &[u8], p: &mut Program, o: &LoadOptions, pdb: Option<&str>) -> Result<DebugInfo> {
    let mut info = DebugInfo::default();
    if p.language.is_none() || p.format == "raw" {
        return Ok(info);
    }
    let Some(inner) = crate::image::object_bytes(data, o) else { return Ok(info) };
    let Ok(f) = object::File::parse(inner) else { return Ok(info) };
    if let Some(path) = pdb {
        read_pdb(path, &f, p).with_context(|| format!("cannot use '{path}'"))?;
    } else if let Ok(Some(cv)) = f.pdb_info() {
        let path = String::from_utf8_lossy(cv.path()).into_owned();
        let name = path.rsplit(['\\', '/']).next().unwrap_or_default();
        p.notes.push(format!("names are in a separate file, '{name}'; if you have it, pass it with --pdb"));
    }
    if p.kind == "relocatable_object" {
        if f.section_by_name(".debug_info").is_some() {
            p.notes.push("debug information of relocatable objects is not used; link the program first".into());
        }
        return Ok(info);
    }
    if f.section_by_name(".debug_info").is_some() {
        let endian = if p.big { RunTimeEndian::Big } else { RunTimeEndian::Little };
        let sections = gimli::DwarfSections::load(|id| -> Result<Cow<[u8]>, gimli::Error> {
            Ok(f.section_by_name(id.name()).and_then(|s| s.uncompressed_data().ok()).unwrap_or_default())
        })?;
        let dwarf = sections.borrow(|s| EndianSlice::new(s.as_ref(), endian));
        read_dwarf(&dwarf, p, &mut info);
        info.types.sort();
        info.types.dedup();
    }
    Ok(info)
}

struct Names<'a, 'b> {
    dwarf: &'b gimli::Dwarf<R<'a>>,
    unit: &'b Unit<'a>,
}

impl<'a> Names<'a, '_> {
    fn string(&self, e: &gimli::DebuggingInformationEntry<R<'a>>, at: gimli::DwAt) -> Option<String> {
        let v = e.attr_value(at)?;
        let s = self.dwarf.attr_string(self.unit, v).ok()?;
        Some(s.to_string_lossy().into_owned())
    }

    fn reference(e: &gimli::DebuggingInformationEntry<R<'a>>, at: gimli::DwAt) -> Option<UnitOffset> {
        match e.attr_value(at)? {
            AttributeValue::UnitRef(o) => Some(o),
            _ => None,
        }
    }

    /// (readable name, name in the decompiler's dialect)
    fn ty(&self, at: Option<UnitOffset>, depth: u32) -> (String, Option<String>) {
        let Some(o) = at else { return ("void".into(), Some("void".into())) };
        if depth > 12 {
            return ("...".into(), None);
        }
        let Ok(e) = self.unit.entry(o) else { return ("?".into(), None) };
        let name = self.string(&e, gimli::DW_AT_name);
        let size = e.attr_value(gimli::DW_AT_byte_size).and_then(|v| v.udata_value()).unwrap_or(0);
        let inner = || self.ty(Self::reference(&e, gimli::DW_AT_type), depth + 1);
        match e.tag() {
            gimli::DW_TAG_base_type => {
                let simple = match e.attr_value(gimli::DW_AT_encoding) {
                    Some(AttributeValue::Encoding(c)) => match (c, size) {
                        (gimli::DW_ATE_boolean, 1) => Some("bool".into()),
                        (gimli::DW_ATE_float, 4 | 8) => Some(format!("float{size}")),
                        (gimli::DW_ATE_signed_char | gimli::DW_ATE_unsigned_char, 1) => Some("char".into()),
                        (gimli::DW_ATE_signed, 1 | 2 | 4 | 8) => Some(format!("int{size}")),
                        (gimli::DW_ATE_unsigned | gimli::DW_ATE_address, 1 | 2 | 4 | 8) => Some(format!("uint{size}")),
                        _ => None,
                    },
                    _ => None,
                };
                (name.unwrap_or_else(|| "?".into()), simple)
            }
            gimli::DW_TAG_pointer_type | gimli::DW_TAG_reference_type | gimli::DW_TAG_rvalue_reference_type => {
                let (n, s) = inner();
                let sep = if n.ends_with('*') { "" } else { " " };
                let mark = if e.tag() == gimli::DW_TAG_pointer_type { "*" } else { "&" };
                (format!("{n}{sep}{mark}"), Some(format!("{} *", s.unwrap_or_else(|| "void".into()))))
            }
            gimli::DW_TAG_typedef => {
                let (n, s) = inner();
                (name.unwrap_or(n), s)
            }
            gimli::DW_TAG_const_type | gimli::DW_TAG_volatile_type | gimli::DW_TAG_restrict_type | gimli::DW_TAG_atomic_type => {
                let (n, s) = inner();
                let q = if e.tag() == gimli::DW_TAG_const_type { "const " } else { "" };
                (format!("{q}{n}"), s)
            }
            gimli::DW_TAG_enumeration_type => {
                (format!("enum {}", name.unwrap_or_else(|| "(anonymous)".into())), matches!(size, 1 | 2 | 4 | 8).then(|| format!("uint{size}")))
            }
            gimli::DW_TAG_structure_type | gimli::DW_TAG_class_type => {
                (format!("struct {}", name.unwrap_or_else(|| "(anonymous)".into())), None)
            }
            gimli::DW_TAG_union_type => (format!("union {}", name.unwrap_or_else(|| "(anonymous)".into())), None),
            gimli::DW_TAG_array_type => {
                let mut dims = String::new();
                if let Ok(mut t) = self.unit.entries_tree(Some(o)) {
                    if let Ok(root) = t.root() {
                        let mut it = root.children();
                        while let Ok(Some(c)) = it.next() {
                            let c = c.entry();
                            let n = c
                                .attr_value(gimli::DW_AT_count)
                                .and_then(|v| v.udata_value())
                                .or(c.attr_value(gimli::DW_AT_upper_bound).and_then(|v| v.udata_value()).map(|u| u.wrapping_add(1)));
                            dims.push_str(&n.map_or("[]".into(), |n| format!("[{n}]")));
                        }
                    }
                }
                (format!("{}{dims}", inner().0), None)
            }
            gimli::DW_TAG_subroutine_type => ("function".into(), None),
            _ => (name.unwrap_or_else(|| "?".into()), None),
        }
    }
}

fn is_record(t: DwTag) -> bool {
    matches!(t, gimli::DW_TAG_structure_type | gimli::DW_TAG_class_type | gimli::DW_TAG_union_type | gimli::DW_TAG_enumeration_type)
}

fn read_dwarf(dwarf: &gimli::Dwarf<R>, p: &mut Program, info: &mut DebugInfo) {
    let mut found: Vec<(u64, Option<u64>, DebugFn)> = Vec::new();
    let mut units = dwarf.units();
    while let Ok(Some(h)) = units.next() {
        let Ok(unit) = dwarf.unit(h) else { continue };
        let n = Names { dwarf, unit: &unit };
        let mut it = unit.entries();
        // Offsets first: the cursor cannot be used while children are read.
        let mut subs = Vec::new();
        let mut records = Vec::new();
        while let Ok(Some(e)) = it.next_dfs() {
            if e.tag() == gimli::DW_TAG_subprogram && e.attr_value(gimli::DW_AT_low_pc).is_some() {
                subs.push(e.offset());
            } else if is_record(e.tag()) && e.attr_value(gimli::DW_AT_name).is_some() && e.attr_value(gimli::DW_AT_declaration).is_none() {
                records.push(e.offset());
            }
        }
        for o in subs {
            if let Some(f) = function(&n, o) {
                found.push(f);
            }
        }
        for o in records {
            if let Some(t) = record(&n, o) {
                info.types.push(t);
            }
        }
    }
    for (a, size, f) in found {
        let a = if p.arch == "arm" { a & !1 } else { a };
        if a != 0 && p.is_code(a) {
            p.seed(a, Some(f.declared.name.clone()), size, "debug_info");
            info.functions.entry(a).or_insert(f);
        }
    }
}

fn function(n: &Names, o: UnitOffset) -> Option<(u64, Option<u64>, DebugFn)> {
    let mut tree = n.unit.entries_tree(Some(o)).ok()?;
    let root = tree.root().ok()?;
    let e = root.entry();
    let low = n.dwarf.attr_address(n.unit, e.attr_value(gimli::DW_AT_low_pc)?).ok()??;
    let size = match e.attr_value(gimli::DW_AT_high_pc) {
        Some(AttributeValue::Udata(u)) => Some(u),
        Some(v) => v.udata_value().or_else(|| n.dwarf.attr_address(n.unit, v).ok().flatten().map(|h| h.wrapping_sub(low))),
        None => None,
    };
    // Out-of-line copies refer to the declaration that has the name and types.
    let origin = Names::reference(e, gimli::DW_AT_abstract_origin).or(Names::reference(e, gimli::DW_AT_specification));
    let origin = origin.and_then(|o| n.unit.entry(o).ok());
    let mut name = n.string(e, gimli::DW_AT_name);
    let mut ret = Names::reference(e, gimli::DW_AT_type);
    if let Some(s) = &origin {
        name = name.or_else(|| n.string(s, gimli::DW_AT_name));
        ret = ret.or_else(|| Names::reference(s, gimli::DW_AT_type));
    }
    let (returns, rs) = n.ty(ret, 0);
    let mut parameters = Vec::new();
    let mut simple = Some(Vec::new());
    let mut kids = root.children();
    while let Ok(Some(c)) = kids.next() {
        let c = c.entry();
        if c.tag() == gimli::DW_TAG_unspecified_parameters {
            simple = None;
        }
        if c.tag() != gimli::DW_TAG_formal_parameter {
            continue;
        }
        let from = Names::reference(c, gimli::DW_AT_abstract_origin).and_then(|o| n.unit.entry(o).ok());
        let pname = n.string(c, gimli::DW_AT_name).or_else(|| n.string(from.as_ref()?, gimli::DW_AT_name));
        let t = Names::reference(c, gimli::DW_AT_type).or_else(|| Names::reference(from.as_ref()?, gimli::DW_AT_type));
        let (ty, s) = n.ty(t, 0);
        match (s, &mut simple) {
            (Some(s), Some(v)) if t.is_some() => v.push(s),
            _ => simple = None,
        }
        parameters.push(Variable { name: pname.unwrap_or_default(), ty });
    }
    let simple = simple.zip(rs).map(|(p, r)| (r, p));
    Some((low, size, DebugFn { declared: Declared { name: name?, returns, parameters }, simple }))
}

fn record(n: &Names, o: UnitOffset) -> Option<TypeDef> {
    let mut tree = n.unit.entries_tree(Some(o)).ok()?;
    let root = tree.root().ok()?;
    let e = root.entry();
    let mut t = TypeDef {
        name: n.string(e, gimli::DW_AT_name)?,
        kind: match e.tag() {
            gimli::DW_TAG_union_type => "union",
            gimli::DW_TAG_enumeration_type => "enum",
            _ => "struct",
        },
        size: e.attr_value(gimli::DW_AT_byte_size).and_then(|v| v.udata_value()).unwrap_or(0),
        fields: Vec::new(),
        values: Vec::new(),
    };
    let mut kids = root.children();
    while let Ok(Some(c)) = kids.next() {
        let c = c.entry();
        match c.tag() {
            gimli::DW_TAG_member => {
                if c.attr_value(gimli::DW_AT_external).is_some() {
                    continue; // static member
                }
                t.fields.push(Field {
                    name: n.string(c, gimli::DW_AT_name).unwrap_or_else(|| "(anonymous)".into()),
                    ty: n.ty(Names::reference(c, gimli::DW_AT_type), 0).0,
                    offset: c.attr_value(gimli::DW_AT_data_member_location).and_then(|v| v.udata_value()).unwrap_or(0),
                });
            }
            gimli::DW_TAG_enumerator => {
                let v = c.attr_value(gimli::DW_AT_const_value);
                let v = v.and_then(|v| v.sdata_value().or_else(|| v.udata_value().map(|u| u as i64))).unwrap_or(0);
                t.values.push((n.string(c, gimli::DW_AT_name)?, v));
            }
            _ => {}
        }
    }
    Some(t)
}

fn read_pdb(path: &str, f: &object::File, p: &mut Program) -> Result<()> {
    use pdb2::{FallibleIterator, SymbolData};
    let mut pdb = pdb2::PDB::open(std::fs::File::open(path)?)?;
    let info = pdb.pdb_information()?;
    if let Ok(Some(cv)) = f.pdb_info() {
        let mine = info.guid.to_bytes_le();
        if mine != cv.guid() && info.guid.as_bytes() != &cv.guid() {
            anyhow::bail!("this PDB belongs to a different build");
        }
    }
    let base = f.relative_address_base();
    let map = pdb.address_map()?;
    let mut add = |data: SymbolData| {
        let (name, off, size) = match data {
            SymbolData::Public(s) if s.function => (s.name.to_string(), s.offset, None),
            SymbolData::Procedure(s) => (s.name.to_string(), s.offset, Some(s.len as u64)),
            _ => return,
        };
        if let Some(rva) = off.to_rva(&map) {
            p.seed(base + rva.0 as u64, Some(name.into_owned()), size, "debug_info");
        }
    };
    let dbi = pdb.debug_information()?;
    let mut modules = dbi.modules()?;
    while let Some(m) = modules.next()? {
        let Some(mi) = pdb.module_info(&m)? else { continue };
        let mut it = mi.symbols()?;
        while let Some(s) = it.next()? {
            if let Ok(d) = s.parse() {
                add(d);
            }
        }
    }
    let globals = pdb.global_symbols()?;
    let mut it = globals.iter();
    while let Some(s) = it.next()? {
        if let Ok(d) = s.parse() {
            add(d);
        }
    }
    p.stripped = false;
    Ok(())
}
