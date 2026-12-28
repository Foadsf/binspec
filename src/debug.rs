//! Names, signatures and data types from debug information (DWARF inside the file, or a PDB).

use crate::image::{LoadOptions, Program};
use crate::ir::{Declared, Field, TypeDef, Variable};
use anyhow::{Context, Result};
use gimli::{AttributeValue, DwTag, EndianSlice, RunTimeEndian, UnitOffset};
use object::{Object, ObjectSection};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default, Clone, Serialize, Deserialize)]
pub struct DebugInfo {
    pub functions: BTreeMap<u64, DebugFn>,
    pub types: Vec<TypeDef>,
    pub globals: BTreeMap<u64, DebugGlobal>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct DebugGlobal {
    pub name: String,
    pub ty: String,
    pub size: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct DebugFn {
    pub declared: Declared,
    #[serde(default)]
    pub source: Option<String>,
    /// Return and parameter types in the decompiler's dialect; `None` when one does not fit.
    simple: Option<(String, Vec<String>)>,
    /// Names for the decompiler, where its parameters are not the declared ones in their order.
    #[serde(default)]
    names: Option<Vec<String>>,
}

pub fn is_c_ident(s: &str) -> bool {
    !s.is_empty() && !s.as_bytes()[0].is_ascii_digit() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') && !RESERVED.contains(&s)
}

/// Sanitize a decompiler-dialect type against the set of composite types actually registered in Ghidra.
fn resolve_simple_type(t: &str, defined: &BTreeSet<String>) -> Option<String> {
    let trimmed = t.trim();
    if let Some(rest) = trimmed.strip_prefix("struct ").or_else(|| trimmed.strip_prefix("union ")) {
        let ptrs = rest.matches('*').count();
        let base = rest.trim_end_matches(['*', ' ']);
        if ptrs == 0 {
            // Avoid ABI-dependent by-value struct splitting in prototypes.
            return None;
        }
        if defined.contains(base) {
            // Ghidra's C lexer classifies registered types as TYPE_NAME, so omit the `struct`/`union` tag.
            return Some(format!("{base} {}", "*".repeat(ptrs)));
        }
        return Some(format!("void {}", "*".repeat(ptrs)));
    }
    if let Some(rest) = trimmed.strip_prefix("enum ") {
        let ptrs = rest.matches('*').count();
        let base = rest.trim_end_matches(['*', ' ']);
        if defined.contains(base) {
            return Some(if ptrs > 0 { format!("{base} {}", "*".repeat(ptrs)) } else { base.to_string() });
        }
        return Some(if ptrs > 0 { format!("uint4 {}", "*".repeat(ptrs)) } else { "uint4".to_string() });
    }
    Some(trimmed.to_string())
}

impl DebugFn {
    pub fn declaration(&self, addr: u64, _bits: u32, defined: &BTreeSet<String>) -> Option<String> {
        let (ret, params) = self.simple.as_ref()?;
        let (convention, ret) = match ret.split_once(' ') {
            Some((c, r)) if c.starts_with("__") => (format!("{c} "), r),
            _ => (String::new(), ret.as_str()),
        };
        let ret = resolve_simple_type(ret, defined)?;
        let mut used = BTreeSet::new();
        let mut args = Vec::with_capacity(params.len());
        let declared = self.declared.parameters.iter().map(|v| v.name.as_str());
        let names: Vec<&str> = self.names.as_ref().map_or_else(|| declared.collect(), |n| n.iter().map(String::as_str).collect());
        for (i, (t, v)) in params.iter().zip(names).enumerate() {
            let t = resolve_simple_type(t, defined)?;
            let name = if is_c_ident(v) && used.insert(v.to_string()) { v.to_string() } else { format!("param_{}", i + 1) };
            args.push(format!("{t} {name}"));
        }
        let args = if args.is_empty() { "void".to_string() } else { args.join(",") };
        Some(format!("extern {ret} {convention}fn_{addr:x}({args});"))
    }

    /// `places`: the result and the parameters in the order in which the calling convention
    /// assigns registers and stack to them, in the decompiler's dialect.
    pub fn with_places(declared: Declared, source: Option<String>, places: Option<(String, Vec<(String, String)>)>) -> Self {
        let (simple, names) = match places {
            Some((ret, list)) => {
                let (types, names) = list.into_iter().unzip();
                (Some((ret, types)), Some(names))
            }
            None => (None, None),
        };
        DebugFn { declared, source, simple, names }
    }

    /// Leaves out what is said about parameters in the compiler's own calling convention.
    pub fn keep_named_convention(&mut self) {
        self.simple = self.simple.take().filter(|s| s.0.starts_with("__"));
    }
}

const RESERVED: &[&str] = &[
    "auto", "bool", "break", "case", "char", "code", "const", "continue", "default", "do", "double", "else", "enum", "extern", "float", "for",
    "goto", "if", "inline", "int", "long", "register", "return", "short", "signed", "sizeof", "static", "struct", "switch", "typedef", "union",
    "unsigned", "void", "volatile", "while", "true", "false",
];

type R<'a> = EndianSlice<'a, RunTimeEndian>;
type Unit<'a> = gimli::Unit<R<'a>>;

pub fn read(data: &[u8], p: &mut Program, o: &LoadOptions, pdb: Option<&str>, dsym: Option<&str>, binary_path: Option<&str>) -> Result<DebugInfo> {
    let mut info = DebugInfo::default();
    if p.language.is_none() || p.kind == "raw_code" {
        return Ok(info);
    }
    let Some(inner) = crate::image::object_bytes(data, o) else { return Ok(info) };
    let Ok(f) = object::File::parse(inner) else { return Ok(info) };
    if let Some(d) = &p.delphi {
        info.functions = d.functions.clone();
        info.types = d.types.clone();
    }
    if let Some(path) = pdb {
        read_pdb(path, &f, p, &mut info).with_context(|| format!("cannot use '{path}'"))?;
    } else if let Ok(Some(cv)) = f.pdb_info() {
        let path = String::from_utf8_lossy(cv.path()).into_owned();
        let name = path.rsplit(['\\', '/']).next().unwrap_or_default();
        p.notes.push(format!("names are in a separate file, '{name}'; if you have it, pass it with --pdb"));
    }
    if p.kind == "relocatable_object" {
        if crate::image::section_by_name(&f, ".debug_info").is_some() {
            p.notes.push("debug information of relocatable objects is not used; link the program first".into());
        }
        return Ok(info);
    }
    if crate::image::section_by_name(&f, ".debug_info").is_some() {
        load_dwarf(&f, p, &mut info)?;
    } else if let Some(dsym_path) = resolve_dsym(dsym, binary_path, p.format == "Mach-O") {
        read_dsym(&dsym_path, &f, p, o, &mut info).with_context(|| format!("cannot use '{}'", dsym_path.display()))?;
    }
    info.types.sort();
    info.types.dedup();
    Ok(info)
}

fn load_dwarf(f: &object::File, p: &mut Program, info: &mut DebugInfo) -> Result<()> {
    let endian = if p.big { RunTimeEndian::Big } else { RunTimeEndian::Little };
    let sections = gimli::DwarfSections::load(|id| -> Result<Cow<[u8]>, gimli::Error> {
        Ok(crate::image::section_by_name(f, id.name()).and_then(|s| s.uncompressed_data().ok()).unwrap_or_default())
    })?;
    let dwarf = sections.borrow(|s| EndianSlice::new(s.as_ref(), endian));
    read_dwarf(&dwarf, p, info);
    Ok(())
}

/// Parse DWARF sections supplied directly as a name -> bytes map (used for DWARF-in-Wasm custom sections).
pub fn read_dwarf_sections(secs: &BTreeMap<String, &[u8]>, p: &mut Program, info: &mut DebugInfo) -> Result<()> {
    let endian = if p.big { RunTimeEndian::Big } else { RunTimeEndian::Little };
    let sections = gimli::DwarfSections::load(|id| -> Result<Cow<[u8]>, gimli::Error> {
        Ok(secs.get(id.name()).map(|&b| Cow::Borrowed(b)).unwrap_or_default())
    })?;
    let dwarf = sections.borrow(|s| EndianSlice::new(s.as_ref(), endian));
    read_dwarf(&dwarf, p, info);
    info.types.sort();
    info.types.dedup();
    Ok(())
}

/// Resolve an explicit `--dsym` file/bundle or an adjacent `<binary>.dSYM` bundle on Mach-O.
fn resolve_dsym(explicit: Option<&str>, binary_path: Option<&str>, is_macho: bool) -> Option<std::path::PathBuf> {
    use std::path::Path;
    if let Some(p) = explicit {
        let path = Path::new(p);
        if path.is_dir() {
            let dwarf_dir = path.join("Contents/Resources/DWARF");
            if let Ok(mut entries) = std::fs::read_dir(&dwarf_dir) {
                if let Some(Ok(first)) = entries.next() {
                    return Some(first.path());
                }
            }
        }
        return Some(path.to_path_buf());
    }
    if !is_macho {
        return None;
    }
    let bin = Path::new(binary_path?);
    let name = bin.file_name()?.to_str()?;
    let candidate = bin.with_file_name(format!("{name}.dSYM")).join("Contents/Resources/DWARF").join(name);
    candidate.is_file().then_some(candidate)
}

fn read_dsym(path: &std::path::Path, main_obj: &object::File, p: &mut Program, o: &LoadOptions, info: &mut DebugInfo) -> Result<()> {
    let raw = std::fs::read(path)?;
    let inner = crate::image::object_bytes(&raw, o).unwrap_or(&raw);
    let dsym_obj = object::File::parse(inner)?;
    if let (Ok(Some(want)), Ok(Some(got))) = (main_obj.mach_uuid(), dsym_obj.mach_uuid()) {
        if want != got {
            anyhow::bail!("this dSYM belongs to a different build");
        }
    }
    if crate::image::section_by_name(&dsym_obj, ".debug_info").is_some() {
        load_dwarf(&dsym_obj, p, info)?;
        p.stripped = false;
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct DieRef {
    unit: usize,
    offset: UnitOffset,
}

struct Names<'a, 'b> {
    dwarf: &'b gimli::Dwarf<R<'a>>,
    units: &'b [Unit<'a>],
}

impl<'a> Names<'a, '_> {
    fn unit(&self, u: usize) -> &Unit<'a> {
        &self.units[u]
    }

    fn string(&self, u: usize, e: &gimli::DebuggingInformationEntry<R<'a>>, at: gimli::DwAt) -> Option<String> {
        let v = e.attr_value(at)?;
        let s = self.dwarf.attr_string(self.unit(u), v).ok()?;
        Some(s.to_string_lossy().into_owned())
    }

    fn reference(&self, u: usize, e: &gimli::DebuggingInformationEntry<R<'a>>, at: gimli::DwAt) -> Option<DieRef> {
        match e.attr_value(at)? {
            AttributeValue::UnitRef(offset) => Some(DieRef { unit: u, offset }),
            AttributeValue::DebugInfoRef(dio) => {
                self.units.iter().enumerate().find_map(|(idx, unit)| dio.to_unit_offset(&unit.header).map(|offset| DieRef { unit: idx, offset }))
            }
            _ => None,
        }
    }

    /// (readable name, name in the decompiler's dialect)
    fn ty(&self, at: Option<DieRef>, depth: u32) -> (String, Option<String>) {
        let Some(r) = at else { return ("void".into(), Some("void".into())) };
        if depth > 12 {
            return ("...".into(), None);
        }
        let unit = self.unit(r.unit);
        let Ok(e) = unit.entry(r.offset) else { return ("?".into(), None) };
        let name = self.string(r.unit, &e, gimli::DW_AT_name);
        let size = e.attr_value(gimli::DW_AT_byte_size).and_then(|v| v.udata_value()).unwrap_or(0);
        let inner = || self.ty(self.reference(r.unit, &e, gimli::DW_AT_type), depth + 1);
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
                let tag = name.unwrap_or_else(|| "(anonymous)".into());
                let s = is_c_ident(&tag).then(|| format!("struct {tag}"));
                (format!("struct {tag}"), s)
            }
            gimli::DW_TAG_union_type => {
                let tag = name.unwrap_or_else(|| "(anonymous)".into());
                let s = is_c_ident(&tag).then(|| format!("union {tag}"));
                (format!("union {tag}"), s)
            }
            gimli::DW_TAG_array_type => {
                let mut dims = String::new();
                if let Ok(mut t) = unit.entries_tree(Some(r.offset)) {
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
    let mut all_units = Vec::new();
    let mut headers = dwarf.units();
    while let Ok(Some(h)) = headers.next() {
        if let Ok(unit) = dwarf.unit(h) {
            all_units.push(unit);
        }
    }
    let n = Names { dwarf, units: &all_units };
    let mut found: Vec<(u64, Option<u64>, DebugFn)> = Vec::new();
    for (u, unit) in all_units.iter().enumerate() {
        let mut it = unit.entries();
        // Offsets first: the cursor cannot be used while children are read.
        let mut subs = Vec::new();
        let mut records = Vec::new();
        let mut vars = Vec::new();
        while let Ok(Some(e)) = it.next_dfs() {
            if e.tag() == gimli::DW_TAG_subprogram && e.attr_value(gimli::DW_AT_low_pc).is_some() {
                subs.push(e.offset());
            } else if is_record(e.tag()) && e.attr_value(gimli::DW_AT_name).is_some() && e.attr_value(gimli::DW_AT_declaration).is_none() {
                records.push(e.offset());
            } else if e.tag() == gimli::DW_TAG_variable
                && e.attr_value(gimli::DW_AT_location).is_some()
                && e.attr_value(gimli::DW_AT_declaration).is_none()
            {
                vars.push(e.offset());
            }
        }
        for o in subs {
            if let Some(f) = function(&n, DieRef { unit: u, offset: o }) {
                found.push(f);
            }
        }
        for o in records {
            if let Some(t) = record(&n, DieRef { unit: u, offset: o }) {
                info.types.push(t);
            }
        }
        for o in vars {
            if let Some((addr, g)) = dwarf_global(&n, DieRef { unit: u, offset: o }) {
                if addr != 0 && p.segment_at(addr).is_some() && !p.is_code(addr) {
                    p.objects.entry(addr).or_insert((g.name.clone(), g.size));
                    info.globals.entry(addr).or_insert(g);
                }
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

fn decl_source(n: &Names, unit_idx: usize, e: &gimli::DebuggingInformationEntry<R>) -> Option<String> {
    let unit = n.unit(unit_idx);
    let file_idx = match e.attr_value(gimli::DW_AT_decl_file)? {
        AttributeValue::FileIndex(i) => Some(i),
        other => other.udata_value(),
    }?;
    let line = e.attr_value(gimli::DW_AT_decl_line).and_then(|v| v.udata_value()).unwrap_or(0);
    let lp = unit.line_program.as_ref()?;
    let file = lp.header().file(file_idx)?;
    let raw = n.dwarf.attr_string(unit, file.path_name()).ok()?;
    let text = raw.to_string_lossy();
    let base = text.rsplit(['/', '\\']).next().unwrap_or(text.as_ref());
    if base.is_empty() {
        return None;
    }
    Some(if line > 0 { format!("{base}:{line}") } else { base.to_string() })
}

/// Source file and line of the instructions at the given addresses, as far as the debug
/// information has them.
pub fn source_lines(
    data: &[u8],
    o: &LoadOptions,
    pdb: Option<&str>,
    dsym: Option<&str>,
    binary_path: Option<&str>,
    at: &BTreeSet<u64>,
) -> Result<BTreeMap<u64, String>> {
    let mut found = BTreeMap::new();
    let Some(f) = crate::image::object_bytes(data, o).and_then(|inner| object::File::parse(inner).ok()) else { return Ok(found) };
    // In WebAssembly, line information counts from the start of the code section, not of the file.
    if f.kind() == object::ObjectKind::Relocatable || f.format() == object::BinaryFormat::Wasm {
        return Ok(found);
    }
    if let Some(path) = pdb {
        pdb_lines(path, &f, at, &mut found).with_context(|| format!("cannot use '{path}'"))?;
    }
    if crate::image::section_by_name(&f, ".debug_line").is_some() {
        dwarf_lines(&f, at, &mut found)?;
    } else if let Some(path) = resolve_dsym(dsym, binary_path, f.format() == object::BinaryFormat::MachO) {
        let raw = std::fs::read(&path).with_context(|| format!("cannot read '{}'", path.display()))?;
        if let Ok(d) = object::File::parse(crate::image::object_bytes(&raw, o).unwrap_or(&raw)) {
            dwarf_lines(&d, at, &mut found)?;
        }
    }
    Ok(found)
}

fn dwarf_lines(f: &object::File, at: &BTreeSet<u64>, found: &mut BTreeMap<u64, String>) -> Result<()> {
    let endian = if f.is_little_endian() { RunTimeEndian::Little } else { RunTimeEndian::Big };
    let sections = gimli::DwarfSections::load(|id| -> Result<Cow<[u8]>, gimli::Error> {
        Ok(crate::image::section_by_name(f, id.name()).and_then(|s| s.uncompressed_data().ok()).unwrap_or_default())
    })?;
    let dwarf = sections.borrow(|s| EndianSlice::new(s.as_ref(), endian));
    // Linkers leave the lines of functions they dropped behind, with addresses that start at zero.
    let code_at_zero = f.sections().any(|s| s.kind() == object::SectionKind::Text && s.address() == 0 && s.size() > 0);
    let mut headers = dwarf.units();
    while let Ok(Some(h)) = headers.next() {
        let Ok(unit) = dwarf.unit(h) else { continue };
        let Some(program) = unit.line_program.clone() else { continue };
        let mut rows = program.rows();
        // The row before, which holds up to this one, and whether its sequence starts at zero.
        let mut before: Option<(u64, u64, u64)> = None;
        let mut dropped = false;
        while let Ok(Some((header, row))) = rows.next_row() {
            match before {
                Some((from, file, line)) if line > 0 && !dropped && from < row.address() => {
                    for a in at.range(from..row.address()) {
                        if let Some(name) = line_file(&dwarf, &unit, header, file) {
                            found.entry(*a).or_insert_with(|| format!("{name}:{line}"));
                        }
                    }
                }
                None => dropped = row.address() == 0 && !code_at_zero,
                _ => {}
            }
            before = (!row.end_sequence()).then(|| (row.address(), row.file_index(), row.line().map_or(0, |l| l.get())));
        }
    }
    Ok(())
}

/// The path of a source file as the compiler was given it, with its directory.
fn line_file(dwarf: &gimli::Dwarf<R>, unit: &Unit, header: &gimli::LineProgramHeader<R>, index: u64) -> Option<String> {
    let file = header.file(index)?;
    let text = |v: AttributeValue<R>| dwarf.attr_string(unit, v).ok().map(|s| s.to_string_lossy().into_owned());
    let mut path = text(file.path_name())?;
    let directories = [file.directory(header).and_then(text), unit.comp_dir.as_ref().map(|d| d.to_string_lossy().into_owned())];
    for d in directories.into_iter().flatten() {
        let absolute = path.starts_with(['/', '\\']) || path.as_bytes().get(1) == Some(&b':');
        if !absolute && !d.is_empty() && d != "." && !path.starts_with(&format!("{d}/")) {
            path = format!("{}/{path}", d.trim_end_matches('/'));
        }
    }
    Some(path)
}

fn pdb_lines(path: &str, f: &object::File, at: &BTreeSet<u64>, found: &mut BTreeMap<u64, String>) -> Result<()> {
    use pdb2::FallibleIterator;
    let mut pdb = pdb2::PDB::open(std::fs::File::open(path)?)?;
    let base = f.relative_address_base();
    let map = pdb.address_map()?;
    let names = pdb.string_table()?;
    let dbi = pdb.debug_information()?;
    let mut modules = dbi.modules()?;
    while let Some(m) = modules.next()? {
        let Some(mi) = pdb.module_info(&m)? else { continue };
        let Ok(program) = mi.line_program() else { continue };
        let mut lines = program.lines();
        while let Ok(Some(l)) = lines.next() {
            // These two numbers stand for code that no line of the source corresponds to.
            if matches!(l.line_start, 0xfeefee | 0xf00f00) {
                continue;
            }
            let Some(rva) = l.offset.to_rva(&map) else { continue };
            let from = base + rva.0 as u64;
            for a in at.range(from..from + l.length.unwrap_or(1) as u64) {
                let name = program.get_file_info(l.file_index).and_then(|i| Ok(i.name.to_string_lossy(&names)?.into_owned()));
                if let Ok(name) = name {
                    found.entry(*a).or_insert_with(|| format!("{name}:{}", l.line_start));
                }
            }
        }
    }
    Ok(())
}

fn collect_dwarf_scope<'a>(
    n: &Names<'a, '_>,
    unit_idx: usize,
    node: gimli::EntriesTreeNode<R<'a>>,
    locals: &mut Vec<Variable>,
    seen_locals: &mut BTreeSet<String>,
    inlined: &mut BTreeSet<String>,
    depth: usize,
) {
    if depth > 12 {
        return;
    }
    let mut kids = node.children();
    while let Ok(Some(child)) = kids.next() {
        let ce = child.entry();
        match ce.tag() {
            gimli::DW_TAG_variable => {
                if ce.attr_value(gimli::DW_AT_external).is_some() || ce.attr_value(gimli::DW_AT_declaration).is_some() {
                    continue;
                }
                let origin = n.reference(unit_idx, ce, gimli::DW_AT_abstract_origin);
                let orig_entry = origin.and_then(|or| Some((or.unit, n.unit(or.unit).entry(or.offset).ok()?)));
                let vname = n.string(unit_idx, ce, gimli::DW_AT_name).or_else(|| {
                    let (ou, oe) = orig_entry.as_ref()?;
                    n.string(*ou, oe, gimli::DW_AT_name)
                });
                let Some(vname) = vname.filter(|s| !s.is_empty()) else { continue };
                if seen_locals.insert(vname.clone()) {
                    let tref = n.reference(unit_idx, ce, gimli::DW_AT_type).or_else(|| {
                        let (ou, oe) = orig_entry.as_ref()?;
                        n.reference(*ou, oe, gimli::DW_AT_type)
                    });
                    let (ty, _) = n.ty(tref, 0);
                    locals.push(Variable { name: vname, ty });
                }
            }
            gimli::DW_TAG_inlined_subroutine => {
                let iname = n.string(unit_idx, ce, gimli::DW_AT_name).or_else(|| {
                    let or = n.reference(unit_idx, ce, gimli::DW_AT_abstract_origin)?;
                    let oe = n.unit(or.unit).entry(or.offset).ok()?;
                    n.string(or.unit, &oe, gimli::DW_AT_name)
                });
                if let Some(name) = iname.filter(|s| !s.is_empty()) {
                    inlined.insert(name);
                }
                collect_dwarf_scope(n, unit_idx, child, locals, seen_locals, inlined, depth + 1);
            }
            gimli::DW_TAG_lexical_block => {
                collect_dwarf_scope(n, unit_idx, child, locals, seen_locals, inlined, depth + 1);
            }
            _ => {}
        }
    }
}

fn function(n: &Names, r: DieRef) -> Option<(u64, Option<u64>, DebugFn)> {
    let unit = n.unit(r.unit);
    let mut tree = unit.entries_tree(Some(r.offset)).ok()?;
    let root = tree.root().ok()?;
    let e = root.entry();
    let low = n.dwarf.attr_address(unit, e.attr_value(gimli::DW_AT_low_pc)?).ok()??;
    let size = match e.attr_value(gimli::DW_AT_high_pc) {
        Some(AttributeValue::Udata(u)) => Some(u),
        Some(v) => v.udata_value().or_else(|| n.dwarf.attr_address(unit, v).ok().flatten().map(|h| h.wrapping_sub(low))),
        None => None,
    };
    // Out-of-line copies refer to the declaration that has the name and types (possibly in another CU).
    let origin_ref = n.reference(r.unit, e, gimli::DW_AT_abstract_origin).or_else(|| n.reference(r.unit, e, gimli::DW_AT_specification));
    let mut name = n.string(r.unit, e, gimli::DW_AT_name);
    let mut ret = n.reference(r.unit, e, gimli::DW_AT_type);
    let mut source = decl_source(n, r.unit, e);
    if let Some(or) = origin_ref {
        if let Ok(s) = n.unit(or.unit).entry(or.offset) {
            name = name.or_else(|| n.string(or.unit, &s, gimli::DW_AT_name));
            ret = ret.or_else(|| n.reference(or.unit, &s, gimli::DW_AT_type));
            source = source.or_else(|| decl_source(n, or.unit, &s));
        }
    }
    let (returns, rs) = n.ty(ret, 0);
    let mut parameters = Vec::new();
    let mut locals = Vec::new();
    let mut seen_locals = BTreeSet::new();
    let mut inlined = BTreeSet::new();
    let mut simple = Some(Vec::new());
    let mut kids = root.children();
    while let Ok(Some(child)) = kids.next() {
        let c = child.entry();
        match c.tag() {
            gimli::DW_TAG_unspecified_parameters => {
                simple = None;
            }
            gimli::DW_TAG_formal_parameter => {
                let from_ref = n.reference(r.unit, c, gimli::DW_AT_abstract_origin);
                let from = from_ref.and_then(|fr| Some((fr.unit, n.unit(fr.unit).entry(fr.offset).ok()?)));
                let pname = n.string(r.unit, c, gimli::DW_AT_name).or_else(|| {
                    let (fu, fe) = from.as_ref()?;
                    n.string(*fu, fe, gimli::DW_AT_name)
                });
                let t = n.reference(r.unit, c, gimli::DW_AT_type).or_else(|| {
                    let (fu, fe) = from.as_ref()?;
                    n.reference(*fu, fe, gimli::DW_AT_type)
                });
                let (ty, s) = n.ty(t, 0);
                match (s, &mut simple) {
                    (Some(s), Some(v)) if t.is_some() => v.push(s),
                    _ => simple = None,
                }
                let pname = pname.unwrap_or_default();
                if !pname.is_empty() {
                    seen_locals.insert(pname.clone());
                }
                parameters.push(Variable { name: pname, ty });
            }
            gimli::DW_TAG_variable => {
                if c.attr_value(gimli::DW_AT_external).is_none() && c.attr_value(gimli::DW_AT_declaration).is_none() {
                    let origin = n.reference(r.unit, c, gimli::DW_AT_abstract_origin);
                    let orig_entry = origin.and_then(|or| Some((or.unit, n.unit(or.unit).entry(or.offset).ok()?)));
                    let vname = n.string(r.unit, c, gimli::DW_AT_name).or_else(|| {
                        let (ou, oe) = orig_entry.as_ref()?;
                        n.string(*ou, oe, gimli::DW_AT_name)
                    });
                    if let Some(vname) = vname.filter(|s| !s.is_empty()) {
                        if seen_locals.insert(vname.clone()) {
                            let tref = n.reference(r.unit, c, gimli::DW_AT_type).or_else(|| {
                                let (ou, oe) = orig_entry.as_ref()?;
                                n.reference(*ou, oe, gimli::DW_AT_type)
                            });
                            let (ty, _) = n.ty(tref, 0);
                            locals.push(Variable { name: vname, ty });
                        }
                    }
                }
            }
            gimli::DW_TAG_inlined_subroutine => {
                let iname = n.string(r.unit, c, gimli::DW_AT_name).or_else(|| {
                    let or = n.reference(r.unit, c, gimli::DW_AT_abstract_origin)?;
                    let oe = n.unit(or.unit).entry(or.offset).ok()?;
                    n.string(or.unit, &oe, gimli::DW_AT_name)
                });
                if let Some(iname) = iname.filter(|s| !s.is_empty()) {
                    inlined.insert(iname);
                }
                collect_dwarf_scope(n, r.unit, child, &mut locals, &mut seen_locals, &mut inlined, 1);
            }
            gimli::DW_TAG_lexical_block => {
                collect_dwarf_scope(n, r.unit, child, &mut locals, &mut seen_locals, &mut inlined, 1);
            }
            _ => {}
        }
    }
    let simple = simple.zip(rs).map(|(p, r)| (r, p));
    Some((
        low,
        size,
        DebugFn {
            declared: Declared { name: name?, returns, parameters, locals, inlined: inlined.into_iter().collect() },
            source,
            simple,
            names: None,
        },
    ))
}

fn record(n: &Names, r: DieRef) -> Option<TypeDef> {
    let unit = n.unit(r.unit);
    let mut tree = unit.entries_tree(Some(r.offset)).ok()?;
    let root = tree.root().ok()?;
    let e = root.entry();
    let mut t = TypeDef {
        name: n.string(r.unit, e, gimli::DW_AT_name)?,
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
                let offset = match c.attr_value(gimli::DW_AT_data_member_location) {
                    Some(AttributeValue::Exprloc(expr)) => match expr.operations(unit.encoding()).next() {
                        Ok(Some(gimli::Operation::PlusConstant { value })) => value,
                        _ => 0,
                    },
                    Some(v) => v.udata_value().unwrap_or(0),
                    None => 0,
                };
                t.fields.push(Field {
                    name: n.string(r.unit, c, gimli::DW_AT_name).unwrap_or_else(|| "(anonymous)".into()),
                    ty: n.ty(n.reference(r.unit, c, gimli::DW_AT_type), 0).0,
                    offset,
                });
            }
            gimli::DW_TAG_enumerator => {
                let v = c.attr_value(gimli::DW_AT_const_value);
                let v = v.and_then(|v| v.sdata_value().or_else(|| v.udata_value().map(|u| u as i64))).unwrap_or(0);
                t.values.push((n.string(r.unit, c, gimli::DW_AT_name)?, v));
            }
            _ => {}
        }
    }
    Some(t)
}

fn dwarf_global(n: &Names, r: DieRef) -> Option<(u64, DebugGlobal)> {
    let unit = n.unit(r.unit);
    let e = unit.entry(r.offset).ok()?;
    let addr = match e.attr_value(gimli::DW_AT_location)? {
        AttributeValue::Exprloc(expr) => {
            let mut ops = expr.operations(unit.encoding());
            match ops.next().ok()?? {
                gimli::Operation::Address { address } if ops.next().ok().flatten().is_none() => address,
                _ => return None,
            }
        }
        _ => return None,
    };
    let origin = n.reference(r.unit, &e, gimli::DW_AT_specification).or_else(|| n.reference(r.unit, &e, gimli::DW_AT_abstract_origin));
    let mut name = n.string(r.unit, &e, gimli::DW_AT_name);
    let mut ty_ref = n.reference(r.unit, &e, gimli::DW_AT_type);
    if let Some(or) = origin {
        if let Ok(s) = n.unit(or.unit).entry(or.offset) {
            name = name.or_else(|| n.string(or.unit, &s, gimli::DW_AT_name));
            ty_ref = ty_ref.or_else(|| n.reference(or.unit, &s, gimli::DW_AT_type));
        }
    }
    let name = name?;
    if name.is_empty() {
        return None;
    }
    let ty = n.ty(ty_ref, 0).0;
    let size = ty_ref.and_then(|tr| n.unit(tr.unit).entry(tr.offset).ok()?.attr_value(gimli::DW_AT_byte_size)?.udata_value()).unwrap_or(0);
    Some((addr, DebugGlobal { name, ty, size }))
}

fn pdb_variant(v: pdb2::Variant) -> i64 {
    match v {
        pdb2::Variant::U8(x) => x as i64,
        pdb2::Variant::U16(x) => x as i64,
        pdb2::Variant::U32(x) => x as i64,
        pdb2::Variant::U64(x) => x as i64,
        pdb2::Variant::I8(x) => x as i64,
        pdb2::Variant::I16(x) => x as i64,
        pdb2::Variant::I32(x) => x as i64,
        pdb2::Variant::I64(x) => x,
    }
}

fn pdb_primitive(p: pdb2::PrimitiveType) -> (&'static str, Option<&'static str>, u64) {
    use pdb2::PrimitiveKind::*;
    match p.kind {
        Void | NoType => ("void", Some("void"), 0),
        Bool8 => ("bool", Some("bool"), 1),
        Bool16 => ("uint16_t", Some("uint2"), 2),
        Bool32 => ("int32_t", Some("int4"), 4),
        Bool64 => ("int64_t", Some("int8"), 8),
        Char | RChar | Char8 => ("char", Some("char"), 1),
        UChar | U8 => ("unsigned char", Some("uint1"), 1),
        I8 => ("signed char", Some("int1"), 1),
        WChar | RChar16 => ("wchar_t", Some("wchar2"), 2),
        RChar32 => ("char32_t", Some("wchar4"), 4),
        Short | I16 => ("short", Some("int2"), 2),
        UShort | U16 => ("unsigned short", Some("uint2"), 2),
        Long | I32 | HRESULT => ("int", Some("int4"), 4),
        ULong | U32 => ("unsigned int", Some("uint4"), 4),
        Quad | I64 => ("long long", Some("int8"), 8),
        UQuad | U64 => ("unsigned long long", Some("uint8"), 8),
        Octa | I128 => ("int128_t", None, 16),
        UOcta | U128 => ("uint128_t", None, 16),
        F32 | F32PP => ("float", Some("float4"), 4),
        F64 => ("double", Some("float8"), 8),
        F80 => ("long double", None, 10),
        F128 => ("float128", None, 16),
        _ => ("?", None, 0),
    }
}

fn pdb_type_size(finder: &pdb2::TypeFinder<'_>, idx: pdb2::TypeIndex, bits: u32, depth: u32) -> Option<u64> {
    if depth > 12 {
        return None;
    }
    let data = finder.find(idx).ok()?.parse().ok()?;
    match data {
        pdb2::TypeData::Primitive(p) => {
            if p.indirection.is_some() {
                Some((bits / 8) as u64)
            } else {
                let s = pdb_primitive(p).2;
                (s > 0).then_some(s)
            }
        }
        pdb2::TypeData::Pointer(_) => Some((bits / 8) as u64),
        pdb2::TypeData::Modifier(m) => pdb_type_size(finder, m.underlying_type, bits, depth + 1),
        pdb2::TypeData::Alias(a) => pdb_type_size(finder, a.underlying_type, bits, depth + 1),
        pdb2::TypeData::Class(c) => Some(c.size),
        pdb2::TypeData::Union(u) => Some(u.size),
        pdb2::TypeData::Enumeration(e) => pdb_type_size(finder, e.underlying_type, bits, depth + 1),
        pdb2::TypeData::Array(a) => a.dimensions.last().map(|&d| d as u64),
        pdb2::TypeData::Bitfield(b) => pdb_type_size(finder, b.underlying_type, bits, depth + 1),
        _ => None,
    }
}

fn pdb_type(finder: &pdb2::TypeFinder<'_>, idx: pdb2::TypeIndex, bits: u32, depth: u32) -> (String, Option<String>) {
    if depth > 12 {
        return ("...".into(), None);
    }
    let Ok(item) = finder.find(idx) else { return ("?".into(), None) };
    let Ok(data) = item.parse() else { return ("?".into(), None) };
    match data {
        pdb2::TypeData::Primitive(p) => {
            let (name, simple, _) = pdb_primitive(p);
            if p.indirection.is_some() {
                let base = simple.unwrap_or("void");
                (format!("{name} *"), Some(format!("{base} *")))
            } else {
                (name.into(), simple.map(String::from))
            }
        }
        pdb2::TypeData::Pointer(ptr) => {
            let (n, s) = pdb_type(finder, ptr.underlying_type, bits, depth + 1);
            let sep = if n.ends_with('*') { "" } else { " " };
            let mark = if ptr.attributes.is_reference() { "&" } else { "*" };
            (format!("{n}{sep}{mark}"), Some(format!("{} *", s.unwrap_or_else(|| "void".into()))))
        }
        pdb2::TypeData::Modifier(m) => {
            let (n, s) = pdb_type(finder, m.underlying_type, bits, depth + 1);
            let q = if m.constant { "const " } else { "" };
            (format!("{q}{n}"), s)
        }
        pdb2::TypeData::Class(c) => {
            let tag = c.name.to_string().into_owned();
            let s = is_c_ident(&tag).then(|| format!("struct {tag}"));
            (format!("struct {tag}"), s)
        }
        pdb2::TypeData::Union(u) => {
            let tag = u.name.to_string().into_owned();
            let s = is_c_ident(&tag).then(|| format!("union {tag}"));
            (format!("union {tag}"), s)
        }
        pdb2::TypeData::Enumeration(e) => {
            let sz = pdb_type_size(finder, e.underlying_type, bits, depth + 1).unwrap_or(4);
            (format!("enum {}", e.name.to_string()), matches!(sz, 1 | 2 | 4 | 8).then(|| format!("uint{sz}")))
        }
        pdb2::TypeData::Array(a) => {
            let (elem, _) = pdb_type(finder, a.element_type, bits, depth + 1);
            let mut denom = a.stride.map(|s| s as u64).or_else(|| pdb_type_size(finder, a.element_type, bits, depth + 1)).unwrap_or(0);
            let mut dims = Vec::new();
            for &byte_size in &a.dimensions {
                if denom > 0 && (byte_size as u64) >= denom {
                    dims.push(format!("[{}]", byte_size as u64 / denom));
                    denom = byte_size as u64;
                } else {
                    dims.push("[]".into());
                }
            }
            dims.reverse();
            (format!("{elem}{}", dims.concat()), None)
        }
        pdb2::TypeData::Alias(a) => {
            let (_, s) = pdb_type(finder, a.underlying_type, bits, depth + 1);
            (a.name.to_string().into_owned(), s)
        }
        pdb2::TypeData::Bitfield(b) => pdb_type(finder, b.underlying_type, bits, depth + 1),
        pdb2::TypeData::Procedure(_) | pdb2::TypeData::MemberFunction(_) => ("function".into(), None),
        _ => ("?".into(), None),
    }
}

fn pdb_fields(finder: &pdb2::TypeFinder<'_>, mut idx: pdb2::TypeIndex, bits: u32, fields: &mut Vec<Field>, values: &mut Vec<(String, i64)>) {
    for _ in 0..64 {
        let Ok(item) = finder.find(idx) else { break };
        let Ok(pdb2::TypeData::FieldList(list)) = item.parse() else { break };
        for entry in list.fields {
            match entry {
                pdb2::TypeData::Member(m) => {
                    fields.push(Field { name: m.name.to_string().into_owned(), ty: pdb_type(finder, m.field_type, bits, 0).0, offset: m.offset });
                }
                pdb2::TypeData::Enumerate(ev) => {
                    values.push((ev.name.to_string().into_owned(), pdb_variant(ev.value)));
                }
                _ => {}
            }
        }
        match list.continuation {
            Some(next) => idx = next,
            None => break,
        }
    }
}

fn pdb_signature(
    tpi: &pdb2::TypeFinder<'_>,
    ipi: Option<&pdb2::IdFinder<'_>>,
    type_index: pdb2::TypeIndex,
    is_id: bool,
    name: String,
    param_names: &[String],
    locals: Vec<Variable>,
    inlined: Vec<String>,
    source: Option<String>,
    bits: u32,
) -> Option<DebugFn> {
    let proc_type = if is_id {
        let id = ipi?.find(pdb2::IdIndex(type_index.0)).ok()?.parse().ok()?;
        match id {
            pdb2::IdData::Function(f) => f.function_type,
            pdb2::IdData::MemberFunction(f) => f.function_type,
            _ => return None,
        }
    } else {
        type_index
    };
    let (ret_idx, arg_list) = match tpi.find(proc_type).ok()?.parse().ok()? {
        pdb2::TypeData::Procedure(p) => (p.return_type, p.argument_list),
        pdb2::TypeData::MemberFunction(m) => (Some(m.return_type), m.argument_list),
        _ => return None,
    };
    let (returns, rs) = match ret_idx {
        Some(r) => pdb_type(tpi, r, bits, 0),
        None => ("void".into(), Some("void".into())),
    };
    let arg_types = match tpi.find(arg_list).ok()?.parse().ok()? {
        pdb2::TypeData::ArgumentList(al) => al.arguments,
        _ => Vec::new(),
    };
    let mut parameters = Vec::new();
    let mut simple = Some(Vec::new());
    for (i, a) in arg_types.into_iter().enumerate() {
        // A trailing `NoType` marks C variadic `...` in CodeView argument lists.
        if let Ok(item) = tpi.find(a) {
            if matches!(item.parse(), Ok(pdb2::TypeData::Primitive(p)) if p.kind == pdb2::PrimitiveKind::NoType && p.indirection.is_none()) {
                simple = None;
                continue;
            }
        }
        let (ty, s) = pdb_type(tpi, a, bits, 0);
        match (s, &mut simple) {
            (Some(s), Some(v)) => v.push(s),
            _ => simple = None,
        }
        let pname = param_names.get(i).cloned().unwrap_or_default();
        parameters.push(Variable { name: pname, ty });
    }
    let simple = simple.zip(rs).map(|(p, r)| (r, p));
    Some(DebugFn { declared: Declared { name, returns, parameters, locals, inlined }, source, simple, names: None })
}

fn read_pdb(path: &str, f: &object::File, p: &mut Program, debug: &mut DebugInfo) -> Result<()> {
    use pdb2::{FallibleIterator, SymbolData};
    let mut pdb = pdb2::PDB::open(std::fs::File::open(path)?)?;
    let info = pdb.pdb_information()?;
    if let Ok(Some(cv)) = f.pdb_info() {
        let mine = info.guid.to_bytes_le();
        if mine != cv.guid() && info.guid.as_bytes() != &cv.guid() {
            anyhow::bail!("this PDB belongs to a different build");
        }
    }
    let tpi = pdb.type_information()?;
    let mut type_finder = tpi.finder();
    {
        let mut iter = tpi.iter();
        while let Some(_) = iter.next()? {
            type_finder.update(&iter);
        }
    }
    let ipi = pdb.id_information().ok();
    let mut id_finder = ipi.as_ref().map(|i| i.finder());
    if let (Some(ipi), Some(finder)) = (ipi.as_ref(), id_finder.as_mut()) {
        let mut iter = ipi.iter();
        while let Some(_) = iter.next()? {
            finder.update(&iter);
        }
    }
    // Extract struct, union and enum definitions from the TPI stream.
    {
        let mut iter = tpi.iter();
        while let Some(typ) = iter.next()? {
            match typ.parse() {
                Ok(pdb2::TypeData::Class(c)) if !c.properties.forward_reference() && !c.name.is_empty() => {
                    let Some(fields_idx) = c.fields else { continue };
                    let mut fields = Vec::new();
                    let mut values = Vec::new();
                    pdb_fields(&type_finder, fields_idx, p.bits, &mut fields, &mut values);
                    debug.types.push(TypeDef { name: c.name.to_string().into_owned(), kind: "struct", size: c.size, fields, values });
                }
                Ok(pdb2::TypeData::Union(u)) if !u.properties.forward_reference() && !u.name.is_empty() => {
                    let mut fields = Vec::new();
                    let mut values = Vec::new();
                    pdb_fields(&type_finder, u.fields, p.bits, &mut fields, &mut values);
                    debug.types.push(TypeDef { name: u.name.to_string().into_owned(), kind: "union", size: u.size, fields, values });
                }
                Ok(pdb2::TypeData::Enumeration(e)) if !e.properties.forward_reference() && !e.name.is_empty() => {
                    let mut fields = Vec::new();
                    let mut values = Vec::new();
                    pdb_fields(&type_finder, e.fields, p.bits, &mut fields, &mut values);
                    let size = pdb_type_size(&type_finder, e.underlying_type, p.bits, 0).unwrap_or(4);
                    debug.types.push(TypeDef { name: e.name.to_string().into_owned(), kind: "enum", size, fields, values });
                }
                _ => {}
            }
        }
    }

    const S_LPROC32_ID: u16 = 0x1146;
    const S_GPROC32_ID: u16 = 0x1147;
    const S_LPROC32_DPC_ID: u16 = 0x1156;
    struct ActiveProc {
        addr: u64,
        name: String,
        type_index: pdb2::TypeIndex,
        is_id: bool,
        params: Vec<String>,
        locals: Vec<Variable>,
        seen_locals: BTreeSet<String>,
        inlined: BTreeSet<String>,
        source: Option<String>,
        scope_depth: usize,
    }

    let base = f.relative_address_base();
    let map = pdb.address_map()?;
    let string_table = pdb.string_table().ok();
    let dbi = pdb.debug_information()?;
    let mut modules = dbi.modules()?;
    while let Some(m) = modules.next()? {
        let Some(mi) = pdb.module_info(&m)? else { continue };
        let line_prog = mi.line_program().ok();
        let mut it = mi.symbols()?;
        let mut active: Option<ActiveProc> = None;
        while let Some(s) = it.next()? {
            let raw_kind = s.raw_kind();
            let Ok(d) = s.parse() else { continue };
            match d {
                SymbolData::Public(sym) if sym.function => {
                    if let Some(rva) = sym.offset.to_rva(&map) {
                        p.seed(base + rva.0 as u64, Some(sym.name.to_string().into_owned()), None, "debug_info");
                    }
                }
                SymbolData::Procedure(proc_sym) => {
                    if let Some(rva) = proc_sym.offset.to_rva(&map) {
                        let addr = base + rva.0 as u64;
                        let name = proc_sym.name.to_string().into_owned();
                        p.seed(addr, Some(name.clone()), Some(proc_sym.len as u64), "debug_info");
                        let is_id = matches!(raw_kind, S_LPROC32_ID | S_GPROC32_ID | S_LPROC32_DPC_ID);
                        let source = line_prog.as_ref().and_then(|lp| {
                            let mut lines = lp.lines_for_symbol(proc_sym.offset);
                            let first = lines.next().ok()??;
                            let finfo = lp.get_file_info(first.file_index).ok()?;
                            let st = string_table.as_ref()?;
                            let path = finfo.name.to_string_lossy(st).ok()?;
                            let bname = path.rsplit(['/', '\\']).next().unwrap_or(path.as_ref());
                            (!bname.is_empty()).then(|| format!("{bname}:{}", first.line_start))
                        });
                        active = Some(ActiveProc {
                            addr,
                            name,
                            type_index: proc_sym.type_index,
                            is_id,
                            params: Vec::new(),
                            locals: Vec::new(),
                            seen_locals: BTreeSet::new(),
                            inlined: BTreeSet::new(),
                            source,
                            scope_depth: 0,
                        });
                    }
                }
                SymbolData::Local(l) => {
                    if let Some(a) = active.as_mut() {
                        let lname = l.name.to_string().into_owned();
                        if a.scope_depth == 0 && l.flags.isparam {
                            a.seen_locals.insert(lname.clone());
                            a.params.push(lname);
                        } else if !l.flags.isparam && !lname.is_empty() && a.seen_locals.insert(lname.clone()) {
                            let ty = pdb_type(&type_finder, l.type_index, p.bits, 0).0;
                            a.locals.push(Variable { name: lname, ty });
                        }
                    }
                }
                SymbolData::Block(_) => {
                    if let Some(a) = active.as_mut() {
                        a.scope_depth += 1;
                    }
                }
                SymbolData::InlineSite(site) => {
                    if let Some(a) = active.as_mut() {
                        a.scope_depth += 1;
                        if let Some(iname) = id_finder.as_ref().and_then(|finder| match finder.find(site.inlinee).ok()?.parse().ok()? {
                            pdb2::IdData::Function(f) => Some(f.name.to_string().into_owned()),
                            pdb2::IdData::MemberFunction(f) => Some(f.name.to_string().into_owned()),
                            _ => None,
                        }) {
                            if !iname.is_empty() {
                                a.inlined.insert(iname);
                            }
                        }
                    }
                }
                SymbolData::ScopeEnd | SymbolData::InlineSiteEnd => {
                    if let Some(a) = active.as_mut() {
                        if a.scope_depth > 0 {
                            a.scope_depth -= 1;
                        } else if let Some(done) = active.take() {
                            if p.is_code(done.addr) {
                                if let Some(df) = pdb_signature(
                                    &type_finder,
                                    id_finder.as_ref(),
                                    done.type_index,
                                    done.is_id,
                                    done.name,
                                    &done.params,
                                    done.locals,
                                    done.inlined.into_iter().collect(),
                                    done.source,
                                    p.bits,
                                ) {
                                    debug.functions.entry(done.addr).or_insert(df);
                                }
                            }
                        }
                    }
                }
                SymbolData::Data(data_sym) => {
                    if let Some(rva) = data_sym.offset.to_rva(&map) {
                        let addr = base + rva.0 as u64;
                        let name = data_sym.name.to_string().into_owned();
                        if !name.is_empty() && !name.starts_with("??_C@") && p.segment_at(addr).is_some() && !p.is_code(addr) {
                            let ty = pdb_type(&type_finder, data_sym.type_index, p.bits, 0).0;
                            let size = pdb_type_size(&type_finder, data_sym.type_index, p.bits, 0).unwrap_or(0);
                            p.objects.entry(addr).or_insert((name.clone(), size));
                            debug.globals.entry(addr).or_insert(DebugGlobal { name, ty, size });
                        }
                    }
                }
                SymbolData::ProcedureEnd => {
                    if let Some(done) = active.take() {
                        if p.is_code(done.addr) {
                            if let Some(df) = pdb_signature(
                                &type_finder,
                                id_finder.as_ref(),
                                done.type_index,
                                done.is_id,
                                done.name,
                                &done.params,
                                done.locals,
                                done.inlined.into_iter().collect(),
                                done.source,
                                p.bits,
                            ) {
                                debug.functions.entry(done.addr).or_insert(df);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    let globals = pdb.global_symbols()?;
    let mut it = globals.iter();
    while let Some(s) = it.next()? {
        if let Ok(d) = s.parse() {
            match d {
                SymbolData::Public(s) => {
                    if let Some(rva) = s.offset.to_rva(&map) {
                        let addr = base + rva.0 as u64;
                        let name = s.name.to_string().into_owned();
                        if s.function {
                            p.seed(addr, Some(name), None, "debug_info");
                        } else if !name.is_empty() && !name.starts_with("??_C@") && p.segment_at(addr).is_some() && !p.is_code(addr) {
                            p.objects.entry(addr).or_insert((name, 0));
                        }
                    }
                }
                SymbolData::Procedure(s) => {
                    if let Some(rva) = s.offset.to_rva(&map) {
                        p.seed(base + rva.0 as u64, Some(s.name.to_string().into_owned()), Some(s.len as u64), "debug_info");
                    }
                }
                SymbolData::Data(d) => {
                    if let Some(rva) = d.offset.to_rva(&map) {
                        let addr = base + rva.0 as u64;
                        let name = d.name.to_string().into_owned();
                        if !name.is_empty() && !name.starts_with("??_C@") && p.segment_at(addr).is_some() && !p.is_code(addr) {
                            let ty = pdb_type(&type_finder, d.type_index, p.bits, 0).0;
                            let size = pdb_type_size(&type_finder, d.type_index, p.bits, 0).unwrap_or(0);
                            p.objects.entry(addr).or_insert((name.clone(), size));
                            debug.globals.entry(addr).or_insert(DebugGlobal { name, ty, size });
                        }
                    }
                }
                _ => {}
            }
        }
    }
    p.stripped = false;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dwarf_cross_cu_debug_info_ref_resolves_types() {
        // Minimal DWARF v4 with two compilation units:
        // CU 0 defines `int` (DW_TAG_base_type, 4 bytes, signed) at .debug_info offset 12.
        // CU 1 defines `subprogram` `foo` at 0x1000 whose DW_AT_type uses DW_FORM_ref_addr -> 12.
        let abbrev: Vec<u8> = vec![
            // Table 1 (at offset 0):
            1, 0x11, 1, 0, 0, // abbrev 1: DW_TAG_compile_unit, has_children=1, no attrs
            2, 0x24, 0, 0x03, 0x08, 0x0b, 0x0b, 0x3e, 0x0b, 0, 0, // abbrev 2: DW_TAG_base_type (name:str, byte_size:data1, encoding:data1)
            3, 0x2e, 0, 0x03, 0x08, 0x11, 0x01, 0x49, 0x10, 0, 0, // abbrev 3: DW_TAG_subprogram (name:str, low_pc:addr, type:ref_addr)
            0, // end of table
        ];
        // CU 0 header (11 bytes): length(4)=12, version(2)=4, abbrev_off(4)=0, addr_size(1)=8
        // Body (12 bytes):
        //   offset 11: abbrev 1 (CU)
        //   offset 12: abbrev 2 (base_type), "int\0" (4), size=4 (1), DW_ATE_signed=5 (1)
        //   offset 19: 0 (end children of CU 0)
        // Wait: total body = 1 + 1 + 4 + 1 + 1 + 1 = 9 bytes; unit_length = 2 + 4 + 1 + 9 = 16.
        let mut info_sec = Vec::new();
        // CU 0
        info_sec.extend_from_slice(&16u32.to_le_bytes()); // unit_length
        info_sec.extend_from_slice(&4u16.to_le_bytes()); // version 4
        info_sec.extend_from_slice(&0u32.to_le_bytes()); // abbrev_offset 0
        info_sec.push(8); // address_size 8
        info_sec.push(1); // offset 11: DW_TAG_compile_unit
        let base_type_off = info_sec.len() as u32; // offset 12
        info_sec.push(2); // DW_TAG_base_type
        info_sec.extend_from_slice(b"int\0");
        info_sec.push(4); // byte_size = 4
        info_sec.push(5); // DW_ATE_signed = 5
        info_sec.push(0); // end of CU 0 children

        // CU 1: body = abbrev 1 (1) + abbrev 3 (1) + "foo\0" (4) + low_pc(8) + ref_addr(4) + end(1) = 19; unit_length = 7 + 19 = 26
        info_sec.extend_from_slice(&26u32.to_le_bytes());
        info_sec.extend_from_slice(&4u16.to_le_bytes());
        info_sec.extend_from_slice(&0u32.to_le_bytes());
        info_sec.push(8);
        info_sec.push(1); // DW_TAG_compile_unit
        info_sec.push(3); // DW_TAG_subprogram
        info_sec.extend_from_slice(b"foo\0");
        info_sec.extend_from_slice(&0x1000u64.to_le_bytes()); // low_pc
        info_sec.extend_from_slice(&base_type_off.to_le_bytes()); // DW_FORM_ref_addr (4 bytes in 32-bit DWARF)
        info_sec.push(0); // end of CU 1 children

        let sections = gimli::DwarfSections::load(|id| -> Result<Cow<[u8]>, gimli::Error> {
            Ok(match id {
                gimli::SectionId::DebugInfo => Cow::Borrowed(&info_sec),
                gimli::SectionId::DebugAbbrev => Cow::Borrowed(&abbrev),
                _ => Cow::Borrowed(&[]),
            })
        })
        .unwrap();
        let dwarf = sections.borrow(|s| EndianSlice::new(s.as_ref(), RunTimeEndian::Little));
        let mut p = Program {
            format: "ELF".into(),
            arch: "x86_64".into(),
            bits: 64,
            segments: vec![crate::image::Segment { addr: 0x1000, size: 64, data: vec![0xc3; 64], write: false, exec: true }],
            ..Default::default()
        };
        let mut dbg = DebugInfo::default();
        read_dwarf(&dwarf, &mut p, &mut dbg);
        let f = dbg.functions.get(&0x1000).expect("foo resolved across CUs");
        assert_eq!(f.declared.name, "foo");
        assert_eq!(f.declared.returns, "int");
        assert_eq!(f.declaration(0x1000, 64, &BTreeSet::new()).as_deref(), Some("extern int4 fn_1000(void);"));
    }

    #[test]
    fn pdb_primitive_and_variant_mapping() {
        assert_eq!(pdb_variant(pdb2::Variant::I32(-7)), -7);
        assert_eq!(pdb_variant(pdb2::Variant::U16(42)), 42);
        let f64_p = pdb2::PrimitiveType { kind: pdb2::PrimitiveKind::F64, indirection: None };
        assert_eq!(pdb_primitive(f64_p), ("double", Some("float8"), 8));
    }

    #[test]
    fn dwarf_global_variable_extracted() {
        // Minimal DWARF v4 CU with base_type `int` (4 bytes) and DW_TAG_variable `g_counter` at DW_OP_addr 0x4040.
        let abbrev: Vec<u8> = vec![
            1, 0x11, 1, 0, 0, // DW_TAG_compile_unit
            2, 0x24, 0, 0x03, 0x08, 0x0b, 0x0b, 0x3e, 0x0b, 0, 0, // DW_TAG_base_type
            3, 0x34, 0, 0x03, 0x08, 0x49, 0x13, 0x02, 0x18, 0, 0, // DW_TAG_variable (name:str, type:ref4, location:exprloc)
            0,
        ];
        let mut info_sec = Vec::new();
        // Placeholder length; filled below.
        info_sec.extend_from_slice(&0u32.to_le_bytes());
        info_sec.extend_from_slice(&4u16.to_le_bytes()); // version 4
        info_sec.extend_from_slice(&0u32.to_le_bytes()); // abbrev_off
        info_sec.push(8); // addr_size
        info_sec.push(1); // CU
        let int_off = info_sec.len() as u32;
        info_sec.push(2); // base_type
        info_sec.extend_from_slice(b"int\0");
        info_sec.push(4); // byte_size
        info_sec.push(5); // DW_ATE_signed
        info_sec.push(3); // variable
        info_sec.extend_from_slice(b"g_counter\0");
        info_sec.extend_from_slice(&int_off.to_le_bytes());
        info_sec.push(9); // exprloc len = 1 (DW_OP_addr=0x03) + 8 (u64)
        info_sec.push(0x03);
        info_sec.extend_from_slice(&0x4040u64.to_le_bytes());
        info_sec.push(0); // end CU
        let unit_len = (info_sec.len() - 4) as u32;
        info_sec[0..4].copy_from_slice(&unit_len.to_le_bytes());

        let sections = gimli::DwarfSections::load(|id| -> Result<Cow<[u8]>, gimli::Error> {
            Ok(match id {
                gimli::SectionId::DebugInfo => Cow::Borrowed(&info_sec),
                gimli::SectionId::DebugAbbrev => Cow::Borrowed(&abbrev),
                _ => Cow::Borrowed(&[]),
            })
        })
        .unwrap();
        let dwarf = sections.borrow(|s| EndianSlice::new(s.as_ref(), RunTimeEndian::Little));
        let mut p = Program {
            format: "ELF".into(),
            arch: "x86_64".into(),
            bits: 64,
            segments: vec![crate::image::Segment { addr: 0x4000, size: 128, data: vec![0; 128], write: true, exec: false }],
            ..Default::default()
        };
        let mut dbg = DebugInfo::default();
        read_dwarf(&dwarf, &mut p, &mut dbg);
        let g = dbg.globals.get(&0x4040).expect("g_counter extracted");
        assert_eq!(g.name, "g_counter");
        assert_eq!(g.ty, "int");
        assert_eq!(g.size, 4);
        assert_eq!(p.objects.get(&0x4040).map(|x| x.0.as_str()), Some("g_counter"));
    }
}
