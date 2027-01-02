//! Turns a file into a `Program`: memory, symbols, imports and function seeds, independent of
//! the container format and processor.

use crate::specs::Specs;
use anyhow::{bail, Context, Result};
use object::read::macho::{MachHeader, MachOFile};
use object::read::pe::{ImageNtHeaders, PeFile};
use object::{
    Architecture, BinaryFormat, Object, ObjectKind, ObjectSection, ObjectSegment, ObjectSymbol, ObjectSymbolTable,
    RelocationFlags, RelocationKind, RelocationTarget, SectionKind, SymbolKind, SymbolSection,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(serde::Serialize, serde::Deserialize)]
pub struct Segment {
    pub addr: u64,
    pub size: u64,
    pub data: Vec<u8>,
    pub write: bool,
    pub exec: bool,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct Section {
    pub name: String,
    pub addr: u64,
    pub size: u64,
    #[serde(skip_deserializing)]
    pub kind: &'static str,
    pub write: bool,
    pub exec: bool,
    pub entropy: f64,
    /// Part of the program in memory, unlike symbol tables or debug information.
    pub mapped: bool,
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
pub struct Import {
    pub library: Option<String>,
    pub name: String,
    pub is_data: bool,
    /// Pointers the OS loader fills with the address of this import.
    pub slots: Vec<u64>,
    /// Stand-in address outside the program.
    pub addr: u64,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Seed {
    pub name: Option<String>,
    pub size: Option<u64>,
    #[serde(skip_deserializing)]
    pub source: &'static str,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct Export {
    pub name: String,
    pub addr: u64,
    pub is_code: bool,
}

#[derive(Default)]
pub struct Program {
    pub format: String,
    pub kind: &'static str,
    pub os: String,
    pub arch: String,
    pub bits: u32,
    pub big: bool,
    /// ARM ELF confirmed as hard-float (EF_ARM_ABI_FLOAT_HARD or Tag_ABI_VFP_args == 1).
    pub hard_float: bool,
    /// Position-independent code: text and data addresses are computed relative to PC or GOT.
    pub pic: bool,
    /// Ghidra language id; `None` when the code cannot be lifted.
    pub language: Option<String>,
    pub compiler: String,
    pub entries: Vec<u64>,
    pub segments: Vec<Segment>,
    pub sections: Vec<Section>,
    pub libraries: Vec<String>,
    pub imports: Vec<Import>,
    pub exports: Vec<Export>,
    pub seeds: BTreeMap<u64, Seed>,
    pub objects: BTreeMap<u64, (String, u64)>,
    /// (address, value) pairs for the ARM/Thumb state.
    pub thumb: BTreeMap<u64, bool>,
    /// Those of them that nothing in the file says for sure.
    pub guessed: BTreeSet<u64>,
    /// Symbols say where ARM code, Thumb code and data start.
    pub mapped: bool,
    /// ARM mapping symbols ($a/$t) collected before sections are sorted.
    pub(crate) arm_mapping: BTreeMap<u64, bool>,
    /// Authoritative ARM/Thumb states from function symbols, executable entry point, and init arrays.
    pub(crate) arm_symbols: BTreeMap<u64, bool>,
    /// Registers with a known value on entry to every function.
    pub registers: Vec<(&'static str, u64)>,
    /// Register that holds the function's own address on entry.
    pub self_register: Option<&'static str>,
    pub stripped: bool,
    /// Relocated pointers into code: callbacks, method tables, jump tables.
    pub pointers: BTreeSet<u64>,
    /// Read-only memory slots (addr, size) whose stored pointers were written by relocations.
    pub reloc_slots: Vec<(u64, u64)>,
    /// Memory that is only written by the loader.
    pub constant: Vec<(u64, u64)>,
    /// Import slots that need no name of their own: their contents, the import's address, say the same.
    pub plain_slots: BTreeSet<u64>,
    /// 32-bit Windows: the pointer to the function that checks the target of an indirect call (control flow guard).
    pub guard_check: Option<u64>,
    /// Import stubs outside of the usual sections.
    pub stubs: Vec<u64>,
    /// Second entry points of functions, for callers that already share the callee's globals.
    pub aliases: BTreeMap<u64, u64>,
    pub notes: Vec<String>,
    /// The files in a static library, with their sizes.
    pub members: Vec<(String, usize)>,
    /// Name -> indices in `imports` for O(1) amortized deduplication during loading.
    pub import_index: HashMap<String, Vec<usize>>,
    /// Bytes added to segments because a relocation lies behind what the file holds.
    pub filled: usize,
}

pub struct LoadOptions<'a> {
    pub arch: Option<&'a str>,
    pub base: u64,
    pub entries: &'a [u64],
    pub slice: Option<&'a str>,
    pub member: Option<&'a str>,
    pub scan_prologues: bool,
}

pub enum Loaded {
    Program(Box<Program>),
    /// Container of object files.
    Archive(Vec<(String, usize)>),
    Data,
}

impl Program {
    pub fn segment_at(&self, a: u64) -> Option<&Segment> {
        let i = self.segments.partition_point(|s| s.addr <= a);
        self.segments[..i].iter().rev().take(4).find(|s| a - s.addr < s.size)
    }

    pub fn is_code(&self, a: u64) -> bool {
        self.segment_at(a).is_some_and(|s| s.exec && a - s.addr >= self.header_end(s) && a - s.addr < s.data.len() as u64) && !self.in_data_section(a)
    }

    fn sections_at(&self, a: u64) -> impl Iterator<Item = &Section> {
        let i = self.sections.partition_point(|s| s.addr <= a);
        let lo = i.saturating_sub(8);
        self.sections[lo..i].iter().filter(move |s| s.mapped && a >= s.addr && a - s.addr < s.size)
    }

    /// Bytes at the start of `s` occupied by the container's own headers (not program data).
    pub(crate) fn header_end(&self, s: &Segment) -> u64 {
        if matches!(self.kind, "relocatable_object" | "archive" | "raw_code") {
            return 0;
        }
        let rd = |o: usize, n: usize| -> Option<u64> {
            let b = s.data.get(o..o + n)?;
            let mut v = 0u64;
            for i in 0..n {
                v = v << 8 | b[if self.big { i } else { n - 1 - i }] as u64;
            }
            Some(v)
        };
        if self.format == "ELF" && s.data.starts_with(b"\x7fELF") {
            let wide = s.data.get(4) == Some(&2);
            let (eh, po, pe, pn, want_pe) = if wide { (64u64, 32, 54, 56, 56) } else { (52, 28, 42, 44, 32) };
            let ph_off = rd(po, if wide { 8 } else { 4 }).unwrap_or(0);
            let ph_ent = rd(pe, 2).unwrap_or(0);
            let ph_num = rd(pn, 2).unwrap_or(0);
            // Tools that edit files move the table behind the code, which is no header then.
            let ph_end = if (eh..eh + 16).contains(&ph_off) && ph_ent == want_pe && ph_num > 0 {
                ph_off.saturating_add(ph_ent.saturating_mul(ph_num))
            } else {
                0
            };
            let end = if ph_end <= s.size && ph_end <= 65536 { eh.max(ph_end) } else { eh };
            return end.min(s.size);
        }
        if self.format == "Mach-O"
            && matches!(s.data.get(..4), Some([0xcf, 0xfa, 0xed, 0xfe] | [0xfe, 0xed, 0xfa, 0xcf] | [0xce, 0xfa, 0xed, 0xfe] | [0xfe, 0xed, 0xfa, 0xce]))
        {
            let eh = if self.bits == 64 { 32u64 } else { 28 };
            let cmds = rd(20, 4).unwrap_or(0);
            let end = eh.saturating_add(cmds);
            return if end <= s.size && end <= 65536 { end } else { eh.min(s.size) };
        }
        0
    }

    /// Can this address hold a program text (not headers, linker tables, relocations, or unwind data)?
    pub fn can_hold_text(&self, a: u64) -> bool {
        if a == 0 {
            return false;
        }
        if matches!(self.format.as_str(), "ELF" | "PE" | "Mach-O") && self.sections.iter().any(|s| s.mapped) {
            return self.sections_at(a).any(|s| {
                (matches!(s.kind, "read_only_data" | "strings") || matches!(s.name.as_str(), ".data.rel.ro" | "__const"))
                    && !matches!(
                        s.name.as_str(),
                        ".eh_frame" | ".eh_frame_hdr" | ".got" | ".got.plt" | ".interp" | ".dynamic" | ".plt" | ".plt.got" | ".plt.sec" | "__eh_frame" | "__unwind_info" | "__got" | "__auth_got"
                    )
            });
        }
        if let Some(s) = self.segment_at(a) {
            if a - s.addr < self.header_end(s) {
                return false;
            }
        }
        true
    }

    /// Can this address hold a global object (not headers, code, linker tables, relocations, or unwind data)?
    pub fn can_hold_global(&self, a: u64) -> bool {
        if a == 0 || self.is_code(a) || self.segment_at(a).is_none() { return false; }
        if matches!(self.format.as_str(), "ELF" | "PE" | "Mach-O") && self.sections.iter().any(|s| s.mapped) {
            return self.sections_at(a).any(|s| matches!(s.kind, "data" | "uninitialized_data" | "read_only_data" | "strings")
                && !matches!(s.name.as_str(), ".eh_frame" | ".eh_frame_hdr" | ".got" | ".got.plt" | ".interp" | ".dynamic" | ".plt" | ".plt.got" | ".plt.sec" | ".init_array" | ".fini_array" | ".preinit_array" | ".ctors" | ".dtors" | ".relro_padding" | "__eh_frame" | "__unwind_info" | "__got" | "__auth_got"));
        }
        self.segment_at(a).is_none_or(|s| a - s.addr >= self.header_end(s))
    }

    /// Is this the address of read-only data in a section of its own?
    pub fn is_table(&self, a: u64) -> bool {
        a >= 0x1000
            && self.kind != "raw_code"
            && self
                .sections_at(a)
                .any(|s| matches!(s.kind, "read_only_data" | "strings") || matches!(s.name.as_str(), ".data.rel.ro" | "__const"))
            && !self.is_writable(a)
    }

    /// The table an address leads to. Compilers fold the lower bound of an index into the address,
    /// which can then point a little before the section that starts with the table.
    pub fn table_near(&self, a: u64) -> Option<u64> {
        if self.is_table(a) {
            return Some(a);
        }
        if self.sections_at(a).next().is_some() {
            return None;
        }
        let i = self.sections.partition_point(|s| s.addr <= a);
        self.sections[i..]
            .iter()
            .take_while(|s| s.addr.saturating_sub(a) <= 64)
            .find(|s| s.mapped && s.addr > a && self.is_table(s.addr))
            .map(|s| s.addr)
    }

    /// Can the program itself change this memory?
    pub fn is_writable(&self, a: u64) -> bool {
        self.segment_at(a).is_some_and(|s| s.write) && !self.constant.iter().any(|c| a >= c.0 && a - c.0 < c.1)
    }

    fn in_data_section(&self, a: u64) -> bool {
        self.sections_at(a).any(|s| !s.exec)
    }

    pub fn bytes(&self, a: u64, n: usize) -> Option<&[u8]> {
        let s = self.segment_at(a)?;
        let o = usize::try_from(a - s.addr).ok()?;
        s.data.get(o..o.checked_add(n)?)
    }

    pub(crate) fn write(&mut self, a: u64, v: u64, n: usize) {
        /// Relocations may lie behind what the file holds of a segment, but its size is only a claim.
        const BEYOND: usize = 256 << 20;
        let big = self.big;
        for s in &mut self.segments {
            if a >= s.addr && a - s.addr < s.size {
                let Some(end) = usize::try_from(a - s.addr).ok().and_then(|o| o.checked_add(n)) else { return };
                let o = end - n;
                let more = end.saturating_sub(s.data.len());
                if more > 0 && end as u64 <= s.size && more <= BEYOND - self.filled {
                    s.data.resize(end, 0);
                    self.filled += more;
                }
                if let Some(d) = s.data.get_mut(o..o + n) {
                    let le = v.to_le_bytes();
                    for (i, b) in d.iter_mut().enumerate() {
                        *b = if big { le[n - 1 - i] } else { le[i] };
                    }
                }
                return;
            }
        }
    }

    pub fn read(&self, a: u64, n: usize) -> Option<u64> {
        let b = self.bytes(a, n)?;
        let mut v = 0u64;
        for i in 0..n {
            v = v << 8 | b[if self.big { i } else { n - 1 - i }] as u64;
        }
        Some(v)
    }

    fn ptr(&self) -> usize {
        (self.bits / 8) as usize
    }

    /// A NUL terminated, printable string that starts exactly at `a`.
    pub fn string_at(&self, a: u64, min: usize) -> Option<String> {
        let s = self.segment_at(a)?;
        let o = (a - s.addr) as usize;
        let d = s.data.get(o..)?;
        let n = d.iter().take(4096).position(|&c| c == 0)?;
        let t = std::str::from_utf8(&d[..n]).ok()?;
        let ok = |c: char| !c.is_control() || matches!(c, '\n' | '\t' | '\r' | '\x1b');
        (t.chars().count() >= min && t.chars().all(ok)).then(|| t.to_string())
    }

    /// A NUL-terminated, printable UTF-16 string (ASCII range) starting at 2-byte aligned `a`.
    pub fn wide_string_at(&self, a: u64, min: usize) -> Option<String> {
        if a & 1 != 0 {
            return None;
        }
        let s = self.segment_at(a)?;
        let o = (a - s.addr) as usize;
        let d = s.data.get(o..)?;
        let mut out = String::new();
        for chunk in d.chunks_exact(2).take(2048) {
            let u = if self.big { u16::from_be_bytes([chunk[0], chunk[1]]) } else { u16::from_le_bytes([chunk[0], chunk[1]]) };
            if u == 0 {
                return (out.len() >= min).then_some(out);
            }
            if u > 0x7e || (u < 0x20 && !matches!(u as u8, b'\t' | b'\n' | b'\r')) {
                return None;
            }
            out.push(u as u8 as char);
        }
        None
    }

    pub fn seed(&mut self, addr: u64, name: Option<String>, size: Option<u64>, source: &'static str) {
        let thumb_bit = addr & 1 == 1;
        let addr = if self.arch == "arm" { addr & !1 } else { addr };
        let header = self.format == "Mach-O" && name.as_deref().is_some_and(|n| n.contains("_mh_") && n.ends_with("_header"));
        if !self.is_code(addr) || header {
            return;
        }
        if self.arch == "arm" {
            if self.format == "ELF" {
                match source {
                    "symbol" | "init_array" => {
                        self.arm_symbols.entry(addr).or_insert(thumb_bit);
                    }
                    "entry_point" if self.kind != "shared_library" => {
                        self.arm_symbols.entry(addr).or_insert(thumb_bit);
                    }
                    // An exported label without a type has no Thumb bit, so only a set bit says something.
                    "export" | "entry_point" | "user_entry" | "prologue" if thumb_bit => {
                        self.arm_symbols.entry(addr).or_insert(true);
                    }
                    _ => {}
                }
            } else if thumb_bit {
                self.thumb.insert(addr, true);
            }
        }
        let size = size.filter(|&s| s > 0);
        let e = self.seeds.entry(addr).or_insert(Seed { name: None, size: None, source });
        if e.name.is_none() {
            e.name = name.filter(|n| !n.is_empty());
        }
        e.size = e.size.or(size);
    }
}

/// (display name, language id, supported)
fn language(arch: Architecture, big: bool, format: BinaryFormat) -> (&'static str, Option<&'static str>) {
    use Architecture::*;
    let pick = |le: &'static str, be: &'static str| Some(if big { be } else { le });
    match arch {
        X86_64 => ("x86_64", Some("x86:LE:64:default")),
        X86_64_X32 => ("x86_64-x32", Some("x86:LE:64:compat32")),
        I386 => ("x86", Some("x86:LE:32:default")),
        Aarch64 if format == BinaryFormat::MachO => ("aarch64", Some("AARCH64:LE:64:AppleSilicon")),
        Aarch64 => ("aarch64", pick("AARCH64:LE:64:v8A", "AARCH64:BE:64:v8A")),
        Aarch64_Ilp32 => ("aarch64-ilp32", pick("AARCH64:LE:32:ilp32", "AARCH64:BE:32:ilp32")),
        Arm => ("arm", pick("ARM:LE:32:v8", "ARM:BE:32:v8")),
        Riscv32 => ("riscv32", Some("RISCV:LE:32:default")),
        Riscv64 => ("riscv64", Some("RISCV:LE:64:default")),
        Mips => ("mips", pick("MIPS:LE:32:default", "MIPS:BE:32:default")),
        Mips64 => ("mips64", pick("MIPS:LE:64:default", "MIPS:BE:64:default")),
        Mips64_N32 => ("mips64-n32", pick("MIPS:LE:64:64-32addr", "MIPS:BE:64:64-32addr")),
        PowerPc => ("powerpc", pick("PowerPC:LE:32:default", "PowerPC:BE:32:default")),
        PowerPc64 => ("powerpc64", pick("PowerPC:LE:64:A2ALT", "PowerPC:BE:64:A2ALT")),
        Sparc | Sparc32Plus => ("sparc", Some("sparc:BE:32:default")),
        Sparc64 => ("sparc64", Some("sparc:BE:64:default")),
        LoongArch32 => ("loongarch32", Some("Loongarch:LE:32:ilp32f")),
        LoongArch64 => ("loongarch64", Some("Loongarch:LE:64:lp64d")),
        M68k => ("m68k", Some("68000:BE:32:default")),
        Avr => ("avr", Some("avr8:LE:16:extended")),
        Msp430 => ("msp430", Some("TI_MSP430:LE:16:default")),
        Bpf | Sbf => ("bpf", pick("eBPF:LE:64:default", "eBPF:BE:64:default")),
        Hexagon => ("hexagon", Some("Hexagon:LE:32:default")),
        Hppa => ("hppa", Some("pa-risc:BE:32:default")),
        SuperH => ("superh", pick("SuperH4:LE:32:default", "SuperH4:BE:32:default")),
        TriCore => ("tricore", Some("tricore:LE:32:default")),
        Xtensa => ("xtensa", pick("Xtensa:LE:32:default", "Xtensa:BE:32:default")),
        S390x => ("s390x", None),
        Wasm32 => ("wasm32", None),
        Wasm64 => ("wasm64", None),
        Alpha => ("alpha", None),
        Ia64 => ("ia64", None),
        Csky => ("csky", None),
        _ => ("unknown", None),
    }
}

fn section_kind(k: SectionKind) -> &'static str {
    match k {
        SectionKind::Text => "code",
        SectionKind::Data => "data",
        SectionKind::ReadOnlyData | SectionKind::ReadOnlyDataWithRel => "read_only_data",
        SectionKind::ReadOnlyString => "strings",
        SectionKind::UninitializedData => "uninitialized_data",
        SectionKind::Tls | SectionKind::UninitializedTls | SectionKind::TlsVariables => "thread_local",
        SectionKind::Debug | SectionKind::DebugString => "debug",
        SectionKind::Linker => "linker",
        SectionKind::Note => "note",
        SectionKind::Metadata => "metadata",
        _ => "other",
    }
}

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

pub fn load(data: &[u8], specs: &Specs, o: &LoadOptions) -> Result<Loaded> {
    if let Some(slices) = fat_slices(data) {
        let names: Vec<&str> = slices.iter().map(|s| s.0.as_str()).collect();
        let Some((name, off, len)) = pick_slice(&slices, o.slice) else { bail!("no such slice; this file has: {}", names.join(", ")) };
        let inner = data.get(*off..off + len).context("truncated universal binary")?;
        let mut r = load(inner, specs, &LoadOptions { slice: None, ..*o })?;
        if let Loaded::Program(p) = &mut r {
            p.notes.push(format!("universal binary with slices {}; analysed {name}", names.join(", ")));
        }
        return Ok(r);
    }
    if let Ok(ar) = object::read::archive::ArchiveFile::parse(data) {
        let mut members = Vec::new();
        for m in ar.members().flatten() {
            let (name, d) = (lossy(m.name()), m.data(data).unwrap_or(&[]));
            if o.member == Some(name.as_str()) {
                return load(d, specs, &LoadOptions { member: None, ..*o });
            }
            members.push((name, d.len()));
        }
        if let Some(m) = o.member {
            bail!("the archive has no member '{m}'");
        }
        return Ok(match load_library(&ar, data, &members, specs, o) {
            Some(p) => Loaded::Program(Box::new(p)),
            None => Loaded::Archive(members),
        });
    }
    if let Ok(f) = object::File::parse(data) {
        return Ok(Loaded::Program(Box::new(load_object(&f, data, specs, o)?)));
    }
    if o.arch.is_none() {
        if let Some(p) = crate::dos::load(data, specs, o) {
            return Ok(Loaded::Program(Box::new(p?)));
        }
    }
    match o.arch {
        Some(a) => Ok(Loaded::Program(Box::new(load_raw(data, specs, a, o)?))),
        None => Ok(Loaded::Data),
    }
}

/// All object files of a static library as one program. `None` if it holds no code to read, or more than
/// the address space of its processor takes.
fn load_library(ar: &object::read::archive::ArchiveFile, data: &[u8], members: &[(String, usize)], specs: &Specs, o: &LoadOptions) -> Option<Program> {
    let mut names = Vec::new();
    let mut files: Vec<object::File> = Vec::new();
    let mut others = 0;
    for m in ar.members().flatten() {
        let Some(f) = m.data(data).ok().and_then(|d| object::File::parse(d).ok()) else { continue };
        if f.kind() != ObjectKind::Relocatable || f.format() == BinaryFormat::Wasm {
            continue;
        }
        if files.first().is_some_and(|x| (x.format(), x.architecture(), x.is_little_endian()) != (f.format(), f.architecture(), f.is_little_endian())) {
            others += 1;
            continue;
        }
        names.push(lossy(m.name()));
        files.push(f);
    }
    let first = files.first()?;
    let mut p = header(first, data, specs, o).ok()?;
    p.kind = "archive";
    p.members = members.to_vec();
    let (mut p, bases) = link(&files, p, o).ok()?;
    if others > 0 {
        p.notes.push(format!("{others} files in this library are for another processor and were left out"));
    }
    // Say which file a section is from. Symbol tables and the like have no address to tell them apart.
    let mut owner = BTreeMap::new();
    for (name, sections) in names.iter().zip(&bases) {
        owner.extend(sections.values().map(|a| (*a, name)));
    }
    p.sections.retain(|s| owner.contains_key(&s.addr));
    for s in &mut p.sections {
        s.name = format!("{}:{}", owner[&s.addr], s.name);
    }
    Some(p)
}

fn pick_slice<'a>(slices: &'a [(String, usize, usize)], want: Option<&str>) -> Option<&'a (String, usize, usize)> {
    let find = |n: &str| slices.iter().find(|s| s.0 == n);
    match want {
        Some("arm64") => find("aarch64"),
        Some(w) => find(w),
        None => find("aarch64").or_else(|| find("x86_64")).or(slices.first()),
    }
}

/// The object file inside a universal binary or archive, or the file itself.
pub fn object_bytes<'a>(data: &'a [u8], o: &LoadOptions) -> Option<&'a [u8]> {
    if let Some(s) = fat_slices(data) {
        let (_, off, len) = pick_slice(&s, o.slice)?;
        return data.get(*off..off + len);
    }
    if let Ok(ar) = object::read::archive::ArchiveFile::parse(data) {
        let m = ar.members().flatten().find(|m| Some(lossy(m.name()).as_str()) == o.member)?;
        return m.data(data).ok();
    }
    Some(data)
}

fn fat_slices(data: &[u8]) -> Option<Vec<(String, usize, usize)>> {
    use object::read::macho::{FatArch, MachOFatFile32, MachOFatFile64};
    fn collect<A: FatArch>(arches: &[A]) -> Vec<(String, usize, usize)> {
        arches
            .iter()
            .map(|a| {
                let (off, len) = a.file_range();
                (language(a.architecture(), false, BinaryFormat::MachO).0.to_string(), off as usize, len as usize)
            })
            .collect()
    }
    // Java class files share the magic number; a real universal binary has few slices.
    let count = u32::from_be_bytes(data.get(4..8)?.try_into().ok()?);
    if count == 0 || count > 32 {
        return None;
    }
    if let Ok(f) = MachOFatFile32::parse(data) {
        return Some(collect(f.arches()));
    }
    MachOFatFile64::parse(data).ok().map(|f| collect(f.arches()))
}

fn load_raw(data: &[u8], specs: &Specs, arch: &str, o: &LoadOptions) -> Result<Program> {
    let id = specs.resolve(arch)?;
    let l = &specs.languages[&id];
    let (format, segments, fw_entries) = match crate::firmware::parse_container(data) {
        Some(fw) => (fw.format.to_string(), fw.segments, fw.entries),
        None => (
            "raw".to_string(),
            vec![Segment { addr: o.base, size: data.len() as u64, data: data.to_vec(), write: false, exec: true }],
            Vec::new(),
        ),
    };
    let primary_base = segments.first().map_or(o.base, |s| s.addr);
    let mut p = Program {
        format,
        kind: "raw_code",
        os: "none".into(),
        arch: id.split(':').next().unwrap_or("").to_ascii_lowercase(),
        bits: l.size.max(8),
        big: l.big,
        compiler: specs.compiler(&id, "default")?.to_string(),
        segments,
        stripped: true,
        ..Default::default()
    };
    let cortex = id.contains("Cortex") || id.contains("v8-m");
    p.language = Some(id);
    for &e in o.entries {
        p.seed(e, None, None, "user_entry");
        p.entries.push(e);
    }
    for e in fw_entries {
        p.seed(e, None, None, "entry_point");
        if !p.entries.contains(&e) {
            p.entries.push(e);
        }
    }
    if cortex && o.entries.is_empty() && p.entries.is_empty() {
        // ARMv7-M vector table: initial stack pointer, then handlers with bit 0 set.
        let sp = p.read(primary_base, 4).unwrap_or(0);
        if (0x1000_0000..0x4000_0000).contains(&sp) {
            for i in 1..256u64 {
                let Some(v) = p.read(primary_base + 4 * i, 4) else { break };
                if v == 0 {
                    continue;
                }
                if v & 1 == 0 || !p.is_code(v & !1) {
                    break;
                }
                p.seed(v, (i == 1).then(|| "reset_handler".to_string()), None, "vector_table");
                if i == 1 {
                    p.entries.push(v & !1);
                }
            }
        }
    }
    if o.scan_prologues {
        scan_prologues(&mut p);
    }
    if p.seeds.is_empty() {
        p.seed(primary_base, None, None, "blob_start");
        p.entries.push(primary_base);
    }
    Ok(p)
}

/// What the file says about itself, before its contents are looked at.
fn header(f: &object::File, data: &[u8], specs: &Specs, o: &LoadOptions) -> Result<Program> {
    let format = f.format();
    let big = !f.is_little_endian();
    let (arch, lang) = language(f.architecture(), big, format);
    let mut p = Program {
        format: match format {
            BinaryFormat::Elf => "ELF",
            BinaryFormat::Pe => "PE",
            BinaryFormat::Coff => "COFF",
            BinaryFormat::MachO => "Mach-O",
            BinaryFormat::Wasm => "WebAssembly",
            BinaryFormat::Xcoff => "XCOFF",
            _ => "unknown",
        }
        .into(),
        kind: match f.kind() {
            ObjectKind::Executable => "executable",
            ObjectKind::Dynamic if format == BinaryFormat::Elf && is_program(data, big).unwrap_or(false) => "executable",
            ObjectKind::Dynamic => "shared_library",
            ObjectKind::Relocatable => "relocatable_object",
            ObjectKind::Core => "core_dump",
            // A plug-in for macOS (MH_BUNDLE), such as a Python module.
            _ if format == BinaryFormat::MachO && data.get(12..16).is_some_and(|k| k[if big { 3 } else { 0 }] == 8) => "shared_library",
            _ => "unknown",
        },
        arch: arch.into(),
        // An object file for Windows has no header that tells it, only the processor.
        bits: if f.is_64() || format == BinaryFormat::Coff && matches!(arch, "x86_64" | "aarch64") { 64 } else { 32 },
        big,
        hard_float: arm_hard_float(f, big),
        pic: match f {
            object::File::Elf32(_) | object::File::Elf64(_) => f.kind() == ObjectKind::Dynamic,
            object::File::MachO32(_) | object::File::MachO64(_) => matches!(arch, "x86_64" | "aarch64"),
            object::File::Pe32(x) => pe_has_relocs(x),
            object::File::Pe64(x) => pe_has_relocs(x),
            _ => false,
        },
        language: lang.map(String::from),
        ..Default::default()
    };
    p.os = os_name(f, data);
    if let Some(a) = o.arch {
        p.language = Some(specs.resolve(a)?);
    }
    if arch == "avr" || arch == "msp430" {
        p.bits = 16;
    }
    let want = match (format, arch) {
        (BinaryFormat::Pe | BinaryFormat::Coff, _) => "windows",
        _ => "gcc",
    };
    if let Some(l) = &p.language {
        p.compiler = specs.compiler(l, want)?.to_string();
    }
    Ok(p)
}

/// True only when an ARM ELF file explicitly declares the VFP hard-float ABI.
fn arm_hard_float(f: &object::File, big: bool) -> bool {
    if f.format() != BinaryFormat::Elf || f.architecture() != Architecture::Arm {
        return false;
    }
    if let object::FileFlags::Elf { e_flags, .. } = f.flags() {
        const EF_ARM_ABI_FLOAT_SOFT: u32 = 0x200;
        const EF_ARM_ABI_FLOAT_HARD: u32 = 0x400;
        if e_flags.0 & EF_ARM_ABI_FLOAT_HARD != 0 {
            return true;
        }
        if e_flags.0 & EF_ARM_ABI_FLOAT_SOFT != 0 {
            return false;
        }
    }
    // Relocatable objects leave e_flags float bits zero; check Tag_ABI_VFP_args in .ARM.attributes.
    let Some(data) = f.section_by_name(".ARM.attributes").and_then(|s| s.data().ok()) else { return false };
    arm_attr_vfp_args(data, big) == Some(1)
}

fn arm_attr_vfp_args(data: &[u8], big: bool) -> Option<u64> {
    if data.first() != Some(&b'A') {
        return None;
    }
    let u32_at = |b: &[u8]| -> Option<usize> {
        let a: [u8; 4] = b.get(..4)?.try_into().ok()?;
        Some(if big { u32::from_be_bytes(a) } else { u32::from_le_bytes(a) } as usize)
    };
    let uleb = |b: &[u8], p: &mut usize| -> Option<u64> {
        let (mut v, mut sh) = (0u64, 0u32);
        for _ in 0..10 {
            let x = *b.get(*p)?;
            *p += 1;
            v |= u64::from(x & 0x7f) << sh;
            if x & 0x80 == 0 {
                return Some(v);
            }
            sh += 7;
        }
        None
    };
    let mut pos = 1usize;
    while pos + 4 <= data.len() {
        let len = u32_at(&data[pos..])?;
        if len < 5 || pos.checked_add(len)? > data.len() {
            break;
        }
        let sub = &data[pos..pos + len];
        pos += len;
        let nul = sub[4..].iter().position(|&b| b == 0)?;
        if &sub[4..4 + nul] != b"aeabi" {
            continue;
        }
        let mut s = 4 + nul + 1;
        while s + 5 <= sub.len() {
            let tag = sub[s];
            let slen = u32_at(&sub[s + 1..])?;
            if slen < 5 || s.checked_add(slen)? > sub.len() {
                break;
            }
            if tag == 1 {
                let list = &sub[s + 5..s + slen];
                let mut i = 0;
                while i < list.len() {
                    let attr = uleb(list, &mut i)?;
                    if attr == 32 {
                        let _ = uleb(list, &mut i)?;
                    }
                    if matches!(attr, 4 | 5 | 32) || (attr > 32 && attr % 2 == 1) {
                        let z = list[i..].iter().position(|&b| b == 0)?;
                        i += z + 1;
                    } else {
                        let val = uleb(list, &mut i)?;
                        if attr == 28 {
                            return Some(val);
                        }
                    }
                }
            }
            s += slen;
        }
    }
    None
}

/// Whether an ELF file of the kind for libraries is a program that can be loaded at any address.
///
/// Linkers mark most of them (DF_1_PIE). Otherwise it is one if it asks for the dynamic linker and has no
/// name for other programs to find it by, as the C library has, which can be started too.
fn is_program(data: &[u8], big: bool) -> Option<bool> {
    let n = |at: u64, size: usize| -> Option<u64> {
        let at = usize::try_from(at).ok()?;
        let b = data.get(at..at.checked_add(size)?)?;
        let add = |v: u64, x: &u8| v << 8 | *x as u64;
        Some(if big { b.iter().fold(0, add) } else { b.iter().rev().fold(0, add) })
    };
    let wide = *data.get(4)? == 2;
    let word = if wide { 8 } else { 4 };
    let (table, size, count) = if wide { (n(32, 8)?, n(54, 2)?, n(56, 2)?) } else { (n(28, 4)?, n(42, 2)?, n(44, 2)?) };
    let (mut linker, mut name) = (false, false);
    for i in 0..count {
        let at = table.checked_add(i * size)?;
        match n(at, 4)? {
            3 => linker = true, // PT_INTERP
            2 => {
                // PT_DYNAMIC
                let (from, length) = if wide { (n(at + 8, 8)?, n(at + 32, 8)?) } else { (n(at + 4, 4)?, n(at + 16, 4)?) };
                for j in 0..length / (2 * word) {
                    let entry = from.checked_add(j * 2 * word)?;
                    match (n(entry, word as usize)?, n(entry + word, word as usize)?) {
                        (0, _) => break,
                        (14, _) => name = true,
                        (0x6fff_fffb, flags) if flags & 0x0800_0000 != 0 => return Some(true),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    Some(linker && !name)
}

/// The name as the source has it: compilers for macOS put an underscore in front.
fn clean(f: &object::File, name: &str) -> String {
    if f.format() == BinaryFormat::MachO { name.strip_prefix('_').unwrap_or(name) } else { name }.to_string()
}

/// Takes over sections and symbols. `chosen`: for files that are not linked yet, where every global name
/// is defined. `more`: a second symbol table for the same file, whose names count where the file itself has none.
/// Returns how many functions have a name in the file and in that table, and the table of contents on PowerPC.
fn describe(
    f: &object::File, p: &mut Program, bases: &BTreeMap<usize, u64>, chosen: Option<&BTreeMap<String, u64>>, more: Option<&object::File>,
) -> (usize, usize, Option<u64>) {
    let relocatable = chosen.is_some();
    let arch = p.arch.clone();
    for s in f.sections() {
        let name = s.name().unwrap_or("?").to_string();
        if name.is_empty() {
            continue;
        }
        let (write, exec) = section_perms(&s);
        let addr = bases.get(&s.index().0).copied().unwrap_or(s.address());
        p.sections.push(Section {
            addr: if s.kind() == SectionKind::Debug { 0 } else { addr },
            size: s.size(),
            kind: section_kind(s.kind()),
            write,
            exec,
            entropy: crate::blob::entropy(s.data().unwrap_or(&[])),
            mapped: match s.flags() {
                object::SectionFlags::Elf { sh_flags, .. } => sh_flags.0 & object::elf::SHF_ALLOC.0 != 0,
                _ => s.kind() != SectionKind::Debug,
            },
            name,
        });
    }

    // Symbols.
    let sym_addr = |s: &object::Symbol| -> u64 {
        match (relocatable, s.section_index()) {
            (true, Some(i)) => {
                let base = f.section_by_index(i).map_or(0, |x| x.address());
                bases.get(&i.0).copied().unwrap_or(0) + s.address().wrapping_sub(base)
            }
            _ => s.address(),
        }
    };
    let opd = descriptors(f, p);
    let (mut text_symbols, mut more_symbols) = (0, 0);
    let mut toc = None;
    let own = f.symbols().chain(f.dynamic_symbols()).map(|s| (s, false));
    for (s, more) in own.chain(more.into_iter().flat_map(|m| m.symbols()).map(|s| (s, true))) {
        let Ok(name) = s.name() else { continue };
        if arch == "arm" && matches!(s.section(), SymbolSection::Section(_)) {
            let kind = name.split('.').next().unwrap_or("");
            if kind == "$t" || kind == "$a" {
                let a = sym_addr(&s) & !1;
                if !more {
                    p.arm_mapping.insert(a, kind == "$t");
                } else if p.is_code(a) {
                    p.arm_mapping.entry(a).or_insert(kind == "$t");
                }
                continue;
            }
        }
        if !s.is_definition() || name.is_empty() || name.starts_with('$') {
            continue;
        }
        let mut a = sym_addr(&s);
        if s.is_global() && chosen.and_then(|c| c.get(&clean(f, name))).is_some_and(|c| *c != a) {
            continue; // the linker keeps one of several equal definitions
        }
        match name {
            "__global_pointer$" if arch.starts_with("riscv") && !(more && p.registers.iter().any(|r| r.0 == "gp")) => p.registers.push(("gp", a)),
            ".TOC." if !more || toc.is_none() => toc = Some(a),
            _ => {}
        }
        match s.kind() {
            SymbolKind::Text => {
                if let Some((oa, on)) = opd {
                    if a >= oa && a - oa < on {
                        toc = p.read(a.wrapping_add(8), 8).or(toc);
                        a = p.read(a, 8).unwrap_or(a);
                    }
                }
                if name.contains(".cold") {
                    continue; // out-of-line part of another function
                }
                if !more {
                    text_symbols += 1;
                } else if p.is_code(if arch == "arm" { a & !1 } else { a }) {
                    more_symbols += 1;
                }
                p.seed(a, Some(clean(f, name)), Some(s.size()), "symbol");
            }
            SymbolKind::Data | SymbolKind::Unknown | SymbolKind::Label if a != 0 => {
                if matches!(s.section(), SymbolSection::Section(_)) && !p.is_code(a) && (!more || p.segment_at(a).is_some()) {
                    // `stdout@GLIBC_2.2.5`: the linker notes the version of a variable it copies from a library.
                    let name = if f.format() == BinaryFormat::Elf { name.split('@').next().unwrap_or(name) } else { name };
                    let object = p.objects.entry(a).or_insert((clean(f, name), s.size()));
                    // A label of the linker, such as `__fini_array_end`, says less than a variable there.
                    if object.1 == 0 && s.size() > 0 {
                        *object = (clean(f, name), s.size());
                    }
                }
            }
            _ => {}
        }
    }
    (text_symbols, more_symbols, toc)
}

/// The largest table in `.gnu_debugdata` that is unpacked, and the most memory that its blocks may ask for (`xz -9`).
const DEBUGDATA_LIMIT: usize = 64 << 20;

/// The most memory that a block of an xz file asks for. The reader reserves it before it looks at the data.
/// This follows only the sizes in the file from block to block and leaves every other check to the reader.
pub(crate) fn xz_memory(data: &[u8]) -> Option<u64> {
    fn number(b: &[u8], at: &mut usize) -> Option<u64> {
        let mut v = 0;
        for i in 0..9 {
            let x = *b.get(*at)?;
            *at += 1;
            v |= u64::from(x & 0x7f) << (7 * i);
            if x & 0x80 == 0 {
                return Some(v);
            }
        }
        None
    }
    let check = match data.get(7)? & 15 {
        0 => 0,
        n => 4usize << ((n - 1) / 3),
    };
    let (mut at, mut most) = (12, 0);
    loop {
        let size = (usize::from(*data.get(at)?) + 1) * 4;
        if size == 4 {
            return Some(most); // the index, behind the last block
        }
        let header = data.get(at..at + size)?;
        let mut i = 2;
        for _ in 0..(header[1] >> 6).count_ones() {
            number(header, &mut i)?;
        }
        for _ in 0..=header[1] & 3 {
            let (filter, length) = (number(header, &mut i)?, number(header, &mut i)?);
            if filter == 0x21 {
                let n = u32::from(*header.get(i)?);
                most = most.max((2 | u64::from(n & 1)) << (n / 2 + 11).min(40));
            }
            i = i.checked_add(usize::try_from(length).ok()?)?;
        }
        at += size;
        loop {
            let kind = *data.get(at)?;
            let length = |i: usize| Some(usize::from(u16::from_be_bytes([*data.get(at + i)?, *data.get(at + i + 1)?])) + 1);
            at += match kind {
                0 => 1,
                1 | 2 => 3 + length(1)?,
                0x80..=0xbf => 5 + length(3)?,
                0xc0.. => 6 + length(3)?,
                _ => return None,
            };
            if kind == 0 {
                break;
            }
        }
        at = at.next_multiple_of(4) + check;
    }
}

fn unxz(data: &[u8], limit: usize) -> Result<Vec<u8>> {
    use std::io::Read;
    if xz_memory(data).context("it is damaged")? > DEBUGDATA_LIMIT as u64 {
        bail!("it asks for too much memory");
    }
    let mut out = Vec::new();
    lzma_rust2::XzReader::new(data, false).take(limit as u64 + 1).read_to_end(&mut out).context("it is damaged")?;
    if out.len() > limit {
        bail!("it is too large");
    }
    Ok(out)
}
/// Puts object files into one address space and connects them, as a linker would.
fn link(files: &[object::File], mut p: Program, o: &LoadOptions) -> Result<(Program, Vec<BTreeMap<usize, u64>>)> {
    let bases: Vec<_> = files.iter().map(|f| layout_sections(f, &mut p)).collect();
    // A strong definition wins over weak ones, and the first one over those behind it.
    let mut chosen: BTreeMap<String, u64> = BTreeMap::new();
    for weak in [false, true] {
        for (f, b) in files.iter().zip(&bases) {
            for s in f.symbols().filter(|s| s.is_global() && s.is_definition() && !s.is_common() && s.is_weak() == weak) {
                if let (Some(a), Ok(n)) = (defined_at(f, b, &s), s.name()) {
                    chosen.entry(clean(f, n)).or_insert(a);
                }
            }
        }
    }
    let mut named = 0;
    for (f, b) in files.iter().zip(&bases) {
        named += describe(f, &mut p, b, Some(&chosen), None).0;
    }
    p.sections.sort_by(|a, b| (a.addr, &a.name, a.size).cmp(&(b.addr, &b.name, b.size)));
    p.stripped = named == 0;
    relocate_objects(files, &mut p, &bases, &chosen);
    Ok((finish(p, o)?, bases))
}

/// Where big-endian 64-bit PowerPC keeps the descriptors that stand for functions: address and size.
fn descriptors(f: &object::File, p: &Program) -> Option<(u64, u64)> {
    f.section_by_name(".opd").filter(|_| p.arch == "powerpc64" && p.big).map(|s| (s.address(), s.size()))
}

/// The address of a symbol in a file that is not linked yet.
fn defined_at(f: &object::File, bases: &BTreeMap<usize, u64>, s: &object::Symbol) -> Option<u64> {
    let i = s.section_index()?;
    Some(bases.get(&i.0)? + s.address().wrapping_sub(f.section_by_index(i).ok()?.address()))
}

fn load_object(f: &object::File, data: &[u8], specs: &Specs, o: &LoadOptions) -> Result<Program> {
    let mut p = header(f, data, specs, o)?;
    let format = f.format();
    if f.kind() == ObjectKind::Relocatable && format != BinaryFormat::Wasm {
        return Ok(link(std::slice::from_ref(f), p, o)?.0);
    }
    let bases = load_segments(f, &mut p);
    // Fedora and Android strip their files, but keep the names of the local functions in a small packed ELF file.
    let packed = f.section_by_name(".gnu_debugdata").filter(|_| format == BinaryFormat::Elf);
    let unpacked = packed.map(|s| s.data().context("it is damaged").and_then(|d| unxz(d, DEBUGDATA_LIMIT)));
    let same = |x: &object::File| (x.format(), x.architecture(), x.endianness(), x.is_64()) == (format, f.architecture(), f.endianness(), f.is_64());
    let more = unpacked.as_ref().map(|u| match u {
        Ok(d) => object::File::parse(&**d).ok().filter(same).context("it is not for this file"),
        Err(e) => bail!("{e}"),
    });
    if let Some(Err(e)) = &more {
        p.notes.push(format!("the names of local functions in .gnu_debugdata are not used: {e}"));
    }
    let more = more.and_then(Result::ok);
    let (text_symbols, more_symbols, mut toc) = describe(f, &mut p, &bases, None, more.as_ref());
    p.sections.sort_by(|a, b| (a.addr, &a.name, a.size).cmp(&(b.addr, &b.name, b.size)));
    p.stripped = more_symbols == 0 && (text_symbols == 0 || f.symbols().next().is_none());
    let arch = p.arch.clone();
    let arch = arch.as_str();
    let clean = |n: &str| clean(f, n);

    // Imports, exports, relocations.
    let is_pe = format == BinaryFormat::Pe;
    if !is_pe {
        if let Ok(libs) = f.import_libraries() {
            p.libraries = libs.flatten().map(|l| lossy(l.name())).collect();
        }
    }
    match f {
        object::File::Pe32(x) => {
            pe_imports(x, &mut p);
            pe_relocations(x, &mut p);
            p.guard_check = pe_guard_check(x);
        }
        object::File::Pe64(x) => {
            pe_imports(x, &mut p);
            pe_relocations(x, &mut p);
        }
        object::File::MachO32(x) => macho_fixups(x, data, &mut p),
        object::File::MachO64(x) => macho_fixups(x, data, &mut p),
        _ => {}
    }
    if !is_pe {
        if let Ok(it) = f.imports() {
            for i in it.flatten() {
                let name = match i.name() {
                    object::read::NameOrOrdinal::Name(n) => clean(&lossy(n)),
                    object::read::NameOrOrdinal::Ordinal(n) => format!("ordinal_{n}"),
                };
                let lib = Some(lossy(i.library())).filter(|l| !l.is_empty());
                import(&mut p, lib, name);
            }
        }
    }
    let data_imports: BTreeSet<String> = f
        .dynamic_symbols()
        .chain(f.symbols())
        .filter(|s| s.is_undefined() && s.kind() == SymbolKind::Data)
        .filter_map(|s| s.name().ok().map(|n| clean(n)))
        .collect();
    for imp in &mut p.imports {
        if data_imports.contains(&imp.name) {
            imp.is_data = true;
        }
    }
    if format == BinaryFormat::Elf {
        elf_relocations(f, &mut p);
        if arch.starts_with("mips") {
            mips_got(f, &mut p);
        }
        if arch == "powerpc64" {
            if toc.is_none() {
                toc = f.section_by_name(".got").map(|s| s.address() + 0x8000);
            }
            p.registers.extend(toc.map(|t| ("r2", t)));
            p.self_register = Some("r12");
        }
    }
    if let Ok(it) = f.exports() {
        for e in it.flatten() {
            let name = match e.name() {
                object::read::NameOrOrdinal::Name(n) => clean(&lossy(n)),
                object::read::NameOrOrdinal::Ordinal(n) => format!("ordinal_{n}"),
            };
            if let object::read::ExportTarget::Address { address } = e.target() {
                let is_code = p.is_code(address & if arch == "arm" { !1 } else { !0 });
                if is_code {
                    p.seed(address, Some(name.clone()), None, "export");
                }
                p.exports.push(Export { name, addr: address, is_code });
            } else {
                p.exports.push(Export { name, addr: 0, is_code: false });
            }
        }
    }
    p.exports.sort_by(|a, b| (a.addr, &a.name).cmp(&(b.addr, &b.name)));
    p.exports.dedup_by(|a, b| a.addr == b.addr && a.name == b.name);

    // Function starts recorded for the unwinder or the dynamic linker survive stripping.
    match format {
        BinaryFormat::Elf => {
            eh_frame(f, &mut p);
            arm_exidx(f, &mut p);
            init_arrays(f, &mut p);
            go_pclntab(f, &mut p);
        }
        BinaryFormat::Pe => {
            pdata(f, &mut p);
            go_pclntab(f, &mut p);
        }
        BinaryFormat::MachO => {
            eh_frame(f, &mut p);
            macho_unwind_info(f, &mut p);
            go_pclntab(f, &mut p);
        }
        _ => {}
    }
    if f.entry() != 0 {
        let mut e = f.entry();
        if let Some((oa, on)) = descriptors(f, &p) {
            if e >= oa && e - oa < on {
                e = p.read(e, 8).unwrap_or(e);
            }
        }
        p.entries.push(if arch == "arm" { e & !1 } else { e });
        p.seed(e, None, None, "entry_point");
    }
    finish(p, o)
}

/// Processor conventions that have to be known before code can be read function by function.
fn conventions(p: &mut Program) {
    match p.arch.as_str() {
        // `mov reg, [esp]; ret`: how position independent 32-bit code learns its own address.
        "x86" => {
            let mut found = Vec::new();
            for g in p.segments.iter().filter(|g| g.exec) {
                for (o, w) in g.data.windows(4).enumerate() {
                    if w[0] == 0x8b && w[2] == 0x24 && w[3] == 0xc3 && w[1] & 0xc7 == 0x04 && w[1] != 0x24 {
                        let reg = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"][(w[1] >> 3) as usize];
                        found.push((g.addr + o as u64, format!("__x86.get_pc_thunk.{reg}")));
                    }
                }
            }
            for (a, n) in found {
                p.seed(a, Some(n), Some(4), "compiler_helper");
            }
        }
        // `auipc gp, hi; addi gp, gp, lo` in the start-up code.
        "riscv32" | "riscv64" if p.registers.is_empty() => {
            let gp = p.segments.iter().filter(|g| g.exec).find_map(|g| {
                let word = |o: usize| Some(u32::from_le_bytes(g.data.get(o..o + 4)?.try_into().unwrap()));
                (0..g.data.len()).step_by(2).find_map(|o| {
                    let (a, b) = (word(o)?, word(o + 4)?);
                    (a & 0xfff == 0x197 && b & 0xf_ffff == 0x1_8193).then(|| {
                        let at = g.addr + o as u64;
                        at.wrapping_add((a & 0xffff_f000) as i32 as i64 as u64).wrapping_add((b as i32 >> 20) as i64 as u64)
                    })
                })
            });
            p.registers.extend(gp.map(|g| ("gp", g)));
        }
        // After a call through a stub, the TOC pointer is reloaded from a stack slot the stub
        // wrote. It is the same value everywhere in a module, so the reload can be ignored.
        "powerpc64" => {
            let big = p.big;
            let (mut stubs, mut aliases) = (Vec::new(), BTreeMap::new());
            for g in p.segments.iter_mut().filter(|g| g.exec) {
                let word = |b: &[u8]| {
                    let b: [u8; 4] = b.try_into().unwrap();
                    if big { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) }
                };
                for o in (4..g.data.len() & !3).step_by(4) {
                    let (call, load) = (word(&g.data[o - 4..o]), word(&g.data[o..o + 4]));
                    let at = g.addr + o as u64;
                    // `addis r2, r12, hi; addi r2, r2, lo` sets up the TOC pointer.
                    if call >> 16 == 0x3c4c && load >> 16 == 0x3842 {
                        aliases.insert(at + 4, at - 4);
                    }
                    // `mtctr r12; bctr` after loading r12 from the TOC.
                    if call == 0x7d89_03a6 && load == 0x4e80_0420 && o >= 12 {
                        let start = (o - 16.min(o)..o - 4).step_by(4).find(|&k| {
                            let w = word(&g.data[k..k + 4]);
                            matches!(w, 0xf841_0018 | 0xf841_0028) || w >> 16 == 0x3d82 || w >> 16 == 0xe982
                        });
                        stubs.extend(start.map(|k| g.addr + k as u64));
                    }
                    if matches!(load, 0xe841_0018 | 0xe841_0028) && (call & 0xfc00_0003 == 0x4800_0001 || call == 0x4e80_0421) {
                        let nop = 0x6000_0000u32;
                        g.data[o..o + 4].copy_from_slice(&if big { nop.to_be_bytes() } else { nop.to_le_bytes() });
                    }
                }
            }
            p.stubs = stubs;
            p.aliases = aliases;
        }
        _ => {}
    }
}

/// Jumps through import slots in the middle of ordinary code, as Windows linkers place them.
fn scattered_stubs(p: &mut Program) {
    let slots: BTreeSet<u64> = p.imports.iter().flat_map(|i| i.slots.iter().copied()).collect();
    let mut found = Vec::new();
    for g in p.segments.iter().filter(|g| g.exec) {
        let word = |o: usize| g.data.get(o..o + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()));
        match p.arch.as_str() {
            "x86" | "x86_64" => {
                for o in (0..g.data.len().saturating_sub(5)).filter(|&o| g.data[o] == 0xff && g.data[o + 1] == 0x25) {
                    let at = g.addr + o as u64;
                    let v = word(o + 2).unwrap_or(0);
                    let slot = if p.bits == 64 { (at + 6).wrapping_add(v as i32 as i64 as u64) } else { v as u64 };
                    found.extend(slots.contains(&slot).then_some(at));
                }
            }
            // adrp x16, page; ldr x16, [x16, offset]; br x16
            "aarch64" => {
                for o in (0..g.data.len()).step_by(4).filter(|&o| word(o + 8) == Some(0xd61f_0200)) {
                    let (Some(a), Some(l)) = (word(o), word(o + 4)) else { continue };
                    if a & 0x9f00_001f == 0x9000_0010 && l & 0xffc0_03ff == 0xf940_0210 {
                        found.push(g.addr + o as u64);
                    }
                }
            }
            _ => {}
        }
    }
    p.stubs.extend(found);
}

fn finish(mut p: Program, o: &LoadOptions) -> Result<Program> {
    conventions(&mut p);
    scattered_stubs(&mut p);
    for &e in o.entries {
        p.seed(e, None, None, "user_entry");
        p.entries.push(e);
    }
    if o.scan_prologues {
        scan_prologues(&mut p);
    }
    // Give every import a stand-in address in unused space next to the program.
    p.imports.sort_by(|a, b| (&a.library, &a.name).cmp(&(&b.library, &b.name)));
    let need = 16 * (p.imports.len() as u64 + 1);
    let base = import_base(&p, need)?;
    for (i, imp) in p.imports.iter_mut().enumerate() {
        imp.addr = base + 16 * i as u64;
        imp.slots.sort_unstable();
        imp.slots.dedup();
    }
    let slots: Vec<(u64, u64)> = p.imports.iter().flat_map(|i| i.slots.iter().map(|s| (*s, i.addr))).collect();
    let n = p.ptr();
    for (s, a) in slots {
        p.write(s, a, n);
    }
    if p.arch == "arm" {
        if p.format == "ELF" {
            // Mapping symbols ($a, $t) say it for every address of a section that starts with one. A linker
            // that dropped those of its input files leaves only its own, for the stubs in between.
            let mapping: BTreeMap<u64, bool> = p.arm_mapping.iter().filter(|(&a, _)| p.is_code(a)).map(|(&a, &t)| (a, t)).collect();
            let (mapped, other): (Vec<&Section>, Vec<&Section>) = p.sections.iter().filter(|s| s.mapped && s.exec && s.size > 0).partition(|s| mapping.contains_key(&s.addr));
            let within = |s: &Section| (s.addr, s.addr.saturating_add(s.size));
            let mapped_ranges: Vec<(u64, u64)> = mapped.into_iter().map(within).collect();
            p.mapped = !mapped_ranges.is_empty() && other.into_iter().map(within).all(|(lo, hi)| p.seeds.range(lo..hi).next().is_none());
            let in_mapped = |a: u64| mapped_ranges.iter().any(|&(lo, hi)| a >= lo && a < hi);

            // Priority 1: function symbols (and executable entry point / init arrays).
            let mut known = mapping.clone();
            for (&a, &t) in &p.arm_symbols {
                known.entry(a).or_insert(t);
            }
            // Priority 2: relocated pointers (bit 0 set -> Thumb; bit 0 clear -> ARM only at a known function start).
            for raw in p.pointers.iter().copied().filter(|a| a & 1 == 1) {
                let a = raw & !1;
                if p.is_code(a) && !in_mapped(a) {
                    known.entry(a).or_insert(true);
                }
            }
            for raw in p.pointers.iter().copied().filter(|a| a & 1 == 0) {
                if p.seeds.contains_key(&raw) && p.is_code(raw) && !in_mapped(raw) {
                    known.entry(raw).or_insert(false);
                }
            }
            p.pointers = p.pointers.iter().map(|a| a & !1).collect();
            p.thumb.extend(&known);
            // Priority 3: unwind table and other seeds without an explicit state take the closest
            // known entry before them, or the closest known entry behind if there is none before.
            for a in p.seeds.keys().copied().collect::<Vec<_>>() {
                if p.thumb.contains_key(&a) {
                    continue;
                }
                if in_mapped(a) {
                    let on = mapping.range(..=a).next_back().is_some_and(|(_, &t)| t);
                    p.thumb.insert(a, on);
                } else {
                    let on = known.range(..a).next_back().or_else(|| known.range(a..).next()).is_some_and(|(_, &t)| t);
                    p.thumb.insert(a, on);
                    p.guessed.insert(a);
                }
            }
        } else {
            for a in p.pointers.iter().filter(|a| *a & 1 == 1).map(|a| a & !1).collect::<Vec<_>>() {
                if p.is_code(a) {
                    p.thumb.entry(a).or_insert(true);
                }
            }
            p.pointers = p.pointers.iter().map(|a| a & !1).collect();
        }
    }
    // Coalesce only contiguous pointer-aligned relocated slots so each range stays a clean array of pointers.
    let ptr = n as u64;
    p.reloc_slots.retain(|&(_, sz)| sz > 0 && ptr > 0 && sz % ptr == 0);
    p.reloc_slots.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(p.reloc_slots.len());
    for (a, sz) in p.reloc_slots.drain(..) {
        if let Some(last) = merged.last_mut() {
            let end = last.0.saturating_add(last.1);
            if a == end {
                last.1 = last.1.saturating_add(sz);
                continue;
            }
            if a < end {
                continue;
            }
        }
        merged.push((a, sz));
    }
    p.reloc_slots = merged;
    let is_reloc = |a: u64, relocs: &[(u64, u64)]| {
        let i = relocs.partition_point(|r| r.0 <= a);
        i > 0 && a - relocs[i - 1].0 < relocs[i - 1].1
    };
    const LOADER_ONLY: &[&str] = &[".data.rel.ro", ".init_array", ".fini_array", ".dynamic", ".toc", "__const"];
    const GOT_SECTIONS: &[&str] = &[".got", "__got", "__auth_got"];
    let trim_hdr = |p: &Program, a: u64, sz: u64| -> Option<(u64, u64)> {
        if let Some(seg) = p.segment_at(a) {
            let hdr = seg.addr.saturating_add(p.header_end(seg));
            if a < hdr {
                let end = a.saturating_add(sz);
                return (end > hdr).then(|| (hdr, end - hdr));
            }
        }
        (sz > 0).then_some((a, sz))
    };
    let mut extra_const: Vec<(u64, u64)> = Vec::new();
    for s in &p.sections {
        if s.size == 0 || !s.mapped {
            continue;
        }
        if GOT_SECTIONS.contains(&s.name.as_str()) {
            // An unrelocated GOT slot holds 0 in the file and must not fold into a null pointer.
            if let Some(seg) = p.segment_at(s.addr) {
                let end = s.addr.saturating_add(s.size).min(seg.addr.saturating_add(seg.data.len() as u64));
                let mut run: Option<(u64, u64)> = None;
                let mut a = s.addr;
                while ptr > 0 && a.saturating_add(ptr) <= end {
                    if p.read(a, n).is_some_and(|v| v != 0) || is_reloc(a, &p.reloc_slots) {
                        match &mut run {
                            Some((_, sz)) => *sz += ptr,
                            None => run = Some((a, ptr)),
                        }
                    } else if let Some((ra, rsz)) = run.take() {
                        extra_const.extend(trim_hdr(&p, ra, rsz));
                    }
                    a += ptr;
                }
                if let Some((ra, rsz)) = run {
                    extra_const.extend(trim_hdr(&p, ra, rsz));
                }
            }
        } else if LOADER_ONLY.contains(&s.name.as_str()) || (!s.write && s.kind != "debug") {
            extra_const.extend(trim_hdr(&p, s.addr, s.size));
        }
    }
    p.constant.extend(extra_const);
    if p.arch.starts_with("riscv") {
        // `jalr` clears bit 0 of its target, which hides that the target is an import.
        let tables: Vec<(u64, u64)> = p.sections.iter().filter(|s| s.name == ".got.plt" || s.name == ".got").map(|s| (s.addr, s.size)).collect();
        for i in &p.imports {
            p.plain_slots.extend(i.slots.iter().filter(|s| tables.iter().any(|t| **s >= t.0 && **s - t.0 < t.1)));
        }
    }
    p.constant.extend(p.plain_slots.iter().map(|s| (*s, n as u64)));
    p.entries.sort_unstable();
    p.entries.dedup();
    p.libraries.sort();
    p.libraries.dedup();
    Ok(p)
}

fn import_base(p: &Program, need: u64) -> Result<u64> {
    let top = p.segments.iter().map(|s| s.addr.saturating_add(s.size)).max().unwrap_or(0);
    let limit = if p.bits >= 64 { u64::MAX } else { (1u64 << p.bits) - 1 };
    let base = (top | 0xffff).saturating_add(0x10001);
    if base.checked_add(need).is_some_and(|e| e <= limit) {
        return Ok(base);
    }
    let mut prev = 0x1000u64;
    for s in &p.segments {
        if s.addr > prev && s.addr - prev > need + 0x20 {
            return Ok((prev + 15) & !15);
        }
        prev = prev.max(s.addr.saturating_add(s.size));
    }
    if need > 16 {
        bail!("no free address space for {} imports", need / 16 - 1);
    }
    Ok(0)
}

/// Look up an ELF/COFF `.name` section or its Mach-O `__name` counterpart.
pub(crate) fn section_by_name<'a>(f: &'a object::File<'a>, name: &str) -> Option<object::Section<'a, 'a>> {
    f.section_by_name(name).or_else(|| name.strip_prefix('.').and_then(|s| f.section_by_name(&format!("__{s}"))))
}

fn os_name(f: &object::File, data: &[u8]) -> String {
    match f.format() {
        BinaryFormat::Pe => {
            let sub = match f {
                object::File::Pe32(x) => pe_subsystem(x.nt_headers()),
                object::File::Pe64(x) => pe_subsystem(x.nt_headers()),
                _ => 0,
            };
            if (10..=13).contains(&sub) { "uefi" } else { "windows" }
        }
        BinaryFormat::Coff => "windows",
        BinaryFormat::MachO => "darwin",
        BinaryFormat::Xcoff => "aix",
        BinaryFormat::Wasm => "wasm",
        BinaryFormat::Elf => match data.get(7) {
            Some(1) => "hpux",
            Some(2) => "netbsd",
            Some(6) => "solaris",
            Some(9) => "freebsd",
            Some(12) => "openbsd",
            _ if f.section_by_name(".interp").and_then(|s| s.data().ok()).is_some_and(|d| d.starts_with(b"/libexec/ld-elf.so")) => "freebsd",
            _ if f.section_by_name(".note.netbsd.ident").is_some() => "netbsd",
            _ if f.section_by_name(".note.openbsd.ident").is_some() => "openbsd",
            _ if f.section_by_name(".note.android.ident").is_some() => "android",
            _ if f.section_by_name(".interp").is_some() || f.section_by_name(".note.ABI-tag").is_some() => "linux",
            Some(3) => "linux",
            _ if f.kind() == ObjectKind::Dynamic => "linux",
            _ => "unspecified",
        },
        _ => "unspecified",
    }
    .into()
}

fn pe_subsystem<P: ImageNtHeaders>(h: &P) -> u16 {
    use object::read::pe::ImageOptionalHeader;
    h.optional_header().subsystem().0
}

fn section_perms(s: &object::Section) -> (bool, bool) {
    let exec = s.kind() == SectionKind::Text;
    let write = matches!(
        s.kind(),
        SectionKind::Data | SectionKind::UninitializedData | SectionKind::Tls | SectionKind::UninitializedTls
    );
    (write, exec)
}

fn load_segments(f: &object::File, p: &mut Program) -> BTreeMap<usize, u64> {
    for s in f.segments() {
        let perm = s.permissions();
        if s.size() == 0 || (!perm.readable() && !perm.writable() && !perm.executable()) {
            continue;
        }
        let data = s.data().unwrap_or(&[]).to_vec();
        p.segments.push(Segment { addr: s.address(), size: s.size(), data, write: perm.writable(), exec: perm.executable() });
    }
    p.segments.sort_by_key(|s| (s.addr, s.size));
    BTreeMap::new()
}

/// Object files are not laid out yet: give every loadable section its own address.
fn layout_sections(f: &object::File, p: &mut Program) -> BTreeMap<usize, u64> {
    let mut map = BTreeMap::new();
    let first = if p.bits <= 16 { 0x100 } else { 0x10_0000u64 };
    let mut next = p.segments.last().map_or(first, |s| s.addr + s.size + 16);
    for s in f.sections() {
        use SectionKind::*;
        let loaded = matches!(
            s.kind(),
            Text | Data | ReadOnlyData | ReadOnlyDataWithRel | ReadOnlyString | UninitializedData
        );
        if !loaded || s.size() == 0 {
            continue;
        }
        let align = s.align().clamp(16, 4096);
        next = next.div_ceil(align) * align;
        map.insert(s.index().0, next);
        let (write, exec) = section_perms(&s);
        p.segments.push(Segment { addr: next, size: s.size(), data: s.data().unwrap_or(&[]).to_vec(), write, exec });
        next += s.size() + 16;
    }
    map
}

fn import(p: &mut Program, library: Option<String>, name: String) -> usize {
    if let Some(indices) = p.import_index.get(&name) {
        for &i in indices {
            if library.is_none() || p.imports[i].library.is_none() || p.imports[i].library == library {
                if p.imports[i].library.is_none() {
                    p.imports[i].library = library;
                }
                return i;
            }
        }
    }
    let idx = p.imports.len();
    p.import_index.entry(name.clone()).or_default().push(idx);
    p.imports.push(Import { library, name, ..Default::default() });
    idx
}

/// `chosen`: where global names are defined.
fn relocate_objects(files: &[object::File], p: &mut Program, bases: &[BTreeMap<usize, u64>], chosen: &BTreeMap<String, u64>) {
    use object::SymbolIndex;
    // Slots for undefined symbols and GOT entries, in one synthetic segment.
    let undefined: Vec<BTreeMap<SymbolIndex, (String, bool)>> = files
        .iter()
        .map(|f| {
            f.symbols()
                .filter(|s| s.is_undefined() || s.is_common())
                .filter_map(|s| s.name().ok().filter(|n| !n.is_empty()).map(|n| (s.index(), (clean(f, n), s.kind() == SymbolKind::Data))))
                .filter(|(_, (n, _))| !chosen.contains_key(n))
                .collect()
        })
        .collect();
    let top = p.segments.iter().map(|s| s.addr.saturating_add(s.size)).max().unwrap_or(0x10_0000);
    let table = (top | 0xfff).saturating_add(1);
    let ptr = p.ptr().max(2) as u64;
    let mut names: BTreeMap<String, (u64, bool)> = BTreeMap::new();
    for (n, is_data) in undefined.iter().flat_map(BTreeMap::values) {
        let next = names.len() as u64;
        let entry = names.entry(n.clone()).or_insert((table + next * ptr, *is_data));
        entry.1 |= *is_data;
    }
    // Where a symbol is that one of the files defines.
    let place = |k: usize, i: SymbolIndex| -> Option<u64> {
        let (f, y) = (&files[k], files[k].symbol_by_index(i).ok()?);
        let global = (y.is_undefined() || y.is_global()).then(|| y.name().ok().and_then(|n| chosen.get(&clean(f, n)).copied())).flatten();
        global.or_else(|| defined_at(f, &bases[k], &y))
    };
    // Final import addresses must be known before relocating: mirror the scheme of `finish`.
    let mut got: BTreeMap<(usize, SymbolIndex), u64> = BTreeMap::new();
    let mut got_next = table + names.len() as u64 * ptr;
    let loaded = |k: usize| files[k].sections().filter(move |s| bases[k].contains_key(&s.index().0));
    for k in 0..files.len() {
        for s in loaded(k) {
            for (_, r) in s.relocations() {
                if let RelocationTarget::Symbol(i) = r.target() {
                    if is_got(&p.arch, &r) && !undefined[k].contains_key(&i) && !got.contains_key(&(k, i)) {
                        got.insert((k, i), got_next);
                        got_next += ptr;
                    }
                }
            }
        }
    }
    if got_next > table {
        p.segments.push(Segment { addr: table, size: got_next - table, data: vec![0; (got_next - table) as usize], write: false, exec: false });
    }
    let ext_base = import_base(p, 16 * (names.len() as u64 + 1)).unwrap_or(0);
    let ext: BTreeMap<&String, u64> = names.keys().enumerate().map(|(i, n)| (n, ext_base + 16 * i as u64)).collect();
    for (n, &(slot, is_data)) in &names {
        let i = import(p, None, n.clone());
        p.imports[i].slots.push(slot);
        p.imports[i].is_data |= is_data;
    }

    let mut skipped = 0;
    for k in 0..files.len() {
        for s in loaded(k) {
            let base = bases[k][&s.index().0];
            for (off, r) in s.relocations() {
                let at = base + off;
                let target = match r.target() {
                    RelocationTarget::Symbol(i) if is_got(&p.arch, &r) => {
                        undefined[k].get(&i).map(|(n, _)| names[n].0).or_else(|| got.get(&(k, i)).copied())
                    }
                    RelocationTarget::Symbol(i) => match undefined[k].get(&i) {
                        Some((n, _)) => ext.get(n).copied(),
                        None => place(k, i),
                    },
                    RelocationTarget::Section(i) => bases[k].get(&i.0).copied(),
                    _ => None,
                };
                let done = target.is_some_and(|t| apply(p, at, t, &r));
                if done && r.kind() == RelocationKind::Absolute && r.size() == p.bits as u8 {
                    p.reloc_slots.push((at, ptr));
                }
                if !done {
                    skipped += 1;
                }
            }
        }
    }
    for (&(k, i), a) in &got {
        if let Some(to) = place(k, i) {
            p.write(*a, to, ptr as usize);
            p.reloc_slots.push((*a, ptr));
        }
    }
    p.exports = files
        .iter()
        .zip(bases)
        .flat_map(|(f, b)| {
            f.symbols().filter(|s| s.is_global() && s.is_definition() && !s.is_common()).filter_map(move |s| {
                let (name, addr) = (clean(f, s.name().ok()?), defined_at(f, b, &s)?);
                (chosen.get(&name) == Some(&addr)).then(|| Export { name, addr, is_code: s.kind() == SymbolKind::Text })
            })
        })
        .collect();
    p.exports.sort_by(|a, b| (a.addr, &a.name).cmp(&(b.addr, &b.name)));
    p.notes.push("not linked yet: section addresses were assigned by binspec".into());
    if skipped > 0 {
        p.notes.push(format!("{skipped} relocations of unsupported types were not applied"));
    }
}

fn elf_type(r: &object::Relocation) -> u32 {
    match r.flags() {
        RelocationFlags::Elf { r_type, .. } => {
            r_type.0
        }
        _ => u32::MAX,
    }
}

fn is_got(arch: &str, r: &object::Relocation) -> bool {
    matches!(r.kind(), RelocationKind::GotRelative | RelocationKind::Got)
        || (arch == "x86_64" && matches!(elf_type(r), 41 | 42))
        || (arch == "aarch64" && matches!(elf_type(r), 311 | 312))
}

fn apply(p: &mut Program, at: u64, s: u64, r: &object::Relocation) -> bool {
    let bytes = (r.size() / 8) as usize;
    let mut a = r.addend();
    if p.arch == "aarch64" && matches!(r.flags(), RelocationFlags::Elf { .. }) {
        let Some(insn) = p.read(at, 4) else { return false };
        let v = s.wrapping_add(a as u64);
        let new = match elf_type(r) {
            282 | 283 => insn & 0xfc00_0000 | (v.wrapping_sub(at) >> 2) & 0x03ff_ffff,
            275 | 311 => {
                let d = ((v & !0xfff).wrapping_sub(at & !0xfff) as i64 >> 12) as u64;
                insn & 0x9f00_001f | (d & 3) << 29 | (d >> 2 & 0x7ffff) << 5
            }
            277 | 278 => insn & 0xffc0_03ff | (v & 0xfff) << 10,
            284 => insn & 0xffc0_03ff | (v & 0xfff) >> 1 << 10,
            285 => insn & 0xffc0_03ff | (v & 0xfff) >> 2 << 10,
            286 | 312 => insn & 0xffc0_03ff | (v & 0xfff) >> 3 << 10,
            299 => insn & 0xffc0_03ff | (v & 0xfff) >> 4 << 10,
            _ => return absolute(p, at, s, a, r, bytes),
        };
        p.write(at, new, 4);
        return true;
    }
    if !matches!(bytes, 1 | 2 | 4 | 8) {
        return false;
    }
    if r.has_implicit_addend() {
        let v = p.read(at, bytes).unwrap_or(0);
        let shift = 64 - 8 * bytes as u32;
        a = a.wrapping_add((v << shift) as i64 >> shift);
    }
    absolute(p, at, s, a, r, bytes)
}

fn absolute(p: &mut Program, at: u64, s: u64, a: i64, r: &object::Relocation, bytes: usize) -> bool {
    let v = s.wrapping_add(a as u64);
    let x86 = p.arch.starts_with("x86");
    let v = match r.kind() {
        RelocationKind::Absolute | RelocationKind::ImageOffset => v,
        RelocationKind::Relative | RelocationKind::PltRelative if x86 || bytes == 8 => v.wrapping_sub(at),
        RelocationKind::GotRelative => v.wrapping_sub(at),
        RelocationKind::Unknown if x86 && matches!(elf_type(r), 41 | 42) => v.wrapping_sub(at),
        _ => return false,
    };
    if !matches!(bytes, 1 | 2 | 4 | 8) {
        return false;
    }
    p.write(at, v, bytes);
    true
}

const SHT_RELR: u32 = object::elf::SHT_RELR.0;
const SHT_ANDROID_REL: u32 = 0x6000_0001;
const SHT_ANDROID_RELA: u32 = 0x6000_0002;
const SHT_ANDROID_RELR: u32 = 0x6fff_ff00;
const DT_ANDROID_REL: u64 = object::elf::DT_ANDROID_REL.0 as u64;
const DT_ANDROID_RELSZ: u64 = object::elf::DT_ANDROID_RELSZ.0 as u64;
const DT_ANDROID_RELA: u64 = object::elf::DT_ANDROID_RELA.0 as u64;
const DT_ANDROID_RELASZ: u64 = object::elf::DT_ANDROID_RELASZ.0 as u64;
const DT_RELR: u64 = object::elf::DT_RELR.0 as u64;
const DT_RELRSZ: u64 = object::elf::DT_RELRSZ.0 as u64;
const DT_ANDROID_RELR: u64 = object::elf::DT_ANDROID_RELR.0 as u64;
const DT_ANDROID_RELRSZ: u64 = object::elf::DT_ANDROID_RELRSZ.0 as u64;

const APS2_GROUPED_BY_INFO: i64 = 1;
const APS2_GROUPED_BY_OFFSET_DELTA: i64 = 2;
const APS2_GROUPED_BY_ADDEND: i64 = 4;
const APS2_GROUP_HAS_ADDEND: i64 = 8;

/// A few bytes can claim any number of relocations. The largest browsers have some hundred thousand;
/// this many, all in a damaged file, take seconds and about 100 MB.
const MAX_PACKED_RELOCS: usize = 4_000_000;
const MAX_PACKED_BYTES: u64 = 64 << 20;

fn read_sleb128(data: &[u8], pos: &mut usize) -> Option<i64> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    for _ in 0..10 {
        let b = *data.get(*pos)?;
        *pos += 1;
        result |= ((b & 0x7f) as u64) << shift;
        shift += 7;
        if b & 0x80 == 0 {
            if shift < 64 && b & 0x40 != 0 {
                result |= !0u64 << shift;
            }
            return Some(result as i64);
        }
    }
    None
}

/// Unpack Android APS2 dynamic relocations (`SHT_ANDROID_REL` / `SHT_ANDROID_RELA`).
pub(crate) fn decode_aps2(data: &[u8], is_rela: bool, budget: &mut usize, mut emit: impl FnMut(u64, u64, i64)) {
    if !data.starts_with(b"APS2") {
        return;
    }
    let mut pos = 4;
    let Some(total) = read_sleb128(data, &mut pos) else { return };
    if total <= 0 {
        return;
    }
    let mut remaining = total as u64;
    let Some(init_off) = read_sleb128(data, &mut pos) else { return };
    let mut r_offset = init_off as u64;
    let mut r_addend: i64 = 0;
    while remaining > 0 && *budget > 0 {
        let (Some(group_size), Some(flags)) = (read_sleb128(data, &mut pos), read_sleb128(data, &mut pos)) else { break };
        if group_size <= 0 || group_size as u64 > remaining || flags < 0 || (flags & !0xf) != 0 {
            break;
        }
        let by_info = flags & APS2_GROUPED_BY_INFO != 0;
        let by_offset = flags & APS2_GROUPED_BY_OFFSET_DELTA != 0;
        let by_addend = flags & APS2_GROUPED_BY_ADDEND != 0;
        let has_addend = flags & APS2_GROUP_HAS_ADDEND != 0;
        if !is_rela && has_addend {
            break;
        }
        let group_off_delta = if by_offset {
            let Some(d) = read_sleb128(data, &mut pos) else { break };
            d as u64
        } else {
            0
        };
        let group_info = if by_info {
            let Some(i) = read_sleb128(data, &mut pos) else { break };
            i as u64
        } else {
            0
        };
        if has_addend {
            if by_addend {
                let Some(d) = read_sleb128(data, &mut pos) else { break };
                r_addend = r_addend.wrapping_add(d);
            }
        } else {
            r_addend = 0;
        }
        let mut count = group_size as u64;
        while count > 0 && *budget > 0 {
            let off_delta = if by_offset {
                group_off_delta
            } else {
                let Some(d) = read_sleb128(data, &mut pos) else { return };
                d as u64
            };
            let r_info = if by_info {
                group_info
            } else {
                let Some(i) = read_sleb128(data, &mut pos) else { return };
                i as u64
            };
            if has_addend && !by_addend {
                let Some(d) = read_sleb128(data, &mut pos) else { return };
                r_addend = r_addend.wrapping_add(d);
            }
            r_offset = r_offset.wrapping_add(off_delta);
            emit(r_offset, r_info, r_addend);
            *budget -= 1;
            count -= 1;
            remaining -= 1;
        }
    }
}

/// Unpack ELF `SHT_RELR` / `SHT_ANDROID_RELR` relative relocation addresses.
pub(crate) fn decode_relr(data: &[u8], is_64: bool, big: bool, budget: &mut usize, mut emit: impl FnMut(u64)) {
    let step = if is_64 { 8usize } else { 4usize };
    let mask = if is_64 { u64::MAX } else { u32::MAX as u64 };
    let bits = step * 8 - 1;
    let mut base: Option<u64> = None;
    for chunk in data.chunks_exact(step) {
        if *budget == 0 {
            break;
        }
        let entry = if is_64 {
            let b: [u8; 8] = chunk.try_into().unwrap();
            if big { u64::from_be_bytes(b) } else { u64::from_le_bytes(b) }
        } else {
            let b: [u8; 4] = chunk.try_into().unwrap();
            (if big { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) }) as u64
        };
        if entry & 1 == 0 {
            emit(entry);
            *budget -= 1;
            base = Some(entry.wrapping_add(step as u64) & mask);
        } else if let Some(b) = base {
            let mut bitmap = entry >> 1;
            let mut i = 0u64;
            while bitmap != 0 && *budget > 0 {
                let tz = bitmap.trailing_zeros() as u64;
                i += tz;
                emit(b.wrapping_add(i.wrapping_mul(step as u64)) & mask);
                *budget -= 1;
                bitmap = (bitmap >> tz) >> 1;
                i += 1;
            }
            base = Some(b.wrapping_add((bits as u64).wrapping_mul(step as u64)) & mask);
        }
    }
}

fn elf_packed_relocs<'d, Elf: object::read::elf::FileHeader>(
    elf: &object::read::elf::ElfFile<'d, Elf, &'d [u8]>,
    p: &mut Program,
    is_64: bool,
    relative_type: u32,
    apply: &mut impl FnMut(&mut Program, u64, Option<object::SymbolIndex>, u32, i64, bool),
) {
    use object::read::elf::{Dyn, ProgramHeader, SectionHeader};
    let e = elf.endian();
    let raw = elf.data();
    let mask = if is_64 { u64::MAX } else { u32::MAX as u64 };
    let mut budget = MAX_PACKED_RELOCS;
    let mut seen: BTreeSet<u64> = BTreeSet::new();
    let run_aps2 = |p: &mut Program, buf: &[u8], is_rela: bool, budget: &mut usize, apply: &mut dyn FnMut(&mut Program, u64, Option<object::SymbolIndex>, u32, i64, bool)| {
        decode_aps2(buf, is_rela, budget, |at, r_info, addend| {
            let at = at & mask;
            let (sym, r_type) = if is_64 {
                ((r_info >> 32) as u32, (r_info & 0xffff_ffff) as u32)
            } else {
                ((r_info as u32) >> 8, (r_info as u32) & 0xff)
            };
            let target = (sym != 0).then_some(object::SymbolIndex(sym as usize));
            apply(p, at, target, r_type, addend, !is_rela);
        });
    };
    for sh in elf.elf_section_table().iter() {
        if budget == 0 {
            break;
        }
        let addr: u64 = sh.sh_addr(e).into();
        let stype = sh.sh_type(e).0;
        match stype {
            SHT_ANDROID_REL | SHT_ANDROID_RELA => {
                if let Ok(buf) = sh.data(e, raw) {
                    if addr != 0 {
                        seen.insert(addr);
                    }
                    run_aps2(p, buf, stype == SHT_ANDROID_RELA, &mut budget, apply);
                }
            }
            SHT_RELR | SHT_ANDROID_RELR => {
                if let Ok(buf) = sh.data(e, raw) {
                    if addr != 0 {
                        seen.insert(addr);
                    }
                    decode_relr(buf, is_64, p.big, &mut budget, |at| apply(p, at, None, relative_type, 0, true));
                }
            }
            _ => {}
        }
    }
    // Fallback to PT_DYNAMIC when section headers are absent or do not carry the packed section type.
    let mut tags: BTreeMap<u64, u64> = BTreeMap::new();
    for ph in elf.elf_program_headers() {
        if ph.p_type(e) != object::elf::PT_DYNAMIC {
            continue;
        }
        if let Ok(Some(dyns)) = ph.dynamic(e, raw) {
            for d in dyns {
                let tag = i64::from(d.d_tag(e).0) as u64;
                if tag == 0 {
                    break;
                }
                tags.entry(tag).or_insert(d.d_val(e).into());
            }
        }
    }
    for (addr_tag, sz_tag, kind) in [
        (DT_ANDROID_REL, DT_ANDROID_RELSZ, 0u8),
        (DT_ANDROID_RELA, DT_ANDROID_RELASZ, 1),
        (DT_RELR, DT_RELRSZ, 2),
        (DT_ANDROID_RELR, DT_ANDROID_RELRSZ, 2),
    ] {
        if budget == 0 {
            break;
        }
        let (Some(&addr), Some(&sz)) = (tags.get(&addr_tag), tags.get(&sz_tag)) else { continue };
        if sz == 0 || sz > MAX_PACKED_BYTES || !seen.insert(addr) {
            continue;
        }
        let Some(buf) = p.bytes(addr, sz as usize).map(|b| b.to_vec()) else { continue };
        match kind {
            0 => run_aps2(p, &buf, false, &mut budget, apply),
            1 => run_aps2(p, &buf, true, &mut budget, apply),
            _ => decode_relr(&buf, is_64, p.big, &mut budget, |at| apply(p, at, None, relative_type, 0, true)),
        }
    }
}

fn elf_relocations(f: &object::File, p: &mut Program) {
    let relative: &[u32] = match p.arch.as_str() {
        "x86_64" => &[8, 37],
        "x86" => &[8, 42],
        "aarch64" => &[1027, 1032],
        "arm" => &[23, 160],
        "riscv32" | "riscv64" => &[3, 58],
        "loongarch32" | "loongarch64" => &[3, 12],
        _ => &[22, 248],
    };
    let table = f.dynamic_symbol_table();
    let by_name: BTreeMap<String, usize> = p.imports.iter().enumerate().map(|(i, x)| (x.name.clone(), i)).collect();
    let n = p.ptr();
    let got_plt = f.section_by_name(".got.plt").map(|s| (s.address(), s.size()));
    let mut apply = |p: &mut Program, at: u64, sym: Option<object::SymbolIndex>, r_type: u32, addend: i64, implicit: bool| {
        if let Some(i) = sym {
            let Some(s) = table.as_ref().and_then(|t| t.symbol_by_index(i).ok()) else { return };
            if s.kind() == SymbolKind::Tls || s.address() == at {
                return;
            }
            if s.is_undefined() {
                let Ok(name) = s.name() else { return };
                let k = match by_name.get(name) {
                    Some(&k) => k,
                    None => import(p, None, name.to_string()),
                };
                p.imports[k].slots.push(at);
                if s.kind() == SymbolKind::Data {
                    p.imports[k].is_data = true;
                }
            } else {
                // `&table[2]`: 32-bit ARM and x86 keep the distance to the symbol in the place itself.
                let stored = implicit && matches!((p.arch.as_str(), r_type), ("arm", 2) | ("x86", 1));
                let addend = if stored { p.read(at, n).unwrap_or(0) } else { addend as u64 };
                let v = s.address().wrapping_add(addend) & if n == 4 { u64::from(u32::MAX) } else { u64::MAX };
                p.write(at, v, n);
                p.pointers.insert(v);
                if p.segment_at(at).is_some() {
                    p.reloc_slots.push((at, n as u64));
                }
                if got_plt.is_some_and(|(a, sz)| at >= a && at - a < sz) {
                    p.constant.push((at, n as u64));
                }
            }
        } else if relative.contains(&r_type) {
            if !implicit {
                p.write(at, addend as u64, n);
            }
            if let Some(v) = p.read(at, n) {
                p.pointers.insert(v);
            }
            if p.segment_at(at).is_some() {
                p.reloc_slots.push((at, n as u64));
            }
        }
    };
    if let Some(it) = f.dynamic_relocations() {
        for (at, r) in it {
            let sym = match r.target() {
                RelocationTarget::Symbol(i) => Some(i),
                _ => None,
            };
            apply(p, at, sym, elf_type(&r), r.addend(), r.has_implicit_addend());
        }
    }
    match f {
        object::File::Elf32(elf) => elf_packed_relocs(elf, p, false, relative[0], &mut apply),
        object::File::Elf64(elf) => elf_packed_relocs(elf, p, true, relative[0], &mut apply),
        _ => {}
    }
}

/// MIPS binds functions through the global part of the GOT, without relocations.
fn mips_got(f: &object::File, p: &mut Program) {
    let Some(d) = f.section_by_name(".dynamic").and_then(|s| Some((s.address(), s.data().ok()?.len() as u64))) else { return };
    let n = p.ptr() as u64;
    let mut tag = BTreeMap::new();
    let mut a = d.0;
    while a + 2 * n <= d.0 + d.1 {
        if let (Some(t), Some(v)) = (p.read(a, n as usize), p.read(a + n, n as usize)) {
            tag.entry(t).or_insert(v);
        }
        a += 2 * n;
    }
    let Some(&got) = tag.get(&3) else { return };
    p.registers.push(("gp", got + 0x7ff0));
    p.self_register = Some("t9");
    let (Some(&local), Some(&first)) = (tag.get(&0x7000_000a), tag.get(&0x7000_0013)) else { return };
    if local > 2 {
        p.reloc_slots.push((got.wrapping_add(2 * n), (local - 2).saturating_mul(n)));
    }
    let Some(table) = f.dynamic_symbol_table() else { return };
    for s in table.symbols() {
        let i = s.index().0 as u64;
        if i < first {
            continue;
        }
        let slot = got.wrapping_add(local.saturating_add(i - first).saturating_mul(n));
        if s.is_undefined() {
            let Ok(name) = s.name() else { continue };
            let k = import(p, None, name.to_string());
            p.imports[k].slots.push(slot);
            if s.kind() == SymbolKind::Data {
                p.imports[k].is_data = true;
            }
        } else {
            p.write(slot, s.address(), n as usize);
            p.reloc_slots.push((slot, n));
        }
    }
}

fn eh_frame(f: &object::File, p: &mut Program) {
    use gimli::{BaseAddresses, CieOrFde, EhFrame, EndianSlice, RunTimeEndian, UnwindSection};
    let Some(s) = section_by_name(f, ".eh_frame") else { return };
    let Ok(data) = s.data() else { return };
    let endian = if p.big { RunTimeEndian::Big } else { RunTimeEndian::Little };
    let mut eh = EhFrame::from(EndianSlice::new(data, endian));
    eh.set_address_size((p.bits / 8) as u8);
    let mut bases = BaseAddresses::default().set_eh_frame(s.address());
    if let Some(t) = section_by_name(f, ".text") {
        bases = bases.set_text(t.address());
    }
    if let Some(t) = section_by_name(f, ".got") {
        bases = bases.set_got(t.address());
    }
    let mut found = Vec::new();
    let mut it = eh.entries(&bases);
    while let Ok(Some(e)) = it.next() {
        if let CieOrFde::Fde(part) = e {
            if let Ok(fde) = part.parse(|_, b, o| eh.cie_from_offset(b, o)) {
                found.push((fde.initial_address(), fde.len()));
            }
        }
    }
    // The linker describes the whole PLT with one entry; its stubs are found through calls.
    let plt: Vec<(u64, u64)> =
        p.sections.iter().filter(|s| s.name.starts_with(".plt") || s.name == ".iplt").map(|s| (s.addr, s.size)).collect();
    for (a, n) in found {
        if a != 0 && !plt.iter().any(|&(b, m)| a >= b && a - b < m) {
            p.seed(a, None, Some(n), "unwind_table");
        }
    }
}

fn arm_exidx(f: &object::File, p: &mut Program) {
    if p.arch != "arm" {
        return;
    }
    let Some(s) = f.section_by_name(".ARM.exidx") else { return };
    for i in 0..s.size() / 8 {
        let at = s.address() + 8 * i;
        let Some(w) = p.read(at, 4) else { break };
        let off = ((w as u32) << 1) as i32 >> 1;
        let a = at.wrapping_add(off as i64 as u64) & 0xffff_ffff;
        p.seed(a, None, None, "unwind_table");
    }
}

fn init_arrays(f: &object::File, p: &mut Program) {
    let n = p.ptr();
    if n == 0 {
        return;
    }
    let sentinel = u64::MAX >> (64 - 8 * n.min(8));
    let imports: BTreeSet<u64> = p.imports.iter().flat_map(|i| i.slots.iter().copied()).collect();
    for name in [".preinit_array", ".init_array", ".fini_array", ".ctors", ".dtors"] {
        let Some(s) = f.section_by_name(name) else { continue };
        for i in 0..s.size() / n as u64 {
            let Some(at) = s.address().checked_add(i * n as u64) else { break };
            let Some(a) = p.read(at, n) else { break };
            if a == 0 || a == sentinel || imports.contains(&at) {
                continue;
            }
            p.seed(a, None, None, "init_array");
        }
    }
    for name in [".init", ".fini"] {
        if let Some(s) = f.section_by_name(name) {
            p.seed(s.address(), Some(format!("_{}", name.trim_start_matches('.'))), None, "init_section");
        }
    }
}

fn pdata(f: &object::File, p: &mut Program) {
    let Some(s) = f.section_by_name(".pdata") else { return };
    let base = f.relative_address_base();
    let step = match p.arch.as_str() {
        "x86_64" => 12,
        "aarch64" | "arm" => 8,
        _ => return,
    };
    for i in 0..s.size() / step {
        let at = s.address() + i * step;
        let Some(begin) = p.read(at, 4) else { break };
        if begin == 0 {
            continue;
        }
        let mut size = None;
        if step == 12 {
            let (end, info) = (p.read(at + 4, 4).unwrap_or(0), p.read(at + 8, 4).unwrap_or(0));
            // Chained entries continue a function that started elsewhere.
            if info & 1 == 1 || p.read(base + info, 1).is_some_and(|b| b >> 3 & 4 != 0) {
                continue;
            }
            size = end.checked_sub(begin);
        } else if step == 8 {
            // Windows ARM64/ARM packed `.pdata` and `.xdata` function length decoding.
            let word2 = p.read(at + 4, 4).unwrap_or(0);
            let unit = if p.arch == "aarch64" { 4u64 } else { 2u64 };
            let flag = word2 & 3;
            let len = if flag != 0 {
                ((word2 >> 2) & 0x7ff) * unit
            } else {
                p.read(base + word2, 4).map_or(0, |hdr| (hdr & 0x3ffff) * unit)
            };
            if len > 0 {
                size = Some(len);
            }
        }
        p.seed(base + begin, None, size, "unwind_table");
    }
}

/// Parse Mach-O compact `__unwind_info` section (version 1) for function starts and lengths.
fn macho_unwind_info(f: &object::File, p: &mut Program) {
    let Some(sec) = section_by_name(f, "__unwind_info") else { return };
    let Ok(buf) = sec.data() else { return };
    let text_base = f
        .segments()
        .find(|s| s.name().ok().flatten() == Some("__TEXT"))
        .map(|s| s.address())
        .or_else(|| f.sections().filter(|s| s.kind() == SectionKind::Text).map(|s| s.address()).min())
        .unwrap_or(0);
    for (off, size) in parse_compact_unwind_info(buf) {
        p.seed(text_base.wrapping_add(off), None, size, "unwind_table");
    }
}

pub(crate) fn parse_compact_unwind_info(buf: &[u8]) -> Vec<(u64, Option<u64>)> {
    let u32_at = |o: usize| -> Option<u32> { Some(u32::from_le_bytes(buf.get(o..o + 4)?.try_into().ok()?)) };
    let u16_at = |o: usize| -> Option<u16> { Some(u16::from_le_bytes(buf.get(o..o + 2)?.try_into().ok()?)) };
    if u32_at(0) != Some(1) {
        return Vec::new();
    }
    let (Some(idx_off), Some(idx_count)) = (u32_at(20).map(|v| v as usize), u32_at(24).map(|v| v as usize)) else {
        return Vec::new();
    };
    if idx_count == 0 || idx_count > 65536 {
        return Vec::new();
    }
    let mut offsets: Vec<u64> = Vec::new();
    let mut sentinel_end: Option<u64> = None;
    for i in 0..idx_count {
        let e = idx_off.saturating_add(i.saturating_mul(12));
        let (Some(fn_off), Some(page_off)) = (u32_at(e), u32_at(e + 4)) else { break };
        if page_off == 0 {
            sentinel_end = Some(fn_off as u64);
            continue;
        }
        let po = page_off as usize;
        let Some(kind) = u32_at(po) else { continue };
        match kind {
            // UNWIND_SECOND_LEVEL_REGULAR = 2
            2 => {
                let (Some(eo), Some(cnt)) = (u16_at(po + 4).map(|v| v as usize), u16_at(po + 6).map(|v| v as usize)) else { continue };
                for j in 0..cnt {
                    if let Some(fo) = u32_at(po + eo + j * 8) {
                        offsets.push(fo as u64);
                    }
                }
            }
            // UNWIND_SECOND_LEVEL_COMPRESSED = 3
            3 => {
                let (Some(eo), Some(cnt)) = (u16_at(po + 4).map(|v| v as usize), u16_at(po + 6).map(|v| v as usize)) else { continue };
                for j in 0..cnt {
                    if let Some(entry) = u32_at(po + eo + j * 4) {
                        offsets.push((fn_off as u64).wrapping_add((entry & 0x00ff_ffff) as u64));
                    }
                }
            }
            _ => {}
        }
    }
    offsets.sort_unstable();
    offsets.dedup();
    let mut out = Vec::with_capacity(offsets.len());
    for i in 0..offsets.len() {
        let cur = offsets[i];
        let next = offsets.get(i + 1).copied().or(sentinel_end);
        let size = next.and_then(|n| n.checked_sub(cur)).filter(|&s| s > 0);
        out.push((cur, size));
    }
    out
}

/// Parse Go `.gopclntab` / `__gopclntab` (or embedded inside PE `.rdata`) for Go 1.2, 1.16,
/// 1.18, and 1.20+ to recover function names and addresses even in stripped Go executables.
fn go_pclntab(f: &object::File, p: &mut Program) {
    let text_fallback = section_by_name(f, ".text").map(|s| s.address()).unwrap_or(0);
    let mut entries = if let Some(sec) = section_by_name(f, ".gopclntab").or_else(|| section_by_name(f, "__gopclntab")) {
        sec.data().ok().map(|buf| parse_gopclntab(buf, p.big, text_fallback)).unwrap_or_default()
    } else {
        Vec::new()
    };
    if entries.is_empty() && !p.big {
        // Windows PE Go binaries embed the gopclntab inside `.rdata` without a dedicated section.
        if let Some(rdata) = section_by_name(f, ".rdata") {
            if let Ok(buf) = rdata.data() {
                for off in (0..buf.len().saturating_sub(64)).step_by(8) {
                    let b = &buf[off..];
                    if matches!(b[0], 0xf1 | 0xf0 | 0xfa | 0xfb)
                        && b[1] == 0xff
                        && b[2] == 0xff
                        && b[3] == 0xff
                        && b[4] == 0
                        && b[5] == 0
                        && matches!(b[6], 1 | 2 | 4)
                        && matches!(b[7], 4 | 8)
                    {
                        let cand = parse_gopclntab(b, false, text_fallback);
                        if cand.len() >= 4 {
                            entries = cand;
                            break;
                        }
                    }
                }
            }
        }
    }
    if entries.is_empty() {
        return;
    }
    let mut recovered = 0usize;
    for (addr, size, name) in entries {
        if addr != 0 && p.is_code(addr) {
            p.seed(addr, Some(name), size, "debug_info");
            recovered += 1;
        }
    }
    if recovered > 0 {
        p.stripped = false;
    }
}

pub(crate) fn parse_gopclntab(buf: &[u8], big: bool, text_fallback: u64) -> Vec<(u64, Option<u64>, String)> {
    if buf.len() < 32 {
        return Vec::new();
    }
    let u32_at = |o: usize| -> Option<u32> {
        let b: [u8; 4] = buf.get(o..o + 4)?.try_into().ok()?;
        Some(if big { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) })
    };
    let u64_at = |o: usize| -> Option<u64> {
        let b: [u8; 8] = buf.get(o..o + 8)?.try_into().ok()?;
        Some(if big { u64::from_be_bytes(b) } else { u64::from_le_bytes(b) })
    };
    let magic = match u32_at(0) {
        Some(m) => m,
        None => return Vec::new(),
    };
    if buf[4] != 0 || buf[5] != 0 {
        return Vec::new();
    }
    let ptr_size = buf[7] as usize;
    if ptr_size != 4 && ptr_size != 8 {
        return Vec::new();
    }
    let ptr_at = |o: usize| -> Option<u64> { if ptr_size == 8 { u64_at(o) } else { u32_at(o).map(u64::from) } };
    let cstr_at = |o: usize| -> Option<String> {
        let tail = buf.get(o..)?;
        let n = tail.iter().take(512).position(|&c| c == 0)?;
        if n == 0 {
            return None;
        }
        let s = std::str::from_utf8(&tail[..n]).ok()?;
        Some(s.to_string())
    };
    let mut out = Vec::new();
    match magic {
        // Go 1.18+ (`0xfffffff0`) and Go 1.20+ (`0xfffffff1`)
        0xffff_fff0 | 0xffff_fff1 => {
            let nfunc = ptr_at(8).unwrap_or(0).min(200_000) as usize;
            let text_start = ptr_at(8 + 2 * ptr_size).unwrap_or(0);
            let text_base = if text_start != 0 { text_start } else { text_fallback };
            let funcname_off = ptr_at(8 + 3 * ptr_size).unwrap_or(0) as usize;
            let pcln_off = ptr_at(8 + 7 * ptr_size).unwrap_or(0) as usize;
            for i in 0..nfunc {
                let ent = pcln_off.saturating_add(i.saturating_mul(8));
                let (Some(entry_off), Some(func_off)) = (u32_at(ent), u32_at(ent + 4)) else { break };
                let next_off = u32_at(ent + 8);
                let size = next_off.and_then(|n| n.checked_sub(entry_off)).filter(|&s| s > 0).map(u64::from);
                let info_pos = pcln_off.saturating_add(func_off as usize);
                let Some(name_off) = u32_at(info_pos + 4) else { continue };
                let Some(name) = cstr_at(funcname_off.saturating_add(name_off as usize)) else { continue };
                out.push((text_base.wrapping_add(entry_off as u64), size, name));
            }
        }
        // Go 1.16 - 1.17 (`0xfffffffa`)
        0xffff_fffa => {
            let nfunc = ptr_at(8).unwrap_or(0).min(200_000) as usize;
            let funcname_off = ptr_at(8 + 2 * ptr_size).unwrap_or(0) as usize;
            let pcln_off = ptr_at(8 + 6 * ptr_size).unwrap_or(0) as usize;
            let step = 2 * ptr_size;
            for i in 0..nfunc {
                let ent = pcln_off.saturating_add(i.saturating_mul(step));
                let (Some(entry_pc), Some(func_off)) = (ptr_at(ent), ptr_at(ent + ptr_size)) else { break };
                let next_pc = ptr_at(ent + step);
                let size = next_pc.and_then(|n| n.checked_sub(entry_pc)).filter(|&s| s > 0);
                let info_pos = pcln_off.saturating_add(func_off as usize);
                let Some(name_off) = u32_at(info_pos + ptr_size) else { continue };
                let Some(name) = cstr_at(funcname_off.saturating_add(name_off as usize)) else { continue };
                out.push((entry_pc, size, name));
            }
        }
        // Go 1.2 - 1.15 (`0xfffffffb`)
        0xffff_fffb => {
            let nfunc = ptr_at(8).unwrap_or(0).min(200_000) as usize;
            let ftab = 8 + ptr_size;
            let step = 2 * ptr_size;
            for i in 0..nfunc {
                let ent = ftab.saturating_add(i.saturating_mul(step));
                let (Some(entry_pc), Some(func_off)) = (ptr_at(ent), ptr_at(ent + ptr_size)) else { break };
                let next_pc = ptr_at(ent + step);
                let size = next_pc.and_then(|n| n.checked_sub(entry_pc)).filter(|&s| s > 0);
                let Some(name_off) = u32_at(func_off as usize + ptr_size) else { continue };
                let Some(name) = cstr_at(name_off as usize) else { continue };
                out.push((entry_pc, size, name));
            }
        }
        _ => {}
    }
    out
}

/// Conservative prologue scanner for stripped raw firmware and binaries without unwind tables.
pub(crate) fn scan_prologues(p: &mut Program) {
    let mut found: Vec<u64> = Vec::new();
    let arch = p.arch.clone();
    let bits = p.bits;
    let big = p.big;
    for seg in p.segments.iter().filter(|s| s.exec && !s.data.is_empty()) {
        let d = &seg.data;
        match (arch.as_str(), bits) {
            ("x86_64", _) | ("x86", 64) => {
                let mut i = 0;
                while i + 4 <= d.len() {
                    let is_endbr64 = d[i..i + 4] == [0xf3, 0x0f, 0x1e, 0xfa];
                    let is_frame = d[i..i + 4] == [0x55, 0x48, 0x89, 0xe5];
                    let after_pad = i == 0 || matches!(d[i - 1], 0x90 | 0xcc | 0xc3);
                    if is_endbr64 || (is_frame && after_pad) {
                        found.push(seg.addr + i as u64);
                        i += 4;
                    } else {
                        i += 1;
                    }
                }
            }
            ("x86", _) => {
                let mut i = 0;
                while i + 3 <= d.len() {
                    let after_pad = i == 0 || matches!(d[i - 1], 0x90 | 0xcc | 0xc3);
                    if d[i..i + 3] == [0x55, 0x89, 0xe5] && after_pad {
                        found.push(seg.addr + i as u64);
                        i += 3;
                    } else if i + 5 <= d.len() && d[i..i + 5] == [0x8b, 0xff, 0x55, 0x8b, 0xec] {
                        found.push(seg.addr + i as u64);
                        i += 5;
                    } else {
                        i += 1;
                    }
                }
            }
            ("aarch64", _) => {
                for i in (0..d.len().saturating_sub(3)).step_by(4) {
                    let w = if big {
                        u32::from_be_bytes([d[i], d[i + 1], d[i + 2], d[i + 3]])
                    } else {
                        u32::from_le_bytes([d[i], d[i + 1], d[i + 2], d[i + 3]])
                    };
                    // `paciasp` or `stp x29, x30, [sp, #-imm]!` (pre-index negative offset)
                    let is_stp_fp_lr = (w & 0xffc0_7fff) == 0xa980_7bfd && (w & 0x0020_0000) != 0;
                    if w == 0xd503_233f || is_stp_fp_lr {
                        found.push(seg.addr + i as u64);
                    }
                }
            }
            ("arm", _) => {
                for i in (0..d.len().saturating_sub(1)).step_by(2) {
                    let h = if big { u16::from_be_bytes([d[i], d[i + 1]]) } else { u16::from_le_bytes([d[i], d[i + 1]]) };
                    // Thumb-1 `push {..., lr}` (0xb500..=0xb5ff)
                    if (h & 0xff00) == 0xb500 {
                        found.push((seg.addr + i as u64) | 1);
                    }
                }
            }
            ("riscv" | "riscv32" | "riscv64", _) => {
                for i in (0..d.len().saturating_sub(3)).step_by(2) {
                    let w = u32::from_le_bytes([d[i], d[i + 1], d[i + 2], d[i + 3]]);
                    // `addi sp, sp, -imm` (opcode=0x13, rd=2, funct3=0, rs1=2, imm<0)
                    if (w & 0x000f_ffff) == 0x0001_0113 && (w & 0x8000_0000) != 0 {
                        found.push(seg.addr + i as u64);
                    }
                }
            }
            _ => {}
        }
    }
    for a in found {
        p.seed(a, None, None, "prologue");
    }
}

/// File bytes starting at `rva` up to the end of its section (or the PE headers before the first section),
/// together with whether virtual zero-fill follows the slice in memory.
fn pe_rva_bytes<'d, Pe: ImageNtHeaders>(f: &PeFile<'d, Pe>, rva: u32) -> Option<(&'d [u8], bool)> {
    use object::read::pe::ImageOptionalHeader;
    use object::LittleEndian as LE;
    if rva == 0 {
        return None;
    }
    let data = f.data();
    let sections = f.section_table();
    for s in sections.iter() {
        let va = s.virtual_address.get(LE);
        let Some(off) = rva.checked_sub(va) else { continue };
        let (vs, rs) = (s.virtual_size.get(LE), s.size_of_raw_data.get(LE));
        let mapped = if vs == 0 { rs } else { vs };
        let raw = mapped.min(rs);
        if off < raw {
            let Some(start) = (s.pointer_to_raw_data.get(LE) as usize).checked_add(off as usize) else { continue };
            let want = start.saturating_add((raw - off) as usize);
            let end = want.min(data.len());
            if start < end {
                return Some((&data[start..end], want <= data.len() && mapped > raw));
            }
        }
    }
    let first = sections.iter().map(|s| s.virtual_address.get(LE)).filter(|&v| v > 0).min().unwrap_or(u32::MAX);
    let hdr_end = (f.nt_headers().optional_header().size_of_headers() as usize).min(first as usize).min(data.len());
    ((rva as usize) < hdr_end).then(|| (&data[rva as usize..hdr_end], false))
}

fn pe_cstr(bytes: &[u8], zero_tail: bool) -> Option<&[u8]> {
    const MAX_NAME: usize = 65_536;
    let slice = &bytes[..bytes.len().min(MAX_NAME)];
    let n = match memchr::memchr(0, slice) {
        Some(n) => n,
        None if zero_tail && bytes.len() <= MAX_NAME => slice.len(),
        None => return None,
    };
    (n > 0).then_some(&slice[..n])
}

fn pe_imports<Pe: ImageNtHeaders>(f: &PeFile<Pe>, p: &mut Program) {
    use object::pe::{self, ImageDelayloadDescriptor, ImageImportDescriptor};
    use object::read::pe::ImageThunkData;
    use object::LittleEndian as LE;
    // Above any real Windows binary: API-set-heavy executables import a few hundred DLLs,
    // and PE export ordinals are 16-bit (at most 65,535 exports per DLL).
    const MAX_DESCRIPTORS: usize = 4_096;
    const MAX_THUNKS: usize = 65_536;
    const MAX_IMPORTS: usize = 131_072;

    let base = f.relative_address_base();
    let ptr = if f.is_64() { 8u64 } else { 4u64 };
    let mut found: Vec<(Option<String>, String, Option<u64>)> = Vec::new();
    let mut unreadable = 0usize;
    let mut truncated = false;

    let read_name = |rva: u32| -> Option<String> {
        let (b, z) = pe_rva_bytes(f, rva)?;
        Some(lossy(pe_cstr(b, z)?))
    };
    let read_hint_name = |rva: u32| -> Option<String> {
        let (b, z) = pe_rva_bytes(f, rva)?;
        Some(lossy(pe_cstr(b.get(2..)?, z)?))
    };

    let read_thunks = |thunks_rva: u32,
                       iat_rva: u32,
                       va_based: bool,
                       lib: &Option<String>,
                       found: &mut Vec<(Option<String>, String, Option<u64>)>,
                       unreadable: &mut usize,
                       truncated: &mut bool| {
        let Some((slice, _)) = pe_rva_bytes(f, thunks_rva) else { return };
        let mut bytes = object::read::Bytes(slice);
        let mut i = 0usize;
        while let Ok(th) = bytes.read::<Pe::ImageThunkData>() {
            if th.raw() == 0 {
                break;
            }
            if i >= MAX_THUNKS || found.len() >= MAX_IMPORTS {
                *truncated = true;
                break;
            }
            let slot = (iat_rva != 0).then(|| base.checked_add(iat_rva as u64).and_then(|a| a.checked_add(i as u64 * ptr))).flatten();
            let name = if th.is_ordinal() {
                format!("ordinal_{}", th.ordinal())
            } else {
                let hrva = if va_based {
                    th.raw().checked_sub(base).and_then(|r| u32::try_from(r).ok()).filter(|&r| r != 0)
                } else {
                    (th.raw() <= 0x7fff_ffff).then_some(th.address()).filter(|&r| r != 0)
                };
                match hrva.and_then(read_hint_name) {
                    Some(n) => n,
                    None => {
                        *unreadable += 1;
                        let tag = slot.unwrap_or_else(|| base.wrapping_add(thunks_rva as u64).wrapping_add(i as u64 * ptr));
                        format!("import_{tag:x}")
                    }
                }
            };
            found.push((lib.clone(), name, slot));
            i += 1;
        }
    };

    if let Some(dir) = f.data_directory(pe::IMAGE_DIRECTORY_ENTRY_IMPORT) {
        if let Some((slice, _)) = pe_rva_bytes(f, dir.virtual_address.get(LE)) {
            let mut bytes = object::read::Bytes(slice);
            let mut count = 0usize;
            while let Ok(d) = bytes.read::<ImageImportDescriptor>() {
                if d.is_null() {
                    break;
                }
                if count >= MAX_DESCRIPTORS || found.len() >= MAX_IMPORTS {
                    truncated = true;
                    break;
                }
                let lib = read_name(d.name.get(LE));
                match &lib {
                    Some(l) => p.libraries.push(l.clone()),
                    None => unreadable += 1,
                }
                let (oft, iat) = (d.original_first_thunk.get(LE), d.first_thunk.get(LE));
                let thunks_rva = if oft != 0 { oft } else { iat };
                if thunks_rva != 0 {
                    read_thunks(thunks_rva, iat, false, &lib, &mut found, &mut unreadable, &mut truncated);
                }
                count += 1;
            }
        } else {
            p.notes.push("import directory could not be read".into());
        }
    }

    if let Some(dir) = f.data_directory(pe::IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT) {
        if let Some((slice, _)) = pe_rva_bytes(f, dir.virtual_address.get(LE)) {
            let mut bytes = object::read::Bytes(slice);
            let mut count = 0usize;
            while let Ok(d) = bytes.read::<ImageDelayloadDescriptor>() {
                if d.is_null() {
                    break;
                }
                if count >= MAX_DESCRIPTORS || found.len() >= MAX_IMPORTS {
                    truncated = true;
                    break;
                }
                let rva_based = d.attributes.get(LE) & pe::IMAGE_DELAYLOAD_RVA_BASED != 0;
                let to_rva = |v: u32| -> u32 {
                    if rva_based {
                        v
                    } else {
                        (v as u64).checked_sub(base).and_then(|r| u32::try_from(r).ok()).unwrap_or(0)
                    }
                };
                let lib = read_name(to_rva(d.dll_name_rva.get(LE)));
                match &lib {
                    Some(l) => p.libraries.push(l.clone()),
                    None => unreadable += 1,
                }
                let (int_rva, iat_rva) = (to_rva(d.import_name_table_rva.get(LE)), to_rva(d.import_address_table_rva.get(LE)));
                if int_rva != 0 {
                    read_thunks(int_rva, iat_rva, !rva_based, &lib, &mut found, &mut unreadable, &mut truncated);
                }
                count += 1;
            }
        } else {
            p.notes.push("delay-load import directory could not be read".into());
        }
    }

    for (lib, name, slot) in found {
        let k = import(p, lib, name);
        if let Some(s) = slot {
            p.imports[k].slots.push(s);
        }
    }
    if unreadable > 0 {
        let noun = if unreadable == 1 { "name" } else { "names" };
        p.notes.push(format!("{unreadable} import {noun} could not be read"));
    }
    if truncated {
        p.notes.push("import table stopped at safety limit".into());
    }
}

fn pe_has_relocs<Pe: ImageNtHeaders>(f: &PeFile<Pe>) -> bool {
    use object::LittleEndian as LE;
    if f.nt_headers().file_header().characteristics.get(LE) & object::pe::IMAGE_FILE_RELOCS_STRIPPED != object::pe::FileFlags(0) {
        return false;
    }
    let Ok(Some(mut blocks)) = f.data_directories().relocation_blocks(f.data(), &f.section_table()) else {
        return false;
    };
    while let Ok(Some(block)) = blocks.next() {
        if block.into_iter().any(|r| matches!(r.typ, object::pe::IMAGE_REL_BASED_DIR64 | object::pe::IMAGE_REL_BASED_HIGHLOW)) {
            return true;
        }
    }
    false
}

/// `GuardCFCheckFunctionPointer` of the load configuration of a 32-bit program.
fn pe_guard_check<Pe: ImageNtHeaders>(f: &PeFile<Pe>) -> Option<u64> {
    const AT: usize = 72;
    let dir = f.data_directory(object::pe::IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG)?;
    let (config, _) = pe_rva_bytes(f, dir.virtual_address.get(object::LittleEndian))?;
    let word = |at: usize| Some(u32::from_le_bytes(config.get(at..at + 4)?.try_into().ok()?));
    // The structure begins with its own size, and older ones are shorter.
    (word(0)? as usize >= AT + 4).then(|| word(AT)).flatten().filter(|a| *a != 0).map(u64::from)
}

/// The places that hold an address, which the loader adjusts when it moves the program.
fn pe_relocations<Pe: ImageNtHeaders>(f: &PeFile<Pe>, p: &mut Program) {
    use object::pe::{IMAGE_REL_BASED_DIR64, IMAGE_REL_BASED_HIGHLOW};
    let base = f.relative_address_base();
    let want = if f.is_64() { IMAGE_REL_BASED_DIR64 } else { IMAGE_REL_BASED_HIGHLOW };
    let Ok(Some(blocks)) = f.data_directories().relocation_blocks(f.data(), &f.section_table()) else { return };
    let places = blocks.map_while(|b| b.ok()).flatten().filter(|r| r.typ == want).map(|r| base + r.virtual_address as u64).collect();
    pointers_at(p, places);
}

/// Which of the addresses that the program holds are functions?
///
/// In 32-bit x86 code they also are the cases of switches, so there the tables behind computed jumps
/// are left out, and what remains has to lie where compilers let functions start.
fn pointers_at(p: &mut Program, places: Vec<u64>) {
    let n = p.ptr();
    let held: BTreeMap<u64, u64> = places.into_iter().filter_map(|at| Some((at, p.read(at, n)?))).collect();
    p.reloc_slots.extend(held.keys().map(|&at| (at, n as u64)));
    let mut found: BTreeSet<u64> = held.values().copied().filter(|v| p.is_code(*v)).collect();
    if p.arch == "x86" {
        let named: BTreeSet<u64> = held.values().copied().collect();
        for (&at, &table) in &held {
            // jmp [table + index * 4]
            let jump = p.is_code(at) && at.checked_sub(3).and_then(|a| p.bytes(a, 3)).is_some_and(|b| b[..2] == [0xff, 0x24] && b[2] & 7 == 5);
            if !jump {
                continue;
            }
            for slot in (table..).step_by(4) {
                match held.get(&slot) {
                    Some(case) if slot == table || !named.contains(&slot) => found.remove(case),
                    _ => break,
                };
            }
        }
        // What C++ and Rust clean up when an exception passes through a function belongs to that function.
        let describes = |a: u64| p.read(a, 4).is_some_and(|m| (0x1993_0520..=0x1993_0522).contains(&(m & 0x1fff_ffff)));
        for (&at, &map) in &held {
            if !at.checked_sub(8).is_some_and(describes) {
                continue;
            }
            for i in 0..p.read(at - 4, 4).unwrap_or(0) {
                let slot = map + 8 * i + 4;
                match held.get(&slot) {
                    Some(cleanup) => _ = found.remove(cleanup),
                    None if p.read(slot, 4) == Some(0) => {}
                    None => break,
                }
            }
        }
        // mov eax, description; jmp handler. With /GS it first checks the stack.
        let hands_over = |a: u64| {
            let Some(b) = p.bytes(a, 10).map(|b| if b[..2] == [0x90; 2] { 2 } else { 0 }).and_then(|skip| p.bytes(a + skip, 48)) else { return false };
            let checks = b.starts_with(&[0x8b, 0x54, 0x24, 0x08, 0x8d, 0x42]);
            (0..if checks { b.len() - 5 } else { 1 }).any(|i| b[i] == 0xb8 && b[i + 5] == 0xe9 && describes(u32::from_le_bytes(b[i + 1..i + 5].try_into().unwrap()) as u64))
        };
        found.retain(|&a| (a % 16 == 0 || p.bytes(a.wrapping_sub(1), 1) == Some(&[0xcc])) && !hands_over(a));
    }
    p.pointers.extend(found);
}

fn macho_fixups<'d, M: MachHeader>(f: &MachOFile<'d, M, &'d [u8]>, data: &'d [u8], p: &mut Program) {
    use object::read::macho::Fixup;
    let e = f.endian();
    let n = p.ptr();
    let segs: Vec<(u64, &[u8])> = f.segments().map(|s| (s.address(), s.data().unwrap_or(&[]))).collect();
    let text = f.segments().find(|s| s.name().ok().flatten() == Some("__TEXT")).map_or(0, |s| s.address());
    let libs: Vec<String> = f.import_libraries().map(|l| l.flatten().map(|x| lossy(x.name())).collect()).unwrap_or_default();
    let lib_of = |d: object::macho::BindDylib| if d.0 > 0 { libs.get(d.0 as usize - 1).cloned() } else { None };
    let sym = |b: &[u8]| {
        let s = lossy(b);
        s.strip_prefix('_').map(String::from).unwrap_or(s)
    };
    let mut binds: Vec<(Option<String>, String, u64)> = Vec::new();
    let mut writes: Vec<(u64, u64)> = Vec::new();
    let Ok(mut cmds) = f.macho_load_commands() else { return };
    while let Ok(Some(c)) = cmds.next() {
        if let Ok(Some(info)) = c.dyld_info() {
            for it in [info.binds(e, data, n as u8), info.weak_binds(e, data, n as u8), info.lazy_binds(e, data, n as u8)] {
                for b in it.into_iter().flatten().flatten() {
                    if let Some(s) = segs.get(b.segment_index as usize) {
                        binds.push((lib_of(b.dylib), sym(b.symbol), s.0 + b.segment_offset));
                    }
                }
            }
        }
        if let Ok(Some(l)) = c.dyld_chained_fixups() {
            let Ok(Some(fix)) = l.chained_fixups(e, data).map(Some) else { continue };
            let Ok(imports) = fix.imports(e).map(|i| i.flatten().collect::<Vec<_>>()) else { continue };
            for s in fix.segments(e).into_iter().flatten().flatten() {
                let Some(&(addr, bytes)) = segs.get(s.index() as usize) else { continue };
                for (off, x) in s.fixups(e, text, bytes).flatten() {
                    match x {
                        Fixup::Rebase(r) => writes.push((addr + off, r.target_offset.wrapping_add(text))),
                        Fixup::Bind(b) => {
                            if let Some(i) = imports.get(b.ordinal as usize) {
                                binds.push((lib_of(i.dylib), sym(i.name), addr + off));
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        if let Ok(object::read::macho::LoadCommandVariant::LinkeditData(starts)) = c.variant() {
            for a in starts.function_starts(e, data, text).into_iter().flatten().flatten() {
                p.seed(a, None, None, "function_starts");
            }
        }
    }
    for (a, v) in writes {
        p.write(a, v, n);
        p.pointers.insert(v);
        p.reloc_slots.push((a, n as u64));
    }
    for (lib, name, slot) in binds {
        let k = import(p, lib, name);
        p.imports[k].slots.push(slot);
    }
}

/// Names of defined functions, disambiguated so that every name is used once.
pub fn unique_names(names: impl Iterator<Item = (u64, String)>) -> BTreeMap<u64, String> {
    let all: Vec<(u64, String)> = names.collect();
    let mut count: BTreeMap<&str, usize> = BTreeMap::new();
    for (_, n) in &all {
        *count.entry(n).or_default() += 1;
    }
    let mut used = BTreeSet::new();
    all.iter()
        .map(|(a, n)| {
            let mut u = if count[n.as_str()] > 1 { format!("{n}_{a:x}") } else { n.clone() };
            while !used.insert(u.clone()) {
                u.push('_');
            }
            (*a, u)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arm_attributes_tell_the_float_abi_and_survive_damage() {
        // Tag_CPU_name "7-A", Tag_CPU_arch, Tag_compatibility with a text, Tag_ABI_VFP_args = 1
        let list = [&[5][..], b"7-A\0", &[6, 10, 32, 1], b"gnu\0", &[28, 1]].concat();
        let file = |list: &[u8]| {
            let mut sub = b"aeabi\0\x01".to_vec();
            sub.extend_from_slice(&(list.len() as u32 + 5).to_le_bytes());
            sub.extend_from_slice(list);
            let mut all = vec![b'A'];
            all.extend_from_slice(&(sub.len() as u32 + 4).to_le_bytes());
            all.extend_from_slice(&sub);
            all
        };
        let good = file(&list);
        assert_eq!(arm_attr_vfp_args(&good, false), Some(1));
        assert_eq!(arm_attr_vfp_args(&file(&list[..list.len() - 2]), false), None);
        // A number that goes on behind the end of its list, before a text.
        assert_eq!(arm_attr_vfp_args(&[file(&[5, b'x', 0, 0x84]), vec![0; 8]].concat(), false), None);
        for end in 0..good.len() {
            arm_attr_vfp_args(&good[..end], false);
        }
        for at in 0..good.len() {
            for value in [0, 1, 4, 5, 0x7f, 0x80, 0xff] {
                let mut bad = good.clone();
                bad[at] = value;
                arm_attr_vfp_args(&bad, false);
                arm_attr_vfp_args(&bad, true);
            }
        }
    }

    #[test]
    fn compact_unwind_info_regular_and_compressed_pages() {
        // Build a minimal valid Mach-O __unwind_info v1 with 1 regular page, 1 compressed page, and 1 sentinel.
        // Header (28 bytes) + 3 first-level index entries (36 bytes) = 64 bytes.
        // Regular page at offset 64: kind=2, entry_off=8, count=2, entries: (0x1000, 0), (0x1040, 0) -> 24 bytes (ends at 88).
        // Compressed page at offset 88: kind=3, entry_off=12, count=2, enc_off=0, enc_cnt=0, entries: 0x000000, 0x000030 -> 20 bytes.
        let mut buf = Vec::new();
        buf.extend_from_slice(&1u32.to_le_bytes()); // version 1
        buf.extend_from_slice(&0u32.to_le_bytes()); // common_enc_off
        buf.extend_from_slice(&0u32.to_le_bytes()); // common_enc_cnt
        buf.extend_from_slice(&0u32.to_le_bytes()); // personality_off
        buf.extend_from_slice(&0u32.to_le_bytes()); // personality_cnt
        buf.extend_from_slice(&28u32.to_le_bytes()); // index_section_offset
        buf.extend_from_slice(&3u32.to_le_bytes()); // index_count
        // First-level index entries:
        buf.extend_from_slice(&0x1000u32.to_le_bytes());
        buf.extend_from_slice(&64u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&0x2000u32.to_le_bytes());
        buf.extend_from_slice(&88u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        // Sentinel:
        buf.extend_from_slice(&0x2080u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        // Regular page at 64:
        buf.extend_from_slice(&2u32.to_le_bytes());
        buf.extend_from_slice(&8u16.to_le_bytes());
        buf.extend_from_slice(&2u16.to_le_bytes());
        buf.extend_from_slice(&0x1000u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&0x1040u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        // Compressed page at 88:
        buf.extend_from_slice(&3u32.to_le_bytes());
        buf.extend_from_slice(&12u16.to_le_bytes());
        buf.extend_from_slice(&2u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0x0000_0000u32.to_le_bytes());
        buf.extend_from_slice(&0x0100_0030u32.to_le_bytes());

        let got = parse_compact_unwind_info(&buf);
        assert_eq!(got, vec![(0x1000, Some(0x40)), (0x1040, Some(0xfc0)), (0x2000, Some(0x30)), (0x2030, Some(0x50))]);
    }

    #[test]
    fn wide_string_utf16_extraction() {
        let mut data = Vec::new();
        for ch in "Hello, Win32!\0".encode_utf16() {
            data.extend_from_slice(&ch.to_le_bytes());
        }
        let p = Program {
            format: "PE".into(),
            bits: 64,
            segments: vec![Segment { addr: 0x14000_2000, size: data.len() as u64, data, write: false, exec: false }],
            ..Default::default()
        };
        assert_eq!(p.wide_string_at(0x14000_2000, 4).as_deref(), Some("Hello, Win32!"));
        assert_eq!(p.wide_string_at(0x14000_2001, 4), None);
    }

    #[test]
    fn gopclntab_go120_parses_functions_and_sizes() {
        // Minimal Go 1.20+ (0xfffffff1, 64-bit LE) pcHeader:
        // header: 8 + 8*8 = 72 bytes
        // funcnames at 72: "main.alpha\0main.beta\0" (21 bytes, padded to 96)
        // pclntab at 96:
        //   ftab: 2 entries + sentinel = 24 bytes (96..120):
        //     (0x0, 24), (0x40, 32), (0x90, 0)
        //   _func[0] at pcln+24 (120): entryoff=0, nameoff=0
        //   _func[1] at pcln+32 (128): entryoff=0x40, nameoff=11
        let mut buf = vec![0u8; 144];
        buf[0..4].copy_from_slice(&0xffff_fff1u32.to_le_bytes());
        buf[6] = 1; // minLC
        buf[7] = 8; // ptrSize
        buf[8..16].copy_from_slice(&2u64.to_le_bytes()); // nfunc
        buf[24..32].copy_from_slice(&0x401000u64.to_le_bytes()); // textStart
        buf[32..40].copy_from_slice(&72u64.to_le_bytes()); // funcnameOffset
        buf[64..72].copy_from_slice(&96u64.to_le_bytes()); // pclnOffset
        buf[72..93].copy_from_slice(b"main.alpha\0main.beta\0");
        // ftab
        buf[96..100].copy_from_slice(&0x0u32.to_le_bytes());
        buf[100..104].copy_from_slice(&24u32.to_le_bytes());
        buf[104..108].copy_from_slice(&0x40u32.to_le_bytes());
        buf[108..112].copy_from_slice(&32u32.to_le_bytes());
        buf[112..116].copy_from_slice(&0x90u32.to_le_bytes());
        // _func[0] & _func[1]
        buf[120..124].copy_from_slice(&0x0u32.to_le_bytes());
        buf[124..128].copy_from_slice(&0u32.to_le_bytes());
        buf[128..132].copy_from_slice(&0x40u32.to_le_bytes());
        buf[132..136].copy_from_slice(&11u32.to_le_bytes());

        let got = parse_gopclntab(&buf, false, 0);
        assert_eq!(got, vec![(0x401000, Some(0x40), "main.alpha".into()), (0x401040, Some(0x50), "main.beta".into())]);
    }

    #[test]
    fn cleaning_up_after_exceptions_is_no_function() {
        let mut code = vec![0x90u8; 0x200];
        code[0x20..0x2a].copy_from_slice(&[0xb8, 0x00, 0x20, 0, 0, 0xe9, 0, 0, 0, 0]); // the handler of a function
        code[0x82..0x88].copy_from_slice(&[0x8b, 0x54, 0x24, 0x08, 0x8d, 0x42]); // one that checks the stack
        code[0x98..0xa2].copy_from_slice(&[0xb8, 0x00, 0x20, 0, 0, 0xe9, 0, 0, 0, 0]);
        code[0xc0..0xca].copy_from_slice(&[0xb8, 0x04, 0x20, 0, 0, 0xe9, 0, 0, 0, 0]); // puts something else into eax
        let mut data = Vec::new();
        // FuncInfo with three states, the unwind map behind it, and a method table.
        for v in [0x1993_0522u32, 3, 0x2010, 0, u32::MAX, 0x1040, 0, 0, 1, 0x1060, 0x1100] {
            data.extend_from_slice(&v.to_le_bytes());
        }
        let segment = |addr, data: Vec<u8>, exec| Segment { addr, size: data.len() as u64, data, write: false, exec };
        let mut p = Program { arch: "x86".into(), bits: 32, segments: vec![segment(0x1000, code, true), segment(0x2000, data, false)], ..Default::default() };
        p.segments[0].data[0x100..0x10c].copy_from_slice(&[0x20, 0x10, 0, 0, 0x80, 0x10, 0, 0, 0xc0, 0x10, 0, 0]);
        pointers_at(&mut p, vec![0x1100, 0x1104, 0x1108, 0x2008, 0x2014, 0x2024, 0x2028]);
        assert_eq!(p.pointers.into_iter().collect::<Vec<_>>(), [0x10c0, 0x1100]);
    }

    #[test]
    fn a_claimed_size_takes_no_memory() {
        let mut p = Program {
            bits: 64,
            segments: vec![Segment { addr: 0x1000, size: 1 << 50, data: vec![0; 16], write: true, exec: false }],
            ..Default::default()
        };
        p.write(0x1000 + (1 << 45), 7, 8);
        assert_eq!(p.segments[0].data.len(), 16);
        p.write(0x1000 + (200 << 20), 7, 8);
        p.write(0x1000 + (400 << 20), 7, 8);
        assert!(p.segments[0].data.len() < 256 << 20, "each may be near, but not all together");
        (p.segments[0].data, p.filled) = (vec![0; 16], 0);
        p.write(0x1100, 7, 8);
        assert_eq!((p.read(0x1100, 8), p.segments[0].data.len()), (Some(7), 0x108));
    }

    #[test]
    fn pointers_to_functions_are_told_from_the_cases_of_a_switch() {
        let mut code = vec![0x90u8; 0x100];
        code[0x10..0x17].copy_from_slice(&[0xff, 0x24, 0x85, 0x00, 0x20, 0, 0]); // jmp [0x2000 + eax * 4]
        code[0x30..0x35].copy_from_slice(&[0x68, 0x80, 0x10, 0, 0]); // push 0x1080
        code[0x90] = 0xcc;
        let mut data = Vec::new();
        for v in [0x1020u32, 0x1040, 0x1050, /* a method table */ 0x1060, 0x1091, 0x1077, 0x2000] {
            data.extend_from_slice(&v.to_le_bytes());
        }
        let segment = |addr, data: Vec<u8>, exec| Segment { addr, size: data.len() as u64, data, write: false, exec };
        let mut p = Program {
            format: "PE".into(),
            arch: "x86".into(),
            bits: 32,
            segments: vec![segment(0x1000, code, true), segment(0x2000, data, false)],
            ..Default::default()
        };
        // Something names the method table, which ends the one of the switch.
        p.segments[0].data[0x38..0x3c].copy_from_slice(&0x200cu32.to_le_bytes());
        let places = [0x1013, 0x1031, 0x1038].into_iter().chain((0x2000..0x201c).step_by(4)).collect();
        pointers_at(&mut p, places);
        // 0x1077 is neither aligned nor behind padding.
        assert_eq!(p.pointers.into_iter().collect::<Vec<_>>(), [0x1060, 0x1080, 0x1091]);
    }

    #[test]
    fn prologue_scanner_finds_x86_64_and_aarch64_functions() {
        let mut p = Program {
            format: "raw".into(),
            arch: "x86_64".into(),
            bits: 64,
            segments: vec![Segment {
                addr: 0x1000,
                size: 16,
                data: vec![0x55, 0x48, 0x89, 0xe5, 0xc3, 0x90, 0xf3, 0x0f, 0x1e, 0xfa, 0xc3, 0x90, 0x55, 0x48, 0x89, 0xe5],
                write: false,
                exec: true,
            }],
            ..Default::default()
        };
        scan_prologues(&mut p);
        assert!(p.seeds.contains_key(&0x1000));
        assert!(p.seeds.contains_key(&0x1006));
        assert!(p.seeds.contains_key(&0x100c));
    }

    #[test]
    fn pe_guard_check_of_32_bit_programs() {
        let read = |name: &str| std::fs::read(format!("{}/tests/bin/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap();
        let orig = read("guard.x86-windows-msvc");
        let p = load_pe(&orig);
        let slot = p.guard_check.expect("no check found");
        assert!(p.read(slot, 4).is_some_and(|f| p.is_code(f)), "{slot:#x} holds no function");
        assert_eq!(load_pe(&read("guard.x86_64-windows-msvc")).guard_check, None);
        // No load configuration, one of an older and shorter kind, and one that leads nowhere.
        let pe = u32::from_le_bytes(orig[0x3c..0x40].try_into().unwrap()) as usize;
        let dir = pe + 24 + 96 + 10 * 8;
        let rva = u32::from_le_bytes(orig[dir..dir + 4].try_into().unwrap());
        for (to, size) in [(0, 0), (0x00ff_f000, 64)] {
            let mut b = orig.clone();
            pe_set_dir(&mut b, false, 10, to, size);
            assert_eq!(load_pe(&b).guard_check, None);
        }
        let (_, va, _, raw, _) = pe_sec(&orig, ".rdata");
        let config = (rva - va + raw) as usize;
        assert_eq!(orig[config + 72..config + 76], (slot as u32).to_le_bytes());
        let mut short = orig.clone();
        short[config..config + 4].copy_from_slice(&72u32.to_le_bytes());
        assert_eq!(load_pe(&short).guard_check, None);
    }

    #[test]
    fn pe_pic_requires_relocations_and_not_stripped() {
        let specs = Specs::open().unwrap();
        let orig = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bin/guard.x86_64-windows-msvc")).unwrap();
        let opts = LoadOptions { arch: None, base: 0, entries: &[], slice: None, member: None, scan_prologues: false };
        let is_pic = |bytes: &[u8]| match load(bytes, &specs, &opts).unwrap() {
            Loaded::Program(p) => p.pic,
            _ => panic!("expected PE program"),
        };
        assert!(is_pic(&orig), "relocatable PE should have pic=true");

        let pe = u32::from_le_bytes(orig[0x3c..0x40].try_into().unwrap()) as usize;
        // Setting IMAGE_FILE_RELOCS_STRIPPED (0x0001) in FileHeader.Characteristics disables pic.
        let mut stripped = orig.clone();
        let ch = u16::from_le_bytes(stripped[pe + 22..pe + 24].try_into().unwrap()) | 0x0001;
        stripped[pe + 22..pe + 24].copy_from_slice(&ch.to_le_bytes());
        assert!(!is_pic(&stripped), "PE with IMAGE_FILE_RELOCS_STRIPPED must have pic=false");

        // Zeroing the base relocation data directory (index 5 in PE32+ OptionalHeader) disables pic.
        let mut no_dir = orig.clone();
        no_dir[pe + 176..pe + 184].fill(0);
        assert!(!is_pic(&no_dir), "PE with empty base relocation directory must have pic=false");
    }

    fn enc_sleb128(mut v: i64, out: &mut Vec<u8>) {
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if (v == 0 && b & 0x40 == 0) || (v == -1 && b & 0x40 != 0) {
                out.push(b);
                return;
            }
            out.push(b | 0x80);
        }
    }

    #[test]
    fn aps2_decodes_all_group_flags_and_resets_addend() {
        // 4 groups covering all 4 flag bits (1, 2, 4, 8), negative addend delta, and addend reset when bit 8 is clear.
        let mut buf = b"APS2".to_vec();
        enc_sleb128(7, &mut buf);
        enc_sleb128(0x2000, &mut buf);
        // Group 1: INFO | OFFSET_DELTA | ADDEND | HAS_ADDEND (0xf), 2 entries, delta=8, info=0x403, addend=+0x100
        for v in [2, 0xf, 8, 0x403, 0x100] {
            enc_sleb128(v, &mut buf);
        }
        // Group 2: INFO | HAS_ADDEND (0x9), 2 entries, info=0x403, per-entry (off_delta, add_delta) including negative delta
        for v in [2, 0x9, 0x403, 0x10, 0x20, 0x18, -0x10] {
            enc_sleb128(v, &mut buf);
        }
        // Group 3: INFO | OFFSET_DELTA (0x3), no HAS_ADDEND -> resets r_addend to 0
        for v in [2, 0x3, 8, (3i64 << 32) | 0x401] {
            enc_sleb128(v, &mut buf);
        }
        // Group 4: HAS_ADDEND only (0x8), 1 entry -> adds from reset 0
        for v in [1, 0x8, 0x20, (5i64 << 32) | 0x401, 0x50] {
            enc_sleb128(v, &mut buf);
        }
        let mut got = Vec::new();
        let mut budget = MAX_PACKED_RELOCS;
        decode_aps2(&buf, true, &mut budget, |o, i, a| got.push((o, i, a)));
        assert_eq!(
            got,
            vec![
                (0x2008, 0x403, 0x100),
                (0x2010, 0x403, 0x100),
                (0x2020, 0x403, 0x120),
                (0x2038, 0x403, 0x110),
                (0x2040, (3u64 << 32) | 0x401, 0),
                (0x2048, (3u64 << 32) | 0x401, 0),
                (0x2068, (5u64 << 32) | 0x401, 0x50),
            ]
        );
        // SHT_ANDROID_REL rejects groups with RELOCATION_GROUP_HAS_ADDEND_FLAG.
        let mut rel_got = Vec::new();
        let mut rel_budget = MAX_PACKED_RELOCS;
        decode_aps2(&buf, false, &mut rel_budget, |o, i, a| rel_got.push((o, i, a)));
        assert!(rel_got.is_empty());
    }

    #[test]
    fn relr_decodes_addresses_bitmaps_and_text_slots_fixture() {
        // 64-bit LE: leading odd bitmap ignored, then base 0x2000 + bitmap bits 0,2 -> 0x2008, 0x2018.
        let mut raw64 = Vec::new();
        for w in [0x3u64, 0x2000, 0b1010 | 1] {
            raw64.extend_from_slice(&w.to_le_bytes());
        }
        let mut got64 = Vec::new();
        let mut budget = MAX_PACKED_RELOCS;
        decode_relr(&raw64, true, false, &mut budget, |a| got64.push(a));
        assert_eq!(got64, vec![0x2000, 0x2008, 0x2018]);

        // 32-bit BE: base 0x1000 + bitmap bit 0 and bit 30 -> 0x1004, 0x1004 + 30*4 = 0x107c.
        let mut raw32 = Vec::new();
        for w in [0x1000u32, (1u32 << 31) | (1u32 << 1) | 1] {
            raw32.extend_from_slice(&w.to_be_bytes());
        }
        let mut got32 = Vec::new();
        decode_relr(&raw32, false, true, &mut budget, |a| got32.push(a));
        assert_eq!(got32, vec![0x1000, 0x1004, 0x107c]);

        // Real GNU ld -z pack-relative-relocs fixture: .relr.dyn slots 0x2e80 and 0x2e88 must enter reloc_slots and pointers.
        let specs = Specs::open().unwrap();
        let bytes = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bin/text-slots.x86_64-linux-gnu")).unwrap();
        let opts = LoadOptions { arch: None, base: 0, entries: &[], slice: None, member: None, scan_prologues: false };
        let Loaded::Program(p) = load(&bytes, &specs, &opts).unwrap() else { panic!("expected ELF program") };
        assert!(p.reloc_slots.iter().any(|&(a, sz)| 0x2e80 >= a && 0x2e88 < a + sz), "missing .relr.dyn slots: {:?}", p.reloc_slots);
        let p0 = p.read(0x2e80, 8).unwrap();
        let p1 = p.read(0x2e88, 8).unwrap();
        assert!(p.pointers.contains(&p0) && p.pointers.contains(&p1), "missing .relr.dyn targets {p0:#x}, {p1:#x} in {:?}", p.pointers);
    }

    #[test]
    fn damaged_packed_relocs_end_quickly_within_budget() {
        // 1. Cut off at every prefix of a valid stream, plus overlong SLEB128.
        let mut valid = b"APS2".to_vec();
        for v in [2, 0x1000, 2, 0xf, 8, 0x403, 0x200] {
            enc_sleb128(v, &mut valid);
        }
        for cut in 0..valid.len() {
            let mut budget = 1000;
            decode_aps2(&valid[..cut], true, &mut budget, |_, _, _| {});
        }
        let overlong = [b"APS2".as_slice(), &[0x80; 32]].concat();
        let mut budget = 1000;
        let mut count = 0usize;
        decode_aps2(&overlong, true, &mut budget, |_, _, _| count += 1);
        assert_eq!(count, 0);

        // 2. Zero group size, negative group size, group_size > remaining, unknown flags.
        for (total, gs, flags) in [(5, 0, 0), (5, -1, 0), (2, 10, 0), (2, 2, 0x20)] {
            let mut bad = b"APS2".to_vec();
            for v in [total, 0, gs, flags] {
                enc_sleb128(v, &mut bad);
            }
            let mut b = 1000;
            let mut n = 0usize;
            decode_aps2(&bad, true, &mut b, |_, _, _| n += 1);
            assert_eq!(n, 0, "({total}, {gs}, {flags})");
        }

        // 3. Endless group count + huge wrapping offsets: stops cleanly at budget in milliseconds.
        let mut endless = b"APS2".to_vec();
        for v in [i64::MAX, -4, i64::MAX, 0xf, 8, 0x403, 0x100] {
            enc_sleb128(v, &mut endless);
        }
        let cap = 4096usize;
        let mut b = cap;
        let mut n = 0usize;
        decode_aps2(&endless, true, &mut b, |_, _, _| n += 1);
        assert_eq!((n, b), (cap, 0));

        // 4. Hostile RELR stream with dense all-ones bitmaps stops cleanly at budget.
        let mut relr = Vec::with_capacity(8 * 200);
        relr.extend_from_slice(&0x1000u64.to_le_bytes());
        for _ in 0..199 {
            relr.extend_from_slice(&u64::MAX.to_le_bytes());
        }
        let mut rb = 500usize;
        let mut rn = 0usize;
        decode_relr(&relr, true, false, &mut rb, |_| rn += 1);
        assert_eq!((rn, rb), (500, 0));
    }

    #[test]
    fn header_end_protects_elf_headers_and_spares_bare_metal() {
        let mut ehdr = vec![0u8; 0x300];
        ehdr[0..8].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
        ehdr[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        ehdr[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        ehdr[56..58].copy_from_slice(&5u16.to_le_bytes()); // e_phnum -> 64 + 280 = 344
        let seg = Segment { addr: 0, size: 0x300, data: ehdr.clone(), write: false, exec: false };
        let p = Program { format: "ELF".into(), bits: 64, ..Default::default() };
        assert_eq!(p.header_end(&seg), 344);

        // Corrupt e_phnum larger than segment falls back to ELF header size (64).
        let mut corrupt = ehdr;
        corrupt[56..58].copy_from_slice(&5000u16.to_le_bytes());
        let seg_bad = Segment { addr: 0, size: 0x300, data: corrupt, write: false, exec: false };
        assert_eq!(p.header_end(&seg_bad), 64);

        // Bare-metal segment at address 0 without ELF magic is untouched.
        let bare = Segment { addr: 0, size: 0x100, data: vec![0x11; 0x100], write: false, exec: true };
        assert_eq!(p.header_end(&bare), 0);
    }

    #[test]
    fn sectionless_and_damaged_relr_elfs_load_safely() {
        let specs = Specs::open().unwrap();
        let orig = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bin/text-slots.x86_64-linux-gnu")).unwrap();
        let opts = LoadOptions { arch: None, base: 0, entries: &[], slice: None, member: None, scan_prologues: false };

        // 1. Strip all section headers (e_shoff=0, e_shnum=0, e_shstrndx=0): PT_DYNAMIC DT_RELR fallback still finds 0x2e80 and 0x2e88.
        let mut sectionless = orig.clone();
        sectionless[40..48].fill(0);
        sectionless[60..64].fill(0);
        let Loaded::Program(p) = load(&sectionless, &specs, &opts).unwrap() else { panic!("expected ELF") };
        assert!(p.reloc_slots.iter().any(|&(a, sz)| 0x2e80 >= a && 0x2e88 < a + sz), "PT_DYNAMIC DT_RELR missed: {:?}", p.reloc_slots);

        // 2. Damaged SHT_RELR (leading odd word + near-u64::MAX + dense bitmaps) through `load` ends quickly without panic.
        let mut damaged = orig;
        let shoff = u64::from_le_bytes(damaged[40..48].try_into().unwrap()) as usize;
        let shent = u16::from_le_bytes(damaged[58..60].try_into().unwrap()) as usize;
        let shnum = u16::from_le_bytes(damaged[60..62].try_into().unwrap()) as usize;
        let relr_sh = (0..shnum).map(|i| shoff + i * shent).find(|&s| u32::from_le_bytes(damaged[s + 4..s + 8].try_into().unwrap()) == 19).unwrap();
        let payload_off = damaged.len();
        let mut payload = Vec::new();
        payload.extend_from_slice(&0x3u64.to_le_bytes()); // odd before any base
        payload.extend_from_slice(&(u64::MAX - 7).to_le_bytes()); // near u64::MAX
        for _ in 0..500 {
            payload.extend_from_slice(&u64::MAX.to_le_bytes());
        }
        damaged.extend_from_slice(&payload);
        damaged[relr_sh + 24..relr_sh + 32].copy_from_slice(&(payload_off as u64).to_le_bytes());
        damaged[relr_sh + 32..relr_sh + 40].copy_from_slice(&(payload.len() as u64).to_le_bytes());
        let Loaded::Program(_) = load(&damaged, &specs, &opts).unwrap() else { panic!("expected ELF") };
    }

    fn pe_sec(buf: &[u8], want: &str) -> (usize, u32, u32, u32, u32) {
        let pe = u32::from_le_bytes(buf[0x3c..0x40].try_into().unwrap()) as usize;
        let nsec = u16::from_le_bytes(buf[pe + 6..pe + 8].try_into().unwrap()) as usize;
        let opt = u16::from_le_bytes(buf[pe + 20..pe + 22].try_into().unwrap()) as usize;
        let sh = pe + 24 + opt;
        for i in 0..nsec {
            let o = sh + 40 * i;
            let name = std::str::from_utf8(&buf[o..o + 8]).unwrap().trim_end_matches('\0');
            if name == want {
                let u = |k| u32::from_le_bytes(buf[o + k..o + k + 4].try_into().unwrap());
                return (o, u(12), u(8), u(20), u(16));
            }
        }
        panic!("missing section {want}");
    }

    fn pe_set_dir(buf: &mut [u8], is_64: bool, entry: usize, rva: u32, size: u32) {
        let pe = u32::from_le_bytes(buf[0x3c..0x40].try_into().unwrap()) as usize;
        let o = pe + 24 + if is_64 { 112 } else { 96 } + entry * 8;
        buf[o..o + 4].copy_from_slice(&rva.to_le_bytes());
        buf[o + 4..o + 8].copy_from_slice(&size.to_le_bytes());
    }

    fn load_pe(buf: &[u8]) -> Program {
        let specs = Specs::open().unwrap();
        let opts = LoadOptions { arch: None, base: 0, entries: &[], slice: None, member: None, scan_prologues: false };
        match load(buf, &specs, &opts).unwrap() {
            Loaded::Program(p) => *p,
            _ => panic!("expected PE program"),
        }
    }

    #[test]
    fn pe_imports_cover_ordinals_missing_oft_header_names_bss_and_va_delayload() {
        use object::pe::{ImageDelayloadDescriptor, ImageImportDescriptor, IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT, IMAGE_DIRECTORY_ENTRY_IMPORT, IMAGE_ORDINAL_FLAG32, IMAGE_ORDINAL_FLAG64};
        use object::{LittleEndian as LE, U32};

        let orig64 = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bin/sample.x86_64-windows-gnu")).unwrap();
        let orig32 = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bin/sample.x86-windows-gnu")).unwrap();

        // 1. 64-bit: ordinals (including 0), missing OFT with IAT in another section (.tls), header-area names, and VirtualSize > SizeOfRawData tail.
        let mut b = orig64.clone();
        let (sh_b, va_b, _, rp_b, rs_b) = pe_sec(&b, ".buildid");
        let (sh_t, va_t, _, rp_t, _) = pe_sec(&b, ".tls");
        // Put DLL name and hint/name inside PE header padding (0x380 < SizeOfHeaders 0x400 < .text 0x1000).
        b[0x380..0x388].copy_from_slice(b"hdr.dll\0");
        b[0x388..0x391].copy_from_slice(b"\0\0hdr_fn\0");
        // Put a DLL name at the exact end of .buildid raw data (no explicit NUL) with VirtualSize > SizeOfRawData.
        let bss_name = b"bss_tail.dll";
        let bss_off = rs_b as usize - bss_name.len();
        b[rp_b as usize + bss_off..rp_b as usize + rs_b as usize].copy_from_slice(bss_name);
        b[sh_b + 8..sh_b + 12].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualSize = 0x1000 > SizeOfRawData = 0x200
        // Put thunk list for descriptor 0 (missing OFT) into .tls ending right at SizeOfRawData with VirtualSize > SizeOfRawData:
        // [hdr_fn, ordinal_0, ordinal_77], no explicit zero thunk (zero-filled tail in virtual memory).
        let (_, _, _, _, rs_t) = pe_sec(&b, ".tls");
        let th_off = rs_t as usize - 24;
        b[rp_t as usize + th_off..rp_t as usize + th_off + 8].copy_from_slice(&0x388u64.to_le_bytes());
        b[rp_t as usize + th_off + 8..rp_t as usize + th_off + 16].copy_from_slice(&IMAGE_ORDINAL_FLAG64.to_le_bytes());
        b[rp_t as usize + th_off + 16..rp_t as usize + th_off + 24].copy_from_slice(&(IMAGE_ORDINAL_FLAG64 | 77).to_le_bytes());
        b[sh_t + 8..sh_t + 12].copy_from_slice(&0x1000u32.to_le_bytes());
        let th_rva = va_t + th_off as u32;
        // Put two descriptors + null terminator into .buildid at offset 0x40.
        let d0 = ImageImportDescriptor {
            original_first_thunk: U32::new(LE, 0),
            time_date_stamp: U32::new(LE, 0),
            forwarder_chain: U32::new(LE, 0),
            name: U32::new(LE, 0x380),
            first_thunk: U32::new(LE, th_rva),
        };
        let d1 = ImageImportDescriptor {
            original_first_thunk: U32::new(LE, th_rva),
            time_date_stamp: U32::new(LE, 0),
            forwarder_chain: U32::new(LE, 0),
            name: U32::new(LE, va_b + bss_off as u32),
            first_thunk: U32::new(LE, th_rva),
        };
        let mut descs = Vec::new();
        descs.extend_from_slice(object::pod::bytes_of(&d0));
        descs.extend_from_slice(object::pod::bytes_of(&d1));
        descs.extend_from_slice(&[0u8; 20]);
        b[rp_b as usize + 0x40..rp_b as usize + 0x40 + descs.len()].copy_from_slice(&descs);
        pe_set_dir(&mut b, true, IMAGE_DIRECTORY_ENTRY_IMPORT, va_b + 0x40, descs.len() as u32);
        let p = load_pe(&b);
        assert_eq!(p.libraries, vec!["bss_tail.dll", "hdr.dll"]);
        let names: Vec<(&str, &str)> = p.imports.iter().map(|i| (i.library.as_deref().unwrap_or(""), i.name.as_str())).collect();
        assert!(names.contains(&("hdr.dll", "hdr_fn")), "{names:?}");
        assert!(names.contains(&("hdr.dll", "ordinal_0")), "{names:?}");
        assert!(names.contains(&("hdr.dll", "ordinal_77")), "{names:?}");
        assert!(names.contains(&("bss_tail.dll", "hdr_fn")), "{names:?}");
        assert!(p.notes.is_empty(), "{:?}", p.notes);

        // 2. 32-bit: old-kind VA-based delay-load descriptor (attributes bit 0 clear) across sections + ordinals.
        let mut b32 = orig32.clone();
        let (sh_b, va_b, _, rp_b, _) = pe_sec(&b32, ".buildid");
        let (sh_d, va_d, _, rp_d, _) = pe_sec(&b32, ".data");
        let (sh_t, va_t, _, rp_t, _) = pe_sec(&b32, ".tls");
        let base32 = 0x0040_0000u32;
        b32[rp_d as usize + 0xc0..rp_d as usize + 0xcc].copy_from_slice(b"legacy32.dll");
        b32[rp_d as usize + 0xcc] = 0;
        b32[rp_d as usize + 0xd0..rp_d as usize + 0xd9].copy_from_slice(b"\0\0va_sym\0");
        b32[sh_d + 8..sh_d + 12].copy_from_slice(&0x100u32.to_le_bytes());
        // INT in .tls holds 32-bit VA to hint/name, ordinal 0, ordinal 9, and null terminator.
        let int_off = rp_t as usize + 0x40;
        b32[int_off..int_off + 4].copy_from_slice(&(base32 + va_d + 0xd0).to_le_bytes());
        b32[int_off + 4..int_off + 8].copy_from_slice(&IMAGE_ORDINAL_FLAG32.to_le_bytes());
        b32[int_off + 8..int_off + 12].copy_from_slice(&(IMAGE_ORDINAL_FLAG32 | 9).to_le_bytes());
        b32[int_off + 12..int_off + 16].fill(0);
        b32[sh_t + 8..sh_t + 12].copy_from_slice(&0x80u32.to_le_bytes());
        let dd = ImageDelayloadDescriptor {
            attributes: U32::new(LE, 0), // old VA-based format (bit 0 clear)
            dll_name_rva: U32::new(LE, base32 + va_d + 0xc0),
            module_handle_rva: U32::new(LE, 0),
            import_address_table_rva: U32::new(LE, base32 + va_t + 0x80),
            import_name_table_rva: U32::new(LE, base32 + va_t + 0x40),
            bound_import_address_table_rva: U32::new(LE, 0),
            unload_information_table_rva: U32::new(LE, 0),
            time_date_stamp: U32::new(LE, 0),
        };
        let mut dbytes = Vec::new();
        dbytes.extend_from_slice(object::pod::bytes_of(&dd));
        dbytes.extend_from_slice(&[0u8; 32]);
        b32[rp_b as usize + 0x40..rp_b as usize + 0x40 + dbytes.len()].copy_from_slice(&dbytes);
        b32[sh_b + 8..sh_b + 12].copy_from_slice(&0xc0u32.to_le_bytes());
        pe_set_dir(&mut b32, false, IMAGE_DIRECTORY_ENTRY_IMPORT, 0, 0);
        pe_set_dir(&mut b32, false, IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT, va_b + 0x40, dbytes.len() as u32);
        let p32 = load_pe(&b32);
        assert_eq!(p32.libraries, vec!["legacy32.dll"]);
        let names32: Vec<&str> = p32.imports.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names32, vec!["ordinal_0", "ordinal_9", "va_sym"]);
        let va_sym = p32.imports.iter().find(|i| i.name == "va_sym").unwrap();
        assert_eq!(va_sym.slots, vec![(base32 + va_t + 0x80) as u64]);
        assert!(p32.notes.is_empty(), "{:?}", p32.notes);
    }

    #[test]
    fn pe_imports_reject_invalid_rvas_and_bound_damaged_tables() {
        use object::pe::{ImageImportDescriptor, IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT, IMAGE_DIRECTORY_ENTRY_IMPORT};
        use object::{LittleEndian as LE, U32};

        let orig64 = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bin/sample.x86_64-windows-gnu")).unwrap();

        // 1. PE with no import directories: 0 libraries, 0 imports, 0 import diagnostics.
        let mut empty = orig64.clone();
        pe_set_dir(&mut empty, true, IMAGE_DIRECTORY_ENTRY_IMPORT, 0, 0);
        pe_set_dir(&mut empty, true, IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT, 0, 0);
        let p = load_pe(&empty);
        assert!(p.libraries.is_empty() && p.imports.is_empty() && p.notes.is_empty());

        // 2. Counter-examples: rva=0 (must NOT read "MZ"), unmapped gap (0x500), unterminated string at section end (vs <= rs),
        //    and 64-bit non-ordinal thunk with upper bits set (bound VA).
        let mut bad = orig64.clone();
        let (sh_b, va_b, _, rp_b, _) = pe_sec(&bad, ".buildid");
        let (sh_t, va_t, _, rp_t, _) = pe_sec(&bad, ".tls");
        // Section .tls with VirtualSize == 0x20 <= SizeOfRawData (0x200), filled with non-NUL bytes at 0x10..0x20.
        bad[rp_t as usize + 0x10..rp_t as usize + 0x20].fill(b'A');
        bad[sh_t + 8..sh_t + 12].copy_from_slice(&0x20u32.to_le_bytes());
        // Thunks in .buildid: [gap 0x500, unterminated .tls+0x10, 64-bit bound VA with upper bits set, 0].
        let th_off = rp_b as usize + 0x80;
        bad[th_off..th_off + 8].copy_from_slice(&0x500u64.to_le_bytes());
        bad[th_off + 8..th_off + 16].copy_from_slice(&((va_t + 0x10) as u64).to_le_bytes());
        bad[th_off + 16..th_off + 24].copy_from_slice(&0x0000_7ff8_0001_2345u64.to_le_bytes());
        bad[th_off + 24..th_off + 32].fill(0);
        // Descriptor with name RVA = 0 (must NOT read "MZ" from DOS header!).
        let d = ImageImportDescriptor {
            original_first_thunk: U32::new(LE, va_b + 0x80),
            time_date_stamp: U32::new(LE, 0),
            forwarder_chain: U32::new(LE, 0),
            name: U32::new(LE, 0),
            first_thunk: U32::new(LE, va_b + 0x100),
        };
        bad[rp_b as usize + 0x40..rp_b as usize + 0x54].copy_from_slice(object::pod::bytes_of(&d));
        bad[rp_b as usize + 0x54..rp_b as usize + 0x68].fill(0);
        bad[sh_b + 8..sh_b + 12].copy_from_slice(&0x180u32.to_le_bytes());
        pe_set_dir(&mut bad, true, IMAGE_DIRECTORY_ENTRY_IMPORT, va_b + 0x40, 40);
        let p = load_pe(&bad);
        assert!(p.libraries.is_empty(), "must not read MZ or garbage as library: {:?}", p.libraries);
        assert_eq!(p.imports.len(), 3, "all 3 slots kept: {:?}", p.imports.iter().map(|i| &i.name).collect::<Vec<_>>());
        assert!(p.imports.iter().all(|i| i.name.starts_with("import_")));
        assert!(p.notes.iter().any(|n| n == "4 import names could not be read"), "{:?}", p.notes);

        // 3. Invalid import directory RVA does not fail loading and adds a diagnostic.
        let mut bad_dir = orig64.clone();
        pe_set_dir(&mut bad_dir, true, IMAGE_DIRECTORY_ENTRY_IMPORT, 0x999000, 40);
        let p = load_pe(&bad_dir);
        assert!(p.notes.iter().any(|n| n == "import directory could not be read"), "{:?}", p.notes);

        // 4. Endless descriptor list (> MAX_DESCRIPTORS) and aliasing thunk bomb (> MAX_IMPORTS) terminate quickly within caps.
        let mut bomb = orig64.clone();
        let (sh_rel, va_rel, _, _, _) = pe_sec(&bomb, ".reloc");
        let extra_off = bomb.len() as u32;
        // Append 128 KB of non-zero descriptors pointing to a 64 KB non-zero thunk array (no null terminators anywhere).
        let desc_bytes = 5_000 * 20;
        let thunk_bytes = 8_192 * 8;
        let total = (desc_bytes + thunk_bytes) as u32;
        let thunk_rva = va_rel + desc_bytes as u32;
        let d = ImageImportDescriptor {
            original_first_thunk: U32::new(LE, thunk_rva),
            time_date_stamp: U32::new(LE, 0),
            forwarder_chain: U32::new(LE, 0),
            name: U32::new(LE, va_rel),
            first_thunk: U32::new(LE, thunk_rva),
        };
        let raw_d = object::pod::bytes_of(&d);
        for _ in 0..5_000 {
            bomb.extend_from_slice(raw_d);
        }
        // Fill thunks with valid ordinal values (fast, non-zero) so all 8,192 per descriptor would run if uncapped.
        for i in 0..8_192u64 {
            bomb.extend_from_slice(&(object::pe::IMAGE_ORDINAL_FLAG64 | (i & 0xffff)).to_le_bytes());
        }
        bomb[sh_rel + 8..sh_rel + 12].copy_from_slice(&total.to_le_bytes());
        bomb[sh_rel + 16..sh_rel + 20].copy_from_slice(&total.to_le_bytes());
        bomb[sh_rel + 20..sh_rel + 24].copy_from_slice(&extra_off.to_le_bytes());
        pe_set_dir(&mut bomb, true, IMAGE_DIRECTORY_ENTRY_IMPORT, va_rel, total);
        let p = load_pe(&bomb);
        assert!(p.imports.len() <= 131_072, "import cap exceeded: {}", p.imports.len());
        assert!(p.notes.iter().any(|n| n.contains("safety limit")), "{:?}", p.notes);
    }

    #[test]
    fn arm_symbol_pointer_and_exidx_mode_precedence() {
        let specs = Specs::open().unwrap();
        let opts = LoadOptions { arch: None, base: 0, entries: &[], slice: None, member: None, scan_prologues: false };
        let load_arm = |bytes: &[u8]| match load(bytes, &specs, &opts).unwrap() {
            Loaded::Program(p) => *p,
            _ => panic!("expected ELF program"),
        };
        let fix = |n: &str| std::fs::read(format!("{}/tests/bin/{n}", env!("CARGO_MANIFEST_DIR"))).unwrap();

        // 1. Issue 28: ARM symbol (bit 0 clear) behind Thumb symbol stays ARM and is not guessed.
        let p = load_arm(&fix("arm-sym-mode.arm-linux-gnueabihf"));
        let thumb_a = p.seeds.iter().find(|(_, s)| s.name.as_deref() == Some("in_thumb")).map(|(&a, _)| a).unwrap();
        let arm_a = p.seeds.iter().find(|(_, s)| s.name.as_deref() == Some("in_arm")).map(|(&a, _)| a).unwrap();
        assert_eq!((p.thumb.get(&thumb_a), p.guessed.contains(&thumb_a)), (Some(&true), false));
        assert_eq!((p.thumb.get(&arm_a), p.guessed.contains(&arm_a)), (Some(&false), false));

        // 2. Issue 29: unwind-only functions before and after a Thumb symbol take Thumb, even if e_entry == .text.
        let ex_bytes = fix("arm-exidx-mode.arm-linux-gnueabihf");
        let mut ex_entry = ex_bytes.clone();
        ex_entry[24..28].copy_from_slice(&0x1024cu32.to_le_bytes());
        for (tag, raw) in [("e0", &ex_bytes), ("etext", &ex_entry)] {
            let p = load_arm(raw);
            for a in [0x1024c_u64, 0x10264, 0x10270] {
                assert_eq!(p.thumb.get(&a), Some(&true), "{tag} at {a:#x}: thumb={:?}", p.thumb);
            }
            assert!(!p.guessed.contains(&0x10264), "{tag} visible must not be guessed");
        }

        // 3. Relocated pointers settle Thumb (bit 0 set) and ARM (bit 0 clear, start of known function);
        //    an even pointer into the middle of a Thumb function does not force ARM there.
        let p = load_arm(&fix("arm-hidden-mode.arm-linux-gnueabihf"));
        assert_eq!((p.thumb.get(&0x10260), p.guessed.contains(&0x10260)), (Some(&true), true)); // lead_thumb
        assert_eq!((p.thumb.get(&0x10278), p.guessed.contains(&0x10278)), (Some(&true), false)); // ptr_thumb
        assert_eq!((p.thumb.get(&0x10284), p.guessed.contains(&0x10284)), (Some(&false), false)); // ptr_arm
        assert!(!p.thumb.contains_key(&0x1027c));

        // 4. Mapping symbols ($a/$t) stay above everything.
        let mapped = load_arm(&fix("stubs-plt.arm-linux-gnueabihf"));
        assert!(mapped.mapped, "stubs-plt has $t/$a mapping symbols");
    }

    #[test]
    fn init_arrays_skip_sentinels_imports_and_cover_relocs_and_ctors() {
        let specs = Specs::open().unwrap();
        let opts = LoadOptions { arch: None, base: 0, entries: &[], slice: None, member: None, scan_prologues: false };
        let load_elf = |bytes: &[u8]| match load(bytes, &specs, &opts).unwrap() {
            Loaded::Program(p) => *p,
            _ => panic!("expected ELF program"),
        };

        // 1. 64-bit shared library with R E first segment: .init_array/.fini_array/.ctors/.dtors hold 0, -1, 4 RELATIVE entries, and 1 import.
        let orig64 = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bin/init-array.aarch64-linux-gnu")).unwrap();
        let p64 = load_elf(&orig64);
        let init_seeds: Vec<u64> = p64.seeds.iter().filter(|(_, s)| s.source == "init_array").map(|(&a, _)| a).collect();
        assert_eq!(init_seeds.len(), 4, "64-bit RELATIVE init_array seeds: {init_seeds:#x?}");
        assert!(!p64.seeds.contains_key(&0) && !p64.seeds.contains_key(&u64::MAX), "sentinel seeded: {:?}", p64.seeds.keys().collect::<Vec<_>>());
        assert_eq!(p64.seeds.len(), 5, "expected 4 constructors + visible, got {:?}", p64.seeds.keys().collect::<Vec<_>>());

        // Non-zero stale bytes in the import slot (.init_array[3] at offset 0x1018) must still be ignored because it has an import relocation.
        let visible_addr = p64.exports.iter().find(|e| e.name == "visible").unwrap().addr;
        let fake_code = visible_addr + 4;
        assert!(p64.is_code(fake_code) && !p64.seeds.contains_key(&fake_code));
        let mut stale_imp = orig64.clone();
        stale_imp[0x1018..0x1020].copy_from_slice(&fake_code.to_le_bytes());
        let p_stale = load_elf(&stale_imp);
        assert!(!p_stale.seeds.contains_key(&fake_code), "import slot with non-zero file bytes was seeded");

        // 2. APS2 (SHT_ANDROID_RELA): pack the 4 RELATIVE entries and ext_init into APS2; file bytes stay 0.
        let mut aps2 = orig64.clone();
        let shoff = u64::from_le_bytes(aps2[40..48].try_into().unwrap()) as usize;
        let shent = u16::from_le_bytes(aps2[58..60].try_into().unwrap()) as usize;
        let shnum = u16::from_le_bytes(aps2[60..62].try_into().unwrap()) as usize;
        let rela_sh = (0..shnum).map(|i| shoff + i * shent).find(|&s| u32::from_le_bytes(aps2[s + 4..s + 8].try_into().unwrap()) == 4).unwrap();
        let rela_off = u64::from_le_bytes(aps2[rela_sh + 24..rela_sh + 32].try_into().unwrap()) as usize;
        let rela_sz = u64::from_le_bytes(aps2[rela_sh + 32..rela_sh + 40].try_into().unwrap()) as usize;
        let mut rels: Vec<(u64, u64, i64)> = Vec::new();
        for chunk in aps2[rela_off..rela_off + rela_sz].chunks_exact(24) {
            let off = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
            let info = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
            let add = i64::from_le_bytes(chunk[16..24].try_into().unwrap());
            rels.push((off, info, add));
        }
        let mut packed = b"APS2".to_vec();
        enc_sleb128(rels.len() as i64, &mut packed);
        enc_sleb128(0, &mut packed);
        enc_sleb128(rels.len() as i64, &mut packed);
        enc_sleb128(APS2_GROUP_HAS_ADDEND, &mut packed);
        let (mut prev_off, mut prev_add) = (0u64, 0i64);
        for &(off, info, add) in &rels {
            enc_sleb128(off.wrapping_sub(prev_off) as i64, &mut packed);
            enc_sleb128(info as i64, &mut packed);
            enc_sleb128(add.wrapping_sub(prev_add), &mut packed);
            (prev_off, prev_add) = (off, add);
        }
        let payload_off = aps2.len();
        aps2.extend_from_slice(&packed);
        aps2[rela_sh + 4..rela_sh + 8].copy_from_slice(&SHT_ANDROID_RELA.to_le_bytes());
        aps2[rela_sh + 24..rela_sh + 32].copy_from_slice(&(payload_off as u64).to_le_bytes());
        aps2[rela_sh + 32..rela_sh + 40].copy_from_slice(&(packed.len() as u64).to_le_bytes());
        let p_aps2 = load_elf(&aps2);
        let aps2_inits: Vec<u64> = p_aps2.seeds.iter().filter(|(_, s)| s.source == "init_array").map(|(&a, _)| a).collect();
        assert_eq!(aps2_inits, init_seeds, "APS2 init_array seeds differed");
        assert!(!p_aps2.seeds.contains_key(&0));

        // 3. RELR (SHT_RELR): store in-place values for the 4 relative slots and replace .rela.dyn with SHT_RELR.
        let mut relr = orig64.clone();
        let mut relr_buf = Vec::new();
        for &(off, info, add) in &rels {
            if (info & 0xffff_ffff) == 1027 {
                relr[off as usize..off as usize + 8].copy_from_slice(&(add as u64).to_le_bytes());
                relr_buf.extend_from_slice(&off.to_le_bytes());
            }
        }
        let relr_off = relr.len();
        relr.extend_from_slice(&relr_buf);
        relr[rela_sh + 4..rela_sh + 8].copy_from_slice(&SHT_RELR.to_le_bytes());
        relr[rela_sh + 24..rela_sh + 32].copy_from_slice(&(relr_off as u64).to_le_bytes());
        relr[rela_sh + 32..rela_sh + 40].copy_from_slice(&(relr_buf.len() as u64).to_le_bytes());
        let p_relr = load_elf(&relr);
        let relr_inits: Vec<u64> = p_relr.seeds.iter().filter(|(_, s)| s.source == "init_array").map(|(&a, _)| a).collect();
        assert_eq!(relr_inits, init_seeds, "RELR init_array seeds differed");
        assert!(!p_relr.seeds.contains_key(&0));

        // 4. 32-bit shared library: skips 0 and 0xffffffff, finds all 4 real entries.
        let orig32 = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bin/init-array.x86-linux-gnu")).unwrap();
        let p32 = load_elf(&orig32);
        let init32: Vec<u64> = p32.seeds.iter().filter(|(_, s)| s.source == "init_array").map(|(&a, _)| a).collect();
        assert_eq!(init32.len(), 4, "32-bit init_array seeds: {init32:#x?}");
        assert!(!p32.seeds.contains_key(&0) && !p32.seeds.contains_key(&(u32::MAX as u64)));

        // On 32-bit ARM, a -1 (0xffffffff) sentinel must be skipped before seed() so bit 0 cannot pollute p.thumb.
        let mut arm32 = orig32;
        arm32[18..20].copy_from_slice(&40u16.to_le_bytes()); // EM_ARM
        let p_arm = load_elf(&arm32);
        assert!(!p_arm.thumb.contains_key(&0xffff_fffe), "ARM -1 sentinel polluted p.thumb: {:?}", p_arm.thumb);

        // 5. Static non-PIE executable with no relocations: .preinit_array/.init_array/.fini_array/.ctors/.dtors all work without p.pointers.
        let exec = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bin/init-array-exec.aarch64-linux-gnu")).unwrap();
        let p_exec = load_elf(&exec);
        assert!(p_exec.pointers.is_empty(), "static non-PIE should have no relocated pointers");
        let exec_inits: Vec<u64> = p_exec.seeds.iter().filter(|(_, s)| s.source == "init_array").map(|(&a, _)| a).collect();
        assert_eq!(exec_inits.len(), 5, "expected all 5 preinit/init/fini/ctor/dtor seeds, got {exec_inits:#x?}");
    }

    #[test]
    fn elf_header_is_never_code_but_objects_and_firmware_at_zero_stay() {
        let specs = Specs::open().unwrap();
        let opts = LoadOptions { arch: None, base: 0, entries: &[], slice: None, member: None, scan_prologues: false };
        let load_elf = |bytes: &[u8]| match load(bytes, &specs, &opts).unwrap() {
            Loaded::Program(p) => *p,
            _ => panic!("expected ELF program"),
        };

        // 1. Executable first segment starting with ELF header + program headers: no address in [0, header_end) is code.
        let orig = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bin/init-array.aarch64-linux-gnu")).unwrap();
        let p = load_elf(&orig);
        let hdr_end = p.header_end(&p.segments[0]);
        assert_eq!(hdr_end, 64 + 4 * 56);
        for a in [0u64, 4, 0x10, 0x40, hdr_end - 4] {
            assert!(!p.is_code(a), "{a:#x} inside ELF header/PHDR must not be code");
        }
        let visible = p.exports.iter().find(|e| e.name == "visible").unwrap().addr;
        assert!(p.is_code(visible), "real function at {visible:#x} must remain code");

        // 2. Symbol, entry point, and RELATIVE pointer targeting inside the PHDR table (0x40) are all rejected.
        let mut hostile = orig.clone();
        hostile[24..32].copy_from_slice(&0x40u64.to_le_bytes()); // e_entry = 0x40
        // Point visible's .dynsym st_value to 0x40.
        let shoff = u64::from_le_bytes(hostile[40..48].try_into().unwrap()) as usize;
        let shent = u16::from_le_bytes(hostile[58..60].try_into().unwrap()) as usize;
        let shnum = u16::from_le_bytes(hostile[60..62].try_into().unwrap()) as usize;
        let dynsym = (0..shnum).map(|i| shoff + i * shent).find(|&s| u32::from_le_bytes(hostile[s + 4..s + 8].try_into().unwrap()) == 11).unwrap();
        let ds_off = u64::from_le_bytes(hostile[dynsym + 24..dynsym + 32].try_into().unwrap()) as usize;
        let ds_sz = u64::from_le_bytes(hostile[dynsym + 32..dynsym + 40].try_into().unwrap()) as usize;
        for off in (ds_off..ds_off + ds_sz).step_by(24) {
            if u64::from_le_bytes(hostile[off + 8..off + 16].try_into().unwrap()) == visible {
                hostile[off + 8..off + 16].copy_from_slice(&0x40u64.to_le_bytes());
            }
        }
        // Also aim the first R_AARCH64_RELATIVE relocation addend at 0x40 (pointer + init_array).
        let rela_sh = (0..shnum).map(|i| shoff + i * shent).find(|&s| u32::from_le_bytes(hostile[s + 4..s + 8].try_into().unwrap()) == 4).unwrap();
        let rela_off = u64::from_le_bytes(hostile[rela_sh + 24..rela_sh + 32].try_into().unwrap()) as usize;
        hostile[rela_off + 16..rela_off + 24].copy_from_slice(&0x40u64.to_le_bytes());
        let mut p_hostile = load_elf(&hostile);
        p_hostile.seed(0x40, None, Some(16), "unwind_table");
        assert!(!p_hostile.seeds.contains_key(&0x40), "header address 0x40 was seeded");
        assert!(!p_hostile.is_code(0x40), "header pointer 0x40 must not pass is_code");

        // 3. Non-PIE ELF at 0x400000 with executable header segment rejects [0x400000, 0x400000 + hdr_end) and accepts hdr_end.
        let mut ehdr = vec![0x90u8; 0x300];
        ehdr[0..8].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
        ehdr[32..40].copy_from_slice(&64u64.to_le_bytes());
        ehdr[54..56].copy_from_slice(&56u16.to_le_bytes());
        ehdr[56..58].copy_from_slice(&3u16.to_le_bytes()); // header_end = 64 + 168 = 232 (0xe8)
        let non_pie = Program {
            format: "ELF".into(),
            kind: "executable",
            bits: 64,
            segments: vec![Segment { addr: 0x40_0000, size: 0x300, data: ehdr.clone(), write: false, exec: true }],
            ..Default::default()
        };
        assert!(!non_pie.is_code(0x40_0000) && !non_pie.is_code(0x40_0040) && !non_pie.is_code(0x40_00e7));
        assert!(non_pie.is_code(0x40_00e8));
        // With the table moved to the end, as tools that edit libraries do, the code in front of it stays code.
        let mut moved = non_pie;
        moved.segments[0].data[32..40].copy_from_slice(&0x200u64.to_le_bytes());
        assert!(!moved.is_code(0x40_003f) && moved.is_code(0x40_0040) && moved.is_code(0x40_01ff));

        // 4. Positive controls: relocatable .o (even if bytes start with \x7fELF), bare-metal ELF at 0, and raw firmware at 0 stay code.
        let obj = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bin/object.x86_64-linux-gnu")).unwrap();
        let p_obj = load_elf(&obj);
        assert_eq!(p_obj.kind, "relocatable_object");
        assert!(p_obj.seeds.values().any(|s| s.name.as_deref() == Some("crc32")));
        let obj_magic = Program {
            format: "ELF".into(),
            kind: "relocatable_object",
            bits: 64,
            segments: vec![Segment { addr: 0, size: 0x300, data: ehdr, write: false, exec: true }],
            ..Default::default()
        };
        assert!(obj_magic.is_code(0));

        let bare_elf = Program {
            format: "ELF".into(),
            kind: "executable",
            bits: 32,
            segments: vec![Segment { addr: 0, size: 0x100, data: vec![0x00, 0x20, 0x70, 0x47], write: false, exec: true }],
            ..Default::default()
        };
        assert!(bare_elf.is_code(0));

        let raw_opts = LoadOptions { arch: Some("avr"), base: 0, entries: &[], slice: None, member: None, scan_prologues: false };
        let Loaded::Program(p_fw) = load(&[0x89, 0x0f, 0x08, 0x95], &specs, &raw_opts).unwrap() else { panic!("expected raw") };
        assert!(p_fw.is_code(0) && p_fw.seeds.contains_key(&0));
    }

    #[test]
    fn damaged_xz_files_are_refused() {
        let file = include_bytes!("../tests/bin/debugdata-android.x86_64-linux-gnu");
        let f = object::File::parse(&file[..]).unwrap();
        let good = f.section_by_name(".gnu_debugdata").unwrap().data().unwrap();
        let out = unxz(good, DEBUGDATA_LIMIT).unwrap();
        assert!(object::File::parse(&*out).unwrap().symbols().any(|s| s.name() == Ok("hidden_helper")));
        assert_eq!(xz_memory(good), Some(8 << 20), "what `xz` asks for without an option");
        // The limit holds whatever the file says.
        assert!(unxz(good, out.len()).is_ok());
        assert_eq!(unxz(good, out.len() - 1).unwrap_err().to_string(), "it is too large");
        // The header of the first block begins at 12; its filter is 0x21 with one byte for the memory.
        let at = 12 + good[12..].windows(2).position(|w| w == [0x21, 1]).unwrap() + 2;
        for (memory, refused) in [(28, false), (29, true), (40, true), (255, true)] {
            let mut bad = good.to_vec();
            bad[at] = memory;
            assert_eq!(unxz(&bad, DEBUGDATA_LIMIT).unwrap_err().to_string() == "it asks for too much memory", refused, "{memory}");
        }
        for n in 0..good.len() {
            if n < good.len() - 12 {
                assert!(unxz(&good[..n], DEBUGDATA_LIMIT).is_err(), "cut at {n}");
            }
            let mut bad = good.to_vec();
            bad[n] ^= 0xff;
            let _ = unxz(&bad, DEBUGDATA_LIMIT); // no panic
        }
    }
}
