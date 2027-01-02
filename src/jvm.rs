//! Native pure-Rust JVM `.class` and `.jar` bytecode lifter.
//!
//! Parses Java class files (`0xCAFEBABE`, versions 45..=70) and `.jar` archives containing
//! `.class` entries, recovering class inheritance (`TypeDef` + `Vtable`), fields, method
//! signatures, string constants, external references, and structured `ir::Stmt` bodies
//! directly from JVM bytecode without requiring a JVM.

use crate::ir::*;
use std::collections::{BTreeMap, BTreeSet};

const MAX_JAR_CLASSES: usize = 512;
const MAX_CLASS_BYTES: usize = 4 * 1024 * 1024;
const MAX_CODE_BYTES: usize = 256 * 1024;

/// True when `data` is a single JVM `.class` file (distinct from Mach-O universal fat binaries,
/// which also start with `0xCAFEBABE` followed by a small architecture count <= 20).
pub fn is_jvm_class(data: &[u8]) -> bool {
    if data.len() < 16 || data.get(0..4) != Some(&[0xCA, 0xFE, 0xBA, 0xBE]) {
        return false;
    }
    let major = u16::from_be_bytes([data[6], data[7]]);
    // Java class major versions: 45 (JDK 1.1) through 75 (future JDKs); Mach-O fat nfat_arch is 1..=20
    (45..=75).contains(&major)
}

/// True when `data` is a ZIP archive (`.jar`) containing at least one `.class` entry and NOT an Android `.apk`.
pub fn is_jar_archive(data: &[u8]) -> bool {
    if data.len() < 30 || !data.starts_with(b"PK\x03\x04") {
        return false;
    }
    let mut pos = 0usize;
    let mut has_class = false;
    let mut entries = 0usize;
    while pos + 30 <= data.len() && entries < 1024 {
        if data.get(pos..pos + 4) != Some(b"PK\x03\x04") {
            break;
        }
        let comp_sz = u32::from_le_bytes([data[pos + 18], data[pos + 19], data[pos + 20], data[pos + 21]]) as usize;
        let name_len = u16::from_le_bytes([data[pos + 26], data[pos + 27]]) as usize;
        let extra_len = u16::from_le_bytes([data[pos + 28], data[pos + 29]]) as usize;
        let nstart = pos + 30;
        let Some(nb) = data.get(nstart..nstart.saturating_add(name_len)) else { break };
        if nb == b"AndroidManifest.xml" || nb == b"classes.dex" {
            return false;
        }
        if nb.ends_with(b".class") {
            has_class = true;
        }
        pos = nstart.saturating_add(name_len).saturating_add(extra_len).saturating_add(comp_sz);
        entries += 1;
    }
    has_class
}

/// Lift a JVM `.class` or `.jar` directly into `m`. Returns `true` if recognized and lifted.
pub fn lift_if_jvm(data: &[u8], m: &mut Model, max_functions: usize, interface_only: bool) -> bool {
    let classes: Vec<(String, Vec<u8>)> = if is_jvm_class(data) {
        vec![("class".into(), data.to_vec())]
    } else if is_jar_archive(data) {
        extract_jar_classes(data)
    } else {
        return false;
    };
    if classes.is_empty() {
        return false;
    }

    m.kind = if classes.len() > 1 { "archive" } else { "executable" }.into();
    m.format = if is_jar_archive(data) { "JVM JAR" } else { "JVM Class" }.into();
    m.os = "JVM".into();
    m.architecture = "jvm".into();
    m.bits = 64;
    m.endianness = "big";
    m.stripped = false;

    let mut internal_fns: BTreeSet<String> = BTreeSet::new();
    let mut parsed_classes = Vec::new();
    for (entry_name, bytes) in &classes {
        if let Some(cls) = parse_class(bytes, entry_name) {
            for meth in &cls.methods {
                internal_fns.insert(format!("{}.{}", cls.name, meth.name));
            }
            parsed_classes.push(cls);
        }
    }
    if parsed_classes.is_empty() {
        return false;
    }

    let mut imports_set: BTreeMap<(String, String), (Option<String>, Vec<String>)> = BTreeMap::new();
    let mut strings_set: BTreeSet<String> = BTreeSet::new();
    let mut synth_addr = 0x1000u64;
    let mut fn_count = 0usize;

    for cls in &parsed_classes {
        let mut fields = Vec::new();
        for (idx, fld) in cls.fields.iter().enumerate() {
            fields.push(Field {
                name: fld.name.clone(),
                ty: jvm_field_type(&fld.descriptor),
                offset: (idx as u64) * 8,
            });
        }
        m.types.push(TypeDef {
            name: cls.name.clone(),
            kind: "struct",
            size: (fields.len() as u64).max(1) * 8,
            fields,
            values: Vec::new(),
        });

        let mut bases = Vec::new();
        if let Some(sup) = &cls.super_name {
            if sup != "java.lang.Object" {
                bases.push(sup.clone());
            }
        }
        bases.extend(cls.interfaces.clone());
        let vmethods: Vec<String> = cls
            .methods
            .iter()
            .filter(|mt| (mt.access_flags & 0x0008) == 0 && mt.name != "<init>" && mt.name != "<clinit>")
            .map(|mt| format!("{}.{}", cls.name, mt.name))
            .collect();
        if !bases.is_empty() || !vmethods.is_empty() {
            m.vtables.push(Vtable {
                class: cls.name.clone(),
                bases,
                address: synth_addr,
                methods: vmethods,
                parts: Vec::new(),
            });
        }

        for s in &cls.string_constants {
            strings_set.insert(s.clone());
        }

        for meth in &cls.methods {
            if fn_count >= max_functions {
                break;
            }
            let full_name = format!("{}.{}", cls.name, meth.name);
            let (params, ret_ty) = parse_method_descriptor(&meth.descriptor, (meth.access_flags & 0x0008) == 0, &cls.name);
            let is_public = (meth.access_flags & 0x0001) != 0;
            let is_entry = meth.name == "main" && meth.descriptor == "([Ljava/lang/String;)V";
            let addr = synth_addr;
            synth_addr += (meth.code.len() as u64).max(16).next_multiple_of(16);

            let (body, calls, uses, fstrings, complexity, insns) = if interface_only || meth.code.is_empty() {
                (Vec::new(), Vec::new(), Vec::new(), Vec::new(), 1, 0)
            } else {
                lift_bytecode(&meth.code, &cls.cp, &params, &internal_fns, &mut imports_set)
            };

            if is_entry {
                m.entry_points.push(addr);
            }
            if is_public {
                m.exports.push(Export {
                    name: full_name.clone(),
                    address: addr,
                    kind: "function",
                    function: Some(full_name.clone()),
                });
            }

            m.functions.push(Function {
                name: full_name,
                demangled: None,
                source: cls.source_file.clone(),
                recognized: None,
                address: addr,
                size: meth.code.len() as u64,
                instructions: insns,
                cyclomatic_complexity: complexity,
                found_by: "jvm",
                entry_point: is_entry,
                exported: is_public,
                never_returns: false,
                recovery: if meth.code.is_empty() && (meth.access_flags & 0x0500) != 0 {
                    // abstract or native method
                    "partial"
                } else {
                    "complete"
                },
                warnings: if (meth.access_flags & 0x0100) != 0 {
                    vec!["JNI native method (no JVM bytecode body)".into()]
                } else if (meth.access_flags & 0x0400) != 0 {
                    vec!["abstract method".into()]
                } else {
                    Vec::new()
                },
                returns: ret_ty,
                parameters: params,
                signature_from: "jvm",
                parameters_may_be_missing: false,
                declared: None,
                locals: Vec::new(),
                globals: Vec::new(),
                calls,
                uses,
                calls_through_pointers: false,
                strings: fstrings,
                body,
            });
            fn_count += 1;
        }
    }

    for ((lib, name), (ret, params)) in imports_set {
        if !m.libraries.contains(&lib) {
            m.libraries.push(lib.clone());
        }
        m.imports.push(Import {
            library: Some(lib),
            name,
            kind: "function",
            demangled: None,
            returns: ret,
            parameters: params,
            arity: None,
        });
    }
    m.libraries.sort();
    m.libraries.dedup();
    for (idx, s) in strings_set.into_iter().take(1024).enumerate() {
        m.strings.push(StringRef { address: 0x100000 + (idx as u64) * 4, value: s });
    }
    m.types.sort_by(|a, b| a.name.cmp(&b.name));
    m.functions.sort_by(|a, b| a.address.cmp(&b.address));
    m.exports.sort_by(|a, b| a.name.cmp(&b.name));
    true
}

fn extract_jar_classes(data: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos + 30 <= data.len() && count < 4096 && out.len() < MAX_JAR_CLASSES {
        if data.get(pos..pos + 4) != Some(b"PK\x03\x04") {
            break;
        }
        let method = u16::from_le_bytes([data[pos + 8], data[pos + 9]]);
        let comp_sz = u32::from_le_bytes([data[pos + 18], data[pos + 19], data[pos + 20], data[pos + 21]]) as usize;
        let name_len = u16::from_le_bytes([data[pos + 26], data[pos + 27]]) as usize;
        let extra_len = u16::from_le_bytes([data[pos + 28], data[pos + 29]]) as usize;
        let nstart = pos + 30;
        let Some(nb) = data.get(nstart..nstart.saturating_add(name_len)) else { break };
        let name = String::from_utf8_lossy(nb).to_string();
        let dstart = nstart.saturating_add(name_len).saturating_add(extra_len);
        let Some(payload) = data.get(dstart..dstart.saturating_add(comp_sz)) else { break };
        pos = dstart.saturating_add(comp_sz);
        count += 1;

        if !name.ends_with(".class") || comp_sz == 0 || comp_sz > MAX_CLASS_BYTES {
            continue;
        }
        let decoded = match method {
            0 => Some(payload.to_vec()),
            8 => miniz_oxide::inflate::decompress_to_vec_with_limit(payload, MAX_CLASS_BYTES).ok(),
            _ => None,
        };
        if let Some(raw) = decoded {
            if is_jvm_class(&raw) {
                out.push((name, raw));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

#[derive(Clone, Debug)]
enum CpEntry {
    Empty,
    Utf8(String),
    Int(i32),
    Float(f32),
    Long(i64),
    Double(f64),
    Class(u16),
    StringRef(u16),
    MemberRef(u16, u16),
    NameAndType(u16, u16),
}

struct JvmField {
    name: String,
    descriptor: String,
}

struct JvmMethod {
    access_flags: u16,
    name: String,
    descriptor: String,
    code: Vec<u8>,
}

struct JvmClass {
    name: String,
    super_name: Option<String>,
    interfaces: Vec<String>,
    source_file: Option<String>,
    fields: Vec<JvmField>,
    methods: Vec<JvmMethod>,
    string_constants: Vec<String>,
    cp: Vec<CpEntry>,
}

struct Cursor<'a> {
    b: &'a [u8],
    p: usize,
}
impl<'a> Cursor<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, p: 0 }
    }
    fn u8(&mut self) -> Option<u8> {
        let v = *self.b.get(self.p)?;
        self.p += 1;
        Some(v)
    }
    fn u16(&mut self) -> Option<u16> {
        let s = self.b.get(self.p..self.p + 2)?;
        self.p += 2;
        Some(u16::from_be_bytes([s[0], s[1]]))
    }
    fn u32(&mut self) -> Option<u32> {
        let s = self.b.get(self.p..self.p + 4)?;
        self.p += 4;
        Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }
    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.b.get(self.p..self.p.checked_add(n)?)?;
        self.p += n;
        Some(s)
    }
}

fn cp_utf8(cp: &[CpEntry], idx: u16) -> Option<&str> {
    match cp.get(idx as usize)? {
        CpEntry::Utf8(s) => Some(s.as_str()),
        _ => None,
    }
}

fn cp_class(cp: &[CpEntry], idx: u16) -> Option<String> {
    match cp.get(idx as usize)? {
        CpEntry::Class(n) => cp_utf8(cp, *n).map(|s| s.replace('/', ".")),
        _ => None,
    }
}

fn cp_member(cp: &[CpEntry], idx: u16) -> Option<(String, String, String)> {
    let CpEntry::MemberRef(cls_i, nat_i) = cp.get(idx as usize)? else { return None };
    let cls = cp_class(cp, *cls_i)?;
    let CpEntry::NameAndType(n_i, d_i) = cp.get(*nat_i as usize)? else { return None };
    Some((cls, cp_utf8(cp, *n_i)?.to_string(), cp_utf8(cp, *d_i)?.to_string()))
}

fn parse_class(bytes: &[u8], fallback: &str) -> Option<JvmClass> {
    let mut c = Cursor::new(bytes);
    if c.u32()? != 0xCAFEBABE {
        return None;
    }
    let _minor = c.u16()?;
    let major = c.u16()?;
    if !(45..=75).contains(&major) {
        return None;
    }
    let cp_count = c.u16()? as usize;
    if cp_count == 0 || cp_count > 65535 {
        return None;
    }
    let mut cp = vec![CpEntry::Empty; cp_count];
    let mut i = 1usize;
    while i < cp_count {
        let tag = c.u8()?;
        match tag {
            1 => {
                let len = c.u16()? as usize;
                let raw = c.bytes(len)?;
                cp[i] = CpEntry::Utf8(String::from_utf8_lossy(raw).to_string());
            }
            3 => cp[i] = CpEntry::Int(c.u32()? as i32),
            4 => cp[i] = CpEntry::Float(f32::from_bits(c.u32()?)),
            5 => {
                let hi = c.u32()? as u64;
                let lo = c.u32()? as u64;
                cp[i] = CpEntry::Long(((hi << 32) | lo) as i64);
                i += 1;
            }
            6 => {
                let hi = c.u32()? as u64;
                let lo = c.u32()? as u64;
                cp[i] = CpEntry::Double(f64::from_bits((hi << 32) | lo));
                i += 1;
            }
            7 => cp[i] = CpEntry::Class(c.u16()?),
            8 => cp[i] = CpEntry::StringRef(c.u16()?),
            9..=11 => cp[i] = CpEntry::MemberRef(c.u16()?, c.u16()?),
            12 => cp[i] = CpEntry::NameAndType(c.u16()?, c.u16()?),
            15 => {
                let _ = c.bytes(3)?;
            }
            16 | 19 | 20 => {
                let _ = c.u16()?;
            }
            17 | 18 => {
                let _ = c.bytes(4)?;
            }
            _ => return None,
        }
        i += 1;
    }

    let _access = c.u16()?;
    let this_idx = c.u16()?;
    let super_idx = c.u16()?;
    let name = cp_class(&cp, this_idx).unwrap_or_else(|| fallback.trim_end_matches(".class").replace('/', "."));
    let super_name = if super_idx == 0 { None } else { cp_class(&cp, super_idx) };
    let iface_cnt = c.u16()? as usize;
    let mut interfaces = Vec::new();
    for _ in 0..iface_cnt {
        if let Some(inm) = cp_class(&cp, c.u16()?) {
            interfaces.push(inm);
        }
    }

    let field_cnt = c.u16()? as usize;
    let mut fields = Vec::new();
    for _ in 0..field_cnt {
        let _af = c.u16()?;
        let ni = c.u16()?;
        let di = c.u16()?;
        let ac = c.u16()? as usize;
        for _ in 0..ac {
            let _ = c.u16()?;
            let alen = c.u32()? as usize;
            let _ = c.bytes(alen)?;
        }
        if let (Some(fnm), Some(fd)) = (cp_utf8(&cp, ni), cp_utf8(&cp, di)) {
            fields.push(JvmField { name: fnm.to_string(), descriptor: fd.to_string() });
        }
    }

    let method_cnt = c.u16()? as usize;
    let mut methods = Vec::new();
    for _ in 0..method_cnt {
        let af = c.u16()?;
        let ni = c.u16()?;
        let di = c.u16()?;
        let ac = c.u16()? as usize;
        let mut code = Vec::new();
        for _ in 0..ac {
            let ani = c.u16()?;
            let alen = c.u32()? as usize;
            let adata = c.bytes(alen)?;
            if cp_utf8(&cp, ani) == Some("Code") && adata.len() >= 8 {
                let clen = u32::from_be_bytes([adata[4], adata[5], adata[6], adata[7]]) as usize;
                if let Some(cb) = adata.get(8..8 + clen.min(MAX_CODE_BYTES)) {
                    code = cb.to_vec();
                }
            }
        }
        if let (Some(mn), Some(md)) = (cp_utf8(&cp, ni), cp_utf8(&cp, di)) {
            methods.push(JvmMethod {
                access_flags: af,
                name: mn.to_string(),
                descriptor: md.to_string(),
                code,
            });
        }
    }

    let attr_cnt = c.u16()? as usize;
    let mut source_file = None;
    for _ in 0..attr_cnt {
        let ani = c.u16()?;
        let alen = c.u32()? as usize;
        let adata = c.bytes(alen)?;
        if cp_utf8(&cp, ani) == Some("SourceFile") && adata.len() == 2 {
            let sfi = u16::from_be_bytes([adata[0], adata[1]]);
            source_file = cp_utf8(&cp, sfi).map(String::from);
        }
    }

    let mut string_constants = Vec::new();
    for entry in &cp {
        if let CpEntry::StringRef(ui) = entry {
            if let Some(s) = cp_utf8(&cp, *ui) {
                if !s.is_empty() {
                    string_constants.push(s.to_string());
                }
            }
        }
    }

    Some(JvmClass { name, super_name, interfaces, source_file, fields, methods, string_constants, cp })
}

fn parse_one_jvm_type(s: &str) -> (&str, String) {
    let mut chars = s.chars();
    match chars.next() {
        Some('B') => (chars.as_str(), "int8_t".into()),
        Some('C') => (chars.as_str(), "uint16_t".into()),
        Some('D') => (chars.as_str(), "double".into()),
        Some('F') => (chars.as_str(), "float".into()),
        Some('I') => (chars.as_str(), "int32_t".into()),
        Some('J') => (chars.as_str(), "int64_t".into()),
        Some('S') => (chars.as_str(), "int16_t".into()),
        Some('Z') => (chars.as_str(), "bool".into()),
        Some('V') => (chars.as_str(), "void".into()),
        Some('L') => {
            if let Some(semi) = chars.as_str().find(';') {
                let cls = &chars.as_str()[..semi];
                let rest = &chars.as_str()[semi + 1..];
                let ty = if cls == "java/lang/String" { "char *".into() } else { "void *".into() };
                (rest, ty)
            } else {
                ("", "void *".into())
            }
        }
        Some('[') => {
            let (rest, inner) = parse_one_jvm_type(chars.as_str());
            (rest, format!("{inner} *"))
        }
        _ => ("", "int32_t".into()),
    }
}

fn jvm_field_type(desc: &str) -> String {
    parse_one_jvm_type(desc).1
}

fn parse_method_descriptor(desc: &str, has_this: bool, _cls: &str) -> (Vec<Variable>, String) {
    let mut params = Vec::new();
    let mut idx = 0usize;
    if has_this {
        params.push(Variable { name: "this".into(), ty: "void *".into() });
        idx = 1;
    }
    let Some(close) = desc.find(')') else { return (params, "void".into()) };
    let mut inner = desc.strip_prefix('(').map(|s| &s[..close.saturating_sub(1)]).unwrap_or("");
    while !inner.is_empty() {
        let (rest, ty) = parse_one_jvm_type(inner);
        params.push(Variable { name: format!("param_{idx}"), ty });
        idx += 1;
        if rest.len() == inner.len() {
            break;
        }
        inner = rest;
    }
    let ret = parse_one_jvm_type(&desc[close + 1..]).1;
    (params, ret)
}

fn pop(stack: &mut Vec<Expr>) -> Expr {
    stack.pop().unwrap_or_else(|| Expr::Var("stack_underflow".into()))
}

fn local_var(slot: usize, params: &[Variable]) -> Expr {
    if let Some(p) = params.get(slot) {
        Expr::Var(p.name.clone())
    } else {
        Expr::Var(format!("local_{slot}"))
    }
}

fn lift_bytecode(
    code: &[u8],
    cp: &[CpEntry],
    params: &[Variable],
    internal_fns: &BTreeSet<String>,
    imports_set: &mut BTreeMap<(String, String), (Option<String>, Vec<String>)>,
) -> (Vec<Stmt>, Vec<String>, Vec<String>, Vec<String>, u64, u64) {
    let mut stmts = Vec::new();
    let mut stack: Vec<Expr> = Vec::new();
    let mut calls = BTreeSet::new();
    let mut uses = BTreeSet::new();
    let mut fstrings = BTreeSet::new();
    let mut branches = 0u64;
    let mut insns = 0u64;

    // Pre-scan branch targets to emit labels cleanly.
    let mut targets = BTreeSet::new();
    let mut pc = 0usize;
    while pc < code.len() && insns < 10_000 {
        let op = code[pc];
        insns += 1;
        let step = match op {
            0x10 | 0x12 | 0x15..=0x19 | 0x36..=0x3a | 0xbc => 2,
            0x11 | 0x13 | 0x14 | 0x84 | 0xb2..=0xb8 | 0xbb | 0xbd | 0xc0 | 0xc1 => 3,
            0x99..=0xa8 => {
                if let Some(s) = code.get(pc + 1..pc + 3) {
                    let off = i16::from_be_bytes([s[0], s[1]]) as isize;
                    if let Ok(tgt) = usize::try_from(pc as isize + off) {
                        targets.insert(tgt);
                    }
                }
                3
            }
            0xb9 | 0xba => 5,
            0xc5 => 4,
            0xc8 => 5,
            _ => 1,
        };
        pc += step;
    }

    pc = 0;
    let mut step_guard = 0usize;
    while pc < code.len() && step_guard < 10_000 {
        step_guard += 1;
        if targets.contains(&pc) {
            stmts.push(Stmt::Label(format!("L_{pc:x}")));
        }
        let op = code[pc];
        let next_pc = match op {
            0x00 => pc + 1, // nop
            0x01 => {
                stack.push(Expr::Int("0".into()));
                pc + 1
            }
            0x02..=0x08 => {
                stack.push(Expr::Int((op as i32 - 3).to_string()));
                pc + 1
            }
            0x09 | 0x0a => {
                stack.push(Expr::Int((op - 9).to_string()));
                pc + 1
            }
            0x0b..=0x0d => {
                stack.push(Expr::Real(format!("{}.0", op - 0x0b)));
                pc + 1
            }
            0x0e | 0x0f => {
                stack.push(Expr::Real(format!("{}.0", op - 0x0e)));
                pc + 1
            }
            0x10 => {
                let v = *code.get(pc + 1).unwrap_or(&0) as i8;
                stack.push(Expr::Int(v.to_string()));
                pc + 2
            }
            0x11 => {
                let v = code.get(pc + 1..pc + 3).map(|s| i16::from_be_bytes([s[0], s[1]])).unwrap_or(0);
                stack.push(Expr::Int(v.to_string()));
                pc + 3
            }
            0x12 | 0x13 | 0x14 => {
                let idx = if op == 0x12 {
                    *code.get(pc + 1).unwrap_or(&0) as u16
                } else {
                    code.get(pc + 1..pc + 3).map(|s| u16::from_be_bytes([s[0], s[1]])).unwrap_or(0)
                };
                match cp.get(idx as usize) {
                    Some(CpEntry::Int(v)) => stack.push(Expr::Int(v.to_string())),
                    Some(CpEntry::Long(v)) => stack.push(Expr::Int(v.to_string())),
                    Some(CpEntry::Float(v)) => stack.push(Expr::Real(format!("{v:?}"))),
                    Some(CpEntry::Double(v)) => stack.push(Expr::Real(format!("{v:?}"))),
                    Some(CpEntry::StringRef(ui)) => {
                        let s = cp_utf8(cp, *ui).unwrap_or("").to_string();
                        if !s.is_empty() {
                            fstrings.insert(s.clone());
                        }
                        stack.push(Expr::Text(s));
                    }
                    _ => stack.push(Expr::Int(idx.to_string())),
                }
                pc + if op == 0x12 { 2 } else { 3 }
            }
            0x15..=0x19 => {
                let slot = *code.get(pc + 1).unwrap_or(&0) as usize;
                stack.push(local_var(slot, params));
                pc + 2
            }
            0x1a..=0x1d => {
                stack.push(local_var((op - 0x1a) as usize, params));
                pc + 1
            }
            0x1e..=0x21 => {
                stack.push(local_var((op - 0x1e) as usize, params));
                pc + 1
            }
            0x22..=0x25 => {
                stack.push(local_var((op - 0x22) as usize, params));
                pc + 1
            }
            0x26..=0x29 => {
                stack.push(local_var((op - 0x26) as usize, params));
                pc + 1
            }
            0x2a..=0x2d => {
                stack.push(local_var((op - 0x2a) as usize, params));
                pc + 1
            }
            0x36..=0x3a => {
                let slot = *code.get(pc + 1).unwrap_or(&0) as usize;
                let v = pop(&mut stack);
                stmts.push(Stmt::Assign { target: local_var(slot, params), value: v });
                pc + 2
            }
            0x3b..=0x3e => {
                let v = pop(&mut stack);
                stmts.push(Stmt::Assign { target: local_var((op - 0x3b) as usize, params), value: v });
                pc + 1
            }
            0x3f..=0x42 => {
                let v = pop(&mut stack);
                stmts.push(Stmt::Assign { target: local_var((op - 0x3f) as usize, params), value: v });
                pc + 1
            }
            0x4b..=0x4e => {
                let v = pop(&mut stack);
                stmts.push(Stmt::Assign { target: local_var((op - 0x4b) as usize, params), value: v });
                pc + 1
            }
            0x57 | 0x58 => {
                let _ = stack.pop();
                pc + 1
            }
            0x59 => {
                if let Some(top) = stack.last().cloned() {
                    stack.push(top);
                }
                pc + 1
            }
            0x60 | 0x61 | 0x62 | 0x63 => {
                let r = pop(&mut stack);
                let l = pop(&mut stack);
                stack.push(Expr::Binary { op: "+", left: Box::new(l), right: Box::new(r) });
                pc + 1
            }
            0x64 | 0x65 | 0x66 | 0x67 => {
                let r = pop(&mut stack);
                let l = pop(&mut stack);
                stack.push(Expr::Binary { op: "-", left: Box::new(l), right: Box::new(r) });
                pc + 1
            }
            0x68 | 0x69 | 0x6a | 0x6b => {
                let r = pop(&mut stack);
                let l = pop(&mut stack);
                stack.push(Expr::Binary { op: "*", left: Box::new(l), right: Box::new(r) });
                pc + 1
            }
            0x6c | 0x6d | 0x6e | 0x6f => {
                let r = pop(&mut stack);
                let l = pop(&mut stack);
                stack.push(Expr::Binary { op: "/", left: Box::new(l), right: Box::new(r) });
                pc + 1
            }
            0x70 | 0x71 => {
                let r = pop(&mut stack);
                let l = pop(&mut stack);
                stack.push(Expr::Binary { op: "%", left: Box::new(l), right: Box::new(r) });
                pc + 1
            }
            0x74..=0x77 => {
                let v = pop(&mut stack);
                stack.push(Expr::Unary { op: "-", value: Box::new(v) });
                pc + 1
            }
            0x78 | 0x79 => {
                let r = pop(&mut stack);
                let l = pop(&mut stack);
                stack.push(Expr::Binary { op: "<<", left: Box::new(l), right: Box::new(r) });
                pc + 1
            }
            0x7a..=0x7d => {
                let r = pop(&mut stack);
                let l = pop(&mut stack);
                stack.push(Expr::Binary { op: ">>", left: Box::new(l), right: Box::new(r) });
                pc + 1
            }
            0x7e | 0x7f => {
                let r = pop(&mut stack);
                let l = pop(&mut stack);
                stack.push(Expr::Binary { op: "&", left: Box::new(l), right: Box::new(r) });
                pc + 1
            }
            0x80 | 0x81 => {
                let r = pop(&mut stack);
                let l = pop(&mut stack);
                stack.push(Expr::Binary { op: "|", left: Box::new(l), right: Box::new(r) });
                pc + 1
            }
            0x82 | 0x83 => {
                let r = pop(&mut stack);
                let l = pop(&mut stack);
                stack.push(Expr::Binary { op: "^", left: Box::new(l), right: Box::new(r) });
                pc + 1
            }
            0x84 => {
                // iinc
                let slot = *code.get(pc + 1).unwrap_or(&0) as usize;
                let inc = *code.get(pc + 2).unwrap_or(&0) as i8;
                let v = local_var(slot, params);
                stmts.push(Stmt::Assign {
                    target: v.clone(),
                    value: Expr::Binary { op: "+", left: Box::new(v), right: Box::new(Expr::Int(inc.to_string())) },
                });
                pc + 3
            }
            0x99..=0x9e => {
                branches += 1;
                let cmp_op = match op {
                    0x99 => "==",
                    0x9a => "!=",
                    0x9b => "<",
                    0x9c => ">=",
                    0x9d => ">",
                    _ => "<=",
                };
                let off = code.get(pc + 1..pc + 3).map(|s| i16::from_be_bytes([s[0], s[1]]) as isize).unwrap_or(3);
                let tgt = usize::try_from(pc as isize + off).unwrap_or(pc + 3);
                let v = pop(&mut stack);
                stmts.push(Stmt::If {
                    condition: Expr::Binary { op: cmp_op, left: Box::new(v), right: Box::new(Expr::Int("0".into())) },
                    then: vec![Stmt::Goto(format!("L_{tgt:x}"))],
                    otherwise: Vec::new(),
                });
                pc + 3
            }
            0x9f..=0xa4 => {
                branches += 1;
                let cmp_op = match op {
                    0x9f => "==",
                    0xa0 => "!=",
                    0xa1 => "<",
                    0xa2 => ">=",
                    0xa3 => ">",
                    _ => "<=",
                };
                let off = code.get(pc + 1..pc + 3).map(|s| i16::from_be_bytes([s[0], s[1]]) as isize).unwrap_or(3);
                let tgt = usize::try_from(pc as isize + off).unwrap_or(pc + 3);
                let r = pop(&mut stack);
                let l = pop(&mut stack);
                stmts.push(Stmt::If {
                    condition: Expr::Binary { op: cmp_op, left: Box::new(l), right: Box::new(r) },
                    then: vec![Stmt::Goto(format!("L_{tgt:x}"))],
                    otherwise: Vec::new(),
                });
                pc + 3
            }
            0xa7 => {
                let off = code.get(pc + 1..pc + 3).map(|s| i16::from_be_bytes([s[0], s[1]]) as isize).unwrap_or(3);
                let tgt = usize::try_from(pc as isize + off).unwrap_or(pc + 3);
                stmts.push(Stmt::Goto(format!("L_{tgt:x}")));
                pc + 3
            }
            0xac..=0xb0 => {
                let v = pop(&mut stack);
                stmts.push(Stmt::Return(Some(v)));
                pc + 1
            }
            0xb1 => {
                stmts.push(Stmt::Return(None));
                pc + 1
            }
            0xb2 => {
                let idx = code.get(pc + 1..pc + 3).map(|s| u16::from_be_bytes([s[0], s[1]])).unwrap_or(0);
                let gname = cp_member(cp, idx).map(|(c, n, _)| format!("{c}.{n}")).unwrap_or_else(|| format!("static_{idx}"));
                stack.push(Expr::Global(gname));
                pc + 3
            }
            0xb3 => {
                let idx = code.get(pc + 1..pc + 3).map(|s| u16::from_be_bytes([s[0], s[1]])).unwrap_or(0);
                let gname = cp_member(cp, idx).map(|(c, n, _)| format!("{c}.{n}")).unwrap_or_else(|| format!("static_{idx}"));
                let v = pop(&mut stack);
                stmts.push(Stmt::Assign { target: Expr::Global(gname), value: v });
                pc + 3
            }
            0xb4 => {
                let idx = code.get(pc + 1..pc + 3).map(|s| u16::from_be_bytes([s[0], s[1]])).unwrap_or(0);
                let fname = cp_member(cp, idx).map(|(_, n, _)| n).unwrap_or_else(|| format!("field_{idx}"));
                let base = pop(&mut stack);
                stack.push(Expr::Field { base: Box::new(base), field: fname, arrow: true });
                pc + 3
            }
            0xb5 => {
                let idx = code.get(pc + 1..pc + 3).map(|s| u16::from_be_bytes([s[0], s[1]])).unwrap_or(0);
                let fname = cp_member(cp, idx).map(|(_, n, _)| n).unwrap_or_else(|| format!("field_{idx}"));
                let val = pop(&mut stack);
                let base = pop(&mut stack);
                stmts.push(Stmt::Assign { target: Expr::Field { base: Box::new(base), field: fname, arrow: true }, value: val });
                pc + 3
            }
            0xb6..=0xb9 => {
                let idx = code.get(pc + 1..pc + 3).map(|s| u16::from_be_bytes([s[0], s[1]])).unwrap_or(0);
                let is_static = op == 0xb8;
                let (cls, mname, mdesc) = cp_member(cp, idx).unwrap_or_else(|| ("unknown".into(), format!("method_{idx}"), "()V".into()));
                let (mparams, mret) = parse_method_descriptor(&mdesc, !is_static, &cls);
                let mut args = Vec::new();
                for _ in 0..mparams.len() {
                    args.push(pop(&mut stack));
                }
                args.reverse();
                let full = format!("{cls}.{mname}");
                let target = if internal_fns.contains(&full) {
                    calls.insert(full.clone());
                    Target::Function(full)
                } else {
                    uses.insert(full.clone());
                    imports_set.insert((cls, full.clone()), (Some(mret.clone()), mparams.into_iter().map(|v| v.ty).collect()));
                    Target::Import(full)
                };
                let call = Call { target, arguments: args };
                if mret == "void" {
                    stmts.push(Stmt::Call(call));
                } else {
                    stack.push(Expr::Call(Box::new(call)));
                }
                pc + if op == 0xb9 { 5 } else { 3 }
            }
            0xbb => {
                let idx = code.get(pc + 1..pc + 3).map(|s| u16::from_be_bytes([s[0], s[1]])).unwrap_or(0);
                let cname = cp_class(cp, idx).unwrap_or_else(|| format!("obj_{idx}"));
                stack.push(Expr::Call(Box::new(Call {
                    target: Target::Primitive("new".into()),
                    arguments: vec![Expr::Text(cname)],
                })));
                pc + 3
            }
            0xba => pc + 5,
            0xbc => pc + 2,
            0xbd | 0xc0 | 0xc1 => pc + 3,
            0xc5 => pc + 4,
            0xc8 => pc + 5,
            _ => pc + 1,
        };
        pc = next_pc;
    }

    (
        stmts,
        calls.into_iter().collect(),
        uses.into_iter().collect(),
        fstrings.into_iter().collect(),
        branches + 1,
        insns,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_minimal_class() -> Vec<u8> {
        // Class `Demo` with method `public static int add(int a, int b) { return a + b; }`
        let mut b = Vec::new();
        b.extend_from_slice(&0xCAFEBABEu32.to_be_bytes());
        b.extend_from_slice(&0u16.to_be_bytes()); // minor
        b.extend_from_slice(&52u16.to_be_bytes()); // major (Java 8)
        // Constant pool: 7 entries (indices 1..=6)
        b.extend_from_slice(&7u16.to_be_bytes());
        let utf8 = |b: &mut Vec<u8>, s: &str| {
            b.push(1);
            b.extend_from_slice(&(s.len() as u16).to_be_bytes());
            b.extend_from_slice(s.as_bytes());
        };
        utf8(&mut b, "Demo"); // 1
        b.push(7);
        b.extend_from_slice(&1u16.to_be_bytes()); // 2: Class Demo
        utf8(&mut b, "java/lang/Object"); // 3
        b.push(7);
        b.extend_from_slice(&3u16.to_be_bytes()); // 4: Class Object
        utf8(&mut b, "add"); // 5
        utf8(&mut b, "(II)I"); // 6
        // Wait: need "Code" attribute utf8 too -> let's make cp_count = 8!
        let cp_count_pos = 8;
        b[cp_count_pos..cp_count_pos + 2].copy_from_slice(&8u16.to_be_bytes());
        utf8(&mut b, "Code"); // 7

        b.extend_from_slice(&0x0021u16.to_be_bytes()); // ACC_PUBLIC | ACC_SUPER
        b.extend_from_slice(&2u16.to_be_bytes()); // this_class = Demo
        b.extend_from_slice(&4u16.to_be_bytes()); // super_class = Object
        b.extend_from_slice(&0u16.to_be_bytes()); // interfaces
        b.extend_from_slice(&0u16.to_be_bytes()); // fields
        // 1 method: public static int add(int, int)
        b.extend_from_slice(&1u16.to_be_bytes());
        b.extend_from_slice(&0x0009u16.to_be_bytes()); // public static
        b.extend_from_slice(&5u16.to_be_bytes()); // "add"
        b.extend_from_slice(&6u16.to_be_bytes()); // "(II)I"
        b.extend_from_slice(&1u16.to_be_bytes()); // 1 attribute: Code
        let code = [0x1au8, 0x1b, 0x60, 0xac]; // iload_0; iload_1; iadd; ireturn
        b.extend_from_slice(&7u16.to_be_bytes()); // "Code"
        b.extend_from_slice(&((12 + code.len()) as u32).to_be_bytes());
        b.extend_from_slice(&2u16.to_be_bytes()); // max_stack
        b.extend_from_slice(&2u16.to_be_bytes()); // max_locals
        b.extend_from_slice(&(code.len() as u32).to_be_bytes());
        b.extend_from_slice(&code);
        b.extend_from_slice(&0u16.to_be_bytes()); // exception table
        b.extend_from_slice(&0u16.to_be_bytes()); // code attrs
        b.extend_from_slice(&0u16.to_be_bytes()); // class attrs
        b
    }

    #[test]
    fn lifts_jvm_class_method_and_emits_c_and_sysml() {
        let cls = build_minimal_class();
        let mut m = crate::analyze::empty_model();
        assert!(lift_if_jvm(&cls, &mut m, usize::MAX, false));
        assert_eq!(m.format, "JVM Class");
        assert_eq!(m.functions.len(), 1);
        assert_eq!(m.functions[0].name, "Demo.add");
        assert_eq!(m.functions[0].returns, "int32_t");
        assert_eq!(m.functions[0].parameters.len(), 2);
        let c = crate::emit::c::function_body(&m.functions[0]);
        assert!(c.contains("return param_0 + param_1;"), "{c}");
        let sysml = crate::emit::sysml::render(&m);
        assert!(sysml.contains("Demo.add") && sysml.contains("param_0 + param_1"), "{sysml}");
    }
}
