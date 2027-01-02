//! Native pure-Rust .NET PE/CLR (ECMA-335 `BSJB`) metadata & CIL bytecode lifter.
//!
//! Parses the PE CLI header (Data Directory #14), `BSJB` metadata streams (`#~`, `#Strings`,
//! `#US`, `#Blob`), `TypeDef`, `Field`, `MethodDef`, and `Param` tables, and lifts CIL
//! Tiny/Fat method bodies into structured `ir::Stmt` / `ir::Expr` without requiring a .NET runtime.

use crate::ir::*;
use std::collections::{BTreeMap, BTreeSet};

fn r16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}
fn r32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}
fn r64(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(off..off + 8)?.try_into().ok()?))
}

struct PeSection {
    va: u32,
    vsize: u32,
    raw_ptr: u32,
    raw_sz: u32,
}

fn parse_pe_sections(data: &[u8]) -> Option<(usize, Vec<PeSection>)> {
    if data.len() < 0x80 || &data[0..2] != b"MZ" {
        return None;
    }
    let pe_off = r32(data, 0x3c)? as usize;
    if data.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
        return None;
    }
    let num_sec = r16(data, pe_off + 6)? as usize;
    let opt_sz = r16(data, pe_off + 20)? as usize;
    let opt_off = pe_off + 24;
    let sec_off = opt_off + opt_sz;
    let mut secs = Vec::with_capacity(num_sec.min(128));
    for i in 0..num_sec.min(128) {
        let base = sec_off + i * 40;
        if base + 40 > data.len() {
            break;
        }
        secs.push(PeSection {
            vsize: r32(data, base + 8)?,
            va: r32(data, base + 12)?,
            raw_sz: r32(data, base + 16)?,
            raw_ptr: r32(data, base + 20)?,
        });
    }
    Some((opt_off, secs))
}

fn rva_to_off(rva: u32, secs: &[PeSection]) -> Option<usize> {
    for s in secs {
        let span = s.vsize.max(s.raw_sz);
        if rva >= s.va && rva < s.va.saturating_add(span) {
            let delta = rva - s.va;
            if delta < s.raw_sz {
                return Some((s.raw_ptr + delta) as usize);
            }
        }
    }
    None
}

/// True when `data` is a PE file with a non-empty CLR header (Data Directory #14) pointing to `BSJB` metadata.
pub fn is_dotnet_pe(data: &[u8]) -> bool {
    locate_bsjb(data).is_some()
}

fn locate_bsjb(data: &[u8]) -> Option<(usize, usize, Vec<PeSection>)> {
    let (opt_off, secs) = parse_pe_sections(data)?;
    let magic = r16(data, opt_off)?;
    let dd_off = match magic {
        0x10b => opt_off + 96,  // PE32
        0x20b => opt_off + 112, // PE32+
        _ => return None,
    };
    let cli_rva = r32(data, dd_off + 14 * 8)?;
    let cli_sz = r32(data, dd_off + 14 * 8 + 4)?;
    if cli_rva == 0 || cli_sz < 72 {
        return None;
    }
    let cli_off = rva_to_off(cli_rva, &secs)?;
    let meta_rva = r32(data, cli_off + 8)?;
    let meta_sz = r32(data, cli_off + 12)? as usize;
    let meta_off = rva_to_off(meta_rva, &secs)?;
    if data.get(meta_off..meta_off + 4) != Some(b"BSJB") {
        return None;
    }
    Some((meta_off, meta_sz.min(data.len().saturating_sub(meta_off)), secs))
}

fn read_compressed_uint(b: &[u8], pos: &mut usize) -> Option<u32> {
    let b0 = *b.get(*pos)?;
    if (b0 & 0x80) == 0 {
        *pos += 1;
        Some(b0 as u32)
    } else if (b0 & 0xc0) == 0x80 {
        let b1 = *b.get(*pos + 1)?;
        *pos += 2;
        Some((((b0 & 0x3f) as u32) << 8) | b1 as u32)
    } else if (b0 & 0xe0) == 0xc0 {
        let b1 = *b.get(*pos + 1)?;
        let b2 = *b.get(*pos + 2)?;
        let b3 = *b.get(*pos + 3)?;
        *pos += 4;
        Some((((b0 & 0x1f) as u32) << 24) | ((b1 as u32) << 16) | ((b2 as u32) << 8) | b3 as u32)
    } else {
        None
    }
}

fn read_cstr(heap: &[u8], off: usize) -> String {
    if off >= heap.len() {
        return String::new();
    }
    let slice = &heap[off..];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len()).min(256);
    String::from_utf8_lossy(&slice[..end]).to_string()
}

fn read_us_string(us: &[u8], off: usize) -> Option<String> {
    if off == 0 || off >= us.len() {
        return None;
    }
    let mut p = off;
    let len = read_compressed_uint(us, &mut p)? as usize;
    if len <= 1 || p + len > us.len() {
        return None;
    }
    let bytes = &us[p..p + len - 1];
    let units: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    Some(String::from_utf16_lossy(&units))
}

fn cil_elem_type(b: &[u8], p: &mut usize) -> String {
    // The depth comes from the file, so it must not decide how much stack or time this takes.
    let from = *p;
    while b.get(*p) == Some(&0x1d) {
        *p += 1;
    }
    let depth = *p - from;
    let inner = cil_scalar_type(b, p);
    if depth > 32 {
        return "void *".into();
    }
    inner + &" *".repeat(depth)
}

fn cil_scalar_type(b: &[u8], p: &mut usize) -> String {
    let Some(&code) = b.get(*p) else { return "int32_t".into() };
    *p += 1;
    match code {
        0x01 => "void".into(),
        0x02 => "bool".into(),
        0x03 => "uint16_t".into(),
        0x04 => "int8_t".into(),
        0x05 => "uint8_t".into(),
        0x06 => "int16_t".into(),
        0x07 => "uint16_t".into(),
        0x08 => "int32_t".into(),
        0x09 => "uint32_t".into(),
        0x0a => "int64_t".into(),
        0x0b => "uint64_t".into(),
        0x0c => "float".into(),
        0x0d => "double".into(),
        0x0e => "char *".into(),
        0x11 | 0x12 => {
            let _ = read_compressed_uint(b, p);
            "void *".into()
        }
        0x18 => "intptr_t".into(),
        0x19 => "uintptr_t".into(),
        0x1c => "void *".into(),
        _ => "int32_t".into(),
    }
}

fn decode_method_sig(blob: &[u8], off: usize) -> (Vec<Variable>, String) {
    let mut p = off;
    let Some(len) = read_compressed_uint(blob, &mut p).map(|v| v as usize) else {
        return (Vec::new(), "void".into());
    };
    let end = (p + len).min(blob.len());
    let sig = &blob[p..end];
    let mut sp = 0usize;
    let cc = *sig.first().unwrap_or(&0);
    sp += 1;
    let has_this = (cc & 0x20) != 0;
    if (cc & 0x10) != 0 {
        let _ = read_compressed_uint(sig, &mut sp); // generic param count
    }
    let pcount = read_compressed_uint(sig, &mut sp).unwrap_or(0) as usize;
    let ret = cil_elem_type(sig, &mut sp);
    let mut params = Vec::new();
    let mut idx = 0usize;
    if has_this {
        params.push(Variable { name: "this".into(), ty: "void *".into() });
        idx = 1;
    }
    for _ in 0..pcount.min(32) {
        let ty = cil_elem_type(sig, &mut sp);
        params.push(Variable { name: format!("param_{idx}"), ty });
        idx += 1;
    }
    (params, ret)
}

fn idx_size(rows: u32) -> usize {
    if rows < 65536 { 2 } else { 4 }
}

fn coded_idx_size(counts: &[u32], tag_bits: u32) -> usize {
    let max_rows = counts.iter().copied().max().unwrap_or(0);
    if max_rows < (1u32 << (16 - tag_bits)) { 2 } else { 4 }
}

fn read_idx(b: &[u8], pos: &mut usize, sz: usize) -> Option<u32> {
    let v = if sz == 2 { r16(b, *pos)? as u32 } else { r32(b, *pos)? };
    *pos += sz;
    Some(v)
}

/// Lift a .NET PE/CLR assembly directly into `m`. Returns `true` when CLR metadata was parsed and lifted.
pub fn lift_if_dotnet(data: &[u8], m: &mut Model, max_functions: usize, interface_only: bool) -> bool {
    let Some((meta_off, meta_sz, secs)) = locate_bsjb(data) else { return false };
    let meta = &data[meta_off..meta_off + meta_sz];
    let Some(ver_len) = r32(meta, 12).map(|v| v as usize) else { return false };
    let ver_end = (16 + ver_len + 3) & !3;
    let Some(stream_count) = r16(meta, ver_end + 2).map(|v| v as usize) else { return false };
    let mut pos = ver_end + 4;
    let mut streams: BTreeMap<String, &[u8]> = BTreeMap::new();
    for _ in 0..stream_count.min(32) {
        let Some(soff) = r32(meta, pos).map(|v| v as usize) else { break };
        let Some(ssz) = r32(meta, pos + 4).map(|v| v as usize) else { break };
        pos += 8;
        let name_start = pos;
        while pos < meta.len() && meta[pos] != 0 {
            pos += 1;
        }
        let sname = String::from_utf8_lossy(&meta[name_start..pos]).to_string();
        pos = (pos + 4) & !3;
        if let Some(sl) = meta.get(soff..soff.saturating_add(ssz)) {
            streams.insert(sname, sl);
        }
    }

    let Some(tables) = streams.get("#~").or_else(|| streams.get("#-")).copied() else { return false };
    let strings = streams.get("#Strings").copied().unwrap_or(&[]);
    let us_heap = streams.get("#US").copied().unwrap_or(&[]);
    let blob = streams.get("#Blob").copied().unwrap_or(&[]);
    if tables.len() < 24 {
        return false;
    }

    let heap_sizes = tables[6];
    let str_idx = if (heap_sizes & 0x01) != 0 { 4 } else { 2 };
    let guid_idx = if (heap_sizes & 0x02) != 0 { 4 } else { 2 };
    let blob_idx = if (heap_sizes & 0x04) != 0 { 4 } else { 2 };
    let valid_mask = r64(tables, 8).unwrap_or(0);

    let mut row_counts = [0u32; 64];
    let mut tp = 24usize;
    for t in 0..64 {
        if ((valid_mask >> t) & 1) != 0 {
            let Some(cnt) = r32(tables, tp) else { return false };
            row_counts[t] = cnt.min(65535);
            tp += 4;
        }
    }

    // Compute exact coded-index sizes for tables 0..=10 (we need TypeRef=1, TypeDef=2, Field=4, MethodDef=6, Param=8, MemberRef=10).
    let res_scope_sz = coded_idx_size(&[row_counts[0], row_counts[0x1a], row_counts[0x23], row_counts[0x26]], 2);
    let tdef_or_ref_sz = coded_idx_size(&[row_counts[2], row_counts[1], row_counts[0x1b]], 2);
    let field_idx_sz = idx_size(row_counts[4]);
    let method_idx_sz = idx_size(row_counts[6]);
    let param_idx_sz = idx_size(row_counts[8]);
    let member_ref_parent_sz = coded_idx_size(&[row_counts[2], row_counts[1], row_counts[0x1a], row_counts[6], row_counts[0x1b]], 3);

    struct TdRow {
        name: String,
        ns: String,
        field_list: u32,
        method_list: u32,
    }
    struct FieldRow {
        name: String,
    }
    struct MethodRow {
        rva: u32,
        flags: u16,
        name: String,
        sig_off: usize,
    }

    let mut type_refs: Vec<String> = Vec::new();
    let mut type_defs: Vec<TdRow> = Vec::new();
    let mut field_rows: Vec<FieldRow> = Vec::new();
    let mut method_rows: Vec<MethodRow> = Vec::new();
    let mut member_refs: Vec<(String, usize)> = Vec::new();

    for t in 0..=10usize {
        let rows = row_counts[t] as usize;
        if rows == 0 {
            continue;
        }
        match t {
            0 => {
                // Module: Generation(2) + Name(str) + Mvid(guid) + EncId(guid) + EncBaseId(guid)
                tp = tp.saturating_add(rows * (2 + str_idx + 3 * guid_idx));
            }
            1 => {
                // TypeRef: ResolutionScope + TypeName(str) + TypeNamespace(str)
                for _ in 0..rows {
                    let _ = read_idx(tables, &mut tp, res_scope_sz);
                    let ni = read_idx(tables, &mut tp, str_idx).unwrap_or(0) as usize;
                    let nsi = read_idx(tables, &mut tp, str_idx).unwrap_or(0) as usize;
                    let ns = read_cstr(strings, nsi);
                    let nm = read_cstr(strings, ni);
                    type_refs.push(if ns.is_empty() { nm } else { format!("{ns}.{nm}") });
                }
            }
            2 => {
                // TypeDef: Flags(4) + TypeName(str) + TypeNamespace(str) + Extends(TypeDefOrRef) + FieldList + MethodList
                for _ in 0..rows {
                    let _flags = read_idx(tables, &mut tp, 4);
                    let ni = read_idx(tables, &mut tp, str_idx).unwrap_or(0) as usize;
                    let nsi = read_idx(tables, &mut tp, str_idx).unwrap_or(0) as usize;
                    let _ext = read_idx(tables, &mut tp, tdef_or_ref_sz);
                    let fl = read_idx(tables, &mut tp, field_idx_sz).unwrap_or(1);
                    let ml = read_idx(tables, &mut tp, method_idx_sz).unwrap_or(1);
                    type_defs.push(TdRow {
                        name: read_cstr(strings, ni),
                        ns: read_cstr(strings, nsi),
                        field_list: fl,
                        method_list: ml,
                    });
                }
            }
            4 => {
                // Field: Flags(2) + Name(str) + Signature(blob)
                for _ in 0..rows {
                    let _f = read_idx(tables, &mut tp, 2);
                    let ni = read_idx(tables, &mut tp, str_idx).unwrap_or(0) as usize;
                    let _sig = read_idx(tables, &mut tp, blob_idx);
                    field_rows.push(FieldRow { name: read_cstr(strings, ni) });
                }
            }
            6 => {
                // MethodDef: RVA(4) + ImplFlags(2) + Flags(2) + Name(str) + Signature(blob) + ParamList
                for _ in 0..rows {
                    let rva = read_idx(tables, &mut tp, 4).unwrap_or(0);
                    let _iflags = read_idx(tables, &mut tp, 2);
                    let flags = read_idx(tables, &mut tp, 2).unwrap_or(0) as u16;
                    let ni = read_idx(tables, &mut tp, str_idx).unwrap_or(0) as usize;
                    let sig = read_idx(tables, &mut tp, blob_idx).unwrap_or(0) as usize;
                    let _pl = read_idx(tables, &mut tp, param_idx_sz);
                    method_rows.push(MethodRow {
                        rva,
                        flags,
                        name: read_cstr(strings, ni),
                        sig_off: sig,
                    });
                }
            }
            8 => {
                // Param: Flags(2) + Sequence(2) + Name(str)
                tp = tp.saturating_add(rows * (4 + str_idx));
            }
            9 => {
                // InterfaceImpl: Class(TypeDef) + Interface(TypeDefOrRef)
                tp = tp.saturating_add(rows * (idx_size(row_counts[2]) + tdef_or_ref_sz));
            }
            10 => {
                // MemberRef: Class(MemberRefParent) + Name(str) + Signature(blob)
                for _ in 0..rows {
                    let _parent = read_idx(tables, &mut tp, member_ref_parent_sz);
                    let ni = read_idx(tables, &mut tp, str_idx).unwrap_or(0) as usize;
                    let sig = read_idx(tables, &mut tp, blob_idx).unwrap_or(0) as usize;
                    member_refs.push((read_cstr(strings, ni), sig));
                }
            }
            _ => {}
        }
    }

    if type_defs.is_empty() && method_rows.is_empty() {
        return false;
    }

    m.format = ".NET PE/CLR".into();
    m.os = "CLR".into();
    m.architecture = "cil".into();
    m.bits = 64;
    m.endianness = "little";
    m.stripped = false;

    // Extract #US user strings into Model.strings
    let mut us_pos = 1usize;
    let mut us_count = 0usize;
    while us_pos < us_heap.len() && us_count < 512 {
        let start = us_pos;
        let Some(len) = read_compressed_uint(us_heap, &mut us_pos).map(|v| v as usize) else { break };
        if len > 1 && us_pos + len <= us_heap.len() {
            if let Some(s) = read_us_string(us_heap, start) {
                if !s.is_empty() {
                    m.strings.push(StringRef { address: 0x70000000 + start as u64, value: s });
                    us_count += 1;
                }
            }
        }
        us_pos = us_pos.saturating_add(len.max(1));
    }

    // Build method-index -> owning TypeDef name map
    let mut method_owner: BTreeMap<usize, String> = BTreeMap::new();
    for (ti, td) in type_defs.iter().enumerate() {
        let full_td = if td.ns.is_empty() { td.name.clone() } else { format!("{}.{}", td.ns, td.name) };
        let m_start = td.method_list.saturating_sub(1) as usize;
        let m_end = type_defs
            .get(ti + 1)
            .map(|n| n.method_list.saturating_sub(1) as usize)
            .unwrap_or(method_rows.len());
        for mi in m_start..m_end.min(method_rows.len()) {
            method_owner.insert(mi, full_td.clone());
        }

        let f_start = td.field_list.saturating_sub(1) as usize;
        let f_end = type_defs
            .get(ti + 1)
            .map(|n| n.field_list.saturating_sub(1) as usize)
            .unwrap_or(field_rows.len());
        let mut tfields = Vec::new();
        for (idx, fi) in (f_start..f_end.min(field_rows.len())).enumerate() {
            tfields.push(Field { name: field_rows[fi].name.clone(), ty: "int64_t".into(), offset: (idx as u64) * 8 });
        }
        if full_td != "<Module>" {
            m.types.push(TypeDef {
                name: full_td,
                kind: "struct",
                size: (tfields.len() as u64).max(1) * 8,
                fields: tfields,
                values: Vec::new(),
            });
        }
    }

    let method_names: Vec<String> = method_rows
        .iter()
        .enumerate()
        .map(|(mi, mr)| match method_owner.get(&mi) {
            Some(owner) if owner != "<Module>" => format!("{owner}.{}", mr.name),
            _ => mr.name.clone(),
        })
        .collect();

    let mut fn_count = 0usize;
    let mut imports_seen = BTreeSet::new();
    for (mi, mr) in method_rows.iter().enumerate() {
        if fn_count >= max_functions {
            break;
        }
        let full_name = method_names[mi].clone();
        let (params, ret_ty) = decode_method_sig(blob, mr.sig_off);
        let is_public = (mr.flags & 0x0007) == 0x0006;
        let addr = if mr.rva != 0 { mr.rva as u64 } else { 0x2000 + (mi as u64) * 16 };
        let il_bytes = if mr.rva != 0 { extract_cil_body(data, mr.rva, &secs) } else { None };
        let il_len = il_bytes.map(|b| b.len()).unwrap_or(0);

        let (body, calls, uses, fstrings, complexity, insns) = if interface_only {
            (Vec::new(), Vec::new(), Vec::new(), Vec::new(), 1, 0)
        } else if let Some(il) = il_bytes {
            lift_cil(il, &params, &method_names, &member_refs, us_heap, &mut imports_seen)
        } else {
            (Vec::new(), Vec::new(), Vec::new(), Vec::new(), 1, 0)
        };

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
            source: None,
            recognized: None,
            address: addr,
            size: il_len as u64,
            instructions: insns,
            cyclomatic_complexity: complexity,
            found_by: "dotnet",
            entry_point: mr.name == "Main",
            exported: is_public,
            never_returns: false,
            recovery: if il_bytes.is_some() || interface_only { "complete" } else { "partial" },
            warnings: if il_bytes.is_none() { vec!["no CIL body (abstract/extern/PInvoke)".into()] } else { Vec::new() },
            returns: ret_ty,
            parameters: params,
            signature_from: "dotnet",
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

    for tr in type_refs.iter().take(256) {
        if !m.libraries.iter().any(|l| l == tr) && (tr.starts_with("System.Windows") || tr.starts_with("Avalonia") || tr.starts_with("Microsoft.UI")) {
            m.libraries.push(tr.clone());
        }
    }
    for imp in imports_seen {
        m.imports.push(Import {
            library: Some("CLR".into()),
            name: imp,
            kind: "function",
            demangled: None,
            returns: None,
            parameters: Vec::new(),
            arity: None,
        });
    }
    m.types.sort_by(|a, b| a.name.cmp(&b.name));
    m.functions.sort_by(|a, b| a.address.cmp(&b.address));
    m.exports.sort_by(|a, b| a.name.cmp(&b.name));
    true
}

fn extract_cil_body<'a>(data: &'a [u8], rva: u32, secs: &[PeSection]) -> Option<&'a [u8]> {
    let off = rva_to_off(rva, secs)?;
    let hdr = *data.get(off)?;
    match hdr & 0x03 {
        0x02 => {
            // Tiny format: upper 6 bits = code size
            let sz = (hdr >> 2) as usize;
            data.get(off + 1..off + 1 + sz)
        }
        0x03 => {
            // Fat format: 12-byte header, code size at +4
            let sz = r32(data, off + 4)? as usize;
            let hdr_dwords = ((*data.get(off + 1)? >> 4) as usize).max(3);
            let start = off + hdr_dwords * 4;
            data.get(start..start + sz.min(256 * 1024))
        }
        _ => None,
    }
}

fn pop(stack: &mut Vec<Expr>) -> Expr {
    stack.pop().unwrap_or_else(|| Expr::Var("stack_underflow".into()))
}

fn arg_expr(idx: usize, params: &[Variable]) -> Expr {
    params.get(idx).map(|p| Expr::Var(p.name.clone())).unwrap_or_else(|| Expr::Var(format!("arg_{idx}")))
}

fn lift_cil(
    il: &[u8],
    params: &[Variable],
    method_names: &[String],
    member_refs: &[(String, usize)],
    us_heap: &[u8],
    imports_seen: &mut BTreeSet<String>,
) -> (Vec<Stmt>, Vec<String>, Vec<String>, Vec<String>, u64, u64) {
    let mut stmts = Vec::new();
    let mut stack: Vec<Expr> = Vec::new();
    let mut calls = BTreeSet::new();
    let mut uses = BTreeSet::new();
    let mut fstrings = BTreeSet::new();
    let mut branches = 0u64;
    let mut insns = 0usize;
    let mut pc = 0usize;

    while pc < il.len() && insns < 10_000 {
        insns += 1;
        let op = il[pc];
        pc = match op {
            0x00 => pc + 1, // nop
            0x02..=0x05 => {
                stack.push(arg_expr((op - 0x02) as usize, params));
                pc + 1
            }
            0x06..=0x09 => {
                stack.push(Expr::Var(format!("loc_{}", op - 0x06)));
                pc + 1
            }
            0x0a..=0x0d => {
                let v = pop(&mut stack);
                stmts.push(Stmt::Assign { target: Expr::Var(format!("loc_{}", op - 0x0a)), value: v });
                pc + 1
            }
            0x0e => {
                let idx = *il.get(pc + 1).unwrap_or(&0) as usize;
                stack.push(arg_expr(idx, params));
                pc + 2
            }
            0x11 => {
                let idx = *il.get(pc + 1).unwrap_or(&0) as usize;
                stack.push(Expr::Var(format!("loc_{idx}")));
                pc + 2
            }
            0x13 => {
                let idx = *il.get(pc + 1).unwrap_or(&0) as usize;
                let v = pop(&mut stack);
                stmts.push(Stmt::Assign { target: Expr::Var(format!("loc_{idx}")), value: v });
                pc + 2
            }
            0x14 => {
                stack.push(Expr::Int("0".into()));
                pc + 1
            }
            0x15..=0x1e => {
                stack.push(Expr::Int((op as i32 - 0x16).to_string()));
                pc + 1
            }
            0x1f => {
                let v = *il.get(pc + 1).unwrap_or(&0) as i8;
                stack.push(Expr::Int(v.to_string()));
                pc + 2
            }
            0x20 => {
                let v = r32(il, pc + 1).unwrap_or(0) as i32;
                stack.push(Expr::Int(v.to_string()));
                pc + 5
            }
            0x21 => {
                let v = r64(il, pc + 1).unwrap_or(0) as i64;
                stack.push(Expr::Int(v.to_string()));
                pc + 9
            }
            0x22 => {
                let v = f32::from_bits(r32(il, pc + 1).unwrap_or(0));
                stack.push(Expr::Real(format!("{v:?}")));
                pc + 5
            }
            0x23 => {
                let v = f64::from_bits(r64(il, pc + 1).unwrap_or(0));
                stack.push(Expr::Real(format!("{v:?}")));
                pc + 9
            }
            0x25 => {
                if let Some(t) = stack.last().cloned() {
                    stack.push(t);
                }
                pc + 1
            }
            0x26 => {
                let _ = stack.pop();
                pc + 1
            }
            0x28 | 0x6f | 0x73 => {
                // call / callvirt / newobj
                let tok = r32(il, pc + 1).unwrap_or(0);
                let table = tok >> 24;
                let rid = (tok & 0x00ff_ffff) as usize;
                let target = if table == 0x06 && rid > 0 && rid <= method_names.len() {
                    let nm = method_names[rid - 1].clone();
                    calls.insert(nm.clone());
                    Target::Function(nm)
                } else if table == 0x0a && rid > 0 && rid <= member_refs.len() {
                    let nm = member_refs[rid - 1].0.clone();
                    uses.insert(nm.clone());
                    imports_seen.insert(nm.clone());
                    Target::Import(nm)
                } else {
                    Target::Primitive(format!("cil_call_{tok:#x}"))
                };
                let call = Call { target, arguments: Vec::new() };
                stmts.push(Stmt::Call(call));
                pc + 5
            }
            0x2a => {
                let val = stack.pop();
                stmts.push(Stmt::Return(val));
                pc + 1
            }
            0x2b => {
                let off = *il.get(pc + 1).unwrap_or(&0) as i8 as isize;
                let tgt = usize::try_from(pc as isize + 2 + off).unwrap_or(pc + 2);
                stmts.push(Stmt::Goto(format!("IL_{tgt:x}")));
                pc + 2
            }
            0x2c | 0x2d => {
                branches += 1;
                let off = *il.get(pc + 1).unwrap_or(&0) as i8 as isize;
                let tgt = usize::try_from(pc as isize + 2 + off).unwrap_or(pc + 2);
                let v = pop(&mut stack);
                let cond = if op == 0x2c {
                    Expr::Binary { op: "==", left: Box::new(v), right: Box::new(Expr::Int("0".into())) }
                } else {
                    Expr::Binary { op: "!=", left: Box::new(v), right: Box::new(Expr::Int("0".into())) }
                };
                stmts.push(Stmt::If { condition: cond, then: vec![Stmt::Goto(format!("IL_{tgt:x}"))], otherwise: Vec::new() });
                pc + 2
            }
            0x2e..=0x37 => {
                branches += 1;
                let cmp = match op {
                    0x2e => "==",
                    0x2f | 0x34 => ">=",
                    0x30 | 0x35 => ">",
                    0x31 | 0x36 => "<=",
                    0x32 | 0x37 => "<",
                    _ => "!=",
                };
                let off = *il.get(pc + 1).unwrap_or(&0) as i8 as isize;
                let tgt = usize::try_from(pc as isize + 2 + off).unwrap_or(pc + 2);
                let r = pop(&mut stack);
                let l = pop(&mut stack);
                stmts.push(Stmt::If {
                    condition: Expr::Binary { op: cmp, left: Box::new(l), right: Box::new(r) },
                    then: vec![Stmt::Goto(format!("IL_{tgt:x}"))],
                    otherwise: Vec::new(),
                });
                pc + 2
            }
            0x38 => {
                let off = r32(il, pc + 1).unwrap_or(0) as i32 as isize;
                let tgt = usize::try_from(pc as isize + 5 + off).unwrap_or(pc + 5);
                stmts.push(Stmt::Goto(format!("IL_{tgt:x}")));
                pc + 5
            }
            0x39..=0x44 => {
                branches += 1;
                pc + 5
            }
            0x58 => {
                let r = pop(&mut stack);
                let l = pop(&mut stack);
                stack.push(Expr::Binary { op: "+", left: Box::new(l), right: Box::new(r) });
                pc + 1
            }
            0x59 => {
                let r = pop(&mut stack);
                let l = pop(&mut stack);
                stack.push(Expr::Binary { op: "-", left: Box::new(l), right: Box::new(r) });
                pc + 1
            }
            0x5a => {
                let r = pop(&mut stack);
                let l = pop(&mut stack);
                stack.push(Expr::Binary { op: "*", left: Box::new(l), right: Box::new(r) });
                pc + 1
            }
            0x5b | 0x5c => {
                let r = pop(&mut stack);
                let l = pop(&mut stack);
                stack.push(Expr::Binary { op: "/", left: Box::new(l), right: Box::new(r) });
                pc + 1
            }
            0x5d | 0x5e => {
                let r = pop(&mut stack);
                let l = pop(&mut stack);
                stack.push(Expr::Binary { op: "%", left: Box::new(l), right: Box::new(r) });
                pc + 1
            }
            0x5f => {
                let r = pop(&mut stack);
                let l = pop(&mut stack);
                stack.push(Expr::Binary { op: "&", left: Box::new(l), right: Box::new(r) });
                pc + 1
            }
            0x60 => {
                let r = pop(&mut stack);
                let l = pop(&mut stack);
                stack.push(Expr::Binary { op: "|", left: Box::new(l), right: Box::new(r) });
                pc + 1
            }
            0x61 => {
                let r = pop(&mut stack);
                let l = pop(&mut stack);
                stack.push(Expr::Binary { op: "^", left: Box::new(l), right: Box::new(r) });
                pc + 1
            }
            0x62 => {
                let r = pop(&mut stack);
                let l = pop(&mut stack);
                stack.push(Expr::Binary { op: "<<", left: Box::new(l), right: Box::new(r) });
                pc + 1
            }
            0x63 | 0x64 => {
                let r = pop(&mut stack);
                let l = pop(&mut stack);
                stack.push(Expr::Binary { op: ">>", left: Box::new(l), right: Box::new(r) });
                pc + 1
            }
            0x65 => {
                let v = pop(&mut stack);
                stack.push(Expr::Unary { op: "-", value: Box::new(v) });
                pc + 1
            }
            0x66 => {
                let v = pop(&mut stack);
                stack.push(Expr::Unary { op: "~", value: Box::new(v) });
                pc + 1
            }
            0x72 => {
                // ldstr (token 0x70xxxxxx -> #US offset)
                let tok = r32(il, pc + 1).unwrap_or(0);
                let off = (tok & 0x00ff_ffff) as usize;
                let s = read_us_string(us_heap, off).unwrap_or_default();
                if !s.is_empty() {
                    fstrings.insert(s.clone());
                }
                stack.push(Expr::Text(s));
                pc + 5
            }
            0x7b | 0x7c | 0x7d | 0x7e | 0x7f | 0x80 => pc + 5,
            0xfe => {
                let op2 = *il.get(pc + 1).unwrap_or(&0);
                match op2 {
                    0x01 => {
                        let r = pop(&mut stack);
                        let l = pop(&mut stack);
                        stack.push(Expr::Binary { op: "==", left: Box::new(l), right: Box::new(r) });
                    }
                    0x02 | 0x03 => {
                        let r = pop(&mut stack);
                        let l = pop(&mut stack);
                        stack.push(Expr::Binary { op: ">", left: Box::new(l), right: Box::new(r) });
                    }
                    0x04 | 0x05 => {
                        let r = pop(&mut stack);
                        let l = pop(&mut stack);
                        stack.push(Expr::Binary { op: "<", left: Box::new(l), right: Box::new(r) });
                    }
                    _ => {}
                }
                pc + 2
            }
            _ => pc + 1,
        };
    }

    (
        stmts,
        calls.into_iter().collect(),
        uses.into_iter().collect(),
        fstrings.into_iter().collect(),
        branches + 1,
        insns as u64,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_minimal_dotnet_pe() -> Vec<u8> {
        // Minimal PE32+ with one .text section at RVA 0x2000 (raw offset 0x200) containing:
        // - CLI header at RVA 0x2000 (72 bytes)
        // - Tiny CIL method body at RVA 0x2050: ldarg.0; ldarg.1; add; ret (4 bytes)
        // - BSJB metadata at RVA 0x2080 with TypeDef `Calc` and MethodDef `Add(int, int) -> int`
        let mut pe = vec![0u8; 0x600];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // 1 section
        pe[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes()); // opt header size = 240
        let opt = 0x98;
        pe[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes()); // PE32+
        pe[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // 16 data directories
        // Data Directory #14 (CLR header) at opt + 112 + 14*8
        let dd14 = opt + 112 + 14 * 8;
        pe[dd14..dd14 + 4].copy_from_slice(&0x2000u32.to_le_bytes());
        pe[dd14 + 4..dd14 + 8].copy_from_slice(&72u32.to_le_bytes());

        // Section header at opt + 240 = 0x188
        let sh = opt + 0xf0;
        pe[sh..sh + 5].copy_from_slice(b".text");
        pe[sh + 8..sh + 12].copy_from_slice(&0x400u32.to_le_bytes()); // vsize
        pe[sh + 12..sh + 16].copy_from_slice(&0x2000u32.to_le_bytes()); // va
        pe[sh + 16..sh + 20].copy_from_slice(&0x400u32.to_le_bytes()); // raw_sz
        pe[sh + 20..sh + 24].copy_from_slice(&0x200u32.to_le_bytes()); // raw_ptr

        // CLI header at raw 0x200 (RVA 0x2000)
        pe[0x200..0x204].copy_from_slice(&72u32.to_le_bytes());
        pe[0x208..0x20c].copy_from_slice(&0x2080u32.to_le_bytes()); // meta RVA
        pe[0x20c..0x210].copy_from_slice(&0x200u32.to_le_bytes()); // meta size

        // Tiny CIL body at raw 0x250 (RVA 0x2050): hdr = (4 << 2) | 0x02 = 0x12; ldarg.0(02) ldarg.1(03) add(58) ret(2a)
        pe[0x250..0x255].copy_from_slice(&[0x12, 0x02, 0x03, 0x58, 0x2a]);

        // BSJB metadata at raw 0x280
        let mut meta = Vec::new();
        meta.extend_from_slice(b"BSJB");
        meta.extend_from_slice(&1u16.to_le_bytes());
        meta.extend_from_slice(&1u16.to_le_bytes());
        meta.extend_from_slice(&0u32.to_le_bytes());
        let ver = b"v4.0.30319\0\0";
        meta.extend_from_slice(&(ver.len() as u32).to_le_bytes());
        meta.extend_from_slice(ver);
        meta.extend_from_slice(&0u16.to_le_bytes()); // flags
        meta.extend_from_slice(&3u16.to_le_bytes()); // 3 streams: #~, #Strings, #Blob

        // Build stream payloads
        // #Strings: "\0Calc\0Demo\0Add\0"
        let s_strings = b"\0Calc\0Demo\0Add\0".to_vec();
        // #Blob: 0x00, then at offset 1: len=5, cc=0x00(static), pcount=2, ret=I4(0x08), p0=I4(0x08), p1=I4(0x08)
        let s_blob = vec![0x00, 5, 0x00, 0x02, 0x08, 0x08, 0x08, 0x00];
        // #~ tables: TypeDef (bit 2, 1 row) + MethodDef (bit 6, 1 row)
        let mut s_tilde = Vec::new();
        s_tilde.extend_from_slice(&0u32.to_le_bytes());
        s_tilde.extend_from_slice(&[2, 0, 0, 1]); // major=2, minor=0, heap_sizes=0, reserved=1
        let valid: u64 = (1 << 2) | (1 << 6);
        s_tilde.extend_from_slice(&valid.to_le_bytes());
        s_tilde.extend_from_slice(&0u64.to_le_bytes()); // sorted
        s_tilde.extend_from_slice(&1u32.to_le_bytes()); // TypeDef rows=1
        s_tilde.extend_from_slice(&1u32.to_le_bytes()); // MethodDef rows=1
        // TypeDef row 1: flags(4)=0, name(2)=1("Calc"), ns(2)=6("Demo"), extends(2)=0, fieldList(2)=1, methodList(2)=1
        s_tilde.extend_from_slice(&0u32.to_le_bytes());
        s_tilde.extend_from_slice(&1u16.to_le_bytes());
        s_tilde.extend_from_slice(&6u16.to_le_bytes());
        s_tilde.extend_from_slice(&0u16.to_le_bytes());
        s_tilde.extend_from_slice(&1u16.to_le_bytes());
        s_tilde.extend_from_slice(&1u16.to_le_bytes());
        // MethodDef row 1: rva(4)=0x2050, impl(2)=0, flags(2)=0x0006(public), name(2)=11("Add"), sig(2)=1, paramList(2)=1
        s_tilde.extend_from_slice(&0x2050u32.to_le_bytes());
        s_tilde.extend_from_slice(&0u16.to_le_bytes());
        s_tilde.extend_from_slice(&0x0006u16.to_le_bytes());
        s_tilde.extend_from_slice(&11u16.to_le_bytes());
        s_tilde.extend_from_slice(&1u16.to_le_bytes());
        s_tilde.extend_from_slice(&1u16.to_le_bytes());

        // Stream header table: 3 headers
        let hdr_start = meta.len();
        let hdrs_size = (8 + 4) + (8 + 12) + (8 + 8); // "#~\0\0" (4), "#Strings\0\0\0\0" (12), "#Blob\0\0\0" (8)
        let off_tilde = hdr_start + hdrs_size;
        let off_strings = off_tilde + s_tilde.len();
        let off_blob = off_strings + s_strings.len();

        meta.extend_from_slice(&(off_tilde as u32).to_le_bytes());
        meta.extend_from_slice(&(s_tilde.len() as u32).to_le_bytes());
        meta.extend_from_slice(b"#~\0\0");

        meta.extend_from_slice(&(off_strings as u32).to_le_bytes());
        meta.extend_from_slice(&(s_strings.len() as u32).to_le_bytes());
        meta.extend_from_slice(b"#Strings\0\0\0\0");

        meta.extend_from_slice(&(off_blob as u32).to_le_bytes());
        meta.extend_from_slice(&(s_blob.len() as u32).to_le_bytes());
        meta.extend_from_slice(b"#Blob\0\0\0");

        meta.extend_from_slice(&s_tilde);
        meta.extend_from_slice(&s_strings);
        meta.extend_from_slice(&s_blob);

        pe[0x280..0x280 + meta.len()].copy_from_slice(&meta);
        pe
    }

    #[test]
    fn nested_arrays_take_neither_stack_nor_time() {
        let mut p = 0;
        assert_eq!(cil_elem_type(&[0x1d, 0x1d, 0x08, 0x0e], &mut p), "int32_t * *");
        assert_eq!((cil_elem_type(&[0x1d, 0x1d, 0x08, 0x0e], &mut p), p), ("char *".into(), 4));
        // Recursion needs far more than the 64 MB of stack that the program gives itself.
        let mut deep = vec![0x1d; 8_000_000];
        deep.push(0x08);
        p = 0;
        assert_eq!((cil_elem_type(&deep, &mut p), p), ("void *".into(), deep.len()));
    }

    #[test]
    fn lifts_dotnet_pe_metadata_and_cil_body() {
        let pe = build_minimal_dotnet_pe();
        let mut m = crate::analyze::empty_model();
        assert!(lift_if_dotnet(&pe, &mut m, usize::MAX, false));
        assert_eq!(m.format, ".NET PE/CLR");
        assert_eq!(m.functions.len(), 1);
        assert_eq!(m.functions[0].name, "Demo.Calc.Add");
        assert_eq!(m.functions[0].returns, "int32_t");
        assert_eq!(m.functions[0].parameters.len(), 2);
        let c = crate::emit::c::function_body(&m.functions[0]);
        assert!(c.contains("return param_0 + param_1;"), "{c}");
    }
}
