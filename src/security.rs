//! Binary hardening posture and AST-level security sink audit.
//!
//! Feeds `Model.security`, SARIF v2.1.0 security rules (`BSSEC001`..`BSSEC008`),
//! HTML security panel, and MCP `inspect_security`.

use crate::ir::*;
use std::collections::{BTreeMap, BTreeSet};

fn r16le(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}
fn r32le(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}
fn r64le(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(off..off + 8)?.try_into().ok()?))
}
fn r16be(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(off..off + 2)?.try_into().ok()?))
}
fn r32be(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(off..off + 4)?.try_into().ok()?))
}
fn r64be(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_be_bytes(b.get(off..off + 8)?.try_into().ok()?))
}

/// Whether `e` can only be one of the texts written in the program. `chosen`: variables that hold
/// nothing else.
fn is_const_text(e: &Expr, chosen: &BTreeSet<&str>) -> bool {
    match e {
        Expr::Text(_) => true,
        Expr::Var(n) => chosen.contains(n.as_str()),
        Expr::Cast { value, .. } => is_const_text(value, chosen),
        Expr::AddressOf(value) => matches!(**value, Expr::Text(_)),
        Expr::Choose { then, otherwise, .. } => is_const_text(then, chosen) && is_const_text(otherwise, chosen),
        _ => false,
    }
}

/// The local variables of `f` that only ever hold texts written in the program, as in
/// `format = wide ? "%8d" : "%d"`.
fn chosen_texts(f: &Function) -> BTreeSet<&str> {
    fn assigned<'a>(stmts: &'a [Stmt], values: &mut BTreeMap<&'a str, Vec<&'a Expr>>) {
        for s in stmts {
            match s {
                Stmt::Assign { target: Expr::Var(n), value } => values.entry(n).or_default().push(value),
                Stmt::If { then, otherwise, .. } => {
                    assigned(then, values);
                    assigned(otherwise, values);
                }
                Stmt::While { body, .. } | Stmt::DoWhile { body, .. } => assigned(body, values),
                Stmt::Switch { cases, .. } => cases.iter().for_each(|c| assigned(&c.body, values)),
                _ => {}
            }
        }
    }
    let mut values = BTreeMap::new();
    assigned(&f.body, &mut values);
    // Whoever has the address of a variable can change it, and so can statements inside expressions.
    walk_ref(
        &f.body,
        &mut |e| match e {
            Expr::AddressOf(v) => {
                if let Expr::Var(n) = &**v {
                    values.remove(n.as_str());
                }
            }
            Expr::After { first, .. } => {
                let mut hidden = BTreeMap::new();
                assigned(first, &mut hidden);
                values.retain(|n, _| !hidden.contains_key(*n));
            }
            _ => {}
        },
        &mut |_| {},
    );
    let mut chosen: BTreeSet<&str> = values.keys().copied().filter(|n| f.locals.iter().any(|l| l.name == *n)).collect();
    loop {
        let before = chosen.len();
        let keep = chosen.iter().copied().filter(|n| values[n].iter().all(|v| is_const_text(v, &chosen))).collect();
        chosen = keep;
        if chosen.len() == before {
            return chosen;
        }
    }
}

fn call_sym(c: &Call) -> Option<&str> {
    match &c.target {
        Target::Function(n) | Target::Import(n) => {
            let bare = n.split('@').next().unwrap_or(n);
            Some(bare.trim_start_matches('_'))
        }
        _ => None,
    }
}

/// Tells whether the library looks up its own functions in itself first (`-Bsymbolic`).
fn inspect_elf_hardening(data: &[u8], h: &mut HardeningInfo) -> bool {
    let mut symbolic = false;
    if data.len() < 64 || &data[0..4] != b"\x7fELF" {
        return symbolic;
    }
    let is64 = data[4] == 2;
    let be = data[5] == 2;
    let u16r = |o| if be { r16be(data, o) } else { r16le(data, o) };
    let u32r = |o| if be { r32be(data, o) } else { r32le(data, o) };
    let u64r = |o| if be { r64be(data, o) } else { r64le(data, o) };

    let e_type = u16r(16).unwrap_or(0);
    if e_type == 3 {
        h.pie = Some(true);
    } else if e_type == 2 {
        h.pie = Some(false);
    }

    let (phoff, phentsize, phnum) = if is64 {
        (u64r(32).unwrap_or(0) as usize, u16r(54).unwrap_or(0) as usize, u16r(56).unwrap_or(0) as usize)
    } else {
        (u32r(28).unwrap_or(0) as usize, u16r(42).unwrap_or(0) as usize, u16r(44).unwrap_or(0) as usize)
    };
    let mut has_relro = false;
    let mut has_bind_now = false;
    if phentsize >= 32 {
        for i in 0..phnum.min(128) {
            let base = phoff.saturating_add(i.saturating_mul(phentsize));
            if base + phentsize > data.len() {
                break;
            }
            let p_type = u32r(base).unwrap_or(0);
            let p_flags = if is64 { u32r(base + 4).unwrap_or(0) } else { u32r(base + 24).unwrap_or(0) };
            match p_type {
                0x6474_e551 => {
                    // PT_GNU_STACK
                    h.nx = Some((p_flags & 1) == 0);
                }
                0x6474_e552 => {
                    // PT_GNU_RELRO
                    has_relro = true;
                }
                2 => {
                    // PT_DYNAMIC: check for DT_BIND_NOW (24), DT_FLAGS (30) DF_BIND_NOW (8), DT_FLAGS_1 (0x6ffffffb) DF_1_NOW (1)
                    let (dyn_off, dyn_sz) = if is64 {
                        (u64r(base + 8).unwrap_or(0) as usize, u64r(base + 32).unwrap_or(0) as usize)
                    } else {
                        (u32r(base + 4).unwrap_or(0) as usize, u32r(base + 16).unwrap_or(0) as usize)
                    };
                    let step = if is64 { 16 } else { 8 };
                    let mut p = dyn_off;
                    let end = dyn_off.saturating_add(dyn_sz).min(data.len());
                    let mut guard = 0usize;
                    while p + step <= end && guard < 512 {
                        guard += 1;
                        let (tag, val) = if is64 {
                            (u64r(p).unwrap_or(0), u64r(p + 8).unwrap_or(0))
                        } else {
                            (u32r(p).unwrap_or(0) as u64, u32r(p + 4).unwrap_or(0) as u64)
                        };
                        if tag == 0 {
                            break;
                        }
                        if tag == 24 || (tag == 30 && (val & 0x8) != 0) || (tag == 0x6fff_fffb && (val & 0x1) != 0) {
                            has_bind_now = true;
                        }
                        symbolic |= tag == 16 || (tag == 30 && val & 2 != 0);
                        p += step;
                    }
                }
                _ => {}
            }
        }
    }
    h.relro = Some(
        if has_relro && has_bind_now {
            "full"
        } else if has_relro {
            "partial"
        } else {
            "none"
        }
        .into(),
    );
    symbolic
}

fn inspect_pe_hardening(data: &[u8], h: &mut HardeningInfo) {
    if data.len() < 0x80 || &data[0..2] != b"MZ" {
        return;
    }
    let Some(pe_off) = r32le(data, 0x3c).map(|v| v as usize) else { return };
    if data.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
        return;
    }
    let opt = pe_off + 24;
    let Some(magic) = r16le(data, opt) else { return };
    if magic != 0x10b && magic != 0x20b {
        return;
    }
    let Some(dll_chars) = r16le(data, opt + 70) else { return };
    h.pie = Some((dll_chars & 0x0040) != 0); // IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE
    h.nx = Some((dll_chars & 0x0100) != 0); // IMAGE_DLLCHARACTERISTICS_NX_COMPAT
    h.cfg = Some((dll_chars & 0x4000) != 0); // IMAGE_DLLCHARACTERISTICS_GUARD_CF
    // With a cookie that no function uses, either none needed it or the program was built without.
    // Without a cookie, gcc and clang may have protected it the way they do it elsewhere.
    h.stack_canary = match pe_stack_cookie(data, pe_off, magic == 0x20b) {
        Some(true) => Some(true),
        Some(false) => checks_in_code(data, None).filter(|found| *found),
        None => checks_in_code(data, None),
    };
}

/// Whether instructions of the program check its stack, where that can be told.
fn checks_in_code(data: &[u8], cookie: Option<u64>) -> Option<bool> {
    use object::{Architecture, Object, ObjectSection, ObjectSegment, SectionKind, SegmentFlags};
    let f = object::File::parse(data).ok()?;
    let processor = match f.architecture() {
        Architecture::X86_64 => crate::guard::Processor::X86_64,
        Architecture::I386 => crate::guard::Processor::X86,
        Architecture::Aarch64 if f.is_little_endian() => crate::guard::Processor::Aarch64,
        _ => return None,
    };
    let mut code: Vec<(u64, &[u8])> = f.sections().filter(|s| s.kind() == SectionKind::Text).filter_map(|s| Some((s.address(), s.data().ok()?))).collect();
    if code.is_empty() {
        // Without a table of sections, what is loaded as code has to do.
        let executable = |flags| matches!(flags, SegmentFlags::Elf { p_flags, .. } if p_flags.0 & 1 != 0);
        code = f.segments().filter(|s| executable(s.flags())).filter_map(|s| Some((s.address(), s.data().ok()?))).collect();
    }
    if code.iter().all(|c| c.1.is_empty()) {
        return None;
    }
    crate::guard::is_checked(processor, &code, f.format() == object::BinaryFormat::Elf, cookie)
}

/// Whether functions of an ELF file that imports no check have one.
///
/// Whoever links against a C library in another file needs its name for the check. Where the C
/// library is part of the file, the name proves nothing: it may be there without any use, or be gone.
fn elf_stack_check(data: &[u8], imports: bool) -> Option<bool> {
    use object::{Object, ObjectSymbol};
    let f = object::File::parse(data).ok();
    let names = || f.iter().flat_map(|f| f.symbols().chain(f.dynamic_symbols()));
    let inside = names().any(|s| s.is_definition() && s.name().is_ok_and(|n| n.trim_start_matches('_').starts_with("stack_chk_fail")));
    let named = f.as_ref().is_some_and(|f| f.symbols().next().is_some());
    if !inside && (imports || named) {
        return Some(false);
    }
    checks_in_code(data, None)
}

/// Whether functions of a Windows program check their stack (`/GS`).
///
/// The code for that is part of the program, so nothing is imported for it, and only a symbol table
/// would name it. The load configuration tells where the random number is kept. The runtime library
/// brings that along on its own, so a function that uses it is asked for as well:
/// `mov rax, [cookie]; xor rax, rsp`.
fn pe_stack_cookie(data: &[u8], pe: usize, wide: bool) -> Option<bool> {
    let machine = r16le(data, pe + 4)?;
    let count = r16le(data, pe + 6)? as usize;
    let opt = pe + 24;
    let image_base = if wide { r64le(data, opt + 24)? } else { r32le(data, opt + 28)? as u64 };
    let directories = opt + if wide { 112 } else { 96 };
    if r32le(data, directories - 4)? <= 10 {
        return None;
    }
    let config = r32le(data, directories + 80)? as usize;
    let table = opt + r16le(data, pe + 20)? as usize;
    // Address, bytes in the file and flags of every section.
    let sections: Vec<(usize, &[u8], u32)> = (0..count)
        .filter_map(|i| {
            let s = table + 40 * i;
            let (size, at) = (r32le(data, s + 16)? as usize, r32le(data, s + 20)? as usize);
            Some((r32le(data, s + 12)? as usize, data.get(at..at.checked_add(size)?.min(data.len()))?, r32le(data, s + 36)?))
        })
        .collect();
    let bytes = sections.iter().find_map(|(at, b, _)| b.get(config.checked_sub(*at)?..))?;
    let field = if wide { 88 } else { 60 };
    if config == 0 || (r32le(bytes, 0)? as usize) < field + 4 {
        return None;
    }
    let cookie = if wide { r64le(bytes, field)? } else { r32le(bytes, field)? as u64 };
    if cookie == 0 {
        return None;
    }
    if machine != 0x8664 && machine != 0x14c {
        return Some(checks_in_code(data, Some(cookie)) == Some(true));
    }
    let cookie = cookie.checked_sub(image_base)?;
    Some(sections.iter().filter(|s| s.2 & 0x2000_0000 != 0).any(|(at, code, _)| {
        code.windows(4).enumerate().any(|(i, w)| {
            let v = u32::from_le_bytes(w.try_into().unwrap());
            let found = if wide {
                v == (cookie as u32).wrapping_sub((at + i + 4) as u32)
            } else {
                v == (cookie as u32).wrapping_add(image_base as u32)
            };
            // The start-up code of 32-bit programs protects its list of exception handlers with the
            // same number, whether functions are protected or not: `xor [ebp-8], eax` comes first.
            let handlers = !wide && matches!(code.get(i + 4..i + 6), Some([0x31, 0x45]));
            found && !handlers && code.get(i + 4..(i + 20).min(code.len())).is_some_and(mixes_stack_pointer)
        })
    }))
}

/// Whether there is an `xor` of a register with the stack or frame pointer in `code`.
fn mixes_stack_pointer(code: &[u8]) -> bool {
    code.windows(2).any(|w| match w[0] {
        0x33 => w[1] >= 0xc0 && matches!(w[1] & 7, 4 | 5),
        0x31 => w[1] >= 0xc0 && matches!(w[1] >> 3 & 7, 4 | 5),
        _ => false,
    })
}

fn inspect_macho_hardening(data: &[u8], h: &mut HardeningInfo) {
    if data.len() < 28 {
        return;
    }
    let magic = r32le(data, 0).unwrap_or(0);
    let flags = match magic {
        0xfeed_facf | 0xfeed_face => r32le(data, 24),
        0xcffa_edfe | 0xcefa_edfe => r32be(data, 24),
        _ => return,
    };
    let kind = if magic == 0xfeed_facf || magic == 0xfeed_face { r32le(data, 12) } else { r32be(data, 12) };
    if let Some(fl) = flags {
        // MH_PIE is for programs (MH_EXECUTE). Libraries and plug-ins can be loaded anywhere anyway.
        h.pie = Some(kind != Some(2) || (fl & 0x0020_0000) != 0);
        h.nx = Some((fl & 0x0002_0000) == 0); // MH_ALLOW_STACK_EXECUTION
    }
}

/// The variable `e` is, whatever type it is taken for.
fn variable(e: &Expr) -> Option<&str> {
    match e {
        Expr::Var(n) => Some(n),
        Expr::Cast { value, .. } => variable(value),
        _ => None,
    }
}

/// The variables an address is made of: `p` in `p + 4 * i`.
fn pointer(e: &Expr) -> Vec<&str> {
    match e {
        Expr::Binary { op: "+" | "-", left, right } => [pointer(left), pointer(right)].concat(),
        Expr::Cast { value, .. } => pointer(value),
        _ => variable(e).into_iter().collect(),
    }
}

/// Functions that return a null pointer when there is no memory left.
const ALLOCATORS: &[&str] = &[
    "malloc", "calloc", "realloc", "reallocarray", "aligned_alloc", "strdup", "strndup", "wcsdup", "HeapAlloc", "LocalAlloc", "GlobalAlloc", "VirtualAlloc",
];

/// The allocator whose result `f` uses as memory without ever looking at it.
///
/// A variable counts as looked at when any condition mentions it, or a variable it was copied to or
/// from. Which path leads where is not considered, so a check in the wrong place goes unnoticed.
fn unchecked_allocation(f: &Function) -> Option<&str> {
    let mut results: Vec<(&str, &str)> = Vec::new();
    let mut copies: Vec<(&str, &str)> = Vec::new();
    let mut tested: BTreeSet<&str> = BTreeSet::new();
    let mut used: BTreeSet<&str> = BTreeSet::new();
    fn mentions<'a>(e: &'a Expr, to: &mut BTreeSet<&'a str>) {
        match e {
            Expr::Var(n) => {
                to.insert(n);
            }
            Expr::Unary { value, .. } | Expr::Cast { value, .. } | Expr::Deref(value) | Expr::AddressOf(value) => mentions(value, to),
            Expr::Field { base, .. } | Expr::Part { base, .. } => mentions(base, to),
            Expr::Binary { left, right, .. } => {
                mentions(left, to);
                mentions(right, to);
            }
            Expr::Index { base, index } => {
                mentions(base, to);
                mentions(index, to);
            }
            Expr::Call(c) => c.arguments.iter().for_each(|a| mentions(a, to)),
            Expr::Choose { condition, then, otherwise } => [condition, then, otherwise].into_iter().for_each(|x| mentions(x, to)),
            Expr::After { value, .. } => mentions(value, to),
            _ => {}
        }
    }
    struct Look<'a, 'b> {
        results: &'b mut Vec<(&'a str, &'a str)>,
        copies: &'b mut Vec<(&'a str, &'a str)>,
        tested: &'b mut BTreeSet<&'a str>,
        used: &'b mut BTreeSet<&'a str>,
    }
    fn expression<'a>(e: &'a Expr, l: &mut Look<'a, '_>) {
        match e {
            Expr::Deref(v) => {
                l.used.extend(pointer(v));
                expression(v, l);
            }
            Expr::Index { base, index } => {
                l.used.extend(pointer(base));
                expression(base, l);
                expression(index, l);
            }
            Expr::Field { base, arrow, .. } => {
                if *arrow {
                    l.used.extend(pointer(base));
                }
                expression(base, l);
            }
            Expr::Unary { value, .. } | Expr::Cast { value, .. } | Expr::AddressOf(value) => expression(value, l),
            Expr::Part { base, .. } => expression(base, l),
            Expr::Binary { op, left, right } => {
                // A comparison outside of a condition ends up in one, or in a result.
                if matches!(*op, "==" | "!=" | "&&" | "||") {
                    mentions(e, l.tested);
                }
                expression(left, l);
                expression(right, l);
            }
            Expr::Choose { condition, then, otherwise } => {
                mentions(condition, l.tested);
                [condition, then, otherwise].into_iter().for_each(|x| expression(x, l));
            }
            Expr::After { first, value } => {
                statements(first, l);
                expression(value, l);
            }
            Expr::Call(c) => call(c, l),
            _ => {}
        }
    }
    fn call<'a>(c: &'a Call, l: &mut Look<'a, '_>) {
        // These write to their first argument at once.
        if matches!(call_sym(c), Some("memcpy" | "memset" | "memmove" | "strcpy" | "strncpy" | "sprintf" | "snprintf" | "memcpy_chk" | "memset_chk" | "strcpy_chk")) {
            l.used.extend(c.arguments.first().map(pointer).unwrap_or_default());
        }
        c.arguments.iter().for_each(|a| expression(a, l));
    }
    fn statements<'a>(stmts: &'a [Stmt], l: &mut Look<'a, '_>) {
        for s in stmts {
            match s {
                Stmt::Assign { target, value } => {
                    let mut from = value;
                    while let Expr::Cast { value, .. } = from {
                        from = value;
                    }
                    match (target, from) {
                        (Expr::Var(t), Expr::Var(v)) => l.copies.push((t, v)),
                        (Expr::Var(t), Expr::Call(c)) => {
                            if let Some(a) = call_sym(c).and_then(|n| ALLOCATORS.iter().find(|a| **a == n)) {
                                l.results.push((t, a));
                            }
                        }
                        _ => expression(target, l),
                    }
                    expression(value, l);
                }
                Stmt::Call(c) => call(c, l),
                Stmt::If { condition, then, otherwise } => {
                    mentions(condition, l.tested);
                    expression(condition, l);
                    statements(then, l);
                    statements(otherwise, l);
                }
                Stmt::While { condition, body } | Stmt::DoWhile { body, condition } => {
                    mentions(condition, l.tested);
                    expression(condition, l);
                    statements(body, l);
                }
                Stmt::Switch { value, cases } => {
                    expression(value, l);
                    cases.iter().for_each(|c| statements(&c.body, l));
                }
                Stmt::Return(Some(e)) => expression(e, l),
                _ => {}
            }
        }
    }
    statements(&f.body, &mut Look { results: &mut results, copies: &mut copies, tested: &mut tested, used: &mut used });
    results.into_iter().find_map(|(v, allocator)| {
        let mut same = BTreeSet::from([v]);
        loop {
            let before = same.len();
            for (a, b) in &copies {
                if same.contains(a) || same.contains(b) {
                    same.extend([*a, *b]);
                }
            }
            if same.len() == before {
                break;
            }
        }
        (!same.is_disjoint(&used) && same.is_disjoint(&tested)).then_some(allocator)
    })
}

/// Functions of a Linux library that it calls through the dynamic linker, which takes the first function
/// of that name in the whole process. A program with a function of the same name replaces them.
fn replaceable(data: &[u8]) -> Vec<String> {
    use object::{Object, ObjectSymbol, ObjectSymbolTable, RelocationFlags, RelocationTarget, SymbolKind};
    let Ok(f) = object::File::parse(data) else { return Vec::new() };
    let (Some(relocations), Some(symbols)) = (f.dynamic_relocations(), f.dynamic_symbol_table()) else { return Vec::new() };
    // GLOB_DAT and JUMP_SLOT
    let wanted: &[u32] = match f.architecture() {
        object::Architecture::X86_64 | object::Architecture::I386 => &[6, 7],
        object::Architecture::Aarch64 => &[1025, 1026],
        object::Architecture::Arm => &[21, 22],
        object::Architecture::Riscv64 | object::Architecture::Riscv32 => &[5],
        object::Architecture::PowerPc64 => &[20, 21],
        _ => return Vec::new(),
    };
    let mut names = BTreeSet::new();
    for (_, r) in relocations {
        let (RelocationFlags::Elf { r_type, .. }, RelocationTarget::Symbol(i)) = (r.flags(), r.target()) else { continue };
        if !wanted.contains(&r_type.0) {
            continue;
        }
        let Ok(s) = symbols.symbol_by_index(i) else { continue };
        // Weak ones are C++ functions that every library may have, and are meant to be merged.
        if s.is_definition() && !s.is_weak() && s.kind() == SymbolKind::Text {
            names.extend(s.name().ok().map(String::from));
        }
    }
    names.into_iter().collect()
}

/// Run binary hardening and AST-level security sink analysis on `(data, m)`.
/// Returns `None` for plain data files with no hardening posture and no findings.
pub fn audit(data: &[u8], m: &Model) -> Option<SecurityAudit> {
    let mut findings: Vec<SecurityFinding> = Vec::new();
    let mut hardening: Option<HardeningInfo> = None;

    if matches!(m.format.as_str(), "ELF" | "PE" | ".NET PE/CLR" | "Mach-O") {
        let mut h = HardeningInfo::default();
        match m.format.as_str() {
            "ELF" => {
                let symbolic = inspect_elf_hardening(data, &mut h);
                let names = if symbolic || m.kind != "shared_library" { Vec::new() } else { replaceable(data) };
                if !names.is_empty() {
                    // Plain names of C and Fortran meet others of the same name more easily.
                    let (plain, mangled): (Vec<&String>, Vec<&String>) = names.iter().partition(|n| !n.starts_with("_Z") && !n.starts_with("_R"));
                    let shown: Vec<&str> = plain.into_iter().chain(mangled).take(8).map(String::as_str).collect();
                    let more = if names.len() > shown.len() { ", ..." } else { "" };
                    findings.push(SecurityFinding {
                        rule_id: "BSSEC008".into(),
                        severity: "note".into(),
                        category: "replaceable_functions".into(),
                        message: format!(
                            "The library calls {} of its own functions by name, so a program or library with a function of the same name replaces them: {}{more}",
                            names.len(),
                            shown.join(", ")
                        ),
                        function: None,
                        location: Some("binary::dynamic_symbols".into()),
                    });
                }
            }
            "PE" | ".NET PE/CLR" => inspect_pe_hardening(data, &mut h),
            "Mach-O" => inspect_macho_hardening(data, &mut h),
            _ => {}
        }

        let has_canary = m.imports.iter().any(|i| {
            let n = i.name.split('@').next().unwrap_or(&i.name).trim_start_matches('_');
            matches!(n, "stack_chk_fail" | "stack_chk_fail_local" | "security_check_cookie" | "security_cookie" | "GSHandlerCheck")
        });
        h.stack_canary = match m.format.as_str() {
            _ if has_canary => Some(true),
            ".NET PE/CLR" => h.stack_canary.filter(|found| *found), // the runtime guards the stack of managed code
            "PE" => h.stack_canary,
            "ELF" => elf_stack_check(data, !m.imports.is_empty()),
            _ => Some(false),
        };
        // Compressed code shows nothing until it runs. What binspec has unpacked itself does.
        if h.stack_canary == Some(false) && m.diagnostics.iter().any(|d| d.contains("packed with UPX") || d.contains("may be packed")) {
            h.stack_canary = None;
        }

        let has_fortify = m.imports.iter().any(|i| i.name.ends_with("_chk") || i.name.contains("_chk@"));
        if has_fortify {
            h.fortify = Some(true);
        }

        for s in &m.sections {
            if s.writable && s.executable {
                h.rwx_sections.push(s.name.clone());
                findings.push(SecurityFinding {
                    rule_id: "BSSEC005".into(),
                    severity: "warning".into(),
                    category: "rwx_section".into(),
                    message: format!("Section '{}' ({:#x}, {} bytes) is both writable and executable (RWX)", s.name, s.address, s.size),
                    function: None,
                    location: Some(format!("section::{}", s.name)),
                });
            }
        }
        if h.nx == Some(false) {
            findings.push(SecurityFinding {
                rule_id: "BSSEC006".into(),
                severity: "warning".into(),
                category: "missing_nx".into(),
                message: "Executable stack or missing NX/DEP mitigation".into(),
                function: None,
                location: Some("binary::hardening".into()),
            });
        }
        if m.kind == "executable" && h.pie == Some(false) {
            findings.push(SecurityFinding {
                rule_id: "BSSEC006".into(),
                severity: "note".into(),
                category: "missing_pie".into(),
                message: "Executable is not position-independent (PIE / DYNAMIC_BASE disabled)".into(),
                function: None,
                location: Some("binary::hardening".into()),
            });
        }
        hardening = Some(h);
    }

    // AST-level semantic sink scan across all recovered functions
    let mut seen_findings = BTreeSet::new();
    for f in &m.functions {
        if f.body.is_empty() {
            continue;
        }
        let loc = format!("{}@{:#x}", f.name, f.address);
        let chosen = chosen_texts(f);
        if let Some(allocator) = unchecked_allocation(f) {
            findings.push(SecurityFinding {
                rule_id: "BSSEC007".into(),
                severity: "note".into(),
                category: "unchecked_allocation".into(),
                message: format!("Function '{}' uses memory from '{allocator}' without checking whether it got any", f.name),
                function: Some(f.name.clone()),
                location: Some(loc.clone()),
            });
        }
        walk_ref(
            &f.body,
            &mut |_| {},
            &mut |c| {
                let Some(sym) = call_sym(c) else { return };

                // BSSEC001: format-string sink with non-literal format argument (POSIX + Windows UCRT)
                let fmt_idx = match sym {
                    "printf" | "vprintf" | "wprintf" => Some(0usize),
                    "fprintf" | "sprintf" | "vsprintf" | "dprintf" | "syslog" => Some(1usize),
                    "snprintf" | "vsnprintf" | "stdio_common_vfprintf" | "stdio_common_vfwprintf" => Some(2usize),
                    "stdio_common_vsprintf" | "stdio_common_vswprintf" => Some(3usize),
                    // With _FORTIFY_SOURCE: a flag comes first, and the size of the buffer. glibc then
                    // only refuses %n in a format that can be written to.
                    "printf_chk" | "vprintf_chk" | "wprintf_chk" => Some(1usize),
                    "fprintf_chk" | "dprintf_chk" | "syslog_chk" => Some(2usize),
                    "sprintf_chk" | "vsprintf_chk" => Some(3usize),
                    "snprintf_chk" | "vsnprintf_chk" => Some(4usize),
                    _ => None,
                };
                if let Some(idx) = fmt_idx {
                    if let Some(arg) = c.arguments.get(idx) {
                        if !is_const_text(arg, &chosen) {
                            let key = ("BSSEC001", f.name.clone(), sym.to_string());
                            if seen_findings.insert(key) {
                                findings.push(SecurityFinding {
                                    rule_id: "BSSEC001".into(),
                                    severity: "error".into(),
                                    category: "format_string".into(),
                                    message: format!("Function '{}' calls '{}' with a non-constant format string argument", f.name, sym),
                                    function: Some(f.name.clone()),
                                    location: Some(loc.clone()),
                                });
                            }
                        }
                    }
                }

                // BSSEC002: unbounded buffer copy / read
                if matches!(sym, "gets" | "strcpy" | "strcat" | "sprintf" | "vsprintf" | "wcscpy" | "wcscat") {
                    let key = ("BSSEC002", f.name.clone(), sym.to_string());
                    if seen_findings.insert(key) {
                        findings.push(SecurityFinding {
                            rule_id: "BSSEC002".into(),
                            severity: "warning".into(),
                            category: "unbounded_copy".into(),
                            message: format!("Function '{}' calls unbounded memory/string routine '{}'", f.name, sym),
                            function: Some(f.name.clone()),
                            location: Some(loc.clone()),
                        });
                    }
                }

                // BSSEC003: command execution with non-constant command string
                if matches!(sym, "system" | "popen" | "ShellExecuteA" | "ShellExecuteW") {
                    let cmd_idx = if sym.starts_with("ShellExecute") { 2 } else { 0 };
                    if let Some(arg) = c.arguments.get(cmd_idx) {
                        if !is_const_text(arg, &chosen) {
                            let key = ("BSSEC003", f.name.clone(), sym.to_string());
                            if seen_findings.insert(key) {
                                findings.push(SecurityFinding {
                                    rule_id: "BSSEC003".into(),
                                    severity: "error".into(),
                                    category: "command_injection".into(),
                                    message: format!("Function '{}' passes a non-constant command to '{}'", f.name, sym),
                                    function: Some(f.name.clone()),
                                    location: Some(loc.clone()),
                                });
                            }
                        }
                    }
                }
            },
        );
    }

    // BSSEC004: hardcoded secret tokens in binary strings (never prints the secret value)
    let mut secret_count = 0usize;
    for s in &m.strings {
        secret_count += crate::redact::redact_str(&s.value).1;
    }
    for g in &m.globals {
        if let Some(init) = &g.initial {
            secret_count += crate::redact::redact_str(init).1;
        }
    }
    for f in &m.functions {
        for s in &f.strings {
            secret_count += crate::redact::redact_str(s).1;
        }
    }
    if let Some(d) = &m.data {
        for s in &d.strings {
            secret_count += crate::redact::redact_str(&s.value).1;
        }
    }
    if secret_count > 0 {
        findings.push(SecurityFinding {
            rule_id: "BSSEC004".into(),
            severity: "warning".into(),
            category: "hardcoded_secret".into(),
            message: format!("Detected {secret_count} hardcoded credential/token pattern(s) in binary strings (use --redact-secrets before publishing)"),
            function: None,
            location: Some("binary::strings".into()),
        });
    }

    if hardening.is_none() && findings.is_empty() {
        return None;
    }
    findings.sort_by(|a, b| (&a.rule_id, &a.function, &a.message).cmp(&(&b.rule_id, &b.function, &b.message)));
    Some(SecurityAudit { hardening, findings })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mach_o_stacks_are_executable_only_on_request() {
        let nx = |flags: u32| {
            let mut h = HardeningInfo::default();
            let mut file = vec![0u8; 32];
            file[..4].copy_from_slice(&0xfeed_facf_u32.to_le_bytes());
            file[12] = 2;
            file[24..28].copy_from_slice(&flags.to_le_bytes());
            inspect_macho_hardening(&file, &mut h);
            h.nx
        };
        assert_eq!(nx(0x0020_0085), Some(true)); // without MH_NO_REEXPORTED_DYLIBS, 0x100000
        assert_eq!(nx(0x0030_0085), Some(true));
        assert_eq!(nx(0x0032_0085), Some(false));
    }

    #[test]
    fn mach_o_libraries_are_position_independent() {
        let pie = |kind: u8, flags: u32| {
            let mut h = HardeningInfo::default();
            let mut file = vec![0u8; 32];
            file[..4].copy_from_slice(&0xfeed_facf_u32.to_le_bytes());
            file[12] = kind;
            file[24..28].copy_from_slice(&flags.to_le_bytes());
            inspect_macho_hardening(&file, &mut h);
            h.pie
        };
        assert_eq!(pie(2, 0x85), Some(false)); // a program without MH_PIE
        assert_eq!(pie(2, 0x0020_0085), Some(true));
        assert_eq!(pie(6, 0x0010_0085), Some(true)); // a library
        assert_eq!(pie(8, 0x85), Some(true)); // a plug-in
    }

    /// A Windows program with one section that has the load configuration at its start and `code` behind it.
    fn windows_program(wide: bool, cookie: u32, code: &[u8]) -> Vec<u8> {
        let put = |f: &mut Vec<u8>, at: usize, b: &[u8]| f[at..at + b.len()].copy_from_slice(b);
        let mut f = vec![0u8; 0x600];
        put(&mut f, 0, b"MZ");
        f[0x3c] = 0x80;
        put(&mut f, 0x80, b"PE\0\0");
        put(&mut f, 0x84, &if wide { 0x8664u16 } else { 0x14c }.to_le_bytes());
        f[0x86] = 1;
        put(&mut f, 0x94, &0xf0u16.to_le_bytes()); // size of the optional header
        let opt = 0x98;
        put(&mut f, opt, &if wide { 0x20bu16 } else { 0x10b }.to_le_bytes());
        put(&mut f, if wide { opt + 24 } else { opt + 28 }, &0x40_0000u32.to_le_bytes());
        let directories = opt + if wide { 112 } else { 96 };
        f[directories - 4] = 16;
        put(&mut f, directories + 80, &0x1000u32.to_le_bytes());
        let section = opt + 0xf0;
        put(&mut f, section + 8, &0x200u32.to_le_bytes());
        put(&mut f, section + 12, &0x1000u32.to_le_bytes());
        put(&mut f, section + 16, &0x200u32.to_le_bytes());
        put(&mut f, section + 20, &0x400u32.to_le_bytes());
        put(&mut f, section + 36, &0x6000_0020u32.to_le_bytes());
        f[0x400] = 0xa0; // size of the load configuration
        let value = if cookie == 0 { 0 } else { 0x40_0000 + cookie };
        put(&mut f, 0x400 + if wide { 88 } else { 60 }, &value.to_le_bytes());
        put(&mut f, 0x500, code);
        f
    }

    #[test]
    fn stack_cookies_of_windows_programs() {
        let canary = |file: &[u8]| {
            let mut h = HardeningInfo::default();
            inspect_pe_hardening(file, &mut h);
            h.stack_canary
        };
        // sub rsp, 28h; mov rax, [rip+cookie]; xor rax, rsp
        let mut wide = vec![0x48, 0x83, 0xec, 0x28, 0x48, 0x8b, 0x05, 0, 0, 0, 0, 0x48, 0x33, 0xc4];
        wide[7..11].copy_from_slice(&(0x3000u32 - 0x110b).to_le_bytes());
        assert_eq!(canary(&windows_program(true, 0x3000, &wide)), Some(true));
        assert_eq!(canary(&windows_program(true, 0, &wide)), Some(false));
        // The runtime library only sets the number up.
        wide[11..14].copy_from_slice(&[0x48, 0x3b, 0xc1]);
        assert_eq!(canary(&windows_program(true, 0x3000, &wide)), None);
        // mov eax, [cookie]; xor [ebp-8], eax; xor eax, ebp: only the list of exception handlers
        assert_eq!(canary(&windows_program(false, 0x3000, &[0xa1, 0x00, 0x30, 0x40, 0x00, 0x31, 0x45, 0xf8, 0x33, 0xc5])), None);
        // mov eax, [cookie]; xor eax, ebp
        assert_eq!(canary(&windows_program(false, 0x3000, &[0xa1, 0x00, 0x30, 0x40, 0x00, 0x33, 0xc5])), Some(true));
        assert_eq!(canary(&windows_program(false, 0x3000, &[0xa1, 0x04, 0x30, 0x40, 0x00, 0x33, 0xc5])), None);
        // Damaged files end anywhere.
        let whole = windows_program(true, 0x3000, &wide);
        for n in 0..whole.len() {
            canary(&whole[..n]);
        }
    }

    #[test]
    fn formats_chosen_from_texts_of_the_program_are_constant() {
        let flagged = |code: &str| {
            let mut m = crate::analyze::empty_model();
            let l = crate::clift::lift(code).unwrap();
            let f = serde_json::json!({
                "name": "f", "address": "0x1000", "size": 1, "instructions": 1, "cyclomatic_complexity": 1, "found_by": "symbol",
                "recovery": "complete", "returns": "void", "parameters": l.parameters, "locals": l.locals, "body": l.body,
            });
            m.functions.push(serde_json::from_value(f).unwrap());
            audit(&[], &m).is_some_and(|a| a.findings.iter().any(|f| f.rule_id == "BSSEC001"))
        };
        let with = |body: &str| format!("void f(int4 n,char *given)\n{{\n  char *text;\n  char *other;\n{body}\n}}");
        assert!(!flagged(&with("  text = \"%d\";\n  if (n < 5) {\n    text = \"%8d\";\n  }\n  printf(text,n);")));
        assert!(!flagged(&with("  text = \"%d\";\n  other = text;\n  printf(other,n);")));
        assert!(flagged(&with("  text = \"%d\";\n  if (n < 5) {\n    text = given;\n  }\n  printf(text,n);")));
        assert!(flagged(&with("  text = \"%d\";\n  change(&text);\n  printf(text,n);")));
        assert!(flagged(&with("  other = given;\n  text = other;\n  printf(text,n);")));
        assert!(flagged(&with("  printf(text,n);")));
        assert!(flagged(&with("  printf(given,n);")));
    }

    #[test]
    fn detects_format_string_command_injection_unbounded_copy_and_pe_hardening() {
        let mut m = crate::analyze::empty_model();
        m.format = "PE".into();
        m.kind = "executable".into();
        let lifted = crate::clift::lift(
            r#"void vuln(char *user_input)
{
  char buf[64];
  printf(user_input);
  strcpy(buf, user_input);
  system(user_input);
  __fprintf_chk(stderr, 1, user_input);
  __snprintf_chk(buf, 64, 1, 64, user_input);
  __sprintf_chk(buf, 1, 64, "%d", user_input);
}"#,
        )
        .unwrap();
        m.functions.push(Function {
            name: "vuln".into(),
            demangled: None,
            source: None,
            recognized: None,
            address: 0x1000,
            size: 64,
            instructions: 16,
            cyclomatic_complexity: 1,
            found_by: "symbol",
            entry_point: false,
            exported: false,
            never_returns: false,
            recovery: "complete",
            warnings: Vec::new(),
            returns: "void".into(),
            parameters: lifted.parameters,
            signature_from: "guessed",
            parameters_may_be_missing: false,
            declared: None,
            locals: lifted.locals,
            globals: Vec::new(),
            calls: Vec::new(),
            uses: vec!["printf".into(), "strcpy".into(), "system".into()],
            calls_through_pointers: false,
            strings: vec!["Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456ghi789".into()],
            body: lifted.body,
        });

        let mut pe = vec![0u8; 0x120];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x80 + 24..0x80 + 26].copy_from_slice(&0x20bu16.to_le_bytes());
        pe[0x80 + 24 + 70..0x80 + 24 + 72].copy_from_slice(&0x4140u16.to_le_bytes()); // DYNAMIC_BASE | NX_COMPAT | GUARD_CF

        let sec = audit(&pe, &m).expect("security audit present");
        let h = sec.hardening.as_ref().unwrap();
        assert_eq!(h.pie, Some(true));
        assert_eq!(h.nx, Some(true));
        assert_eq!(h.cfg, Some(true));
        let formats: Vec<&str> = sec.findings.iter().filter(|f| f.rule_id == "BSSEC001").map(|f| f.message.split('\'').nth(3).unwrap()).collect();
        assert_eq!(formats, ["fprintf_chk", "printf", "snprintf_chk"]);
        assert!(sec.findings.iter().any(|f| f.rule_id == "BSSEC002"));
        assert!(sec.findings.iter().any(|f| f.rule_id == "BSSEC003"));
        assert!(sec.findings.iter().any(|f| f.rule_id == "BSSEC004"));
    }
}
