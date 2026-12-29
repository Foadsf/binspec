//! Binary hardening posture and AST-level security sink audit.
//!
//! Feeds `Model.security`, SARIF v2.1.0 security rules (`BSSEC001`..`BSSEC006`),
//! HTML security panel, and MCP `inspect_security`.

use crate::ir::*;
use std::collections::BTreeSet;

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

fn is_const_text(e: &Expr) -> bool {
    match e {
        Expr::Text(_) => true,
        Expr::Cast { value, .. } | Expr::AddressOf(value) => is_const_text(value),
        _ => false,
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

fn inspect_elf_hardening(data: &[u8], h: &mut HardeningInfo) {
    if data.len() < 64 || &data[0..4] != b"\x7fELF" {
        return;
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
    if let Some(fl) = flags {
        h.pie = Some((fl & 0x0020_0000) != 0); // MH_PIE
        h.nx = Some((fl & 0x0002_0000) == 0); // MH_ALLOW_STACK_EXECUTION
    }
}

/// Run binary hardening and AST-level security sink analysis on `(data, m)`.
/// Returns `None` for plain data files with no hardening posture and no findings.
pub fn audit(data: &[u8], m: &Model) -> Option<SecurityAudit> {
    let mut findings: Vec<SecurityFinding> = Vec::new();
    let mut hardening: Option<HardeningInfo> = None;

    if matches!(m.format.as_str(), "ELF" | "PE" | ".NET PE/CLR" | "Mach-O") {
        let mut h = HardeningInfo::default();
        match m.format.as_str() {
            "ELF" => inspect_elf_hardening(data, &mut h),
            "PE" | ".NET PE/CLR" => inspect_pe_hardening(data, &mut h),
            "Mach-O" => inspect_macho_hardening(data, &mut h),
            _ => {}
        }

        let has_canary = m.imports.iter().any(|i| {
            let n = i.name.split('@').next().unwrap_or(&i.name).trim_start_matches('_');
            matches!(n, "stack_chk_fail" | "security_check_cookie" | "security_cookie" | "GSHandlerCheck")
        }) || m.functions.iter().any(|f| {
            let n = f.name.trim_start_matches('_');
            matches!(n, "security_check_cookie" | "stack_chk_fail")
        });
        h.stack_canary = Some(has_canary);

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
                        if !is_const_text(arg) {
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
                        if !is_const_text(arg) {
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
            file[24..28].copy_from_slice(&flags.to_le_bytes());
            inspect_macho_hardening(&file, &mut h);
            h.nx
        };
        assert_eq!(nx(0x0020_0085), Some(true)); // without MH_NO_REEXPORTED_DYLIBS, 0x100000
        assert_eq!(nx(0x0030_0085), Some(true));
        assert_eq!(nx(0x0032_0085), Some(false));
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
