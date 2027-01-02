//! Decodes POSIX `ioctl` request numbers and collects constant `/dev/...` opens.

use crate::ir::{Device, Expr, Ioctl, Model, Stmt, Target};
use std::collections::{BTreeMap, BTreeSet};

/// Bit layout of `ioctl` request numbers for an OS and processor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    /// Linux / Android generic (`asm-generic/ioctl.h`): 14-bit size, 2-bit dir (write=1, read=2).
    Linux,
    /// Apple / BSD (`sys/ioccom.h`) and Linux MIPS / PowerPC (`asm/ioctl.h`): 13-bit size, 3-bit dir (none=1, read=2, write=4).
    Bsd,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decoded {
    pub request: u32,
    pub direction: &'static str,
    pub ty: u8,
    pub number: u8,
    pub size: u32,
}

/// The C library of FreeBSD, DragonFly, NetBSD or OpenBSD. A library for these systems often has nothing else that tells its system.
fn has_bsd_libc(m: &Model) -> bool {
    m.libraries.iter().any(|l| {
        matches!(l.as_str(), "libc.so.7" | "libc.so.8" | "libc.so.12")
            || l.strip_prefix("libc.so.").and_then(|r| r.split_once('.')).is_some_and(|(maj, _)| maj.parse::<u32>().is_ok_and(|n| n >= 20))
    })
}

impl Layout {
    pub fn for_model(m: &Model) -> Option<Self> {
        if matches!(m.os.as_str(), "darwin" | "freebsd" | "netbsd" | "openbsd") || (m.format == "ELF" && has_bsd_libc(m)) {
            return Some(Self::Bsd);
        }
        match (m.os.as_str(), m.architecture.as_str()) {
            ("linux" | "android", "mips" | "mips64" | "mips64-n32" | "powerpc" | "powerpc64") => Some(Self::Bsd),
            (
                "linux" | "android",
                "x86" | "x86_64" | "x86_64-x32" | "arm" | "aarch64" | "aarch64-ilp32" | "riscv32" | "riscv64" | "loongarch32" | "loongarch64"
                | "m68k" | "s390x" | "superh" | "hexagon" | "xtensa" | "csky" | "ia64",
            ) => Some(Self::Linux),
            _ => None,
        }
    }
}

pub fn is_ioctl(name: &str) -> bool {
    matches!(crate::libc::bare(name), "ioctl" | "__ioctl" | "__ioctl_time64")
}

pub fn decode(request: u32, layout: Layout) -> Option<Decoded> {
    let (number, ty) = ((request & 0xff) as u8, ((request >> 8) & 0xff) as u8);
    let (direction, size) = match layout {
        Layout::Linux => {
            // `_IOC_NONE` (0) shares its bits with legacy requests such as `TCGETS` (0x5401).
            let dir = match request >> 30 { 1 => "write", 2 => "read", 3 => "read_write", _ => return None };
            (dir, (request >> 16) & 0x3fff)
        }
        Layout::Bsd => {
            let size = (request >> 16) & 0x1fff;
            let dir = match request >> 29 { 1 if size == 0 => "none", 2 => "read", 4 => "write", 6 => "read_write", _ => return None };
            (dir, size)
        }
    };
    Some(Decoded { request, direction, ty, number, size })
}

impl Decoded {
    pub fn comment(&self) -> String {
        let ty = match self.ty {
            b'\'' => "'\\''".into(),
            b'\\' => "'\\\\'".into(),
            0x20..=0x7e => format!("'{}'", self.ty as char),
            b => format!("{b:#04x}"),
        };
        if self.direction == "none" {
            return format!("_IO({ty}, {})", self.number);
        }
        let name = match self.direction { "read" => "_IOR", "write" => "_IOW", _ => "_IOWR" };
        let unit = if self.size == 1 { "byte" } else { "bytes" };
        format!("{name}({ty}, {}, {} {unit})", self.number, self.size)
    }

    pub fn type_name(&self) -> String {
        if (0x20..=0x7e).contains(&self.ty) { (self.ty as char).to_string() } else { format!("{:#04x}", self.ty) }
    }
}

pub fn wide_cast(to: &str) -> bool {
    !matches!(
        to.trim(),
        "bool" | "char" | "signed char" | "unsigned char" | "short" | "unsigned short" | "int8_t" | "uint8_t" | "int16_t" | "uint16_t"
            | "undefined1" | "undefined2" | "float" | "double"
    ) && !to.contains('*')
}

/// Constant 32-bit request number, accepting negative or sign-extended 64-bit forms.
pub fn request_value(e: &Expr) -> Option<u32> {
    let neg_u32 = |s: &str| crate::parse_number(s.trim()).ok().filter(|v| (1..=0x8000_0000).contains(v)).map(|v| 0u32.wrapping_sub(v as u32));
    match e {
        Expr::Cast { to, value } if wide_cast(to) => request_value(value),
        Expr::Int(s) => match s.trim().strip_prefix('-') {
            Some(rest) => neg_u32(rest),
            None => crate::parse_number(s.trim()).ok().filter(|&v| v <= u32::MAX as u64 || (v >> 32 == 0xffff_ffff && (v & 0x8000_0000) != 0)).map(|v| v as u32),
        },
        Expr::Unary { op: "-", value } => match &**value {
            Expr::Int(s) => neg_u32(s),
            Expr::Cast { to, value } if wide_cast(to) => match &**value { Expr::Int(s) => neg_u32(s), _ => None },
            _ => None,
        },
        _ => None,
    }
}

fn visit_requests(e: &Expr, f: &mut dyn FnMut(u32)) {
    match e {
        Expr::Choose { then, otherwise, .. } => {
            visit_requests(then, f);
            visit_requests(otherwise, f);
        }
        Expr::Cast { to, value } if wide_cast(to) => visit_requests(value, f),
        _ => if let Some(v) = request_value(e) { f(v); },
    }
}

fn visit_paths<'a>(e: &'a Expr, f: &mut dyn FnMut(&'a str)) {
    match e {
        Expr::Text(s) if s.starts_with("/dev/") && s.len() > 5 => f(s),
        Expr::Cast { value, .. } => visit_paths(value, f),
        Expr::Choose { then, otherwise, .. } => {
            visit_paths(then, f);
            visit_paths(otherwise, f);
        }
        _ => {}
    }
}

fn open_path_index(name: &str) -> Option<usize> {
    match crate::libc::bare(name) {
        "open" | "open64" | "__open" | "__open64" | "__open_2" | "__open64_2" | "fopen" | "fopen64" => Some(0),
        "openat" | "openat64" | "__openat_2" | "__openat64_2" => Some(1),
        _ => None,
    }
}

/// What one function sends and opens. Taken from its body, which `--detail interface` leaves out of the model.
#[derive(Default)]
pub struct Seen {
    requests: BTreeSet<u32>,
    paths: BTreeSet<String>,
}

pub fn seen(body: &[Stmt]) -> Seen {
    let mut s = Seen::default();
    crate::ir::walk_ref(body, &mut |_| {}, &mut |c| {
        let Target::Import(name) = &c.target else { return };
        if let Some(arg) = c.arguments.get(1).filter(|_| is_ioctl(name)) {
            visit_requests(arg, &mut |r| _ = s.requests.insert(r));
        }
        if let Some(arg) = open_path_index(name).and_then(|i| c.arguments.get(i)) {
            visit_paths(arg, &mut |p| _ = s.paths.insert(p.to_string()));
        }
    });
    s
}

/// The lists for the model, from what its functions (by address) do.
pub fn collect(m: &Model, seen: &BTreeMap<u64, Seen>) -> (Vec<Ioctl>, Vec<Device>) {
    let layout = Layout::for_model(m);
    let mut reqs: BTreeMap<u32, (Decoded, BTreeSet<String>)> = BTreeMap::new();
    let mut devs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for func in &m.functions {
        let Some(s) = seen.get(&func.address) else { continue };
        for &r in &s.requests {
            if let Some(d) = layout.and_then(|l| decode(r, l)) {
                reqs.entry(r).or_insert_with(|| (d, BTreeSet::new())).1.insert(func.name.clone());
            }
        }
        for p in &s.paths {
            devs.entry(p.clone()).or_default().insert(func.name.clone());
        }
    }
    let ioctls = reqs
        .into_values()
        .map(|(d, fns)| Ioctl { request: d.request as u64, direction: d.direction, ty: d.type_name(), number: d.number, size: d.size, functions: fns.into_iter().collect() })
        .collect();
    let devices = devs.into_iter().map(|(path, fns)| Device { path, functions: fns.into_iter().collect() }).collect();
    (ioctls, devices)
}
