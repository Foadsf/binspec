//! Run-time type information of programs built with Delphi and C++Builder.
//!
//! Every class has a table of its virtual methods (VMT). In front of it are pointers to what the
//! compiler records about the class: name, parent, size, published methods and fields and, since
//! Delphi 2010, nearly all methods and fields with their types. This names functions of a
//! stripped program, says how they are called, and tells data in the code section from code.
//!
//! The first word in front of a VMT holds the address of the VMT itself. A program that has such
//! tables with a plausible class behind each of them, and the class `TObject`, is Delphi's.

use crate::debug::{is_c_ident, DebugFn};
use crate::image::Program;
use crate::ir::{Declared, Field, NamedMethod, TypeDef, Variable};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

/// Compiler specification of the `register` calling convention.
pub const COMPILER: &str = "borlanddelphi";
pub const CSPEC: &[u8] = include_bytes!("delphi.cspec");

/// Table entries that are read in all, whatever the counts in a damaged file say.
const BUDGET: usize = 4_000_000;

#[derive(Default)]
pub struct Delphi {
    /// Parents come before the classes that are derived from them.
    pub classes: Vec<Class>,
    /// Methods whose parameters are recorded.
    pub functions: BTreeMap<u64, DebugFn>,
    /// The classes' fields.
    pub types: Vec<TypeDef>,
    /// Addresses of the string constants in the code section.
    pub literals: Vec<u64>,
}

#[derive(Default, Clone)]
pub struct Class {
    pub name: String,
    pub unit: Option<String>,
    /// Address of the VMT, which is also the value of a class reference.
    pub address: u64,
    pub parent: Option<String>,
    pub size: u64,
    pub virtuals: Vec<u64>,
    pub methods: Vec<NamedMethod>,
    base: Option<usize>,
    /// By index of the slot, which is negative for the methods of `TObject`.
    slot_names: BTreeMap<i64, String>,
    dynamic_names: BTreeMap<i64, String>,
    standard: Vec<u64>,
    dynamics: Vec<(u16, u64)>,
    fields: Vec<Field>,
    c_name: String,
}

/// Words between the first one and the VMT, by generation of the compiler: Delphi 2009 and later,
/// 4 to 2007, 3.
const HEADERS: [u64; 3] = [22, 19, 16];

/// The methods in front of the VMT, from the last one backwards.
const STANDARD: [&str; 11] = [
    "Destroy",
    "FreeInstance",
    "NewInstance",
    "DefaultHandler",
    "Dispatch",
    "BeforeDestruction",
    "AfterConstruction",
    "SafeCallException",
    "ToString",
    "GetHashCode",
    "Equals",
];

struct Reader<'a> {
    p: &'a Program,
    ptr: u64,
    budget: usize,
    data: Vec<(u64, u64)>,
    literals: Vec<u64>,
}

/// A type as the program names it, and in the decompiler's dialect with its size.
#[derive(Clone)]
struct Type {
    name: String,
    simple: Option<String>,
    size: u64,
}

struct Method {
    address: u64,
    name: String,
    /// Address of the next entry.
    end: u64,
    signature: Option<Signature>,
}

struct Signature {
    convention: u8,
    result: Option<Type>,
    /// Distance from the frame pointer to the end of the parameters on the stack.
    end: u64,
    parameters: Vec<Parameter>,
}

struct Parameter {
    flags: u8,
    ty: Option<Type>,
    /// Number of the register, or distance from the frame pointer.
    place: u64,
    name: String,
}

const BY_REFERENCE: u8 = 1 | 16 | 32;
const OPEN_ARRAY: u8 = 4;
const RESULT: u8 = 64;

fn printable(s: &str) -> bool {
    s.starts_with(|c: char| c.is_alphabetic() || matches!(c, '_' | '@' | ':' | '.' | '$')) && !s.chars().any(char::is_control)
}

impl Reader<'_> {
    fn word(&self, a: u64) -> Option<u64> {
        self.p.read(a, self.ptr as usize)
    }

    fn num(&self, a: u64, n: usize) -> Option<u64> {
        self.p.read(a, n)
    }

    fn short(&self, a: u64) -> Option<String> {
        let n = self.num(a, 1)? as usize;
        Some(String::from_utf8_lossy(self.p.bytes(a.checked_add(1)?, n)?).into_owned())
    }

    fn name(&self, a: u64) -> Option<String> {
        self.short(a).filter(|s| printable(s))
    }

    fn spend(&mut self) -> Option<()> {
        self.budget = self.budget.checked_sub(1)?;
        Some(())
    }

    /// Kind, name and the address of what follows them.
    fn type_info(&self, a: u64) -> Option<(u8, String, u64)> {
        let kind = self.num(a, 1)? as u8;
        let name = self.name(a + 1).filter(|_| (1..=22).contains(&kind))?;
        let end = a + 2 + self.num(a + 1, 1)?;
        Some((kind, name, end))
    }

    /// The type a cell leads to.
    fn ty(&self, cell: u64) -> Option<Type> {
        let (kind, name, at) = self.type_info(self.word(cell)?)?;
        let ptr = self.ptr;
        let ordinal = |signed: bool| {
            let k = self.num(at, 1)?;
            let size = [1u64, 1, 2, 2, 4, 4].get(k as usize).copied()?;
            Some((format!("{}{size}", if signed && k % 2 == 0 { "int" } else { "uint" }), size))
        };
        let pointer = |s: &str| Some((s.to_string(), ptr));
        let simple = match kind {
            1 => ordinal(true),
            2 => Some(("char".into(), 1)),
            3 if name == "Boolean" => Some(("bool".into(), 1)),
            3 => ordinal(false),
            6 => ordinal(false).or_else(|| pointer("void *")),
            4 => match self.num(at, 1)? {
                0 => Some(("float4".into(), 4)),
                1 => Some(("float8".into(), 8)),
                2 if ptr == 4 => Some(("float10".into(), 10)),
                2 => Some(("float8".into(), 8)),
                _ => Some(("int8".into(), 8)),
            },
            7 => Some((format!("struct {} *", c_name(&name)), ptr)),
            8 => (ptr == 4).then(|| ("uint8".into(), 8)),
            9 => Some(("wchar2".into(), 2)),
            10 => pointer("char *"),
            11 | 18 => pointer("wchar2 *"),
            5 | 12 | 15 | 17 | 19 | 20 | 21 => pointer("void *"),
            16 => {
                let unsigned = self.num(at, 8)? as i64 > self.num(at + 8, 8)? as i64;
                Some((if unsigned { "uint8" } else { "int8" }.into(), 8))
            }
            14 | 22 => match self.num(at, 4)? {
                n @ (1 | 2 | 4) => Some((format!("xunknown{n}"), n)),
                n => return Some(Type { name, simple: None, size: n }),
            },
            _ => None,
        };
        let name = if kind == 7 { format!("struct {} *", c_name(&name)) } else { name };
        Some(match simple {
            Some((s, size)) => Type { name, simple: Some(s), size },
            None => Type { name, simple: None, size: 0 },
        })
    }

    /// The name and, in newer programs, parameters of a method: size, code, name and more.
    fn method(&mut self, a: u64) -> Option<Method> {
        self.spend()?;
        let size = self.num(a, 2)?;
        let address = self.word(a + 2)?;
        let name = self.name(a + 2 + self.ptr)?;
        let mut at = a + 3 + self.ptr + name.len() as u64;
        let end = a + size;
        if end < at || !self.p.is_code(address) {
            return None;
        }
        let mut m = Method { address, name, end, signature: None };
        if at + 7 + self.ptr <= end {
            m.signature = (|| {
                let convention = self.num(at + 1, 1)? as u8;
                let cell = self.word(at + 2)?;
                let last = self.num(at + 2 + self.ptr, 2)?;
                let count = self.num(at + 4 + self.ptr, 1)?;
                let result = if cell == 0 { None } else { Some(self.ty(cell)?) };
                at += 5 + self.ptr;
                let mut parameters = Vec::new();
                for _ in 0..count {
                    let flags = self.num(at, 1)? as u8;
                    let cell = self.word(at + 1)?;
                    let place = self.num(at + 1 + self.ptr, 2)?;
                    let n = self.num(at + 3 + self.ptr, 1)?;
                    let name = self.short(at + 3 + self.ptr)?;
                    at += 4 + self.ptr + n;
                    at += self.num(at, 2).filter(|&n| n >= 2)?;
                    if at > end {
                        return None;
                    }
                    parameters.push(Parameter { flags, ty: if cell == 0 { None } else { self.ty(cell) }, place, name });
                }
                Some(Signature { convention, result, end: last, parameters })
            })();
        }
        Some(m)
    }

    /// Is there a class whose VMT is at `v`, with `header` words in front of it?
    fn class(&self, v: u64, header: u64) -> Option<Class> {
        let ptr = self.ptr;
        let first = v - header * ptr;
        let cell = |i: u64| self.word(first + i * ptr);
        for i in 1..=7 {
            if cell(i).is_none_or(|a| a != 0 && self.p.segment_at(a).is_none()) {
                return None;
            }
        }
        let name = self.name(cell(8)?)?;
        let size = cell(9).filter(|n| (ptr..1 << 24).contains(n))?;
        let info = cell(4)?;
        let mut unit = None;
        if info != 0 {
            let (kind, other, at) = self.type_info(info)?;
            if kind != 7 || other != name {
                return None;
            }
            unit = self.name(at + 2 * ptr + 2);
        }
        let parent = cell(10)?;
        if parent != 0 && self.word(parent).is_none() {
            return None;
        }
        Some(Class { name, unit, address: v, size, ..Default::default() })
    }

    /// Data in the code section that starts with a recognisable header: strings and types.
    fn scan_data(&mut self) {
        let ptr = self.ptr;
        let (mut found, mut literals) = (Vec::new(), Vec::new());
        for g in self.p.segments.iter().filter(|g| g.exec) {
            let word = |o: usize| g.data.get(o..o + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()));
            let mut o = (g.addr.wrapping_neg() & 3) as usize;
            let mut free = 0;
            while o + 8 <= g.data.len() {
                let at = g.addr + o as u64;
                if word(o) == Some(u32::MAX) && o >= free {
                    // Reference count, length, characters and a final zero.
                    let n = word(o + 4).unwrap_or(0) as usize;
                    let wide = o >= 4 && g.data[o - 2..o] == [2, 0];
                    let len = if wide { n.saturating_mul(2) } else { n };
                    let text = g.data.get(o + 8..(o + 8).saturating_add(len));
                    let zero = g.data.get((o + 8).saturating_add(len)..).and_then(|z| z.get(..1 + wide as usize));
                    let control = |c: u16| c < 32 && !matches!(c, 9 | 10 | 13 | 27);
                    let fits = text.is_some_and(|t| {
                        if wide {
                            !t.chunks_exact(2).any(|c| control(u16::from_le_bytes([c[0], c[1]])))
                        } else {
                            !t.iter().any(|&c| control(c as u16))
                        }
                    });
                    if n > 0 && fits && zero.is_some_and(|z| z.iter().all(|&b| b == 0)) {
                        let header = if o >= 4 && matches!(g.data[o - 2..o], [1 | 2, 0]) { 4 } else { 0 };
                        found.push((at - header, at + 8 + len as u64 + 1 + wide as u64));
                        literals.push(at + 8);
                        free = o + 8 + len;
                    }
                } else if self.word(at) == Some(at + ptr) {
                    if let Some((_, _, end)) = self.type_info(at + ptr) {
                        found.push((at, end));
                    }
                }
                o += 4;
            }
        }
        self.data.extend(found);
        self.literals = literals;
    }
}

/// A name that C accepts, for `TList<System.string>`.
fn c_name(class: &str) -> String {
    let mut s: String = class.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' }).collect();
    if !is_c_ident(&s) {
        s.insert(0, '_');
    }
    s
}

/// The type of a field in C.
fn field_type(t: &Type) -> String {
    match t.simple.as_deref() {
        Some("float10") => "float80".into(),
        Some(s) if s.starts_with("struct ") => s.into(),
        Some(s) => crate::clift::c_type(&s.replace("xunknown", "uint")),
        None if t.size > 0 => format!("uint8_t[{}]", t.size),
        None => "uint8_t".into(),
    }
}

impl Signature {
    /// What the decompiler has to know to find every parameter in its place. It assigns places in
    /// the order of the declaration: registers first, then the stack upwards. `None` if that does
    /// not lead to the places the program records.
    fn declaration(&self, class: &str, constructor: bool) -> Option<(String, Vec<(String, String)>)> {
        let kind = match self.convention {
            0 => "",
            1 => "__cdecl ",
            3 => "__stdcall ",
            _ => return None,
        };
        let mut registers: BTreeMap<u64, (String, String)> = BTreeMap::new();
        let mut stack: BTreeMap<u64, (String, String, u64)> = BTreeMap::new();
        for p in &self.parameters {
            let (ty, size) = match &p.ty {
                _ if p.name == "Self" && p.ty.is_none() => ("void *".to_string(), 4),
                None => ("void *".into(), 4),
                Some(t) if p.flags & (BY_REFERENCE | RESULT | OPEN_ARRAY) != 0 => {
                    (t.simple.as_ref().map_or("void *".into(), |s| format!("{s} *")), 4)
                }
                Some(t) => (t.simple.clone()?, t.size),
            };
            let name = if p.flags & RESULT != 0 { "Result".to_string() } else { p.name.clone() };
            let fresh = if self.convention == 0 && p.place < 3 {
                size <= 4 && registers.insert(p.place, (ty, name.clone())).is_none()
            } else {
                p.place >= 8 && stack.insert(p.place, (ty, name.clone(), size.div_ceil(4) * 4)).is_none()
            };
            if !fresh {
                return None;
            }
            if p.flags & OPEN_ARRAY != 0 && self.convention == 0 {
                // The highest index follows the array.
                let (ty, name) = ("int4".to_string(), format!("High_{name}"));
                match p.place {
                    0 | 1 => drop(registers.entry(p.place + 1).or_insert((ty, name))),
                    2 => {}
                    n => drop(stack.entry(n - 4).or_insert((ty, name, 4))),
                }
            }
        }
        let mut list = Vec::new();
        if let Some(&last) = registers.keys().next_back() {
            for r in 0..=last {
                // Constructors and destructors are told whether to allocate or free the object.
                let hidden = if r == 1 && constructor { ("bool", "Allocate".to_string()) } else { ("uint4", format!("Hidden_{r}")) };
                list.push(registers.remove(&r).unwrap_or((hidden.0.into(), hidden.1)));
            }
        }
        let mut free = 3 - list.len();
        if constructor && list.len() == 1 {
            list.push(("bool".into(), "Allocate".into()));
            free -= 1;
        }
        let mut next = 8;
        for (at, (ty, name, size)) in stack {
            if at < next {
                return None;
            }
            while next < at {
                if self.convention == 0 && free > 0 {
                    return None;
                }
                list.push(("uint4".into(), format!("Hidden_{next}")));
                next += 4;
            }
            if self.convention == 0 && free > 0 && size <= 4 && !ty.starts_with("float") {
                return None;
            }
            list.push((ty, name));
            next += size;
        }
        if next != self.end.max(8) {
            return None;
        }
        let result = if self.parameters.iter().any(|p| p.flags & RESULT != 0) {
            "void".to_string()
        } else if constructor {
            format!("struct {} *", c_name(class))
        } else {
            self.result.as_ref().map_or(Some("void".into()), |t| t.simple.clone())?
        };
        Some((format!("{kind}{result}"), list))
    }

    fn declared(&self, name: String, class: &str, constructor: bool) -> Declared {
        let parameters = self
            .parameters
            .iter()
            .map(|p| {
                let ty = p.ty.as_ref().map_or("void *".to_string(), |t| t.name.clone());
                let ty = if p.flags & OPEN_ARRAY != 0 {
                    format!("{ty}[]")
                } else if p.ty.is_some() && p.flags & (1 | 32 | RESULT) != 0 {
                    format!("{ty}{}&", if ty.ends_with('*') { "" } else { " " })
                } else {
                    ty
                };
                Variable { name: if p.flags & RESULT != 0 { "Result".into() } else { p.name.clone() }, ty }
            })
            .collect();
        let returns = match &self.result {
            _ if constructor => format!("struct {} *", c_name(class)),
            Some(t) => t.name.clone(),
            None => "void".into(),
        };
        Declared { name, returns, parameters, locals: Vec::new(), inlined: Vec::new() }
    }
}

/// Reads the class tables of a Windows program and adds what they say to it.
pub fn read(p: &mut Program) {
    if !matches!(p.arch.as_str(), "x86" | "x86_64") {
        return;
    }
    let ptr = (p.bits / 8) as u64;
    let mut r = Reader { p, ptr, budget: BUDGET, data: Vec::new(), literals: Vec::new() };

    // Tables whose first word refers to the end of the header.
    let mut classes: Vec<(Class, u64)> = Vec::new();
    for g in &r.p.segments {
        let mut o = (g.addr.wrapping_neg() & (ptr - 1)) as usize;
        while let Some(b) = g.data.get(o..o + ptr as usize) {
            let at = g.addr + o as u64;
            let v = b.iter().rev().fold(0u64, |v, b| v << 8 | *b as u64);
            if let Some(h) = v.checked_sub(at).filter(|d| d % ptr == 0).map(|d| d / ptr).filter(|h| HEADERS.contains(h)) {
                classes.extend(r.class(v, h).map(|c| (c, h)));
            }
            o += ptr as usize;
        }
    }
    let slots: BTreeMap<u64, &str> = r.p.imports.iter().flat_map(|i| i.slots.iter().map(|s| (*s, i.name.as_str()))).collect();
    let by_address: BTreeMap<u64, usize> = classes.iter().enumerate().map(|(i, c)| (c.0.address, i)).collect();
    let mut keep = vec![true; classes.len()];
    for i in 0..classes.len() {
        let (v, h) = (classes[i].0.address, classes[i].1);
        let cell = r.word(v - h * ptr + 10 * ptr).unwrap_or(0);
        if cell == 0 {
            continue;
        }
        if let Some(n) = slots.get(&cell) {
            // Packages import their base classes, as `@Classes@TComponent@`.
            classes[i].0.parent = n.trim_end_matches('@').rsplit('@').next().map(String::from);
        } else if let Some(&b) = r.word(cell).and_then(|b| by_address.get(&b)).filter(|b| **b != i) {
            classes[i].0.base = Some(b);
            classes[i].0.parent = Some(classes[b].0.name.clone());
        } else {
            keep[i] = false;
        }
    }
    let root =
        classes.iter().zip(&keep).any(|(c, k)| *k && (c.0.name == "TObject" && c.0.parent.is_none() || c.0.parent.is_some() && c.0.base.is_none()));
    if !root || keep.iter().filter(|k| **k).count() < 2 {
        return;
    }

    // Parents first; a class with a broken or circular line of ancestors is dropped.
    let depth = |mut i: usize| {
        for n in 0..256 {
            if !keep[i] {
                return None;
            }
            match classes[i].0.base {
                Some(b) => i = b,
                None => return Some(n),
            }
        }
        None
    };
    let mut order: Vec<(usize, u64, usize)> = (0..classes.len()).filter_map(|i| Some((depth(i)?, classes[i].0.address, i))).collect();
    order.sort_unstable();
    let position: BTreeMap<usize, usize> = order.iter().enumerate().map(|(n, o)| (o.2, n)).collect();
    let mut sorted: Vec<(Class, u64)> = order.iter().map(|o| classes[o.2].clone()).collect();
    let mut c_names = BTreeSet::new();
    for (c, _) in &mut sorted {
        c.base = c.base.and_then(|b| position.get(&b).copied());
        c.c_name = c_name(&c.name);
        if !c_names.insert(c.c_name.clone()) {
            c.c_name = c_name(&format!("{}_{}", c.unit.as_deref().unwrap_or("class"), c.name));
            if !c_names.insert(c.c_name.clone()) {
                c.c_name = format!("{}_{:x}", c.c_name, c.address);
            }
        }
    }

    let starts: Vec<u64> = sorted.iter().map(|c| c.0.address - c.1 * ptr).collect::<BTreeSet<_>>().into_iter().collect();
    let mut functions = BTreeMap::new();
    for (c, h) in &mut sorted {
        class_tables(&mut r, c, *h, &starts, &mut functions);
    }
    r.scan_data();
    let (mut data, literals) = (std::mem::take(&mut r.data), std::mem::take(&mut r.literals));
    data.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (a, e) in data {
        match merged.last_mut() {
            Some(l) if a <= l.1 => l.1 = l.1.max(e),
            _ => merged.push((a, e)),
        }
    }
    p.data = merged;

    // Names, from the ancestors downwards: what a class inherits belongs to the ancestor.
    let mut names: BTreeMap<u64, String> = BTreeMap::new();
    for (c, _) in &sorted {
        for m in &c.methods {
            names.entry(m.address).or_insert_with(|| format!("{}.{}", c.name, m.name));
        }
    }
    for i in 0..sorted.len() {
        let line = |f: &dyn Fn(&Class) -> Option<String>| {
            let mut at = Some(i);
            while let Some(k) = at {
                if let Some(n) = f(&sorted[k].0) {
                    return Some(n);
                }
                at = sorted[k].0.base;
            }
            None
        };
        let c = &sorted[i].0;
        for (n, &a) in c.standard.iter().enumerate() {
            names.entry(a).or_insert_with(|| format!("{}.{}", c.name, STANDARD[n]));
        }
        for (n, &a) in c.virtuals.iter().enumerate() {
            if let Entry::Vacant(e) = names.entry(a) {
                if let Some(m) = line(&|k| k.slot_names.get(&(n as i64)).cloned()) {
                    e.insert(format!("{}.{m}", c.name));
                }
            }
        }
        for &(n, a) in &c.dynamics {
            if let Entry::Vacant(e) = names.entry(a) {
                let m = line(&|k| k.dynamic_names.get(&(n as i16 as i64)).cloned());
                // Below this are the numbers of messages.
                if let Some(m) = m.or((n < 0xc000).then(|| format!("message_{n:04x}"))) {
                    e.insert(format!("{}.{m}", c.name));
                }
            }
        }
    }
    let mut types = Vec::new();
    for (c, h) in &sorted {
        // The last word belongs to the run-time library, and descendants start in front of it.
        let size = if *h == HEADERS[0] && c.size > ptr { c.size - ptr } else { c.size };
        let mut fields = match c.base {
            Some(b) => vec![Field { name: "base".into(), ty: format!("struct {}", sorted[b].0.c_name), offset: 0 }],
            None => vec![Field { name: "vmt".into(), ty: "void *".into(), offset: 0 }],
        };
        fields.extend(c.fields.iter().cloned());
        types.push(TypeDef { name: c.c_name.clone(), kind: "struct", size, fields, values: Vec::new() });
    }
    for (c, _) in &sorted {
        for &a in c.standard.iter().chain(&c.virtuals).chain(c.dynamics.iter().map(|d| &d.1)) {
            p.seed(a, names.get(&a).cloned(), None, "rtti");
        }
        for m in &c.methods {
            p.seed(m.address, names.get(&m.address).cloned(), None, "rtti");
        }
        p.objects.entry(c.address).or_insert((format!("{}_class", c.c_name), 0));
    }
    for (a, f) in functions.iter_mut() {
        if let Some(n) = names.get(a) {
            f.declared.name.clone_from(n);
        }
    }
    let cpp = p.exports.iter().any(|e| e.name.trim_start_matches('_') == "CPPdebugHook");
    if p.arch == "x86" && !cpp {
        if p.language.as_deref() == Some("x86:LE:32:default") {
            p.compiler = COMPILER.into();
        }
        finally_blocks(p);
        exception_frames(p);
        cleared_frames(p);
        let found = call_targets(p);
        for a in found {
            p.seed(a, None, None, "call_scan");
        }
    }
    if cpp {
        p.notes.push("C++Builder program: functions are read with the calling convention of C++, except where the class tables say otherwise".into());
        functions.values_mut().for_each(DebugFn::keep_named_convention);
    }
    p.delphi = Some(Delphi { classes: sorted.into_iter().map(|c| c.0).collect(), functions, types, literals });
}

/// Methods and fields of one class. What cannot be read is left out.
fn class_tables(r: &mut Reader, c: &mut Class, header: u64, starts: &[u64], functions: &mut BTreeMap<u64, DebugFn>) {
    let ptr = r.ptr;
    let v = c.address;
    let first = v - header * ptr;
    let next = starts.get(starts.partition_point(|s| *s <= first)).copied().unwrap_or(u64::MAX);
    let cell = |r: &Reader, i: u64| r.word(first + i * ptr).unwrap_or(0);
    let tables: Vec<u64> = (1..=8).map(|i| cell(r, i)).filter(|&a| a >= v).collect();
    // The table ends where the first of the others starts.
    let end = tables.iter().copied().min().unwrap_or(v).min(next);
    let mut at = v;
    while at + ptr <= end && r.spend().is_some() {
        let Some(a) = r.word(at).filter(|&a| r.p.is_code(a)) else { break };
        c.virtuals.push(a);
        at += ptr;
    }
    for i in 1..=header - 11 {
        match r.word(v - i * ptr) {
            // The oldest generation has no more than the first four and another one.
            Some(a) if r.p.is_code(a) && (header > 16 || i <= 4) => c.standard.push(a),
            _ => break,
        }
    }
    let mut last = at;

    // Published fields: name and class.
    let table = cell(r, 5);
    let mut fields: BTreeMap<u64, Field> = BTreeMap::new();
    if let (true, Some(n)) = (table != 0, r.num(table, 2)) {
        let classes = r.word(table + 2).unwrap_or(0);
        let mut at = table + 2 + ptr;
        for _ in 0..n {
            let (Some(()), Some(offset), Some(index), Some(name)) = (r.spend(), r.num(at, 4), r.num(at + 4, 2), r.name(at + 6)) else { break };
            at += 7 + name.len() as u64;
            // An index into a list of cells that hold the address of a VMT.
            let vmt = r.word(classes + 2 + index * ptr).and_then(|cell| r.word(cell));
            let ty = vmt.and_then(|v| r.word(v.checked_sub(header * ptr)? + 8 * ptr)).and_then(|a| r.name(a));
            let ty = ty.map_or("void *".to_string(), |t| format!("struct {} *", c_name(&t)));
            fields.insert(offset, Field { name, ty, offset });
        }
        last = last.max(at);
        if header == HEADERS[0] {
            // All fields, with their types.
            let n = r.num(at, 2).unwrap_or(0);
            at += 2;
            for _ in 0..n {
                let (Some(()), Some(cell), Some(offset), Some(name)) = (r.spend(), r.word(at + 1), r.num(at + 1 + ptr, 4), r.name(at + 5 + ptr))
                else {
                    break;
                };
                at += 6 + ptr + name.len() as u64;
                let Some(more) = r.num(at, 2).filter(|&n| n >= 2) else { break };
                at += more;
                last = last.max(at);
                if offset < c.size {
                    let ty = r.ty(cell).map_or("uint8_t".to_string(), |t| field_type(&t));
                    fields.insert(offset, Field { name, ty, offset });
                }
            }
        }
    }
    c.fields = fields.into_values().filter(|f| f.offset >= ptr).collect();

    let mut methods: BTreeSet<(String, u64)> = BTreeSet::new();
    let table = cell(r, 6);
    let mut found: Vec<(Method, Option<(u64, i64)>)> = Vec::new();
    if let (true, Some(n)) = (table != 0, r.num(table, 2)) {
        let mut at = table + 2;
        let mut whole = true;
        for _ in 0..n {
            let Some(m) = r.method(at) else {
                whole = false;
                break;
            };
            at = m.end;
            found.push((m, None));
        }
        last = last.max(at);
        if header == HEADERS[0] && whole {
            // All methods: address of the entry, flags and number of the slot.
            let n = r.num(at, 2).unwrap_or(0);
            at += 2;
            for _ in 0..n {
                let (Some(entry), Some(flags), Some(slot)) = (r.word(at), r.num(at + ptr, 2), r.num(at + ptr + 2, 2)) else { break };
                let Some(m) = r.method(entry) else { break };
                at += ptr + 4;
                last = last.max(at);
                if entry > v && entry < next {
                    last = last.max(m.end);
                }
                found.push((m, Some((flags, slot as i16 as i64))));
            }
        }
    }
    for (m, more) in found {
        let flags = more.map_or(0, |m| m.0);
        if let Some((flags, slot)) = more {
            match flags >> 3 & 3 {
                1 if slot >= 0 => drop(c.slot_names.insert(slot, m.name.clone())),
                2 => drop(c.dynamic_names.insert(slot, m.name.clone())),
                _ => {}
            }
        }
        if let Some(s) = &m.signature {
            // Class methods get the class where others get the object.
            let constructor = flags & 4 != 0 || m.name == "Destroy";
            let declared = s.declared(m.name.clone(), &c.name, flags & 4 != 0);
            let native = if ptr == 4 { s.declaration(&c.name, constructor) } else { None };
            let native = native.map(|(ret, list)| {
                let ret = if constructor && flags & 4 == 0 { "void".to_string() } else { ret };
                (ret, list)
            });
            functions.entry(m.address).or_insert_with(|| DebugFn::with_places(declared, c.unit.clone(), native));
        }
        if methods.insert((m.name.clone(), m.address)) {
            c.methods.push(NamedMethod { name: m.name, address: m.address });
        }
    }

    // Message handlers and dynamic methods: all numbers, then all addresses.
    let table = cell(r, 7);
    if let (true, Some(n)) = (table != 0, r.num(table, 2)) {
        for i in 0..n {
            let (Some(()), Some(number), Some(a)) = (r.spend(), r.num(table + 2 + 2 * i, 2), r.word(table + 2 + 2 * n + ptr * i)) else { break };
            if !r.p.is_code(a) {
                break;
            }
            c.dynamics.push((number as u16, a));
        }
        last = last.max(table + 2 + (2 + ptr) * c.dynamics.len() as u64);
    }
    let name = cell(r, 8);
    if name >= v && name < next {
        last = last.max(name + 1 + c.name.len() as u64);
    }
    r.data.push((first, last.min(next)));
    let info = cell(r, 4);
    if info != 0 {
        let unit = c.unit.as_ref().map_or(0, |u| u.len() as u64 + 3 + 2 * ptr);
        r.data.push((info, info + 2 + c.name.len() as u64 + unit));
    }
}

/// Functions with many local variables that need to be cleared make room for them in a loop:
/// `mov ecx, n; again: push 0; push 0; dec ecx; jne again`. The depth of the stack is lost there, and
/// with it every argument on the stack further on. The loaded code gets a `sub esp` of the same size.
fn cleared_frames(p: &mut Program) {
    const LOOP: &[u8] = &[0x6a, 0, 0x6a, 0, 0x49, 0x75, 0xf9];
    for g in p.segments.iter_mut().filter(|g| g.exec) {
        for o in 0..g.data.len().saturating_sub(11) {
            if g.data[o] == 0xb9 && &g.data[o + 5..o + 12] == LOOP {
                let n = u32::from_le_bytes(g.data[o + 1..o + 5].try_into().unwrap());
                let Some(size) = n.checked_mul(8).filter(|s| *s > 0 && *s < 1 << 24) else { continue };
                g.data[o..o + 2].copy_from_slice(&[0x81, 0xec]);
                g.data[o + 2..o + 6].copy_from_slice(&size.to_le_bytes());
                // xor ecx, ecx: the loop ends with zero, which often is pushed as well.
                g.data[o + 6..o + 12].copy_from_slice(&[0x33, 0xc9, 0x90, 0x90, 0x90, 0x90]);
            }
        }
    }
}

/// Every block that handles exceptions links a record on the stack into a list the system keeps:
/// `push ebp; push handler; push fs:[eax]; mov fs:[eax], esp`, and unlinks it at the end:
/// `pop edx; pop ecx; pop ecx; mov fs:[eax], edx`. The address of the stack that gets out this way
/// makes every variable look shared, and the record looks like arguments of every call in the
/// block. The loaded code only makes room for it.
fn exception_frames(p: &mut Program) {
    for g in p.segments.iter_mut().filter(|g| g.exec) {
        for o in 0..g.data.len().saturating_sub(11) {
            let b = &mut g.data[o..];
            let size = if b[0] == 0x55 && b[1] == 0x68 && b[6] == 0x64 && b[7] == 0xff && b[8] & 0xf8 == 0x30 && b[9..11] == [0x64, 0x89] {
                b[..3].copy_from_slice(&[0x83, 0xec, 12]);
                12
            } else if b[..6] == [0x5a, 0x59, 0x59, 0x64, 0x89, 0x10] {
                b[..3].copy_from_slice(&[0x83, 0xc4, 12]);
                6
            } else {
                continue;
            };
            b[3..size].fill(0x90);
            // In front of both is the `xor` that clears the register for `fs:[eax]`.
            if let Some([x @ 0x33, r]) = o.checked_sub(2).and_then(|o| g.data.get_mut(o..o + 2)) {
                if *r & 0xc0 == 0xc0 && *r >> 3 & 7 == *r & 7 {
                    (*x, *r) = (0x90, 0x90);
                }
            }
        }
    }
}

/// `try ... finally` pushes the address behind the block and returns to it:
/// `push after; block: ...; ret; jmp handler; jmp block; after:`. Read as it stands, the function
/// ends at the `ret`. The loaded code gets a jump there instead, and no push.
fn finally_blocks(p: &mut Program) {
    for g in p.segments.iter_mut().filter(|g| g.exec) {
        let mut found = Vec::new();
        for o in 0..g.data.len().saturating_sub(8) {
            if g.data[o] != 0xc3 || g.data[o + 1] != 0xe9 {
                continue;
            }
            let (after, block) = match g.data[o + 6] {
                0xeb => (o + 8, (o + 8) as i64 + g.data[o + 7] as i8 as i64),
                0xe9 if o + 11 <= g.data.len() => (o + 11, (o + 11) as i64 + i32::from_le_bytes(g.data[o + 7..o + 11].try_into().unwrap()) as i64),
                _ => continue,
            };
            let Some(push) = usize::try_from(block - 5).ok().filter(|b| *b < o) else { continue };
            let target = (g.addr + after as u64) as u32;
            if g.data[push] == 0x68 && g.data[push + 1..push + 5] == target.to_le_bytes() {
                found.push((push, o, after));
            }
        }
        for (push, ret, after) in found {
            g.data[push..push + 5].fill(0x90);
            g.data[ret] = 0xeb;
            g.data[ret + 1] = (after - ret - 2) as u8;
        }
    }
}

/// Targets of direct calls anywhere in the code, where a function can start.
fn call_targets(p: &Program) -> BTreeSet<u64> {
    let mut found = BTreeSet::new();
    for g in p.segments.iter().filter(|g| g.exec) {
        for o in 0..g.data.len().saturating_sub(4) {
            if g.data[o] != 0xe8 {
                continue;
            }
            let at = g.addr + o as u64;
            let to = (at + 5).wrapping_add(i32::from_le_bytes(g.data[o + 1..o + 5].try_into().unwrap()) as i64 as u64);
            if starts_function(p, to) && p.is_code(at) {
                found.insert(to);
            }
        }
    }
    found
}

/// The string constant whose characters start at `a`, with its length from the header.
pub fn literal(p: &Program, a: u64) -> Option<String> {
    p.delphi.as_ref()?.literals.binary_search(&a).ok()?;
    let n = p.read(a - 4, 4)? as usize;
    if a >= 12 && p.read(a - 10, 2) == Some(2) {
        let b = p.bytes(a, n.checked_mul(2)?)?;
        Some(
            char::decode_utf16(b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])))
                .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
                .collect(),
        )
    } else {
        Some(crate::ui::dfm::decode(p.bytes(a, n)?))
    }
}

/// Where the tables of `case` statements lead: `jmp [eax * 4 + table]`, with the table behind it.
/// `cells` has the relocated addresses in the program and what they contain.
pub fn case_branches(p: &Program, cells: &BTreeMap<u64, u64>) -> BTreeSet<u64> {
    let mut found = BTreeSet::new();
    for (&at, &table) in cells {
        let jump = at.checked_sub(3).and_then(|a| p.bytes(a, 3)).is_some_and(|b| b[0] == 0xff && b[1] == 0x24 && b[2] & 0xc7 == 0x85);
        if jump {
            found.extend((0u64..).map_while(|i| cells.get(&(table.checked_add(4 * i)?))));
        }
    }
    found
}

/// Whether the code at `a`, which only a pointer leads to, begins as functions with a stack frame or
/// saved registers do. Constants, handlers of exceptions and the branches of `case` statements are
/// also behind returns and jumps, and there are far more of them than of such functions.
pub fn begins_function(p: &Program, a: u64) -> bool {
    let Some(b) = p.bytes(a, 8).filter(|_| starts_function(p, a)) else { return false };
    let pushes = b.iter().take_while(|b| (0x50..=0x57).contains(*b)).count();
    match b[pushes..] {
        // mov ebp, esp
        [0x8b, 0xec, ..] if pushes == 1 && b[0] == 0x55 => true,
        // add esp, n; sub esp, n
        [0x83 | 0x81, 0xc4 | 0xec, ..] => true,
        // Moves, `xor` between registers, tests and calls after saved registers. Text such as
        // `PSP` does not go on like this.
        [0x8b | 0x89 | 0xa1 | 0xe8 | 0x83 | 0x81 | 0x80 | 0x84 | 0x85 | 0xb8..=0xbf, ..] => pushes > 0,
        [0x33, 0xc0..=0xff, ..] => pushes > 0,
        _ => false,
    }
}

/// Functions are aligned, and come after the end of another one, padding or data.
pub fn starts_function(p: &Program, a: u64) -> bool {
    if a & 3 != 0 || !p.is_code(a) {
        return false;
    }
    if a.checked_sub(1).is_some_and(|b| !p.is_code(b)) {
        return true;
    }
    let Some(b) = a.checked_sub(5).and_then(|s| p.bytes(s, 5)) else { return true };
    match b[4] {
        // Return and padding, among them `mov eax, eax` and `lea eax, [eax]`.
        0xc3 | 0x90 | 0xcc | 0x00 => true,
        0xc0 if b[3] == 0x8b => true,
        // Jumps.
        _ => b[0] == 0xe9 || b[3] == 0xeb,
    }
}
