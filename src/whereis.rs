//! Tells what is at an address, as debuggers, crash reports and stack traces print them.
//!
//! Loaders put most programs somewhere else than the file says. What such reports have in common
//! is the distance from a name that the file knows as well: its own, or that of a function.

use crate::debug;
use crate::emit::c::simple;
use crate::image::LoadOptions;
use crate::ir::{self, walk_ref, Expr, Function, Model};
use anyhow::{bail, Result};
use object::{Object, ObjectSegment};
use serde::Serialize;
use std::collections::BTreeSet;
use std::fmt::Write;

/// One way to read where a line points.
#[derive(Debug, Clone, PartialEq)]
enum Spot {
    /// In the running program or in the file.
    Address(u64),
    /// Distance from the start of the file in memory.
    Offset(u64),
    /// Distance from something with a name: a function, or a file.
    Named(String, Option<u64>),
}

/// An address someone asks about, or one line of a stack trace.
#[derive(Debug, Clone, PartialEq)]
pub struct Frame {
    text: String,
    /// The file the line names, if it certainly is one.
    module: Option<String>,
    /// In the order in which they are to be tried.
    spots: Vec<Spot>,
    /// The address is where a call returns to, which can be the start of the next line or function.
    returns: bool,
    /// The line has the form of a stack frame, so that it is worth a remark when it leads nowhere.
    certain: bool,
}

const BREAKS: &[char] = &[' ', '\t', '(', ')', '[', ']', '<', '>', ',', '"', '\''];

fn words(s: &str) -> impl DoubleEndedIterator<Item = &str> {
    s.split(BREAKS).filter(|w| !w.is_empty())
}

/// An address with `0x`, or without it when it has as many digits as debuggers print:
/// `00007ff6'1c3a1234` (with a backquote) or `0000000140001234`.
fn address(word: &str) -> Option<u64> {
    let word = word.trim_end_matches([':', '.', ';']);
    let digits = match word.strip_prefix("0x").or_else(|| word.strip_prefix("0X")) {
        Some(d) => d.to_string(),
        None => match word.split_once('`') {
            Some((high, low)) if high.len() == 8 && low.len() == 8 => format!("{high}{low}"),
            None if matches!(word.len(), 8 | 16) => word.to_string(),
            _ => return None,
        },
    };
    let ok = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_hexdigit());
    if ok {
        u64::from_str_radix(&digits, 16).ok()
    } else {
        None
    }
}

/// The number behind a plus sign: hexadecimal with `0x`, otherwise decimal.
fn distance(s: &str) -> Option<u64> {
    let word = s.split(|c: char| !c.is_ascii_alphanumeric()).next()?;
    match word.strip_prefix("0x").or_else(|| word.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => word.parse().ok(),
    }
}

/// `module!function` and lldb's ``module`function``.
fn qualified(s: &str) -> Option<(String, String)> {
    // Microsoft's names can have backquotes too: app!`anonymous namespace'::work
    let at = s.find('!').or_else(|| s.rfind('`'))?;
    let (module, name) = (words(&s[..at]).next_back()?, s[at + 1..].trim());
    // Debuggers also write the two halves of an address with a backquote in between.
    let sound = s[..at].ends_with(module) && address(module).is_none() && !name.is_empty() && !name.starts_with('=');
    sound.then(|| (module.to_string(), name.to_string()))
}

/// What stands around the first plus sign that a distance follows.
fn distance_from_name(line: &str) -> Option<(Option<String>, Spot)> {
    for (i, _) in line.match_indices('+') {
        let (left, right) = (&line[..i], &line[i + 1..]);
        let gap = (left.ends_with(' '), right.starts_with(' '));
        // `main.go:12 +0x1d` counts from something else.
        if gap.0 != gap.1 && !left.trim().is_empty() {
            continue;
        }
        let Some(far) = distance(right.trim_start()) else { continue };
        let left = left.trim_end();
        if let Some((module, name)) = qualified(left) {
            return Some((Some(module), Spot::Named(name, Some(far))));
        }
        let start = left.rfind(BREAKS).map_or(0, |p| p + 1);
        let (before, name) = (&left[..start], &left[start..]);
        let outer = before.strip_suffix('(').unwrap_or(before);
        let opened = outer.len() < before.len();
        // glibc: `./program(function+0x1a)`, without a function `./program(+0x113a)`.
        let glued = opened && !outer.is_empty() && !outer.ends_with(char::is_whitespace);
        let last = words(outer).next_back();
        if name.is_empty() {
            if left.is_empty() || opened {
                return Some((last.filter(|_| glued).map(String::from), Spot::Offset(far)));
            }
            continue;
        }
        if before.ends_with(['[', ',']) {
            continue; // the kernel's `program[55d0c0001000+1000]` is a start and a size
        }
        let mut front = words(outer).rev();
        if address(name).is_some() {
            // macOS: `3  program  0x104a3bf54 0x104a38000 + 16212`
            if front.next().and_then(address).is_some() {
                return Some((front.next().map(String::from), Spot::Offset(far)));
            }
            continue;
        }
        let module = if glued {
            last
        } else if opened {
            last.filter(|w| w.contains(['/', '\\'])) // Android: `pc 0001234  /system/lib64/libx.so (function+52)`
        } else if before.ends_with([' ', '\t']) && front.next().and_then(address).is_some() {
            // macOS: `3  program  0x104a3bf54 main + 40`. In WinDbg's `0a 00007ffb'0a2b7614 program+0x12`
            // the same place has the number of the frame.
            let number = |w: &str| w.bytes().all(|b| b.is_ascii_digit()) || w.len() <= 2 && w.bytes().all(|b| b.is_ascii_hexdigit());
            front.next().filter(|w| address(w).is_none() && !w.starts_with('=') && !number(w))
        } else {
            None
        };
        return Some((module.map(String::from), Spot::Named(name.to_string(), Some(far))));
    }
    None
}

/// gdb and the sanitizers: `#1  0x0000555555555171 in main (argc=1) at a.c:5`, `#0  main () at a.c:5`.
fn numbered(line: &str) -> Option<(Option<u64>, Option<String>)> {
    let rest = line.trim_start().strip_prefix('#')?;
    let rest = rest.trim_start_matches(|c: char| c.is_ascii_digit());
    let rest = rest.strip_prefix(char::is_whitespace)?.trim_start();
    let first = rest.split_whitespace().next()?;
    let at = address(first);
    let name = match at {
        Some(_) => rest[first.len()..].trim_start().strip_prefix("in ")?,
        None => rest.contains(" (").then_some(rest)?,
    };
    let name = name.split(" (").next()?.trim();
    let name = if line.contains(" (") { name } else { name.split_whitespace().next()? };
    Some((at, Some(name.to_string()).filter(|n| !n.is_empty() && n != "??")))
}

/// lldb: ``* frame #0: 0x0000000100003f54 app`main(argc=1) at a.c:5:3``.
fn lldb(line: &str) -> Option<(u64, String, String)> {
    let rest = line.trim_start_matches(['*', ' ']).strip_prefix("frame #")?;
    let (at, rest) = rest.split_once(": ")?.1.split_once(' ')?;
    let (module, name) = rest.split_once('`')?;
    let name = name.split(" at ").next()?.trim();
    Some((address(at)?, module.trim().to_string(), name.to_string())).filter(|_| !name.is_empty())
}

fn read_line(line: &str) -> Option<Frame> {
    let text = line.trim();
    let mut frame = Frame { text: text.to_string(), module: None, spots: Vec::new(), returns: false, certain: true };
    if let Some((module, spot)) = distance_from_name(text) {
        frame.module = module;
        frame.spots.push(spot);
        // lldb makes up names for functions that have none; then only the address helps.
        frame.spots.extend(lldb(text).map(|l| Spot::Address(l.0)));
        return Some(frame);
    }
    if let Some((at, module, name)) = lldb(text) {
        frame.module = Some(module);
        frame.spots = vec![Spot::Address(at), Spot::Named(name, None)];
        return Some(frame);
    }
    if let Some((at, name)) = numbered(text) {
        frame.module = text.rfind(") from ").map(|i| text[i + 7..].trim().to_string());
        frame.spots.extend(at.map(Spot::Address));
        frame.spots.extend(name.map(|n| Spot::Named(n, None)));
        return Some(frame).filter(|f| !f.spots.is_empty());
    }
    let head = text.split('(').next().unwrap_or("");
    if let Some((module, name)) = qualified(head) {
        // Visual Studio: `program.exe!main(int argc) Line 12`
        frame.module = Some(module);
        frame.spots.push(Spot::Named(name, None));
        return Some(frame);
    }
    // An address at the start, or behind the number of the frame.
    let mut first = words(text).take(2);
    let one = first.next()?;
    let two = first.next();
    let index = one.trim_start_matches('#').trim_end_matches(':').parse::<u32>().is_ok() && address(one).is_none();
    let at = address(one).or(two.and_then(address))?;
    frame.certain = index || address(one).is_some();
    frame.spots.push(Spot::Address(at));
    Some(frame)
}

/// One address of the command line: `0x140026cf3`, `program.exe+0x26cf3`, `+0x26cf3` or `main+0x1a`.
pub fn read_place(text: &str) -> Result<Frame> {
    if let Some(f) = read_line(text) {
        return Ok(f);
    }
    let name = text.trim();
    if name.is_empty() || name.starts_with(|c: char| c.is_ascii_digit()) {
        bail!("'{text}' is not an address; write it like 0x140026cf3, program.exe+0x26cf3 or +0x26cf3");
    }
    Ok(Frame { text: name.into(), module: None, spots: vec![Spot::Named(name.into(), None)], returns: false, certain: true })
}

/// The frames in the text of a stack trace. Lines without an address are left out.
pub fn read_trace(text: &str) -> Vec<Frame> {
    let mut out: Vec<Frame> = Vec::new();
    // Code runs at the address of the innermost frame; all others wait for a call to return.
    let mut innermost = true;
    for line in text.lines() {
        if line.contains("<signal handler called>") {
            innermost = true;
            continue;
        }
        let Some(mut f) = read_line(line) else { continue };
        let number =
            words(line).find(|w| !matches!(*w, "*" | "frame")).map(|w| w.trim_start_matches('#').trim_end_matches(':')).filter(|w| w.len() <= 3);
        innermost |= number.and_then(|n| n.parse::<u32>().ok()) == Some(0);
        f.returns = !innermost;
        innermost &= !f.certain;
        out.push(f);
    }
    out
}

/// What is known about one address.
#[derive(Serialize, Debug, Default)]
pub struct Place {
    /// The question, or the line of the stack trace.
    pub input: String,
    /// Address in the file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// The address is where a call returns to; everything else here is about that call.
    pub after_call: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function: Option<Container>,
    /// Source file and line, from debug information.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// The statement of the pseudocode that the instruction belongs to, or the nearest one before it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub statement: Option<Statement>,
    /// Why something is missing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Serialize, Debug, Default)]
pub struct Container {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub demangled: Option<String>,
    pub address: String,
    pub offset: u64,
    /// The functions that call this one.
    pub callers: Vec<String>,
    /// Functions that use its address, for example to pass it on as a callback.
    pub address_used_by: Vec<String>,
    /// Classes that have it as a virtual method.
    pub method_of: Vec<String>,
    pub entry_point: bool,
    pub exported: bool,
}

#[derive(Serialize, Debug)]
pub struct Statement {
    pub address: String,
    pub text: String,
}

/// The analysed file, as far as its model does not say it.
pub struct File<'a> {
    pub data: &'a [u8],
    /// How it is called on this computer.
    pub path: &'a str,
    pub options: LoadOptions<'a>,
    pub pdb: Option<&'a str>,
    pub dsym: Option<&'a str>,
    /// Where it started in the memory of the process that the addresses are from.
    pub loaded_at: Option<u64>,
}

/// Where the file says that it starts in memory.
fn image_base(f: &File, m: &Model) -> u64 {
    if m.kind == "raw_code" {
        return f.options.base;
    }
    let Some(o) = crate::image::object_bytes(f.data, &f.options).and_then(|d| object::File::parse(d).ok()) else { return 0 };
    match o.format() {
        object::BinaryFormat::Pe => o.relative_address_base(),
        object::BinaryFormat::Elf | object::BinaryFormat::MachO => {
            let starts = o.segments().filter(|s| s.size() > 0 && !matches!(s.name(), Ok(Some("__PAGEZERO")))).map(|s| s.address());
            starts.min().unwrap_or(0) & !0xfff
        }
        _ => 0,
    }
}

/// `C:\bin\My-App.exe` and `My_App` are the same module: debuggers leave out or replace characters.
pub(crate) fn module_name(path: &str) -> String {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path).to_ascii_lowercase();
    let stem = [".exe", ".dll", ".sys", ".so", ".dylib"].iter().find_map(|e| name.strip_suffix(e)).unwrap_or(&name);
    stem.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect()
}

/// The name of a function without its parameters and leading underscores, if that leaves anything.
fn plain(name: &str) -> Option<String> {
    // These parentheses belong to the name.
    let whole = name.replace("(anonymous namespace)", "`anonymous namespace'").replace("operator()", "operator`'");
    let short = whole.split('(').next()?.trim().trim_start_matches('_');
    (!short.is_empty()).then(|| short.to_string())
}

pub(crate) enum Found {
    /// The address, and whether it is exact or only that of a function.
    At(u64, bool),
    Elsewhere(String),
    Nowhere(String),
}

pub(crate) struct Finder<'a> {
    m: &'a Model,
    pub(crate) module: String,
    base: u64,
    loaded_at: Option<u64>,
}

impl<'a> Finder<'a> {
    pub(crate) fn new(m: &'a Model, file: &File) -> Finder<'a> {
        Finder { m, module: module_name(file.path), base: image_base(file, m), loaded_at: file.loaded_at }
    }

    /// The address in the file of something in the running program, if it is in this file.
    pub(crate) fn unmoved(&self, a: u64) -> Option<u64> {
        let there = self.loaded_at.map_or(a, |l| a.wrapping_sub(l).wrapping_add(self.base));
        self.mapped(there).then_some(there)
    }

    fn section(&self, a: u64) -> Option<&ir::Section> {
        self.m.sections.iter().find(|s| s.address != 0 && s.kind != "debug" && a >= s.address && a - s.address < s.size)
    }

    pub(crate) fn mapped(&self, a: u64) -> bool {
        self.section(a).is_some() || self.function(a).is_some()
    }

    fn offset(&self, far: u64) -> u64 {
        // For an ELF file with a fixed address, glibc and the sanitizers print the address itself.
        if self.m.format == "ELF" && self.mapped(far) {
            far
        } else {
            self.base.wrapping_add(far)
        }
    }

    pub(crate) fn named(&self, name: &str) -> Result<u64, String> {
        let wanted = plain(name);
        let own = |f: &Function| f.name == name || f.demangled.as_deref() == Some(name) || f.declared.as_ref().is_some_and(|d| d.name == name);
        let loose = |f: &Function| wanted.is_some() && (plain(&f.name) == wanted || f.demangled.as_deref().is_some_and(|d| plain(d) == wanted));
        for test in [&own as &dyn Fn(&Function) -> bool, &loose] {
            let mut fits = self.m.functions.iter().filter(|f| test(f));
            match (fits.next(), fits.next()) {
                (Some(f), None) => return Ok(f.address),
                (Some(_), Some(_)) => return Err(format!("several functions are called '{name}'")),
                _ => {}
            }
        }
        let export = self.m.exports.iter().find(|e| e.name == name && e.kind == "function");
        export.map(|e| e.address).ok_or_else(|| format!("no function called '{name}' is known here; its name may only be in the debug information"))
    }

    pub(crate) fn find(&self, f: &Frame) -> Found {
        if let Some(module) = f.module.as_deref().filter(|m| module_name(m) != self.module) {
            return Found::Elsewhere(module.to_string());
        }
        let mut why = String::new();
        for spot in &f.spots {
            match spot {
                Spot::Address(a) => {
                    let there = self.loaded_at.map_or(*a, |l| a.wrapping_sub(l).wrapping_add(self.base));
                    if self.mapped(there) {
                        return Found::At(there, true);
                    }
                    why = match self.loaded_at {
                        None => format!("{a:#x} is outside of this file; if the program was loaded somewhere else, say where with --loaded-at"),
                        Some(l) => format!("{a:#x} is outside of this file when it is loaded at {l:#x}"),
                    };
                }
                Spot::Offset(far) => {
                    let a = self.offset(*far);
                    if self.mapped(a) {
                        return Found::At(a, true);
                    }
                    why = format!("the file ends before {far:#x}");
                }
                Spot::Named(name, far) => {
                    if f.module.is_none() {
                        if let (true, Some(far)) = (module_name(name) == self.module, far) {
                            let a = self.offset(*far);
                            return if self.mapped(a) { Found::At(a, true) } else { Found::Nowhere(format!("the file ends before {far:#x}")) };
                        }
                    }
                    match self.named(name) {
                        Ok(a) => return Found::At(a.wrapping_add(far.unwrap_or(0)), far.is_some()),
                        Err(_)
                            if f.module.is_none()
                                && (name.contains(['/', '\\'])
                                    || [".exe", ".dll", ".so", ".dylib", ".sys"].iter().any(|e| name.to_ascii_lowercase().contains(e))) =>
                        {
                            return Found::Elsewhere(name.clone());
                        }
                        Err(e) if why.is_empty() => why = e,
                        Err(_) => {}
                    }
                }
            }
        }
        Found::Nowhere(why)
    }

    fn map(&self, function: u64) -> Option<&'a ir::CodeMap> {
        self.m.code_map.binary_search_by_key(&function, |c| c.function).ok().map(|i| &self.m.code_map[i])
    }

    /// The function with this instruction. Functions can share code; then it is the closest one
    /// that starts before it.
    pub(crate) fn function(&self, a: u64) -> Option<&'a Function> {
        let closest = |inside: &dyn Fn(&Function) -> bool| {
            self.m.functions.iter().filter(|f| inside(f)).max_by_key(|f| (f.address <= a, if f.address <= a { f.address } else { !f.address }))
        };
        closest(&|f| self.map(f.address).is_some_and(|c| c.ranges.iter().any(|r| a >= r.0 && a < r.1)))
            .or_else(|| closest(&|f| a >= f.address && a - f.address < f.size))
    }

    fn statement(&self, f: &Function, a: u64) -> Option<Statement> {
        let (at, n) = self.position(f, a)?;
        Some(Statement { address: format!("{at:#x}"), text: simple(ir::statement(&f.body, n)?) })
    }

    /// The nearest instruction at or before `a` that belongs to a statement, and which one that is.
    pub(crate) fn position(&self, f: &Function, a: u64) -> Option<(u64, u32)> {
        let map = self.map(f.address)?;
        let (from, to) = map.ranges.iter().copied().find(|r| a >= r.0 && a < r.1)?;
        let inside = |s: &&(u64, u32)| s.0 >= from && s.0 < to;
        let before = map.statements.iter().filter(inside).take_while(|s| s.0 <= a).last().map(|s| s.0);
        let at = before.or_else(|| map.statements.iter().find(inside).map(|s| s.0))?;
        map.statements.iter().find(|s| s.0 == at).copied()
    }

    fn container(&self, f: &Function, a: u64) -> Container {
        let names = |test: &dyn Fn(&Function) -> bool| self.m.functions.iter().filter(|g| test(g)).map(|g| g.name.clone()).collect::<Vec<_>>();
        Container {
            name: f.name.clone(),
            demangled: f.demangled.clone(),
            address: format!("{:#x}", f.address),
            offset: a.wrapping_sub(f.address),
            callers: names(&|g| g.calls.contains(&f.name)),
            address_used_by: names(&|g| {
                let mut used = false;
                walk_ref(&g.body, &mut |e| used |= matches!(e, Expr::Function(n) if *n == f.name), &mut |_| {});
                used
            }),
            method_of: self.m.vtables.iter().filter(|v| v.methods.contains(&f.name)).map(|v| v.class.clone()).collect(),
            entry_point: f.entry_point,
            exported: f.exported,
        }
    }
}

/// Answers for all frames, in their order.
pub fn find(m: &Model, file: &File, frames: &[Frame]) -> Result<Vec<Place>> {
    if m.functions.is_empty() {
        bail!("no functions were found in this file, so there is nothing to look an address up in");
    }
    let finder = Finder::new(m, file);
    let mut places = Vec::new();
    let mut looked_up: Vec<Option<u64>> = Vec::new();
    let mut elsewhere: BTreeSet<String> = BTreeSet::new();
    let mut any = false;
    for f in frames {
        let mut place = Place { input: f.text.clone(), ..Default::default() };
        let mut look = None;
        match finder.find(f) {
            Found::At(a, exact) => {
                any = true;
                // The low bit of a return address on ARM selects the instruction set.
                let a = if m.architecture == "arm" { a & !1 } else { a };
                place.after_call = f.returns && exact;
                let at = if place.after_call { a.wrapping_sub(1) } else { a };
                place.address = Some(format!("{a:#x}"));
                place.section = finder.section(at).map(|s| s.name.clone());
                match finder.function(at) {
                    Some(g) => {
                        place.function = Some(finder.container(g, a));
                        if exact {
                            place.statement = finder.statement(g, at);
                            look = Some(at);
                        } else {
                            place.note = Some("the position inside of the function is not known".into());
                        }
                    }
                    None => {
                        look = Some(at);
                        place.note = Some("no function was found at this address".into());
                    }
                }
            }
            Found::Elsewhere(name) => {
                place.note = Some(format!("in another file, '{name}'"));
                elsewhere.insert(name);
            }
            Found::Nowhere(_) if !f.certain => continue,
            Found::Nowhere(why) => place.note = Some(why),
        }
        places.push(place);
        looked_up.push(look);
    }
    if !any {
        let own = file.path.rsplit(['/', '\\']).next().unwrap_or(file.path);
        let names: Vec<String> = elsewhere.into_iter().map(|n| format!("'{n}'")).collect();
        if !names.is_empty() {
            bail!("nothing here is in '{own}', only in {}; if the file was renamed, give the distance alone, as in +0x26cf3", names.join(", "));
        }
        match places.iter().find_map(|p| p.note.as_ref()) {
            Some(why) => bail!("{why}"),
            None => bail!("there is no address in this text"),
        }
    }
    let wanted: BTreeSet<u64> = looked_up.iter().flatten().copied().collect();
    if m.kind != "raw_code" {
        let lines = debug::source_lines(file.data, &file.options, file.pdb, file.dsym, Some(file.path), &wanted)?;
        for (place, at) in places.iter_mut().zip(looked_up) {
            place.source = at.and_then(|a| lines.get(&a).cloned());
        }
    }
    Ok(places)
}

fn some(names: &[String]) -> String {
    const SHOWN: usize = 8;
    let mut s = names[..names.len().min(SHOWN)].join(", ");
    if names.len() > SHOWN {
        let _ = write!(s, " and {} more", names.len() - SHOWN);
    }
    s
}

pub fn render(places: &[Place]) -> String {
    let mut o = String::new();
    for p in places {
        let Some(address) = &p.address else {
            let _ = writeln!(o, "{}\n    {}", p.input, p.note.as_deref().unwrap_or(""));
            continue;
        };
        let _ = match &p.function {
            Some(f) => writeln!(o, "{address} {} + {:#x}{}", f.name, f.offset, f.demangled.as_ref().map(|d| format!(" ({d})")).unwrap_or_default()),
            None => writeln!(o, "{address}{}", p.section.as_ref().map(|s| format!(" in section {s}")).unwrap_or_default()),
        };
        if p.input != *address {
            let _ = writeln!(o, "    asked for:  {}", p.input);
        }
        if let Some(n) = &p.note {
            let _ = writeln!(o, "    note:       {n}");
        }
        if let Some(s) = &p.source {
            let _ = writeln!(o, "    source:     {s}");
        }
        if let Some(s) = &p.statement {
            let _ = writeln!(o, "    statement:  {}  (at {})", s.text, s.address);
        }
        let Some(f) = &p.function else { continue };
        if !f.callers.is_empty() {
            let _ = writeln!(o, "    called by:  {}", some(&f.callers));
        }
        if !f.address_used_by.is_empty() {
            let _ = writeln!(o, "    passed on by: {}", some(&f.address_used_by));
        }
        if !f.method_of.is_empty() {
            let _ = writeln!(o, "    method of:  {}", some(&f.method_of));
        }
        let from_outside = [(f.entry_point, "is an entry point"), (f.exported, "is exported")];
        let from_outside: Vec<&str> = from_outside.iter().filter(|x| x.0).map(|x| x.1).collect();
        if !from_outside.is_empty() {
            let _ = writeln!(o, "    from outside: {}", from_outside.join(" and "));
        } else if f.callers.is_empty() && f.address_used_by.is_empty() && f.method_of.is_empty() {
            let _ = writeln!(o, "    called by:  nothing that was found; perhaps through a pointer");
        }
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(line: &str) -> (Option<String>, Vec<Spot>) {
        let f = read_line(line).unwrap_or_else(|| panic!("nothing in {line}"));
        (f.module, f.spots)
    }

    fn named(n: &str, far: impl Into<Option<u64>>) -> Vec<Spot> {
        vec![Spot::Named(n.into(), far.into())]
    }

    #[test]
    fn lines_as_other_programs_print_them() {
        let m = |s: &str| Some(s.to_string());
        // Given by hand
        assert_eq!(read("0x140026cf3"), (None, vec![Spot::Address(0x140026cf3)]));
        assert_eq!(read("+0x1139"), (None, vec![Spot::Offset(0x1139)]));
        assert_eq!(read("app.exe+0x26cf3"), (None, named("app.exe", 0x26cf3)));
        // glibc's backtrace_symbols, with and without the name of the function
        assert_eq!(read("./prog(+0x1159) [0x55d0c0001159]"), (m("./prog"), vec![Spot::Offset(0x1159)]));
        assert_eq!(read("./prog(myfunc3+0x1f) [0x8048783]"), (m("./prog"), named("myfunc3", 0x1f)));
        assert_eq!(read("/lib/x86_64-linux-gnu/libc.so.6(__libc_start_main+0xf3) [0x7f7a]").0, m("/lib/x86_64-linux-gnu/libc.so.6"));
        // AddressSanitizer
        assert_eq!(read("    #1 0x4f5a2b in main (/tmp/app+0x4f5a2b)"), (None, named("/tmp/app", 0x4f5a2b)));
        assert_eq!(read("    #1 0x4f5a2b in main /tmp/a.c:12:3"), (None, vec![Spot::Address(0x4f5a2b), Spot::Named("main".into(), None)]));
        // gdb
        let f = "#1  0x0000555555555171 in foo (x=1) at a.c:5";
        assert_eq!(read(f), (None, vec![Spot::Address(0x555555555171), Spot::Named("foo".into(), None)]));
        assert_eq!(read("#0  foo (p=0x5555555592a0) at a.c:5"), (None, named("foo", None)));
        assert_eq!(read("#2  0x00007ffff7df1083 in ?? () from /lib/x86_64-linux-gnu/libc.so.6").0, m("/lib/x86_64-linux-gnu/libc.so.6"));
        assert_eq!(read("rip            0x401139            0x401139 <main+4>"), (None, named("main", 4)));
        // lldb and macOS crash reports
        let f = "  * frame #0: 0x0000000100003f54 app`main + 20 at a.c:5:3";
        assert_eq!(read(f), (m("app"), vec![Spot::Named("main".into(), Some(20)), Spot::Address(0x100003f54)]));
        let f = "    frame #1: 0x0000000100003f54 app`main(argc=1) at a.c:5:3";
        assert_eq!(read(f), (m("app"), vec![Spot::Address(0x100003f54), Spot::Named("main(argc=1)".into(), None)]));
        let f = "    frame #2: 0x0000000100003f54 app`(anonymous namespace)::work(x=1) at a.cpp:5:3";
        assert_eq!(read(f), (m("app"), vec![Spot::Address(0x100003f54), Spot::Named("(anonymous namespace)::work(x=1)".into(), None)]));
        assert_eq!(read("3   app    0x0000000104a3bf54 main + 40"), (m("app"), named("main", 40)));
        assert_eq!(read("3   app    0x104a3bf54 0x104a38000 + 16212"), (m("app"), vec![Spot::Offset(16212)]));
        // systemd-coredump
        assert_eq!(read("#0  0x000055e2c3a4a139 main (app + 0x1139)"), (None, named("app", 0x1139)));
        // WinDbg, with and without symbols; Visual Studio
        assert_eq!(read("00 000000e1`2d8ff6f8 00007ff6`1c3a1234     app!foo+0x23 [C:\\a+1\\x.c @ 12]"), (m("app"), named("foo", 0x23)));
        assert_eq!(read("01 000000e1`2d8ff700 00007ffb`0a2b7614     app+0x1234"), (None, named("app", 0x1234)));
        let f = "02 000000e1`2d8ff700 00007ffb`0a2b7614     app!`anonymous namespace'::work+0x12";
        assert_eq!(read(f), (m("app"), named("`anonymous namespace'::work", 0x12)));
        assert_eq!(read("0a 00007ffb`0a2b7614 app+0x1234"), (None, named("app", 0x1234)));
        assert_eq!(read(">\tapp.exe!main(int argc) Line 12\tC"), (m("app.exe"), named("main", None)));
        // Android
        assert_eq!(read("#01 pc 0000000000012345  /system/lib64/libfoo.so (bar+52)"), (m("/system/lib64/libfoo.so"), named("bar", 52)));
        // Rust
        assert_eq!(read("   4:     0x7ff61c3a1234 - app::main"), (None, vec![Spot::Address(0x7ff61c3a1234)]));
    }

    #[test]
    fn lines_that_only_look_like_it() {
        for line in [
            "Thread 1 crashed with result:",
            "",
            "goroutine 1 [running]:",
            "\t/tmp/main.go:12 +0x1d",
            "1 + x",
            "Program terminated with signal SIGSEGV",
        ] {
            assert_eq!(read_line(line), None, "{line}");
        }
        // Where the kernel says that the program is mapped is not a distance from anything.
        let f = read_line("app[812]: segfault at 0 ip 000055d0c0001139 sp 00007ffe error 4 in app[55d0c0001000+1000]");
        assert!(f.is_none_or(|f| !f.certain));
    }

    #[test]
    fn only_the_innermost_frame_is_where_code_runs() {
        let t = "Thread 1:\n#0  0x401000 in a ()\n#1  0x401100 in b ()\n#2  <signal handler called>\n#3  0x401200 in c ()\n#4  0x401300 in d ()\nThread 2:\n#0  0x401400 in e ()\n";
        assert_eq!(read_trace(t).iter().map(|f| f.returns).collect::<Vec<_>>(), [false, true, false, true, false]);
        let t = "* thread #1, stop reason = signal SIGABRT\n  * frame #0: 0x100003f54 p`a + 4\n    frame #1: 0x100003f64 p`b + 4\n  thread #2\n    frame #0: 0x100003f74 p`c + 4\n    frame #1: 0x100003f84 p`d + 4\n";
        assert_eq!(read_trace(t).iter().map(|f| f.returns).collect::<Vec<_>>(), [false, true, false, true]);
        let t = "./p(+0x10) [0x1]\n./p(+0x20) [0x2]\n";
        assert_eq!(read_trace(t).iter().map(|f| f.returns).collect::<Vec<_>>(), [false, true]);
    }

    #[test]
    fn names_are_compared_without_parameters() {
        assert_eq!(plain("main(argc=1)"), plain("_main"));
        assert_eq!(plain("(anonymous namespace)::a(int)"), plain("(anonymous namespace)::a(x=1)"));
        assert_ne!(plain("(anonymous namespace)::a(int)"), plain("(anonymous namespace)::b(int)"));
        assert_ne!(plain("A::operator()(int)"), plain("A::operator+(int)"));
        assert_eq!((plain("(int)"), plain("_")), (None, None));
    }

    #[test]
    fn modules_have_several_spellings() {
        for n in ["My-App.exe", "my_app", r"C:\Program Files\x\My-App.exe", "/usr/bin/my-app"] {
            assert_eq!(module_name(n), "my_app");
        }
        assert_ne!(module_name("libfoo.so.1"), module_name("foo"));
    }

    #[test]
    fn numbers_have_to_be_clear() {
        assert!(read_place("1234").is_err() && read_place("").is_err() && read_place("0xzz").is_err());
        assert_eq!(read_place("main").unwrap().spots, named("main", None));
        assert_eq!(address("00007ff6`1c3a1234"), Some(0x7ff61c3a1234));
        assert_eq!((address("deadbeef"), address("function"), address("1234")), (Some(0xdeadbeef), None, None));
    }
}
