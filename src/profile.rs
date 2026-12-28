//! Puts what a sampling profiler measured onto the recovered functions and statements, next to
//! the patterns that [`crate::bottlenecks`] finds.
//!
//! Reads the output of `perf script`, folded stacks (`main;work;copy 57`) and plain lists of
//! addresses with a count, which every profiler can be made to export.

use crate::bottlenecks::{self, loop_depths, Finding};
use crate::debug;
use crate::emit::c::simple;
use crate::ir::{self, Model};
use crate::whereis::{module_name, read_place, File, Finder, Found, Frame};
use anyhow::{bail, Result};
use object::{Object, ObjectSegment};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

/// One place on the stack of a sample.
#[derive(Debug, Clone, PartialEq)]
enum Spot {
    /// From a stack with names, or from a list of addresses.
    Named(String),
    Perf(PerfSpot),
}

#[derive(Debug, Clone, PartialEq)]
struct PerfSpot {
    process: Option<u64>,
    address: u64,
    symbol: Option<(String, u64)>,
    module: String,
    /// Position in the file, if perf printed it.
    offset: Option<u64>,
}

#[derive(Debug)]
struct Sample {
    event: String,
    weight: u64,
    /// Innermost first.
    stack: Vec<Spot>,
}

/// Where a part of a file was put in memory.
#[derive(Debug, PartialEq)]
struct Mapping {
    process: Option<u64>,
    start: u64,
    size: u64,
    offset: u64,
    module: String,
}

#[derive(Debug, Default)]
pub struct Samples {
    samples: Vec<Sample>,
    mappings: Vec<Mapping>,
}

fn hexadecimal(s: &str) -> Option<u64> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    if s.is_empty() || s.starts_with('+') {
        None
    } else {
        u64::from_str_radix(s, 16).ok()
    }
}

/// `prog 12/13 [001] 100.5: PERF_RECORD_MMAP2 12/13: [0x5000(0x1000) @ 0x2000 08:01 3 4]: r-xp /bin/prog`
fn mapping(line: &str) -> Option<Mapping> {
    let (_, rest) = line.split_once("PERF_RECORD_MMAP")?;
    let (who, rest) = rest.split_once(": [")?;
    let process = who.split_whitespace().last()?.split('/').next()?.parse().ok();
    let (start, rest) = rest.split_once('(')?;
    let (size, rest) = rest.split_once(')')?;
    let offset = rest.trim_start().strip_prefix('@')?.split_whitespace().next()?.trim_end_matches(']');
    let module = rest.split_once("]: ")?.1.split_once(' ')?.1.trim();
    Some(Mapping {
        process,
        start: hexadecimal(start)?,
        size: hexadecimal(size)?,
        offset: hexadecimal(offset).unwrap_or(0),
        module: module.to_string(),
    })
}

/// The first line of a sample: `prog  1234 [000]  5678.123456:     250000 cycles:u: `, and what
/// follows the event when perf prints samples without callers.
fn header(line: &str) -> Option<(Option<u64>, u64, String, &str)> {
    if line.starts_with(char::is_whitespace) && !line.contains(": ") {
        return None;
    }
    let mut at = 0;
    let mut process = None;
    for word in line.split_inclusive(char::is_whitespace) {
        at += word.len();
        let word = word.trim();
        let time = word.strip_suffix(':').and_then(|w| w.split_once('.'));
        if time.is_some_and(|(a, b)| !a.is_empty() && !b.is_empty() && (a.to_string() + b).bytes().all(|c| c.is_ascii_digit())) {
            let mut rest = line[at..].trim_start();
            let first = rest.split_whitespace().next()?;
            let weight = first.parse().ok();
            if weight.is_some() {
                rest = rest[first.len()..].trim_start();
            }
            let event = rest.split_whitespace().next()?;
            let rest = &rest[event.len()..];
            return Some((process, weight.unwrap_or(1), event.strip_suffix(':')?.to_string(), rest));
        }
        if let Ok(n) = word.split('/').next().unwrap_or("").parse() {
            process = Some(n);
        }
    }
    None
}

/// `55d0c0001139 main+0x20 (/tmp/prog)`; with the field `dsoff`, `(/tmp/prog+0x1139)`.
fn perf_spot(line: &str, process: Option<u64>) -> Option<PerfSpot> {
    let text = line.trim();
    let (address, rest) = text.split_once(char::is_whitespace)?;
    let address = hexadecimal(address)?;
    let open = rest.rfind(" (").map(|i| i + 1).or(rest.starts_with('(').then_some(0))?;
    let module = rest[open + 1..].strip_suffix(')')?;
    // A function that was copied into this one has no code of its own.
    if module == "inlined" {
        return None;
    }
    let symbol = rest[..open].trim();
    let symbol = match symbol.rsplit_once("+0x") {
        Some((n, far)) => hexadecimal(far).map(|far| (n.to_string(), far)),
        None => None,
    };
    let (module, offset) = match module.rsplit_once("+0x") {
        Some((m, far)) if hexadecimal(far).is_some() => (m, hexadecimal(far)),
        _ => (module, None),
    };
    Some(PerfSpot { process, address, symbol, module: module.to_string(), offset })
}

/// Everything a profiler wrote.
pub fn read(text: &str) -> Result<Samples> {
    let mut out = Samples::default();
    let mut process = None;
    let mut perf = false;
    let mut strange = None;
    for (n, line) in text.lines().enumerate() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        if line.contains("PERF_RECORD_") {
            perf = true;
            out.mappings.extend(mapping(line));
            continue;
        }
        if let Some((p, weight, event, rest)) = header(line) {
            (perf, process) = (true, p);
            let stack = perf_spot(rest, process).map(Spot::Perf).into_iter().collect();
            out.samples.push(Sample { event, weight, stack });
            continue;
        }
        if perf {
            match (perf_spot(line, process), out.samples.last_mut()) {
                (Some(s), Some(sample)) => sample.stack.push(Spot::Perf(s)),
                _ if line.trim_end().ends_with("(inlined)") => {}
                _ => _ = strange.get_or_insert((n, line)),
            }
            continue;
        }
        let Some((left, right)) = line.trim().rsplit_once(char::is_whitespace) else {
            strange.get_or_insert((n, line));
            continue;
        };
        // `sort | uniq -c` writes the number first.
        let first = left.split_once(char::is_whitespace);
        let (stack, weight) = match (right.parse(), left.parse(), first.and_then(|f| f.0.parse().ok())) {
            (Ok(w), _, _) => (left.trim().to_string(), w),
            (_, Ok(w), _) => (right.to_string(), w),
            (_, _, Some(w)) => (format!("{} {right}", first.unwrap().1.trim()), w),
            _ => {
                strange.get_or_insert((n, line));
                continue;
            }
        };
        let stack = stack.split(';').rev().map(|s| Spot::Named(s.trim().to_string())).collect();
        out.samples.push(Sample { event: "samples".into(), weight, stack });
    }
    if out.samples.is_empty() {
        bail!("no samples found; it reads the output of 'perf script', folded stacks, and lines with an address and a count");
    }
    // A few odd lines are normal in what perf prints, but not in a list.
    if let (false, Some((n, line))) = (perf, strange) {
        bail!("line {} is neither a stack nor an address with a count: '{}'", n + 1, line.chars().take(80).collect::<String>());
    }
    Ok(out)
}

/// `cpu_core/cycles/P` and `cycles:u` count the same.
fn event_name(e: &str) -> &str {
    let e = e.split_once('/').map_or(e, |(_, e)| e.split('/').next().unwrap_or(e));
    e.split(':').next().unwrap_or(e)
}

#[derive(Serialize, Debug, Default)]
pub struct Report {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub measured: Option<Measured>,
    pub findings: Vec<Finding>,
    /// Functions whose algorithm was not recovered, so that nothing could be looked for.
    pub not_checked: usize,
    pub checked: usize,
}

#[derive(Serialize, Debug, Default)]
pub struct Measured {
    pub event: String,
    pub samples: usize,
    pub weight: u64,
    /// Percent of the cost with the program itself on the stack, and in its own code.
    pub total: f64,
    pub own: f64,
    /// Where the rest was spent, by file.
    pub elsewhere: Vec<Share>,
    /// Whether the profile says who called what. Without that, "total" is too small wherever other
    /// functions are called.
    pub callers: bool,
    /// Samples in this file that belong to no known function.
    pub unknown: f64,
    pub functions: Vec<Hot>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

#[derive(Serialize, Debug)]
pub struct Share {
    pub name: String,
    pub own: f64,
}

#[derive(Serialize, Debug)]
pub struct Hot {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub demangled: Option<String>,
    pub address: String,
    /// Percent spent in its own instructions, and together with everything it calls.
    pub own: f64,
    pub total: f64,
    pub statements: Vec<HotStatement>,
}

#[derive(Serialize, Debug)]
pub struct HotStatement {
    pub address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub text: String,
    pub loop_depth: usize,
    pub own: f64,
    pub total: f64,
}

/// What an address turned out to be.
#[derive(Clone)]
enum Place {
    Here {
        function: u64,
        statement: Option<u32>,
    },
    /// In this file, but in no known function.
    Unknown,
    Elsewhere(String),
    /// A name that says nothing, such as that of the process at the start of a folded stack.
    Nothing,
}

struct Resolver<'a> {
    finder: Finder<'a>,
    /// Pieces of the file: position, size, address.
    segments: Vec<(u64, u64, u64)>,
    mappings: Vec<Mapping>,
}

impl Resolver<'_> {
    fn from_file(&self, offset: u64) -> Option<u64> {
        let s = self.segments.iter().find(|s| offset >= s.0 && offset - s.0 < s.1)?;
        Some(s.2 + (offset - s.0)).filter(|a| self.finder.mapped(*a))
    }

    fn perf(&self, s: &PerfSpot) -> Result<Option<u64>, String> {
        if module_name(&s.module) != self.finder.module {
            let short = s.module.rsplit(['/', '\\']).next().unwrap_or(&s.module);
            return Err(short.trim_matches(['[', ']']).to_string());
        }
        let around = |m: &&Mapping| s.address >= m.start && s.address - m.start < m.size && m.module == s.module;
        let mapped =
            self.mappings.iter().filter(around).filter(|m| m.process == s.process).next_back().or_else(|| self.mappings.iter().rfind(|m| around(m)));
        Ok(s.offset
            .and_then(|o| self.from_file(o))
            .or_else(|| mapped.and_then(|m| self.from_file(s.address - m.start + m.offset)))
            .or_else(|| self.finder.unmoved(s.address))
            .or_else(|| s.symbol.as_ref().and_then(|(n, far)| Some(self.finder.named(n).ok()? + far))))
    }

    /// `returns`: a call returns to this address.
    fn place(&self, s: &Spot, returns: bool) -> Place {
        let (at, exact) = match s {
            Spot::Perf(p) => match self.perf(p) {
                Ok(Some(a)) => (a, true),
                Ok(None) => return Place::Unknown,
                Err(name) => return Place::Elsewhere(name),
            },
            Spot::Named(n) => match read_place(n).ok().map(|f: Frame| self.finder.find(&f)) {
                Some(Found::At(a, exact)) => (a, exact),
                Some(Found::Elsewhere(name)) => return Place::Elsewhere(name),
                // Probably a function of a library.
                _ if n.starts_with(|c: char| c.is_alphabetic() || c == '_') => return Place::Elsewhere(n.clone()),
                _ => return Place::Nothing,
            },
        };
        let at = if returns && exact { at.wrapping_sub(1) } else { at };
        match self.finder.function(at) {
            Some(f) => Place::Here { function: f.address, statement: self.finder.position(f, at).filter(|_| exact).map(|p| p.1) },
            None => Place::Unknown,
        }
    }
}

fn percent(part: u64, all: u64) -> f64 {
    (part as f64 / all.max(1) as f64 * 1000.0).round() / 10.0
}

#[derive(Default, Clone, Copy)]
struct Cost {
    own: u64,
    total: u64,
}

struct Costs {
    functions: BTreeMap<u64, Cost>,
    statements: BTreeMap<(u64, u32), Cost>,
    all: u64,
}

fn measure(m: &Model, file: &File, mut samples: Samples) -> Result<(Measured, Costs)> {
    // Different events have nothing in common that could be added up.
    let mut events: BTreeMap<&str, usize> = BTreeMap::new();
    for s in &samples.samples {
        *events.entry(event_name(&s.event)).or_default() += 1;
    }
    let event = events.iter().max_by_key(|(n, c)| (**c, std::cmp::Reverse(**n))).map(|e| e.0.to_string()).unwrap_or_default();
    let mut out = Measured { event: event.clone(), ..Default::default() };
    if events.len() > 1 {
        let others: Vec<&str> = events.keys().copied().filter(|e| *e != event).collect();
        out.notes.push(format!("only {event} is counted; the profile also has {}", others.join(", ")));
    }
    let segments = match crate::image::object_bytes(file.data, &file.options).and_then(|d| object::File::parse(d).ok()) {
        Some(o) => o.segments().map(|s| (s.file_range().0, s.file_range().1, s.address())).filter(|s| s.1 > 0).collect(),
        None => Vec::new(),
    };
    let r = Resolver { finder: Finder::new(m, file), segments, mappings: std::mem::take(&mut samples.mappings) };
    let mut costs = Costs { functions: BTreeMap::new(), statements: BTreeMap::new(), all: 0 };
    let mut elsewhere: BTreeMap<String, u64> = BTreeMap::new();
    let (mut own, mut total, mut unknown, mut lost) = (0, 0, 0, 0);
    let mut seen: BTreeMap<String, Place> = BTreeMap::new();
    for s in samples.samples.iter().filter(|s| event_name(&s.event) == event) {
        out.samples += 1;
        costs.all += s.weight;
        // A function that calls itself is on the stack several times, but the time passed once.
        let (mut functions, mut statements) = (BTreeSet::new(), BTreeSet::new());
        let mut here = false;
        for (depth, spot) in s.stack.iter().enumerate() {
            let place = seen.entry(format!("{} {spot:?}", depth > 0)).or_insert_with(|| r.place(spot, depth > 0)).clone();
            match place {
                Place::Here { function, statement } => {
                    here = true;
                    functions.insert(function);
                    statements.extend(statement.map(|n| (function, n)));
                    if depth == 0 {
                        own += s.weight;
                        costs.functions.entry(function).or_default().own += s.weight;
                        if let Some(n) = statement {
                            costs.statements.entry((function, n)).or_default().own += s.weight;
                        }
                    }
                }
                Place::Unknown => {
                    here = true;
                    if depth == 0 {
                        (own, unknown) = (own + s.weight, unknown + s.weight);
                    }
                }
                Place::Elsewhere(name) if depth == 0 => *elsewhere.entry(name).or_default() += s.weight,
                Place::Nothing if depth == 0 => lost += s.weight,
                _ => {}
            }
        }
        if s.stack.is_empty() {
            lost += s.weight;
        }
        total += if here { s.weight } else { 0 };
        for f in functions {
            costs.functions.entry(f).or_default().total += s.weight;
        }
        for n in statements {
            costs.statements.entry(n).or_default().total += s.weight;
        }
    }
    if total == 0 {
        let names: Vec<String> = elsewhere.keys().take(8).map(|n| format!("'{n}'")).collect();
        let own = file.path.rsplit(['/', '\\']).next().unwrap_or(file.path);
        bail!("no sample is in '{own}'{}", if names.is_empty() { String::new() } else { format!(", only in {}", names.join(", ")) });
    }
    out.callers = samples.samples.iter().any(|s| s.stack.len() > 1);
    if !out.callers {
        out.notes.push("the profile was recorded without callers, so the time in libraries cannot be assigned to the places that call them, and what calls much can look cheap".into());
    }
    if percent(unknown, costs.all) >= 5.0 {
        out.notes.push(
            "some samples could not be placed; record with 'perf script --show-mmap-events', which tells where the program was in memory".into(),
        );
    }
    if lost > 0 {
        out.notes.push(format!("{} % of the cost has no usable address or name", percent(lost, costs.all)));
    }
    out.weight = costs.all;
    (out.own, out.total, out.unknown) = (percent(own, costs.all), percent(total, costs.all), percent(unknown, costs.all));
    let mut elsewhere: Vec<(String, u64)> = elsewhere.into_iter().collect();
    elsewhere.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    out.elsewhere = elsewhere.into_iter().map(|(name, w)| Share { name, own: percent(w, costs.all) }).collect();
    Ok((out, costs))
}

/// Looks for slow and imprecise code, and says how much of the measured cost is where.
pub fn report(m: &Model, file: &File, samples: Option<Samples>) -> Result<Report> {
    if m.functions.iter().all(|f| f.body.is_empty()) {
        bail!("no algorithm was recovered from this file, so there is nothing to look at");
    }
    let mut out = Report { findings: bottlenecks::find(m), ..Default::default() };
    out.checked = m.functions.iter().filter(|f| !f.body.is_empty()).count();
    out.not_checked = m.functions.len() - out.checked;
    let by_address: BTreeMap<u64, &ir::Function> = m.functions.iter().map(|f| (f.address, f)).collect();
    // First instruction of every statement that is going to be shown.
    let mut wanted: BTreeSet<u64> = out.findings.iter().filter(|f| f.address != f.function_address).map(|f| f.address).collect();
    let mut hot = Vec::new();
    if let Some(samples) = samples {
        let (mut measured, costs) = measure(m, file, samples)?;
        let first = |function: u64, n: u32| {
            let i = m.code_map.binary_search_by_key(&function, |c| c.function).ok()?;
            m.code_map[i].statements.iter().filter(|s| s.1 == n).map(|s| s.0).min()
        };
        let mut functions: Vec<(&u64, &Cost)> = costs.functions.iter().collect();
        functions.sort_by(|a, b| (b.1.own, b.1.total, a.0).cmp(&(a.1.own, a.1.total, b.0)));
        for (a, cost) in functions {
            let f = by_address[a];
            let depths = loop_depths(&f.body);
            let mut statements: Vec<(u32, Cost)> = costs.statements.range((*a, 0)..=(*a, u32::MAX)).map(|(k, c)| (k.1, *c)).collect();
            statements.sort_by(|x, y| (y.1.own, y.1.total, x.0).cmp(&(x.1.own, x.1.total, y.0)));
            let mut shown = Vec::new();
            for (n, c) in statements {
                let (Some(at), Some(s)) = (first(*a, n), ir::statement(&f.body, n)) else { continue };
                wanted.insert(at);
                shown.push(HotStatement {
                    address: format!("{at:#x}"),
                    source: None,
                    text: simple(s),
                    loop_depth: depths.get(n as usize).copied().unwrap_or(0),
                    own: percent(c.own, costs.all),
                    total: percent(c.total, costs.all),
                });
            }
            hot.push(Hot {
                name: f.name.clone(),
                demangled: f.demangled.clone(),
                address: format!("{a:#x}"),
                own: percent(cost.own, costs.all),
                total: percent(cost.total, costs.all),
                statements: shown,
            });
        }
        measured.functions = hot;
        for f in &mut out.findings {
            f.statement_total = Some(percent(costs.statements.get(&(f.function_address, f.position)).map_or(0, |c| c.total), costs.all));
            f.function_total = Some(percent(costs.functions.get(&f.function_address).map_or(0, |c| c.total), costs.all));
        }
        out.measured = Some(measured);
    }
    if m.kind != "raw_code" {
        let lines = debug::source_lines(file.data, &file.options, file.pdb, file.dsym, Some(file.path), &wanted)?;
        for f in &mut out.findings {
            f.source = lines.get(&f.address).cloned();
        }
        for s in out.measured.iter_mut().flat_map(|m| &mut m.functions).flat_map(|f| &mut f.statements) {
            s.source = crate::parse_number(&s.address).ok().and_then(|a| lines.get(&a).cloned());
        }
    }
    // What was measured to be expensive comes first; then warnings, then what is in more loops.
    out.findings.sort_by(|a, b| {
        let cost = |f: &Finding| (f.statement_total.unwrap_or(0.0), f.function_total.unwrap_or(0.0));
        cost(b)
            .partial_cmp(&cost(a))
            .unwrap()
            .then_with(|| (a.severity == "note", b.loop_depth, a.address, a.rule).cmp(&(b.severity == "note", a.loop_depth, b.address, b.rule)))
    });
    Ok(out)
}

fn short(text: &str) -> String {
    const SHOWN: usize = 110;
    if text.chars().count() <= SHOWN {
        text.into()
    } else {
        text.chars().take(SHOWN - 3).collect::<String>() + "..."
    }
}

/// The report as text. It shows the largest parts; `-f json` has everything.
pub fn render(r: &Report) -> String {
    const FUNCTIONS: usize = 15;
    const STATEMENTS: usize = 4;
    const FINDINGS: usize = 25;
    let mut o = String::new();
    if let Some(p) = &r.measured {
        let _ = writeln!(
            o,
            "Measured: {} samples of {}. {:.1} % of the cost is in this program's own code, {:.1} % with what it calls.",
            p.samples, p.event, p.own, p.total
        );
        if !p.elsewhere.is_empty() {
            let names: Vec<String> = p.elsewhere.iter().take(5).map(|e| format!("{} {:.1} %", e.name, e.own)).collect();
            let _ = writeln!(o, "Elsewhere: {}", names.join(", "));
        }
        for n in &p.notes {
            let _ = writeln!(o, "Note: {n}");
        }
        let _ = writeln!(o, "\n   own   total   function, and its most expensive statements");
        for f in p.functions.iter().take(FUNCTIONS).filter(|f| f.own >= 0.1 || f.total >= 1.0) {
            let _ = writeln!(o, "{:5.1} % {:5.1} %  {} at {}", f.own, f.total, short(f.demangled.as_ref().unwrap_or(&f.name)), f.address);
            for s in f.statements.iter().take(STATEMENTS).filter(|s| s.own >= 0.1 || s.total >= 1.0) {
                let depth = if s.loop_depth > 0 { format!("  [loop {}]", s.loop_depth) } else { String::new() };
                let source = s.source.as_ref().map(|s| format!("  {s}")).unwrap_or_default();
                let _ = writeln!(o, "{:5.1} % {:5.1} %      {}{depth}  ({}{source})", s.own, s.total, short(&s.text), s.address);
            }
        }
        o.push('\n');
    }
    for (concern, title) in [("time", "May cost time"), ("precision", "May cost precision")] {
        let all: Vec<&Finding> = r.findings.iter().filter(|f| f.concern == concern).collect();
        let _ = writeln!(o, "{title}: {}", if all.is_empty() { "nothing found".to_string() } else { all.len().to_string() });
        for f in all.iter().take(FINDINGS) {
            let place = f.source.clone().unwrap_or_else(|| format!("{:#x}", f.address));
            let _ = writeln!(o, "  {} {} in {} at {place}", f.rule, f.severity, short(f.demangled.as_ref().unwrap_or(&f.function)));
            let _ = writeln!(o, "      {}", short(&f.statement));
            let _ = writeln!(o, "      {}", f.message);
            let _ = writeln!(o, "      better: {}", f.advice);
            if let (Some(s), Some(t)) = (f.statement_total, f.function_total) {
                let callers = r.measured.as_ref().is_some_and(|m| m.callers);
                let _ = match (callers, t == 0.0) {
                    (true, true) => writeln!(o, "      measured: nothing, so it hardly matters in this run"),
                    (true, false) => writeln!(o, "      measured: {s:.1} % in this statement, {t:.1} % in the function"),
                    (false, _) => writeln!(o, "      measured: {s:.1} % in this statement, {t:.1} % in the function, without what they call"),
                };
            }
            if f.uncertain {
                let _ = writeln!(o, "      the function was recovered only partly, so check this one");
            }
        }
        if all.len() > FINDINGS {
            let _ = writeln!(o, "  and {} more, see -f json", all.len() - FINDINGS);
        }
    }
    let _ = writeln!(
        o,
        "Checked {} functions{}.",
        r.checked,
        if r.not_checked > 0 { format!("; {} could not be read", r.not_checked) } else { String::new() }
    );
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stack(s: &Sample) -> Vec<(Option<&str>, u64, &str)> {
        s.stack
            .iter()
            .map(|s| match s {
                Spot::Perf(p) => (p.symbol.as_ref().map(|s| s.0.as_str()), p.address, p.module.as_str()),
                Spot::Named(n) => (Some(n.as_str()), 0, ""),
            })
            .collect()
    }

    #[test]
    fn what_perf_prints() {
        let text = "prog  1234 100.000001: PERF_RECORD_MMAP2 1234/1234: [0x55d0c0001000(0x2000) @ 0x1000 08:01 123 456]: r-xp /tmp/my prog\n\
            prog  1234 100.000002: PERF_RECORD_COMM exec: prog:1234/1234\n\
            my prog  1234 [001] 100.123456:     250000 cycles:u: \n\
            \t    55d0c0001139 std::vector<int, std::allocator<int> >::at(unsigned long) const+0x19 (/tmp/my prog)\n\
            \t    55d0c0001200 helper+0x0 (inlined)\n\
            \t    55d0c0001200 [unknown] (/tmp/my prog)\n\
            \t    7f0000001083 __libc_start_main+0xf3 (/usr/lib/libc.so.6)\n\
            \n\
            my prog  1234 [001] 100.223456:     100 cpu_core/cycles/P: \n\
            \tffffffff81000000 do_syscall_64+0x5 ([kernel.kallsyms])\n";
        let s = read(text).unwrap();
        assert_eq!(s.mappings, [Mapping { process: Some(1234), start: 0x55d0c0001000, size: 0x2000, offset: 0x1000, module: "/tmp/my prog".into() }]);
        assert_eq!(
            s.samples.iter().map(|s| (event_name(&s.event), s.weight, s.stack.len())).collect::<Vec<_>>(),
            [("cycles", 250000, 3), ("cycles", 100, 1)]
        );
        assert_eq!(
            stack(&s.samples[0])[0],
            (Some("std::vector<int, std::allocator<int> >::at(unsigned long) const"), 0x55d0c0001139, "/tmp/my prog")
        );
        assert_eq!(stack(&s.samples[0])[1], (None, 0x55d0c0001200, "/tmp/my prog"));
        assert_eq!(stack(&s.samples[1])[0].2, "[kernel.kallsyms]");
        // Without callers everything is on one line.
        let s = read("prog 7 5.000001: 9 cpu-clock:pppH:  401139 main+0x9 (/tmp/prog+0x1139)\n").unwrap();
        let Spot::Perf(p) = &s.samples[0].stack[0] else { panic!() };
        assert_eq!((s.samples[0].weight, p.address, p.offset, p.module.as_str(), p.process), (9, 0x401139, Some(0x1139), "/tmp/prog", Some(7)));
    }

    #[test]
    fn lists_and_folded_stacks() {
        let s = read("# comment\nprog;main;work+0x10 57\nprog;main 3\n").unwrap();
        assert_eq!(s.samples.iter().map(|s| s.weight).collect::<Vec<_>>(), [57, 3]);
        assert_eq!(stack(&s.samples[0]).iter().map(|s| s.0.unwrap()).collect::<Vec<_>>(), ["work+0x10", "main", "prog"]);
        for text in ["0x1139 57\n", "     57 0x1139\n"] {
            let s = read(text).unwrap();
            assert_eq!((s.samples[0].weight, stack(&s.samples[0])[0].0), (57, Some("0x1139")), "{text}");
        }
        for bad in ["", "hello\n", "0x1139 57\nwhat is this\n"] {
            assert!(read(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn shares_are_rounded_to_tenths() {
        assert_eq!((percent(1, 3), percent(0, 0), percent(5, 5)), (33.3, 0.0, 100.0));
    }
}
