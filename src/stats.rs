//! Where the time goes: a report for `--stats`, written to standard error.
//!
//! Times differ from run to run, so nothing here ever enters the model or the emitted files.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

static ON: AtomicBool = AtomicBool::new(false);
static DATA: Mutex<Data> = Mutex::new(Data { phases: Vec::new(), functions: BTreeMap::new(), counters: BTreeMap::new() });

#[derive(Default, Clone, Copy)]
struct Reading {
    times: u32,
    total: Duration,
    /// Processor time in the worker: taking in what it was told, and the function itself.
    told: Duration,
    work: Duration,
    instructions: u64,
}

struct Data {
    phases: Vec<(&'static str, Duration)>,
    functions: BTreeMap<u64, Reading>,
    counters: BTreeMap<&'static str, u64>,
}

pub fn enable() {
    ON.store(true, Ordering::Relaxed);
}

/// Measures from its creation until it is dropped.
pub struct Phase(Option<(&'static str, Instant)>);

pub fn phase(name: &'static str) -> Phase {
    Phase(ON.load(Ordering::Relaxed).then(|| (name, Instant::now())))
}

impl Drop for Phase {
    fn drop(&mut self) {
        if let Some((name, start)) = self.0.take() {
            let mut d = DATA.lock().unwrap();
            let took = start.elapsed();
            match d.phases.iter_mut().find(|p| p.0 == name) {
                Some(p) => p.1 += took,
                None => d.phases.push((name, took)),
            }
        }
    }
}

/// One reading of a function by a worker.
pub fn reading(addr: u64, took: Duration, instructions: u64, spent: Option<(u64, u64)>) {
    if ON.load(Ordering::Relaxed) {
        let mut d = DATA.lock().unwrap();
        let r = d.functions.entry(addr).or_default();
        r.times += 1;
        r.total += took;
        if let Some((told, work)) = spent {
            r.told += Duration::from_micros(told);
            r.work += Duration::from_micros(work);
        }
        r.instructions = r.instructions.max(instructions);
    }
}

pub fn count(name: &'static str, n: u64) {
    if ON.load(Ordering::Relaxed) {
        *DATA.lock().unwrap().counters.entry(name).or_default() += n;
    }
}

/// The report as text, or nothing if measuring was not switched on.
pub fn report(total: Duration) -> Option<String> {
    if !ON.load(Ordering::Relaxed) {
        return None;
    }
    let d = DATA.lock().unwrap();
    let mut out = String::from("phase                              seconds\n");
    for (name, took) in &d.phases {
        out += &format!("  {name:<30} {:>9.3}\n", took.as_secs_f64());
    }
    out += &format!("  {:<30} {:>9.3}\n", "total", total.as_secs_f64());
    for (name, n) in &d.counters {
        out += &format!("  {name:<30} {n:>9}\n");
    }
    let readings: u64 = d.functions.values().map(|r| r.times as u64).sum();
    let worked: Duration = d.functions.values().map(|r| r.total).sum();
    if readings > 0 {
        let told: Duration = d.functions.values().map(|r| r.told).sum();
        let work: Duration = d.functions.values().map(|r| r.work).sum();
        out += &format!(
            "functions {}, read {readings} times ({:.2} each)\nprocessor time of the workers: {:.1} s decompiling, {:.1} s taking in facts; {:.1} s elapsed in total\n",
            d.functions.len(),
            readings as f64 / d.functions.len() as f64,
            work.as_secs_f64(),
            told.as_secs_f64(),
            worked.as_secs_f64()
        );
        let mut slow: Vec<_> = d.functions.iter().collect();
        slow.sort_by(|a, b| (b.1.work, a.0).cmp(&(a.1.work, b.0)));
        out += "slowest functions          seconds  readings  instructions\n";
        for (a, r) in slow.into_iter().take(15) {
            out += &format!("  {a:#018x}  {:>12.3} {:>9} {:>13}\n", r.work.as_secs_f64(), r.times, r.instructions);
        }
    }
    Some(out)
}
