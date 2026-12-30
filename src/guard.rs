//! Finds functions that check their stack (`-fstack-protector`, `/GS`) by their instructions.
//!
//! A program that brings its own C library imports nothing for this, and without symbols nothing
//! has a name. What remains is the check itself: a function copies a random number into its frame,
//! compares the copy with the original before it returns, and calls a function that never comes back
//! if they differ. Only the whole pattern counts. That `__stack_chk_fail` exists says nothing, since
//! some C libraries always bring it along, and a thread library copies the number without checking.

use std::cell::OnceCell;
use std::collections::{BTreeMap, HashSet};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Processor {
    X86,
    X86_64,
    Aarch64,
}

/// Where a value comes from, as far as it matters here.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Value {
    Other,
    /// This address.
    Address(u64),
    /// What is stored at this address.
    Global(u64),
    /// What the pointer at this address points to.
    Behind(u64),
    /// The start of the data of the thread.
    Thread,
    /// The random number in the data of the thread, at a place that the system fixes.
    ThreadGuard,
    /// What is stored in the frame.
    Frame(u8, i64),
    /// What is stored at this address, mixed with the stack pointer, as programs for Windows do it.
    Mixed(u64),
    /// Zero if the frame still has the right number.
    Difference,
}

#[derive(Clone, Copy)]
enum Place {
    At(u64),
    ThreadGuard,
    /// Relative to a register.
    From(u8, i64),
    Unknown,
}

struct Tracker {
    registers: [Value; 32],
    frame: BTreeMap<(u8, i64), Value>,
    /// Registers that point to the frame.
    bases: [u8; 2],
    /// The last comparison was one of the frame with the random number.
    compared: bool,
    /// Where Windows keeps the random number, according to the program.
    cookie: Option<u64>,
}

impl Tracker {
    fn new(bases: [u8; 2], cookie: Option<u64>) -> Tracker {
        Tracker { registers: [Value::Other; 32], frame: BTreeMap::new(), bases, compared: false, cookie }
    }

    fn read(&self, p: Place) -> Value {
        match p {
            Place::At(a) => Value::Global(a),
            Place::ThreadGuard => Value::ThreadGuard,
            Place::From(r, d) if self.is_frame(r) => Value::Frame(r, d),
            Place::From(r, d) => match self.registers[r as usize] {
                Value::Address(a) => Value::Global(a.wrapping_add_signed(d)),
                Value::Global(a) if d == 0 => Value::Behind(a),
                Value::Thread if d == 0x28 => Value::ThreadGuard,
                // An address that was put aside in the frame.
                Value::Frame(r, at) => match self.frame.get(&(r, at)) {
                    Some(Value::Address(a)) => Value::Global(a.wrapping_add_signed(d)),
                    Some(Value::Global(a)) if d == 0 => Value::Behind(*a),
                    _ => Value::Other,
                },
                _ => Value::Other,
            },
            Place::Unknown => Value::Other,
        }
    }

    /// Whether `r` points to the frame. The second one may hold anything else instead.
    fn is_frame(&self, r: u8) -> bool {
        self.bases.contains(&r) && matches!(self.registers[r as usize], Value::Other | Value::Frame(..))
    }

    fn set(&mut self, r: u8, v: Value) {
        self.registers[r as usize & 31] = v;
    }

    fn forget(&mut self, registers: &[u8]) {
        registers.iter().for_each(|r| self.set(*r, Value::Other));
    }

    /// Writes to memory. Tells whether this protects a frame the way Windows does it.
    fn write(&mut self, p: Place, v: Value) -> bool {
        let Place::From(r, d) = p else { return false };
        if !self.is_frame(r) {
            return false;
        }
        match v {
            Value::Address(_) | Value::Global(_) | Value::Behind(_) | Value::Mixed(_) => self.frame.insert((r, d), v),
            _ => self.frame.remove(&(r, d)),
        };
        matches!((v, self.cookie), (Value::Global(a) | Value::Mixed(a), Some(c)) if a == c)
    }

    fn compare(&self, a: Value, b: Value) -> bool {
        [(a, b), (b, a)].iter().any(|(kept, original)| match (kept, original) {
            (Value::Frame(r, d), Value::Global(at)) => matches!(self.frame.get(&(*r, *d)), Some(Value::Global(a) | Value::Mixed(a)) if a == at),
            (Value::Frame(r, d), Value::Behind(_) | Value::Mixed(_)) => self.frame.get(&(*r, *d)) == Some(original),
            _ => false,
        })
    }

    /// The result of `xor` or `sub` with `v` and register `r`, if that points to the frame.
    fn mix(&self, r: u8, v: Value) -> Option<Value> {
        match v {
            Value::Global(a) if self.is_frame(r) => Some(Value::Mixed(a)),
            Value::Frame(..) if self.is_frame(r) => Some(v), // back to the number itself
            _ => None,
        }
    }
}

/// Whether any function in `code` (address and bytes) checks its stack. `None` if there is a
/// comparison like in such a check, but not what has to follow it.
///
/// `thread`: the system keeps the random number in the data of the thread, not in a variable.
pub fn is_checked(processor: Processor, code: &[(u64, &[u8])], thread: bool, cookie: Option<u64>) -> Option<bool> {
    let mut found = Some(false);
    for (at, bytes) in code {
        let here = match processor {
            Processor::Aarch64 => aarch64(*at, bytes, cookie),
            _ => x86(*at, bytes, processor == Processor::X86_64, thread),
        };
        match here {
            Some(true) => return here,
            None => found = None,
            Some(false) => {}
        }
    }
    found
}

fn aarch64(start: u64, bytes: &[u8], cookie: Option<u64>) -> Option<bool> {
    let word = |i: usize| bytes.get(i * 4..i * 4 + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()));
    let signed = |v: u32, bits: u32| ((v << (32 - bits)) as i32 >> (32 - bits)) as i64;
    let is_call = |w: u32| w & 0xfc00_0000 == 0x9400_0000;
    // What follows a call that does not come back: padding, or the start of a function.
    let called: OnceCell<HashSet<i64>> = OnceCell::new();
    let is_called = |i: i64| {
        let all = || (0..bytes.len() / 4).filter_map(|i| word(i).filter(|w| is_call(*w)).map(|w| i as i64 + signed(w & 0x3ff_ffff, 26))).collect();
        called.get_or_init(all).contains(&i)
    };
    let ends = |i: usize| {
        start.wrapping_add(4 * i as u64) % 16 == 0
            || is_called(i as i64)
            || word(i).is_none_or(|w| {
                matches!(w, 0 | 0xd503_201f | 0xd503_233f | 0xd503_237f | 0xd503_245f)
                    || w & 0xffe0_001f == 0xd420_0000 // brk
                    || w & 0xffc0_03e0 == 0xa980_03e0 // stp ..., [sp, -n]!
                    || w & 0xff80_03ff == 0xd100_03ff // sub sp, sp, n
            })
    };
    // Whether the function is over: it returns or jumps without another call or decision.
    let leaves = |i: usize| {
        let stop = (i..i + 24).map_while(word).find(|w| w >> 26 & 7 == 5);
        stop.is_some_and(|w| w >> 26 == 5 || w & 0xff9f_fc1f == 0xd61f_0000 && w >> 21 & 3 != 1)
    };
    // `differs`: where it goes on if the numbers differ; `equal`: where if not.
    let fails = |differs: i64, equal: i64| {
        let Ok(at) = usize::try_from(differs) else { return false };
        let Some(call) = (at..at + 3).find(|i| word(*i).is_some_and(is_call)) else { return false };
        // Without optimisation, a branch may lead around the call.
        let equal = usize::try_from(equal).ok().and_then(word).filter(|w| w >> 26 == 5).map_or(equal, |w| equal + signed(w & 0x3ff_ffff, 26));
        ends(call + 1) || usize::try_from(equal).is_ok_and(leaves) && (equal == call as i64 + 1 || !leaves(call + 1))
    };
    let mut found = Some(false);
    let mut t = Tracker::new([31, 29], cookie);
    for i in 0..bytes.len() / 4 {
        let w = word(i).unwrap();
        let (d, n, m) = ((w & 31) as u8, (w >> 5 & 31) as u8, (w >> 16 & 31) as u8);
        let pc = start.wrapping_add(4 * i as u64);
        let next = i as i64 + 1;
        let near = i as i64 + signed(w >> 5 & 0x7_ffff, 19);
        if w & 0x9f00_0000 == 0x9000_0000 {
            let page = signed((w >> 5 & 0x7_ffff) << 2 | w >> 29 & 3, 21) << 12;
            t.set(d, Value::Address((pc & !0xfff).wrapping_add_signed(page)));
        } else if w & 0x9f00_0000 == 0x1000_0000 {
            t.set(d, Value::Address(pc.wrapping_add_signed(signed((w >> 5 & 0x7_ffff) << 2 | w >> 29 & 3, 21))));
        } else if w & 0xff80_0000 == 0x9100_0000 {
            let add = u64::from(w >> 10 & 0xfff) << if w >> 22 & 1 == 1 { 12 } else { 0 };
            let v = if n == 31 { Value::Other } else { t.registers[n as usize] };
            t.set(d, if let Value::Address(a) = v { Value::Address(a.wrapping_add(add)) } else { Value::Other });
        } else if w & 0xff80_0000 == 0xf900_0000 || w & 0xffa0_0c00 == 0xf800_0000 {
            // ldr and str of 64 bits, with an offset in units of 8 or of 1
            let by = if w >> 24 & 1 == 1 { i64::from(w >> 10 & 0xfff) * 8 } else { signed(w >> 12 & 0x1ff, 9) };
            let place = Place::From(n, by);
            if w >> 22 & 1 == 1 {
                t.set(d, t.read(place));
            } else if t.write(place, if d == 31 { Value::Other } else { t.registers[d as usize] }) {
                return Some(true);
            }
        } else if w & 0xfe00_0000 == 0xa800_0000 {
            // ldp and stp of 64 bits
            let by = if w >> 23 & 3 == 1 { 0 } else { signed(w >> 15 & 0x7f, 7) * 8 };
            for (r, by) in [(d, by), ((w >> 10 & 31) as u8, by + 8)] {
                if w >> 22 & 1 == 1 {
                    t.set(r, t.read(Place::From(n, by)));
                } else if t.write(Place::From(n, by), if r == 31 { Value::Other } else { t.registers[r as usize] }) {
                    return Some(true);
                }
            }
        } else if w & 0xffff_ffe0 == 0xd53b_d040 {
            t.set(d, Value::Thread);
        } else if w & 0xffe0_ffe0 == 0xaa00_03e0 {
            t.set(d, if m == 31 { Value::Other } else { t.registers[m as usize] });
        } else if matches!(w & 0xffe0_fc00, 0xeb00_0000 | 0xcb00_0000 | 0xca00_0000) || w & 0xffe0_fc00 == 0xcb20_6000 {
            // subs (cmp), sub, eor, and sub from the stack pointer
            let (a, b) = (t.registers[n as usize], t.registers[m as usize]);
            if a == Value::ThreadGuard || b == Value::ThreadGuard {
                return Some(true); // nothing else is ever compared with this
            }
            let same = t.compare(a, b);
            if w >> 29 & 1 == 1 && w >> 24 & 1 == 1 {
                t.compared = same;
            }
            t.set(d, t.mix(n, b).unwrap_or(if same { Value::Difference } else { Value::Other }));
        } else if w & 0xff00_001e == 0x5400_0000 {
            // b.eq and b.ne
            if t.compared {
                if if w & 1 == 1 { fails(near, next) } else { fails(next, near) } {
                    return Some(true);
                }
                found = None;
            }
        } else if w & 0xfe00_0000 == 0xb400_0000 {
            // cbz and cbnz
            if t.registers[d as usize] == Value::Difference {
                if if w >> 24 & 1 == 1 { fails(near, next) } else { fails(next, near) } {
                    return Some(true);
                }
                found = None;
            }
        } else if is_call(w) || w & 0xffff_fc1f == 0xd63f_0000 {
            (0..19).for_each(|r| t.set(r, Value::Other));
        } else if !matches!(w >> 25 & 15, 7 | 15) && w >> 26 & 7 != 5 {
            t.set(d, Value::Other); // neither floating-point numbers nor a branch
        }
        t.registers[31] = Value::Other;
    }
    found
}

/// One instruction, with only what matters here.
struct Instruction {
    length: usize,
    /// 0 for one byte, 1 to 3 for those behind `0f`, `0f 38` and `0f 3a`.
    map: u8,
    code: u8,
    /// Works on whole registers.
    full: bool,
    register: u8,
    /// The other operand, if it is a register.
    other: Option<u8>,
    memory: Place,
}

fn decode(b: &[u8], at: u64, wide: bool, thread: bool) -> Option<Instruction> {
    let byte = |i: usize| b.get(i).copied();
    let long = |i: usize| b.get(i..i + 4).map(|v| i32::from_le_bytes(v.try_into().unwrap()));
    let (mut i, mut rex, mut short, mut segment) = (0, 0u8, false, 0u8);
    while let Some(p @ (0x66 | 0x67 | 0xf0 | 0xf2 | 0xf3 | 0x2e | 0x36 | 0x3e | 0x26 | 0x64 | 0x65)) = byte(i) {
        short |= p == 0x66;
        if matches!(p, 0x64 | 0x65) {
            segment = p;
        }
        i += 1;
        if i > 14 {
            return None;
        }
    }
    if wide && byte(i)? & 0xf0 == 0x40 {
        rex = byte(i)?;
        i += 1;
    }
    let (mut map, mut code) = (0, byte(i)?);
    i += 1;
    let vector = wide || byte(i).is_some_and(|n| n >= 0xc0);
    match code {
        0x0f => {
            (map, code) = (1, byte(i)?);
            i += 1;
            if matches!(code, 0x38 | 0x3a) {
                (map, code) = (if code == 0x38 { 2 } else { 3 }, byte(i)?);
                i += 1;
            }
        }
        0xc5 if vector => {
            (map, code) = (1, byte(i + 1)?);
            i += 2;
        }
        0xc4 | 0x62 if vector => {
            map = byte(i)? & if code == 0x62 { 7 } else { 31 };
            i += if code == 0x62 { 3 } else { 2 };
            code = byte(i)?;
            i += 1;
        }
        _ => {}
    }
    let full = rex & 8 != 0 || !wide && !short;
    let whole = if short { 2 } else { 4 };
    // Whether operands follow, and how many bytes of a number behind them.
    let (operands, mut number) = match (map, code) {
        (0, 0x00..=0x3f) => (code & 7 < 4, [0, 0, 0, 0, 1, whole, 0, 0][code as usize & 7]),
        (0, 0x40..=0x61 | 0x6c..=0x6f | 0x90..=0x99 | 0x9b..=0x9f | 0xa4..=0xa7 | 0xaa..=0xaf) => (false, 0),
        (0, 0x68 | 0xa9) => (false, whole),
        (0, 0x69 | 0x81 | 0xc7) => (true, whole),
        (0, 0x6a | 0x70..=0x7f | 0xa8 | 0xb0..=0xb7 | 0xcd | 0xd4 | 0xd5 | 0xe0..=0xe7 | 0xeb) => (false, 1),
        (0, 0x6b | 0x80 | 0x82 | 0x83 | 0xc0 | 0xc1 | 0xc6) => (true, 1),
        (0, 0x9a | 0xea) => (false, whole + 2),
        (0, 0xa0..=0xa3) => (false, if wide { 8 } else { 4 }),
        (0, 0xb8..=0xbf) => (false, if rex & 8 != 0 { 8 } else { whole }),
        (0, 0xc2 | 0xca) => (false, 2),
        (0, 0xc8) => (false, 3),
        (0, 0xe8 | 0xe9) => (false, 4),
        (0, 0xc3 | 0xc9 | 0xcb | 0xcc | 0xce | 0xcf | 0xd6 | 0xd7 | 0xec..=0xf5 | 0xf8..=0xfd) => (false, 0),
        (1, 0x05..=0x09 | 0x0b | 0x0e | 0x30..=0x37 | 0x77 | 0xa0..=0xa2 | 0xa8..=0xaa | 0xc8..=0xcf) => (false, 0),
        (1, 0x80..=0x8f) => (false, 4),
        (1, 0x70..=0x73 | 0xa4 | 0xac | 0xba | 0xc2 | 0xc4..=0xc6) | (3, _) => (true, 1),
        _ => (true, 0),
    };
    let (mut register, mut other, mut memory) = (code & 7 | (rex & 1) << 3, None, Place::Unknown);
    let in_thread = |d: i64| match (segment, wide) {
        (0, _) => Place::At(if wide { d as u64 } else { d as u32 as u64 }),
        (_, true) if thread && d == 0x28 => Place::ThreadGuard,
        (0x65, false) if thread && d == 0x14 => Place::ThreadGuard,
        _ => Place::Unknown,
    };
    if operands {
        let o = byte(i)?;
        i += 1;
        register = o >> 3 & 7 | (rex & 4) << 1;
        if map == 0 && matches!(code, 0xf6 | 0xf7) && o >> 3 & 7 < 2 {
            number = if code == 0xf6 { 1 } else { whole };
        }
        let (kind, mut base, mut indexed) = (o >> 6, o & 7, false);
        if kind == 3 {
            other = Some(base | (rex & 1) << 3);
        } else {
            if base == 4 {
                let s = byte(i)?;
                i += 1;
                base = s & 7;
                indexed = s >> 3 & 7 != 4 || rex & 2 != 0;
            }
            let alone = kind == 0 && base == 5;
            let d = match kind {
                1 => i64::from(byte(i)? as i8),
                2 => i64::from(long(i)?),
                _ if alone => i64::from(long(i)?),
                _ => 0,
            };
            i += if kind == 1 { 1 } else if kind == 2 || alone { 4 } else { 0 };
            memory = if indexed {
                Place::Unknown
            } else if alone && wide && o & 7 == 5 {
                if segment == 0 { Place::At(at.wrapping_add((i + number) as u64).wrapping_add_signed(d)) } else { Place::Unknown }
            } else if alone {
                in_thread(d)
            } else if segment == 0 {
                Place::From(base | (rex & 1) << 3, d)
            } else {
                Place::Unknown
            };
        }
    } else if map == 0 && matches!(code, 0xa1 | 0xa3) {
        register = 0;
        memory = if wide { Place::Unknown } else { in_thread(i64::from(long(i)?)) };
    }
    i += number;
    (i <= b.len()).then_some(Instruction { length: i, map, code, full, register, other, memory })
}

fn x86(start: u64, bytes: &[u8], wide: bool, thread: bool) -> Option<bool> {
    let read = |i: usize| bytes.get(i..).filter(|b| !b.is_empty()).and_then(|b| decode(b, start.wrapping_add(i as u64), wide, thread));
    let is_call = |x: &Instruction| x.map == 0 && x.code == 0xe8;
    // What follows a call that does not come back: padding, or the start of a function.
    let called: OnceCell<HashSet<i64>> = OnceCell::new();
    let is_called = |i: i64| {
        let all = || bytes.windows(5).enumerate().filter(|(_, w)| w[0] == 0xe8).map(|(i, w)| i as i64 + 5 + i64::from(i32::from_le_bytes(w[1..].try_into().unwrap()))).collect();
        called.get_or_init(all).contains(&i)
    };
    let ends = |i: usize| {
        start.wrapping_add(i as u64) % 16 == 0
            || is_called(i as i64)
            || bytes.get(i).is_none_or(|b| matches!(b, 0x90 | 0xcc | 0xf4 | 0x66))
            || matches!(bytes.get(i..i + 2), Some([0x0f, 0x0b | 0x1f]))
    };
    // Whether the function is over: it returns or jumps without another call or decision.
    let leaves = |mut i: usize| {
        for _ in 0..24 {
            let Some(x) = read(i) else { return false };
            i += x.length;
            match (x.map, x.code) {
                (0, 0xc2 | 0xc3 | 0xe9 | 0xeb) => return true,
                (0, 0xe8 | 0x70..=0x7f) | (1, 0x80..=0x8f) => return false,
                (0, 0xff) if x.register & 6 != 6 && x.register & 7 > 1 => return x.register & 7 > 3,
                _ => {}
            }
        }
        false
    };
    // `differs`: where it goes on if the numbers differ; `equal`: where if not.
    let fails = |differs: i64, equal: i64| {
        let Ok(mut i) = usize::try_from(differs) else { return false };
        for _ in 0..3 {
            let Some(x) = read(i) else { return false };
            i += x.length;
            if is_call(&x) {
                // Without optimisation, a jump may lead around the call.
                let equal = match usize::try_from(equal).ok().and_then(|e| bytes.get(e..e + 2)) {
                    Some([0xeb, by]) => equal + 2 + i64::from(*by as i8),
                    _ => equal,
                };
                return ends(i) || usize::try_from(equal).is_ok_and(leaves) && (equal == i as i64 || !leaves(i));
            }
        }
        false
    };
    let mut found = Some(false);
    let mut t = Tracker::new([4, 5], None);
    let mut i = 0;
    while i < bytes.len() {
        let Some(x) = read(i) else {
            i += 1;
            continue;
        };
        i += x.length;
        let own = t.registers[x.register as usize];
        let that = x.other.map_or_else(|| t.read(x.memory), |r| t.registers[r as usize]);
        let was_compared = std::mem::take(&mut t.compared);
        match (x.map, x.code) {
            (0, 0x8b | 0xa1) if x.full => {
                t.set(x.register, that);
                t.compared = was_compared;
            }
            (0, 0x89) if x.full => {
                match x.other {
                    Some(r) => t.set(r, own),
                    None => _ = t.write(x.memory, own),
                }
                t.compared = was_compared;
            }
            (0, 0x8d) => {
                t.set(x.register, if let (Place::At(a), true) = (x.memory, x.full) { Value::Address(a) } else { Value::Other });
                t.compared = was_compared;
            }
            // cmp, sub and xor
            (0, 0x39 | 0x3b | 0x29 | 0x2b | 0x31 | 0x33) if x.full && (own == Value::ThreadGuard || that == Value::ThreadGuard) => return Some(true), // nothing else is ever compared with this
            (0, 0x39 | 0x3b) if x.full => t.compared = t.compare(own, that),
            (0, 0x29 | 0x2b | 0x31 | 0x33) if x.full => {
                t.compared = t.compare(own, that);
                match x.other {
                    Some(r) if x.code & 2 != 0 => t.set(x.register, t.mix(r, own).unwrap_or(Value::Other)),
                    None if x.code & 2 != 0 => t.set(x.register, Value::Other),
                    Some(r) => t.set(r, t.mix(x.register, that).unwrap_or(Value::Other)),
                    None => _ = t.write(x.memory, Value::Other),
                }
            }
            (0, 0x74 | 0x75) | (1, 0x84 | 0x85) => {
                let far = if x.map == 0 {
                    i64::from(bytes[i - 1] as i8)
                } else {
                    i64::from(i32::from_le_bytes(bytes[i - 4..i].try_into().unwrap()))
                };
                let (next, target) = (i as i64, i as i64 + far);
                if was_compared {
                    if if x.code & 1 == 1 { fails(target, next) } else { fails(next, target) } {
                        return Some(true);
                    }
                    found = None;
                }
            }
            (0, 0xe8) => t.forget(&[0, 1, 2, 8, 9, 10, 11]),
            (0, 0xff) if x.register & 7 == 2 => t.forget(&[0, 1, 2, 8, 9, 10, 11]),
            (0, 0x50..=0x57 | 0x70..=0x7f | 0x84 | 0x85 | 0x90 | 0xc2 | 0xc3 | 0xcc | 0xe9 | 0xeb) | (1, 0x80..=0x8f) => {}
            (0, 0x58..=0x5f) => {
                t.set(x.register, Value::Other);
                t.compared = was_compared;
            }
            (0, 0x88 | 0x89 | 0xc6 | 0xc7 | 0x00 | 0x01 | 0x08 | 0x09 | 0x20 | 0x21) | (1, 0x11 | 0x29 | 0x7f) if x.other.is_none() => {
                t.write(x.memory, Value::Other);
            }
            (0, 0xf7) => t.forget(&[0, 2, x.other.unwrap_or(0)]),
            // The place of the register holds a part of the operation.
            (0, 0x80..=0x83 | 0x8f | 0xc0 | 0xc1 | 0xd0..=0xd3 | 0xf6 | 0xfe | 0xff) => t.forget(x.other.as_slice()),
            (0 | 1, _) => t.forget(&[x.register, x.other.unwrap_or(x.register)]),
            _ => {}
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(p: Processor, thread: bool, code: &[u8]) -> bool {
        is_checked(p, &[(0x1000, code)], thread, None) == Some(true)
    }

    #[test]
    fn instructions_have_the_right_length() {
        for (wide, code) in [
            (true, &[0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0][..]),            // mov rax, fs:[28h]
            (true, &[0x48, 0xb8, 1, 2, 3, 4, 5, 6, 7, 8]),                           // mov rax, imm64
            (true, &[0x66, 0xc7, 0x44, 0x24, 0x08, 1, 0]),                           // mov word [rsp+8], 1
            (true, &[0xf6, 0x05, 1, 0, 0, 0, 7]),                                    // test byte [rip+1], 7
            (true, &[0xf6, 0xd8]),                                                   // neg al
            (true, &[0xc5, 0xf8, 0x77]),                                             // vzeroupper
            (true, &[0xc4, 0xe3, 0x7d, 0x39, 0xc1, 0x01]),                           // vextracti128 xmm1, ymm0, 1
            (true, &[0x62, 0xf1, 0x7c, 0x48, 0x10, 0x07]),                           // vmovups zmm0, [rdi]
            (true, &[0x0f, 0x3a, 0x0f, 0xc1, 0x08]),                                 // palignr mm0, mm1, 8
            (true, &[0x66, 0x2e, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0]),                  // nop
            (true, &[0x43, 0x8b, 0x04, 0xa5, 0, 0, 0, 0]),                           // mov eax, [r12*4]
            (false, &[0xa1, 0, 0x30, 0x40, 0]),                                      // mov eax, [403000h]
            (false, &[0x62, 0x01]),                                                  // bound eax, [ecx]
            (false, &[0xc5, 0x01]),                                                  // lds eax, [ecx]
            (false, &[0x69, 0x45, 0x08, 1, 2, 3, 4]),                                // imul eax, [ebp+8], 4030201h
        ] {
            assert_eq!(decode(code, 0, wide, true).map(|x| x.length), Some(code.len()), "{code:x?}");
            assert!((0..code.len()).all(|n| decode(&code[..n], 0, wide, true).is_none_or(|x| x.length <= n)), "{code:x?}");
        }
    }

    #[test]
    fn only_a_whole_check_counts() {
        // mov rax, fs:[28h]; mov [rsp+20h], rax; mov rax, fs:[28h]; cmp rax, [rsp+20h]; jne +5; add rsp, 28h; ret; call; int3
        let load = [0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0];
        let store = [0x48, 0x89, 0x44, 0x24, 0x20];
        let end = [0x48, 0x3b, 0x44, 0x24, 0x20, 0x75, 5, 0x48, 0x83, 0xc4, 0x28, 0xc3, 0xe8, 0, 1, 0, 0, 0xcc];
        assert!(found(Processor::X86_64, true, &[&load[..], &store, &load, &end].concat()));
        // Another thread gets the number: mov [rdi+28h], rax
        assert!(!found(Processor::X86_64, true, &[&load[..], &[0x48, 0x89, 0x47, 0x28, 0xc3]].concat()));
        // On Windows, the same place is something else.
        assert!(!found(Processor::X86_64, false, &[&load[..], &store, &load, &end].concat()));

        // mov rax, [rip+...], twice from the same variable, then from two different ones
        let global = |at: usize, variable: u32| [&[0x48, 0x8b, 0x05][..], &(variable - 0x1000 - at as u32 - 7).to_le_bytes()].concat();
        let copy = |second: u32| [&global(0, 0x3000)[..], &store, &global(12, second), &end].concat();
        assert!(found(Processor::X86_64, false, &copy(0x3000)));
        assert!(!found(Processor::X86_64, false, &copy(0x3008)));
        // mov rax, [rip+...]; xor rax, rsp; mov [rsp+20h], rax; mov rcx, [rsp+20h]; xor rcx, rsp; mov rdx, [rip+...]; cmp rdx, rcx; jne; ...
        let mix = [0x48, 0x31, 0xe0];
        let back = [0x48, 0x8b, 0x4c, 0x24, 0x20, 0x48, 0x31, 0xe1];
        let again = [&[0x48, 0x8b, 0x15][..], &(0x3000u32 - 0x1000 - 23 - 7).to_le_bytes()].concat();
        assert!(found(Processor::X86_64, false, &[&global(0, 0x3000)[..], &mix, &store, &back, &again, &[0x48, 0x39, 0xca], &end[5..]].concat()));
        // The same with a call that comes back: the function goes on behind it, and returns.
        let mut back = copy(0x3000);
        *back.last_mut().unwrap() = 0xc3;
        assert!(!found(Processor::X86_64, false, &back));
    }

    #[test]
    fn any_bytes_are_accepted() {
        let mut seed = 0x9e37_79b9_u32;
        let noise: Vec<u8> = (0..1 << 16)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                seed as u8
            })
            .collect();
        for p in [Processor::X86, Processor::X86_64, Processor::Aarch64] {
            for n in (0..64).chain([noise.len() - 1, noise.len()]) {
                is_checked(p, &[(u64::MAX - 8, &noise[..n.min(32)]), (0, &noise[noise.len() - n..])], true, Some(0x1000));
            }
        }
    }
}
