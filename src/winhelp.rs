//! Help files of Windows 3 (`.HLP`): their topics with titles, index words and text.
//!
//! The format is not documented by Microsoft; this follows what M. Winterhoff and P. Burgyan
//! published about it.

use crate::dos::{ansi, u16_at, u32_at};
use crate::ir::{HelpBook, HelpTopic};
use std::collections::BTreeMap;

const MOST_TOPICS: usize = 10_000;
const MOST_BYTES: usize = 64 << 20;

/// `None` if this is not a help file, or one that cannot be read.
pub fn read(data: &[u8]) -> Option<HelpBook> {
    if u32_at(data, 0)? != 0x0003_5f3f {
        return None;
    }
    let files = directory(data)?;
    let file = |name: &str| files.get(name).and_then(|&at| internal(data, at));
    let system = file("|SYSTEM")?;
    if u16_at(system, 0)? != 0x036c {
        return None;
    }
    let (minor, flags) = (u16_at(system, 2)?, u16_at(system, 10)?);
    let mut book = HelpBook::default();
    if minor <= 16 {
        book.title = text(system.get(12..)?);
    } else {
        let mut at = 12;
        while let (Some(kind), Some(size)) = (u16_at(system, at), u16_at(system, at + 2)) {
            let Some(d) = system.get(at + 4..at + 4 + size as usize) else { break };
            match kind {
                1 => book.title = text(d),
                2 => book.copyright = text(d),
                _ => {}
            }
            at += 4 + size as usize;
        }
    }
    let new = minor > 16;
    let packed = new && flags & 0x0c != 0;
    let block = if new && flags & 8 == 0 { 4096 } else { 2048 };
    let phrases = file("|Phrases").and_then(|d| phrases(d, new)).unwrap_or_default();
    let topics = Topics::new(file("|TOPIC")?, block, packed)?;
    let mut starts = Vec::new();
    topics.read(&phrases, new, &mut book.topics, &mut starts);

    // The index names places in the text; each belongs to the topic it is in.
    if let (Some(tree), Some(places)) = (file("|KWBTREE"), file("|KWDATA")) {
        for (word, d) in leaves(tree, true) {
            let (Some(n), Some(from)) = (u16_at(d, 0), u32_at(d, 2)) else { continue };
            for i in 0..n as usize {
                let Some(place) = u32_at(places, from as usize + 4 * i) else { break };
                let Some(t) = starts.partition_point(|s| *s <= place).checked_sub(1) else { continue };
                let words = &mut book.topics[t].keywords;
                if !words.contains(&word) {
                    words.push(word.clone());
                }
            }
        }
    }
    book.topics.retain(|t| t.title.is_some() || !t.text.is_empty());
    Some(book)
}

fn text(d: &[u8]) -> Option<String> {
    let n = d.iter().position(|&c| c == 0).unwrap_or(d.len());
    let t = ansi(&d[..n]).trim().to_string();
    (!t.is_empty()).then_some(t)
}

/// A file inside the file, without its header.
fn internal(data: &[u8], at: usize) -> Option<&[u8]> {
    let used = u32_at(data, at + 4)? as usize;
    data.get(at + 9..data.len().min((at + 9).checked_add(used)?))
}

/// The entries of a sorted tree: a name, and what follows it. The leaves are linked with each other.
fn leaves(tree: &[u8], keyword: bool) -> Vec<(String, &[u8])> {
    let mut out = Vec::new();
    let word = |o: usize| u16_at(tree, o).map(usize::from);
    let (Some(0x293b), Some(size), Some(mut page), Some(levels)) = (word(0), word(4), word(26), word(32)) else { return out };
    let tail = if keyword { 6 } else { 4 };
    let of = |page: usize| tree.get(38 + page * size..tree.len().min(38 + (page + 1) * size));
    for _ in 1..levels.min(16) {
        let Some(p) = of(page).and_then(|p| u16_at(p, 4)) else { return out };
        page = p as usize;
    }
    let mut left = word(30).unwrap_or(0);
    while let Some(p) = of(page).filter(|_| left > 0) {
        left -= 1;
        let mut at = 8;
        for _ in 0..u16_at(p, 2).unwrap_or(0) {
            let Some(n) = p.get(at..).and_then(|r| r.iter().position(|&c| c == 0)) else { break };
            let Some(rest) = p.get(at + n + 1..at + n + 1 + tail) else { break };
            out.push((ansi(&p[at..at + n]), rest));
            at += n + 1 + tail;
        }
        match u16_at(p, 6) {
            Some(next) if next != 0xffff => page = next as usize,
            _ => break,
        }
    }
    out
}

fn directory(data: &[u8]) -> Option<BTreeMap<String, usize>> {
    let tree = internal(data, u32_at(data, 4)? as usize)?;
    Some(leaves(tree, false).into_iter().filter_map(|(n, d)| Some((n, u32_at(d, 0)? as usize))).collect())
}

/// Copies from up to 4096 bytes back, with flags for eight items at a time.
fn unpack(d: &[u8], most: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(&control) = d.get(at) {
        at += 1;
        for bit in 0..8 {
            if out.len() >= most || at >= d.len() {
                return out;
            }
            if control >> bit & 1 == 0 {
                out.push(d[at]);
                at += 1;
            } else {
                let Some(w) = u16_at(d, at).map(usize::from) else { return out };
                at += 2;
                let Some(from) = out.len().checked_sub((w & 0xfff) + 1) else { return out };
                for i in 0..(w >> 12) + 3 {
                    out.push(out[from + i]);
                }
            }
        }
    }
    out
}

/// Frequent words, which the text refers to by number.
fn phrases(d: &[u8], new: bool) -> Option<Vec<Vec<u8>>> {
    let n = u16_at(d, 0)? as usize;
    let table = if new { 8 } else { 4 };
    let offset = |i: usize| u16_at(d, table + 2 * i).map(usize::from);
    let first = offset(0)?;
    let body = d.get(table + 2 * (n + 1)..)?;
    let body = if new { unpack(body, u32_at(d, 4)? as usize & 0xf_ffff) } else { body.to_vec() };
    (0..n).map(|i| Some(body.get(offset(i)?.checked_sub(first)?..offset(i + 1)?.checked_sub(first)?).unwrap_or(&[]).to_vec())).collect()
}

fn expand(d: &[u8], phrases: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(&c) = d.get(i) {
        i += 1;
        if c == 0 || c >= 16 {
            out.push(c);
            continue;
        }
        let Some(&low) = d.get(i) else { break };
        i += 1;
        let which = (c as usize - 1) << 8 | low as usize;
        out.extend(phrases.get(which >> 1).map_or(&[][..], |p| p));
        if which & 1 != 0 {
            out.push(b' ');
        }
    }
    out
}

/// The text of all topics, as if its blocks were not there.
struct Topics {
    blocks: Vec<Vec<u8>>,
    /// Bytes that a block stands for in positions.
    size: usize,
}

const BLOCK_HEADER: usize = 12;
const LINK: usize = 21;

impl Topics {
    fn new(d: &[u8], block: usize, packed: bool) -> Option<Topics> {
        let size = if packed { 0x4000 } else { block };
        let mut total = 0;
        let mut blocks = Vec::new();
        for b in d.chunks(block) {
            let body = b.get(BLOCK_HEADER..).unwrap_or(&[]);
            let body = if packed { unpack(body, size - BLOCK_HEADER) } else { body.to_vec() };
            total += body.len();
            if total > MOST_BYTES {
                return None;
            }
            blocks.push(body);
        }
        Some(Topics { blocks, size })
    }

    /// `n` bytes from a position on, across the ends of blocks.
    fn bytes(&self, position: usize, n: usize) -> Option<Vec<u8>> {
        if n > MOST_BYTES {
            return None;
        }
        let (mut block, mut at) = (position / self.size, (position % self.size).checked_sub(BLOCK_HEADER)?);
        let mut out = Vec::new();
        while out.len() < n {
            let b = self.blocks.get(block)?;
            let some = b.get(at..b.len().min(at + n - out.len()))?;
            out.extend_from_slice(some);
            block += 1;
            at = 0;
        }
        Some(out)
    }

    fn read(&self, phrases: &[Vec<u8>], new: bool, topics: &mut Vec<HelpTopic>, starts: &mut Vec<u32>) {
        let mut at = BLOCK_HEADER;
        let (mut place, mut block) = (0u32, 0);
        let mut steps = 0;
        while let Some(link) = self.bytes(at, LINK) {
            steps += 1;
            if steps > 1_000_000 || topics.len() > MOST_TOPICS {
                break;
            }
            let long = |o: usize| u32_at(&link, o).unwrap_or(0) as usize;
            let (size, unpacked, next, first) = (long(0), long(4), long(12), long(16));
            if at / self.size != block {
                block = at / self.size;
                place = (block as u32) << 15;
            }
            let Some(record) = (size >= first && first >= LINK).then(|| self.bytes(at, size)).flatten() else { break };
            let (commands, words) = (&record[LINK..first], &record[first..]);
            let words = if unpacked > words.len() { expand(words, phrases) } else { words.to_vec() };
            match link[20] {
                2 => {
                    starts.push(place);
                    topics.push(HelpTopic { title: text(&words), ..Default::default() });
                }
                kind @ (0x01 | 0x20 | 0x23) => {
                    if topics.is_empty() {
                        starts.push(place);
                        topics.push(HelpTopic::default());
                    }
                    let mut d = Reader { d: commands, at: 0 };
                    let t = &mut topics.last_mut().unwrap().text;
                    let length = paragraph(&mut d, kind, &words, t);
                    place = place.wrapping_add(length.unwrap_or(0));
                    while t.ends_with([' ', '\t']) {
                        t.pop();
                    }
                    if !t.is_empty() && !t.ends_with('\n') {
                        t.push('\n');
                    }
                }
                _ => {}
            }
            let next = if new { next } else { at + next };
            if next as u32 == u32::MAX || next <= at {
                break;
            }
            at = next;
        }
        for t in topics {
            t.text = t.text.trim().to_string();
        }
    }
}

struct Reader<'a> {
    d: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn byte(&mut self) -> Option<u8> {
        self.at += 1;
        self.d.get(self.at - 1).copied()
    }

    fn word(&mut self) -> Option<u16> {
        self.at += 2;
        u16_at(self.d, self.at - 2)
    }

    /// Numbers take one or two bytes; the lowest bit tells.
    fn short(&mut self) -> Option<u16> {
        let b = self.byte()?;
        Some(if b & 1 == 0 { b as u16 >> 1 } else { (b as u16 | (self.byte()? as u16) << 8) >> 1 })
    }

    /// The same with two or four bytes.
    fn long(&mut self) -> Option<u32> {
        let w = self.word()?;
        Some(if w & 1 == 0 { w as u32 >> 1 } else { (w as u32 | (self.word()? as u32) << 16) >> 1 })
    }

    fn skip(&mut self, n: usize) -> Option<()> {
        self.at = self.at.checked_add(n).filter(|a| *a <= self.d.len())?;
        Some(())
    }
}

/// Appends the text of a paragraph or table. Returns how many characters it counts for positions.
fn paragraph(r: &mut Reader, kind: u8, words: &[u8], out: &mut String) -> Option<u32> {
    let mut parts = words.split(|&c| c == 0);
    let mut length = None;
    let done = formatted(r, kind, &mut parts, out, &mut length);
    if done.is_none() {
        // Unknown formatting. The words are still right.
        for p in parts {
            out.push_str(&ansi(p));
        }
    }
    length
}

fn formatted<'a>(r: &mut Reader, kind: u8, parts: &mut impl Iterator<Item = &'a [u8]>, out: &mut String, length: &mut Option<u32>) -> Option<()> {
    r.long()?;
    if kind != 0x01 {
        *length = Some(r.short()? as u32);
    }
    let table = kind == 0x23;
    if table {
        let columns = r.byte()? as usize;
        if matches!(r.byte()?, 0 | 2) {
            r.skip(2)?;
        }
        r.skip(4 * columns)?;
    }
    let mut first = true;
    loop {
        if table {
            if r.word()? == 0xffff {
                break;
            }
            r.skip(3)?;
            if !first {
                out.push('\t');
            }
        } else if !first {
            break;
        }
        first = false;
        r.skip(4)?;
        let bits = r.word()?;
        if bits & 1 != 0 {
            r.long()?;
        }
        for bit in 1..7 {
            if bits >> bit & 1 != 0 {
                r.short()?;
            }
        }
        if bits & 0x0100 != 0 {
            r.skip(3)?;
        }
        if bits & 0x0200 != 0 {
            // How many tab stops there are is a signed number.
            for _ in 0..r.short()?.checked_sub(0x40).unwrap_or(0) {
                if r.short()? & 0x4000 != 0 {
                    r.short()?;
                }
            }
        }
        loop {
            if let Some(p) = parts.next() {
                out.push_str(&ansi(p));
            }
            match r.byte()? {
                0xff => break,
                0x20 => r.skip(4)?,
                0x21 | 0x80 => r.skip(2)?,
                0x81 | 0x82 => out.push('\n'),
                0x83 => out.push('\t'),
                0x86..=0x88 => {
                    let what = r.byte()?;
                    let n = r.long()?.checked_sub(0x4000)? as usize;
                    out.push_str("[picture]");
                    if what == 0x22 {
                        let before = r.at;
                        r.short()?;
                        r.skip(n.checked_sub(r.at - before)?)?;
                    } else {
                        r.skip(n)?;
                    }
                }
                0x89 => {}
                0x8b => out.push(' '),
                0x8c => out.push('-'),
                0xc8 | 0xcc | 0xea | 0xeb | 0xee | 0xef => {
                    let n = r.word()? as usize;
                    r.skip(n)?;
                }
                0xe0..=0xe3 | 0xe6 | 0xe7 => r.skip(4)?,
                _ => return None,
            }
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_is_put_together_from_phrases_and_copies() {
        assert_eq!(unpack(&[0b0000_1000, b'a', b'b', b'c', 2, 0x30], 100), b"abcabcabc");
        assert_eq!(unpack(&[0xff, 5, 0], 100), b"");
        let known = [b"Windows".to_vec(), b"help".to_vec()];
        assert_eq!(expand(&[1, 1, 1, 2, b'!'], &known), b"Windows help!");

        // A line, a link to a topic, another line.
        let mut c = vec![0, 0, 20, 0, 0, 0, 0, 0, 0];
        c.extend([0xe3, 1, 2, 3, 4, 0x89, 0x81, 0x82, 0xff]);
        let mut out = String::new();
        let n = paragraph(&mut Reader { d: &c, at: 0 }, 0x20, b"See \0Files\0.\0More\0", &mut out);
        assert_eq!((out.as_str(), n), ("See Files.\nMore\n", Some(10)));
        // Formatting that is not understood does not lose words.
        c[9] = 0x55;
        out.clear();
        paragraph(&mut Reader { d: &c, at: 0 }, 0x20, b"See \0Files\0", &mut out);
        assert_eq!(out, "See Files");
    }

    #[test]
    fn other_and_damaged_files_are_refused() {
        assert_eq!(read(b"MZ"), None);
        let mut d = vec![0x3f, 0x5f, 3, 0];
        d.resize(200, 0xff);
        assert_eq!(read(&d), None);
        d[4..8].copy_from_slice(&[16, 0, 0, 0]);
        assert_eq!(read(&d), None);
    }
}
