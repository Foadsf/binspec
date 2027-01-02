//! Archives and large compressed blocks inside programs, in a section or behind the last one.
//!
//! The files of a `tar.gz`, `tar.xz`, `tar` or `zip` are listed, opened and written; `zstd`, `bzip2`,
//! `7z`, `cab` and `rar` are only called by their name. Such data comes from anywhere, and a header can
//! stand there by chance: nothing is listed that was not read to its end and checked, and all reading
//! for one program shares a limit (`work`), which a file made to waste time reaches within seconds.

use anyhow::{bail, ensure, Context, Result};
use memchr::memmem;
use miniz_oxide::inflate::core::{decompress, DecompressorOxide};
use miniz_oxide::inflate::TINFLStatus;
use object::{BinaryFormat, Object, ObjectSection, ObjectSegment, SectionKind};
use std::collections::BTreeSet;
use std::io::{self, copy, sink, Read};
use std::path::{Path, PathBuf};

const WINDOW: usize = 4096;
/// A block hides the program that matters from this size on, if it also is half of the file.
const MIN_BLOCK: usize = 32 << 10;
const MIN_ENTROPY: f64 = 7.5;
const MAX_FILES: usize = 65_535;
const MAX_UNPACKED: u64 = 1 << 30;
const MAX_XZ_MEMORY: u64 = 64 << 20;
const DICT: usize = 32 << 10;
/// What looking at one possible header costs, in bytes of work.
const TRY: u64 = 16 << 10;

const CRC: [[u32; 256]; 8] = {
    let mut t = [[0u32; 256]; 8];
    let mut i = 0;
    while i < 256 {
        let (mut c, mut j) = (i as u32, 0);
        while j < 8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xedb8_8320 } else { c >> 1 };
            j += 1;
        }
        t[0][i] = c;
        i += 1;
    }
    let mut i = 256;
    while i < 8 * 256 {
        let c = t[i / 256 - 1][i % 256];
        t[i / 256][i % 256] = (c >> 8) ^ t[0][(c & 0xff) as usize];
        i += 1;
    }
    t
};

/// CRC-32 of the data so far (`c`, 0 at the start) and `data`.
fn crc32(c: u32, data: &[u8]) -> u32 {
    let mut c = !c;
    let mut eights = data.chunks_exact(8);
    for b in &mut eights {
        let low = c ^ u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        c = (0..4).fold(0, |x, i| x ^ CRC[7 - i][(low >> (8 * i) & 0xff) as usize] ^ CRC[3 - i][usize::from(b[4 + i])]);
    }
    !eights.remainder().iter().fold(c, |c, b| (c >> 8) ^ CRC[0][((c ^ u32::from(*b)) & 0xff) as usize])
}

fn field<const N: usize>(b: &[u8], at: usize) -> Option<[u8; N]> {
    b.get(at..at.checked_add(N)?)?.try_into().ok()
}
fn u16_le(b: &[u8], at: usize) -> Option<usize> {
    field(b, at).map(|x| usize::from(u16::from_le_bytes(x)))
}
fn u32_le(b: &[u8], at: usize) -> Option<usize> {
    field(b, at).map(|x| u32::from_le_bytes(x) as usize)
}
fn u16_be(b: &[u8], at: usize) -> Option<usize> {
    field(b, at).map(|x| usize::from(u16::from_be_bytes(x)))
}
fn u32_be(b: &[u8], at: usize) -> Option<usize> {
    field(b, at).map(|x| u32::from_be_bytes(x) as usize)
}

fn spend(work: &mut u64, n: u64) -> io::Result<()> {
    let left = work.checked_sub(n);
    *work = left.unwrap_or(0);
    left.map(|_| ()).ok_or_else(|| io::Error::other("the archive is too large or made to waste time"))
}

/// Enough for an archive at the limit, or for a few that turn out to be damaged.
fn all_work(data: &[u8]) -> u64 {
    MAX_UNPACKED * 3 / 2 + 8 * data.len() as u64
}

// ---- names ----

/// `name` from an archive, with `/` between its parts and without empty ones and `.`.
fn tidy(name: &str) -> String {
    let name = name.replace('\\', "/");
    let parts: Vec<&str> = name.split('/').filter(|p| !matches!(*p, "" | ".")).collect();
    format!("{}{}", if name.starts_with('/') { "/" } else { "" }, parts.join("/"))
}

/// `name` as a path that stays where it is put. Windows gives some names a meaning of their own.
fn inside(name: &str, windows: bool) -> Option<PathBuf> {
    const DEVICES: [&str; 6] = ["con", "prn", "aux", "nul", "conin$", "conout$"];
    let drive = name.as_bytes().get(1) == Some(&b':');
    if drive || name.chars().any(char::is_control) {
        return None;
    }
    let ok = |part: &str| {
        let stem = part.split('.').next().unwrap_or("").trim_end().to_lowercase();
        let port = (stem.starts_with("com") || stem.starts_with("lpt")) && stem.chars().count() == 4 && stem.ends_with(char::is_numeric);
        let special = part.contains(':') || part.ends_with(['.', ' ']) || port || DEVICES.contains(&stem.as_str());
        !matches!(part, "" | "." | "..") && !(windows && special)
    };
    name.split('/').all(ok).then(|| name.split('/').collect())
}

/// Where the files go. An error if one would leave the directory or replace another one.
fn destinations<'a>(names: impl Iterator<Item = &'a str>, windows: bool, ignore_case: bool) -> Result<Vec<PathBuf>> {
    let (mut files, mut dirs, mut out) = (BTreeSet::new(), BTreeSet::new(), Vec::new());
    for name in names {
        out.push(inside(name, windows).with_context(|| format!("{name:?} cannot be written inside of the directory"))?);
        let key = if ignore_case { name.to_lowercase() } else { name.to_string() };
        let mut parents = Vec::new();
        let mut p = key.as_str();
        while let Some((dir, _)) = p.rsplit_once('/') {
            parents.push(dir.to_string());
            p = dir;
        }
        let taken = dirs.contains(&key) || parents.iter().any(|d| files.contains(d));
        dirs.extend(parents);
        ensure!(files.insert(key) && !taken, "the archive has more than one file for the place {name:?}");
    }
    Ok(out)
}

// ---- reading ----

/// Where the compressed data behind the header of a gzip file starts.
fn gzip_header(b: &[u8]) -> Option<usize> {
    if !b.starts_with(&[0x1f, 0x8b, 8]) || b.len() < 18 || b[3] & 0xe0 != 0 {
        return None;
    }
    let mut at = 10;
    if b[3] & 4 != 0 {
        at += 2 + u16_le(b, at)?;
    }
    for text in [8, 16] {
        if b[3] & text != 0 {
            at += b.get(at..)?.iter().take(WINDOW).position(|x| *x == 0)? + 1;
        }
    }
    Some(at + usize::from(b[3] & 2)).filter(|at| *at < b.len())
}

/// Unpacks a gzip file, also one in several parts, and checks the sums of all parts.
struct Gunzip<'a> {
    data: &'a [u8],
    at: usize,
    state: Box<DecompressorOxide>,
    dict: Box<[u8; DICT]>,
    /// What of `dict` is still to be given out.
    ready: std::ops::Range<usize>,
    sum: u32,
    size: u32,
    /// The present part is finished.
    done: bool,
    /// What follows the present part does not belong to the file.
    last: bool,
    work: &'a mut u64,
}

impl<'a> Gunzip<'a> {
    fn new(data: &'a [u8], work: &'a mut u64) -> Option<Self> {
        let at = gzip_header(data)?;
        Some(Self { data, at, state: Box::default(), dict: Box::new([0; DICT]), ready: 0..0, sum: 0, size: 0, done: false, last: false, work })
    }
}

impl Read for Gunzip<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let damaged = || io::Error::other("the gzip data is damaged");
        while self.ready.is_empty() {
            if self.done {
                match gzip_header(&self.data[self.at..]) {
                    Some(n) if !self.last => self.at += n,
                    _ => return Ok(0),
                }
                (*self.state, self.sum, self.size, self.done) = (DecompressorOxide::new(), 0, 0, false);
            }
            let from = self.ready.end % DICT;
            let (status, used, made) = decompress(&mut self.state, &self.data[self.at..], &mut self.dict[..], from, 0);
            spend(self.work, used as u64 * 4 + made as u64)?;
            self.at += used;
            self.ready = from..from + made;
            self.sum = crc32(self.sum, &self.dict[self.ready.clone()]);
            self.size = self.size.wrapping_add(made as u32);
            match status {
                TINFLStatus::Done => {
                    let sums = (u32_le(self.data, self.at), u32_le(self.data, self.at + 4));
                    if sums != (Some(self.sum as usize), Some(self.size as usize)) {
                        return Err(damaged());
                    }
                    self.at += 8;
                    self.done = true;
                }
                TINFLStatus::HasMoreOutput if used + made > 0 => {}
                _ => return Err(damaged()),
            }
        }
        let n = buf.len().min(self.ready.len());
        buf[..n].copy_from_slice(&self.dict[self.ready.start..self.ready.start + n]);
        self.ready.start += n;
        Ok(n)
    }
}

struct Meter<'a, R> {
    inner: R,
    price: u64,
    work: &'a mut u64,
}

impl<R: Read> Read for Meter<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        spend(self.work, n as u64 * self.price)?;
        Ok(n)
    }
}

// ---- tar ----

#[derive(Default)]
struct Listing {
    files: Vec<(String, u64)>,
    links: usize,
}

/// What to do with the contents of the file with this number.
type Visit<'a> = &'a mut dyn FnMut(usize, &mut dyn Read) -> Result<()>;

fn octal(b: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(b.split(|b| *b == 0).next()?).ok()?.trim();
    if text.is_empty() { Some(0) } else { u64::from_str_radix(text, 8).ok() }
}

/// The size in the header of a file in a tar, if the header is right.
fn tar_size(h: &[u8; 512]) -> Option<u64> {
    if &h[257..262] != b"ustar" {
        return None;
    }
    let sum: u64 = h.iter().enumerate().map(|(i, b)| if (148..156).contains(&i) { 32 } else { u64::from(*b) }).sum();
    octal(&h[148..156]).filter(|s| *s == sum).and_then(|_| octal(&h[124..136]))
}

/// The records `length key=value\n` in front of a file with a long name or size.
fn pax(mut b: &[u8], name: &mut Option<String>, size: &mut Option<u64>) -> Option<()> {
    while let Some(space) = b.iter().position(|b| *b == b' ') {
        let n: usize = std::str::from_utf8(&b[..space]).ok()?.parse().ok()?;
        let record = String::from_utf8_lossy(b.get(space + 1..n.checked_sub(1)?)?);
        match record.split_once('=')? {
            ("path", x) => *name = Some(x.to_string()),
            ("size", x) => *size = Some(x.parse().ok()?),
            _ => {}
        }
        b = b.get(n..)?;
    }
    Some(())
}

/// Reads a tar up to its end and returns whether it has an end mark.
fn read_tar(r: &mut dyn Read, visit: Visit<'_>) -> Result<(Listing, bool)> {
    let text = |b: &[u8]| String::from_utf8_lossy(b.split(|b| *b == 0).next().unwrap_or_default()).into_owned();
    let (mut l, mut total) = (Listing::default(), 0);
    let (mut long_name, mut long_size) = (None, None);
    loop {
        let (mut h, mut have) = ([0u8; 512], 0);
        while have < 512 {
            match r.read(&mut h[have..])? {
                0 => break,
                n => have += n,
            }
        }
        if have == 0 || h == [0; 512] {
            return Ok((l, have == 512));
        }
        let mut size = tar_size(&h).filter(|_| have == 512).context("not a tar")?;
        let kind = h[156];
        if !matches!(kind, b'x' | b'g' | b'L' | b'K') {
            size = long_size.take().unwrap_or(size);
        }
        if kind == b'1' {
            size = 0; // the size of the file that the link names
        }
        ensure!(size <= MAX_UNPACKED, "a file in the archive is too large");
        let mut body = (&mut *r).take(size);
        match kind {
            b'x' | b'L' => {
                ensure!(size <= 1 << 20, "a name in the archive is too long");
                let mut b = Vec::new();
                body.read_to_end(&mut b)?;
                if kind == b'L' {
                    long_name = Some(text(&b));
                } else {
                    pax(&b, &mut long_name, &mut long_size).context("the extended header is damaged")?;
                }
            }
            b'g' | b'K' => {}
            b'0' | b'7' | 0 => {
                // The older format of GNU keeps times where the newer one has the start of the name.
                let start = if h[262] == 0 { text(&h[345..500]) } else { String::new() };
                let short = || if start.is_empty() { text(&h[..100]) } else { format!("{start}/{}", text(&h[..100])) };
                let raw = long_name.take().unwrap_or_else(short);
                if !raw.ends_with('/') {
                    total += size;
                    ensure!(l.files.len() < MAX_FILES && total <= MAX_UNPACKED, "the archive is too large");
                    l.files.push((tidy(&raw), size));
                    visit(l.files.len() - 1, &mut body)?;
                }
            }
            b'S' => bail!("a file with holes"),
            _ => {
                l.links += usize::from(matches!(kind, b'1' | b'2'));
                long_name = None;
            }
        }
        copy(&mut body, &mut sink())?;
        ensure!(body.limit() == 0, "the archive ends early");
        let pad = size.next_multiple_of(512) - size;
        ensure!(copy(&mut (&mut *r).take(pad), &mut sink())? == pad, "the archive ends early");
    }
}

fn xz_header(b: &[u8]) -> bool {
    b.starts_with(b"\xfd7zXZ\0\0") && b.get(6..8).is_some_and(|f| u32_le(b, 8) == Some(crc32(0, f) as usize))
}

/// Reads the archive at the start of `data` to its end and returns its length too.
fn open_tar(format: &str, data: &[u8], work: &mut u64, visit: Visit<'_>) -> Result<(Listing, usize)> {
    spend(work, TRY)?;
    let mut rest = data;
    let (list, length) = match format {
        "tar.gz" => {
            let mut r = Gunzip::new(data, work).context("not gzip")?;
            let (l, _) = read_tar(&mut r, visit)?;
            r.last = true;
            copy(&mut r, &mut sink())?;
            (l, r.at)
        }
        "tar.xz" => {
            ensure!(xz_header(data), "not xz");
            spend(work, data.len() as u64 / 4)?;
            ensure!(crate::image::xz_memory(data).is_some_and(|m| m <= MAX_XZ_MEMORY), "the xz data is damaged or asks for too much memory");
            let mut r = Meter { inner: lzma_rust2::XzReader::new(&mut rest, false), price: 3, work };
            let (l, _) = read_tar(&mut r, visit)?;
            copy(&mut r, &mut sink())?;
            drop(r);
            (l, data.len() - rest.len())
        }
        _ => {
            let (l, ended) = read_tar(&mut Meter { inner: &mut rest, price: 1, work }, visit)?;
            ensure!(ended, "the tar has no end");
            (l, data.len() - rest.len())
        }
    };
    ensure!(!list.files.is_empty(), "the archive has no files");
    Ok((list, length))
}

// ---- zip ----

struct ZipFile {
    at: usize,
    packed: usize,
    deflated: bool,
    sum: u32,
}

/// The zip that ends with the record at `end` of `b`: its files, where it starts and where it ends.
fn read_zip(b: &[u8], end: usize, work: &mut u64) -> Option<(Listing, Vec<ZipFile>, usize, usize)> {
    let (count, size, offset) = (u16_le(b, end + 10)?, u32_le(b, end + 12)?, u32_le(b, end + 16)?);
    let after = end + 22 + u16_le(b, end + 20)?;
    if u32_le(b, end + 4)? != 0 || u16_le(b, end + 8)? != count || after > b.len() {
        return None;
    }
    spend(work, TRY + size as u64).ok()?;
    let list = end.checked_sub(size)?;
    // Offsets count from the start of the zip or from the start of the whole file, so that `base` may be negative.
    let base = list as i64 - offset as i64;
    let (mut l, mut files, mut total) = (Listing::default(), Vec::new(), 0);
    let (mut at, mut start) = (list, list);
    for _ in 0..count {
        let h = b.get(at..end)?;
        let (flags, method, sum, packed, size) = (u16_le(h, 8)?, u16_le(h, 10)?, u32_le(h, 16)?, u32_le(h, 20)?, u32_le(h, 24)?);
        let name = h.get(46..46 + u16_le(h, 28)?)?;
        let next = 46 + name.len() + u16_le(h, 30)? + u16_le(h, 32)?;
        let first = usize::try_from(base + u32_le(h, 42)? as i64).ok().filter(|x| *x < list)?;
        let data = first + 30 + u16_le(b, first + 26)? + u16_le(b, first + 28)?;
        if !h.starts_with(b"PK\x01\x02") || next > h.len() || !b[first..].starts_with(b"PK\x03\x04") || data + packed > list {
            return None;
        }
        if flags & 1 != 0 || !matches!(method, 0 | 8) || u16_le(b, first + 8)? != method || (method == 0 && packed != size) {
            return None;
        }
        start = start.min(first);
        at += next;
        // The upper half of the attributes is the file mode, if the zip comes from Unix.
        if h[5] == 3 && u16_le(h, 40)? & 0o170_000 == 0o120_000 {
            l.links += 1;
        } else if !matches!(name.last(), None | Some(b'/' | b'\\')) {
            total += size as u64;
            l.files.push((tidy(&String::from_utf8_lossy(name)), size as u64));
            files.push(ZipFile { at: data, packed, deflated: method == 8, sum: sum as u32 });
        }
    }
    (at == end && !files.is_empty() && total <= MAX_UNPACKED).then_some((l, files, start, after))
}

// ---- an archive in a program ----

pub struct Archive<'a> {
    pub format: &'static str,
    /// From where it starts to its end, or to the end of the section.
    data: &'a [u8],
    offset: usize,
    size: usize,
    place: String,
    list: Listing,
    zip: Vec<ZipFile>,
    work: u64,
}

impl Archive<'_> {
    fn zip_file(&self, i: usize) -> Result<Vec<u8>> {
        let ((name, size), f) = (&self.list.files[i], &self.zip[i]);
        let raw = &self.data[f.at..f.at + f.packed];
        let out = if f.deflated { miniz_oxide::inflate::decompress_to_vec_with_limit(raw, *size as usize).unwrap_or_default() } else { raw.to_vec() };
        ensure!(out.len() as u64 == *size && crc32(0, &out) == f.sum, "{name:?} is damaged");
        Ok(out)
    }

    fn each(&self, visit: Visit<'_>) -> Result<()> {
        if self.format != "zip" {
            return open_tar(self.format, self.data, &mut self.work.clone(), visit).map(|_| ());
        }
        (0..self.zip.len()).try_for_each(|i| visit(i, &mut self.zip_file(i)?.as_slice()))
    }

    /// The contents of the file called `name`; the last part of its path is enough if no other file has it.
    pub fn member(&self, name: &str) -> Result<Vec<u8>> {
        let want = tidy(name);
        let find = |same: &dyn Fn(&str) -> bool| -> Vec<usize> { (0..self.list.files.len()).filter(|i| same(&self.list.files[*i].0)).collect() };
        let mut found = find(&|n| n == want);
        if found.is_empty() {
            found = find(&|n| n.rsplit('/').next() == Some(&want));
            ensure!(found.len() < 2, "several files in the archive are called {name:?}; give the whole path");
        }
        // Of several with the same path the last one counts, as if they were unpacked.
        let i = *found.last().with_context(|| format!("the archive in the program has no file {name:?}"))?;
        if self.format == "zip" {
            return self.zip_file(i);
        }
        let mut out = Vec::new();
        self.each(&mut |k, r| if k == i { r.read_to_end(&mut out).map(|_| ()).context("the archive is damaged") } else { Ok(()) })?;
        Ok(out)
    }

    /// Writes all files to a directory and says what was done.
    pub fn write(&self, to: &Path) -> Result<String> {
        let names = self.list.files.iter().map(|(n, _)| n.as_str());
        let paths = destinations(names, cfg!(windows), cfg!(any(windows, target_os = "macos")))?;
        let mut written = Vec::new();
        let result = self.each(&mut |i, r| {
            let path = to.join(&paths[i]);
            if let Some(d) = path.parent() {
                std::fs::create_dir_all(d).with_context(|| format!("cannot create '{}'", d.display()))?;
            }
            let failed = || format!("cannot write '{}'", path.display());
            let mut f = std::fs::File::create(&path).with_context(failed)?;
            written.push(path.clone());
            copy(r, &mut f).with_context(failed)?;
            Ok(())
        });
        if result.is_err() {
            for path in written {
                let _ = std::fs::remove_file(path);
            }
        }
        result.map(|()| format!("{} written to '{}'", self.count(), to.display()))
    }

    fn count(&self) -> String {
        let n = |n: usize, what: &str| format!("{n} {what}{}", if n == 1 { "" } else { "s" });
        let links = if self.list.links > 0 { format!(" (without {})", n(self.list.links, "link")) } else { String::new() };
        n(self.list.files.len(), "file") + &links
    }
}

/// A part of the file that is looked at on its own.
struct Region<'a> {
    name: String,
    at: usize,
    data: &'a [u8],
}

impl Region<'_> {
    fn place(&self, at: usize) -> String {
        let at = self.at + at;
        if self.name.is_empty() { format!("behind the last section at offset {at:#x}") } else { format!("in section '{}' at offset {at:#x}", self.name) }
    }
}

/// The signature of a Windows program, which lies behind the last section.
fn signature(data: &[u8]) -> Option<(usize, usize)> {
    let pe = u32_le(data, 0x3c)?;
    let directories = pe.checked_add(match u16_le(data, pe.checked_add(24)?)? {
        0x10b => 120,
        0x20b => 136,
        _ => return None,
    })?;
    let (at, size) = (u32_le(data, directories + 32)?, u32_le(data, directories + 36)?);
    (u32_le(data, directories - 4)? > 4 && at > 0).then(|| (at, at.saturating_add(size)))
}

/// The end of the two tables of an ELF file, of which one usually lies behind the last section.
fn elf_tables(data: &[u8]) -> usize {
    let wide = data.get(4) == Some(&2);
    let big = data.get(5) == Some(&2);
    let number = |at: usize, n: usize| {
        let b = data.get(at..at + n).unwrap_or_default();
        b.iter().enumerate().fold(0usize, |v, (i, x)| v | usize::from(*x) << (8 * if big { b.len() - 1 - i } else { i }))
    };
    let end = |at: usize, count: usize| {
        let end = number(at, if wide { 8 } else { 4 }).saturating_add(number(count, 2) * number(count + 2, 2));
        if end <= data.len() { end } else { 0 }
    };
    if wide { end(32, 54).max(end(40, 58)) } else { end(28, 42).max(end(32, 46)) }
}

/// The sections without those for debuggers, and what follows them. No byte is in two regions.
fn regions(data: &[u8]) -> Vec<Region<'_>> {
    let Ok(f) = object::File::parse(data) else { return Vec::new() };
    let range = |(at, size): (u64, u64)| {
        let (at, end) = (usize::try_from(at).ok()?, usize::try_from(at.checked_add(size)?).ok()?);
        (end <= data.len()).then_some((at, end))
    };
    let debug = |s: &str, kind| kind == SectionKind::Debug || [".debug_", ".zdebug_", "__debug_", "__zdebug_", ".gnu_debugdata"].iter().any(|p| s.starts_with(p));
    let mut found: Vec<(usize, usize, Option<String>)> = Vec::new();
    for s in f.sections() {
        let name = s.name().unwrap_or("?");
        found.extend(s.file_range().and_then(range).map(|(at, end)| (at, end, (!debug(name, s.kind())).then(|| name.to_string()))));
    }
    let stripped = found.is_empty();
    let segments: Vec<_> = f.segments().filter_map(|s| range(s.file_range())).collect();
    let mut last = segments.iter().map(|s| s.1).chain(found.iter().map(|s| s.1)).max().unwrap_or(0);
    if stripped {
        found.extend(segments.into_iter().map(|(at, end)| (at, end, Some("?".into()))));
    }
    if f.format() == BinaryFormat::Elf {
        last = last.max(elf_tables(data));
    }
    if let Some((at, end)) = Some(data).filter(|_| f.format() == BinaryFormat::Pe).and_then(signature) {
        found.push((last, at, Some(String::new())));
        last = last.max(end);
    }
    found.push((last, data.len(), Some(String::new())));
    found.sort_by_key(|x| (x.0, std::cmp::Reverse(x.1)));
    let (mut out, mut from) = (Vec::new(), 0);
    for (at, end, name) in found {
        let (at, end) = (at.max(from), end.min(data.len()));
        if at < end {
            from = end;
            out.extend(name.map(|name| Region { name, at, data: &data[at..end] }));
        }
    }
    out
}

/// The largest archive in a region.
fn find_in<'a>(r: &Region<'a>, work: &mut u64) -> Option<Archive<'a>> {
    let mut best: Option<Archive<'a>> = None;
    let ends: Vec<usize> = memmem::find_iter(r.data, b"PK\x05\x06\0\0\0\0").collect();
    for end in ends.into_iter().rev() {
        if let Some((list, zip, at, after)) = read_zip(r.data, end, work) {
            best = Some(Archive { format: "zip", data: r.data, offset: r.at + at, size: after - at, place: r.place(at), list, zip, work: 0 });
            break;
        }
        if *work == 0 {
            return None;
        }
    }
    // A plain tar comes first: what is inside of it need not be looked at any more.
    for (format, mark, before) in [("tar", &b"ustar"[..], 257), ("tar.gz", b"\x1f\x8b\x08", 0), ("tar.xz", b"\xfd7zXZ\0", 0)] {
        let mut from = 0;
        while let Some(hit) = memmem::find(r.data.get(from..).unwrap_or_default(), mark).map(|x| x + from) {
            from = hit + 1;
            let Some(at) = hit.checked_sub(before) else { continue };
            if let Some(b) = best.as_ref().filter(|b| (b.offset..b.offset + b.size).contains(&(r.at + at)) && !(format == "tar" && b.format == "zip")) {
                from = b.offset + b.size - r.at + before;
                continue;
            }
            if let Ok((list, size)) = open_tar(format, &r.data[at..], work, &mut |_, _| Ok(())) {
                from = at + size + before;
                if best.as_ref().is_none_or(|b| b.size < size) {
                    best = Some(Archive { format, data: &r.data[at..], offset: r.at + at, size, place: r.place(at), list, zip: Vec::new(), work: 0 });
                }
            }
            if *work == 0 {
                return best;
            }
        }
    }
    best
}

/// The largest archive in a program.
pub fn find(data: &[u8]) -> Option<Archive<'_>> {
    find_among(&regions(data), data, &mut all_work(data))
}

fn find_among<'a>(regions: &[Region<'a>], data: &[u8], work: &mut u64) -> Option<Archive<'a>> {
    let best = regions.iter().filter_map(|r| find_in(r, work)).max_by_key(|a| a.size)?;
    Some(Archive { work: all_work(data), ..best })
}

// ---- compressed blocks ----

/// The length of the picture, font, sound or document at the start of `b`.
/// `open`: also of the kinds that do not say where they end; then it is all of `b`.
fn media(b: &[u8], open: bool) -> Option<usize> {
    let sfnt = || {
        let n = u16_be(b, 4).filter(|n| (4..=64).contains(n))?;
        (u16_be(b, 6)? == 16 << n.ilog2()).then_some(())?;
        (0..n).try_fold(12 + 16 * n, |end, i| Some(end.max(u32_be(b, 20 + 16 * i)? + u32_be(b, 24 + 16 * i)?)))
    };
    let length = match b {
        [0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n', ..] => {
            let mut at = 8;
            loop {
                let (size, kind) = (u32_be(b, at)?, field::<4>(b, at + 4)?);
                at += 12 + size;
                if &kind == b"IEND" {
                    break at;
                }
            }
        }
        [0xff, 0xd8, 0xff, 0xdb | 0xe0..=0xef, ..] => {
            let mut at = 2;
            while *b.get(at)? == 0xff && !matches!(b.get(at + 1)?, 0xd9 | 0xda) {
                at += 2 + u16_be(b, at + 2)?;
            }
            at + memmem::find(b.get(at..)?, b"\xff\xd9")? + 2
        }
        [b'w', b'O', b'F', b'F' | b'2', ..] => u32_be(b, 8).filter(|n| *n >= 44)?,
        [b'R', b'I', b'F', b'F', _, _, _, _, b'W' | b'A', b'E' | b'A' | b'V', b'B' | b'V' | b'I', b'P' | b'E' | b' ', ..] => u32_le(b, 4)? + 8,
        [b'O', b'T', b'T', b'O', ..] | [0, 1, 0, 0, ..] => sfnt()?,
        _ => {
            const KINDS: [&[u8]; 7] = [b"ttcf", b"GIF87a", b"GIF89a", b"OggS", b"fLaC", b"%PDF-", b"\x1a\x45\xdf\xa3"];
            let known = KINDS.iter().any(|k| b.starts_with(k)) || b.get(4..8) == Some(b"ftyp") && u32_be(b, 0).is_some_and(|n| n <= 64);
            (open && known).then_some(b.len())?
        }
    };
    (length <= b.len()).then_some(length)
}

/// Whether most of `b`, a window of other data and then a block, is pictures, fonts and the like.
fn mostly_media(b: &[u8]) -> bool {
    let (mut at, mut other, mut tries) = (0, 0, 64);
    while at < b.len() {
        // Every kind starts with one of these bytes, or with the upper half of a small number.
        let n = if matches!(b[at], 0 | 0x1a | 0x89 | 0xff | b'%' | b'G' | b'O' | b'R' | b'f' | b't' | b'w') { media(&b[at..], at <= 2 * WINDOW) } else { None };
        if n.is_none() {
            other += 1;
            // These two are read on to the end of the file if they are not real.
            tries -= i32::from(b[at..].starts_with(b"\x89PNG\r\n\x1a\n") || b[at..].starts_with(b"\xff\xd8\xff"));
            if other > b.len() / 4 || tries == 0 {
                return false;
            }
        }
        at += n.unwrap_or(1);
    }
    true
}

/// The format of the compressed data that starts with `b`.
fn format_of(b: &[u8], work: &mut u64) -> Option<&'static str> {
    let is = |x: &[u8]| b.starts_with(x);
    Some(match () {
        () if is(b"BZh") && b.get(4..10) == Some(b"1AY&SY") => "bzip2",
        () if is(b"\x28\xb5\x2f\xfd") && b.get(4)? & 8 == 0 => "zstd",
        () if is(b"7z\xbc\xaf\x27\x1c\0") && u32_le(b, 8)? == crc32(0, b.get(12..32)?) as usize => "7z",
        () if is(b"MSCF\0\0\0\0") && b.get(24..26)? == [3, 1] => "cab",
        () if is(b"Rar!\x1a\x07\0") || is(b"Rar!\x1a\x07\x01\0") => "rar",
        () if xz_header(b) => "xz",
        () if is(b"\x1f\x8b\x08") => {
            spend(work, TRY).ok()?;
            Gunzip::new(b, work)?.take(1024).read_to_end(&mut Vec::new()).ok().map(|_| "gzip")?
        }
        () => return None,
    })
}

struct Block {
    at: usize,
    size: usize,
    place: String,
    format: Option<&'static str>,
}

/// The largest compressed or encrypted block, if it is half of the file.
fn large_block(data: &[u8], regions: &[Region<'_>], archive: Option<&Archive<'_>>, work: &mut u64) -> Option<Block> {
    let least = MIN_BLOCK.max(data.len().div_ceil(2));
    // Only one region can hold half of the file, or two that are equal.
    let (r, from, size) = regions.iter().filter(|r| r.data.len() >= least).find_map(|r| {
        let (mut from, mut best) = (0, (0, 0));
        for (i, w) in r.data.chunks(WINDOW).enumerate() {
            let end = i * WINDOW + w.len();
            if w.len() < 512 || crate::blob::entropy(w) < MIN_ENTROPY {
                from = end;
            } else if end - from > best.1 {
                best = (from, end - from);
            }
        }
        (best.1 >= least).then_some((r, best.0, best.1))
    })?;
    let (at, end) = (r.at + from, r.at + from + size);
    if let Some(a) = archive.filter(|a| 2 * end.min(a.offset + a.size).saturating_sub(at.max(a.offset)) >= size) {
        return Some(Block { at: a.offset, size: a.size, place: a.place.clone(), format: Some(a.format) });
    }
    if mostly_media(&r.data[from.saturating_sub(WINDOW)..from + size]) {
        return None;
    }
    let near = from.saturating_sub(WINDOW)..(from + 4 * WINDOW).min(r.data.len());
    let named = near.clone().find_map(|i| format_of(&r.data[i..], work).map(|f| (i, f)));
    let start = named.map_or(from, |(i, _)| i);
    Some(Block { at: r.at + start, size: from + size - start, place: r.place(start), format: named.map(|(_, f)| f) })
}

pub struct Inspection {
    pub notes: Vec<String>,
    pub members: Vec<(String, u64)>,
    /// What hides the program that matters.
    pub opaque: Option<String>,
}

/// What a program carries: an archive, a large compressed block, or nothing.
pub fn inspect(data: &[u8]) -> Inspection {
    let (regions, mut work) = (regions(data), all_work(data));
    let archive = find_among(&regions, data, &mut work);
    let block = large_block(data, &regions, archive.as_ref(), &mut work);
    let size = |n: usize| format!("{n} bytes, {}% of the file", n as u64 * 100 / data.len().max(1) as u64);
    let mut notes = Vec::new();
    if let Some(a) = &archive {
        notes.push(format!(
            "holds a {} archive ({}, {}) with {}, see 'members': analyse one with --member NAME, or write them to a directory with --unpack DIR",
            a.format, size(a.size), a.place, a.count()
        ));
    }
    let what = |b: &Block| b.format.map_or("compressed or encrypted data".to_string(), |f| format!("{f} data"));
    if let Some(b) = block.as_ref().filter(|b| archive.as_ref().is_none_or(|a| a.offset != b.at)) {
        notes.push(format!("holds a large block of {} ({}, {}); this describes only the program around it", what(b), size(b.size), b.place));
    }
    let opaque = block.as_ref().map(|b| format!("{} ({}, {})", what(b), size(b.size), b.place));
    Inspection { notes, members: archive.map(|a| a.list.files).unwrap_or_default(), opaque }
}
#[cfg(test)]
mod tests {
    use super::*;
    use miniz_oxide::deflate::compress_to_vec;

    fn tar_entry(name: &str, kind: u8, body: &[u8]) -> Vec<u8> {
        let mut h = [0u8; 512];
        h[..name.len().min(100)].copy_from_slice(&name.as_bytes()[..name.len().min(100)]);
        h[124..135].copy_from_slice(format!("{:011o}", body.len()).as_bytes());
        h[148..156].fill(b' ');
        h[156] = kind;
        h[257..265].copy_from_slice(b"ustar\x0000");
        let sum: u64 = h.iter().map(|b| u64::from(*b)).sum();
        h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        let mut out = h.to_vec();
        out.extend(body);
        out.resize(out.len().next_multiple_of(512), 0);
        out
    }

    fn gzip(raw: &[u8]) -> Vec<u8> {
        let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
        out.extend(compress_to_vec(raw, 6));
        out.extend(crc32(0, raw).to_le_bytes());
        out.extend((raw.len() as u32).to_le_bytes());
        out
    }

    fn list(format: &str, data: &[u8]) -> Result<(Vec<(String, u64)>, usize, usize)> {
        let (l, length) = open_tar(format, data, &mut all_work(data), &mut |_, _| Ok(()))?;
        Ok((l.files, l.links, length))
    }

    #[test]
    fn names_stay_inside_of_the_directory() {
        for bad in ["..", "../x", "a/../../x", "/etc/passwd", r"\win\x", "C:/x", r"C:\x", "x:stream", "a/\x01b", "\x1b[31m"] {
            assert!(inside(&tidy(bad), false).is_none(), "{bad:?}");
        }
        for (name, windows) in [
            ("a/b.dll", true), ("lib/foo.so.1", true), ("console/app", true), ("com/x", true), ("./a//b", true), ("com_/x", true),
            ("js/aux.js", false), ("a/CON", false), ("NUL .txt", false), ("com1", false), ("LPT\u{b9}", false), ("Foo::Bar.3pm", false), ("a/foo.", false), ("a/foo ", false),
        ] {
            assert!(inside(&tidy(name), false).is_some(), "{name:?}");
            assert_eq!(inside(&tidy(name), true).is_some(), windows, "{name:?}");
        }
        let places = |names: &[&str], ignore_case| destinations(names.iter().copied(), false, ignore_case).is_ok();
        assert!(places(&["a/one", "a/two", "b"], true));
        for twice in [&["a/x", "a/x"][..], &["dir", "dir/file"], &["dir/sub/file", "dir"]] {
            assert!(!places(twice, false), "{twice:?}");
        }
        for twice in [&["a/Foo", "a/foo"][..], &["App/x", "app/X"], &["Dir/file", "dir"]] {
            assert!(places(twice, false) && !places(twice, true), "{twice:?}");
        }
    }

    #[test]
    fn a_tar_is_read_to_its_end_and_checked() {
        let long = "a/".repeat(60) + "deep.txt";
        let record = |text: String| (1..).find(|n| format!("{n} {text}\n").len() == *n).map(|n| format!("{n} {text}\n")).unwrap();
        let mut tar = tar_entry("app/", b'5', b"");
        tar.extend(tar_entry("app/link", b'2', b""));
        tar.extend(tar_entry("././@LongLink", b'L', format!("{long}\0").as_bytes()));
        tar.extend(tar_entry("short", b'0', b"hello"));
        tar.extend(tar_entry("PaxHeaders/x", b'x', (record("mtime=1.5".into()) + &record(format!("path=new/{long}"))).as_bytes()));
        tar.extend(tar_entry("short", b'0', &[7; 513]));
        tar.extend(tar_entry("./app//ok.txt", b'0', b""));
        tar.resize(tar.len() + 1024, 0);
        let files = vec![(long.clone(), 5), (format!("new/{long}"), 513), ("app/ok.txt".to_string(), 0)];
        let gz = gzip(&tar);
        let behind = |x: &[u8]| [x, &gzip(b"another file")].concat();
        assert_eq!(list("tar.gz", &gz).unwrap(), (files.clone(), 1, gz.len()));
        assert_eq!(list("tar.gz", &behind(&gz)).unwrap().2, gz.len());
        assert_eq!(list("tar", &behind(&tar)).unwrap(), (files.clone(), 1, tar.len() - 512));
        // In two parts, as some programs write it that compress on several processors.
        let parts = [gzip(&tar[..1000]), gzip(&tar[1000..])].concat();
        assert_eq!(list("tar.gz", &parts).unwrap(), (files, 1, parts.len()));

        for end in 0..gz.len() {
            assert!(list("tar.gz", &gz[..end]).is_err(), "{end}");
        }
        let (mut sum, mut header) = (gz.clone(), tar.clone());
        sum[gz.len() - 5] ^= 1;
        header[0] ^= 1;
        assert!(list("tar.gz", &sum).is_err() && list("tar", &header).is_err() && list("tar.gz", &gzip(&header)).is_err());
        assert!(list("tar", &tar[..tar.len() - 1024]).is_err(), "no end");
    }

    #[test]
    fn a_file_made_to_waste_time_is_given_up() {
        // A tar of 1.25 GB of zeros takes little room, and many of them stand one behind another.
        let mut zeros = miniz_oxide::deflate::core::CompressorOxide::new(miniz_oxide::deflate::core::create_comp_flags_from_zip_params(6, 0, 0));
        let mut bomb = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
        let mut head = tar_entry("big", b'0', b"");
        head[124..135].copy_from_slice(format!("{:011o}", 1u32 << 30).as_bytes());
        head[148..156].fill(b' ');
        let sum: u64 = head.iter().map(|b| u64::from(*b)).sum();
        head[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        head.resize(1 << 20, 0);
        let mut out = vec![0; 1 << 16];
        let mut add = |mut raw: &[u8]| {
            while !raw.is_empty() {
                let (_, used, made) = miniz_oxide::deflate::core::compress(&mut zeros, raw, &mut out, miniz_oxide::deflate::core::TDEFLFlush::None);
                raw = &raw[used..];
                bomb.extend(&out[..made]);
            }
        };
        add(&head);
        for _ in 0..40 {
            add(&[0; 1 << 20]);
        }
        let data = bomb.repeat(3);
        let mut work = 100 << 20;
        let region = Region { name: String::new(), at: 0, data: &data };
        assert!(find_in(&region, &mut work).is_none());
        assert_eq!(work, 0);

        // Headers with a name that never ends, and one inside of another.
        for header in [&b"\x1f\x8b\x08\x08"[..], b"\x1f\x8b\x08\0\0\0\0\0\0\0\0\0\0\xff\xff"] {
            let data = header.repeat(300_000);
            let region = Region { name: String::new(), at: 0, data: &data };
            assert!(find_in(&region, &mut all_work(&data)).is_none());
        }
    }

    #[test]
    fn formats_are_told_from_their_first_bytes() {
        let name = |b: &[u8]| format_of(b, &mut (1 << 30));
        for chance in [&b"\x1f\x8b\x08\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0"[..], b"\xfd7zXZ\0\0\0\0\0\0\0", b"7z\xbc\xaf\x27\x1c\0\x04zzzzzzzzzzzzzzzzzzzzzzzz", b"MSCF\0\0\0\0", b"BZh9notreal"] {
            assert_eq!(name(chance), None, "{chance:?}");
        }
        assert_eq!(name(b"BZh91AY&SYextra"), Some("bzip2"));
        assert_eq!(name(b"\x28\xb5\x2f\xfd\x20\0"), Some("zstd"));
        assert_eq!(name(b"Rar!\x1a\x07\0"), Some("rar"));
        assert_eq!(name(b"Rar!\x1a\x07\x01\0"), Some("rar"));
        assert_eq!(name(&gzip(b"not a tar")), Some("gzip"));
        assert_eq!(name(b"\xfd7zXZ\0\0\x04\xe6\xd6\xb4\x46"), Some("xz"));
        assert_eq!(crc32(0, b"123456789"), 0xcbf4_3926);
        assert_eq!(crc32(crc32(0, b"1234567"), b"89"), 0xcbf4_3926);
    }

    #[test]
    fn pictures_and_fonts_are_known_with_their_length() {
        let noise = |n: usize, mut s: u32| -> Vec<u8> {
            (0..n).map(|_| { s = s.wrapping_mul(1_664_525).wrapping_add(1_013_904_223); (s >> 24) as u8 }).collect()
        };
        let png = |n: usize| [b"\x89PNG\r\n\x1a\n", &(n as u32).to_be_bytes()[..], b"IDAT", &noise(n, 1), &[0; 4], b"\0\0\0\0IEND\0\0\0\0"].concat();
        let jpeg = [0xff, 0xd8, 0xff, 0xe0, 0, 4, 0, 0, 0xff, 0xda, 0x11, 0x22, 0xff, 0xd9];
        let woff = [b"wOF2\0\0\0\0", &100u32.to_be_bytes()[..], &[1; 88]].concat();
        let webp = [b"RIFF", &56u32.to_le_bytes()[..], b"WEBP", &[1; 52]].concat();
        for b in [&png(100)[..], &jpeg, &woff, &webp] {
            assert_eq!(media(&[b, b"more"].concat(), false), Some(b.len()));
            assert_eq!(media(&b[..b.len() - 1], true), None);
        }
        assert_eq!(media(b"GIF89a....", false), None);
        assert_eq!(media(b"GIF89a....", true), Some(10));
        let many = [noise(300, 2), png(20_000), noise(50, 3), png(20_000), png(9_000)].concat();
        assert!(mostly_media(&many));
        assert!(!mostly_media(&[&many[..], &noise(40_000, 4)].concat()));
        // Starts of pictures without an end are not followed again and again.
        assert!(!mostly_media(&b"\xff\xd8\xff\xe0\0\x02\xff\xda".repeat(200_000)));
    }
}
