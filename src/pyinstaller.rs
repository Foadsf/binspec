//! Programs made by PyInstaller: a small launcher with Python, its modules and all libraries packed
//! behind it. The launcher is the same in all of them, so what matters is inside.

use anyhow::{ensure, Context, Result};
use memchr::memmem;
use std::path::{Component, Path, PathBuf};

const MAGIC: &[u8] = b"MEI\x0c\x0b\x0a\x0b\x0e";
/// Far more than any library has; a table of contents may claim anything.
const LIMIT: usize = 1 << 30;

pub struct Entry {
    pub name: String,
    pub size: usize,
    /// `b` library, `x` other file, `z` archive of Python modules, `s` and `m` Python code, `o` option, ...
    kind: u8,
    at: usize,
    packed: usize,
    compressed: bool,
}

impl Entry {
    /// Files that the launcher unpacks, unlike Python code that it runs from memory.
    pub fn is_file(&self) -> bool {
        matches!(self.kind, b'b' | b'x' | b'Z' | b'z')
    }
}

pub struct Packed<'a> {
    data: &'a [u8],
    /// Version of Python: `3.13`.
    pub python: String,
    pub entries: Vec<Entry>,
}

fn number(d: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_be_bytes(d.get(at..at.checked_add(4)?)?.try_into().ok()?) as usize)
}

/// The archive in `data`, if there is one. A signature or other data may follow it.
pub fn find(data: &[u8]) -> Option<Packed<'_>> {
    let mut end = data.len();
    // The launcher knows the mark too, and so does this program.
    for _ in 0..8 {
        let at = memmem::rfind(&data[..end], MAGIC)?;
        // The length of the closing record, with and without the name of the Python library.
        if let Some(p) = [88, 24].into_iter().find_map(|record| read(data, at, record)) {
            return Some(p);
        }
        end = at;
    }
    None
}

fn read(data: &[u8], at: usize, record: usize) -> Option<Packed<'_>> {
    let (length, toc, toc_length, version) = (number(data, at + 8)?, number(data, at + 12)?, number(data, at + 16)?, number(data, at + 20)?);
    let start = at.checked_add(record)?.checked_sub(length)?;
    let archive = data.get(start..at)?;
    let mut list = archive.get(toc..toc.checked_add(toc_length)?)?;
    let mut entries = Vec::new();
    while !list.is_empty() {
        let size = number(list, 0)?;
        let e = list.get(..size).filter(|e| e.len() > 18)?;
        let (from, packed) = (number(e, 4)?, number(e, 8)?);
        if from.checked_add(packed)? > toc {
            return None;
        }
        let name = e[18..].split(|b| *b == 0).next()?;
        entries.push(Entry {
            name: String::from_utf8_lossy(name).replace('\\', "/"),
            size: number(e, 12)?,
            kind: e[17],
            at: start + from,
            packed,
            compressed: e[16] != 0,
        });
        list = &list[size..];
    }
    let python = if version >= 100 { (version / 100, version % 100) } else { (version / 10, version % 10) };
    (!entries.is_empty()).then(|| Packed { data, python: format!("{}.{}", python.0, python.1), entries })
}

impl Packed<'_> {
    pub fn note(&self) -> String {
        format!(
            "a Python {} program packed by PyInstaller, of which this describes only the launcher; it holds {} files, \
             see 'members': analyse one with --member NAME, or write them to a directory with --unpack DIR",
            self.python,
            self.entries.iter().filter(|e| e.is_file()).count()
        )
    }

    /// The contents of the file called `name`; the last part of its path is enough if no other file has it.
    pub fn member(&self, name: &str) -> Result<Vec<u8>> {
        let name = name.replace('\\', "/");
        let files = || self.entries.iter().filter(|e| e.is_file());
        let found = files().find(|e| e.name == name);
        let found = match found {
            Some(e) => e,
            None => {
                let mut same = files().filter(|e| e.name.rsplit('/').next() == Some(&name));
                let e = same.next().with_context(|| format!("the packed program has no file '{name}'"))?;
                ensure!(same.next().is_none(), "several packed files are called '{name}'; give the whole path");
                e
            }
        };
        self.contents(found)
    }

    fn contents(&self, e: &Entry) -> Result<Vec<u8>> {
        let raw = self.data.get(e.at..e.at + e.packed).context("the file ends early")?;
        if !e.compressed {
            return Ok(raw.to_vec());
        }
        ensure!(e.size <= LIMIT, "'{}' claims to have {} bytes", e.name, e.size);
        let out = miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(raw, e.size).ok().filter(|d| d.len() == e.size);
        out.with_context(|| format!("'{}' is damaged", e.name))
    }

    /// Writes all files to a directory and returns how many there were.
    pub fn write(&self, to: &Path) -> Result<usize> {
        let mut n = 0;
        for e in self.entries.iter().filter(|e| e.is_file()) {
            let path = to.join(inside(&e.name).with_context(|| format!("'{}' would be written outside of the directory", e.name))?);
            if let Some(d) = path.parent() {
                std::fs::create_dir_all(d).with_context(|| format!("cannot create '{}'", d.display()))?;
            }
            std::fs::write(&path, self.contents(e)?).with_context(|| format!("cannot write '{}'", path.display()))?;
            n += 1;
        }
        Ok(n)
    }
}

/// `name` as a path that stays where it is put.
fn inside(name: &str) -> Option<PathBuf> {
    let path = Path::new(name);
    // A colon names a drive or a hidden stream on Windows.
    let safe = !name.is_empty() && !name.contains(':') && path.components().all(|c| matches!(c, Component::Normal(_)));
    safe.then(|| path.to_path_buf())
}

#[cfg(test)]
pub(crate) fn pack(files: &[(&str, u8, &[u8])]) -> Vec<u8> {
    let mut archive = Vec::new();
    let mut toc = Vec::new();
    for (i, (name, kind, contents)) in files.iter().enumerate() {
        let compressed = i % 2 == 0;
        let packed = if compressed { miniz_oxide::deflate::compress_to_vec_zlib(contents, 6) } else { contents.to_vec() };
        let size = (18 + name.len() + 1).next_multiple_of(16);
        for n in [size, archive.len(), packed.len(), contents.len()] {
            toc.extend((n as u32).to_be_bytes());
        }
        toc.extend([compressed as u8, *kind]);
        toc.extend(name.as_bytes());
        toc.resize(toc.len() + size - 18 - name.len(), 0);
        archive.extend(packed);
    }
    let at = archive.len();
    archive.extend(&toc);
    archive.extend(MAGIC);
    for n in [at + toc.len() + 88, at, toc.len(), 313] {
        archive.extend((n as u32).to_be_bytes());
    }
    let mut library = b"python313.dll".to_vec();
    library.resize(64, 0);
    archive.extend(library);
    archive
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packed_files_are_found_and_unpacked() {
        let mut file = b"the launcher, which knows MEI\x0c\x0b\x0a\x0b\x0e too".to_vec();
        file.extend(pack(&[("main", b's', b"code"), ("python313.dll", b'b', b"library"), ("PIL\\_imaging.pyd", b'b', &[7; 5000]), ("a/x", b'x', b"1"), ("b/x", b'x', b"2")]));
        file.extend(b"a signature behind it");
        let p = find(&file).unwrap();
        assert_eq!(p.python, "3.13");
        let files: Vec<_> = p.entries.iter().filter(|e| e.is_file()).map(|e| (e.name.as_str(), e.size)).collect();
        assert_eq!(files, [("python313.dll", 7), ("PIL/_imaging.pyd", 5000), ("a/x", 1), ("b/x", 1)]);
        assert_eq!(p.member("python313.dll").unwrap(), b"library");
        assert_eq!(p.member("_imaging.pyd").unwrap(), [7; 5000]);
        assert_eq!(p.member("PIL\\_imaging.pyd").unwrap(), [7; 5000]);
        assert_eq!(p.member("b/x").unwrap(), b"2");
        assert!(p.member("x").unwrap_err().to_string().contains("several"));
        assert!(p.member("main").is_err());
        assert!(find(b"MEI\x0c\x0b\x0a\x0b\x0e").is_none());
        // Damaged files end anywhere.
        for n in 0..file.len() {
            if let Some(p) = find(&file[..n]) {
                p.entries.iter().for_each(|e| drop(p.contents(e)));
            }
        }
    }

    #[test]
    fn nothing_is_written_outside_of_the_directory() {
        for name in ["../x", "a/../../x", "/etc/x", "C:/x", "x:stream", ""] {
            assert!(inside(name).is_none(), "{name}");
        }
        assert_eq!(inside("a/b.dll"), Some(Path::new("a/b.dll").to_path_buf()));
    }
}
