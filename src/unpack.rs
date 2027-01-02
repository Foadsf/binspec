//! Files that Microsoft's `COMPRESS.EXE` and its relatives packed for setup disks: `CALC.EX_`.
//!
//! Current versions of Windows' own `expand` read the `SZDD` variant only, and copy a `KWAJ` file
//! without saying that it is still compressed.

use anyhow::{bail, Context, Result};
use std::borrow::Cow;

const SZDD: &[u8; 8] = b"SZDD\x88\xf0\x27\x33";
const SZ: &[u8; 8] = b"SZ \x88\xf0\x27\x33\xd1";
const KWAJ: &[u8; 8] = b"KWAJ\x88\xf0\x27\xd1";
/// Far more than any setup disk held; a header may claim anything.
const LIMIT: usize = 256 << 20;

pub struct Unpacked {
    pub data: Vec<u8>,
    pub method: &'static str,
    /// The name the file had, as far as the header tells.
    pub name: Option<String>,
}

pub fn is_appimage(data: &[u8]) -> bool {
    data.starts_with(b"\x7fELF") && data.get(8..11).is_some_and(|m| matches!(m, b"AI\x01" | b"AI\x02"))
}

/// The file itself, or what is packed in it, together with a remark for the reader. `member`: which of
/// several packed files.
pub fn open<'a>(data: &'a [u8], member: Option<&str>) -> Result<(Cow<'a, [u8]>, Option<String>)> {
    let Some(u) = unpack(data)? else {
        return Ok(match (crate::pyinstaller::find(data), member) {
            (Some(p), Some(name)) => (Cow::Owned(p.member(name)?), Some(format!("'{name}' from a program packed by PyInstaller"))),
            (Some(p), None) => (Cow::Borrowed(data), Some(p.note())),
            (None, _) if is_appimage(data) => {
                (Cow::Borrowed(data), Some("an AppImage: this describes the part that starts it; run it with --appimage-extract to get the program inside".into()))
            }
            (None, Some(name)) => match crate::archive::find(data) {
                Some(a) => (Cow::Owned(a.member(name)?), Some(format!("'{name}' from the {} archive in the program", a.format))),
                None => (Cow::Borrowed(data), None),
            },
            _ => (Cow::Borrowed(data), None),
        });
    };
    let name = u.name.map(|n| format!(", original name {n}")).unwrap_or_default();
    let note = format!("compressed setup file ({}{name}); unpacked from {} to {} bytes, which this describes", u.method, data.len(), u.data.len());
    Ok((Cow::Owned(u.data), Some(note)))
}

/// `None` if this is not such a file.
pub fn unpack(data: &[u8]) -> Result<Option<Unpacked>> {
    if data.starts_with(SZDD) {
        let size = u32_at(data, 10).context("truncated SZDD header")?;
        if data[8] != b'A' {
            bail!("SZDD file with unknown compression mode {:#04x}", data[8]);
        }
        let out = lzss(&data[14..], 4096 - 16, limit(size)?);
        complete(&out, size)?;
        return Ok(Some(Unpacked { data: out, method: "SZDD", name: None }));
    }
    if data.starts_with(SZ) {
        let size = u32_at(data, 8).context("truncated SZ header")?;
        let out = lzss(&data[12..], 4096 - 18, limit(size)?);
        complete(&out, size)?;
        return Ok(Some(Unpacked { data: out, method: "SZ", name: None }));
    }
    if data.starts_with(KWAJ) {
        return kwaj(data).map(Some);
    }
    Ok(None)
}

fn u16_at(d: &[u8], o: usize) -> Option<usize> {
    Some(u16::from_le_bytes(d.get(o..o + 2)?.try_into().ok()?) as usize)
}

fn u32_at(d: &[u8], o: usize) -> Option<usize> {
    Some(u32::from_le_bytes(d.get(o..o + 4)?.try_into().ok()?) as usize)
}

fn limit(size: usize) -> Result<usize> {
    if size > LIMIT {
        bail!("the compressed file claims to unpack to {size} bytes");
    }
    Ok(size)
}

fn complete(out: &[u8], size: usize) -> Result<()> {
    if out.len() != size {
        bail!("the compressed file is damaged: {} of {size} bytes can be unpacked", out.len());
    }
    Ok(())
}

fn kwaj(d: &[u8]) -> Result<Unpacked> {
    let cut = "truncated KWAJ header";
    let (method, start, flags) = (u16_at(d, 8).context(cut)?, u16_at(d, 10).context(cut)?, u16_at(d, 12).context(cut)?);
    let mut at = 14;
    let mut size = None;
    if flags & 0x01 != 0 {
        size = Some(u32_at(d, at).context(cut)?);
        at += 4;
    }
    if flags & 0x02 != 0 {
        at += 2;
    }
    if flags & 0x04 != 0 {
        at += 2 + u16_at(d, at).context(cut)?;
    }
    let mut text = |max: usize| -> Option<String> {
        let field = d.get(at..d.len().min(at + max + 1))?;
        let n = field.iter().position(|&b| b == 0)?;
        at += n + 1;
        Some(field[..n].iter().map(|&b| if (0x21..0x7f).contains(&b) { b as char } else { '_' }).collect())
    };
    let base = if flags & 0x08 != 0 { text(8) } else { None };
    let extension = if flags & 0x10 != 0 { text(3) } else { None };
    let name = match (base, extension) {
        (Some(b), Some(e)) if !e.is_empty() => Some(format!("{b}.{e}")),
        (b, _) => b,
    };
    let packed = d.get(start..).context(cut)?;
    let most = size.map_or(Ok(LIMIT), limit)?;
    let (method, out) = match method {
        0 => ("KWAJ, stored", packed[..packed.len().min(most)].to_vec()),
        1 => ("KWAJ, inverted", packed.iter().take(most).map(|b| !b).collect()),
        2 => ("KWAJ, LZSS", lzss(packed, 4096 - 18, most)),
        3 => ("KWAJ, LZ and Huffman", lzh(packed, most).context("the compressed file is damaged")?),
        4 => ("KWAJ, MSZIP", mszip(packed, most)?),
        m => bail!("KWAJ file with unknown compression method {m}"),
    };
    if let Some(size) = size {
        complete(&out, size)?;
    }
    Ok(Unpacked { data: out, method, name })
}

/// A window of 4096 bytes that starts out filled with blanks, and flags for eight items at a time.
fn lzss(d: &[u8], mut pos: usize, most: usize) -> Vec<u8> {
    let mut window = [0x20u8; 4096];
    let mut out = Vec::with_capacity(most.min(1 << 20));
    let mut input = d.iter().copied();
    while let Some(control) = input.next() {
        for bit in 0..8 {
            if out.len() >= most {
                return out;
            }
            if control >> bit & 1 != 0 {
                let Some(b) = input.next() else { return out };
                out.push(b);
                window[pos] = b;
                pos = (pos + 1) & 4095;
            } else {
                let (Some(lo), Some(hi)) = (input.next(), input.next()) else { return out };
                let from = lo as usize | (hi as usize & 0xf0) << 4;
                for i in 0..(hi as usize & 15) + 3 {
                    let b = window[(from + i) & 4095];
                    if out.len() < most {
                        out.push(b);
                    }
                    window[pos] = b;
                    pos = (pos + 1) & 4095;
                }
            }
        }
    }
    out
}

/// Bits from the most significant one down.
struct Bits<'a> {
    d: &'a [u8],
    at: usize,
}

impl Bits<'_> {
    fn bit(&mut self) -> Option<usize> {
        let b = *self.d.get(self.at / 8)?;
        let v = b >> (7 - self.at % 8) & 1;
        self.at += 1;
        Some(v as usize)
    }

    fn take(&mut self, n: usize) -> Option<usize> {
        (0..n).try_fold(0, |v, _| Some(v << 1 | self.bit()?))
    }
}

/// A canonical Huffman code.
struct Code {
    /// How many codes there are of every length.
    count: [usize; 17],
    symbols: Vec<u16>,
}

impl Code {
    fn read(bits: &mut Bits, kind: usize, n: usize) -> Option<Code> {
        let mut lengths = vec![0usize; n];
        match kind {
            0 => lengths.fill(n.trailing_zeros() as usize),
            1 => {
                let mut c = bits.take(4)?;
                lengths[0] = c;
                for l in &mut lengths[1..] {
                    if bits.bit()? == 1 {
                        c = if bits.bit()? == 0 { c + 1 } else { bits.take(4)? };
                    }
                    *l = c;
                }
            }
            2 => {
                let mut c = bits.take(4)?;
                lengths[0] = c;
                for l in &mut lengths[1..] {
                    c = match bits.take(2)? {
                        3 => bits.take(4)?,
                        d => (c + d).checked_sub(1)?,
                    };
                    *l = c;
                }
            }
            3 => {
                for l in &mut lengths {
                    *l = bits.take(4)?;
                }
            }
            _ => return None,
        }
        let mut count = [0; 17];
        for &l in &lengths {
            *count.get_mut(l)? += 1;
        }
        count[0] = 0;
        let symbols = (1..17).flat_map(|w| lengths.iter().enumerate().filter(move |l| *l.1 == w).map(|l| l.0 as u16)).collect();
        Some(Code { count, symbols })
    }

    fn next(&self, bits: &mut Bits) -> Option<usize> {
        let (mut code, mut first, mut index) = (0usize, 0usize, 0usize);
        for &n in &self.count[1..] {
            code = code << 1 | bits.bit()?;
            first <<= 1;
            if code < first + n {
                return self.symbols.get(index + code.checked_sub(first)?).map(|s| *s as usize);
            }
            first += n;
            index += n;
        }
        None
    }
}

/// `None` if the codes make no sense. Input that ends early gives what there is up to there.
fn lzh(d: &[u8], most: usize) -> Option<Vec<u8>> {
    let mut bits = Bits { d, at: 0 };
    let mut kinds = [0; 6];
    for k in &mut kinds {
        *k = bits.take(4)?;
    }
    let after_match = Code::read(&mut bits, kinds[0], 16)?;
    let after_literals = Code::read(&mut bits, kinds[1], 16)?;
    let runs = Code::read(&mut bits, kinds[2], 32)?;
    let offsets = Code::read(&mut bits, kinds[3], 64)?;
    let literals = Code::read(&mut bits, kinds[4], 256)?;
    let mut window = [0x20u8; 4096];
    let mut pos = 0;
    let mut out = Vec::with_capacity(most.min(1 << 20));
    let mut put = |b: u8, pos: &mut usize, window: &mut [u8; 4096]| {
        if out.len() < most {
            out.push(b);
        }
        window[*pos] = b;
        *pos = (*pos + 1) & 4095;
        out.len() < most
    };
    let mut run_ended = false;
    // Ends with the input, or when everything is there.
    let mut step = || -> Option<()> {
        let n = if run_ended { &after_literals } else { &after_match }.next(&mut bits)?;
        if n > 0 {
            run_ended = false;
            let offset = offsets.next(&mut bits)? << 6 | bits.take(6)?;
            for _ in 0..n + 2 {
                let b = window[(pos + 4096 - offset) & 4095];
                if !put(b, &mut pos, &mut window) {
                    return None;
                }
            }
        } else {
            let n = runs.next(&mut bits)? + 1;
            run_ended = n != 32;
            for _ in 0..n {
                let b = literals.next(&mut bits)? as u8;
                if !put(b, &mut pos, &mut window) {
                    return None;
                }
            }
        }
        Some(())
    };
    if most > 0 {
        while step().is_some() {}
    }
    Some(out)
}

/// Blocks of 32 KB, each a deflate stream that can refer to the blocks before it.
fn mszip(d: &[u8], most: usize) -> Result<Vec<u8>> {
    use miniz_oxide::inflate::core::{decompress, inflate_flags, DecompressorOxide};
    use miniz_oxide::inflate::TINFLStatus;
    let mut out: Vec<u8> = Vec::new();
    let mut at = 0;
    while let Some(n) = u16_at(d, at).filter(|&n| n > 2 && out.len() < most) {
        let block = d.get(at + 2..at + 2 + n).context("the compressed file is damaged: a block is cut off")?;
        let deflated = block.strip_prefix(b"CK").context("the compressed file is damaged: a block has no signature")?;
        let from = out.len();
        out.resize(from + 32768, 0);
        let mut state = DecompressorOxide::new();
        let flags = inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
        let (status, _, written) = decompress(&mut state, deflated, &mut out, from, flags);
        if status != TINFLStatus::Done {
            bail!("the compressed file is damaged: a block cannot be read");
        }
        out.truncate(from + written);
        at += 2 + n;
    }
    out.truncate(most);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Writer(Vec<bool>);

    impl Writer {
        fn put(&mut self, v: usize, n: usize) {
            self.0.extend((0..n).rev().map(|i| v >> i & 1 != 0));
        }

        fn bytes(&self) -> Vec<u8> {
            self.0.chunks(8).map(|c| c.iter().enumerate().fold(0, |b, (i, &x)| b | (x as u8) << (7 - i))).collect()
        }
    }

    fn kwaj_header(method: u8, size: u32) -> Vec<u8> {
        let mut d = KWAJ.to_vec();
        d.extend([method, 0, 27, 0, 0x19, 0]);
        d.extend(size.to_le_bytes());
        d.extend(b"CALC\0EXE\0");
        d
    }

    #[test]
    fn unpacks_literals_and_matches_of_every_method() {
        let text = b"abcabcabcabcX";
        // Literals a, b, c, a copy of nine bytes from where they were written, and another literal.
        let packed = |start: usize| {
            let from = start & 4095;
            vec![0b0001_0111, b'a', b'b', b'c', from as u8, ((from >> 4) & 0xf0) as u8 | 6, b'X']
        };
        let mut f = SZDD.to_vec();
        f.extend(b"AE");
        f.extend((text.len() as u32).to_le_bytes());
        f.extend(packed(4080));
        let u = unpack(&f).unwrap().unwrap();
        assert_eq!((u.data.as_slice(), u.method, u.name), (&text[..], "SZDD", None));

        let mut f = kwaj_header(2, 13);
        f.extend(packed(4078));
        let u = unpack(&f).unwrap().unwrap();
        assert_eq!((u.data.as_slice(), u.name.as_deref()), (&text[..], Some("CALC.EXE")));

        // Every code has a fixed length, so that a symbol is written as its number.
        let mut w = Writer(Vec::new());
        w.put(0, 24);
        w.put(0, 4); // no match, but a run
        w.put(2, 5); // of three literals
        for b in b"abc" {
            w.put(*b as usize, 8);
        }
        w.put(7, 4); // a match of nine bytes
        w.put(3 >> 6, 6);
        w.put(3, 6);
        w.put(0, 4);
        w.put(0, 5);
        w.put(b'X' as usize, 8);
        let mut f = kwaj_header(3, 13);
        f.extend(w.bytes());
        assert_eq!(unpack(&f).unwrap().unwrap().data, text);

        let mut f = kwaj_header(1, 13);
        f.extend(text.iter().map(|b| !b));
        assert_eq!(unpack(&f).unwrap().unwrap().data, text);

        let mut f = kwaj_header(4, 13);
        let mut block = b"CK".to_vec();
        block.extend(miniz_oxide::deflate::compress_to_vec(text, 6));
        f.extend((block.len() as u16).to_le_bytes());
        f.extend(block);
        assert_eq!(unpack(&f).unwrap().unwrap().data, text);
    }

    #[test]
    fn damage_is_an_error_and_other_files_are_left_alone() {
        assert!(unpack(b"MZ and more").unwrap().is_none());
        assert!(unpack(b"KWAJ").unwrap().is_none());
        for method in 0..6 {
            let mut f = kwaj_header(method, 5000);
            f.extend([0x21; 40]);
            assert!(unpack(&f).is_err(), "method {method}");
        }
        let mut huge = kwaj_header(0, u32::MAX);
        huge.push(0);
        assert!(unpack(&huge).is_err());
        assert!(unpack(KWAJ).is_err());
        assert!(unpack(SZDD).is_err());
    }
}
