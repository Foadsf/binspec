//! Analysis of data that is not (known to be) a program: entropy, embedded formats, strings.

use crate::ir::{BlobProfile, Region, Signature, StringRef};

const WINDOW: usize = 4096;
const MAX_SIGNATURES: usize = 256;
const MAX_STRINGS: usize = 1000;

const SIGNATURES: &[(&[u8], &str)] = &[
    (b"\x7fELF", "ELF executable"),
    (b"MZ", "PE or DOS executable"),
    (b"\xce\xfa\xed\xfe", "Mach-O 32-bit"),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64-bit"),
    (b"\xca\xfe\xba\xbe", "Mach-O universal or Java class"),
    (b"\0asm\x01\0\0\0", "WebAssembly module"),
    (b"dex\n03", "Dalvik executable"),
    (b"\x1f\x8b\x08", "gzip stream"),
    (b"BZh", "bzip2 stream"),
    (b"\x28\xb5\x2f\xfd", "Zstandard frame"),
    (b"\xfd7zXZ\0", "xz stream"),
    (b"\x04\x22\x4d\x18", "LZ4 frame"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    (b"PK\x03\x04", "ZIP entry"),
    (b"Rar!\x1a\x07", "RAR archive"),
    (b"hsqs", "SquashFS (little endian)"),
    (b"sqsh", "SquashFS (big endian)"),
    (b"UBI#", "UBI erase block"),
    (b"\x85\x19\x03\x20", "JFFS2 node"),
    (b"\x27\x05\x19\x56", "U-Boot image"),
    (b"\xd0\x0d\xfe\xed", "flattened device tree"),
    (b"ANDROID!", "Android boot image"),
    (b"070701", "cpio archive"),
    (b"SQLite format 3\0", "SQLite database"),
    (b"%PDF-", "PDF document"),
    (b"\x89PNG\r\n\x1a\n", "PNG image"),
    (b"\xff\xd8\xff", "JPEG image"),
    (b"GIF8", "GIF image"),
    (b"OggS", "Ogg page"),
    (b"RIFF", "RIFF container"),
    (b"-----BEGIN ", "PEM block"),
    (b"UPX!", "UPX packer"),
];

/// Shannon entropy in bits per byte, rounded so every platform prints the same digits.
pub fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let n = data.len() as f64;
    let h: f64 = counts.iter().filter(|&&c| c > 0).map(|&c| c as f64 / n).map(|p| -p * p.log2()).sum();
    (h * 1000.0).round() / 1000.0 + 0.0
}

fn classify(e: f64) -> &'static str {
    match e {
        e if e < 0.5 => "padding",
        e if e < 5.0 => "structured_data",
        e if e < 7.0 => "code_or_dense_data",
        _ => "compressed_or_encrypted",
    }
}

pub fn profile(data: &[u8]) -> BlobProfile {
    let mut regions: Vec<(usize, usize, &'static str)> = Vec::new();
    for (i, w) in data.chunks(WINDOW).enumerate() {
        let class = classify(entropy(w));
        match regions.last_mut() {
            Some(r) if r.2 == class => r.1 += w.len(),
            _ => regions.push((i * WINDOW, w.len(), class)),
        }
    }
    let regions = regions
        .into_iter()
        .map(|(o, n, class)| Region { offset: o as u64, size: n as u64, entropy: entropy(&data[o..o + n]), class: class.into() })
        .collect();

    let mut signatures = Vec::new();
    'scan: for i in 0..data.len() {
        for &(magic, name) in SIGNATURES {
            if !data[i..].starts_with(magic) || (magic.len() < 4 && !plausible(data, i, magic)) {
                continue;
            }
            signatures.push(Signature { offset: i as u64, format: name.into() });
            if signatures.len() == MAX_SIGNATURES {
                break 'scan;
            }
        }
    }
    BlobProfile { entropy: entropy(data), regions, signatures, strings: strings(data, 6, MAX_STRINGS) }
}

/// Two and three byte magics match by chance; look at the bytes that follow.
fn plausible(data: &[u8], i: usize, magic: &[u8]) -> bool {
    match magic {
        b"MZ" => {
            let Some(b) = data.get(i + 0x3c..i + 0x40) else { return false };
            let pe = i.saturating_add(u32::from_le_bytes(b.try_into().unwrap()) as usize);
            data.get(pe..pe.saturating_add(4)) == Some(b"PE\0\0")
        }
        b"BZh" => data.get(i + 4..i + 10) == Some(b"1AY&SY"),
        b"\x1f\x8b\x08" => data.get(i + 3).is_some_and(|f| f & 0xe0 == 0),
        b"\xff\xd8\xff" => data.get(i + 3).is_some_and(|b| matches!(b, 0xdb | 0xe0..=0xef)),
        _ => true,
    }
}

pub fn strings(data: &[u8], min: usize, max: usize) -> Vec<StringRef> {
    let mut out = Vec::new();
    let mut start = 0;
    for i in 0..=data.len() {
        if data.get(i).is_some_and(|b| (0x20..0x7f).contains(b)) {
            continue;
        }
        if i - start >= min {
            let text: String = data[start..i].iter().take(200).map(|&b| b as char).collect();
            out.push(StringRef { address: start as u64, value: text });
            if out.len() == max {
                break;
            }
        }
        start = i + 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_limits() {
        assert_eq!(entropy(&[]), 0.0);
        assert_eq!(entropy(&[7; 100]), 0.0);
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(entropy(&all), 8.0);
    }

    #[test]
    fn profile_finds_strings_at_the_end_and_real_signatures_only() {
        let mut d = vec![0u8; 5000];
        d[10..14].copy_from_slice(b"\x7fELF");
        d[100..102].copy_from_slice(b"MZ"); // no PE header behind it
        d.extend(b"last string");
        let p = profile(&d);
        assert_eq!(p.signatures.len(), 1);
        assert_eq!(p.strings.last().unwrap().value, "last string");
        assert_eq!(p.regions.iter().map(|r| r.size).sum::<u64>(), d.len() as u64);
    }
}
