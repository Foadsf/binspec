//! Embedded firmware container loaders (Intel HEX, Motorola S-Record) and CMSIS-SVD MMIO parser.

use crate::image::Segment;
use anyhow::{bail, Result};
use std::collections::BTreeMap;

pub struct FirmwareImage {
    pub format: &'static str,
    pub segments: Vec<Segment>,
    pub entries: Vec<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SvdRegister {
    pub addr: u64,
    pub name: String,
    pub size_bytes: u64,
    pub description: Option<String>,
}

fn hex_byte(b: &[u8]) -> Option<u8> {
    let hi = (b[0] as char).to_digit(16)?;
    let lo = (b[1] as char).to_digit(16)?;
    Some(((hi << 4) | lo) as u8)
}

fn decode_hex_bytes(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(b.len() / 2);
    for chunk in b.chunks_exact(2) {
        out.push(hex_byte(chunk)?);
    }
    Some(out)
}

fn merge_chunks(mut chunks: Vec<(u64, Vec<u8>)>) -> Vec<Segment> {
    chunks.retain(|(_, d)| !d.is_empty());
    chunks.sort_by_key(|(a, _)| *a);
    let mut segs: Vec<Segment> = Vec::new();
    for (addr, data) in chunks {
        if let Some(last) = segs.last_mut() {
            let last_end = last.addr.saturating_add(last.size);
            if addr == last_end {
                last.data.extend_from_slice(&data);
                last.size = last.data.len() as u64;
                continue;
            }
            if addr < last_end {
                let overlap = (last_end - addr) as usize;
                if overlap < data.len() {
                    last.data.extend_from_slice(&data[overlap..]);
                    last.size = last.data.len() as u64;
                }
                continue;
            }
        }
        let size = data.len() as u64;
        segs.push(Segment { addr, size, data, write: false, exec: true });
    }
    segs
}

/// Detect and decode an Intel HEX file (`:LLAAAATTDD...CC`).
pub fn parse_ihex(data: &[u8]) -> Option<FirmwareImage> {
    let text = std::str::from_utf8(data).ok()?;
    let mut saw_record = false;
    let mut saw_eof = false;
    let mut upper: u64 = 0;
    let mut chunks: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut entries: Vec<u64> = Vec::new();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let rest = line.strip_prefix(':')?;
        if rest.len() < 10 {
            return None;
        }
        let bytes = decode_hex_bytes(rest)?;
        let count = bytes[0] as usize;
        if bytes.len() != count + 5 {
            return None;
        }
        let sum = bytes.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        if sum != 0 {
            return None;
        }
        saw_record = true;
        let addr16 = u16::from_be_bytes([bytes[1], bytes[2]]) as u64;
        let rec_type = bytes[3];
        let payload = &bytes[4..4 + count];
        match rec_type {
            0x00 => {
                chunks.push((upper.wrapping_add(addr16), payload.to_vec()));
            }
            0x01 => {
                saw_eof = true;
                break;
            }
            0x02 if count == 2 => {
                upper = (u16::from_be_bytes([payload[0], payload[1]]) as u64) << 4;
            }
            0x03 if count == 4 => {
                let cs = u16::from_be_bytes([payload[0], payload[1]]) as u64;
                let ip = u16::from_be_bytes([payload[2], payload[3]]) as u64;
                entries.push((cs << 4).wrapping_add(ip));
            }
            0x04 if count == 2 => {
                upper = (u16::from_be_bytes([payload[0], payload[1]]) as u64) << 16;
            }
            0x05 if count == 4 => {
                entries.push(u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) as u64);
            }
            _ => return None,
        }
    }
    if !saw_record || !saw_eof || chunks.is_empty() {
        return None;
    }
    entries.sort_unstable();
    entries.dedup();
    Some(FirmwareImage { format: "Intel HEX", segments: merge_chunks(chunks), entries })
}

/// Detect and decode a Motorola S-Record file (`S0`..`S9`).
pub fn parse_srec(data: &[u8]) -> Option<FirmwareImage> {
    let text = std::str::from_utf8(data).ok()?;
    let mut saw_data = false;
    let mut chunks: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut entries: Vec<u64> = Vec::new();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let b = line.as_bytes();
        if b.len() < 10 || b[0] != b'S' || !b[1].is_ascii_digit() {
            return None;
        }
        let rec_type = b[1] - b'0';
        let bytes = decode_hex_bytes(&line[2..])?;
        if bytes.is_empty() {
            return None;
        }
        let count = bytes[0] as usize;
        if bytes.len() != count + 1 || count < 3 {
            return None;
        }
        let sum = bytes.iter().fold(0u8, |acc, &x| acc.wrapping_add(x));
        if sum != 0xff {
            return None;
        }
        let body = &bytes[1..bytes.len() - 1];
        let read_be = |n: usize| -> Option<u64> {
            let slice = body.get(..n)?;
            Some(slice.iter().fold(0u64, |acc, &x| (acc << 8) | x as u64))
        };
        match rec_type {
            0 | 5 | 6 => {}
            1 => {
                let addr = read_be(2)?;
                chunks.push((addr, body[2..].to_vec()));
                saw_data = true;
            }
            2 => {
                let addr = read_be(3)?;
                chunks.push((addr, body[3..].to_vec()));
                saw_data = true;
            }
            3 => {
                let addr = read_be(4)?;
                chunks.push((addr, body[4..].to_vec()));
                saw_data = true;
            }
            7 => {
                if let Some(a) = read_be(4).filter(|&a| a != 0) {
                    entries.push(a);
                }
            }
            8 => {
                if let Some(a) = read_be(3).filter(|&a| a != 0) {
                    entries.push(a);
                }
            }
            9 => {
                if let Some(a) = read_be(2).filter(|&a| a != 0) {
                    entries.push(a);
                }
            }
            _ => return None,
        }
    }
    if !saw_data || chunks.is_empty() {
        return None;
    }
    entries.sort_unstable();
    entries.dedup();
    Some(FirmwareImage { format: "Motorola S-Record", segments: merge_chunks(chunks), entries })
}

pub fn parse_container(data: &[u8]) -> Option<FirmwareImage> {
    let first = data.iter().copied().find(|b| !b.is_ascii_whitespace())?;
    match first {
        b':' => parse_ihex(data),
        b'S' => parse_srec(data),
        _ => None,
    }
}

fn parse_svd_number(s: &str) -> Option<u64> {
    let t = s.trim().replace('_', "");
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).ok()
    } else if let Some(b) = t.strip_prefix('#').or_else(|| t.strip_prefix("0b")).or_else(|| t.strip_prefix("0B")) {
        u64::from_str_radix(b, 2).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

fn unescape_xml(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn tag_text(block: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = block.find(&open)? + open.len();
    let end = block[start..].find(&close)?;
    Some(unescape_xml(block[start..start + end].trim()))
}

fn attr_value(open_tag: &str, attr: &str) -> Option<String> {
    let needle = format!("{attr}=");
    let pos = open_tag.find(&needle)? + needle.len();
    let rest = open_tag[pos..].trim_start();
    let quote = rest.as_bytes().first().copied()?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let tail = &rest[1..];
    let end = tail.find(quote as char)?;
    Some(unescape_xml(&tail[..end]))
}

fn extract_blocks<'a>(xml: &'a str, tag: &str) -> Vec<(&'a str, &'a str)> {
    let mut out = Vec::new();
    let open_prefix = format!("<{tag}");
    let close_tag = format!("</{tag}>");
    let mut pos = 0;
    while let Some(rel) = xml[pos..].find(&open_prefix) {
        let start = pos + rel;
        let after_name = start + open_prefix.len();
        let next_ch = xml.as_bytes().get(after_name).copied().unwrap_or(0);
        if !matches!(next_ch, b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'/') {
            pos = after_name;
            continue;
        }
        let Some(gt_rel) = xml[after_name..].find('>') else { break };
        let open_end = after_name + gt_rel;
        let header = &xml[start..=open_end];
        if header.ends_with("/>") {
            pos = open_end + 1;
            continue;
        }
        let Some(close_rel) = xml[open_end + 1..].find(&close_tag) else { break };
        let body_start = open_end + 1;
        let body_end = body_start + close_rel;
        out.push((header, &xml[body_start..body_end]));
        pos = body_end + close_tag.len();
    }
    out
}

fn strip_xml_comments(xml: &str) -> String {
    let mut out = String::with_capacity(xml.len());
    let mut rest = xml;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        if let Some(end) = rest[start + 4..].find("-->") {
            rest = &rest[start + 4 + end + 3..];
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn clean_ident(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
        .collect()
}

#[derive(Clone)]
struct RawReg {
    name: String,
    offset: u64,
    size_bits: u64,
    description: Option<String>,
}

#[derive(Clone)]
struct RawPeriph {
    name: String,
    base: u64,
    default_bits: u64,
    derived_from: Option<String>,
    regs: Vec<RawReg>,
}

/// Parse a CMSIS-SVD XML description into flat MMIO peripheral register definitions.
pub fn parse_svd(xml: &str) -> Result<Vec<SvdRegister>> {
    let cleaned = strip_xml_comments(xml);
    let periph_blocks = extract_blocks(&cleaned, "peripheral");
    if periph_blocks.is_empty() {
        bail!("no <peripheral> definitions found in CMSIS-SVD file");
    }
    let mut periphs: Vec<RawPeriph> = Vec::with_capacity(periph_blocks.len());
    let mut by_name: BTreeMap<String, usize> = BTreeMap::new();

    for (hdr, body) in periph_blocks {
        let Some(name) = tag_text(body, "name").filter(|s| !s.is_empty()) else { continue };
        let Some(base) = tag_text(body, "baseAddress").and_then(|s| parse_svd_number(&s)) else { continue };
        // Exclude nested <registers> text when reading peripheral-level default <size>.
        let top_part = body.split("<registers").next().unwrap_or(body);
        let default_bits = tag_text(top_part, "size").and_then(|s| parse_svd_number(&s)).unwrap_or(32);
        let derived_from = attr_value(hdr, "derivedFrom");

        let mut regs = Vec::new();
        for (_, rbody) in extract_blocks(body, "register") {
            let Some(rname) = tag_text(rbody, "name").filter(|s| !s.is_empty()) else { continue };
            let Some(offset) = tag_text(rbody, "addressOffset").and_then(|s| parse_svd_number(&s)) else { continue };
            let rtop = rbody.split("<fields").next().unwrap_or(rbody);
            let size_bits = tag_text(rtop, "size").and_then(|s| parse_svd_number(&s)).unwrap_or(default_bits);
            let desc = tag_text(rtop, "description").map(|d| d.split_whitespace().collect::<Vec<_>>().join(" "));
            let dim = tag_text(rtop, "dim").and_then(|s| parse_svd_number(&s)).unwrap_or(0);
            let dim_inc = tag_text(rtop, "dimIncrement").and_then(|s| parse_svd_number(&s)).unwrap_or(size_bits / 8);
            if dim > 1 && dim <= 256 && rname.contains("%s") {
                for i in 0..dim {
                    regs.push(RawReg {
                        name: rname.replace("%s", &i.to_string()),
                        offset: offset.saturating_add(i.saturating_mul(dim_inc)),
                        size_bits,
                        description: desc.clone(),
                    });
                }
            } else {
                regs.push(RawReg { name: rname.replace("%s", "0"), offset, size_bits, description: desc });
            }
        }
        let idx = periphs.len();
        by_name.insert(name.clone(), idx);
        periphs.push(RawPeriph { name, base, default_bits, derived_from, regs });
    }

    let mut out_map: BTreeMap<u64, SvdRegister> = BTreeMap::new();
    for p in &periphs {
        let regs: &[RawReg] = if !p.regs.is_empty() {
            &p.regs
        } else if let Some(parent) = p.derived_from.as_ref().and_then(|n| by_name.get(n)).map(|&i| &periphs[i]) {
            &parent.regs
        } else {
            continue;
        };
        let pclean = clean_ident(&p.name);
        for r in regs {
            let addr = p.base.wrapping_add(r.offset);
            let rclean = clean_ident(&r.name);
            let full_name = format!("{pclean}_{rclean}");
            let bits = if r.size_bits == 0 { p.default_bits } else { r.size_bits };
            let size_bytes = (bits / 8).clamp(1, 8);
            out_map.entry(addr).or_insert(SvdRegister {
                addr,
                name: full_name,
                size_bytes,
                description: r.description.clone(),
            });
        }
    }
    Ok(out_map.into_values().collect())
}

pub fn svd_c_type(size_bytes: u64) -> &'static str {
    match size_bytes {
        1 => "uint8_t",
        2 => "uint16_t",
        8 => "uint64_t",
        _ => "uint32_t",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ihex_decodes_extended_linear_and_entry() {
        // Extended linear address 0x0800 -> upper 0x08000000
        // Data at 0x0100: 4 bytes 0x01, 0x02, 0x03, 0x04
        // Start linear address: 0x08000101
        // EOF
        let hex = "\
:020000040800F2\n\
:0401000001020304F1\n\
:0400000508000101ED\n\
:00000001FF\n";
        let img = parse_ihex(hex.as_bytes()).expect("valid ihex");
        assert_eq!(img.format, "Intel HEX");
        assert_eq!(img.segments.len(), 1);
        assert_eq!(img.segments[0].addr, 0x0800_0100);
        assert_eq!(img.segments[0].data, vec![1, 2, 3, 4]);
        assert_eq!(img.entries, vec![0x0800_0101]);
    }

    #[test]
    fn srec_decodes_s3_and_s7_entry() {
        let mk = |rec: char, body: &[u8]| -> String {
            let count = (body.len() + 1) as u8;
            let sum = body.iter().fold(count, |a, &b| a.wrapping_add(b));
            let csum = !sum;
            let mut s = format!("S{rec}{count:02X}");
            for b in body {
                s.push_str(&format!("{b:02X}"));
            }
            s.push_str(&format!("{csum:02X}\n"));
            s
        };
        let srec = format!(
            "{}{}{}",
            mk('0', &[0x00, 0x00, b'H', b'D', b'R']),
            mk('3', &[0x08, 0x00, 0x02, 0x00, 0xde, 0xad, 0xbe, 0xef]),
            mk('7', &[0x08, 0x00, 0x02, 0x00]),
        );
        let img = parse_srec(srec.as_bytes()).expect("valid srec");
        assert_eq!(img.format, "Motorola S-Record");
        assert_eq!(img.segments.len(), 1);
        assert_eq!(img.segments[0].addr, 0x0800_0200);
        assert_eq!(img.segments[0].data, vec![0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(img.entries, vec![0x0800_0200]);
        // Corrupt checksum must be rejected.
        let bad = srec.replace("DEADBEEF", "DEADBEE0");
        assert!(parse_srec(bad.as_bytes()).is_none());
    }

    #[test]
    fn svd_parses_peripherals_derived_from_and_arrays() {
        let svd = r#"
        <device>
          <peripherals>
            <peripheral>
              <name>GPIOA</name>
              <baseAddress>0x40020000</baseAddress>
              <size>32</size>
              <registers>
                <register>
                  <name>MODER</name>
                  <description>Mode register</description>
                  <addressOffset>0x00</addressOffset>
                </register>
                <register>
                  <name>ODR</name>
                  <addressOffset>0x14</addressOffset>
                  <size>16</size>
                </register>
              </registers>
            </peripheral>
            <peripheral derivedFrom="GPIOA">
              <name>GPIOB</name>
              <baseAddress>0x40020400</baseAddress>
            </peripheral>
          </peripherals>
        </device>"#;
        let regs = parse_svd(svd).expect("valid svd");
        assert_eq!(regs.len(), 4);
        assert_eq!(regs[0].addr, 0x4002_0000);
        assert_eq!(regs[0].name, "GPIOA_MODER");
        assert_eq!(regs[0].size_bytes, 4);
        assert_eq!(regs[1].addr, 0x4002_0014);
        assert_eq!(regs[1].name, "GPIOA_ODR");
        assert_eq!(regs[1].size_bytes, 2);
        assert_eq!(regs[2].addr, 0x4002_0400);
        assert_eq!(regs[2].name, "GPIOB_MODER");
        assert_eq!(regs[3].addr, 0x4002_0414);
        assert_eq!(regs[3].name, "GPIOB_ODR");
    }
}
