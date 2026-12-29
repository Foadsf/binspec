//! Cryptographic constant detection, embedded PEM X.509 certificate extraction,
//! and pure-Rust embedded Protobuf `FileDescriptorProto` wire schema recovery.

use crate::ir::{CertificateInfo, CryptoConstant, ProtobufField, ProtobufMessage, ProtobufSchema, ProtocolArtifacts};
use memchr::memmem;
use std::collections::BTreeSet;

/// The AES S-box and its inverse, computed from their definition.
fn aes_sboxes() -> ([u8; 256], [u8; 256]) {
    let (mut fwd, mut inv) = ([0u8; 256], [0u8; 256]);
    let (mut p, mut q) = (1u8, 1u8);
    loop {
        p ^= (p << 1) ^ if p & 0x80 != 0 { 0x1b } else { 0 }; // times 3
        q ^= q << 1; // divided by 3
        q ^= q << 2;
        q ^= q << 4;
        q ^= if q & 0x80 != 0 { 0x09 } else { 0 };
        fwd[p as usize] = 0x63 ^ q ^ q.rotate_left(1) ^ q.rotate_left(2) ^ q.rotate_left(3) ^ q.rotate_left(4);
        if p == 1 {
            break;
        }
    }
    fwd[0] = 0x63;
    for (i, &v) in fwd.iter().enumerate() {
        inv[v as usize] = i as u8;
    }
    (fwd, inv)
}

/// The 64 round constants of SHA-256: the first fractional bits of the cube roots of the primes.
fn sha256_constants() -> Vec<u32> {
    let primes = (2u128..).filter(|n| (2..*n).take_while(|d| d * d <= *n).all(|d| n % d != 0));
    primes
        .take(64)
        .map(|p| {
            // The largest r with r^3 <= p * 2^96 is the root times 2^32.
            let (mut lo, mut hi) = (0u128, 1u128 << 35);
            while hi - lo > 1 {
                let mid = (lo + hi) / 2;
                if mid * mid * mid <= p << 96 { lo = mid } else { hi = mid }
            }
            lo as u32
        })
        .collect()
}

fn crc32_table() -> Vec<u32> {
    (0..256u32).map(|n| (0..8).fold(n, |c, _| if c & 1 != 0 { (c >> 1) ^ 0xedb8_8320 } else { c >> 1 })).collect()
}

fn words(v: &[u32], big: bool) -> Vec<u8> {
    v.iter().flat_map(|w| if big { w.to_be_bytes() } else { w.to_le_bytes() }).collect()
}

const COMPLETE: &str = "complete table";
/// Sixteen bytes also occur in programs that look for them, or that only quote them.
const HINT: &str = "constant only";
const MD5_IV_LE: [u8; 16] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10];
const CHACHA_SIGMA: &[u8; 16] = b"expand 32-byte k";
const CHACHA_TAU: &[u8; 16] = b"expand 16-byte k";

/// Base64 of an ASN.1 sequence, which starts with an M. Line breaks may be written as `\\n` in a text.
fn is_pem_body(b: &[u8]) -> bool {
    let text = String::from_utf8_lossy(b).replace("\\n", "").replace("\\r", "");
    let mut code = text.bytes().filter(|c| !c.is_ascii_whitespace()).peekable();
    code.peek() == Some(&b'M') && code.all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'='))
}

/// Scan raw binary bytes for crypto constants, embedded PEM certificates, and Protobuf schemas.
pub fn extract(data: &[u8]) -> Option<ProtocolArtifacts> {
    if data.len() < 16 {
        return None;
    }
    let mut crypto = Vec::new();
    let (sbox, inverse) = aes_sboxes();
    let (k, crc) = (sha256_constants(), crc32_table());
    let sigs: [(&str, &str, Vec<u8>, &str); 9] = [
        ("AES", "forward_sbox", sbox.to_vec(), COMPLETE),
        ("AES", "inverse_sbox", inverse.to_vec(), COMPLETE),
        ("SHA-256", "round_constants_le", words(&k, false), COMPLETE),
        ("SHA-256", "round_constants_be", words(&k, true), COMPLETE),
        ("CRC32-IEEE", "lookup_table_le", words(&crc, false), COMPLETE),
        ("CRC32-IEEE", "lookup_table_be", words(&crc, true), COMPLETE),
        ("MD5/SHA-1", "init_vector_le", MD5_IV_LE.to_vec(), HINT),
        ("ChaCha20/Salsa20", "sigma_constant", CHACHA_SIGMA.to_vec(), HINT),
        ("ChaCha20/Salsa20", "tau_constant", CHACHA_TAU.to_vec(), HINT),
    ];
    for (alg, kind, pat, evidence) in sigs {
        if let Some(pos) = memmem::find(data, &pat) {
            crypto.push(CryptoConstant { algorithm: alg.into(), kind: kind.into(), offset: pos as u64, evidence: evidence.into() });
        }
    }
    // Embedded PEM certificates and public keys
    let mut certificates = Vec::new();
    let pem_markers: &[(&str, &[u8], &[u8])] = &[
        ("X.509 Certificate (PEM)", b"-----BEGIN CERTIFICATE-----", b"-----END CERTIFICATE-----"),
        ("Public Key (PEM)", b"-----BEGIN PUBLIC KEY-----", b"-----END PUBLIC KEY-----"),
        ("RSA Public Key (PEM)", b"-----BEGIN RSA PUBLIC KEY-----", b"-----END RSA PUBLIC KEY-----"),
    ];
    for &(kind, begin, end) in pem_markers {
        let mut from = 0usize;
        while certificates.len() < 32 {
            let Some(rel) = memmem::find(&data[from..], begin) else { break };
            let start = from + rel;
            let search = &data[start..data.len().min(start + 32 * 1024)];
            if let Some(erel) = memmem::find(search, end) {
                // Programs that look for certificates have the markers without one between them.
                if !is_pem_body(&search[begin.len()..erel.max(begin.len())]) {
                    from = start + begin.len();
                    continue;
                }
                let len = erel + end.len();
                certificates.push(CertificateInfo { kind: kind.into(), offset: start as u64, bytes: len as u64 });
                from = start + len;
            } else {
                from = start + begin.len();
            }
        }
    }

    // Embedded Protobuf FileDescriptorProto descriptors (uncompressed + gzip-compressed Go/protoc)
    let mut protobufs = Vec::new();
    let mut seen_files = BTreeSet::new();
    scan_raw_protobuf_descriptors(data, &mut protobufs, &mut seen_files);
    if data.len() <= 32 * 1024 * 1024 {
        scan_gzip_protobuf_descriptors(data, &mut protobufs, &mut seen_files);
    }

    if crypto.is_empty() && certificates.is_empty() && protobufs.is_empty() {
        return None;
    }
    crypto.sort_by(|a, b| (a.offset, &a.algorithm).cmp(&(b.offset, &b.algorithm)));
    certificates.sort_by(|a, b| a.offset.cmp(&b.offset));
    protobufs.sort_by(|a, b| a.file.cmp(&b.file));
    Some(ProtocolArtifacts { crypto, certificates, protobufs })
}

// ---------------------------------------------------------------------------
// Pure-Rust Protobuf Wire Decoder for `google.protobuf.FileDescriptorProto`
// ---------------------------------------------------------------------------

fn read_varint(b: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let byte = *b.get(*pos)?;
        *pos += 1;
        val |= ((byte & 0x7f) as u64) << shift;
        if (byte & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
    }
    None
}

fn read_wire_field<'a>(b: &'a [u8], pos: &mut usize) -> Option<(u32, u8, WireVal<'a>)> {
    let tag = read_varint(b, pos)?;
    let field_num = (tag >> 3) as u32;
    let wire_type = (tag & 0x7) as u8;
    if field_num == 0 {
        return None;
    }
    let val = match wire_type {
        0 => WireVal::Varint(read_varint(b, pos)?),
        1 => {
            if *pos + 8 > b.len() {
                return None;
            }
            *pos += 8;
            WireVal::Skip
        }
        2 => {
            let len = read_varint(b, pos)? as usize;
            let s = b.get(*pos..pos.checked_add(len)?)?;
            *pos += len;
            WireVal::Bytes(s)
        }
        5 => {
            if *pos + 4 > b.len() {
                return None;
            }
            *pos += 4;
            WireVal::Skip
        }
        _ => return None,
    };
    Some((field_num, wire_type, val))
}

enum WireVal<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
    Skip,
}

fn proto_scalar_type(code: u64) -> &'static str {
    match code {
        1 => "double",
        2 => "float",
        3 => "int64",
        4 => "uint64",
        5 => "int32",
        6 => "fixed64",
        7 => "fixed32",
        8 => "bool",
        9 => "string",
        10 => "group",
        11 => "message",
        12 => "bytes",
        13 => "uint32",
        14 => "enum",
        15 => "sfixed32",
        16 => "sfixed64",
        17 => "sint32",
        18 => "sint64",
        _ => "unknown",
    }
}

fn proto_label(code: u64) -> Option<&'static str> {
    match code {
        1 => Some("optional"),
        2 => Some("required"),
        3 => Some("repeated"),
        _ => None,
    }
}

fn is_valid_ident(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'-'))
}

fn decode_field_descriptor(b: &[u8]) -> Option<ProtobufField> {
    let mut pos = 0usize;
    let mut name = None;
    let mut number = None;
    let mut label = None;
    let mut ty_code = None;
    let mut type_name = None;
    while pos < b.len() {
        let (fnm, _, val) = read_wire_field(b, &mut pos)?;
        match (fnm, val) {
            (1, WireVal::Bytes(sl)) => {
                let s = std::str::from_utf8(sl).ok()?;
                if !is_valid_ident(s) {
                    return None;
                }
                name = Some(s.to_string());
            }
            (3, WireVal::Varint(v)) => number = Some(v as u32),
            (4, WireVal::Varint(v)) => label = proto_label(v).map(String::from),
            (5, WireVal::Varint(v)) => ty_code = Some(v),
            (6, WireVal::Bytes(sl)) => {
                if let Ok(s) = std::str::from_utf8(sl) {
                    if is_valid_ident(s) {
                        type_name = Some(s.trim_start_matches('.').to_string());
                    }
                }
            }
            _ => {}
        }
    }
    let name = name?;
    let number = number?;
    if number == 0 || number > 536_870_911 {
        return None;
    }
    let ty = type_name.unwrap_or_else(|| proto_scalar_type(ty_code.unwrap_or(0)).into());
    Some(ProtobufField { number, name, ty, label })
}

fn decode_message_descriptor(b: &[u8]) -> Option<ProtobufMessage> {
    let mut pos = 0usize;
    let mut name = None;
    let mut fields = Vec::new();
    while pos < b.len() {
        let (fnm, _, val) = read_wire_field(b, &mut pos)?;
        match (fnm, val) {
            (1, WireVal::Bytes(sl)) => {
                let s = std::str::from_utf8(sl).ok()?;
                if !is_valid_ident(s) {
                    return None;
                }
                name = Some(s.to_string());
            }
            (2, WireVal::Bytes(sl)) => {
                if let Some(f) = decode_field_descriptor(sl) {
                    fields.push(f);
                }
            }
            _ => {}
        }
    }
    let name = name?;
    Some(ProtobufMessage { name, fields })
}

pub fn decode_file_descriptor_proto(b: &[u8]) -> Option<ProtobufSchema> {
    let mut pos = 0usize;
    let mut file = None;
    let mut package = None;
    let mut messages = Vec::new();
    let mut steps = 0usize;
    while pos < b.len() && steps < 256 {
        steps += 1;
        let Some((fnm, _, val)) = read_wire_field(b, &mut pos) else { break };
        match (fnm, val) {
            (1, WireVal::Bytes(sl)) => {
                let s = std::str::from_utf8(sl).ok()?;
                if s.ends_with(".proto") && is_valid_ident(s) {
                    file = Some(s.to_string());
                } else {
                    return None;
                }
            }
            (2, WireVal::Bytes(sl)) => {
                if let Ok(s) = std::str::from_utf8(sl) {
                    if is_valid_ident(s) {
                        package = Some(s.to_string());
                    }
                }
            }
            (4, WireVal::Bytes(sl)) => {
                if let Some(msg) = decode_message_descriptor(sl) {
                    messages.push(msg);
                }
            }
            _ => {}
        }
    }
    let file = file?;
    if messages.is_empty() {
        return None;
    }
    Some(ProtobufSchema { file, package, messages })
}

fn scan_raw_protobuf_descriptors(data: &[u8], out: &mut Vec<ProtobufSchema>, seen: &mut BTreeSet<String>) {
    // Look for `.proto` preceded within 120 bytes by `0x0a <len>` (field 1 wire tag).
    let needle = b".proto";
    let mut from = 0usize;
    while out.len() < 32 {
        let Some(rel) = memmem::find(&data[from..], needle) else { break };
        let end = from + rel + needle.len();
        let lo = end.saturating_sub(120);
        for start in lo..end.saturating_sub(6) {
            if data[start] == 0x0a {
                let name_len = data[start + 1] as usize;
                if start + 2 + name_len == end {
                    let window = &data[start..data.len().min(start + 64 * 1024)];
                    if let Some(schema) = decode_file_descriptor_proto(window) {
                        if seen.insert(schema.file.clone()) {
                            out.push(schema);
                        }
                        break;
                    }
                }
            }
        }
        from = end;
    }
}

fn gunzip_limited(b: &[u8], limit: usize) -> Option<Vec<u8>> {
    if b.len() < 18 || b[0] != 0x1f || b[1] != 0x8b || b[2] != 0x08 {
        return None;
    }
    let flg = b[3];
    let mut p = 10usize;
    if (flg & 0x04) != 0 {
        let xlen = u16::from_le_bytes([*b.get(p)?, *b.get(p + 1)?]) as usize;
        p = p.checked_add(2 + xlen)?;
    }
    if (flg & 0x08) != 0 {
        while *b.get(p)? != 0 {
            p += 1;
        }
        p += 1;
    }
    if (flg & 0x10) != 0 {
        while *b.get(p)? != 0 {
            p += 1;
        }
        p += 1;
    }
    if (flg & 0x02) != 0 {
        p = p.checked_add(2)?;
    }
    if p >= b.len() {
        return None;
    }
    miniz_oxide::inflate::decompress_to_vec_with_limit(&b[p..], limit).ok()
}

fn scan_gzip_protobuf_descriptors(data: &[u8], out: &mut Vec<ProtobufSchema>, seen: &mut BTreeSet<String>) {
    let mut from = 0usize;
    let mut attempts = 0usize;
    while out.len() < 32 && attempts < 64 {
        let Some(rel) = memmem::find(&data[from..], &[0x1f, 0x8b, 0x08]) else { break };
        let pos = from + rel;
        attempts += 1;
        let slice = &data[pos..data.len().min(pos + 64 * 1024)];
        if let Some(raw) = gunzip_limited(slice, 256 * 1024) {
            if let Some(schema) = decode_file_descriptor_proto(&raw) {
                if seen.insert(schema.file.clone()) {
                    out.push(schema);
                }
            }
        }
        from = pos + 3;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pb_bytes(field: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![((field << 3) | 2) as u8, payload.len() as u8];
        out.extend_from_slice(payload);
        out
    }

    fn pb_varint(field: u32, val: u64) -> Vec<u8> {
        vec![(field << 3) as u8, val as u8]
    }

    #[test]
    fn computed_tables_match_the_published_values() {
        let (sbox, inverse) = aes_sboxes();
        assert_eq!(sbox[..4], [0x63, 0x7c, 0x77, 0x7b]);
        assert_eq!((sbox[0x53], sbox[0xff]), (0xed, 0x16)); // FIPS 197
        assert_eq!((inverse[0], inverse[0xff]), (0x52, 0x7d));
        let k = sha256_constants();
        assert_eq!((k[0], k[1], k[63]), (0x428a2f98, 0x71374491, 0xc67178f2)); // FIPS 180-4
        let crc = crc32_table();
        assert_eq!((crc[1], crc[255]), (0x77073096, 0x2d02ef8d));
    }

    #[test]
    fn a_program_that_looks_for_ciphers_does_not_contain_them() {
        // The first sixteen bytes of each table, as a scanner would carry them.
        let mut scanner = aes_sboxes().0[..16].to_vec();
        scanner.extend_from_slice(&words(&sha256_constants(), false)[..16]);
        scanner.extend_from_slice(&words(&crc32_table(), false)[..16]);
        scanner.extend_from_slice(&[0xaa; 1024]);
        assert!(extract(&scanner).is_none());
    }

    #[test]
    fn markers_without_a_certificate_are_none() {
        let (begin, end) = ("-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----");
        let count = |s: String| extract(s.as_bytes()).map_or(0, |p| p.certificates.len());
        assert_eq!(count(format!("{begin}{end}-----BEGIN PUBLIC KEY----------END PUBLIC KEY-----")), 0);
        assert_eq!(count(format!("expected {begin} before {end} in the file")), 0);
        assert_eq!(count(format!("{begin}\nMIIB+/8=\n{end}")), 1);
        assert_eq!(count(format!("{begin}\\nMIIB\\nAAAA\\n{end}")), 1);
        // Markers alone do not hide the certificate behind them.
        assert_eq!(count(format!("{begin}{end}{begin}\nMIIB\n{end}")), 1);
    }

    #[test]
    fn detects_crypto_pem_and_protobuf_descriptor() {
        let mut blob = Vec::new();
        blob.extend_from_slice(&aes_sboxes().0);
        blob.extend_from_slice(&words(&sha256_constants(), false));
        blob.extend_from_slice(b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n");

        // Build FileDescriptorProto: file="telemetry.proto", package="acme.v1", message="Reading" { int64 timestamp = 1; double value = 2; }
        let mut f1 = Vec::new();
        f1.extend_from_slice(&pb_bytes(1, b"timestamp"));
        f1.extend_from_slice(&pb_varint(3, 1));
        f1.extend_from_slice(&pb_varint(4, 1)); // optional
        f1.extend_from_slice(&pb_varint(5, 3)); // int64
        let mut f2 = Vec::new();
        f2.extend_from_slice(&pb_bytes(1, b"value"));
        f2.extend_from_slice(&pb_varint(3, 2));
        f2.extend_from_slice(&pb_varint(5, 1)); // double
        let mut msg = Vec::new();
        msg.extend_from_slice(&pb_bytes(1, b"Reading"));
        msg.extend_from_slice(&pb_bytes(2, &f1));
        msg.extend_from_slice(&pb_bytes(2, &f2));
        let mut fdp = Vec::new();
        fdp.extend_from_slice(&pb_bytes(1, b"telemetry.proto"));
        fdp.extend_from_slice(&pb_bytes(2, b"acme.v1"));
        fdp.extend_from_slice(&pb_bytes(4, &msg));
        blob.extend_from_slice(&fdp);

        let p = extract(&blob).expect("protocols extracted");
        assert!(p.crypto.iter().any(|c| c.algorithm == "AES"));
        assert!(p.crypto.iter().any(|c| c.algorithm == "SHA-256"));
        assert_eq!(p.certificates.len(), 1);
        assert_eq!(p.protobufs.len(), 1);
        assert_eq!(p.protobufs[0].file, "telemetry.proto");
        assert_eq!(p.protobufs[0].package.as_deref(), Some("acme.v1"));
        assert_eq!(p.protobufs[0].messages[0].name, "Reading");
        assert_eq!(p.protobufs[0].messages[0].fields.len(), 2);
        assert_eq!(p.protobufs[0].messages[0].fields[0].ty, "int64");
        assert_eq!(p.protobufs[0].messages[0].fields[1].ty, "double");
    }
}
