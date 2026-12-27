//! Cryptographic constant detection, embedded PEM X.509 certificate extraction,
//! and pure-Rust embedded Protobuf `FileDescriptorProto` wire schema recovery.

use crate::ir::{CertificateInfo, CryptoConstant, ProtobufField, ProtobufMessage, ProtobufSchema, ProtocolArtifacts};
use std::collections::BTreeSet;

const AES_SBOX_PREFIX: [u8; 16] = [0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76];
const AES_INV_SBOX_PREFIX: [u8; 16] = [0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb];
const SHA256_K_LE: [u8; 16] = [0x98, 0x2f, 0x8a, 0x42, 0x91, 0x44, 0x37, 0x71, 0xcf, 0xfb, 0xc0, 0xb5, 0xa5, 0xdb, 0xb5, 0xe9];
const SHA256_K_BE: [u8; 16] = [0x42, 0x8a, 0x2f, 0x98, 0x71, 0x37, 0x44, 0x91, 0xb5, 0xc0, 0xfb, 0xcf, 0xe9, 0xb5, 0xdb, 0xa5];
const CRC32_IEEE_LE: [u8; 16] = [0x00, 0x00, 0x00, 0x00, 0x96, 0x30, 0x07, 0x77, 0x2c, 0x61, 0x0e, 0xee, 0xba, 0x51, 0x09, 0x99];
const CRC32_IEEE_BE: [u8; 16] = [0x00, 0x00, 0x00, 0x00, 0x77, 0x07, 0x30, 0x96, 0xee, 0x0e, 0x61, 0x2c, 0x99, 0x09, 0x51, 0xba];
const MD5_IV_LE: [u8; 16] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10];
const CHACHA_SIGMA: &[u8; 16] = b"expand 32-byte k";
const CHACHA_TAU: &[u8; 16] = b"expand 16-byte k";

/// Scan raw binary bytes for crypto constants, embedded PEM certificates, and Protobuf schemas.
pub fn extract(data: &[u8]) -> Option<ProtocolArtifacts> {
    if data.len() < 16 {
        return None;
    }
    let mut crypto = Vec::new();
    let mut seen_alg = BTreeSet::new();
    let sigs: &[(&str, &str, &[u8])] = &[
        ("AES", "forward_sbox", &AES_SBOX_PREFIX),
        ("AES", "inverse_sbox", &AES_INV_SBOX_PREFIX),
        ("SHA-256", "round_constants_le", &SHA256_K_LE),
        ("SHA-256", "round_constants_be", &SHA256_K_BE),
        ("CRC32-IEEE", "lookup_table_le", &CRC32_IEEE_LE),
        ("CRC32-IEEE", "lookup_table_be", &CRC32_IEEE_BE),
        ("MD5/SHA-1", "init_vector_le", &MD5_IV_LE),
        ("ChaCha20/Salsa20", "sigma_constant", CHACHA_SIGMA),
        ("ChaCha20/Salsa20", "tau_constant", CHACHA_TAU),
    ];
    for &(alg, kind, pat) in sigs {
        if let Some(pos) = data.windows(pat.len()).position(|w| w == pat) {
            if seen_alg.insert((alg, kind)) {
                crypto.push(CryptoConstant { algorithm: alg.into(), kind: kind.into(), offset: pos as u64 });
            }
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
            let Some(rel) = data[from..].windows(begin.len()).position(|w| w == begin) else { break };
            let start = from + rel;
            let search = &data[start..data.len().min(start + 32 * 1024)];
            if let Some(erel) = search.windows(end.len()).position(|w| w == end) {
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
        let Some(rel) = data[from..].windows(needle.len()).position(|w| w == needle) else { break };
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
        let Some(rel) = data[from..].windows(3).position(|w| w == [0x1f, 0x8b, 0x08]) else { break };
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
    fn detects_crypto_pem_and_protobuf_descriptor() {
        let mut blob = Vec::new();
        blob.extend_from_slice(&AES_SBOX_PREFIX);
        blob.extend_from_slice(&SHA256_K_LE);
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
