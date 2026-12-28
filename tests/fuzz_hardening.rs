//! Deterministic adversarial & malformed-input fuzz-hardening suite.
//!
//! Exercises every binary container, UI parser, bytecode lifter, protocol decoder,
//! redactor, and capture fusion parser against truncated, zeroed, max-byte, nested,
//! length-bomb, and pseudo-random payloads to guarantee zero panics and bounded time.

use binspec::{analyze, capture, clift, dotnet, jvm, protocols, redact, security, surfaces, ui};

struct XorShift64(u64);
impl XorShift64 {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| (self.next() & 0xff) as u8).collect()
    }
}

fn adversarial_corpus() -> Vec<Vec<u8>> {
    let mut out = vec![
        Vec::new(),
        vec![0u8; 1],
        vec![0u8; 64],
        vec![0xffu8; 64],
        vec![0xffu8; 512],
        // Truncated / bogus magic headers & length bombs
        b"MZ\x90\x00".to_vec(),
        [b"MZ".as_slice(), &[0xff; 128]].concat(),
        b"\x7fELF\x02\x01\x01\x00".to_vec(),
        [b"\x7fELF\x02\x01\x01\x00".as_slice(), &[0xff; 120]].concat(),
        b"\xca\xfe\xba\xbe\x00\x00\x00\x34\xff\xff".to_vec(),
        [b"\xca\xfe\xba\xbe\x00\x00\x00\x34\x00\x05".as_slice(), &[1, 0xff, 0xff, 0x41]].concat(),
        [b"PK\x03\x04".as_slice(), &[0xff; 64]].concat(),
        [b"qres\x00\x00\x00\x02".as_slice(), &[0xff; 64]].concat(),
        [b"NIBArchive".as_slice(), &[0xff; 80]].concat(),
        [b"XBF\0".as_slice(), &[0x41, 0x00].repeat(64)].concat(),
        [b"BSJB".as_slice(), &[0xff; 80]].concat(),
        [b"\x03\x00\x08\x00\xff\xff\xff\xff\x01\x00\x1c\x00\xff\xff\xff\xff".as_slice(), &[0xff; 64]].concat(),
        // Bogus Electron ASAR pickle header with max sizes
        [&[4, 0, 0, 0, 0xff, 0xff, 0xff, 0x7f, 0xff, 0xff, 0xff, 0x7f, 0xff, 0xff, 0xff, 0x7f][..], b"{{\"files\":{}}}"].concat(),
        // Deeply nested XML/HTML & QML
        format!("{}{}", "<interface><object class=\"GtkBox\">".repeat(80), "</object></interface>".repeat(80)).into_bytes(),
        format!("import QtQuick 2.15\n{}{}", "Item { ".repeat(120), "}".repeat(120)).into_bytes(),
        // Delphi forms: length bombs, endless nesting, unknown types of values
        [b"TPF0\x01T\x01F\x01P\x0a".as_slice(), &[0xff; 64]].concat(),
        [b"TPF0".as_slice(), &b"\x01T\x01F\x00".repeat(400)].concat(),
        [b"TPF0\x01T\x01F\x01P".as_slice(), &[0x01; 400]].concat(),
        [b"TPF0\x01T\x01F\x01P\x0e".as_slice(), &[0x01; 400]].concat(),
        [b"TPF0\xf2\x0e\x01T\x01F\x01P\x63".as_slice(), &[0xff; 16]].concat(),
        // Bogus gzip & Protobuf varint loops
        [&[0x1f, 0x8b, 0x08, 0x1f][..], &[0xff; 64]].concat(),
        [&[0x0a, 0x07][..], b"a.proto", &[0xff; 64]].concat(),
    ];
    let mut rng = XorShift64(0xdead_beef_cafe_1337);
    for len in [4, 16, 64, 256, 1024] {
        for _ in 0..8 {
            out.push(rng.bytes(len));
        }
    }
    // Random bytes with injected magic prefixes
    let magics: &[&[u8]] = &[
        b"MZ",
        b"\x7fELF",
        b"\xca\xfe\xba\xbe\x00\x00\x00\x34",
        b"PK\x03\x04",
        b"qres\x00\x00\x00\x02",
        b"NIBArchive",
        b"XBF\0",
        b"\x03\x00\x08\x00",
        b"BSJB",
        b"\x00asm\x01\x00\x00\x00",
    ];
    for m in magics {
        for _ in 0..4 {
            let mut v = m.to_vec();
            v.extend_from_slice(&rng.bytes(192));
            out.push(v);
        }
    }
    out
}

#[test]
fn all_binary_parsers_and_lifters_survive_adversarial_inputs_without_panic() {
    let corpus = adversarial_corpus();
    for sample in &corpus {
        let mut m = analyze::empty_model();
        let _ = ui::pe_rsrc::extract_pe_resources(sample);
        let _ = ui::containers::extract_containers(sample);
        let _ = ui::markup::extract_embedded_markup(sample, &[], &[]);
        let _ = ui::bundle::pe_subsystem(sample);
        let mut bres = ui::bundle::BundleScanResult::default();
        let _ = ui::bundle::extract_asar(sample, &mut bres);
        let _ = jvm::lift_if_jvm(sample, &mut m, 64, false);
        let mut dm = analyze::empty_model();
        let _ = dotnet::lift_if_dotnet(sample, &mut dm, 64, false);
        let _ = protocols::extract(sample);
        let _ = security::audit(sample, &m);
        let _ = surfaces::discover(sample, &m, None);
        let _ = ui::extract(sample, &m);

        let text = String::from_utf8_lossy(sample);
        let (r1, _) = redact::redact_str(&text);
        let (r2, n2) = redact::redact_str(&r1);
        assert_eq!(r1, r2, "redaction must be idempotent");
        assert_eq!(n2, 0);
        let _ = ui::bundle::parse_appx_manifest(&text, &mut bres);
        let _ = capture::merge_ui_capture(&mut m, &text);
        let _ = capture::merge_har(&mut m, &text);
        let _ = clift::lift(&text);
    }
}
