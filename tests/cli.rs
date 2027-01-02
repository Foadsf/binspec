//! Runs the program on samples compiled from `programs/sample.c`.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn run(file: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_binspec")).arg(file).args(args).output().unwrap()
}

fn text(file: &Path, args: &[&str]) -> String {
    let o = run(file, args);
    assert!(o.status.success(), "{}: {}", file.display(), String::from_utf8_lossy(&o.stderr));
    String::from_utf8(o.stdout).unwrap()
}

fn json(file: &Path, args: &[&str]) -> Value {
    let args: Vec<&str> = args.iter().copied().chain(["-f", "json"]).collect();
    serde_json::from_str(&text(file, &args)).unwrap()
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/bin").join(name)
}

fn names(list: &Value) -> Vec<&str> {
    list.as_array().unwrap().iter().map(|f| f["name"].as_str().unwrap()).collect()
}

fn names_of(list: &Value) -> Vec<&str> {
    list.as_array().unwrap().iter().map(|n| n.as_str().unwrap()).collect()
}

fn temporary(name: &str, data: &[u8]) -> PathBuf {
    let p = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::write(&p, data).unwrap();
    p
}

/// Name, format, system, architecture; samples are stripped unless the system needs symbols.
const SAMPLES: &[(&str, &str, &str, &str)] = &[
    ("aarch64-linux-gnu", "ELF", "linux", "aarch64"),
    ("aarch64-macos", "Mach-O", "darwin", "aarch64"),
    ("aarch64-windows-gnu", "PE", "windows", "aarch64"),
    ("arm-linux-gnueabihf", "ELF", "linux", "arm"),
    ("loongarch64-linux-gnu", "ELF", "linux", "loongarch64"),
    ("mips-linux-gnueabi", "ELF", "linux", "mips"),
    ("mips64-linux-gnuabi64", "ELF", "linux", "mips64"),
    ("mipsel-linux-gnueabi", "ELF", "linux", "mips"),
    ("powerpc64le-linux-gnu", "ELF", "linux", "powerpc64"),
    ("riscv64-linux-gnu", "ELF", "linux", "riscv64"),
    ("x86-linux-gnu", "ELF", "linux", "x86"),
    ("x86-windows-gnu", "PE", "windows", "x86"),
    ("x86_64-freebsd", "ELF", "freebsd", "x86_64"),
    ("x86_64-linux-gnu", "ELF", "linux", "x86_64"),
    ("x86_64-macos", "Mach-O", "darwin", "x86_64"),
    ("x86_64-netbsd", "ELF", "netbsd", "x86_64"),
    ("x86_64-windows-gnu", "PE", "windows", "x86_64"),
];

#[test]
fn every_platform_yields_the_same_facts() {
    for (name, format, os, arch) in SAMPLES {
        let m = json(&fixture(&format!("sample.{name}")), &[]);
        assert_eq!((m["format"].as_str(), m["os"].as_str(), m["architecture"].as_str()), (Some(*format), Some(*os), Some(*arch)), "{name}");
        let functions = m["functions"].as_array().unwrap();
        assert!(functions.iter().all(|f| f["recovery"] != "failed"), "{name}");
        let imports = names(&m["imports"]);
        for want in ["malloc", "strncpy", "qsort", "exit"] {
            assert!(imports.contains(&want), "{name}: {want} in {imports:?}");
        }
        // The function that prints the checksum is `main`; it sorts and has a loop.
        let main = functions.iter().find(|f| f["strings"].to_string().contains("crc %08x")).unwrap_or_else(|| panic!("{name}: no main"));
        assert!(main["uses"].to_string().contains("qsort"), "{name}");
        assert!(main["cyclomatic_complexity"].as_u64().unwrap() >= 3, "{name}");
        assert!(m["strings"].to_string().contains("hexagon"), "{name}");
    }
}

#[test]
fn output_does_not_depend_on_scheduling() {
    for name in [
        "sample.x86_64-windows-gnu",
        "sample.arm-linux-gnueabihf",
        "modes.arm-linux-gnueabihf",
        "stubs-pic.arm-linux-gnueabihf",
        "arm-mixed.arm-linux-gnueabihf",
        "arm-sym-mode.arm-linux-gnueabihf",
        "arm-exidx-mode.arm-linux-gnueabihf",
        "arm-hidden-mode.arm-linux-gnueabihf",
        "arm-stub-names.arm-linux-gnueabihf",
        "arm-stub-mode.arm-linux-gnueabihf",
        "sample.mips-linux-gnueabi",
        "sample.aarch64-macos",
        "sample.riscv64-linux-gnu",
        "unoptimised.x86_64-linux-gnu",
    ] {
        for format in ["json", "sysml", "plantuml", "mermaid", "c"] {
            let one = text(&fixture(name), &["-f", format, "-j", "1"]);
            assert_eq!(one, text(&fixture(name), &["-f", format, "-j", "7"]), "{name} {format}");
        }
    }
}

/// Repeats every reading in a new worker; what the first one read before must not matter.
#[test]
fn nothing_survives_in_a_worker() {
    for name in ["sample.x86_64-windows-gnu", "sample.arm-linux-gnueabihf"] {
        let o = Command::new(env!("CARGO_BIN_EXE_binspec")).arg(fixture(name)).args(["-q", "-f", "json", "-j", "2"]).env("BINSPEC_CHECK", "1").output().unwrap();
        let said = String::from_utf8_lossy(&o.stderr);
        assert!(o.status.success() && !said.contains("not the same"), "{name}: {said}");
        let o = Command::new(env!("CARGO_BIN_EXE_binspec")).arg(fixture(name)).args(["-q", "--where", "main", "-j", "2"]).env("BINSPEC_CHECK", "1").output().unwrap();
        let said = String::from_utf8_lossy(&o.stderr);
        assert!(!said.contains("not the same"), "{name}, with places: {said}");
    }
    for name in [
        "modes.arm-linux-gnueabihf",
        "stubs-pic.arm-linux-gnueabihf",
        "arm-mixed.arm-linux-gnueabihf",
        "arm-sym-mode.arm-linux-gnueabihf",
        "arm-exidx-mode.arm-linux-gnueabihf",
        "arm-hidden-mode.arm-linux-gnueabihf",
        "arm-stub-names.arm-linux-gnueabihf",
        "arm-stub-mode.arm-linux-gnueabihf",
    ] {
        let o = Command::new(env!("CARGO_BIN_EXE_binspec")).arg(fixture(name)).args(["-q", "-f", "json", "-j", "2"]).env("BINSPEC_CHECK", "1").output().unwrap();
        let said = String::from_utf8_lossy(&o.stderr);
        assert!(o.status.success() && !said.contains("not the same"), "{name}: {said}");
    }
}

#[test]
fn a_kept_reading_gives_the_same_specification() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("kept_{}", std::process::id()));
    let kept = ["--cache-dir", dir.to_str().unwrap()];
    for name in ["sample.x86_64-linux-gnu", "sample.arm-linux-gnueabihf", "forward.aarch64-linux-gnu", "sample.riscv64-linux-gnu"] {
        let f = fixture(name);
        // The whole model is found again with the same options, single functions with others.
        let first = text(&f, &[&kept[..], &["-f", "json"]].concat());
        let again = text(&f, &[&kept[..], &["-f", "json", "--redact-secrets"]].concat());
        assert_eq!(first, text(&f, &["-f", "json"]), "{name}");
        assert_eq!(again, text(&f, &["-f", "json", "--redact-secrets"]), "{name}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn text_that_only_looks_like_the_start_of_a_secret_does_no_harm() {
    for (i, s) in ["Authorization: Bearer ", "header Bearer \u{e9}t\u{e9}", "Basic \u{1f600}", "?token=\u{e9}", "password="].iter().enumerate() {
        let f = temporary(&format!("prefix{i}"), format!("{s}\0some more text here\0").as_bytes());
        for args in [&["-f", "json"][..], &["-f", "sysml", "--redact-secrets"]] {
            text(&f, args);
        }
    }
}
#[test]
fn unoptimised_switch_is_a_switch() {
    let c = text(&fixture("unoptimised.x86_64-linux-gnu"), &["-f", "c", "--function", "describe"]);
    for want in ["switch (param_1)", "case 6:", "\"star\"", "default:", "\"unknown shape\""] {
        assert!(c.contains(want), "{want} in\n{c}");
    }
}

/// Rust and C compilers leave out the test of the index where a switch covers every value.
#[test]
fn switches_over_every_value_are_recovered() {
    let m = json(&fixture("tables.x86_64-linux-gnu"), &[]);
    let functions = m["functions"].as_array().unwrap();
    let find = |name: &str| functions.iter().find(|f| f["name"] == name).unwrap_or_else(|| panic!("no {name}"));
    for name in ["by_field", "by_niche", "by_size"] {
        let f = find(name);
        assert_eq!(f["recovery"], "complete", "{name}: {}", f["warnings"]);
        assert!(f["cyclomatic_complexity"].as_u64().unwrap() >= 6, "{name}: {}", f["cyclomatic_complexity"]);
        let c = text(&fixture("tables.x86_64-linux-gnu"), &["-f", "c", "--function", name]);
        assert!(c.contains("switch") && c.contains("case 4:"), "{name}:\n{c}");
    }
    // The decompiler used to crash on tables of jumps that it does not reach.
    let c = text(&fixture("tables.x86_64-linux-gnu"), &["-f", "c", "--function", "by_two"]);
    assert!(c.contains("complete") && c.contains("param_2 + 1") && c.contains("param_2 + 2") && !c.contains("param_2 + 4"), "{c}");
    // The last thing it does is to call a method. No table is missing there.
    assert_eq!(find("by_method")["calls_through_pointers"], true);
    for name in ["by_method", "by_hook", "by_slot", "by_start"] {
        let f = find(name);
        assert_eq!(f["recovery"], "complete", "{name}: {}", f["warnings"]);
        assert!(f.get("warnings").is_none_or(|w| !w.to_string().contains("jump")), "{name}: {}", f["warnings"]);
    }
}

/// Compilers stop a program with an instruction that is invalid on purpose. It ends the function, which
/// then never returns, and so do those that call it: nothing behind the call belongs to them.
#[test]
fn stop_instructions_are_no_damage() {
    for name in ["stops.riscv64-linux-gnu", "stops.powerpc64le-linux-gnu"] {
        let m = json(&fixture(name), &[]);
        let find = |wanted: &str| m["functions"].as_array().unwrap().iter().find(|f| f["name"] == wanted).unwrap_or_else(|| panic!("{name}: no {wanted}"));
        for (wanted, ends) in [("stop", true), ("report", true), ("checked", false)] {
            let f = find(wanted);
            assert_eq!(f["recovery"], "complete", "{wanted} in {name}: {}", f["warnings"]);
            assert_eq!(f["never_returns"] == true, ends, "{wanted} in {name}");
        }
        // PowerPC functions have a second entry point for calls from the same file, so go by what is called.
        for (wanted, instructions) in [("report", 15), ("checked", 20)] {
            let f = find(wanted);
            let calls = names_of(&f["calls"]);
            assert_eq!(calls.len(), 1, "{wanted} in {name}: {calls:?}");
            assert_eq!(find(calls[0])["never_returns"], true, "{wanted} in {name}: {calls:?}");
            assert!(f["instructions"].as_u64().unwrap() < instructions, "{wanted} in {name}: {}", f["instructions"]);
        }
        // Any other invalid instruction still means that something is missing.
        let f = find("damaged");
        assert_eq!(f["recovery"], "partial", "{name}");
        assert!(f["warnings"].to_string().contains("Bad instruction"), "{name}: {}", f["warnings"]);
    }
}

/// A distant function is reached with two instructions. The jump at the end of a function is a call all the same.
#[test]
fn far_jumps_lead_to_other_functions() {
    let m = json(&fixture("stops.riscv64-linux-gnu"), &[]);
    for name in ["drop", "drop_field"] {
        let f = m["functions"].as_array().unwrap().iter().find(|f| f["name"] == name).unwrap();
        assert_eq!(f["calls"], serde_json::json!(["release"]), "{name}");
        assert_eq!(f["recovery"], "complete", "{name}: {}", f["warnings"]);
        assert!(f["instructions"].as_u64().unwrap() < 6, "{name}: {}", f["instructions"]);
    }
}

/// One Thumb function does not make those behind it Thumb code, and the call to it says what it is.
#[test]
fn arm_and_thumb_code_are_told_apart() {
    let file = fixture("modes.arm-linux-gnueabihf");
    let whole = text(&file, &["-f", "json", "-j", "1"]);
    let m: Value = serde_json::from_str(&whole).unwrap();
    let functions = m["functions"].as_array().unwrap();
    assert_eq!(functions.len(), 6);
    for f in functions {
        assert_eq!(f["recovery"], "complete", "{}: {}", f["name"], f["warnings"]);
    }
    // Each has a number of its own, in this order: before, short_code, after_1, after_2, after_3.
    let c = text(&file, &["-f", "c"]);
    let mut from = 0;
    for number in ["11", "7", "13", "17", "19"] {
        let found = c[from..].match_indices(number).find(|(i, _)| {
            let digit = |b: Option<&u8>| b.is_some_and(u8::is_ascii_alphanumeric);
            !digit(c.as_bytes()[..from + i].last()) && !digit(c.as_bytes().get(from + i + number.len()))
        });
        from += found.unwrap_or_else(|| panic!("no {number} in\n{}", &c[from..])).0;
    }
    assert!(c.contains("1234") || c.contains("0x4d2"), "{c}");
    for jobs in ["2", "4"] {
        assert_eq!(text(&file, &["-f", "json", "-j", jobs]), whole, "with {jobs} workers");
    }
}

/// Processors that count program memory in words are told addresses in bytes all the same.
#[test]
fn avr_code_is_read_instruction_by_instruction() {
    // add r24, r25; ret
    let short = temporary("avr_short", &[0x89, 0x0f, 0x08, 0x95]);
    let m = json(&short, &["--arch", "avr"]);
    let f = &m["functions"][0];
    assert_eq!((&f["recovery"], &f["instructions"], &f["size"]), (&"complete".into(), &2.into(), &4.into()), "{f}");
    // ldi r24, 5; rcall 0xa; sts 0x100, r24; ret; and at 0xa: add r24, r24; ret
    let code = [0x85, 0xe0, 0x03, 0xd0, 0x80, 0x93, 0x00, 0x01, 0x08, 0x95, 0x88, 0x0f, 0x08, 0x95];
    for (base, first, second) in [("0", "0x0", "0xa"), ("0x200", "0x200", "0x20a")] {
        let m = json(&temporary("avr_call", &code), &["--arch", "avr", "--base", base]);
        let functions = m["functions"].as_array().unwrap();
        let found: Vec<_> = functions.iter().map(|f| (f["address"].as_str().unwrap(), f["size"].as_u64().unwrap(), f["recovery"].as_str().unwrap())).collect();
        assert_eq!(found, [(first, 10, "complete"), (second, 4, "complete")]);
        assert_eq!(functions[0]["calls"], serde_json::json!([functions[1]["name"]]));
        let global = m["globals"].as_array().unwrap().iter().find(|g| g["name"].as_str().unwrap().ends_with("0100")).unwrap();
        assert_eq!(global["address"], "0x100", "{global}");
    }
}

/// The names of the memories differ, and so does what an address in them means.
#[test]
fn variables_of_small_processors_have_addresses() {
    // MSP430: add &0x300, &0x302; ret
    let m = json(&temporary("msp430", &[0x92, 0x52, 0x00, 0x03, 0x02, 0x03, 0x30, 0x41]), &["--arch", "msp430", "--base", "0xc000"]);
    let mut at: Vec<&str> = m["globals"].as_array().unwrap().iter().map(|g| g["address"].as_str().unwrap()).collect();
    at.sort_unstable();
    assert_eq!(at, ["0x300", "0x302"], "{}", m["globals"]);
    // 8051: mov a, 30h; add a, 31h; mov 40h, a; ret
    let m = json(&temporary("8051", &[0xe5, 0x30, 0x25, 0x31, 0xf5, 0x40, 0x22]), &["--arch", "8051:BE:16:default"]);
    for g in m["globals"].as_array().unwrap() {
        let (name, address) = (g["name"].as_str().unwrap(), g["address"].as_str().unwrap());
        if name.contains("INTMEM") {
            assert!(name.ends_with(address.trim_start_matches("0x")), "{g}");
            assert!(g["initial"].is_null(), "not a place in the program: {g}");
        }
    }
    assert!(m["globals"].as_array().unwrap().iter().filter(|g| ["0x30", "0x31", "0x40"].contains(&g["address"].as_str().unwrap())).count() == 3, "{}", m["globals"]);
}

/// Small processors calculate with 8 or 16 bits. In C, where an int has 32, that takes a cast.
#[test]
fn narrow_arithmetic_wraps_around() {
    // cmp #1, &0x300; mov sr, &0x31c; ret. The result for 0x8000 is not negative.
    let code = [0x92, 0x93, 0x00, 0x03, 0x82, 0x42, 0x1c, 0x03, 0x30, 0x41];
    let c = text(&temporary("msp430_compare", &code), &["--arch", "msp430", "--base", "0xc000", "-f", "c"]);
    assert!(c.contains("(int16_t)(data_300 + -1) < 0") || c.contains("(int16_t)(data_300 - 1) < 0"), "{c}");
    // mov a, 28h; inc a; add a, #90; mov 40h, a; mov 42h, psw; ret. For 255 there is no carry.
    let code = [0xe5, 0x28, 0x04, 0x24, 0x5a, 0xf5, 0x40, 0x85, 0xd0, 0x42, 0x22];
    let c = text(&temporary("8051_carry", &code), &["--arch", "8051:BE:16:default", "-f", "c"]);
    assert!(c.contains("165 < (uint8_t)("), "{c}");
}

/// Programs for Linux are usually of the same kind of file as libraries.
#[test]
fn position_independent_programs_are_programs() {
    let mut file = std::fs::read(fixture("parts.x86_64-linux-gnu.so")).unwrap();
    assert_eq!(json(&temporary("library", &file), &["--detail", "structure"])["kind"], "shared_library");
    // Turn one of its program headers into one that names the dynamic linker.
    let at = |i: usize| 64 + 56 * i;
    let free = (0..file[56] as usize).find(|i| file[at(*i)..at(*i) + 4] == 0x6474_e551u32.to_le_bytes()).unwrap();
    file[at(free)..at(free) + 4].copy_from_slice(&3u32.to_le_bytes());
    assert_eq!(json(&temporary("program", &file), &["--detail", "structure"])["kind"], "executable");
    // An AppImage has a mark in a part of the header that is otherwise empty.
    file[8..11].copy_from_slice(b"AI\x02");
    assert!(json(&temporary("appimage", &file), &["--detail", "structure"])["diagnostics"].to_string().contains("--appimage-extract"));
}

/// Compilers for x86 compare with a number in memory in one instruction, which sets two flags.
#[test]
fn at_least_is_not_a_test_for_equality() {
    // comisd xmm0, [rdi+48h]; ja 1f; mov eax, 1; ret; 1: xor eax, eax; ret
    let code = [0x66, 0x0f, 0x2f, 0x47, 0x48, 0x77, 0x06, 0xb8, 1, 0, 0, 0, 0xc3, 0x31, 0xc0, 0xc3];
    let file = temporary("at_least", &code);
    let c = text(&file, &["--arch", "x86_64", "--base", "0x401000", "-f", "c"]);
    assert!(c.contains("<=") && !c.contains("=="), "{c}");
    let found = json(&file, &["--arch", "x86_64", "--base", "0x401000", "--bottlenecks"]);
    assert_eq!(found["findings"], serde_json::json!([]), "{c}");
}

#[test]
fn a_folder_is_not_reported_as_forbidden() {
    let o = run(&std::env::temp_dir(), &[]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("is a folder"), "{}", String::from_utf8_lossy(&o.stderr));
}

/// A function that needs too much is reported, and the others are read all the same.
#[test]
#[cfg(not(target_vendor = "apple"))]
fn memory_has_a_limit() {
    let read = |kilobytes: u32| -> Vec<Value> {
        let o = Command::new(env!("CARGO_BIN_EXE_binspec"))
            .arg(fixture("sample.x86_64-linux-gnu"))
            .args(["-j", "2", "-f", "json"])
            .env("BINSPEC_MEMORY", kilobytes.to_string())
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        serde_json::from_slice::<Value>(&o.stdout).unwrap()["functions"].as_array().unwrap().clone()
    };
    let hit = |l: &[Value]| l.iter().filter(|f| f["warnings"].to_string().contains("memory limit reached")).count();
    assert_eq!(hit(&read(1 << 20)), 0);
    // How much is enough for some of them depends on the system, so look for it.
    let sizes: Vec<(usize, usize)> = (4..16).map(|n| read(1 << n)).map(|l| (hit(&l), l.len())).collect();
    assert!(sizes.iter().any(|(hit, all)| *hit > 0 && hit < all), "{sizes:?}");
}

/// The size of a segment is only a claim. Ranges that go around the end of the memory never ended.
#[test]
fn segments_may_claim_any_size() {
    let elf = std::fs::read(fixture("tables.x86_64-linux-gnu")).unwrap();
    // The second LOAD entry of the program headers, which holds the code.
    let at = (0..8).map(|i| 64 + 56 * i).filter(|&o| elf[o..o + 4] == [1, 0, 0, 0]).nth(1).unwrap();
    for size in [u64::MAX, u64::MAX - 0x1000, 1 << 47] {
        let mut damaged = elf.clone();
        damaged[at + 40..at + 48].copy_from_slice(&size.to_le_bytes());
        let c = text(&temporary("claims", &damaged), &["-f", "c", "--function", "by_two"]);
        assert!(c.contains("param_2 + 1"), "{size:#x}: {c}");
    }
}

/// A wrapper that jumps to another function never touches what it passes on.
#[test]
fn forwarded_arguments_and_results_are_kept() {
    for name in ["x86_64-linux-gnu", "aarch64-linux-gnu", "riscv64-linux-gnu"] {
        let file = fixture(&format!("forward.{name}"));
        let m = json(&file, &[]);
        let functions = m["functions"].as_array().unwrap();
        for wanted in ["mix", "same", "above", "part"] {
            let f = functions.iter().find(|f| f["name"] == wanted).unwrap();
            assert_eq!(f["parameters"].as_array().unwrap().len(), 3, "{wanted} in {name}");
            assert_ne!(f["returns"], "void", "{wanted} in {name}");
        }
        // The same when the function is read on its own.
        let alone = json(&file, &["--function", "same"]);
        let whole = functions.iter().find(|f| f["name"] == "same").unwrap();
        assert_eq!(alone["functions"].as_array().unwrap().len(), 1);
        assert_eq!(&alone["functions"][0], whole, "{name}");
    }
}

#[test]
fn debug_information_supplies_names_and_types() {
    let m = json(&fixture("unoptimised.x86_64-linux-gnu"), &[]);
    let functions = names(&m["functions"]);
    for want in ["main", "crc32", "insert", "find", "describe", "mean", "by_value"] {
        assert!(functions.contains(&want), "{want} in {functions:?}");
    }
    let types = m["types"].as_array().unwrap();
    let node = types.iter().find(|t| t["name"] == "node").expect("struct node");
    assert_eq!(names(&node["fields"]), ["next", "key", "label"]);
    assert_eq!(node["size"], 24);
    let counter = m["globals"].as_array().unwrap().iter().find(|g| g["name"] == "counter").unwrap();
    assert_eq!(counter["initial"], "07000000");
}

#[test]
fn object_files_are_read_before_linking() {
    let m = json(&fixture("object.x86_64-linux-gnu"), &[]);
    assert_eq!(m["kind"], "relocatable_object");
    let main = m["functions"].as_array().unwrap().iter().find(|f| f["name"] == "main").unwrap();
    assert!(main["calls"].to_string().contains("crc32"));
}

/// The object files in a static library call each other.
#[test]
fn static_libraries_are_read_as_a_whole() {
    let file = fixture("parts.x86_64-linux-gnu.a");
    let m = json(&file, &[]);
    assert_eq!((&m["kind"], &m["format"]), (&"archive".into(), &"ar archive".into()));
    assert_eq!(names(&m["members"]), ["area.o", "volume.o"]);
    let functions = m["functions"].as_array().unwrap();
    let find = |name: &str| functions.iter().filter(|f| f["name"] == name).collect::<Vec<_>>();
    assert_eq!(find("half").len(), 1, "a linker keeps one of the weak definitions");
    // Its compiler put a copy of `volume` in place of the call.
    assert_eq!(names_of(&find("half_volume")[0]["calls"])[..2], ["area", "half"]);
    assert!(names_of(&find("volume")[0]["calls"]).contains(&"area"), "{}", find("volume")[0]);
    // Short functions that end in a jump to `malloc` or `printf`: the first one passes on something else.
    assert_eq!(names_of(&find("passed_on")[0]["calls"]), [""; 0]);
    assert_eq!(names_of(&find("passed_on")[0]["uses"]), ["malloc"]);
    // Each file has a `twice` of its own.
    let c = text(&file, &["-f", "c"]);
    assert!(c.contains("* 2 + 11") && c.contains("* 2 + 13"), "{c}");
    let mut imports = names(&m["imports"]);
    imports.sort_unstable();
    assert_eq!(imports, ["malloc", "printf"]);
    assert!(names(&m["sections"]).contains(&"volume.o:.text"), "{:?}", names(&m["sections"]));
    assert!(functions.iter().all(|f| f["recovery"] == "complete"));
    // One of them alone, as before.
    let one = json(&file, &["--member", "volume.o"]);
    assert_eq!(one["kind"], "relocatable_object");
    assert!(names(&one["imports"]).contains(&"area"));
    for (format, name) in [("sysml", "rounded"), ("plantuml", "rounded"), ("mermaid", "rounded"), ("html", "rounded"), ("sarif", "unchecked")] {
        assert!(text(&file, &["-f", format]).contains(name), "{format}");
    }
}

#[test]
fn unchecked_memory_and_replaceable_functions_are_reported() {
    let findings = |file: &str, args: &[&str]| -> Vec<(String, String)> {
        let m = json(&fixture(file), args);
        let list = m["security"]["findings"].as_array().unwrap().clone();
        list.iter().map(|f| (f["rule_id"].as_str().unwrap().into(), f["function"].as_str().or(f["message"].as_str()).unwrap().into())).collect()
    };
    let of = |found: &[(String, String)], rule: &str| found.iter().filter(|f| f.0 == rule).map(|f| f.1.clone()).collect::<Vec<_>>();
    let found = findings("parts.x86_64-linux-gnu.a", &[]);
    assert_eq!(of(&found, "BSSEC007"), ["unchecked"]);
    assert_eq!(of(&found, "BSSEC008"), [""; 0]);
    let found = findings("parts.x86_64-linux-gnu.so", &[]);
    assert_eq!(of(&found, "BSSEC001"), ["show_with"]);
    assert_eq!(of(&found, "BSSEC007"), ["unchecked"]);
    let replaceable = of(&found, "BSSEC008");
    assert!(replaceable.len() == 1 && replaceable[0].contains("area") && !replaceable[0].contains("malloc"), "{replaceable:?}");
}

/// The same source gives other digits on processors that round once where others do it twice.
#[test]
fn fused_arithmetic_is_reported_once() {
    // fmadd d0, d0, d1, d2; ret; and the same again
    let code: Vec<u8> = [0x1f41_0800u32, 0xd65f_03c0, 0x1f41_0800, 0xd65f_03c0].iter().flat_map(|w| w.to_le_bytes()).collect();
    let file = temporary("fused", &code);
    let m = json(&file, &["--arch", "aarch64", "--base", "0x1000", "--entry", "0x1000", "--entry", "0x1008", "--bottlenecks"]);
    let found: Vec<_> = m["findings"].as_array().unwrap().iter().filter(|f| f["rule"] == "BSNUM009").collect();
    assert_eq!(found.len(), 1, "{m}");
    assert_eq!(found[0]["address"], "0x1000");
    assert!(found[0]["message"].as_str().unwrap().starts_with("2 instructions in 2 functions"), "{}", found[0]);
}

/// The same program with and without protection of the stack. None of them says so by name.
#[test]
fn protection_of_the_stack_is_found_without_names() {
    let canary_of = |file: &Path| json(file, &["--detail", "structure"])["security"]["hardening"]["stack_canary"].clone();
    let canary = |name: &str| canary_of(&fixture(name));
    let (yes, no, unknown) = (serde_json::json!(true), serde_json::json!(false), Value::Null);
    for target in ["x86_64-linux-gnu", "i686-linux-gnu", "aarch64-linux-gnu", "x86_64-freebsd", "x86_64-windows-gnu", "aarch64-windows-gnu"] {
        assert_eq!(canary(&format!("guard.{target}")), yes, "{target}");
        assert_eq!(canary(&format!("noguard.{target}")), no, "{target}");
    }
    // Visual C++ adds the random number to every program, so one that does not use it may not have needed it.
    for target in ["x86_64-windows-msvc", "x86-windows-msvc"] {
        assert_eq!(canary(&format!("guard.{target}")), yes, "{target}");
        assert_eq!(canary(&format!("noguard.{target}")), unknown, "{target}");
    }
    // Code for this processor is not searched, and nothing has a name.
    assert_eq!((canary("guard.riscv64-linux-gnu"), canary("noguard.riscv64-linux-gnu")), (unknown.clone(), unknown));
    // `__stack_chk_fail` is there, but nothing calls it.
    assert_eq!(canary("noguard-names.x86_64-linux-gnu"), no);
    // Compressed code shows nothing until it runs.
    let packed = [&std::fs::read(fixture("noguard.x86_64-linux-gnu")).unwrap()[..], b"UPX!"].concat();
    assert_eq!(canary_of(&temporary("packed", &packed)), Value::Null);
    // Unless binspec has unpacked it: this is the way setup disks hold a file, here without compression.
    let stored = [&b"KWAJ\x88\xf0\x27\xd1\0\0\x0e\0\0\0"[..], &std::fs::read(fixture("noguard.x86_64-linux-gnu")).unwrap()].concat();
    assert_eq!(canary_of(&temporary("stored", &stored)), no);
    // A report for people says it in words.
    let shown = |name: &str| text(&fixture(name), &["-f", "html"]).contains("Canary <code>unknown</code>");
    assert!(shown("noguard.riscv64-linux-gnu") && !shown("noguard.x86_64-linux-gnu"));
}

/// A look at the headers is a matter of seconds, whatever the size of the program.
#[test]
fn structure_alone_decompiles_nothing() {
    for name in ["sample.x86_64-linux-gnu", "sample.x86_64-windows-gnu", "sample.aarch64-macos", "sample.wasm32-wasi"] {
        let (all, quick) = (json(&fixture(name), &[]), json(&fixture(name), &["--detail", "structure"]));
        assert_eq!(quick["functions"], serde_json::json!([]), "{name}");
        for part in ["kind", "architecture", "sections", "libraries", "entry_points"] {
            assert_eq!(quick[part], all[part], "{part} of {name}");
        }
        assert_eq!(names(&quick["imports"]), names(&all["imports"]), "{name}");
        assert_eq!(quick["security"]["hardening"], all["security"]["hardening"], "{name}");
    }
    assert!(!run(&fixture("sample.x86_64-linux-gnu"), &["--detail", "structure", "--bottlenecks"]).status.success());
}

#[test]
fn structure_only_where_code_is_not_supported() {
    for (name, arch) in [("s390x-linux-gnu", "s390x")] {
        let m = json(&fixture(&format!("sample.{name}")), &[]);
        assert_eq!(m["architecture"], arch);
        assert_eq!(m["functions"].as_array().unwrap().len(), 0);
        assert!(m["diagnostics"].to_string().contains("not analysed"));
        assert!(!m["sections"].as_array().unwrap().is_empty());
    }
}

#[test]
fn wasm_module_is_lifted_natively() {
    let f = fixture("sample.wasm32-wasi");
    let m = json(&f, &[]);
    assert_eq!(m["format"], "WebAssembly");
    assert_eq!(m["architecture"], "wasm32");
    let funcs = m["functions"].as_array().unwrap();
    assert!(funcs.len() >= 5, "expected lifted Wasm functions, got {}", funcs.len());
    assert!(funcs.iter().any(|fn_obj| fn_obj["recovery"] == "complete"));
    let sysml = text(&f, &["-f", "sysml"]);
    assert!(sysml.contains("part def Program"), "expected valid SysML for wasm");
    let dot = text(&f, &["-f", "dot"]);
    assert!(dot.contains("digraph binspec"), "expected valid DOT for wasm");
}

#[test]
fn any_file_is_accepted() {
    let elf = std::fs::read(fixture("sample.x86_64-linux-gnu")).unwrap();
    let noise: Vec<u8> = (0..20_000u32).scan(1u32, |s, _| { *s = s.wrapping_mul(1_103_515_245).wrapping_add(12_345); Some((*s >> 16) as u8) }).collect();
    let mut broken = elf[..64].to_vec();
    broken.extend_from_slice(&noise);
    for (name, data) in [("empty", vec![]), ("one", vec![0x7f]), ("noise", noise), ("broken", broken), ("text", b"hello, world\n".to_vec())] {
        let file = temporary(name, &data);
        for format in ["json", "sysml", "plantuml", "mermaid", "c"] {
            text(&file, &["-f", format]);
        }
        assert_eq!(json(&file, &[])["size"], data.len());
    }
    // Damage in the middle of a valid program must not stop the rest.
    for cut in [100, 1000, 2500, 4000] {
        text(&temporary(&format!("cut{cut}"), &elf[..cut]), &["-f", "sysml"]);
    }
    for at in (0..elf.len()).step_by(211) {
        let mut damaged = elf.clone();
        damaged[at] ^= 0xff;
        let o = run(&temporary("damaged", &damaged), &["-f", "sysml", "--detail", "interface", "-j", "2"]);
        assert!(o.status.code().is_some_and(|c| c <= 1), "byte {at}: {:?}", o.status);
    }
}

#[test]
fn raw_machine_code_needs_a_processor() {
    // mov eax, edi; add eax, esi; ret
    let file = temporary("raw", &[0x89, 0xf8, 0x01, 0xf0, 0xc3]);
    assert_eq!(json(&file, &[])["kind"], "data");
    let c = text(&file, &["--arch", "x86_64", "--base", "0x401000", "-f", "c"]);
    assert!(c.contains("0x401000") && c.contains("return param_1 + param_2"), "{c}");
    assert!(!run(&file, &["--arch", "no-such-cpu"]).status.success());
}

#[test]
fn errors_are_reported() {
    let o = run(Path::new("no such file"), &[]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("cannot read"));
    assert_eq!(run(&fixture("sample.x86_64-linux-gnu"), &["--function", "nope"]).status.code(), Some(1));
}

#[test]
fn data_imports_are_distinguished_from_functions() {
    let m = json(&fixture("sample.x86_64-linux-gnu"), &[]);
    let imports = m["imports"].as_array().unwrap();
    let stderr = imports.iter().find(|i| i["name"] == "stderr").expect("stderr import");
    assert_eq!(stderr["kind"], "data");
    let malloc = imports.iter().find(|i| i["name"] == "malloc").expect("malloc import");
    assert_eq!(malloc["kind"], "function");
    let sysml = text(&fixture("sample.x86_64-linux-gnu"), &["-f", "sysml"]);
    assert!(sysml.contains("attribute def stderr :> unknown"), "expected data import attribute in SysML");
    assert!(!sysml.contains("action def stderr"), "stderr must not be an action def");
}

#[test]
fn format_string_variadic_arguments_are_recovered() {
    for name in ["sample.x86_64-linux-gnu", "sample.aarch64-macos"] {
        let m = json(&fixture(name), &[]);
        let main = m["functions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["strings"].to_string().contains("crc %08x"))
            .unwrap_or_else(|| panic!("{name}: no main"));
        let body = main["body"].to_string();
        assert!(body.contains("\"crc %08x\\n\""), "{name}");
        // Find printf calls and check their argument counts (2 for crc, 4 for shape/pos/mean).
        let mut counts = Vec::new();
        for stmt in main["body"].as_array().unwrap() {
            if let Some(call) = stmt.get("call") {
                if call["target"].get("import").and_then(Value::as_str) == Some("printf") {
                    counts.push(call["arguments"].as_array().unwrap().len());
                }
            }
        }
        assert_eq!(counts, [2, 4], "{name}: printf arg counts {counts:?}");
    }
    // Mach-O __DATA_CONST,__const pointer table is preserved in constants.
    let mac = json(&fixture("sample.aarch64-macos"), &[]);
    assert!(mac["constants"].as_array().unwrap().len() >= 2, "expected __const table on aarch64-macos");
}

#[test]
fn pdb_information_supplies_names_types_and_signatures() {
    let pdb = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/pdb/pdb_sample.pdb");
    let m = json(&fixture("pdb_sample.x86_64-windows-msvc"), &["--pdb", pdb.to_str().unwrap()]);
    let types = m["types"].as_array().unwrap();
    let point = types.iter().find(|t| t["name"] == "Point").expect("struct Point");
    assert_eq!(point["kind"], "struct");
    assert_eq!(point["size"], 16);
    assert_eq!(names(&point["fields"]), ["x", "y", "next"]);
    let val = types.iter().find(|t| t["name"] == "Value").expect("union Value");
    assert_eq!(val["kind"], "union");
    let color = types.iter().find(|t| t["name"] == "Color").expect("enum Color");
    assert_eq!(color["kind"], "enum");
    let compute = m["functions"].as_array().unwrap().iter().find(|f| f["name"] == "compute").expect("compute");
    assert_eq!(compute["declared"]["returns"], "int");
    assert_eq!(names(&compute["declared"]["parameters"]), ["pt", "c", "scale"]);
    assert_eq!(names(&compute["parameters"]), ["pt", "c", "scale"]);
    let c_out = text(&fixture("pdb_sample.x86_64-windows-msvc"), &["--pdb", pdb.to_str().unwrap(), "-f", "c"]);
    assert!(c_out.contains("pt->x") && c_out.contains("pt->y"), "expected recovered struct field accesses:\n{c_out}");
    let sysml_out = text(&fixture("pdb_sample.x86_64-windows-msvc"), &["--pdb", pdb.to_str().unwrap(), "-f", "sysml"]);
    assert!(sysml_out.contains("load(pt + 4, 4)"), "expected exact 4-byte field offset in SysML:\n{sysml_out}");
    assert!(!sysml_out.contains("fieldOffset(\"y\")"), "known struct field should use numeric offset");
}

#[test]
fn semantic_diff_reports_identical_and_changed_binaries() {
    let a = fixture("sample.x86_64-linux-gnu");
    let b = fixture("unoptimised.x86_64-linux-gnu");
    let same = json(&a, &["--diff", a.to_str().unwrap()]);
    assert_eq!(same["schema"], "binspec-diff/1");
    assert_eq!(same["identical"], true);
    assert!(same["functions"]["changed"].is_null());

    let diff = json(&a, &["--diff", b.to_str().unwrap()]);
    assert_eq!(diff["identical"], false);
    let types_added = diff["types"]["added"].as_array().unwrap();
    assert!(types_added.iter().any(|t| t == "node"), "{types_added:?}");
    let md = text(&a, &["--diff", b.to_str().unwrap()]);
    assert!(md.contains("# binspec semantic diff") && md.contains("## Functions"), "{md}");
    let sarif: Value = serde_json::from_str(&text(&a, &["--diff", b.to_str().unwrap(), "-f", "sarif"])).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert!(!sarif["runs"][0]["results"].as_array().unwrap().is_empty());
}

#[test]
fn cache_skip_runtime_formats_and_library_api() {
    let f = fixture("sample.x86_64-linux-gnu");
    let cache_dir = std::env::temp_dir().join(format!("binspec_cli_cache_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&cache_dir);
    let c1 = text(&f, &["--cache-dir", cache_dir.to_str().unwrap(), "-f", "c"]);
    let c2 = text(&f, &["--cache-dir", cache_dir.to_str().unwrap(), "-f", "c"]);
    assert_eq!(c1, c2);
    let _ = std::fs::remove_dir_all(&cache_dir);

    let full = json(&f, &[]);
    let trimmed = json(&f, &["--skip-runtime"]);
    assert!(trimmed["functions"].as_array().unwrap().len() < full["functions"].as_array().unwrap().len());
    assert!(trimmed["diagnostics"].to_string().contains("--skip-runtime"));

    let dot = text(&f, &["-f", "dot"]);
    assert!(dot.contains("digraph binspec") && dot.contains("shape=cylinder"));
    let sarif: Value = serde_json::from_str(&text(&f, &["-f", "sarif"])).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    let html = text(&f, &["-f", "html"]);
    assert!(html.contains("<!DOCTYPE html>") && html.contains("filterFns"));
    let sysml_json: Value = serde_json::from_str(&text(&f, &["-f", "sysml-json"])).unwrap();
    assert_eq!(sysml_json["schema"], "sysml-v2-api/1");
    assert!(!sysml_json["elements"].as_array().unwrap().is_empty());

    // Raw machine code with two functions separated by padding discovered via --scan-prologues.
    // fn1: push rbp; mov rbp, rsp; mov eax, 1; pop rbp; ret; nop
    // fn2: endbr64; mov eax, 2; ret
    let raw = temporary("raw_prologues", &[0x55, 0x48, 0x89, 0xe5, 0xb8, 1, 0, 0, 0, 0x5d, 0xc3, 0x90, 0xf3, 0x0f, 0x1e, 0xfa, 0xb8, 2, 0, 0, 0, 0xc3]);
    let rm = json(&raw, &["--arch", "x86_64", "--base", "0x401000", "--scan-prologues"]);
    assert!(rm["functions"].as_array().unwrap().len() >= 2, "expected prologue scanner to find >=2 functions");

    // Verify programmatic Rust library crate API.
    let lib_model = binspec::analyze_file(&f).unwrap();
    assert_eq!(lib_model.architecture, "x86_64");
    assert!(!lib_model.functions.is_empty());

    // Verify live MCP stdio JSON-RPC server.
    let mut child = Command::new(env!("CARGO_BIN_EXE_binspec"))
        .arg("--mcp")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(stdin, r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{}}}}"#).unwrap();
        writeln!(stdin, r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list"}}"#).unwrap();
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "analyze_binary", "arguments": { "path": f.to_str().unwrap() } }
        });
        writeln!(stdin, "{req}").unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    let lines: Vec<Value> = stdout.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["result"]["serverInfo"]["name"], "binspec");
    assert_eq!(lines[1]["result"]["tools"].as_array().unwrap().len(), 8);
    assert!(lines[2]["result"]["content"][0]["text"].as_str().unwrap().contains("x86_64"));
}

#[test]
fn firmware_ihex_svd_dwarf_source_and_system_linking() {
    // 1. DWARF source location & non-param locals on unoptimised.x86_64-linux-gnu.
    let unopt = fixture("unoptimised.x86_64-linux-gnu");
    let um = json(&unopt, &[]);
    let crc = um["functions"].as_array().unwrap().iter().find(|f| f["name"] == "crc32").expect("crc32");
    let src = crc["source"].as_str().expect("DWARF source location on crc32");
    assert!(src.starts_with("sample.c:"), "unexpected source: {src}");
    let dlocals = crc["declared"]["locals"].as_array().expect("DWARF non-param locals on crc32");
    assert!(!dlocals.is_empty(), "expected non-empty declared.locals");
    let usysml = text(&unopt, &["--function", "crc32", "-f", "sysml"]);
    assert!(usysml.contains("Source: sample.c:"), "{usysml}");

    // 2. Intel HEX + CMSIS-SVD MMIO register recovery.
    // x86_64 machine code at 0x00401000:
    //   mov eax, dword ptr [0x40020000]  (8b 04 25 00 00 02 40)
    //   add eax, 1                       (83 c0 01)
    //   mov dword ptr [0x40020000], eax  (89 04 25 00 00 02 40)
    //   ret                              (c3)
    let code: [u8; 18] = [
        0x8b, 0x04, 0x25, 0x00, 0x00, 0x02, 0x40,
        0x83, 0xc0, 0x01,
        0x89, 0x04, 0x25, 0x00, 0x00, 0x02, 0x40,
        0xc3,
    ];
    let ihex_line = |rec_type: u8, addr: u16, payload: &[u8]| -> String {
        let mut bytes = vec![payload.len() as u8, (addr >> 8) as u8, addr as u8, rec_type];
        bytes.extend_from_slice(payload);
        let csum = (0u8).wrapping_sub(bytes.iter().fold(0u8, |a, &b| a.wrapping_add(b)));
        bytes.push(csum);
        format!(":{}\n", bytes.iter().map(|b| format!("{b:02X}")).collect::<String>())
    };
    let ihex = format!(
        "{}{}{}{}",
        ihex_line(0x04, 0x0000, &[0x00, 0x40]),
        ihex_line(0x00, 0x1000, &code),
        ihex_line(0x05, 0x0000, &[0x00, 0x40, 0x10, 0x00]),
        ihex_line(0x01, 0x0000, &[]),
    );
    let svd_xml = r#"<device><peripherals><peripheral>
        <name>GPIOA</name><baseAddress>0x40020000</baseAddress><size>32</size>
        <registers><register><name>MODER</name><addressOffset>0x0</addressOffset></register></registers>
    </peripheral></peripherals></device>"#;
    let hex_file = temporary("mmio_fw.hex", ihex.as_bytes());
    let svd_file = temporary("mmio_fw.svd", svd_xml.as_bytes());
    let fm = json(&hex_file, &["--arch", "x86_64", "--svd", svd_file.to_str().unwrap()]);
    assert_eq!(fm["format"], "Intel HEX");
    let fc = text(&hex_file, &["--arch", "x86_64", "--svd", svd_file.to_str().unwrap(), "-f", "c"]);
    assert!(fc.contains("GPIOA_MODER"), "expected CMSIS-SVD MMIO register name in C output:\n{fc}");

    // 3. Multi-binary system linking (--link).
    let sample = fixture("sample.x86_64-linux-gnu");
    let sys_json = json(&sample, &["--link", unopt.to_str().unwrap()]);
    assert_eq!(sys_json["schema"], "binspec-system/1");
    assert_eq!(sys_json["modules"].as_array().unwrap().len(), 2);
    let sys_sysml = text(&sample, &["--link", unopt.to_str().unwrap(), "-f", "sysml"]);
    assert!(sys_sysml.contains("part def LinkedSystem"), "{sys_sysml}");
    let sys_dot = text(&sample, &["--link", unopt.to_str().unwrap(), "-f", "dot"]);
    assert!(sys_dot.contains("digraph binspec_system"), "{sys_dot}");
    let sys_html = text(&sample, &["--link", unopt.to_str().unwrap(), "-f", "html"]);
    assert!(sys_html.contains("binspec multi-binary system"), "{sys_html}");
}

#[test]
fn ui_ux_extraction_and_markup_dsl_emitters() {
    // 1. Plain CLI binary must NOT trigger false-positive UI extraction.
    let sample = fixture("sample.x86_64-linux-gnu");
    let sm = json(&sample, &[]);
    assert!(sm.get("ui").is_none(), "CLI sample should not have ui field");

    // 2. Embedded declarative UI payload (GTK Builder + HTML) extracted into JSON, UI-XML, Slint, QML, SysML, HTML, PlantUML.
    let gtk_xml = br#"<interface><object class="GtkWindow" id="main_win"><property name="title">Control Studio</property><child><object class="GtkButton" id="btn_apply"><property name="label">Apply</property><signal name="clicked" handler="on_apply"/></object></child></object></interface>"#;
    let ui_file = temporary("embedded_gtk.ui", gtk_xml);
    let um = json(&ui_file, &[]);
    assert_eq!(um["ui"]["kind"], "gui");
    assert_eq!(um["ui"]["views"][0]["title"], "Control Studio");
    assert_eq!(um["ui"]["views"][0]["widgets"][0]["role"], "button");
    assert_eq!(um["ui"]["views"][0]["widgets"][0]["events"][0]["handler"], "on_apply");

    let ui_xml = text(&ui_file, &["-f", "ui-xml"]);
    assert!(ui_xml.starts_with("<?xml version=\"1.0\"") && ui_xml.contains("<ui-spec") && ui_xml.contains("handler=\"on_apply\""), "{ui_xml}");

    let slint = text(&ui_file, &["-f", "slint"]);
    assert!(slint.contains("export component ControlStudio inherits Window") && slint.contains("callback on-apply();") && slint.contains("root.on-apply()"), "{slint}");

    let qml = text(&ui_file, &["-f", "qml"]);
    assert!(qml.contains("import QtQuick 2.15") && qml.contains("ApplicationWindow") && qml.contains("signal on_apply()") && qml.contains("onClicked: root.on_apply()"), "{qml}");

    let sysml = text(&ui_file, &["-f", "sysml"]);
    assert!(sysml.contains("part def UserInterface") && sysml.contains("attribute uiKind : String = \"gui\";"), "{sysml}");

    let html = text(&ui_file, &["-f", "html"]);
    assert!(html.contains("UI / UX (1 views)") && html.contains("Control Studio"), "{html}");

    // 3. Semantic diff detects UI view changes.
    let gtk_xml_v2 = br#"<interface><object class="GtkWindow" id="main_win"><property name="title">Control Studio Pro</property><child><object class="GtkButton" id="btn_apply"><property name="label">Apply</property><signal name="clicked" handler="on_apply"/></object></child></object></interface>"#;
    let ui_file_v2 = temporary("embedded_gtk_v2.ui", gtk_xml_v2);
    let diff = json(&ui_file, &["--diff", ui_file_v2.to_str().unwrap()]);
    assert_eq!(diff["identical"], false);
    assert!(diff["ui"]["views_added"].as_array().unwrap().iter().any(|v| v == "Control Studio Pro"));
    assert_eq!(diff["breaking"], true);
}

#[test]
fn surfaces_bundle_redact_fusion_and_breaking_drift() {
    // 1. --bundle discovers AppxManifest.xml, CLI sibling, and sibling QML beside the target file.
    let bdir = std::env::temp_dir().join(format!("binspec_bundle_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&bdir);
    std::fs::create_dir_all(&bdir).unwrap();
    let app_bin = bdir.join("studio.bin");
    std::fs::write(&app_bin, b"Usage: studio --headless --json token=ghp_1234567890abcdefghij123456").unwrap();
    std::fs::write(bdir.join("studio-cli.bin"), b"cli sibling").unwrap();
    std::fs::write(
        bdir.join("AppxManifest.xml"),
        r#"<Package><Dependencies><PackageDependency Name="Microsoft.WindowsAppRuntime.1.5"/></Dependencies><Applications><Application EntryPoint="Windows.FullTrustApplication"><Extensions><uap5:AppExecutionAlias><desktop:ExecutionAlias Alias="studio.exe"/></uap5:AppExecutionAlias></Extensions></Application></Applications></Package>"#,
    )
    .unwrap();
    std::fs::write(
        bdir.join("main.qml"),
        "import QtQuick 2.15\nApplicationWindow { title: \"Bundled QML\"; Button { text: \"Start\" } }",
    )
    .unwrap();

    // 2. --ui-capture + --har + --redact-secrets fused cleanly into JSON, SysML, and HTML.
    let cap_file = bdir.join("capture.json");
    std::fs::write(
        &cap_file,
        r#"{"fabric":"gui","framework":"WinUI3","windows":[{"title":"Live Win","controls":[{"control_type":"Button","name":"Run"}]}],"hints":{"Quit":"ctrl+q"}}"#,
    )
    .unwrap();
    let har_file = bdir.join("trace.har");
    std::fs::write(
        &har_file,
        r#"{"log":{"entries":[{"request":{"method":"GET","url":"https://api.studio.local/v1/jobs/99","headers":[{"name":"Authorization","value":"Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456ghi789"}]},"response":{"content":{"mimeType":"application/json","text":"{\"ok\":true,\"count\":5}"}}}]}}"#,
    )
    .unwrap();

    let args = [
        "--bundle",
        "--redact-secrets",
        "--ui-capture",
        cap_file.to_str().unwrap(),
        "--har",
        har_file.to_str().unwrap(),
    ];
    let m = json(&app_bin, &args);
    let m_str = m.to_string();
    assert!(!m_str.contains("ghp_1234567890"), "secret leaked into JSON: {m_str}");
    assert!(!m_str.contains("eyJhbGci"), "JWT leaked into JSON: {m_str}");
    assert_eq!(m["surfaces"]["app_model"], "winui3");
    assert_eq!(m["surfaces"]["ui_observability"], "observed");
    assert!(m["surfaces"]["cli"]["execution_aliases"].as_array().unwrap().iter().any(|v| v == "studio.exe"));
    assert!(m["surfaces"]["cli"]["cli_siblings"].as_array().unwrap().iter().any(|v| v == "studio-cli.bin"));
    assert!(m["surfaces"]["cli"]["notable_flags"].as_array().unwrap().iter().any(|v| v == "--headless"));
    assert!(m["surfaces"]["network_endpoints"].as_array().unwrap().iter().any(|e| e["path"] == "/v1/jobs/{id}"));
    assert!(m["ui"]["views"].as_array().unwrap().iter().any(|v| v["title"] == "Bundled QML"));
    assert!(m["ui"]["views"].as_array().unwrap().iter().any(|v| v["title"] == "Live Win"));

    let sysml = text(&app_bin, &["--bundle", "--redact-secrets", "--har", har_file.to_str().unwrap(), "-f", "sysml"]);
    assert!(sysml.contains("part def ApplicationSurfaces") && sysml.contains("part def UserInterface"), "{sysml}");
    let html = text(&app_bin, &["--bundle", "--redact-secrets", "--har", har_file.to_str().unwrap(), "-f", "html"]);
    assert!(html.contains("tab-surfaces") && html.contains("Surfaces"), "{html}");

    // 3. --diff --fail-on-breaking exits 1 on breaking removal and 0 on identical inputs.
    let v1 = temporary("drift_v1.ui", br#"<interface><object class="GtkWindow" id="w1"><property name="title">OldView</property></object></interface>"#);
    let v2 = temporary("drift_v2.ui", br#"<interface><object class="GtkWindow" id="w1"><property name="title">NewView</property></object></interface>"#);
    let fail_out = Command::new(env!("CARGO_BIN_EXE_binspec"))
        .args([v1.to_str().unwrap(), "--diff", v2.to_str().unwrap(), "--fail-on-breaking", "-q"])
        .output()
        .unwrap();
    assert!(!fail_out.status.success(), "expected exit 1 on breaking view removal");
    let ok_out = Command::new(env!("CARGO_BIN_EXE_binspec"))
        .args([v1.to_str().unwrap(), "--diff", v1.to_str().unwrap(), "--fail-on-breaking", "-q"])
        .output()
        .unwrap();
    assert!(ok_out.status.success(), "expected exit 0 on identical diff");

    let _ = std::fs::remove_dir_all(&bdir);
}

#[test]
fn jvm_security_protocols_and_incremental_cache() {
    // 1. Standalone JVM `.class` lifted natively into JSON, C, and SysML v2.
    let mut cls = Vec::new();
    cls.extend_from_slice(&0xCAFEBABEu32.to_be_bytes());
    cls.extend_from_slice(&0u16.to_be_bytes());
    cls.extend_from_slice(&52u16.to_be_bytes());
    cls.extend_from_slice(&8u16.to_be_bytes());
    let utf8 = |b: &mut Vec<u8>, s: &str| {
        b.push(1);
        b.extend_from_slice(&(s.len() as u16).to_be_bytes());
        b.extend_from_slice(s.as_bytes());
    };
    utf8(&mut cls, "MathBox");
    cls.push(7);
    cls.extend_from_slice(&1u16.to_be_bytes());
    utf8(&mut cls, "java/lang/Object");
    cls.push(7);
    cls.extend_from_slice(&3u16.to_be_bytes());
    utf8(&mut cls, "mul");
    utf8(&mut cls, "(II)I");
    utf8(&mut cls, "Code");
    cls.extend_from_slice(&0x0021u16.to_be_bytes());
    cls.extend_from_slice(&2u16.to_be_bytes());
    cls.extend_from_slice(&4u16.to_be_bytes());
    cls.extend_from_slice(&0u16.to_be_bytes());
    cls.extend_from_slice(&0u16.to_be_bytes());
    cls.extend_from_slice(&1u16.to_be_bytes());
    cls.extend_from_slice(&0x0009u16.to_be_bytes());
    cls.extend_from_slice(&5u16.to_be_bytes());
    cls.extend_from_slice(&6u16.to_be_bytes());
    cls.extend_from_slice(&1u16.to_be_bytes());
    let code = [0x1au8, 0x1b, 0x68, 0xac]; // iload_0; iload_1; imul; ireturn
    cls.extend_from_slice(&7u16.to_be_bytes());
    cls.extend_from_slice(&((12 + code.len()) as u32).to_be_bytes());
    cls.extend_from_slice(&2u16.to_be_bytes());
    cls.extend_from_slice(&2u16.to_be_bytes());
    cls.extend_from_slice(&(code.len() as u32).to_be_bytes());
    cls.extend_from_slice(&code);
    cls.extend_from_slice(&0u16.to_be_bytes());
    cls.extend_from_slice(&0u16.to_be_bytes());
    cls.extend_from_slice(&0u16.to_be_bytes());

    let cls_file = temporary("MathBox.class", &cls);
    let jm = json(&cls_file, &[]);
    assert_eq!(jm["format"], "JVM Class");
    assert_eq!(jm["functions"][0]["name"], "MathBox.mul");
    let jc = text(&cls_file, &["-f", "c"]);
    assert!(jc.contains("param_0 * param_1"), "{jc}");

    // 2. Security hardening + SARIF rules on real ELF fixture.
    let sample = fixture("sample.x86_64-linux-gnu");
    let sm = json(&sample, &[]);
    assert!(sm["security"]["hardening"].is_object(), "expected ELF hardening audit: {sm}");
    let sarif: Value = serde_json::from_str(&text(&sample, &["-f", "sarif"])).unwrap();
    let rules = sarif["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap();
    assert!(rules.iter().any(|r| r["id"] == "BSSEC001") && rules.iter().any(|r| r["id"] == "BSSEC006"));

    // 3. Crypto + PEM + Protobuf protocol artifact extraction into JSON, SysML, and HTML.
    let mut pblob = Vec::new();
    // The complete S-box of AES, from its definition; the first bytes alone prove nothing.
    let mut sbox = [0x63u8; 256];
    let (mut p, mut q) = (1u8, 1u8);
    for _ in 0..255 {
        p ^= (p << 1) ^ if p & 0x80 != 0 { 0x1b } else { 0 };
        q ^= q << 1;
        q ^= q << 2;
        q ^= q << 4;
        q ^= if q & 0x80 != 0 { 0x09 } else { 0 };
        sbox[p as usize] = 0x63 ^ q ^ q.rotate_left(1) ^ q.rotate_left(2) ^ q.rotate_left(3) ^ q.rotate_left(4);
    }
    assert!(json(&temporary("proto_prefix.bin", &sbox[..16]), &[])["protocols"].is_null());
    pblob.extend_from_slice(&sbox);
    pblob.extend_from_slice(b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n");
    let pfile = temporary("proto_crypto.bin", &pblob);
    let pm = json(&pfile, &[]);
    assert_eq!(pm["protocols"]["crypto"][0]["algorithm"], "AES");
    assert_eq!(pm["protocols"]["certificates"].as_array().unwrap().len(), 1);
    let psysml = text(&pfile, &["-f", "sysml"]);
    assert!(psysml.contains("part def ProtocolArtifacts"), "{psysml}");
    let phtml = text(&pfile, &["-f", "html"]);
    assert!(phtml.contains("tab-sec") && phtml.contains("AES"), "{phtml}");
}

/// What `--where` says about addresses, or about a stack trace on standard input.
fn places(file: &Path, args: &[&str], trace: &str) -> Vec<Value> {
    let o = with_input(file, &[args, &["-q", "-f", "json"]].concat(), trace);
    assert!(o.status.success(), "{}: {}", file.display(), String::from_utf8_lossy(&o.stderr));
    serde_json::from_slice(&o.stdout).unwrap()
}

fn with_input(file: &Path, args: &[&str], input: &str) -> Output {
    use std::io::Write;
    use std::process::Stdio;
    let mut c = Command::new(env!("CARGO_BIN_EXE_binspec"));
    let mut c = c.arg(file).args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    // It may stop before it has read everything.
    let _ = c.stdin.take().unwrap().write_all(input.as_bytes());
    c.wait_with_output().unwrap()
}

// The addresses, lines and calls that these tests expect are those of objdump and llvm-pdbutil.
#[test]
fn where_finds_functions_and_lines_with_dwarf() {
    let f = fixture("unoptimised.x86_64-linux-gnu");
    // The call of malloc, the same one as a distance from the file and from the function, one of
    // strncpy, and the middle of a condition.
    let asked = ["0x1001964", "unoptimised.x86_64-linux-gnu+0x1964", "insert+0x14", "+0x19b5", "0x1001a27"];
    let args: Vec<&str> = asked.iter().flat_map(|a| ["--where", a]).collect();
    let found = places(&f, &args, "");
    assert_eq!(found.len(), asked.len());
    for (p, (address, name, offset, line)) in found.iter().zip([
        ("0x1001964", "insert", 0x14, 30),
        ("0x1001964", "insert", 0x14, 30),
        ("0x1001964", "insert", 0x14, 30),
        ("0x10019b5", "insert", 0x65, 36),
        ("0x1001a27", "find", 0x27, 47),
    ]) {
        assert_eq!((p["address"].as_str(), p["function"]["name"].as_str(), p["function"]["offset"].as_u64()), (Some(address), Some(name), Some(offset)), "{p}");
        assert!(p["source"].as_str().unwrap().ends_with(&format!("sample.c:{line}")), "{p}");
        assert_eq!(p["function"]["callers"], serde_json::json!(["main"]), "{p}");
        assert_eq!(p["after_call"], false);
    }
    assert!(found[0]["statement"]["text"].as_str().unwrap().contains("malloc("), "{}", found[0]);
    assert!(found[3]["statement"]["text"].as_str().unwrap().contains("strncpy("), "{}", found[3]);
    // A callback has no caller, but someone passes it on.
    let callback = places(&f, &["--where", "by_value"], "");
    assert_eq!(callback[0]["function"]["address_used_by"], serde_json::json!(["main"]), "{}", callback[0]);
    assert!(callback[0]["source"].is_null() && callback[0]["note"].is_string());

    let shown = text(&f, &["--where", "0x1001964"]);
    assert!(shown.starts_with("0x1001964 insert + 0x14\n") && shown.contains("sample.c:30\n") && shown.contains("called by:  main\n"), "{shown}");
}

#[test]
fn where_reads_a_windows_stack_trace_with_pdb() {
    let pdb = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/pdb/pdb_sample.pdb");
    let f = temporary("My-App.exe", &std::fs::read(fixture("pdb_sample.x86_64-windows-msvc")).unwrap());
    // As WinDbg prints it: the program is not where the file says, and the name has other characters.
    let trace = " # Child-SP          RetAddr               Call Site\n\
        00 000000e1`2d8ff6c0 00007ff6`1c3a1061     My_App!compute+0x1b [C:\\src\\pdb_sample.c @ 25] \n\
        01 000000e1`2d8ff6e0 00007ffb`0a2b7614     My_App+0x1061\n\
        02 000000e1`2d8ff720 00007ffb`0b5226b1     KERNEL32!BaseThreadInitThunk+0x14\n";
    let found = places(&f, &["--pdb", pdb.to_str().unwrap(), "--where", "-"], trace);
    assert_eq!(found.len(), 3);
    assert_eq!((found[0]["address"].as_str(), found[0]["after_call"].as_bool()), (Some("0x14000101b"), Some(false)));
    assert!(found[0]["source"].as_str().unwrap().ends_with("pdb_sample.c:25"), "{}", found[0]);
    // The call is on line 32, and it returns to what still belongs to it.
    assert_eq!((found[1]["address"].as_str(), found[1]["after_call"].as_bool()), (Some("0x140001061"), Some(true)));
    assert_eq!((found[1]["function"]["name"].as_str(), found[1]["function"]["offset"].as_u64()), (Some("mainCRTStartup"), Some(0x31)));
    assert!(found[1]["source"].as_str().unwrap().ends_with("pdb_sample.c:32"), "{}", found[1]);
    assert!(found[1]["statement"]["text"].as_str().unwrap().contains("compute("), "{}", found[1]);
    assert_eq!(found[2]["note"], "in another file, 'KERNEL32'");
    assert!(found[2]["address"].is_null());

    // Addresses of the running process need the place where it was loaded.
    let at = ["--where", "0x7ff61c3a1061"];
    let o = run(&f, &at);
    assert!(!o.status.success() && String::from_utf8_lossy(&o.stderr).contains("--loaded-at"));
    let moved = places(&f, &[&at[..], &["--loaded-at", "0x7ff61c3a0000"]].concat(), "");
    assert_eq!((moved[0]["address"].as_str(), moved[0]["function"]["offset"].as_u64()), (Some("0x140001061"), Some(0x31)));
}

#[test]
fn where_finds_the_call_in_stripped_programs() {
    // Where a call returns to, the function around it, and the call itself.
    for (name, returns_to, function, call) in [
        ("x86_64-linux-gnu", 0x1001f2c_u64, "main", "fn_1001cf0("),
        // These never return: what follows is not part of the function, on ARM64 it is another one.
        ("x86_64-linux-gnu", 0x1001d7e, "fn_1001cf0", "exit(3)"),
        ("aarch64-linux-gnu", 0x1010d30, "fn_1010c98", "exit(3)"),
        ("aarch64-linux-gnu", 0x1010e9c, "main", "fn_1010c98("),
        ("arm-linux-gnueabihf", 0x20b34, "main", "fn_2093c("),
        ("riscv64-linux-gnu", 0x1001ee8, "main", "strlen("),
        // The instruction behind the jump still runs before the call.
        ("mips-linux-gnueabi", 0x20f28, "main", "fn_20bd8("),
        ("x86_64-windows-gnu", 0x1400012fb, "", "fn_1400010a0("),
        ("aarch64-macos", 0x100001928, "", "insert("),
    ] {
        let f = fixture(&format!("sample.{name}"));
        let trace = format!("#0  0x{:016x} in ?? ()\n#1  0x{returns_to:016x} in ?? ()\n", returns_to - 4);
        let found = places(&f, &["--where", "-"], &trace);
        let p = &found[1];
        assert_eq!((p["address"].as_str().unwrap(), p["after_call"].as_bool()), (format!("{returns_to:#x}").as_str(), Some(true)), "{name}");
        assert!(function.is_empty() || p["function"]["name"] == function, "{name}: {p}");
        assert!(p["statement"]["text"].as_str().is_some_and(|t| t.contains(call)), "{name}: {p}");
        assert!(p["source"].is_null(), "{name}: {p}");
    }
}

#[test]
fn where_understands_linux_traces_and_refuses_the_rest() {
    let f = temporary("prog", &std::fs::read(fixture("sample.x86_64-linux-gnu")).unwrap());
    let trace = "Backtrace:\n./prog(+0x1d0a) [0x55d0c0001d0a]\n./prog(+0x1f2c) [0x55d0c0001f2c]\n/lib/libc.so.6(__libc_start_main+0xf3) [0x7f7a00000083]\n";
    let one = with_input(&f, &["--where", "-", "-j", "1"], trace);
    let shown = String::from_utf8_lossy(&one.stdout).into_owned();
    assert!(shown.contains("0x1001d0a fn_1001cf0 + 0x1a\n") && shown.contains("0x1001f2c main + 0x8c\n") && shown.contains("in another file, '/lib/libc.so.6'"), "{shown}");
    assert_eq!(one.stdout, with_input(&f, &["--where", "-", "-j", "7"], trace).stdout);

    let refused = |args: &[&str], input: &str, why: &str| {
        let o = with_input(&f, args, input);
        let said = String::from_utf8_lossy(&o.stderr);
        assert!(!o.status.success() && o.stdout.is_empty() && said.contains(why), "{args:?}: {said}");
    };
    refused(&["--where", "1234"], "", "is not an address");
    refused(&["--where", "-"], "Segmentation fault\n", "no line with an address");
    refused(&["--where", "other.so+0x1d0a"], "", "only in 'other.so'");
    refused(&["--where", "+0x99999999"], "", "the file ends before");
    refused(&["--where", "nobody"], "", "no function called 'nobody'");
    refused(&["--loaded-at", "0x1000"], "", "--where");
    // Data is not in a function, but it is somewhere.
    let o = text(&f, &["--where", "0x1000800"]);
    assert!(o.contains("in section .") && o.contains("no function was found"), "{o}");
}

/// Noting where statements come from must not change what they say, for any reading.
#[test]
fn locating_statements_does_not_change_them() {
    use binspec::{analyze, engine, ir};
    let model = |file: &Path, locate: bool| {
        let data = std::fs::read(file).unwrap();
        let job = engine::Job {
            path: file.to_str().unwrap().into(),
            pdb: None,
            dsym: None,
            svd: None,
            snapshot: None,
            in_process: true,
            sha256: binspec::sha256(&data),
            arch: None,
            base: 0,
            entries: Vec::new(),
            slice: None,
            member: None,
            scan_prologues: false,
            max_insns: 100_000,
            measure: false,
            locate,
        };
        let options = analyze::Options {
            job,
            jobs: 1,
            timeout: std::time::Duration::from_secs(120),
            max_functions: usize::MAX,
            only: Vec::new(),
            interface_only: false,
            data_only: false,
            skip_runtime: false,
            bundle: false,
            fn_cache_dir: None,
            quiet: true,
        };
        analyze::analyze(&data, &options).unwrap()
    };
    for name in ["unoptimised.x86_64-linux-gnu", "sample.x86_64-windows-gnu", "sample.mips-linux-gnueabi", "forward.riscv64-linux-gnu"] {
        let f = fixture(name);
        let mut located = model(&f, true);
        let map = std::mem::take(&mut located.code_map);
        assert_eq!(serde_json::to_string(&located).unwrap(), serde_json::to_string(&model(&f, false)).unwrap(), "{name}");
        assert_eq!(map.len(), located.functions.len(), "{name}");
        for (c, g) in map.iter().zip(&located.functions) {
            assert_eq!(c.function, g.address);
            assert!(c.statements.iter().all(|s| ir::statement(&g.body, s.1).is_some()), "{name} {}", g.name);
            assert!(g.recovery != "complete" || !c.statements.is_empty(), "{name} {}: nothing located", g.name);
        }
    }
}

/// The rules that `--bottlenecks` finds, by function.
fn rules(file: &Path) -> std::collections::BTreeMap<String, Vec<String>> {
    let mut found = std::collections::BTreeMap::<String, Vec<String>>::new();
    for f in json(file, &["-q", "--bottlenecks"])["findings"].as_array().unwrap() {
        found.entry(f["function"].as_str().unwrap().into()).or_default().push(f["rule"].as_str().unwrap().into());
    }
    found
}

#[test]
fn bottlenecks_are_found_and_the_better_versions_are_not() {
    // Function by function what tests/programs/bottlenecks.c is meant to do wrong.
    let expected: std::collections::BTreeMap<String, Vec<String>> = [
        ("bad_length", "BSTIME001"),
        ("bad_append", "BSTIME003"),
        ("bad_blocks", "BSTIME004"),
        ("bad_transfer", "BSTIME005"),
        ("bad_flush", "BSTIME006"),
        ("bad_scale", "BSTIME007"),
        ("bad_sum", "BSNUM001"),
        ("bad_steps", "BSNUM002"),
        ("bad_ratio", "BSNUM003"),
        ("bad_percent", "BSNUM004"),
        ("bad_same", "BSNUM005"),
        ("bad_growth", "BSNUM006"),
        ("bad_logarithm", "BSNUM006"),
        ("bad_narrow", "BSNUM007"),
        ("bad_time", "BSNUM008"),
    ]
    .into_iter()
    .map(|(f, r)| (f.to_string(), vec![r.to_string()]))
    .collect();
    for name in ["bottlenecks.x86_64-linux-gnu", "bottlenecks.aarch64-linux-gnu"] {
        let mut found = rules(&fixture(name));
        // Two transfers of one byte each: in and out.
        found.entry("bad_transfer".into()).or_default().dedup();
        let wrong: Vec<&String> = expected.keys().chain(found.keys()).filter(|f| expected.get(*f) != found.get(*f)).collect();
        let shown: String = wrong.iter().map(|w| text(&fixture(name), &["-q", "-f", "c", "--function", w])).collect();
        assert!(wrong.is_empty(), "{name}: {wrong:?} should have {expected:?}, not {found:?}\n{shown}");
    }
}

#[test]
fn a_harmless_program_has_no_bottlenecks() {
    for (name, ..) in SAMPLES {
        let f = fixture(&format!("sample.{name}"));
        let o = run(&f, &["-q", "--bottlenecks", "-f", "json"]);
        if o.status.success() {
            let r: Value = serde_json::from_slice(&o.stdout).unwrap();
            assert_eq!(r["findings"], serde_json::json!([]), "{name}");
        } else {
            assert!(String::from_utf8_lossy(&o.stderr).contains("no algorithm was recovered"), "{name}");
        }
    }
}

// The addresses, lines and file positions here are those of llvm-objdump and llvm-symbolizer.
#[test]
fn a_profile_shows_where_the_time_went() {
    let f = fixture("bottlenecks.x86_64-linux-gnu");
    // Loaded at 0x7f0000000000. 70 of 100 in strcat for bad_append, 20 in the loop of bad_sum, 5 in
    // the kernel, and 5 in a function that calls itself.
    let trace = "p 9 1.000001: PERF_RECORD_MMAP2 9/9: [0x7f0000001000(0x2000) @ 0 08:01 1 2]: r--p /lib/bottlenecks.x86_64-linux-gnu\n\
        p 9 1.000001: PERF_RECORD_MMAP2 9/9: [0x7f0000001000(0x2000) @ 0x0 08:01 1 2]: r-xp /lib/other.so\n\
        p 9 1.000001: PERF_RECORD_MMAP2 9/9: [0x7f0000002000(0x1000) @ 0x1000 08:01 1 2]: r-xp /lib/bottlenecks.x86_64-linux-gnu\n\
        p 9 1.100000:         70 cycles:u: \n\t7f1100000010 __strcat_avx2+0x10 (/lib/libc.so.6)\n\t7f000000205c [unknown] (/lib/bottlenecks.x86_64-linux-gnu)\n\t401000 main+0x5 (/tmp/p)\n\n\
        p 9 1.200000:         20 cycles:u: \n\t7f00000022c5 bad_sum+0x15 (/lib/bottlenecks.x86_64-linux-gnu)\n\n\
        p 9 1.300000:          5 cycles:u: \n\tffffffff81000000 work+0x5 ([kernel.kallsyms])\n\n\
        p 9 1.400000:          5 cycles:u: \n\t7f0000002050 bad_append+0x20 (/lib/bottlenecks.x86_64-linux-gnu)\n\t7f000000205c bad_append+0x2c (/lib/bottlenecks.x86_64-linux-gnu)\n\n\
        p 9 1.500000:       9999 cache-misses:u: \n";
    let given = temporary("profile.txt", trace.as_bytes());
    let r = json(&f, &["-q", "--profile", given.to_str().unwrap()]);
    let m = &r["measured"];
    assert_eq!((m["event"].as_str(), m["samples"].as_u64(), m["weight"].as_u64()), (Some("cycles"), Some(4), Some(100)), "{m}");
    assert_eq!((m["own"].as_f64(), m["total"].as_f64(), m["unknown"].as_f64()), (Some(25.0), Some(95.0), Some(0.0)), "{m}");
    assert_eq!(m["elsewhere"], serde_json::json!([{"name": "libc.so.6", "own": 70.0}, {"name": "kernel.kallsyms", "own": 5.0}]));
    let hot = m["functions"].as_array().unwrap();
    let costs: Vec<_> = hot.iter().map(|f| (f["name"].as_str().unwrap(), f["own"].as_f64().unwrap(), f["total"].as_f64().unwrap())).collect();
    assert_eq!(costs, [("bad_sum", 20.0, 20.0), ("bad_append", 5.0, 75.0)]);
    let append = hot[1]["statements"].as_array().unwrap().iter().find(|s| s["text"].as_str().unwrap().contains("strcat(")).unwrap();
    assert!(append["total"].as_f64().unwrap() >= 70.0 && append["loop_depth"] == 1 && append["source"].as_str().unwrap().ends_with("bottlenecks.c:50"), "{append}");
    // What costs most comes first, and what never ran is still there.
    let first = &r["findings"][0];
    assert_eq!((first["rule"].as_str(), first["function_total"].as_f64()), (Some("BSTIME003"), Some(75.0)), "{first}");
    assert_eq!(r["findings"][1]["function"], "bad_sum");
    assert!(r["findings"].as_array().unwrap().iter().any(|f| f["function"] == "bad_time" && f["function_total"] == 0.0));
    let shown = text(&f, &["-q", "--profile", given.to_str().unwrap()]);
    assert!(shown.contains("4 samples of cycles") && shown.contains("cache-misses") && shown.contains("hardly matters"), "{shown}");

    // The same places as a plain list, by distance from the file and from the function.
    let o = with_input(&f, &["-q", "-f", "json", "--profile", "-"], "+0x205c 1\nbad_sum+0x15 3\n");
    let r: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!((r["measured"]["functions"][0]["name"].as_str(), r["measured"]["functions"][0]["own"].as_f64()), (Some("bad_sum"), Some(75.0)));
    assert_eq!(r["measured"]["functions"][1]["name"], "bad_append");
    // Without callers nobody can say that something does not matter.
    let o = with_input(&f, &["-q", "--profile", "-"], "+0x205c 1\nbad_sum+0x15 3\n");
    let shown = String::from_utf8_lossy(&o.stdout);
    assert!(shown.contains("without callers") && !shown.contains("hardly matters"), "{shown}");

    let sarif: Value = serde_json::from_str(&text(&f, &["-q", "--bottlenecks", "-f", "sarif"])).unwrap();
    let (rules, results) = (&sarif["runs"][0]["tool"]["driver"]["rules"], sarif["runs"][0]["results"].as_array().unwrap());
    assert!(results.len() >= 15 && results.iter().all(|r| rules.as_array().unwrap().iter().any(|d| d["id"] == r["ruleId"])));

    for (args, input, why) in [
        (&["--profile", "-"][..], "nothing here\n", "no samples found"),
        (&["--profile", "-"], "other.so+0x10 5\n", "only in 'other.so'"),
        (&["--bottlenecks", "--detail", "interface"], "", "leaves out the algorithms"),
        (&["--loaded-at", "0x1000"], "", "--where or --profile"),
    ] {
        let o = with_input(&f, args, input);
        assert!(!o.status.success() && String::from_utf8_lossy(&o.stderr).contains(why), "{args:?}: {}", String::from_utf8_lossy(&o.stderr));
    }
}

fn words(v: &[u16]) -> Vec<u8> {
    v.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn pascal(s: &str) -> Vec<u8> {
    let mut b = vec![s.len() as u8];
    b.extend(s.as_bytes());
    b
}

/// A program for 16-bit Windows: far calls at these places to these functions of USER by number, and
/// resources by type and number.
fn new_executable(code: &[u8], entry: u16, data: &[u8], calls: &[(u16, u16)], resources: &[(u16, u16, Vec<u8>)]) -> Vec<u8> {
    let types: std::collections::BTreeSet<u16> = resources.iter().map(|r| r.0).collect();
    let names = [pascal("SAMPLE"), vec![0; 3]].concat();
    let title = [pascal("A sample"), vec![0; 3]].concat();
    let imports = [vec![0], pascal("USER")].concat();
    let resource_table = 0x40 + 2 * 8;
    let resident = resource_table + 2 + 8 * types.len() + 12 * resources.len() + 2;
    let modules = resident + names.len();
    let imported = modules + 2;
    let entries = imported + imports.len();
    let titles = 0x40 + entries + 2;
    let base = (titles + title.len()).next_multiple_of(16);
    let mut body: Vec<u8> = Vec::new();
    let mut put = |b: &[u8]| {
        let at = (base + body.len()) / 16;
        body.extend(b);
        body.resize(body.len().next_multiple_of(16), 0);
        at as u16
    };
    let mut segment = code.to_vec();
    segment.extend(words(&[calls.len() as u16]));
    for (at, number) in calls {
        segment.extend([3, 1]);
        segment.extend(words(&[*at, 1, *number]));
    }
    let first = put(&segment);
    let second = put(data);
    let mut table = words(&[4]);
    for t in &types {
        let of: Vec<_> = resources.iter().filter(|r| r.0 == *t).collect();
        table.extend(words(&[0x8000 | t, of.len() as u16, 0, 0]));
        for r in of {
            table.extend(words(&[put(&r.2), r.2.len().div_ceil(16) as u16, 0x1c30, 0x8000 | r.1, 0, 0]));
        }
    }
    table.extend(words(&[0]));
    let mut f = b"MZ".to_vec();
    f.resize(0x3c, 0);
    f.extend(0x40u32.to_le_bytes());
    f.extend(b"NE\x05\x0a");
    f.extend(words(&[entries as u16, 2, 0, 0, 0x302, 2, 0x400, 0x1000, entry, 1, 0, 2, 2, 1, title.len() as u16]));
    f.extend(words(&[0x40, resource_table as u16, resident as u16, modules as u16, imported as u16]));
    f.extend((titles as u32).to_le_bytes());
    f.extend(words(&[0, 4, types.len() as u16, 2, 0, 0, 0, 0x30a]));
    f.extend(words(&[first, code.len() as u16, 0x100, code.len() as u16, second, data.len() as u16, 1, 0x400]));
    f.extend([table, names, words(&[1]), imports, vec![0; 2], title].concat());
    f.resize(base, 0);
    f.extend(body);
    f
}

/// MessageBox(0, "Hello", "Sample", MB_YESNO), then the end.
fn hello() -> Vec<u8> {
    let code = [
        &[0x6a, 0, 0x1e, 0x68, 2, 0, 0x1e, 0x68, 8, 0, 0x6a, 4][..],
        &[0x9a, 0xff, 0xff, 0, 0],
        &[0xb8, 0, 0x4c, 0xcd, 0x21, 0xcb],
    ]
    .concat();
    let menu = [
        &words(&[0, 0, 0x10 | 0x80])[..],
        b"&File\0",
        &words(&[0, 7]),
        b"&Open...\tCtrl+O\0",
        &words(&[0x80, 8]),
        b"E&xit\0",
    ]
    .concat();
    let dialog = [
        &0x80c8_0000u32.to_le_bytes()[..],
        &[1],
        &words(&[10, 10, 120, 40]),
        b"\0\0Go To\0",
        &words(&[4, 8, 40, 12, 1]),
        &0x5001_0001u32.to_le_bytes(),
        b"\x80&OK\0\0",
    ]
    .concat();
    let keys = [&[0x00][..], &words(&[15, 7]), &[0x81], &words(&[0x70, 9])].concat();
    let texts = [&[0][..], &pascal("Not enough memory"), &[0; 14]].concat();
    new_executable(&code, 0, b"\0\0Hello\0Sample\0", &[(13, 1)], &[(4, 1, menu), (5, 2, dialog), (6, 1, texts), (9, 3, keys)])
}

#[test]
fn programs_for_16_bit_windows_are_read() {
    let program = hello();
    let file = temporary("hello16.exe", &program);
    let m = json(&file, &[]);
    assert_eq!((m["format"].as_str(), m["bits"].as_i64(), m["os"].as_str()), (Some("NE"), Some(16), Some("windows")));
    assert_eq!(names(&m["imports"]), ["MessageBox"]);
    assert_eq!(m["functions"][0]["recovery"], "complete", "{m:#}");
    let c = text(&file, &["-f", "c"]);
    assert!(c.contains(r#"MessageBox(0, "Hello", "Sample", 4)"#), "{c}");

    let ui = &m["ui"];
    assert_eq!(ui["frameworks"], serde_json::json!(["Win16"]));
    let entries = &ui["menus"][0]["items"][0]["children"];
    assert_eq!((entries[0]["label"].as_str(), entries[0]["mnemonic"].as_str()), (Some("Open..."), Some("O")));
    assert_eq!((entries[0]["shortcut"].as_str(), entries[0]["command_id"].as_str()), (Some("Ctrl+O"), Some("7")));
    let views = ui["views"].as_array().unwrap();
    let dialog = views.iter().find(|v| v["source"] == "ne_resource").unwrap();
    assert_eq!((dialog["title"].as_str(), dialog["widgets"][0]["label"].as_str()), (Some("Go To"), Some("OK")));
    let shown = views.iter().find(|v| v["source"] == "imperative_ir").unwrap();
    assert_eq!((shown["title"].as_str(), shown["framework"].as_str()), (Some("Sample"), Some("Win16")));
    let keys: Vec<&str> = ui["shortcuts"].as_array().unwrap().iter().map(|k| k["keys"].as_str().unwrap()).collect();
    assert_eq!(keys, ["Ctrl+O", "F1"]);
    let texts: Vec<&Value> = m["resources"].as_array().unwrap().iter().filter(|r| r["kind"] == "string").collect();
    assert_eq!((texts[0]["name"].as_str(), texts[0]["value"].as_str()), (Some("1"), Some("Not enough memory")));

    let s = text(&file, &[]);
    assert!(s.contains("part def Resources") && s.contains("File [Open... (Ctrl+O), Exit]"), "{s}");

    // The same file as setup disks hold it: eight characters after every byte of ones.
    let mut packed = [&b"SZDD\x88\xf0\x27\x33A\0"[..], &(program.len() as u32).to_le_bytes()].concat();
    for c in program.chunks(8) {
        packed.push(0xff);
        packed.extend(c);
    }
    let packed = temporary("hello16.ex_", &packed);
    assert_eq!(json(&packed, &[])["functions"], m["functions"]);
    let unpacked = Path::new(env!("CARGO_TARGET_TMPDIR")).join("hello16.unpacked");
    let o = run(&packed, &["--unpack", unpacked.to_str().unwrap()]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(std::fs::read(&unpacked).unwrap(), program);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("hello16.resources");
    let o = run(&packed, &["--resources", dir.to_str().unwrap()]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(std::fs::read_to_string(dir.join("strings.txt")).unwrap().contains("Not enough memory"));
}

/// The C library starts like this: take the return address from the stack, ask for the version in one
/// of two ways, of which a constant says which, and make room for the arguments.
#[test]
fn a_solved_stack_pointer_leaves_the_merges_in_order() {
    let code = [
        &[1, 0][..],
        &[0x8f, 0x06, 0x10, 0, 0x8f, 0x06, 0x12, 0, 0xb4, 0x30],
        &[0x2e, 0xf7, 0x06, 0, 0, 1, 0, 0x74, 7],
        &[0x9a, 0xff, 0xff, 0, 0, 0xeb, 2, 0xcd, 0x21],
        &[0xa3, 0, 3, 0xba, 1, 0, 0x3c, 2, 0x74, 3, 0xba, 5, 0, 0x89, 0x16, 2, 3],
        &[0x2b, 0xe2, 0x8b, 0xc4, 0xa3, 4, 3, 0xff, 0x2e, 0x10, 0],
    ]
    .concat();
    let file = temporary("startup16.exe", &new_executable(&code, 2, &[0; 0x400], &[(22, 1)], &[]));
    let m = json(&file, &[]);
    assert_eq!(m["functions"][0]["recovery"], "partial", "{m:#}");
    assert!(text(&file, &["-f", "c"]).contains("== 2") || text(&file, &["-f", "c"]).contains("!= 2"));
}

#[test]
fn dos_programs_are_loaded_with_their_relocations() {
    // The code addresses its data segment, which the loader has to correct.
    let code = [0xb8, 1, 0, 0x8e, 0xd8, 0xba, 0, 0, 0xb4, 9, 0xcd, 0x21, 0xb8, 0, 0x4c, 0xcd];
    let mut f = b"MZ".to_vec();
    let size = 0x40 + 16 + 16;
    f.extend(words(&[size as u16, 1, 1, 4, 0, 0xffff, 2, 0x100, 0, 0, 0, 0x1c, 0]));
    f.extend(words(&[1, 0]));
    f.resize(0x40, 0);
    f.extend(code);
    f.extend(b"\x21Hello from DOS$");
    f.truncate(size);
    let m = json(&temporary("hello.com.exe", &f), &[]);
    assert_eq!((m["format"].as_str(), m["os"].as_str(), m["bits"].as_i64()), (Some("MZ"), Some("dos"), Some(16)));
    assert_eq!(m["functions"].as_array().unwrap().len(), 1);
}

#[test]
fn short_and_low_address_texts_follow_address_computation() {
    let cases = [
        ("texts.aarch64-linux-gnu", 0x6a4_u64, 0x69b_u64, 0x6a7_u64, 0x108bc_u64),
        ("texts-pad.aarch64-linux-gnu", 0x16cc, 0x16c3, 0x16cf, 0x118e4),
        ("texts.x86_64-linux-gnu", 0x6b8, 0x6af, 0x6bb, 0x19a0),
        ("texts-pad.x86_64-linux-gnu", 0x16d8, 0x16cf, 0x16db, 0x29c0),
        ("texts.riscv64-linux-gnu", 0x6dc, 0x6d3, 0x6df, 0x1a4c),
        ("texts-pad.riscv64-linux-gnu", 0x1704, 0x16fb, 0x1707, 0x2a74),
    ];
    let has_num = |body: &str, v: u64| body.contains(&format!("{v}")) || body.contains(&format!("{v:#x}"));
    for (name, num_short, num_long, num_or, num_fn) in cases {
        let f = fixture(name);
        let c = text(&f, &["-f", "c"]);
        let m = json(&f, &[]);
        let fn_json = |wanted: &str| {
            m["functions"]
                .as_array()
                .unwrap()
                .iter()
                .find(|x| x["name"] == wanted)
                .unwrap_or_else(|| panic!("{name}: missing {wanted}"))
        };
        let fn_c = |wanted: &str| {
            let sig = format!("{wanted}(");
            let at = c.find(&sig).unwrap_or_else(|| panic!("{name}: missing {wanted} in\n{c}"));
            let end = c[at..].find("\n}\n").map_or(c.len(), |i| at + i + 3);
            &c[at..end]
        };

        // 1 & 2: short strings and strings below 0x1000 are shown as text.
        assert!(fn_c("s1").contains(r#"log_print(4, "ab", "%s", "x")"#), "{name} s1:\n{}", fn_c("s1"));
        assert!(fn_c("s2").contains(r#"log_print(4, "abc", "%s\n", "abcd")"#), "{name} s2:\n{}", fn_c("s2"));
        assert!(fn_c("s3").contains(r#"log_print(4, "abcde", "%d items\n", 5)"#), "{name} s3:\n{}", fn_c("s3"));

        // 3: plain numbers that happen to equal text or function addresses stay numbers.
        for (fname, val, text_there) in [
            ("num_short", num_short, "\"ab\""),
            ("num_long", num_long, "\"abcd\""),
            ("num_or", num_or, "\"%d items\\n\""),
        ] {
            let body = fn_c(fname);
            assert!(!body.contains(text_there), "{name} {fname} turned number into {text_there}:\n{body}");
            assert!(has_num(body, val), "{name} {fname} lost {val:#x}:\n{body}");
            assert!(fn_json(fname)["strings"].as_array().is_none_or(|a| a.is_empty()), "{name} {fname} leaked string: {}", fn_json(fname)["strings"]);
        }
        // Same value used as both computed address and plain immediate below old limits stays a number.
        let both = fn_c("num_both");
        assert!(both.contains(r#""%lu""#), "{name} num_both missing \"%lu\":\n{both}");
        assert!(!both.contains(r#""ab""#), "{name} num_both turned ambiguous {num_short:#x} into \"ab\":\n{both}");
        assert!(has_num(both, num_short), "{name} num_both missing {num_short:#x}:\n{both}");

        for fname in ["num_fn", "num_fn_plain"] {
            let body = fn_c(fname);
            assert!(!body.contains("s1"), "{name} {fname} turned number {num_fn:#x} into function s1:\n{body}");
            assert!(has_num(body, num_fn), "{name} {fname} lost {num_fn:#x}:\n{body}");
        }

        // 4: integer tables starting with 0x40 ('@') stay addresses, not "@", whether indexed or pointer-compared.
        for fname in ["tbl_index", "tbl_cmp"] {
            let body = fn_c(fname);
            assert!(!body.contains("\"@\""), "{name} {fname} turned uint32 table into \"@\":\n{body}");
            assert!(!body.contains('"'), "{name} {fname} became a text:\n{body}");
            assert!(fn_json(fname)["strings"].as_array().is_none_or(|a| a.is_empty()), "{name} {fname} leaked string: {}", fn_json(fname)["strings"]);
        }

        // 5: middle of a text, writable data, code, ELF header, non-printable bytes, and empty string do not become texts.
        for fname in ["not_mid", "not_rw", "not_code", "not_ehdr", "not_print", "not_empty"] {
            let body = fn_c(fname);
            assert!(!body.contains('"'), "{name} {fname} became a text:\n{body}");
            assert!(fn_json(fname)["strings"].as_array().is_none_or(|a| a.is_empty()), "{name} {fname} leaked string: {}", fn_json(fname)["strings"]);
        }
        // Positive control: taking a real function pointer still resolves to the function name.
        assert!(fn_c("not_code").contains("take_ptr(s1)"), "{name} not_code lost function pointer s1:\n{}", fn_c("not_code"));
    }
}

#[test]
fn texts_survive_control_prefix_text_relocs_and_extra_arches() {
    let fn_c = |c: &str, wanted: &str| -> String {
        let sig = format!("{wanted}(");
        let at = c.find(&sig).unwrap_or_else(|| panic!("missing {wanted} in\n{c}"));
        let end = c[at..].find("\n}\n").map_or(c.len(), |i| at + i + 3);
        c[at..end].to_string()
    };

    // 1. Texts preceded by '\n' or '\t', absolute relocations in .text, and fixed-stride string tables.
    for (name, has_abs) in [
        ("text-relocs.aarch64-linux-gnu", false),
        ("text-relocs.x86_64-linux-gnu", true),
        ("text-relocs.x86-linux-gnu", true),
    ] {
        let c = text(&fixture(name), &["-f", "c"]);
        assert!(fn_c(&c, "after_nl").contains("\"hello there\""), "{name} after_nl:\n{}", fn_c(&c, "after_nl"));
        assert!(fn_c(&c, "after_tab").contains("\"good morning\""), "{name} after_tab:\n{}", fn_c(&c, "after_tab"));
        assert!(!fn_c(&c, "str_tbl").contains('"'), "{name} str_tbl turned fixed-stride string table into text:\n{}", fn_c(&c, "str_tbl"));
        if has_abs {
            assert!(fn_c(&c, "abs_reloc").contains("\"cannot open file\""), "{name} abs_reloc:\n{}", fn_c(&c, "abs_reloc"));
        }
    }

    // 2. Thumb, MIPS, and x86-32 PIC recover short and low-address texts and keep plain numbers numeric.
    for (name, num_short, num_long) in [
        ("texts.thumb-linux-gnueabihf", 0x594_u64, 0x58b_u64),
        ("texts.mipsel-linux-gnueabi", 0x4dc, 0x4d3),
        ("texts.x86-linux-gnu", 0x4d4, 0x4cb),
    ] {
        let c = text(&fixture(name), &["-f", "c"]);
        assert!(fn_c(&c, "s1").contains(r#""ab", "%s", "x""#), "{name} s1:\n{}", fn_c(&c, "s1"));
        assert!(fn_c(&c, "s2").contains(r#""abc", "%s\n", "abcd""#), "{name} s2:\n{}", fn_c(&c, "s2"));
        assert!(fn_c(&c, "s3").contains(r#""abcde", "%d items\n", 5"#), "{name} s3:\n{}", fn_c(&c, "s3"));
        for (fname, val, text_there) in [("num_short", num_short, "\"ab\""), ("num_long", num_long, "\"abcd\"")] {
            let body = fn_c(&c, fname);
            assert!(!body.contains(text_there), "{name} {fname} turned number {val:#x} into {text_there}:\n{body}");
            assert!(body.contains(&format!("{val}")) || body.contains(&format!("{val:#x}")), "{name} {fname} lost {val:#x}:\n{body}");
        }
        assert!(!fn_c(&c, "tbl_cmp").contains('"'), "{name} tbl_cmp became a text:\n{}", fn_c(&c, "tbl_cmp"));
    }
}

#[test]
fn values_the_loader_writes_and_memory_behind_calls_prove_no_number() {
    let c = text(&fixture("text-slots.x86_64-linux-gnu"), &["-f", "c"]);
    // The pointers have no relocation that binspec reads, but the program was not built to lie at a fixed address.
    for t in ["cannot open file", "cannot close file", "cannot read file"] {
        assert!(c.contains(&format!("take_ptr(\"{t}\")")), "{t}:\n{c}");
    }
    // What is loaded right behind a call is not its return address, so the number next to it stays one.
    assert!(c.contains("return *param_1 | 0x1370;"), "{c}");
}

#[test]
fn packed_relocations_are_read() {
    for (name, kinds) in [
        ("packed-relocs.aarch64-linux-gnu", &[0x6000_0002_u32][..]),               // SHT_ANDROID_RELA
        ("packed-relocs.arm-linux-gnueabihf", &[0x6000_0001]),                     // SHT_ANDROID_REL
        ("packed-relocs-relr.aarch64-linux-gnu", &[0x6000_0002, 0x6fff_ff00]),     // and SHT_ANDROID_RELR
    ] {
        let bytes = std::fs::read(fixture(name)).unwrap();
        for k in kinds {
            assert!(bytes.windows(4).any(|w| w == k.to_le_bytes()), "{name} has no section of type {k:#x}");
        }
        let c = text(&fixture(name), &["-f", "c"]);
        assert!(c.contains("writeInterfaceToken(param_1, desc)"), "{name}:\n{c}");
        assert!(c.contains("writeInterfaceToken(param_1, \"android.hardware.gnss.IGnssCallback\")"), "{name}:\n{c}");
        assert!(c.contains("* 7 + 3"), "{name}, a function that only a relocation names:\n{c}");
        assert!(!c.contains("464c457f"), "{name}:\n{c}");
        // A program that reads its own header on purpose still does.
        let magic = &c[c.find("ehdr_magic(").unwrap()..];
        assert!(magic[..magic.find("\n}\n").unwrap()].contains("127"), "{name}:\n{magic}");

        // Where the sections do not say what they hold, the dynamic segment does.
        let mut hidden = bytes.clone();
        for k in kinds {
            let at = hidden.windows(4).position(|w| w == k.to_le_bytes()).unwrap();
            hidden[at..at + 4].copy_from_slice(&1_u32.to_le_bytes()); // SHT_PROGBITS
        }
        let h = text(&temporary(&format!("hidden-{name}"), &hidden), &["-f", "c"]);
        let code = |c: &str| c.lines().filter(|l| !l.contains("SHA-256")).collect::<Vec<_>>().join("\n");
        assert_eq!(code(&h), code(&c), "{name}");

        // Relocations that nobody can read leave the pointers 0. That is not the address of the ELF header.
        let mut unread = bytes;
        let at = unread.windows(4).position(|w| w == b"APS2").unwrap();
        unread[at] = b'X';
        let c = text(&temporary(&format!("unread-{name}"), &unread), &["-f", "c"]);
        assert!(!c.contains("464c457f") && !c.contains(&0x464c_457f_u32.to_string()), "{name}, unread:\n{c}");
    }
}
#[test]
fn no_elf_sample_prints_elf_header_as_number() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/bin");
    let mut checked = 0usize;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if !path.is_file() {
            continue;
        }
        let bytes = std::fs::read(&path).unwrap();
        if bytes.len() < 16 || !bytes.starts_with(b"\x7fELF") {
            continue;
        }
        checked += 1;
        let big = bytes[5] == 2;
        let hdr8 = if big {
            u64::from_be_bytes(bytes[0..8].try_into().unwrap())
        } else {
            u64::from_le_bytes(bytes[0..8].try_into().unwrap())
        };
        let c = text(&path, &["-q", "-f", "c"]);
        let hex8 = format!("{hdr8:x}");
        let dec8 = format!("{hdr8}");
        assert!(!c.contains(&hex8) && !c.contains(&dec8), "{} printed 8-byte ELF header {hdr8:#x}:\n{c}", path.display());
    }
    assert!(checked >= 30, "expected at least 30 ELF samples, checked {checked}");
}

struct PePatch {
    data: Vec<u8>,
    is_64: bool,
    pe_off: usize,
    sec_off: usize,
    nsec: usize,
}

impl PePatch {
    fn new(data: Vec<u8>) -> Self {
        let pe_off = u32::from_le_bytes(data[0x3c..0x40].try_into().unwrap()) as usize;
        let nsec = u16::from_le_bytes(data[pe_off + 6..pe_off + 8].try_into().unwrap()) as usize;
        let opt = u16::from_le_bytes(data[pe_off + 20..pe_off + 22].try_into().unwrap()) as usize;
        let magic = u16::from_le_bytes(data[pe_off + 24..pe_off + 26].try_into().unwrap());
        let is_64 = magic == object::pe::IMAGE_NT_OPTIONAL_HDR64_MAGIC;
        Self { data, is_64, pe_off, sec_off: pe_off + 24 + opt, nsec }
    }

    fn u32(&self, off: usize) -> u32 {
        u32::from_le_bytes(self.data[off..off + 4].try_into().unwrap())
    }

    fn put_u32(&mut self, off: usize, v: u32) {
        self.data[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn section(&self, want: &str) -> (usize, u32, u32, u32, u32) {
        for i in 0..self.nsec {
            let o = self.sec_off + 40 * i;
            let name = std::str::from_utf8(&self.data[o..o + 8]).unwrap().trim_end_matches('\0');
            if name == want {
                return (o, self.u32(o + 12), self.u32(o + 8), self.u32(o + 20), self.u32(o + 16));
            }
        }
        panic!("missing section {want}");
    }

    fn rva_to_off(&self, rva: u32) -> usize {
        for i in 0..self.nsec {
            let o = self.sec_off + 40 * i;
            let (vs, va, rs, rp) = (self.u32(o + 8), self.u32(o + 12), self.u32(o + 16), self.u32(o + 20));
            if rva >= va && rva - va < vs.min(rs) {
                return (rp + (rva - va)) as usize;
            }
        }
        panic!("unmapped rva {rva:#x}");
    }

    fn cstr(&self, rva: u32) -> Vec<u8> {
        let o = self.rva_to_off(rva);
        let n = self.data[o..].iter().position(|&b| b == 0).unwrap();
        self.data[o..=o + n].to_vec()
    }

    fn thunk_bytes(&self, rva: u32) -> Vec<u8> {
        let step = if self.is_64 { 8 } else { 4 };
        let o = self.rva_to_off(rva);
        let mut end = o;
        while self.data[end..end + step].iter().any(|&b| b != 0) {
            end += step;
        }
        self.data[o..end + step].to_vec()
    }

    fn place_in(&mut self, sec: &str, bytes: &[u8]) -> u32 {
        let (sh, va, vs, rp, rs) = self.section(sec);
        let pos = (vs + 7) & !7;
        assert!(pos as usize + bytes.len() <= rs as usize, "{sec} out of slack space");
        self.data[rp as usize + pos as usize..rp as usize + pos as usize + bytes.len()].copy_from_slice(bytes);
        self.put_u32(sh + 8, pos + bytes.len() as u32);
        va + pos
    }

    fn dir(&self, entry: usize) -> (u32, u32) {
        let o = self.pe_off + 24 + if self.is_64 { 112 } else { 96 } + entry * 8;
        (self.u32(o), self.u32(o + 4))
    }

    fn set_dir(&mut self, entry: usize, rva: u32, size: u32) {
        let o = self.pe_off + 24 + if self.is_64 { 112 } else { 96 } + entry * 8;
        self.put_u32(o, rva);
        self.put_u32(o + 4, size);
    }

    fn descriptors(&self) -> (usize, Vec<object::pe::ImageImportDescriptor>) {
        let (rva, _) = self.dir(object::pe::IMAGE_DIRECTORY_ENTRY_IMPORT);
        let base = self.rva_to_off(rva);
        let mut out = Vec::new();
        let mut o = base;
        loop {
            let d: object::pe::ImageImportDescriptor = *object::pod::from_bytes(&self.data[o..]).unwrap().0;
            if d.is_null() {
                break;
            }
            out.push(d);
            o += std::mem::size_of::<object::pe::ImageImportDescriptor>();
        }
        (base, out)
    }
}

#[test]
fn pe_cross_section_and_delay_load_imports() {
    use object::pe::{ImageDelayloadDescriptor, ImageImportDescriptor, IMAGE_DELAYLOAD_RVA_BASED, IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT, IMAGE_DIRECTORY_ENTRY_IMPORT};
    use object::{LittleEndian as LE, U32};

    for (sample, tag) in [("sample.x86_64-windows-gnu", "64"), ("sample.x86-windows-gnu", "32")] {
        let orig = std::fs::read(fixture(sample)).unwrap();
        let want = json(&fixture(sample), &["--detail", "structure"]);
        let want_libs = names_of(&want["libraries"]);
        let want_imps = names(&want["imports"]);
        assert!(want_libs.len() >= 9 && want_imps.len() >= 30, "{sample}");

        // 1. First library name moved to another section (.buildid), matching delvewheel.
        let mut p = PePatch::new(orig.clone());
        let (base, descs) = p.descriptors();
        let name0 = p.cstr(descs[0].name.get(LE));
        let new_rva = p.place_in(".buildid", &name0);
        p.put_u32(base + 12, new_rva);
        let f = temporary(&format!("pe_split_first_{tag}.exe"), &p.data);
        let m = json(&f, &[]);
        assert_eq!(names_of(&m["libraries"]), want_libs, "{tag} split_first libs");
        assert_eq!(names(&m["imports"]), want_imps, "{tag} split_first imports");
        assert!(!m["diagnostics"].to_string().contains("import name"), "{tag} split_first diag: {}", m["diagnostics"]);
        let c = text(&f, &["-f", "c"]);
        for call in ["malloc(", "strncpy(", "qsort(", "exit("] {
            assert!(c.contains(call), "{tag} split_first missing {call}");
        }

        // 2. Two library names in two sections (.buildid, .data) and thunk lists in a third (.tls).
        let mut p = PePatch::new(orig.clone());
        let (base, descs) = p.descriptors();
        let n0 = p.cstr(descs[0].name.get(LE));
        let n1 = p.cstr(descs[1].name.get(LE));
        let t0 = p.thunk_bytes(descs[0].original_first_thunk.get(LE));
        let t1 = p.thunk_bytes(descs[1].original_first_thunk.get(LE));
        let n0_rva = p.place_in(".buildid", &n0);
        let n1_rva = p.place_in(".data", &n1);
        let t0_rva = p.place_in(".tls", &t0);
        let t1_rva = p.place_in(".tls", &t1);
        p.put_u32(base + 12, n0_rva);
        p.put_u32(base, t0_rva);
        p.put_u32(base + 20 + 12, n1_rva);
        p.put_u32(base + 20, t1_rva);
        let f = temporary(&format!("pe_three_sec_{tag}.exe"), &p.data);
        let m = json(&f, &[]);
        assert_eq!(names_of(&m["libraries"]), want_libs, "{tag} three_sec libs");
        assert_eq!(names(&m["imports"]), want_imps, "{tag} three_sec imports");
        let c = text(&f, &["-f", "c"]);
        for call in ["malloc(", "strncpy(", "qsort(", "exit("] {
            assert!(c.contains(call), "{tag} three_sec missing {call}");
        }

        // 3. Delay-load descriptors in .buildid, DLL names in .data, INT thunks in .tls, hint/names in .rdata.
        let mut p = PePatch::new(orig.clone());
        let (base, descs) = p.descriptors();
        let util_idx = descs.iter().position(|d| p.cstr(d.name.get(LE)).starts_with(b"api-ms-win-crt-utility")).unwrap();
        let mut delay_bytes = Vec::new();
        for idx in [0usize, util_idx] {
            let d = descs[idx];
            let dll_rva = p.place_in(".data", &p.cstr(d.name.get(LE)));
            let int_rva = p.place_in(".tls", &p.thunk_bytes(d.original_first_thunk.get(LE)));
            let dd = ImageDelayloadDescriptor {
                attributes: U32::new(LE, IMAGE_DELAYLOAD_RVA_BASED),
                dll_name_rva: U32::new(LE, dll_rva),
                module_handle_rva: U32::new(LE, 0),
                import_address_table_rva: d.first_thunk,
                import_name_table_rva: U32::new(LE, int_rva),
                bound_import_address_table_rva: U32::new(LE, 0),
                unload_information_table_rva: U32::new(LE, 0),
                time_date_stamp: U32::new(LE, 0),
            };
            delay_bytes.extend_from_slice(object::pod::bytes_of(&dd));
        }
        delay_bytes.extend_from_slice(&[0u8; std::mem::size_of::<ImageDelayloadDescriptor>()]);
        let delay_rva = p.place_in(".buildid", &delay_bytes);
        p.set_dir(IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT, delay_rva, delay_bytes.len() as u32);
        // Remove the moved descriptors from the regular import table so only delay-load supplies malloc and qsort.
        let kept: Vec<ImageImportDescriptor> = descs.iter().enumerate().filter(|&(i, _)| i != 0 && i != util_idx).map(|(_, &d)| d).collect();
        let mut reg_bytes = Vec::new();
        for d in &kept {
            reg_bytes.extend_from_slice(object::pod::bytes_of(d));
        }
        reg_bytes.extend_from_slice(&[0u8; std::mem::size_of::<ImageImportDescriptor>()]);
        p.data[base..base + reg_bytes.len()].copy_from_slice(&reg_bytes);
        p.set_dir(IMAGE_DIRECTORY_ENTRY_IMPORT, p.dir(IMAGE_DIRECTORY_ENTRY_IMPORT).0, reg_bytes.len() as u32);

        let f = temporary(&format!("pe_delay_split_{tag}.exe"), &p.data);
        let m = json(&f, &[]);
        assert_eq!(names_of(&m["libraries"]), want_libs, "{tag} delay_split libs");
        assert_eq!(names(&m["imports"]), want_imps, "{tag} delay_split imports");
        let c = text(&f, &["-f", "c"]);
        for call in ["malloc(", "qsort(", "strncpy(", "exit("] {
            assert!(c.contains(call), "{tag} delay_split missing {call}");
        }
    }

    // 4. Unreadable names: one diagnostic with the count, and the import keeps its IAT slot.
    let orig = std::fs::read(fixture("sample.x86_64-windows-gnu")).unwrap();
    let mut p = PePatch::new(orig);
    let (base, descs) = p.descriptors();
    let str_idx = descs.iter().position(|d| p.cstr(d.name.get(LE)).starts_with(b"api-ms-win-crt-string")).unwrap();
    let util_idx = descs.iter().position(|d| p.cstr(d.name.get(LE)).starts_with(b"api-ms-win-crt-utility")).unwrap();
    let image_base = 0x1_4000_0000u64;
    let str_slot = image_base + descs[str_idx].first_thunk.get(LE) as u64;
    let util_slot = image_base + descs[util_idx].first_thunk.get(LE) as u64;
    // 1 unreadable DLL name (unmapped RVA) + 2 unreadable function names (unmapped RVA and empty name).
    p.put_u32(base + 20 + 12, 0x999000);
    let util_oft = p.rva_to_off(descs[util_idx].original_first_thunk.get(LE));
    p.data[util_oft..util_oft + 8].copy_from_slice(&0x999000u64.to_le_bytes());
    let empty_hint = p.place_in(".buildid", &[0, 0, 0]);
    let str_oft = p.rva_to_off(descs[str_idx].original_first_thunk.get(LE));
    p.data[str_oft..str_oft + 8].copy_from_slice(&(empty_hint as u64).to_le_bytes());

    let f = temporary("pe_unreadable_names.exe", &p.data);
    let m = json(&f, &[]);
    let diags: Vec<&str> = m["diagnostics"].as_array().unwrap().iter().filter_map(|v| v.as_str()).collect();
    let imp_diags: Vec<&&str> = diags.iter().filter(|d| d.contains("import name")).collect();
    assert_eq!(imp_diags, vec![&"3 import names could not be read"], "diags: {diags:?}");
    let imps = names(&m["imports"]);
    let (want_str, want_util) = (format!("import_{str_slot:x}"), format!("import_{util_slot:x}"));
    assert!(imps.contains(&want_str.as_str()) && imps.contains(&want_util.as_str()), "missing slot names in {imps:?}");
    assert!(imps.contains(&"malloc") && imps.contains(&"exit"), "valid imports lost: {imps:?}");
    let c = text(&f, &["-f", "c"]);
    assert!(c.contains(&format!("{want_str}(")) && c.contains(&format!("{want_util}(")), "calls lost names:\n{c}");
}

#[test]
fn arm_thumb_to_arm_stubs_and_mixed_functions() {
    let summary = |name: &str| {
        let m = json(&fixture(name), &[]);
        let mut fns: Vec<(String, Value, Value, Value, Value, Value)> = m["functions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| (f["name"].as_str().unwrap().into(), f["recovery"].clone(), f["warnings"].clone(), f["calls"].clone(), f["uses"].clone(), f["body"].clone()))
            .collect();
        fns.sort_by(|a, b| a.0.cmp(&b.0));
        fns
    };
    let direct = summary("stubs-direct.arm-linux-gnueabihf");
    assert_eq!(direct.iter().map(|f| f.0.as_str()).collect::<Vec<_>>(), ["checked", "get", "next"]);
    assert!(direct[0].4.to_string().contains("__stack_chk_fail"), "direct checked uses: {}", direct[0].4);
    assert!(!direct[0].5.to_string().contains("\"value\":7"), "direct checked ran into next: {}", direct[0].5);
    for stub in ["stubs-b", "stubs-pic", "stubs-ldr", "stubs-plt", "stubs-v7"] {
        assert_eq!(summary(&format!("{stub}.arm-linux-gnueabihf")), direct, "{stub} differed from stubs-direct");
    }
    let mixed = json(&fixture("arm-mixed.arm-linux-gnueabihf"), &[]);
    let fns = mixed["functions"].as_array().unwrap();
    assert_eq!(fns.len(), 6, "stubs leaked as functions: {:?}", names(&mixed["functions"]));
    assert!(fns.iter().all(|f| f["recovery"] == "complete" && f["warnings"].as_array().is_none_or(|w| w.is_empty())), "{mixed}");
    let c = text(&fixture("arm-mixed.arm-linux-gnueabihf"), &["-f", "c"]);
    let fn_c = |w: &str| -> &str {
        let at = c.match_indices(&format!("{w}(")).find(|&(i, _)| c[..i].rfind('\n').is_none_or(|n| !c[n + 1..].starts_with(' '))).unwrap().0;
        &c[at..c[at..].find("\n}\n").map_or(c.len(), |i| at + i + 3)]
    };
    assert!(fn_c("mixed_unaligned").contains("param_1 + 8"), "{}", fn_c("mixed_unaligned"));
    assert!(fn_c("mixed_aligned").contains("param_1 + 11"), "{}", fn_c("mixed_aligned"));
    assert!(fn_c("thumb_after").contains("param_1 + param_2"), "{}", fn_c("thumb_after"));
    let helper = fns.iter().find(|f| f["name"].as_str().unwrap().starts_with("fn_")).expect("missing helper")["name"].as_str().unwrap();
    assert!(fn_c(helper).contains("param_1 + 19"), "{}", fn_c(helper));
    assert!(fn_c("call_via_pic_thumb").contains(&format!("{helper}(")), "{}", fn_c("call_via_pic_thumb"));
    assert!(fn_c("call_via_v7_thumb").contains(&format!("{helper}(")), "{}", fn_c("call_via_v7_thumb"));
}

#[test]
fn arm_symbol_and_unwind_modes_are_preserved() {
    let check_all = |path: &Path, expect: &[&str]| {
        let m = json(path, &["-j", "1"]);
        let fns = m["functions"].as_array().unwrap();
        for f in fns {
            assert_eq!(f["recovery"], "complete", "{} {}: {}", path.display(), f["name"], f["warnings"]);
            assert!(f["warnings"].as_array().is_none_or(|w| w.is_empty()), "{} {}: {}", path.display(), f["name"], f["warnings"]);
        }
        let c = text(path, &["-f", "c", "-j", "1"]);
        for pat in expect {
            assert!(c.contains(pat), "{} missing `{pat}`:\n{c}", path.display());
        }
    };
    // Issue 28: ARM symbol behind Thumb symbol stays ARM.
    check_all(&fixture("arm-sym-mode.arm-linux-gnueabihf"), &["in_thumb(", "+ 1;", "in_arm(", "* 5", "+ 2)"]);

    // Issue 29: unwind-only functions before/after Thumb symbol, with e_entry=0 and e_entry=.text.
    let ex_path = fixture("arm-exidx-mode.arm-linux-gnueabihf");
    check_all(&ex_path, &["* 3", "visible(", "+ 1;", "* 5", "+ 2)"]);
    let mut patched = std::fs::read(&ex_path).unwrap();
    patched[24..28].copy_from_slice(&0x1024cu32.to_le_bytes());
    let ex_entry = temporary("arm-exidx-entry.so", &patched);
    check_all(&ex_entry, &["* 3", "visible(", "+ 1;", "* 5", "+ 2)"]);

    // Hidden stripped library: pointers (Thumb + ARM), leading Thumb before first known,
    // trailing Thumb after ARM pointer, and unreferenced ARM behind Thumb.
    check_all(&fixture("arm-hidden-mode.arm-linux-gnueabihf"), &["* 3", "+ 7;", "* 5", "* 9", "* 11"]);

    // Only the linker's own mapping symbols, or none at all: a label without a type in Thumb code, jumps
    // through stubs in both directions, and a function that does not return.
    let calls = ["label(", "+ 7;", "* 3", "* 5", " thumb_two(param_2, param_1 + 9)", " arm_two(param_2, param_1 + 11)", "while (true)", "+ 13)", "+ 19;", "+ 23;"];
    check_all(&fixture("arm-stub-names.arm-linux-gnueabihf"), &[&calls[..4], &calls[6..]].concat());
    check_all(&fixture("arm-stub-mode.arm-linux-gnueabihf"), &calls);
}

#[test]
fn init_arrays_and_elf_header_exclude_non_functions() {
    // 1. 64-bit and 32-bit shared libraries with and without executable first segment (--no-rosegment vs default):
    //    0, -1, and external import entries produce no function; the 4 real init/fini/ctors/dtors entries and visible are found cleanly.
    for (name, want_fns, call_prefix) in [
        ("init-array.aarch64-linux-gnu", 5usize, "g("),
        ("init-array-ro.aarch64-linux-gnu", 5, "g("),
        ("init-array.x86-linux-gnu", 6, "("),
        ("init-array-ro.x86-linux-gnu", 6, "("),
    ] {
        let f = fixture(name);
        let m = json(&f, &[]);
        let fns = m["functions"].as_array().unwrap();
        assert_eq!(fns.len(), want_fns, "{name}: {:?}", names(&m["functions"]));
        assert!(fns.iter().all(|x| x["address"] != "0x0" && x["recovery"] == "complete"), "{name}: {fns:?}");
        assert!(names(&m["imports"]).contains(&"ext_init"), "{name}: {:?}", names(&m["imports"]));
        assert!(!names(&m["functions"]).contains(&"ext_init"), "{name}");
        let c = text(&f, &["-f", "c"]);
        assert!(!c.contains("halt_baddata") && !c.contains("fn_0("), "{name}:\n{c}");
        for val in ["11", "22", "33", "44"] {
            let want = format!("{call_prefix}{val})");
            assert!(c.contains(&want), "{name} missing {want}:\n{c}");
        }
    }

    // 2. Static non-PIE executable with no relocations or unwind tables: all 5 preinit/init/fini/ctors/dtors entries and _start are recovered.
    let exec = fixture("init-array-exec.aarch64-linux-gnu");
    let me = json(&exec, &[]);
    let efns = me["functions"].as_array().unwrap();
    assert_eq!(efns.len(), 6, "init-array-exec: {:?}", names(&me["functions"]));
    assert!(efns.iter().all(|x| x["address"] != "0x0" && x["recovery"] == "complete"), "{efns:?}");
    let ec = text(&exec, &["-f", "c"]);
    for val in ["10", "11", "22", "33", "44", "99"] {
        assert!(ec.contains(val), "init-array-exec missing {val}:\n{ec}");
    }

    // 3. Entry point set inside the program header table (0x40) creates no function there.
    let mut bad_entry = std::fs::read(fixture("init-array.aarch64-linux-gnu")).unwrap();
    bad_entry[24..32].copy_from_slice(&0x40u64.to_le_bytes());
    let bm = json(&temporary("init_bad_entry.so", &bad_entry), &[]);
    let bfns = bm["functions"].as_array().unwrap();
    assert!(bfns.iter().all(|x| x["address"] != "0x0" && x["address"] != "0x40" && x["recovery"] == "complete"), "{bfns:?}");

    // 4. Positive controls: .o file with first function at offset 0 and raw firmware at address 0 stay intact.
    let obj = json(&fixture("object.x86_64-linux-gnu"), &[]);
    assert!(names(&obj["functions"]).contains(&"crc32"));
    // aarch64: mov w0, #5; ret at address 0.
    let fw = temporary("fw_at_zero.bin", &[0xa0, 0x00, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6]);
    let fm = json(&fw, &["--arch", "aarch64", "--base", "0"]);
    assert_eq!(fm["functions"][0]["address"], "0x0");
    assert_eq!(fm["functions"][0]["recovery"], "complete");
}

#[test]
fn qt_unreadable_texts_do_not_become_wrong_labels() {
    for name in ["qt-labels.x86_64-windows-msvc.dll", "qt-labels.x86_64-linux-gnu", "qt-labels.arm-linux-gnueabihf"] {
        let m = json(&fixture(name), &[]);
        let views = m["ui"]["views"].as_array().unwrap();
        let by = |sub: &str| views.iter().filter(|v| v["builder_function"].as_str().is_some_and(|n| n.contains(sub))).collect::<Vec<_>>();
        fn labels(v: &Value) -> Vec<Option<&str>> {
            v["widgets"].as_array().unwrap().iter().map(|w| w["label"].as_str()).collect()
        }
        assert_eq!((by("setupUi")[0]["title"].as_str(), labels(by("setupUi")[0])), (Some("Sheet sizes"), vec![Some("A4"), Some("OK"), Some("User")]), "{name}");
        assert_eq!(labels(by("var_with_disambig")[0]), vec![None, Some("Apply")], "{name}");
        assert_eq!(labels(by("first_unreadable")[0]), vec![None, Some("Close")], "{name}");
        assert_eq!(labels(by("second_unreadable")[0]), vec![Some("First"), None], "{name}");
        assert_eq!(labels(by("unused_and_live")[0]), vec![None, Some("Fresh")], "{name}");
        assert_eq!(labels(by("build_tr")[0]), vec![Some("Save"), None], "{name}");
        assert_eq!(labels(by("build_meta_tr")[0]), vec![Some("Save"), None], "{name}");
        assert_eq!(labels(by("plural_and_qt4")[0]), vec![Some("%n file(s)"), None], "{name}");
        let mt = by("menu_tip_title")[0];
        assert_eq!((mt["title"].as_str(), labels(mt), mt["widgets"][0].get("properties")), (None, vec![Some("Run")], None), "{name}");
        let menu = &m["ui"]["menus"][0]["items"][0];
        let items: Vec<_> = menu["children"].as_array().unwrap().iter().map(|c| (c["label"].as_str(), c["shortcut"].as_str())).collect();
        assert_eq!((menu["label"].as_str(), items), (Some(""), vec![(Some("Open"), None), (Some(""), Some("Ctrl+S"))]), "{name}");
        let dq = by("dialogs_and_query");
        assert_eq!(labels(dq[0]), vec![None], "{name} startsWith leaked");
        let titles: Vec<_> = dq[1..].iter().map(|v| (v["title"].as_str(), v["widgets"].as_array().and_then(|a| a.first()).and_then(|w| w["label"].as_str()))).collect();
        assert_eq!(titles, vec![(None, None), (Some("Pick file"), None), (None, Some("Disk full"))], "{name}");
        let va = by("views_and_assign")[0];
        assert_eq!((va["title"].as_str(), va["widgets"][0]["properties"]["tooltip"].as_str()), (Some("View title"), Some("Tip")), "{name}");
        assert_eq!(labels(va), vec![Some("FromView"), Some("Latin"), Some("Latin view"), Some("Latin string"), Some("Local"), Some("One"), Some("Three")], "{name}");
        assert_eq!(labels(by("mutated_and_branches")[0]), vec![None, None, None], "{name}");
    }
}

#[test]
fn guessed_signatures_are_not_breaking_changes() {
    let g1 = fixture("diff-guess-v1.aarch64-linux-gnu");
    let g2 = fixture("diff-guess-v2.aarch64-linux-gnu");
    // Same C declaration, different body -> guessed signatures differ, must exit 0 with --fail-on-breaking.
    let out = run(&g1, &["--diff", g2.to_str().unwrap(), "--fail-on-breaking", "-q"]);
    assert!(out.status.success(), "expected exit 0 on guessed signature change:\nstdout: {}\nstderr: {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    let md = String::from_utf8(out.stdout).unwrap();
    assert!(md.contains("Guessed Signature Changes") && md.contains("same") && md.contains("guessed"), "{md}");
    let dj = json(&g1, &["--diff", g2.to_str().unwrap(), "--fail-on-breaking"]);
    assert_eq!(dj["breaking"], false);
    let guessed = dj["guessed_signature_changes"].as_array().expect("guessed_signature_changes array");
    assert_eq!(guessed.len(), 1, "{dj}");
    assert_eq!(guessed[0]["target"], "same");
    assert_eq!(guessed[0]["before_from"], "guessed");
    assert_eq!(guessed[0]["after_from"], "guessed");
    let html = text(&g1, &["--diff", g2.to_str().unwrap(), "-f", "html"]);
    assert!(html.contains("Guessed Signature Changes") && html.contains("same") && html.contains("guessed"), "{html}");
    let sarif: Value = serde_json::from_str(&text(&g1, &["--diff", g2.to_str().unwrap(), "-f", "sarif"])).unwrap();
    assert!(sarif["runs"][0]["results"].as_array().unwrap().iter().any(|r| r["ruleId"] == "BSDIFF005" && r["message"]["text"].as_str().unwrap().contains("same")), "{sarif}");
    // MCP diff_binaries exposes guessed_signature_changes in both markdown and json.
    let mut mcp_child = Command::new(env!("CARGO_BIN_EXE_binspec"))
        .arg("--mcp")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        let stdin = mcp_child.stdin.as_mut().unwrap();
        for (id, fmt) in [(1, "markdown"), (2, "json")] {
            let req = serde_json::json!({
                "jsonrpc": "2.0", "id": id, "method": "tools/call",
                "params": { "name": "diff_binaries", "arguments": { "before": g1.to_str().unwrap(), "after": g2.to_str().unwrap(), "format": fmt } }
            });
            writeln!(stdin, "{req}").unwrap();
        }
    }
    let mcp_out = mcp_child.wait_with_output().unwrap();
    assert!(mcp_out.status.success());
    let mcp_lines: Vec<Value> = String::from_utf8(mcp_out.stdout).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(mcp_lines.len(), 2);
    let mcp_md = mcp_lines[0]["result"]["content"][0]["text"].as_str().unwrap();
    assert!(mcp_md.contains("Guessed Signature Changes (not breaking)") && mcp_md.contains("same"), "{mcp_md}");
    let mcp_json: Value = serde_json::from_str(mcp_lines[1]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(mcp_json["breaking"], false);
    assert_eq!(mcp_json["guessed_signature_changes"][0]["target"], "same");

    // Stripped Itanium C++: ordinary function (symbol_parameters) and template (symbol).
    let c1 = fixture("diff-cpp-v1.aarch64-linux-gnu");
    let c2 = fixture("diff-cpp-v2.aarch64-linux-gnu");
    let cb = fixture("diff-cpp-break.aarch64-linux-gnu");
    let m1 = json(&c1, &[]);
    let find_fn = |m: &Value, name: &str| m["functions"].as_array().unwrap().iter().find(|f| f["name"] == name).unwrap().clone();
    assert_eq!(find_fn(&m1, "_Z7computeii")["signature_from"], "symbol_parameters");
    assert_eq!(find_fn(&m1, "_Z9clamp_valIiET_S0_")["signature_from"], "symbol");
    let cpp_ok = run(&c1, &["--diff", c2.to_str().unwrap(), "--fail-on-breaking", "-q"]);
    assert!(cpp_ok.status.success(), "expected exit 0 for same C++ symbols:\n{}", String::from_utf8_lossy(&cpp_ok.stderr));
    let cpp_j = json(&c1, &["--diff", c2.to_str().unwrap()]);
    assert_eq!(cpp_j["breaking"], false);
    assert!(!cpp_j["guessed_signature_changes"].as_array().unwrap().is_empty(), "{cpp_j}");
    // Parameter type changed -> mangled name changed -> export_removed -> exit 1!
    let cpp_fail = run(&c1, &["--diff", cb.to_str().unwrap(), "--fail-on-breaking", "-q"]);
    assert!(!cpp_fail.status.success(), "expected exit 1 when C++ parameter type changed");
    let cpp_bj = json(&c1, &["--diff", cb.to_str().unwrap()]);
    assert_eq!(cpp_bj["breaking"], true);
    assert!(cpp_bj["breaking_changes"].as_array().unwrap().iter().any(|b| b["category"] == "export_removed" && b["target"] == "_Z7computeii"), "{cpp_bj}");

    // Thin debug information (gcc -g1) names the functions, but it does not say that they have no parameters.
    let (full, thin) = (fixture("debug-full.x86_64-linux-gnu"), fixture("debug-thin.x86_64-linux-gnu"));
    let scale = find_fn(&json(&thin, &[]), "scale");
    assert_eq!((scale["signature_from"].as_str(), scale["parameters"].as_array().unwrap().len()), (Some("guessed"), 2), "{scale}");
    assert!(scale.get("declared").is_none(), "{scale}");
    assert_eq!(find_fn(&json(&full, &[]), "scale")["signature_from"], "dwarf");
    for (x, y) in [(&full, &thin), (&thin, &full)] {
        let out = run(x, &["--diff", y.to_str().unwrap(), "--fail-on-breaking", "-q"]);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
    }

    // Model signature_from on DWARF, PDB, and Wasm fixtures.
    let dwarf_m = json(&fixture("unoptimised.x86_64-linux-gnu"), &[]);
    assert!(dwarf_m["functions"].as_array().unwrap().iter().any(|f| f["name"] == "describe" && f["signature_from"] == "dwarf"));
    let wasm_m = json(&fixture("sample.wasm32-wasi"), &[]);
    assert!(wasm_m["functions"].as_array().unwrap().iter().all(|f| f["signature_from"] == "wasm"));
    let pdb = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/pdb/pdb_sample.pdb");
    let pdb_m = json(&fixture("pdb_sample.x86_64-windows-msvc"), &["--pdb", pdb.to_str().unwrap()]);
    assert!(pdb_m["functions"].as_array().unwrap().iter().any(|f| f["name"] == "compute" && f["signature_from"] == "pdb"));
}

#[test]
fn names_in_gnu_debugdata() {
    let code = |f: &Path| text(f, &["-f", "c"]).lines().filter(|l| !l.starts_with("// SHA-256") && !l.starts_with("// Note")).collect::<Vec<_>>().join("\n");
    // The small table gives what the whole one gives, also for ARM next to Thumb code.
    for (full, packed) in [
        ("debugdata-full.x86_64-linux-gnu", "debugdata-android.x86_64-linux-gnu"),
        ("arm-stub-names.arm-linux-gnueabihf", "arm-stub-debugdata.arm-linux-gnueabihf"),
    ] {
        assert_eq!(code(&fixture(full)), code(&fixture(packed)), "{packed}");
    }
    let full = fixture("debugdata-full.x86_64-linux-gnu");
    // Fedora leaves out the names of static variables.
    let fedora = json(&fixture("debugdata-fedora.x86_64-linux-gnu"), &[]);
    assert_eq!(names(&fedora["functions"]), names(&json(&full, &[])["functions"]));
    assert_eq!(fedora["stripped"], false);
    for packed in ["debugdata-android.x86_64-linux-gnu", "debugdata-fedora.x86_64-linux-gnu"] {
        let d = json(&full, &["--diff", fixture(packed).to_str().unwrap()]);
        assert!(d["functions"]["added"].is_null() && d["functions"]["removed"].is_null(), "{packed}: {}", d["functions"]);
    }

    // A table that cannot be used changes nothing but the note.
    let mut data = std::fs::read(fixture("debugdata-android.x86_64-linux-gnu")).unwrap();
    let at = data.windows(6).position(|w| w == b"\xfd7zXZ\0").unwrap();
    data[at + 40] ^= 0xff;
    for (file, why) in [(temporary("debugdata_damaged.so", &data), "it is damaged"), (fixture("debugdata-wrong.x86_64-linux-gnu"), "it is not for this file")] {
        let m = json(&file, &[]);
        assert!(m["diagnostics"].to_string().contains(why), "{}", m["diagnostics"]);
        assert_eq!(m["stripped"], true);
        let found = names(&m["functions"]);
        assert!(found.contains(&"visible") && found.iter().filter(|n| n.starts_with("fn_")).count() == 3, "{found:?}");
    }
}

#[test]
fn globals_separate_addresses_contents_and_widths() {
    let fn_c = |c: &str, name: &str| -> String {
        let sig = format!("{name}(");
        let at = c.find(&sig).unwrap_or_else(|| panic!("no function {name} in:\n{c}"));
        let start = c[..at].rfind('\n').map_or(0, |i| i + 1);
        let end = c[at..].find("\n}\n").map_or(c.len(), |i| at + i + 3);
        c[start..end].to_string()
    };
    let check_clean_c = |label: &str, c: &str| {
        // No `name+0x` without `&`, no `&name +`, and no duplicate `extern` name.
        let mut externs = std::collections::BTreeSet::new();
        for line in c.lines() {
            if let Some(rest) = line.strip_prefix("extern ") {
                let decl = rest.split(';').next().unwrap_or("");
                let name = decl.split('[').next().unwrap_or("").split_whitespace().last().unwrap_or("").trim_start_matches('*');
                assert!(externs.insert(name.to_string()), "{label}: duplicate extern {name} in:\n{c}");
            }
            assert!(!line.contains("+0x"), "{label}: bare +0x in line `{line}`:\n{c}");
            let b = line.as_bytes();
            for i in 0..b.len() {
                if b[i] == b'&' && i + 1 < b.len() && (b[i + 1].is_ascii_alphabetic() || b[i + 1] == b'_') {
                    let mut j = i + 1;
                    while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                        j += 1;
                    }
                    let tail = line[j..].trim_start();
                    let before = line[..i].trim_end();
                    if tail.starts_with('+') && !before.ends_with(')') {
                        panic!("{label}: `&name +` without `(char *)` in `{line}`:\n{c}");
                    }
                }
            }
        }
    };

    for (name, num_glob, ptr_bits) in [
        ("globals.aarch64-linux-gnu", "0x31198", 64u32),
        ("globals.x86_64-linux-gnu", "0x4320", 64),
        ("globals.arm-linux-gnueabihf", "0x30d88", 32),
        ("globals.x86-linux-gnu", "0x40b8", 32),
    ] {
        let f = fixture(name);
        let c = text(&f, &["-f", "c"]);
        check_clean_c(name, &c);
        // Simple scalar `counter`: declared at top, plain name in read/write/value-arg, `&counter` for addresses.
        assert!(c.lines().any(|l| l.starts_with("extern ") && l.contains(" counter; // 0x")), "{name}:\n{c}");
        assert!(fn_c(&c, "read_counter").contains("return counter;"), "{name} read_counter:\n{}", fn_c(&c, "read_counter"));
        assert!(fn_c(&c, "bump_counter").contains("counter = counter + 1;"), "{name} bump_counter:\n{}", fn_c(&c, "bump_counter"));
        assert!(fn_c(&c, "addr_counter").contains("&counter"), "{name} addr_counter:\n{}", fn_c(&c, "addr_counter"));
        let pb = fn_c(&c, "pass_both");
        assert!(pb.contains("(&counter)") && pb.contains("(counter)"), "{name} pass_both:\n{pb}");

        // Issue 16's three functions without debug info.
        assert!(c.lines().any(|l| l.starts_with("extern undefined1 ctx[") && l.contains("]; // 0x")), "{name}:\n{c}");
        assert!(fn_c(&c, "keep").contains("return &ctx;"), "{name} keep:\n{}", fn_c(&c, "keep"));
        let set_b = fn_c(&c, "set");
        let (off_s, off_c) = if ptr_bits == 64 { ("16", "18") } else { ("12", "14") };
        assert!(set_b.contains("(char *)&ctx + 4") && set_b.contains("(char *)&ctx + 8") && set_b.contains(&format!("(char *)&ctx + {off_s}")), "{name} set:\n{set_b}");
        assert!(set_b.contains("undefined2 *)((char *)&ctx + ") || set_b.contains("int16_t *)((char *)&ctx + ") || set_b.contains("uint16_t *)((char *)&ctx + "), "{name} set width 2:\n{set_b}");
        let take_b = fn_c(&c, "take");
        assert!(take_b.contains("(char *)&ctx + 8") && take_b.contains(&format!("(char *)&ctx + {off_c}")), "{name} take:\n{take_b}");

        // Float `ratio` bit-copied into int must NOT read plain `ratio`.
        assert!(c.lines().any(|l| l.starts_with("extern float ratio; // 0x")), "{name} ratio extern:\n{c}");
        assert!(fn_c(&c, "use_ratio").contains("ratio"), "{name} use_ratio:\n{}", fn_c(&c, "use_ratio"));
        let rb = fn_c(&c, "ratio_bits");
        assert!(!rb.contains("return ratio;") && rb.contains("&ratio"), "{name} ratio_bits:\n{rb}");

        // Mixed widths on one global: 2-byte write and 1-byte read at +3 must use full form.
        let wm = fn_c(&c, "write_mixed_u16");
        assert!(wm.contains("&mixed") && (wm.contains("undefined2 *") || wm.contains("uint16_t *") || wm.contains("int16_t *")), "{name} write_mixed_u16:\n{wm}");
        let rm3 = fn_c(&c, "read_mixed_b3");
        assert!(rm3.contains("(char *)&mixed + 3"), "{name} read_mixed_b3:\n{rm3}");

        // Arrays `tbl` and `wide`: never plain array name as scalar value or lvalue.
        let rt = fn_c(&c, "read_tbl");
        assert!(rt.contains("&tbl") && rt.contains("(char *)&tbl + 12"), "{name} read_tbl:\n{rt}");
        assert!(!fn_c(&c, "sum_tbl").contains("&wide"), "{name} sum_tbl one-past-end named neighbour:\n{}", fn_c(&c, "sum_tbl"));
        let sw = fn_c(&c, "swap_wide");
        assert!(sw.contains("&wide") && sw.contains("(char *)&wide + 8"), "{name} swap_wide:\n{sw}");

        // Wider 8-byte read over 4-byte `small_a`: must show 8-byte width, never plain `small_a` or `_small_a`.
        let rws = fn_c(&c, "read_wide_small");
        assert!(!rws.contains("_small_a") && rws.contains("&small_a") && (rws.contains("8 *)") || rws.contains("64_t *)")), "{name} read_wide_small:\n{rws}");

        // Big struct offset 0x1200 stays + 0x1200 and is not re-resolved.
        let bf = fn_c(&c, "read_big_far");
        assert!(bf.contains("(char *)&big + 0x1200"), "{name} read_big_far:\n{bf}");

        // Duplicate `static int dup_counter` in two translation units gets two distinct names.
        let dup_externs: Vec<&str> = c.lines().filter(|l| l.starts_with("extern ") && l.contains("dup_counter_")).collect();
        assert_eq!(dup_externs.len(), 2, "{name} duplicate static globals:\n{c}");

        // Parameter colliding with global `param_1` is disambiguated so both are distinct in `add_param_global`.
        let apg = fn_c(&c, "add_param_global");
        assert!(apg.contains("param_1") && apg.contains("param_1_1") && !apg.contains("param_1 + param_1;"), "{name} add_param_global:\n{apg}");

        // Plain numbers equal to `&counter` stay numbers.
        for fn_name in ["num_plain", "num_or", "num_and"] {
            let b = fn_c(&c, fn_name);
            assert!(b.contains(num_glob) && !b.contains("&counter") && !b.contains("counter"), "{name} {fn_name}:\n{b}");
        }

        // Model.globals has one entry per object (no `+0x` or `_small_a` at 0x0) and every body global has an extern.
        let m = json(&f, &[]);
        for g in m["globals"].as_array().unwrap() {
            let gn = g["name"].as_str().unwrap();
            assert!(!gn.contains("+0x") && gn != "_small_a", "{name} bad Model.globals entry: {g}");
        }
        let ext_text: String = c.lines().filter(|l| l.starts_with("extern ")).collect::<Vec<_>>().join("\n");
        for func in m["functions"].as_array().unwrap() {
            for gv in func["globals"].as_array().into_iter().flatten() {
                let gn = gv["name"].as_str().unwrap();
                assert!(ext_text.contains(gn), "{name} global '{gn}' missing extern line:\n{ext_text}");
            }
        }
    }

    // Stripped binary: unnamed `data_...` globals get `extern`, `&data_...`, and no `+0x`.
    let stripped = fixture("globals-stripped.aarch64-linux-gnu");
    let sc = text(&stripped, &["-f", "c"]);
    check_clean_c("globals-stripped", &sc);
    assert!(sc.lines().any(|l| l.starts_with("extern ") && l.contains("data_")), "stripped:\n{sc}");
    assert!(fn_c(&sc, "keep").contains("&data_"), "stripped keep:\n{}", fn_c(&sc, "keep"));
    assert!(fn_c(&sc, "take").contains("&data_"), "stripped take:\n{}", fn_c(&sc, "take"));

    // DWARF binary: `&ctx.c`, `struct Ctx ctx`, `big.far`, `tbl`, `wide`, `mixed`, and wider `read_wide_small`.
    let dwarf = fixture("globals-dwarf.x86_64-linux-gnu");
    let dc = text(&dwarf, &["-f", "c"]);
    check_clean_c("globals-dwarf", &dc);
    assert!(dc.lines().any(|l| l.starts_with("extern struct Ctx ctx; // 0x")), "dwarf:\n{dc}");
    assert!(dc.lines().any(|l| l.starts_with("extern int counter; // 0x") || l.starts_with("extern int32_t counter; // 0x")), "dwarf:\n{dc}");
    assert!(fn_c(&dc, "take").contains("&ctx.c"), "dwarf take:\n{}", fn_c(&dc, "take"));
    assert!(fn_c(&dc, "read_big_far").contains("big.far"), "dwarf read_big_far:\n{}", fn_c(&dc, "read_big_far"));
    let dwm = fn_c(&dc, "write_mixed_u16");
    assert!(!dwm.contains("    mixed = v;") && dwm.contains("*(undefined2 *)&mixed = v;"), "dwarf write_mixed_u16:\n{dwm}");
    let drb = fn_c(&dc, "read_mixed_b3");
    assert!(drb.contains("&mixed") && drb.contains("+ 3"), "dwarf read_mixed_b3:\n{drb}");
    let drw = fn_c(&dc, "read_wide_small");
    assert!(!drw.contains("_small_a") && drw.contains("&small_a") && (drw.contains("uint64_t *") || drw.contains("undefined8 *")), "dwarf read_wide_small:\n{drw}");

    // Partial output (`--function`) prints only the globals used by that function, with a fitting declaration.
    let only = text(&fixture("globals.x86_64-linux-gnu"), &["--function", "read_mixed", "-f", "c"]);
    let only_externs: Vec<&str> = only.lines().filter(|l| l.starts_with("extern ")).collect();
    assert_eq!(only_externs.len(), 1, "only read_mixed externs:\n{only}");
    assert!(only_externs[0].contains(" mixed; // 0x"), "only read_mixed extern:\n{only}");

    // Determinism across worker counts: `-j 1` and `-j 7` produce byte-for-byte identical output.
    let a64 = fixture("globals.aarch64-linux-gnu");
    assert_eq!(text(&a64, &["-f", "c", "-j", "1"]), text(&a64, &["-f", "c", "-j", "7"]));
    assert_eq!(text(&a64, &["-f", "json", "-j", "1"]), text(&a64, &["-f", "json", "-j", "7"]));
}

/// gcc keeps addresses as plain numbers in a program for a fixed address, and adds offsets to them before
/// the index. See `tests/programs/globals_gcc.c`.
#[test]
fn addresses_of_globals_are_found_where_the_code_has_only_numbers() {
    let body = |c: &str, name: &str| -> String {
        let at = c.find(&format!("{name}(")).unwrap_or_else(|| panic!("no function {name} in:\n{c}"));
        c[at..at + c[at..].find("\n}\n").unwrap()].to_string()
    };
    let fixed = text(&fixture("globals-fixed.x86_64-linux-gnu"), &["-f", "c"]);
    let shared = text(&fixture("globals-gcc.x86_64-linux-gnu"), &["-f", "c"]);
    let debug = text(&fixture("globals-fixed-dwarf.x86_64-linux-gnu"), &["-f", "c"]);
    for c in [&fixed, &shared, &debug] {
        // The variable next to another one is not the end of that one.
        assert!(body(c, "neighbours").contains("scan(&first, &second)"), "{c}");
        assert!(body(c, "choose").contains("&after"), "{c}");
        // The width is the one of the access, not of the variable and not a guess.
        let wide = body(c, "wide_flag");
        assert!(wide.contains("*(int64_t *)&flag + 1") || wide.contains("*(undefined8 *)&flag + 1"), "{wide}");
        assert!(body(c, "number").contains(" * 3 + 0x1234"), "{c}");
    }
    for c in [&fixed, &shared] {
        // In a loop, the address of the next variable is the end of the array.
        let sum = body(c, "sum");
        assert!(sum.contains("(int32_t *)&list;") && sum.contains("!= (int32_t *)((char *)&list + 24)"), "{sum}");
        assert!(body(c, "name_char").contains("param_1 + ((char *)&item + 8)"), "{c}");
        assert!(c.contains("extern undefined1 item[32]; // 0x"), "{c}");
    }
    assert!(body(&shared, "previous").contains("param_1 * 4 + ((char *)&list - 4)"), "{shared}");
    assert!(debug.contains("extern struct Item item; // 0x") && body(&debug, "name_char").contains("item.name[i] = c;"), "{debug}");
}

#[test]
fn itanium_vtables_multiple_virtual_pure_and_diamond() {
    let cases = [
        ("vtables-rtti.aarch64-linux-gnu", true, -16i64, -8i64, -16i64, -16i64, -32i64),
        ("vtables-nortti.aarch64-linux-gnu", false, -16, -8, -16, -16, -32),
        ("vtables-rtti.x86_64-linux-gnu", true, -16, -8, -16, -16, -32),
        ("vtables-nortti.x86_64-linux-gnu", false, -16, -8, -16, -16, -32),
        ("vtables-rtti.arm-linux-gnueabihf", true, -8, -4, -8, -8, -20),
        ("vtables-nortti.arm-linux-gnueabihf", false, -8, -4, -8, -8, -20),
    ];
    for (file, rtti, m_off, v_off, subnv_off, d_right_off, d_top_off) in cases {
        let f = fixture(file);
        let m = json(&f, &[]);
        let vts = m["vtables"].as_array().unwrap_or_else(|| panic!("{file}: no vtables"));
        let find_vt = |cls: &str| {
            let hits: Vec<&Value> = vts.iter().filter(|v| v["class"] == cls).collect();
            assert_eq!(hits.len(), 1, "{file}: expected 1 vtable for {cls}, got {hits:?}");
            hits[0]
        };

        // A and I: single part, existing methods key stays the first part.
        let a = find_vt("A");
        assert_eq!(a["methods"].as_array().unwrap().len(), 4, "{file} A: {a}");
        assert_eq!(a["parts"].as_array().unwrap().len(), 1, "{file} A: {a}");
        assert_eq!(a["parts"][0]["offset_to_top"], 0);
        assert_eq!(a["parts"][0]["slots"].as_array().unwrap().len(), 4);

        let i = find_vt("I");
        assert_eq!(i["methods"].as_array().unwrap().len(), 3, "{file} I: {i}");
        assert_eq!(i["parts"].as_array().unwrap().len(), 1, "{file} I: {i}");

        // M : A, I -> 2 parts; methods stays first part (5); second part at m_off has 3 slots.
        let mv = find_vt("M");
        assert_eq!(mv["methods"].as_array().unwrap().len(), 5, "{file} M: {mv}");
        let mp = mv["parts"].as_array().unwrap();
        assert_eq!(mp.len(), 2, "{file} M: {mv}");
        assert_eq!(mp[0]["offset_to_top"], 0);
        assert_eq!(mp[0]["slots"].as_array().unwrap().len(), 5);
        assert_eq!(mp[1]["offset_to_top"], m_off);
        assert_eq!(mp[1]["slots"].as_array().unwrap().len(), 3);
        assert_eq!(mp[1]["slots"][0]["slot"], 0);
        assert!(mp[1]["slots"][0]["function"].as_str().unwrap().contains("1M1qEi"), "{file} M[1]: {}", mp[1]);
        assert_eq!(mp[1].get("base").and_then(Value::as_str), if rtti { Some("I") } else { None }, "{file} M[1]: {}", mp[1]);

        // V : virtual A -> 2 parts; part 0 has 3 slots, part 1 at v_off has 4 slots and base A.
        let vv = find_vt("V");
        assert_eq!(vv["methods"].as_array().unwrap().len(), 3, "{file} V: {vv}");
        let vp = vv["parts"].as_array().unwrap();
        assert_eq!(vp.len(), 2, "{file} V: {vv}");
        assert_eq!(vp[0]["offset_to_top"], 0);
        assert_eq!(vp[0]["slots"].as_array().unwrap().len(), 3);
        assert_eq!(vp[1]["offset_to_top"], v_off);
        assert_eq!(vp[1]["base"], "A");
        assert_eq!(vp[1]["slots"].as_array().unwrap().len(), 4);
        assert_eq!(vp[1]["slots"][1]["slot"], 1);
        assert_eq!(vp[1]["slots"][1]["function"], "_ZN1A1bEv");

        // Pure: __cxa_pure_virtual import at slot 0, Pure::g at slot 1.
        let pv = find_vt("Pure");
        let ps = pv["parts"][0]["slots"].as_array().unwrap();
        assert_eq!(ps.len(), 4, "{file} Pure: {pv}");
        assert_eq!(ps[0]["slot"], 0);
        assert_eq!(ps[0]["function"], "__cxa_pure_virtual");
        assert_eq!(ps[1]["slot"], 1);
        assert_eq!(ps[1]["function"], "_ZN4Pure1gEv");

        // SubNV : virtual BaseNV -> primary part has 0 slots (proven with RTTI), virtual base part has BaseNV::h at slot 0.
        let sv = find_vt("SubNV");
        let sp = sv["parts"].as_array().unwrap();
        let subnv_base = if rtti {
            assert_eq!(sp.len(), 2, "{file} SubNV: {sv}");
            assert_eq!(sp[0]["offset_to_top"], 0);
            assert!(sp[0].get("slots").and_then(Value::as_array).is_none_or(Vec::is_empty), "{file} SubNV[0]: {}", sp[0]);
            &sp[1]
        } else {
            assert_eq!(sp.len(), 1, "{file} SubNV: {sv}");
            &sp[0]
        };
        assert_eq!(subnv_base["offset_to_top"], subnv_off);
        assert_eq!(subnv_base["base"], "BaseNV");
        assert_eq!(subnv_base["slots"][0]["slot"], 0);
        assert_eq!(subnv_base["slots"][0]["function"], "_ZN6BaseNV1hEv");

        // Diamond : Left, Right -> 3 parts; _ZTC does not create duplicate tables.
        let dv = find_vt("Diamond");
        let dp = dv["parts"].as_array().unwrap();
        assert_eq!(dp.len(), 3, "{file} Diamond: {dv}");
        assert_eq!(dp[0]["offset_to_top"], 0);
        assert_eq!(dp[0]["slots"].as_array().unwrap().len(), 5);
        assert_eq!(dp[1]["offset_to_top"], d_right_off);
        assert_eq!(dp[1]["base"], "Right");
        assert_eq!(dp[1]["slots"].as_array().unwrap().len(), 3);
        assert_eq!(dp[2]["offset_to_top"], d_top_off);
        assert_eq!(dp[2]["slots"].as_array().unwrap().len(), 3);
        assert_eq!(dp[2].get("base").and_then(Value::as_str), if rtti { Some("Top") } else { None }, "{file} Diamond[2]: {}", dp[2]);

        // Near: with an offset of 0 in front, slot 0 still is the first function.
        let np = find_vt("Near")["parts"].as_array().unwrap();
        let names: Vec<&str> = np[0]["slots"].as_array().unwrap().iter().map(|s| s["function"].as_str().unwrap()).collect();
        assert_eq!((np.len(), np[0]["slots"][0]["slot"].as_u64()), (1, Some(0)), "{file} Near: {np:?}");
        assert_eq!(names, ["_ZN4Near1qEi", "_ZN4NearD1Ev", "_ZN4NearD0Ev", "_ZN4Near1zEv"], "{file}");

        // C output includes the virtual table summary with class, offset, slot, function.
        let c = text(&f, &["-f", "c"]);
        assert!(c.contains("// Virtual tables"), "{file}: missing C vtable table");
        assert!(c.contains("__cxa_pure_virtual"), "{file}: missing pure virtual in C table");
        assert!(c.contains("V (A)"), "{file}: missing V (A) in C table");
        assert!(c.contains("Diamond (Right)"), "{file}: missing Diamond (Right) in C table");
        // One function comes with the tables it is in, and no others.
        let one = text(&f, &["-f", "c", "--function", "_ZN4Near1zEv"]);
        assert!(one.contains("// Near ") && !one.contains("Diamond"), "{file}:\n{one}");
    }
}

#[test]
fn wrappers_and_floating_point_signatures() {
    let fn_block = |c: &str, name: &str| -> String {
        let marker = format!(" {name}(");
        let at = c.find(&marker).unwrap_or_else(|| panic!("missing {name} in:\n{c}"));
        let head = c[..at].rfind("\n// 0x").map_or(0, |i| i + 1);
        let tail = c[at..].find("\n}\n").map_or(c.len(), |i| at + i + 3);
        c[head..tail].to_string()
    };

    for target in ["aarch64-linux-gnu", "x86_64-linux-gnu", "riscv64-linux-gnu", "arm-linux-gnueabihf"] {
        let file = format!("wrappers.{target}");
        let f = fixture(&file);
        let c = text(&f, &["-q", "-f", "c"]);
        let j = json(&f, &["-q"]);
        let fns = j["functions"].as_array().unwrap();
        let find_fn = |name: &str| -> &Value { fns.iter().find(|x| x["name"] == name).unwrap_or_else(|| panic!("{file}: missing {name}")) };

        // Stage 1: indirect call target is never passed as an argument (critical on riscv64).
        let oz = fn_block(&c, "one_zero");
        assert!(oz.contains(")();"), "{file} one_zero:\n{oz}");
        assert!(fn_block(&c, "int_call").contains(")();"), "{file} int_call:\n{}", fn_block(&c, "int_call"));
        assert!(fn_block(&c, "fp_call").contains(")();"), "{file} fp_call:\n{}", fn_block(&c, "fp_call"));

        // Stage 2: floating-point constants print as numbers; integer hex and non-finite stay hex.
        assert!(fn_block(&c, "flt_double").contains("ext_d(1.0);"), "{file} flt_double:\n{}", fn_block(&c, "flt_double"));
        assert!(fn_block(&c, "flt_float").contains("ext_f(1.0);"), "{file} flt_float:\n{}", fn_block(&c, "flt_float"));
        assert!(fn_block(&c, "flt_two").contains("ext_ff(1.5, -2.0);"), "{file} flt_two:\n{}", fn_block(&c, "flt_two"));
        assert!(fn_block(&c, "flt_zero").contains("ext_d(0.0);"), "{file} flt_zero:\n{}", fn_block(&c, "flt_zero"));
        let nh = fn_block(&c, "neg_int_hex");
        assert!(nh.contains("0x3ff0000000000000") || nh.contains("0x3ff00000"), "{file} neg_int_hex:\n{nh}");
        assert!(fn_block(&c, "neg_nonfinite").contains("0x7ff0000000000000"), "{file} neg_nonfinite:\n{}", fn_block(&c, "neg_nonfinite"));

        // Stage 3 & 4: double results on aarch64 and double params/backfill on ARM hard-float.
        assert!(fn_block(&c, "loc_scale").contains("double loc_scale(double param_1, double param_2)"), "{file}:\n{}", fn_block(&c, "loc_scale"));
        assert!(fn_block(&c, "fwd_scale").contains("double fwd_scale(double param_1, double param_2)"), "{file}:\n{}", fn_block(&c, "fwd_scale"));
        assert!(fn_block(&c, "loc_mix").contains("loc_mix(double param_1, int32_t param_2)"), "{file}:\n{}", fn_block(&c, "loc_mix"));
        assert!(fn_block(&c, "fwd_mix").contains("fwd_mix(double param_1, int32_t param_2)"), "{file}:\n{}", fn_block(&c, "fwd_mix"));
        let fmc = fn_block(&c, "fwd_mix_const");
        assert!(fmc.contains("fwd_mix_const(int32_t param_1)") && fmc.contains("loc_mix(1.0, param_1);"), "{file} fwd_mix_const:\n{fmc}");
        assert!(fn_block(&c, "call_backfill").contains("loc_backfill(1.5, "), "{file}:\n{}", fn_block(&c, "call_backfill"));

        // Stage 5: cross-caller import consensus (and negative leftover register control).
        assert!(fn_block(&c, "fwd_ret").contains("double fwd_ret(") && fn_block(&c, "fwd_ret").contains("ext_rd(param_1);"), "{file} fwd_ret:\n{}", fn_block(&c, "fwd_ret"));
        let word = if target == "arm-linux-gnueabihf" { "undefined4" } else { "undefined8" };
        let has = |name: &str, parts: &[&str]| {
            let b = fn_block(&c, name);
            assert!(parts.iter().all(|p| b.contains(p)), "{file} {name}:\n{b}");
        };
        // Another caller passes an int32_t as it is. RISC-V widens every one of them.
        let second = if target == "riscv64-linux-gnu" { "undefined8" } else { "undefined4" };
        has("fwd_ext", &[&format!("fwd_ext(double param_1, {second} param_2)"), "ext_di(param_1, param_2);"]);
        // The only caller that shows something passes 2.0, which may be a float or a double.
        has("fwd_fk", &["Parameters may be missing", "fwd_fk(void)", "ext_fk();"]);
        // One argument here and three there: both calls stay as they are.
        has("any_one", &[if target == "riscv64-linux-gnu" { "ext_any((int64_t)(param_1 * 3));" } else { "ext_any(param_1 * 3);" }]);
        has("any_three", &["param_1 * 3", ", 4, 5);"]);
        // One caller cut the result to 32 bits. That says nothing about 64-bit processors, but two callers do.
        has("fwd_long", &[if word == "undefined4" { "undefined4 fwd_long(" } else { "void fwd_long(" }, "ext_long(param_1);"]);
        has("fwd_int", &["undefined4 fwd_int(", "ext_int(param_1);"]);
        // Parameters that are not used are still passed in floating-point registers.
        has("loc_unused", &["loc_unused(double param_1, double param_2, int32_t param_3)"]);
        has("call_unused", &["call_unused(double param_1, int32_t param_2)", "loc_unused(param_1, param_1, param_2);"]);
        has("loc_gap", &["loc_gap(float param_1, double param_2, double param_3, "]);
        has("call_gap", &["loc_gap(1.5, param_2, param_1 + param_1, param_3);"]);
        let nl = fn_block(&c, "neg_left");
        assert!(nl.contains("ext_z();"), "{file} neg_left:\n{nl}");

        // Stage 6 negative control: plain C object-table call must not invent param_1.
        let ns = fn_block(&c, "neg_self_without");
        assert!(ns.contains(")();"), "{file} neg_self_without:\n{ns}");

        // Stage 7: unknown parameter note in C and JSON, absent for known/non-wrapper functions.
        let ptr_note = "// Parameters may be missing, here and in the call through a pointer: nothing in this file shows what it takes.";
        let imp_note = "// Parameters may be missing, here and in the call of ext_only: nothing in this file shows what it takes.";
        for name in ["int_tail", "int_call", "fp_call", "one_zero"] {
            assert!(fn_block(&c, name).contains(ptr_note), "{file} {name}:\n{}", fn_block(&c, name));
            assert_eq!(find_fn(name).get("parameters_may_be_missing").and_then(Value::as_bool), Some(true), "{file} {name}");
        }
        assert!(fn_block(&c, "ext_only_wrap").contains(imp_note), "{file} ext_only_wrap:\n{}", fn_block(&c, "ext_only_wrap"));
        assert_eq!(find_fn("ext_only_wrap").get("parameters_may_be_missing").and_then(Value::as_bool), Some(true));
        for name in ["flt_double", "known_libc", "neg_left", "fwd_mix_const"] {
            assert!(!fn_block(&c, name).contains("Parameters may be missing"), "{file} {name}:\n{}", fn_block(&c, name));
            assert!(find_fn(name).get("parameters_may_be_missing").is_none(), "{file} {name} JSON should omit field");
        }
    }

    // HTML and SysML include the short note where parameters_may_be_missing is set.
    let f = fixture("wrappers.x86_64-linux-gnu");
    let html = text(&f, &["-q", "-f", "html"]);
    assert!(html.contains("Parameters may be missing"), "html missing note");
    let sysml = text(&f, &["-q", "-f", "sysml"]);
    assert!(sysml.contains("Parameters may be missing"), "sysml missing note");
}

#[test]
fn ioctl_decoding_and_devices() {
    // 1. x86_64 Linux: issue example, all directions/sizes/types, negatives, JSON ioctls & devices.
    let linux = fixture("ioctl.x86_64-linux-gnu");
    let c = text(&linux, &["-f", "c"]);
    assert!(c.contains("ioctl(param_1, 0xc0105603 /* _IOWR('V', 3, 16 bytes) */, param_2)"), "linux start:\n{c}");
    assert!(c.contains("0x80005601 /* _IOR('V', 1, 0 bytes) */"), "size 0:\n{c}");
    assert!(c.contains("0x80015602 /* _IOR('V', 2, 1 byte) */"), "size 1:\n{c}");
    assert!(c.contains("0x40105604 /* _IOW('V', 4, 16 bytes) */"), "write 16:\n{c}");
    assert!(c.contains("0xffff5605 /* _IOWR('V', 5, 16383 bytes) */"), "size 16383:\n{c}");
    assert!(c.contains("0x80012706 /* _IOR('\\'', 6, 1 byte) */"), "quote type:\n{c}");
    assert!(c.contains("0x40015c07 /* _IOW('\\\\', 7, 1 byte) */"), "backslash type:\n{c}");
    assert!(c.contains("0xc010b708 /* _IOWR(0xb7, 8, 16 bytes) */"), "hex type:\n{c}");
    // Negatives on Linux: _IO('V', 3) (0x5603), TCGETS (0x5401), TIOCGWINSZ (0x5413), variable, fcntl.
    assert!(c.contains("0x5603,") && !c.contains("0x5603 /*"), "_IO without dir stays bare:\n{c}");
    assert!(c.contains("0x5401,") && !c.contains("0x5401 /*"), "TCGETS stays bare:\n{c}");
    assert!(c.contains("0x5413,") && !c.contains("0x5413 /*"), "TIOCGWINSZ stays bare:\n{c}");
    assert!(!c.contains("fcntl(param_1, -0x3fefa9fd /*") && !c.contains("fcntl(param_1, 0xc0105603 /*"), "fcntl must not be commented:\n{c}");

    let m = json(&linux, &[]);
    let ioctls = m["ioctls"].as_array().unwrap_or_else(|| panic!("missing ioctls:\n{m}"));
    let r = ioctls.iter().find(|x| x["request"] == "0xc0105603").unwrap_or_else(|| panic!("missing 0xc0105603: {ioctls:?}"));
    assert_eq!((r["direction"].as_str(), r["type"].as_str(), r["number"].as_u64(), r["size"].as_u64()), (Some("read_write"), Some("V"), Some(3), Some(16)));
    let fns = names_of(&r["functions"]);
    assert!(fns.contains(&"start") && fns.contains(&"start_again"), "shared request functions: {fns:?}");
    assert!(!fns.contains(&"not_ioctl"), "fcntl leaked into ioctls: {fns:?}");
    assert!(ioctls.iter().all(|x| !matches!(x["request"].as_str(), Some("0x5603" | "0x5401" | "0x5413"))), "bare requests in JSON: {ioctls:?}");
    let devs = m["devices"].as_array().unwrap_or_else(|| panic!("missing devices:\n{m}"));
    let v0 = devs.iter().find(|d| d["path"] == "/dev/video0").unwrap_or_else(|| panic!("missing /dev/video0: {devs:?}"));
    assert_eq!(names_of(&v0["functions"]), ["open_dev_a", "open_dev_b"]);
    assert!(devs.iter().any(|d| d["path"] == "/dev/dri/card0" && names_of(&d["functions"]) == ["open_dev_a"]), "openat device: {devs:?}");
    assert!(devs.iter().all(|d| d["path"] != "/etc/hostname"), "non-device leaked: {devs:?}");

    // Without function bodies the lists are the same.
    let short = json(&linux, &["--detail", "interface"]);
    assert_eq!((&short["ioctls"], &short["devices"]), (&m["ioctls"], &m["devices"]));

    // 2. aarch64 Android: exact issue example + /dev/video0.
    let android = fixture("ioctl.aarch64-linux-android");
    let ac = text(&android, &["-f", "c"]);
    assert!(ac.contains("ioctl(param_1, 0xc0105603 /* _IOWR('V', 3, 16 bytes) */, param_2)"), "android:\n{ac}");
    let am = json(&android, &[]);
    assert_eq!(am["os"], "android");
    assert_eq!(am["ioctls"][0]["request"], "0xc0105603");
    assert_eq!(am["devices"][0]["path"], "/dev/video0");

    // 3. PowerPC64LE Linux and x86_64 macOS: 13-bit size, 3-bit dir (0x80000000 = write, 0x40000000 = read, 0x20000000 = none).
    for (name, expect_os) in [("ioctl.powerpc64le-linux-gnu", "linux"), ("ioctl.x86_64-macos", "darwin")] {
        let f = fixture(name);
        let c = text(&f, &["-f", "c"]);
        assert!(c.contains("0x20005603 /* _IO('V', 3) */"), "{name} _IO:\n{c}");
        assert!(c.contains("0x40005601 /* _IOR('V', 1, 0 bytes) */"), "{name} _IOR 0:\n{c}");
        assert!(c.contains("0x40015602 /* _IOR('V', 2, 1 byte) */"), "{name} _IOR 1:\n{c}");
        assert!(c.contains("0x80105604 /* _IOW('V', 4, 16 bytes) */"), "{name} _IOW 16:\n{c}");
        assert!(c.contains("0xdfff5605 /* _IOWR('V', 5, 8191 bytes) */"), "{name} _IOWR 8191:\n{c}");
        assert!(c.contains("0xc0105603 /* _IOWR('V', 3, 16 bytes) */"), "{name} _IOWR 16:\n{c}");
        let m = json(&f, &[]);
        assert_eq!(m["os"], expect_os, "{name}");
        let ioctls = m["ioctls"].as_array().unwrap();
        let io = ioctls.iter().find(|x| x["request"] == "0x20005603").unwrap();
        assert_eq!((io["direction"].as_str(), io["size"].as_u64()), (Some("none"), Some(0)), "{name}");
        let wr = ioctls.iter().find(|x| x["request"] == "0x80105604").unwrap();
        assert_eq!((wr["direction"].as_str(), wr["size"].as_u64()), (Some("write"), Some(16)), "{name}");
        let rd = ioctls.iter().find(|x| x["request"] == "0x40015602").unwrap();
        assert_eq!((rd["direction"].as_str(), rd["size"].as_u64()), (Some("read"), Some(1)), "{name}");
    }

    // 4. Local function named `ioctl` inside the program must not be decoded.
    let local = fixture("ioctl-local.x86_64-linux-gnu");
    let lc = text(&local, &["-f", "c"]);
    assert!(!lc.contains("/* _IO"), "local ioctl must not be commented:\n{lc}");
    let lm = json(&local, &[]);
    assert!(lm.get("ioctls").is_none(), "local ioctl must not appear in JSON: {lm}");

    // 5. Other formats stay clean and SysML has no C comment inside expressions.
    let sysml = text(&linux, &["-f", "sysml"]);
    assert!(!sysml.contains("_IOWR('V'"), "SysML must not inject C comment into expressions");
    let html = text(&linux, &["-f", "html"]);
    assert!(html.contains("_IOWR(&#39;V&#39;, 3, 16 bytes)"), "HTML should escape comment safely");
    assert_eq!(text(&linux, &["-f", "c", "-j", "1"]), text(&linux, &["-f", "c", "-j", "7"]));
}

#[test]
fn ioctl_forms_and_layouts() {
    use binspec::{emit::c, ioctl::{self, Layout}, ir::*};

    let call = |target: Target, req: Expr| Stmt::Call(Call { target, arguments: vec![Expr::Var("fd".into()), req, Expr::Var("arg".into())] });
    let mut m = binspec::analyze::empty_model();
    (m.format, m.os, m.architecture) = ("ELF".into(), "linux".into(), "x86_64".into());

    // Sign-extended 64-bit, negative 32-bit, wide cast, conditional, and __ioctl / __ioctl_time64 aliases.
    let mut f = Function {
        name: "f".into(), demangled: None, source: None, recognized: None, address: 0x1000, size: 16, instructions: 4,
        cyclomatic_complexity: 1, found_by: "symbol", entry_point: false, exported: false, never_returns: false,
        recovery: "complete", warnings: Vec::new(), parameters_may_be_missing: false, returns: "int32_t".into(), parameters: Vec::new(), signature_from: "guessed",
        declared: None, locals: Vec::new(), globals: Vec::new(), calls: Vec::new(), uses: Vec::new(),
        calls_through_pointers: false, strings: Vec::new(),
        body: vec![
            call(Target::Import("ioctl".into()), Expr::Int(0xffff_ffff_c010_5603u64.to_string())),
            call(Target::Import("__ioctl".into()), Expr::Unary { op: "-", value: Box::new(Expr::Int(0x3fef_a9fdu64.to_string())) }),
            call(Target::Import("__ioctl_time64".into()), Expr::Choose {
                condition: Box::new(Expr::Var("c".into())),
                then: Box::new(Expr::Int(0xc010_5603u64.to_string())),
                otherwise: Box::new(Expr::Int(0x4004_5604u64.to_string())),
            }),
            call(Target::Import("ioctl".into()), Expr::Cast { to: "uint8_t".into(), value: Box::new(Expr::Int(0xc010_5603u64.to_string())) }),
            call(Target::Import("ioctl".into()), Expr::Int(0x1_c010_5603u64.to_string())),
            call(Target::Function("ioctl".into()), Expr::Int(0xc010_5603u64.to_string())),
            call(Target::Import("DeviceIoControl".into()), Expr::Int(0xc010_5603u64.to_string())),
        ],
    };
    let rendered = c::function_body_for(&m, &f);
    assert!(rendered.contains("ioctl(fd, 0xffffffffc0105603 /* _IOWR('V', 3, 16 bytes) */, arg)"), "{rendered}");
    assert!(rendered.contains("__ioctl(fd, -0x3fefa9fd /* _IOWR('V', 3, 16 bytes) */, arg)"), "{rendered}");
    assert!(rendered.contains("__ioctl_time64(fd, c ? 0xc0105603 /* _IOWR('V', 3, 16 bytes) */ : 0x40045604 /* _IOW('V', 4, 4 bytes) */, arg)"), "{rendered}");
    assert!(rendered.contains("(uint8_t)0xc0105603, arg)"), "{rendered}");
    assert!(rendered.contains("0x1c0105603, arg)"), "{rendered}");
    assert!(rendered.contains("DeviceIoControl(fd, 0xc0105603, arg)"), "{rendered}");
    m.functions.push(f.clone());
    let (ioctls, _) = ioctl::collect(&m, &[(f.address, ioctl::seen(&f.body))].into());
    assert_eq!(ioctls.len(), 2, "{ioctls:?}");
    assert_eq!(ioctls[0].request, 0x40045604);
    assert_eq!(ioctls[1].request, 0xc0105603);

    // FreeBSD/NetBSD/OpenBSD shared libraries with EI_OSABI=0 still get BSD layout via libc soname.
    (m.os, m.architecture, m.libraries) = ("linux".into(), "x86_64".into(), vec!["libc.so.7".into()]);
    assert_eq!(Layout::for_model(&m), Some(Layout::Bsd));
    m.libraries = vec!["libc.so.6.1".into()];
    assert_eq!(Layout::for_model(&m), Some(Layout::Linux));
    m.libraries.clear();

    // Unknown/unspecified OS and unsupported arches return None (never guess direction).
    for (os, arch) in [("unspecified", "x86_64"), ("windows", "x86_64"), ("linux", "sparc64"), ("linux", "hppa"), ("linux", "alpha")] {
        (m.os, m.architecture) = (os.into(), arch.into());
        assert_eq!(Layout::for_model(&m), None, "{os}/{arch}");
        assert!(!c::function_body_for(&m, &f).contains("/* _IO"), "{os}/{arch}");
    }
    // Every possible 8-bit type byte produces a comment that cannot close `*/`.
    for ty in 0u8..=255 {
        for l in [Layout::Linux, Layout::Bsd] {
            let req = 0xc010_0003 | ((ty as u32) << 8);
            let txt = ioctl::decode(req, l).unwrap().comment();
            assert!(!txt.contains("*/"), "ty={ty:#x}: {txt}");
        }
    }
    // BSD/MIPS/PPC rejects 14-bit sizes that spill into bit 29 (dir = 7) and non-zero size with IOC_VOID (dir = 1).
    assert_eq!(ioctl::decode(0xffff_5605, Layout::Bsd), None);
    assert_eq!(ioctl::decode(0x2004_745f, Layout::Bsd), None);
    assert_eq!(ioctl::decode(0x5401, Layout::Bsd), None);
    f.body.clear();
}

#[test]
fn embedded_archives_and_large_compressed_blocks() {
    fn crc32(d: &[u8]) -> u32 {
        d.iter().fold(!0u32, |c, &b| (0..8).fold(c ^ u32::from(b), |c, _| if c & 1 != 0 { (c >> 1) ^ 0xedb8_8320 } else { c >> 1 })) ^ !0
    }
    fn pseudo_random(n: usize) -> Vec<u8> {
        let mut s = 0x9e37_79b9_7f4a_7c15u64;
        (0..n).map(|_| { s ^= s << 13; s ^= s >> 7; s ^= s << 17; (s >> 56) as u8 }).collect()
    }
    fn make_zip(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let (mut body, mut cd) = (Vec::new(), Vec::new());
        for &(name, raw, deflate) in entries {
            let off = body.len() as u32;
            let packed = if deflate { miniz_oxide::deflate::compress_to_vec(raw, 6) } else { raw.to_vec() };
            let method = if deflate { 8u16 } else { 0u16 };
            let crc = crc32(raw);
            body.extend_from_slice(b"PK\x03\x04");
            body.extend_from_slice(&20u16.to_le_bytes());
            body.extend_from_slice(&0u16.to_le_bytes());
            body.extend_from_slice(&method.to_le_bytes());
            body.extend_from_slice(&0u32.to_le_bytes());
            body.extend_from_slice(&crc.to_le_bytes());
            body.extend_from_slice(&(packed.len() as u32).to_le_bytes());
            body.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            body.extend_from_slice(&(name.len() as u16).to_le_bytes());
            body.extend_from_slice(&0u16.to_le_bytes());
            body.extend_from_slice(name.as_bytes());
            body.extend_from_slice(&packed);

            cd.extend_from_slice(b"PK\x01\x02");
            cd.extend_from_slice(&[20, 3, 20, 0, 0, 0]);
            cd.extend_from_slice(&method.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&(packed.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&[0; 12]);
            cd.extend_from_slice(&off.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
        }
        let cd_off = body.len() as u32;
        let cd_len = cd.len() as u32;
        body.extend_from_slice(&cd);
        body.extend_from_slice(b"PK\x05\x06");
        body.extend_from_slice(&[0; 4]);
        body.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        body.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        body.extend_from_slice(&cd_len.to_le_bytes());
        body.extend_from_slice(&cd_off.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body
    }

    let base = std::fs::read(fixture("texts.x86_64-linux-gnu")).unwrap();
    let blob = pseudo_random(40_960);
    let inner = std::fs::read(fixture("texts.aarch64-linux-gnu")).unwrap();
    let zip = make_zip(&[("app/config.json", b"{\"ok\":true}\n", false), ("app/inner.so", &inner, true), ("app/blob.bin", &blob, true)]);
    let mut sfx = base.clone();
    sfx.extend_from_slice(&zip);
    let sfx_path = temporary("sfx-zip.elf", &sfx);

    let m = json(&sfx_path, &["--detail", "structure"]);
    assert_eq!(m["surfaces"]["ui_observability"], "opaque_runtime", "{m:#}");
    assert!(m["surfaces"]["ui_observability_reasons"].as_array().unwrap().iter().any(|r| r.as_str().unwrap().contains("packed_high_entropy")), "{m:#}");
    assert!(m["diagnostics"].as_array().unwrap().iter().any(|d| { let s = d.as_str().unwrap(); s.contains("holds a zip archive") && s.contains("behind the last section") && s.contains("with 3 files") }), "{m:#}");
    assert_eq!(names(&m["members"]), ["app/config.json", "app/inner.so", "app/blob.bin"]);

    let one = json(&sfx_path, &["--member", "inner.so", "--detail", "structure"]);
    assert_eq!(one["architecture"], "aarch64", "{one:#}");

    let out_dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("sfx-zip-unpacked");
    let _ = std::fs::remove_dir_all(&out_dir);
    let o = run(&sfx_path, &["--unpack", out_dir.to_str().unwrap()]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(std::fs::read(out_dir.join("app/config.json")).unwrap(), b"{\"ok\":true}\n");
    assert_eq!(std::fs::read(out_dir.join("app/inner.so")).unwrap(), inner);
    assert_eq!(std::fs::read(out_dir.join("app/blob.bin")).unwrap(), blob);

    // Same model across --detail interface, --function, --skip-runtime, and worker counts -j 1 vs -j 4.
    let iface = json(&sfx_path, &["--detail", "interface"]);
    assert_eq!(iface["members"], m["members"]);
    assert_eq!(iface["surfaces"]["ui_observability"], "opaque_runtime");
    let one_fn = json(&sfx_path, &["--function", "s1", "--skip-runtime"]);
    assert_eq!(one_fn["members"], m["members"]);
    assert_eq!(one_fn["surfaces"]["ui_observability"], "opaque_runtime");
    assert_eq!(text(&sfx_path, &["--detail", "structure", "-f", "json", "-j", "1"]), text(&sfx_path, &["--detail", "structure", "-f", "json", "-j", "4"]));

    // Tar helper (ustar) and gzip helper for tar.gz and raw tar.
    let tar_entry = |name: &str, kind: u8, body: &[u8]| -> Vec<u8> {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[100..108].copy_from_slice(b"0000644\0");
        h[124..136].copy_from_slice(format!("{:011o}\0", body.len()).as_bytes());
        h[136..148].copy_from_slice(b"00000000000\0");
        h[148..156].fill(b' ');
        h[156] = kind;
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        let sum: u64 = h.iter().map(|&b| u64::from(b)).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        let mut out = h.to_vec();
        out.extend_from_slice(body);
        out.resize(out.len() + (512 - body.len() % 512) % 512, 0);
        out
    };
    let gzip_wrap = |raw: &[u8]| -> Vec<u8> {
        let mut out = vec![0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 3];
        out.extend(miniz_oxide::deflate::compress_to_vec(raw, 6));
        out.extend_from_slice(&crc32(raw).to_le_bytes());
        out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        out
    };

    // Embedded tar.gz in PE overlay, including symlink/hardlink entries that must be skipped.
    let mut tar = Vec::new();
    tar.extend(tar_entry("pkg/link", b'2', b""));
    tar.extend(tar_entry("pkg/hard", b'1', b""));
    tar.extend(tar_entry("pkg/meta.txt", b'0', b"version=2\n"));
    tar.extend(tar_entry("pkg/inner.so", b'0', &inner));
    tar.extend(tar_entry("pkg/blob.bin", b'0', &pseudo_random(90_000)));
    tar.resize(tar.len() + 1024, 0);
    let targz = gzip_wrap(&tar);
    let mut pe_sfx = std::fs::read(fixture("sample.x86_64-windows-gnu")).unwrap();
    pe_sfx.extend_from_slice(&targz);
    let pe_sfx_path = temporary("sfx-targz.exe", &pe_sfx);
    let pm = json(&pe_sfx_path, &["--detail", "structure"]);
    assert_eq!(pm["surfaces"]["ui_observability"], "opaque_runtime", "{pm:#}");
    assert_eq!(names(&pm["members"]), ["pkg/meta.txt", "pkg/inner.so", "pkg/blob.bin"]);
    let pe_unpacked = Path::new(env!("CARGO_TARGET_TMPDIR")).join("sfx-targz-unpacked");
    let _ = std::fs::remove_dir_all(&pe_unpacked);
    assert!(run(&pe_sfx_path, &["--unpack", pe_unpacked.to_str().unwrap()]).status.success());
    assert_eq!(std::fs::read(pe_unpacked.join("pkg/meta.txt")).unwrap(), b"version=2\n");
    assert!(!pe_unpacked.join("pkg/link").exists() && !pe_unpacked.join("pkg/hard").exists());
    assert_eq!(json(&pe_sfx_path, &["--member", "inner.so", "--detail", "structure"])["architecture"], "aarch64");

    // Uncompressed tar embedded behind an ELF: listed, --member and --unpack work.
    let mut small_tar = tar_entry("raw/hello.txt", b'0', b"plain tar body");
    small_tar.resize(small_tar.len() + 1024, 0);
    let mut raw_sfx = base.clone();
    raw_sfx.extend_from_slice(&small_tar);
    let raw_path = temporary("sfx-raw-tar.elf", &raw_sfx);
    let rm = json(&raw_path, &["--detail", "structure"]);
    assert_eq!(names(&rm["members"]), ["raw/hello.txt"]);
    let raw_dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("sfx-raw-tar-unpacked");
    let _ = std::fs::remove_dir_all(&raw_dir);
    assert!(run(&raw_path, &["--unpack", raw_dir.to_str().unwrap()]).status.success());
    assert_eq!(std::fs::read(raw_dir.join("raw/hello.txt")).unwrap(), b"plain tar body");

    // Real xz-compressed tar (made with `xz`) embedded with trailing bytes behind it.
    let tiny_tar_xz: &[u8] = &[
        0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x04, 0xe6, 0xd6, 0xb4, 0x46, 0x02, 0x00, 0x21, 0x01,
        0x16, 0x00, 0x00, 0x00, 0x74, 0x2f, 0xe5, 0xa3, 0xe0, 0x27, 0xff, 0x00, 0x6d, 0x5d, 0x00, 0x3c,
        0x1e, 0x81, 0xe5, 0x09, 0xcd, 0x21, 0x63, 0x10, 0x11, 0x01, 0x10, 0x2e, 0x96, 0x93, 0x6d, 0xde,
        0xd6, 0xd4, 0xbd, 0xd4, 0xd9, 0xcd, 0x04, 0x77, 0x17, 0x41, 0x73, 0x0d, 0xe6, 0x16, 0x04, 0x40,
        0x32, 0xf9, 0x4f, 0x27, 0xbb, 0x39, 0x5d, 0x51, 0xe8, 0x5b, 0xd2, 0xcd, 0x03, 0x79, 0xce, 0x83,
        0xef, 0xa1, 0x7d, 0xfc, 0x6c, 0x0e, 0xdb, 0x06, 0x70, 0x4d, 0x41, 0x22, 0xf1, 0x91, 0x73, 0x18,
        0x67, 0xd6, 0x0e, 0x35, 0xfe, 0x12, 0x00, 0x3e, 0xcb, 0x4d, 0x69, 0x97, 0xdb, 0x0a, 0xda, 0x52,
        0x94, 0xf7, 0x8c, 0x1c, 0xda, 0x26, 0x99, 0x23, 0x0e, 0x22, 0x8e, 0x8f, 0x88, 0x4b, 0x81, 0x02,
        0x51, 0xf3, 0xf2, 0xb2, 0xe8, 0x1b, 0xda, 0xda, 0xff, 0x9a, 0xfb, 0xc0, 0x00, 0x00, 0x00, 0x00,
        0x55, 0x1f, 0xa2, 0x15, 0xc4, 0x69, 0xa6, 0xe6, 0x00, 0x01, 0x89, 0x01, 0x80, 0x50, 0x00, 0x00,
        0xf6, 0x20, 0x6f, 0x46, 0xb1, 0xc4, 0x67, 0xfb, 0x02, 0x00, 0x00, 0x00, 0x00, 0x04, 0x59, 0x5a,
    ];
    let mut xz_sfx = base.clone();
    xz_sfx.extend_from_slice(tiny_tar_xz);
    xz_sfx.extend_from_slice(b"trailing bytes");
    let xz_path = temporary("sfx-tarxz.elf", &xz_sfx);
    let xm = json(&xz_path, &["--detail", "structure"]);
    assert_eq!(names(&xm["members"]), ["xz/hello.txt"]);
    let xz_dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("sfx-tarxz-unpacked");
    let _ = std::fs::remove_dir_all(&xz_dir);
    assert!(run(&xz_path, &["--unpack", xz_dir.to_str().unwrap()]).status.success());
    assert_eq!(std::fs::read(xz_dir.join("xz/hello.txt")).unwrap(), b"hello from tar.xz\n");

    // Name-only compressed formats (zstd, bzip2, 7z, cab, rar) and unlabelled high-entropy block.
    let mut s7z = b"7z\xbc\xaf\x27\x1c\x00\x04\0\0\0\0".to_vec();
    let s7z_body = [0x33u8; 20];
    s7z.extend_from_slice(&s7z_body);
    s7z[8..12].copy_from_slice(&crc32(&s7z_body).to_le_bytes());
    let mut cab = vec![0u8; 36];
    cab[0..8].copy_from_slice(b"MSCF\0\0\0\0");
    cab[8..12].copy_from_slice(&40_960u32.to_le_bytes());
    cab[24..26].copy_from_slice(&[3, 1]);
    cab[28..30].copy_from_slice(&1u16.to_le_bytes());
    let cases: [(&str, Vec<u8>); 6] = [
        ("zstd", b"\x28\xb5\x2f\xfd\x20\x00\x00\x00\x00\x00\x00\x00".to_vec()),
        ("bzip2", b"BZh91AY&SY".to_vec()),
        ("7z", s7z),
        ("cab", cab),
        ("rar", b"Rar!\x1a\x07\x01\x00".to_vec()),
        ("", Vec::new()),
    ];
    for (want_fmt, hdr) in cases {
        let mut f = base.clone();
        f.extend_from_slice(&hdr);
        f.extend_from_slice(&blob);
        let p = temporary(&format!("opaque-{}.elf", if want_fmt.is_empty() { "raw" } else { want_fmt }), &f);
        let jm = json(&p, &["--detail", "structure"]);
        assert_eq!(jm["surfaces"]["ui_observability"], "opaque_runtime", "{want_fmt}: {jm:#}");
        assert!(jm.get("members").is_none(), "{want_fmt}: should not list members");
        let diags = jm["diagnostics"].to_string();
        let what = if want_fmt.is_empty() { "compressed or encrypted" } else { want_fmt };
        assert!(diags.contains(&format!("holds a large block of {what} data")) && diags.contains("behind the last section"), "{want_fmt}: {diags}");
    }

    // Threshold boundaries: < 32 KiB stays non-opaque; >= 32 KiB but < 50% stays non-opaque.
    let mut small_blk = base.clone();
    small_blk.extend_from_slice(&pseudo_random(20_000));
    let sm = json(&temporary("below-size.elf", &small_blk), &["--detail", "structure"]);
    assert_ne!(sm["surfaces"]["ui_observability"], "opaque_runtime", "20 KiB block should not trigger: {sm:#}");

    let mut small_share = std::fs::read(fixture("sample.x86_64-windows-gnu")).unwrap(); // ~75 KB
    small_share.extend_from_slice(&pseudo_random(40_000)); // 40 / 115 = 35% < 50%
    let sh = json(&temporary("below-share.exe", &small_share), &["--detail", "structure"]);
    assert_ne!(sh["surfaces"]["ui_observability"], "opaque_runtime", "35% share should not trigger: {sh:#}");
}

#[test]
fn embedded_archive_traps_and_negative_controls() {
    fn crc32(d: &[u8]) -> u32 {
        d.iter().fold(!0u32, |c, &b| (0..8).fold(c ^ u32::from(b), |c, _| if c & 1 != 0 { (c >> 1) ^ 0xedb8_8320 } else { c >> 1 })) ^ !0
    }
    fn pseudo_random(n: usize) -> Vec<u8> {
        let mut s = 0xd1b5_4a32_d192_ed03u64;
        (0..n).map(|_| { s ^= s << 13; s ^= s >> 7; s ^= s << 17; (s >> 56) as u8 }).collect()
    }
    fn tar_entry(name: &str, body: &[u8]) -> Vec<u8> {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[100..108].copy_from_slice(b"0000644\0");
        h[124..136].copy_from_slice(format!("{:011o}\0", body.len()).as_bytes());
        h[136..148].copy_from_slice(b"00000000000\0");
        h[148..156].fill(b' ');
        h[156] = b'0';
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        let sum: u64 = h.iter().map(|&b| u64::from(b)).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        let mut out = h.to_vec();
        out.extend_from_slice(body);
        out.resize(out.len() + (512 - body.len() % 512) % 512, 0);
        out
    }
    fn gzip_wrap(raw: &[u8]) -> Vec<u8> {
        let mut out = vec![0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 3];
        out.extend(miniz_oxide::deflate::compress_to_vec(raw, 6));
        out.extend_from_slice(&crc32(raw).to_le_bytes());
        out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        out
    }
    let base = std::fs::read(fixture("texts.x86_64-linux-gnu")).unwrap();

    // 1. Hostile names fail --unpack and leave no files behind. Names that only some systems cannot keep apart
    // or write are refused there, and unpacked elsewhere.
    let ignores_case = cfg!(any(windows, target_os = "macos"));
    for (tag, entries) in [
        ("dotdot", vec![("ok.txt", b"a".as_slice()), ("../evil.txt", b"b")]),
        ("abs", vec![("/etc/passwd", b"x")]),
        ("drive", vec![("C:\\evil.dll", b"x")]),
        ("device", vec![("dir/CON.txt", b"x")]),
        ("case", vec![("app/Foo.txt", b"1"), ("app/foo.txt", b"2")]),
    ] {
        let mut tar = Vec::new();
        for (n, b) in entries {
            tar.extend(tar_entry(n, b));
        }
        tar.resize(tar.len() + 1024, 0);
        let mut bin = base.clone();
        bin.extend(gzip_wrap(&tar));
        let p = temporary(&format!("hostile-{tag}.elf"), &bin);
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("hostile-out-{tag}"));
        let _ = std::fs::remove_dir_all(&dir);
        let o = run(&p, &["--unpack", dir.to_str().unwrap()]);
        let harmless = tag == "device" && !cfg!(windows) || tag == "case" && !ignores_case;
        assert_eq!(o.status.success(), harmless, "{tag}: {}", String::from_utf8_lossy(&o.stderr));
        assert_eq!(dir.exists(), harmless, "{tag}: something was left behind");
    }

    // 2. Nested archive is listed and unpacked as a single file, never unpacked recursively.
    let mut inner_tar = tar_entry("deep/secret.txt", b"inside");
    inner_tar.resize(inner_tar.len() + 1024, 0);
    let inner_gz = gzip_wrap(&inner_tar);
    let mut outer_tar = tar_entry("bundle/inner.tar.gz", &inner_gz);
    outer_tar.resize(outer_tar.len() + 1024, 0);
    let mut nested = base.clone();
    nested.extend(gzip_wrap(&outer_tar));
    let nested_p = temporary("nested.elf", &nested);
    let nm = json(&nested_p, &["--detail", "structure"]);
    assert_eq!(names(&nm["members"]), ["bundle/inner.tar.gz"]);
    let ndir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("nested-out");
    let _ = std::fs::remove_dir_all(&ndir);
    assert!(run(&nested_p, &["--unpack", ndir.to_str().unwrap()]).status.success());
    assert_eq!(std::fs::read(ndir.join("bundle/inner.tar.gz")).unwrap(), inner_gz);
    assert!(!ndir.join("deep/secret.txt").exists());

    // The same in a plain tar, where the header of the inner archive is visible from outside.
    let mut plain = tar_entry("bundle/big.bin", &pseudo_random(40_000));
    plain.extend(&outer_tar);
    let m = json(&temporary("nested-plain.elf", &[&base[..], &plain].concat()), &["--detail", "structure"]);
    assert_eq!(names(&m["members"]), ["bundle/big.bin", "bundle/inner.tar.gz"]);
    assert_eq!(m["diagnostics"].as_array().unwrap().iter().filter(|d| d.as_str().unwrap().contains("holds a")).count(), 1, "{m:#}");

    // 3. Chance headers inside a binary produce no members and no opaque_runtime.
    let mut chance = base.clone();
    for sig in [
        &b"\x1f\x8b\x08\0\0\0\0\0\0\0"[..], b"\xfd7zXZ\0\0\0\0\0\0\0", b"PK\x03\x04\0\0\0\0",
        b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", b"ustar\000", b"7z\xbc\xaf\x27\x1c",
        b"MSCF\0\0\0\0", b"Rar!\x1a\x07\x00", b"\x28\xb5\x2f\xfd", b"BZh9",
    ] {
        chance.extend_from_slice(sig);
        chance.extend_from_slice(&[0; 32]);
    }
    let cm = json(&temporary("chance-headers.elf", &chance), &["--detail", "structure"]);
    assert!(cm.get("members").is_none(), "chance headers listed members: {cm:#}");
    assert_ne!(cm["surfaces"]["ui_observability"], "opaque_runtime", "chance headers triggered opaque: {cm:#}");

    // 4. Small and large pictures (PNG) and fonts (WOFF2) do NOT trigger opaque_runtime.
    let make_png = |body_len: usize| -> Vec<u8> {
        let mut p = b"\x89PNG\r\n\x1a\n".to_vec();
        let data = pseudo_random(body_len);
        p.extend_from_slice(&(data.len() as u32).to_be_bytes());
        p.extend_from_slice(b"IDAT");
        p.extend_from_slice(&data);
        p.extend_from_slice(&[0; 4]);
        p.extend_from_slice(&0u32.to_be_bytes());
        p.extend_from_slice(b"IEND");
        p.extend_from_slice(&[0; 4]);
        p
    };
    for (tag, asset) in [("small-png", make_png(4096)), ("large-png", make_png(48_000)), ("many-png", make_png(20_000).repeat(8)), ("large-woff2", {
        let mut w = pseudo_random(48_000);
        w[..4].copy_from_slice(b"wOF2");
        let n = w.len() as u32;
        w[8..12].copy_from_slice(&n.to_be_bytes());
        w
    })] {
        let mut bin = base.clone();
        bin.extend_from_slice(&asset);
        let am = json(&temporary(&format!("{tag}.elf"), &bin), &["--detail", "structure"]);
        assert_ne!(am["surfaces"]["ui_observability"], "opaque_runtime", "{tag} triggered opaque: {am:#}");
    }

    // 5. Compressed debug section (.zdebug_info) occupying >85% of an ELF does NOT trigger opaque_runtime.
    let mut dbg_elf = base.clone();
    let e_shoff = u64::from_le_bytes(dbg_elf[40..48].try_into().unwrap()) as usize;
    let e_shentsize = u16::from_le_bytes(dbg_elf[58..60].try_into().unwrap()) as usize;
    let e_shnum = u16::from_le_bytes(dbg_elf[60..62].try_into().unwrap()) as usize;
    let e_shstrndx = u16::from_le_bytes(dbg_elf[62..64].try_into().unwrap()) as usize;
    let shstr_hdr = e_shoff + e_shstrndx * e_shentsize;
    let shstr_off = u64::from_le_bytes(dbg_elf[shstr_hdr + 24..shstr_hdr + 32].try_into().unwrap()) as usize;
    let shstr_sz = u64::from_le_bytes(dbg_elf[shstr_hdr + 32..shstr_hdr + 40].try_into().unwrap()) as usize;
    let mut new_shstr = dbg_elf[shstr_off..shstr_off + shstr_sz].to_vec();
    let name_idx = new_shstr.len() as u32;
    new_shstr.extend_from_slice(b".zdebug_info\0");
    let mut shdrs = dbg_elf[e_shoff..e_shoff + e_shnum * e_shentsize].to_vec();
    let payload_off = dbg_elf.len() as u64;
    let dbg_payload = pseudo_random(48_000);
    dbg_elf.extend_from_slice(&dbg_payload);
    let new_shstr_off = dbg_elf.len() as u64;
    dbg_elf.extend_from_slice(&new_shstr);
    // Update .shstrtab shdr to point to expanded string table.
    let s_off = e_shstrndx * e_shentsize;
    shdrs[s_off + 24..s_off + 32].copy_from_slice(&new_shstr_off.to_le_bytes());
    shdrs[s_off + 32..s_off + 40].copy_from_slice(&(new_shstr.len() as u64).to_le_bytes());
    // Append a new SHT_PROGBITS section header for `.zdebug_info`.
    let mut zhdr = vec![0u8; e_shentsize];
    zhdr[0..4].copy_from_slice(&name_idx.to_le_bytes());
    zhdr[4..8].copy_from_slice(&1u32.to_le_bytes()); // SHT_PROGBITS
    zhdr[24..32].copy_from_slice(&payload_off.to_le_bytes());
    zhdr[32..40].copy_from_slice(&(dbg_payload.len() as u64).to_le_bytes());
    shdrs.extend_from_slice(&zhdr);
    let new_shoff = dbg_elf.len() as u64;
    dbg_elf.extend_from_slice(&shdrs);
    dbg_elf[40..48].copy_from_slice(&new_shoff.to_le_bytes());
    dbg_elf[60..62].copy_from_slice(&((e_shnum + 1) as u16).to_le_bytes());
    let dm = json(&temporary("compressed-debug.elf", &dbg_elf), &["--detail", "structure"]);
    assert!(dm["sections"].as_array().unwrap().iter().any(|s| s["name"] == ".zdebug_info"), "{dm:#}");
    assert_ne!(dm["surfaces"]["ui_observability"], "opaque_runtime", "compressed debug triggered opaque: {dm:#}");

    // 6. Signed PE (Authenticode certificate table in DataDirectory[4]) does NOT trigger opaque_runtime.
    let mut signed = std::fs::read(fixture("sample.x86_64-windows-gnu")).unwrap();
    let cert_off = signed.len() as u32;
    let cert_blob = pseudo_random(96_000);
    signed.extend_from_slice(&cert_blob);
    let pe_off = u32::from_le_bytes(signed[0x3c..0x40].try_into().unwrap()) as usize;
    let dd4 = pe_off + 24 + 112 + 4 * 8; // PE32+ IMAGE_DIRECTORY_ENTRY_SECURITY
    signed[dd4..dd4 + 4].copy_from_slice(&cert_off.to_le_bytes());
    signed[dd4 + 4..dd4 + 8].copy_from_slice(&(cert_blob.len() as u32).to_le_bytes());
    let sm = json(&temporary("signed-pe.exe", &signed), &["--detail", "structure"]);
    assert_ne!(sm["surfaces"]["ui_observability"], "opaque_runtime", "signed PE triggered opaque: {sm:#}");

    // 7. A program that shows a window in its own code stays `observed`, even with a huge embedded archive.
    let mut gui = std::fs::read(fixture("qt-labels.x86_64-linux-gnu")).unwrap();
    let mut gui_tar = tar_entry("assets/data.bin", &pseudo_random(48_000));
    gui_tar.resize(gui_tar.len() + 1024, 0);
    gui.extend(gzip_wrap(&gui_tar));
    let gm = json(&temporary("gui-with-archive.elf", &gui), &[]);
    assert_eq!(gm["surfaces"]["ui_observability"], "observed", "GUI program was downgraded: {gm:#}");
    assert_eq!(names(&gm["members"]), ["assets/data.bin"]);
}

#[test]
fn x86_windows_com_and_indirect_call_stack_cleanup() {
    fn collect_calls<'a>(stmts: &'a [Value], out: &mut Vec<&'a Value>) {
        fn walk_expr<'a>(e: &'a Value, out: &mut Vec<&'a Value>) {
            let Some(obj) = e.as_object() else { return };
            if let Some(c) = obj.get("call") {
                for a in c["arguments"].as_array().into_iter().flatten() {
                    walk_expr(a, out);
                }
                out.push(c);
                return;
            }
            for v in obj.values() {
                if v.is_object() {
                    walk_expr(v, out);
                } else if let Some(arr) = v.as_array() {
                    for x in arr {
                        walk_expr(x, out);
                    }
                }
            }
        }
        for s in stmts {
            let Some(obj) = s.as_object() else { continue };
            if let Some(c) = obj.get("call") {
                for a in c["arguments"].as_array().into_iter().flatten() {
                    walk_expr(a, out);
                }
                out.push(c);
            } else if let Some(a) = obj.get("assign") {
                walk_expr(&a["target"], out);
                walk_expr(&a["value"], out);
            } else if let Some(r) = obj.get("return") {
                walk_expr(r, out);
            } else if let Some(i) = obj.get("if") {
                walk_expr(&i["condition"], out);
                collect_calls(i["then"].as_array().map_or(&[], Vec::as_slice), out);
                collect_calls(i["otherwise"].as_array().map_or(&[], Vec::as_slice), out);
            }
        }
    }
    let fn_c = |c: &str, name: &str| -> String {
        let sig = format!("{name}(");
        let at = c.find(&sig).unwrap_or_else(|| panic!("no function {name} in:\n{c}"));
        let start = c[..at].rfind('\n').map_or(0, |i| i + 1);
        let end = c[at..].find("\n}\n").map_or(c.len(), |i| at + i + 3);
        c[start..end].to_string()
    };

    for file in ["com-calls.x86-windows-gnu", "com-calls-fp.x86-windows-gnu"] {
        let f = fixture(file);
        let m = json(&f, &[]);
        let c = text(&f, &["-f", "c"]);
        let funcs = m["functions"].as_array().unwrap();
        let find_fn = |name: &str| {
            funcs
                .iter()
                .find(|x| x["name"].as_str().map(|s| s.trim_start_matches('_')) == Some(name))
                .unwrap_or_else(|| panic!("{file}: missing function {name}"))
        };

        // COM work(): complete, Get(4), AddRef(1), Get(4), Release(1), returns v + w.
        let work = find_fn("work");
        assert_eq!(work["recovery"], "complete", "{file} work: {work}");
        let mut wcalls = Vec::new();
        collect_calls(work["body"].as_array().unwrap(), &mut wcalls);
        let warcs: Vec<usize> = wcalls.iter().map(|x| x["arguments"].as_array().unwrap().len()).collect();
        assert_eq!(warcs, [4, 1, 4, 1], "{file} work calls: {wcalls:?}");
        let wc = fn_c(&c, "work");
        assert!(wc.contains(", 7);") && wc.contains(", 9);"), "{file} work C:\n{wc}");
        assert!(!wc.contains("+ (int32_t)param_1"), "{file} work bad return:\n{wc}");

        // Aligned COM call: recovers all 4 call arities and constants.
        let wa = find_fn("work_aligned");
        let mut wacalls = Vec::new();
        collect_calls(wa["body"].as_array().unwrap(), &mut wacalls);
        let waarcs: Vec<usize> = wacalls.iter().map(|x| x["arguments"].as_array().unwrap().len()).collect();
        assert_eq!(waarcs, [4, 1, 4, 1], "{file} work_aligned calls: {wacalls:?}");
        let wac = fn_c(&c, "work_aligned");
        assert!(wac.contains(", 7);") && wac.contains(", 9);"), "{file} work_aligned C:\n{wac}");

        // C __cdecl function-pointer table: complete, exact arities [2, 3, 1] and constants 11, 13, 17.
        let cd = find_fn("cdecl_table");
        assert_eq!(cd["recovery"], "complete", "{file} cdecl_table: {cd}");
        let mut cdcalls = Vec::new();
        collect_calls(cd["body"].as_array().unwrap(), &mut cdcalls);
        let cdarcs: Vec<usize> = cdcalls.iter().map(|x| x["arguments"].as_array().unwrap().len()).collect();
        assert_eq!(cdarcs, [2, 3, 1], "{file} cdecl_table calls: {cdcalls:?}");
        let cdc = fn_c(&c, "cdecl_table");
        assert!(cdc.contains(", 11);") && cdc.contains(", 13);") && cdc.contains("+ 17)"), "{file} cdecl_table C:\n{cdc}");

        // Non-COM vtable at slots 0, 4, 8: stack evidence overrides IUnknown (arities [2, 4, 3], not [3, 1, 1]).
        let nc = find_fn("non_com_slots");
        let mut nccalls = Vec::new();
        collect_calls(nc["body"].as_array().unwrap(), &mut nccalls);
        let ncarcs: Vec<usize> = nccalls.iter().map(|x| x["arguments"].as_array().unwrap().len()).collect();
        assert_eq!(ncarcs, [2, 4, 3], "{file} non_com_slots calls: {nccalls:?}");
        let ncc = fn_c(&c, "non_com_slots");
        assert!(ncc.contains(", 19)") && ncc.contains("23, 29)"), "{file} non_com_slots C:\n{ncc}");

        // Prologue callee-saved register pushes in front of a 0-arg indirect call are never treated as arguments.
        let sr = find_fn("saved_regs_zero_args");
        assert_eq!(sr["recovery"], "complete", "{file} saved_regs_zero_args: {sr}");
        let mut srcalls = Vec::new();
        collect_calls(sr["body"].as_array().unwrap(), &mut srcalls);
        let srarcs: Vec<usize> = srcalls.iter().map(|x| x["arguments"].as_array().unwrap().len()).collect();
        assert_eq!(srarcs, [0, 2], "{file} saved_regs_zero_args calls: {srcalls:?}");
        let src = fn_c(&c, "saved_regs_zero_args");
        assert!(src.contains(")();") && !src.contains("unaff_"), "{file} saved_regs_zero_args C:\n{src}");

        // Ambiguous __stdcall sequence: marked partial with diagnostic, not silently complete.
        let amb = find_fn("ambiguous_pair");
        assert_eq!(amb["recovery"], "partial", "{file} ambiguous_pair: {amb}");
        assert!(
            amb["warnings"].to_string().contains("Unable to determine stack cleanup uniquely"),
            "{file} ambiguous_pair warnings: {amb}"
        );

        // Determinism across worker counts (-j 1 vs -j 7).
        assert_eq!(text(&f, &["-j", "1", "-f", "c"]), text(&f, &["-j", "7", "-f", "c"]), "{file} -j 1 != -j 7");
    }
}

/// Two checks that the compiler adds to 32-bit Windows programs look like calls, but are none of the
/// program's own: the stack cookie (`__security_check_cookie`) leaves the result of the function alone,
/// and control flow guard the arguments of the call behind it.
#[test]
fn x86_windows_compiler_checks_are_left_out() {
    let c = text(&fixture("guard.x86-windows-msvc"), &["-f", "c"]);
    let hash = &c[c.find("fn_401000(undefined4 param_1)\n").expect("no hash function")..];
    let hash = &hash[..hash.find("\n}\n").unwrap()];
    assert!(hash.contains(" * 31 + ") && hash.contains("return iVar"), "the result is lost: {hash}");
    for name in ["guard.x86-windows-msvc", "noguard.x86-windows-msvc"] {
        let c = text(&fixture(name), &["-f", "c"]);
        assert!(c.contains("(*(code *)*piVar5)(0, 2, 0);"), "{name}: the call lost its arguments:\n{c}");
        assert!(!c.contains("extraout_EAX") && !c.contains("injection"), "{name}:\n{c}");
        assert_eq!(c, text(&fixture(name), &["-j", "1", "-f", "c"]), "{name}: depends on the number of workers");
    }
}
