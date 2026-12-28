//! Delphi programs: forms, class tables and the `register` calling convention.
//!
//! The program is put together here, byte by byte, after the layout that Delphi 2010 and later
//! give their 32-bit programs. It has never been near a Delphi compiler.

use binspec::image::{load, LoadOptions, Loaded, Program};
use binspec::specs::Specs;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

const BASE: u32 = 0x40_0000;
const TEXT: u32 = 0x1000;

/// Bytes with references between them.
#[derive(Default)]
struct Code {
    bytes: Vec<u8>,
    labels: BTreeMap<String, u32>,
    absolute: Vec<(usize, String)>,
    relative: Vec<(usize, String)>,
}

impl Code {
    fn put(&mut self, b: &[u8]) -> &mut Self {
        self.bytes.extend(b);
        self
    }
    fn label(&mut self, name: &str) -> &mut Self {
        assert!(self.labels.insert(name.into(), BASE + TEXT + self.bytes.len() as u32).is_none(), "{name}");
        self
    }
    /// Functions and tables are aligned.
    fn start(&mut self, name: &str) -> &mut Self {
        while self.bytes.len() % 4 != 0 {
            self.bytes.push(0);
        }
        self.label(name)
    }
    fn u16(&mut self, n: u16) -> &mut Self {
        self.put(&n.to_le_bytes())
    }
    fn u32(&mut self, n: u32) -> &mut Self {
        self.put(&n.to_le_bytes())
    }
    /// The address of a label, or zero.
    fn at(&mut self, name: &str) -> &mut Self {
        if !name.is_empty() {
            self.absolute.push((self.bytes.len(), name.into()));
        }
        self.u32(0)
    }
    /// A direct call or jump.
    fn go(&mut self, opcode: u8, name: &str) -> &mut Self {
        self.put(&[opcode]);
        self.relative.push((self.bytes.len(), name.into()));
        self.u32(0)
    }
    fn short(&mut self, s: &str) -> &mut Self {
        self.put(&[s.len() as u8]).put(s.as_bytes())
    }
    /// The bytes, the addresses of the labels, and a table of relocations for the absolute addresses.
    fn link(mut self) -> (Vec<u8>, BTreeMap<String, u32>, Vec<u8>) {
        for (o, n) in &self.absolute {
            self.bytes[*o..o + 4].copy_from_slice(&self.labels[n].to_le_bytes());
        }
        for (o, n) in &self.relative {
            let next = BASE + TEXT + *o as u32 + 4;
            self.bytes[*o..o + 4].copy_from_slice(&self.labels[n].wrapping_sub(next).to_le_bytes());
        }
        let mut relocations = Vec::new();
        let mut places: Vec<u16> = self.absolute.iter().map(|a| 0x3000 | a.0 as u16).collect();
        places.resize(places.len().next_multiple_of(2), 0);
        relocations.extend(TEXT.to_le_bytes());
        relocations.extend((8 + 2 * places.len() as u32).to_le_bytes());
        relocations.extend(places.iter().flat_map(|p| p.to_le_bytes()));
        (self.bytes, self.labels, relocations)
    }
}

/// A type with the cell that others refer to it through.
fn type_info(c: &mut Code, label: &str, kind: u8, name: &str, data: &dyn Fn(&mut Code)) {
    let info = format!("{label}.info");
    c.start(label).at(&info).label(&info).put(&[kind]).short(name);
    data(c);
}

struct Parameter<'a>(u8, &'a str, u16, &'a str);

/// An entry of a method table: how the method is called, its result and parameters.
fn method(c: &mut Code, code: &str, name: &str, result: &str, end: u16, parameters: &[Parameter]) {
    let size = 2 + 4 + 1 + name.len() + 9 + parameters.iter().map(|p| 10 + p.3.len()).sum::<usize>() + 2;
    c.u16(size as u16).at(code).short(name);
    c.put(&[3, 0]).at(result).u16(end).put(&[parameters.len() as u8]);
    for p in parameters {
        c.put(&[p.0]).at(p.1).u16(p.2).short(p.3).u16(2);
    }
    c.u16(2);
}

/// The words in front of a class's table of virtual methods, and what follows it.
fn class(c: &mut Code, name: &str, parent: &str, size: u32, virtuals: &[&str], tables: &dyn Fn(&mut Code)) {
    let vmt = format!("{name}.vmt");
    // Only the last class describes its fields and methods.
    let part = |s: &str| if name == "TMain" { format!("{name}.{s}") } else { String::new() };
    c.start(&format!("{name}.self")).at(&vmt);
    c.at("").at("").at("");
    c.at(&format!("{name}.type.info"));
    c.at(&part("fields")).at(&part("methods")).at(&part("dynamics")).at(&format!("{name}.name"));
    c.u32(size).at(&if parent.is_empty() { String::new() } else { format!("{parent}.self") });
    // `Equals` to `FreeInstance`, then `Destroy`.
    for _ in 0..10 {
        c.at("nothing");
    }
    c.at(if name == "TMain" { "destroy" } else { "nothing" });
    c.label(&vmt);
    for v in virtuals {
        c.at(v);
    }
    tables(c);
    c.label(&format!("{name}.name")).short(name);
}

fn code() -> Code {
    let mut c = Code::default();
    let class_type = |name: &'static str, unit: &'static str| {
        move |c: &mut Code| {
            c.at(&format!("{name}.vmt")).at("").u16(0).short(unit);
        }
    };
    type_info(&mut c, "Integer", 1, "Integer", &|c| {
        c.put(&[4]).u32(0x8000_0000).u32(0x7fff_ffff);
    });
    type_info(&mut c, "Extended", 4, "Extended", &|c| {
        c.put(&[2]);
    });
    type_info(&mut c, "TObject.type", 7, "TObject", &class_type("TObject", "System"));
    type_info(&mut c, "TCustomForm.type", 7, "TCustomForm", &class_type("TCustomForm", "Vcl.Forms"));
    type_info(&mut c, "TMain.type", 7, "TMain", &class_type("TMain", "Main"));

    class(&mut c, "TObject", "", 8, &[], &|_| {});
    class(&mut c, "TCustomForm", "TObject", 12, &["nothing", "resize"], &|_| {});
    class(&mut c, "TMain", "TCustomForm", 24, &["nothing", "main.resize"], &|c| {
        c.label("TMain.fields").u16(0).at("");
        c.u16(1).put(&[0]).at("Integer").u32(12).short("FTotal").u16(2);
        c.label("TMain.methods").u16(1);
        let me = Parameter(8, "TMain.type", 0, "Self");
        method(c, "click", "Button1Click", "", 8, &[Parameter(8, "TMain.type", 0, "Self"), Parameter(8, "TObject.type", 1, "Sender")]);
        c.u16(4);
        for (entry, flags, slot) in [("m.compute", 0x42, -12i16), ("m.scale", 0x42, -12), ("m.resize", 0x4a, 1), ("m.create", 0x44, -12)] {
            c.at(entry).u16(flags).u16(slot as u16);
        }
        c.label("m.compute");
        method(
            c,
            "compute",
            "Compute",
            "Integer",
            12,
            &[me, Parameter(0, "Integer", 1, "A"), Parameter(2, "Integer", 2, "B"), Parameter(0, "Integer", 8, "C")],
        );
        c.label("m.scale");
        method(c, "scale", "Scale", "Extended", 20, &[Parameter(8, "TMain.type", 0, "Self"), Parameter(0, "Extended", 8, "Factor")]);
        c.label("m.resize");
        method(c, "main.resize", "Resize", "", 8, &[Parameter(8, "TMain.type", 0, "Self")]);
        c.label("m.create");
        method(c, "create", "Create", "", 8, &[Parameter(8, "TMain.type", 0, "Self"), Parameter(8, "TObject.type", 2, "AOwner")]);
        c.label("TMain.dynamics").u16(1).u16(0x000f).at("paint");
    });

    // Reference count, length, characters, zero.
    c.start("text.header").u16(1200).u16(2).u32(u32::MAX).u32(9).label("text");
    for u in "Größe: %d".encode_utf16() {
        c.u16(u);
    }
    c.u16(0);

    c.start("nothing").put(&[0xc3]);
    c.start("resize").put(&[0xc3]);
    c.start("destroy").put(&[0xc3]);
    c.start("create").put(&[0x89, 0x48, 0x04, 0xc3]);
    c.start("paint").put(&[0x8b, 0x02, 0xc3]);
    c.start("main.resize").put(&[0xff, 0x40, 0x0c, 0xc3]);
    // push ebp; mov ebp, esp; add edx, ecx; add edx, [ebp+8]; mov [eax+12], edx; mov eax, edx; pop ebp; ret 4
    c.start("compute").put(&[0x55, 0x8b, 0xec, 0x03, 0xd1, 0x03, 0x55, 0x08, 0x89, 0x50, 0x0c, 0x8b, 0xc2, 0x5d, 0xc2, 4, 0]);
    // push ebp; mov ebp, esp; fild [eax+12]; fld tbyte [ebp+8]; fmulp; pop ebp; ret 12
    c.start("scale").put(&[0x55, 0x8b, 0xec, 0xdb, 0x40, 0x0c, 0xdb, 0x6d, 0x08, 0xde, 0xc9, 0x5d, 0xc2, 12, 0]);
    // add eax, edx; sub eax, ecx; ret
    c.start("helper").put(&[0x03, 0xc2, 0x2b, 0xc1, 0xc3]);
    // push ebp; mov ebp, esp; add eax, [ebp+12]; sub edx, [ebp+8]; imul eax, edx; pop ebp; ret 8
    c.start("five").put(&[0x55, 0x8b, 0xec, 0x03, 0x45, 0x0c, 0x2b, 0x55, 0x08, 0x0f, 0xaf, 0xc2, 0x03, 0xc1, 0x5d, 0xc2, 8, 0]);
    // Self.Compute(2, 3, 4), then what it returns goes on to the function without a description.
    c.start("click").put(&[0x53, 0x8b, 0xd8, 0x6a, 4, 0xb9, 3, 0, 0, 0, 0xba, 2, 0, 0, 0, 0x8b, 0xc3]).go(0xe8, "compute");
    c.put(&[0xb9, 7, 0, 0, 0, 0xba, 6, 0, 0, 0]).go(0xe8, "helper");
    c.put(&[0x6a, 21, 0x6a, 22, 0xb9, 23, 0, 0, 0, 0xba, 24, 0, 0, 0]).go(0xe8, "five");
    c.put(&[0x8b, 0x53, 0x0c, 0xb8]).at("text").go(0xe8, "show").go(0xe8, "guarded");
    c.put(&[0x8b, 0xc3]).go(0xe8, "large").put(&[0x5b, 0xc3]);
    // mov [ptr], eax; mov [ptr+4], edx; ret
    c.start("show").put(&[0xa3]).u32(BASE + 0x3000).put(&[0x89, 0x15]).u32(BASE + 0x3004).put(&[0xc3]);
    // try first finally second end; third
    c.start("guarded").put(&[0x55, 0x8b, 0xec, 0x33, 0xc0, 0x55, 0x68]).at("handler").put(&[0x64, 0xff, 0x30, 0x64, 0x89, 0x20]);
    c.go(0xe8, "first").put(&[0x33, 0xc0, 0x5a, 0x59, 0x59, 0x64, 0x89, 0x10, 0x68]).at("after");
    c.label("block").go(0xe8, "second").put(&[0xc3]).label("handler").go(0xe9, "nothing");
    c.put(&[0xeb, 0xf3]).label("after").go(0xe8, "third").put(&[0x5d, 0xc3]);
    for (n, name) in ["first", "second", "third"].into_iter().enumerate() {
        c.start(name).put(&[0xc7, 0x05]).u32(BASE + 0x3010 + 4 * n as u32).u32(n as u32 + 1).put(&[0xc3]);
    }
    // Clears 48 bytes of local variables in a loop, then calls a function with arguments on the stack.
    c.start("large").put(&[0x55, 0x8b, 0xec, 0xb9, 6, 0, 0, 0, 0x6a, 0, 0x6a, 0, 0x49, 0x75, 0xf9, 0x51, 0x53, 0x8b, 0xd8]);
    c.put(&[0x6a, 31, 0x6a, 32, 0xb9, 33, 0, 0, 0, 0xba, 34, 0, 0, 0, 0x8b, 0xc3]).go(0xe8, "five");
    c.go(0xe8, "choose").put(&[0xba]).at("callback").go(0xe8, "show").put(&[0x5b, 0x8b, 0xe5, 0x5d, 0xc3]);
    // case eax of 0: ...; 1: ... end. The branches look like the start of a function.
    c.start("choose").put(&[0x83, 0xf8, 1, 0x77, 0xf8, 0xff, 0x24, 0x85]).at("table");
    c.start("table").at("case.0").at("case.1");
    c.start("case.0").put(&[0x53, 0x8b, 0xd8, 0x8b, 0xc3, 0x5b, 0xc3]);
    c.start("case.1").put(&[0x53, 0x8b, 0xda, 0x8b, 0xc3, 0x5b, 0xc3]);
    // case eax of 0: begin Eight(...); Eight(...) end; 1: ... end. Nothing else calls that function.
    c.start("switch").put(&[0x53, 0x8b, 0xda, 0x83, 0xf8, 1, 0x77, 7, 0xff, 0x24, 0x85]).at("switch.table").put(&[0x5b, 0xc3]);
    c.start("switch.table").at("switch.0").at("switch.1");
    c.start("switch.0").put(&[0x6a, 51, 0x6a, 52, 0xb9, 53, 0, 0, 0, 0xba, 54, 0, 0, 0, 0x8b, 0xc3]).go(0xe8, "eight");
    c.put(&[0x6a, 61, 0x6a, 62, 0xb9, 63, 0, 0, 0, 0xba, 64, 0, 0, 0, 0x8b, 0xc3]).go(0xe8, "eight").put(&[0x5b, 0xc3]);
    c.start("switch.1").put(&[0xb9, 73, 0, 0, 0, 0xba, 74, 0, 0, 0, 0x8b, 0xc3]).go(0xe8, "three").put(&[0x5b, 0xc3]);
    c.start("three").put(&[0x0f, 0xaf, 0xc2, 0x03, 0xc1, 0xc3]);
    c.start("eight").put(&[0x55, 0x8b, 0xec, 0x2b, 0x45, 0x0c, 0x03, 0x55, 0x08, 0x0f, 0xaf, 0xc2, 0x2b, 0xc1, 0x5d, 0xc2, 8, 0]);
    // if Variable = 0 then Result := 65 else Result := 66
    c.start("variable").put(&[0x83, 0x3d]).u32(BASE + 0x5000).put(&[0, 0x75, 6, 0xb8, 65, 0, 0, 0, 0xc3, 0xb8, 66, 0, 0, 0, 0xc3]);
    // Nothing calls it, but its address is taken.
    c.start("callback").put(&[0x53, 0x8b, 0xd8, 0x03, 0xda, 0x8b, 0xc3, 0x5b, 0xc3]);
    c.start("entry").put(&[0xb2, 1, 0xa1]).at("reference").go(0xe8, "create").put(&[0xc3]);
    c.start("reference").at("TMain.vmt");
    // Only a call from here says that this is a function.
    c.start("island").go(0xe8, "alone").go(0xe8, "switch").go(0xe8, "variable").go(0xe8, "message").go(0xe8, "handing").put(&[0xc3]);
    c.start("alone").put(&[0x8d, 0x04, 0x50, 0xc3]);
    // Keeps Self and Message while it calls something else, then hands both to a function that only
    // looks at Self, as message methods do with `inherited`.
    c.start("message").put(&[0x53, 0x56, 0x8b, 0xf2, 0x8b, 0xd8]).go(0xe8, "first").put(&[0x8b, 0xd6, 0x8b, 0xc3]);
    c.go(0xe8, "inherited").put(&[0x5e, 0x5b, 0xc3]);
    c.start("inherited").put(&[0xc7, 0x40, 0x04, 5, 0, 0, 0, 0xc3]);
    // The same with five arguments, two of them on the stack: push [ebp+12]; push [ebp+8]; ...
    c.start("handing").put(&[0x55, 0x8b, 0xec, 0x53, 0x56, 0x57, 0x8b, 0xf9, 0x8b, 0xf2, 0x8b, 0xd8]).go(0xe8, "first");
    c.put(&[0xff, 0x75, 0x0c, 0xff, 0x75, 0x08, 0x8b, 0xcf, 0x8b, 0xd6, 0x8b, 0xc3]).go(0xe8, "ignoring");
    c.put(&[0x5f, 0x5e, 0x5b, 0x5d, 0xc2, 8, 0]);
    c.start("ignoring").put(&[0xc7, 0x40, 0x04, 6, 0, 0, 0, 0xc2, 8, 0]);
    c
}

fn short(s: &str) -> Vec<u8> {
    [&[s.len() as u8][..], s.as_bytes()].concat()
}

fn component(class: &str, name: &str, properties: &[(&str, Vec<u8>)], children: &[Vec<u8>]) -> Vec<u8> {
    let mut b = [short(class), short(name)].concat();
    for (n, v) in properties {
        b.extend(short(n));
        b.extend(v);
    }
    b.push(0);
    b.extend(children.concat());
    b.push(0);
    b
}

fn form() -> Vec<u8> {
    let text = |s: &str| [vec![6], short(s)].concat();
    let ident = |s: &str| [vec![7], short(s)].concat();
    let int = |n: i16| [vec![3], n.to_le_bytes().to_vec()].concat();
    let place = |x, y, w, h| vec![("Left", int(x)), ("Top", int(y)), ("Width", int(w)), ("Height", int(h))];
    let button = component(
        "TButton",
        "Button1",
        &[
            place(10, 70, 75, 25),
            vec![("Caption", text("&Calculate")), ("Hint", text("Adds")), ("TabOrder", int(1)), ("OnClick", ident("Button1Click"))],
        ]
        .concat(),
        &[],
    );
    let edit = component("TEdit", "Edit1", &[place(4, 6, 90, 21), vec![("Text", text("42")), ("Enabled", vec![8])]].concat(), &[]);
    let panel = component("TPanel", "Panel1", &place(10, 10, 200, 50), &[edit]);
    let list = [vec![1], text("SI"), text("English"), vec![0]].concat();
    let radio = component(
        "TRadioGroup",
        "Units",
        &[place(100, 70, 90, 60), vec![("Caption", text("Units")), ("ItemIndex", int(1)), ("Items.Strings", list)]].concat(),
        &[],
    );
    let open = component("TMenuItem", "Open1", &[("Caption", text("&Open...")), ("ShortCut", int(0x404f)), ("OnClick", ident("Button1Click"))], &[]);
    let file = component("TMenuItem", "File1", &[("Caption", text("&File"))], &[open]);
    let menu = component("TMainMenu", "MainMenu1", &[], &[file]);
    let main = component(
        "TMain",
        "Main",
        &[
            ("Caption", text("Test window")),
            ("ClientWidth", int(320)),
            ("ClientHeight", int(200)),
            ("Color", ident("clBtnFace")),
            ("Font.Height", int(-11)),
            ("Font.Name", text("Tahoma")),
            ("Menu", ident("MainMenu1")),
        ],
        &[panel, button, radio, menu],
    );
    [b"TPF0".to_vec(), main].concat()
}

/// A resource section with one RCDATA resource.
fn resources(rva: u32, name: &str, data: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    let dir = |b: &mut Vec<u8>, named: u16, ids: u16, id: u32, to: u32| {
        b.extend([0; 12]);
        b.extend(named.to_le_bytes());
        b.extend(ids.to_le_bytes());
        b.extend(id.to_le_bytes());
        b.extend(to.to_le_bytes());
    };
    let names = 24 * 3 + 16;
    let start = (names + 2 + 2 * name.len() as u32 + 3) & !3;
    dir(&mut b, 0, 1, 10, 0x8000_0000 | 24);
    dir(&mut b, 1, 0, 0x8000_0000 | names, 0x8000_0000 | 48);
    dir(&mut b, 0, 1, 1033, 72);
    b.extend([rva + start, data.len() as u32, 0, 0].iter().flat_map(|n| n.to_le_bytes()));
    b.extend((name.len() as u16).to_le_bytes());
    b.extend(name.encode_utf16().flat_map(|u| u.to_le_bytes()));
    b.resize(start as usize, 0);
    b.extend(data);
    b
}

fn program(form: &[u8]) -> (Vec<u8>, BTreeMap<String, u32>) {
    let (text, labels, reloc) = code().link();
    assert!(text.len() < 0x2000 - 0x1000);
    let rsrc = resources(0x4000, "TMAIN", form);
    let mut b = vec![0; 0x40];
    b[..2].copy_from_slice(b"MZ");
    b[0x3c] = 0x40;
    b.extend(b"PE\0\0");
    let put = |b: &mut Vec<u8>, n: &[u32], size: usize| n.iter().for_each(|n| b.extend(&n.to_le_bytes()[..size]));
    put(&mut b, &[0x14c, 5], 2);
    put(&mut b, &[0, 0, 0], 4);
    put(&mut b, &[224, 0x102, 0x10b, 0], 2);
    let entry = labels["entry"] - BASE;
    put(&mut b, &[0x1000, 0x2000, 0, entry, TEXT, 0x3000, BASE, 0x1000, 0x200, 5, 0, 5, 0, 0x7000, 0x400, 0], 4);
    put(&mut b, &[2, 0], 2);
    put(&mut b, &[0x10_0000, 0x4000, 0x10_0000, 0x1000, 0, 16], 4);
    for i in 0..16 {
        let directory = match i {
            2 => [0x4000, rsrc.len() as u32],
            5 => [0x6000, reloc.len() as u32],
            _ => [0, 0],
        };
        put(&mut b, &directory, 4);
    }
    let mut at = 0x400;
    for (name, rva, size, raw, flags) in [
        (b".text\0\0\0", TEXT, text.len(), text.len(), 0x6000_0020u32),
        (b".data\0\0\0", 0x3000, 0x100, 0, 0xc000_0040),
        (b".rsrc\0\0\0", 0x4000, rsrc.len(), rsrc.len(), 0x4000_0040),
        // Only the permissions, as Delphi writes it.
        (b".bss\0\0\0\0", 0x5000, 0x100, 0, 0xc000_0000),
        (b".reloc\0\0", 0x6000, reloc.len(), reloc.len(), 0x4200_0040),
    ] {
        b.extend(name);
        let raw = (raw as u32 + 0x1ff) & !0x1ff;
        put(&mut b, &[size as u32, rva, raw, if raw == 0 { 0 } else { at }, 0, 0, 0, flags], 4);
        at += raw;
    }
    b.resize(0x400, 0);
    b.extend(&text);
    b.resize((b.len() + 0x1ff) & !0x1ff, 0);
    b.extend(&rsrc);
    b.resize((b.len() + 0x1ff) & !0x1ff, 0);
    b.extend(&reloc);
    b.resize((b.len() + 0x1ff) & !0x1ff, 0);
    (b, labels)
}

fn write(name: &str, data: &[u8]) -> PathBuf {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::write(&path, data).unwrap();
    path
}

fn run(name: &str, data: &[u8], args: &[&str]) -> String {
    let o = Command::new(env!("CARGO_BIN_EXE_binspec")).arg(write(name, data)).args(["-j", "2"]).args(args).output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8(o.stdout).unwrap()
}

fn json(name: &str, data: &[u8]) -> Value {
    serde_json::from_str(&run(name, data, &["-f", "json"])).unwrap()
}

fn loaded(data: &[u8]) -> Option<Program> {
    let o = LoadOptions { arch: None, base: 0, entries: &[], slice: None, member: None, scan_prologues: false };
    match load(data, &Specs::open().unwrap(), &o) {
        Ok(Loaded::Program(p)) => Some(*p),
        _ => None,
    }
}

#[test]
fn class_tables_name_functions_and_describe_classes() {
    let (exe, at) = program(&form());
    let p = loaded(&exe).unwrap();
    let name = |l: &str| p.seeds.get(&(at[l] as u64)).and_then(|s| s.name.clone()).unwrap_or_default();
    assert_eq!(name("click"), "TMain.Button1Click");
    assert_eq!(name("compute"), "TMain.Compute");
    assert_eq!(name("main.resize"), "TMain.Resize");
    assert_eq!(name("paint"), "TMain.message_000f");
    assert_eq!(name("destroy"), "TMain.Destroy");
    // Which method the ancestor has in the slot is not recorded there.
    assert_eq!(name("resize"), "");
    assert!(p.seeds.contains_key(&(at["resize"] as u64)));
    assert_eq!(p.seeds[&(at["alone"] as u64)].source, "call_scan");
    assert_eq!(p.compiler, "borlanddelphi");

    let d = p.delphi.as_ref().unwrap();
    assert_eq!(d.classes.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(), ["TObject", "TCustomForm", "TMain"]);
    let main = &d.classes[2];
    assert_eq!((main.parent.as_deref(), main.unit.as_deref(), main.size), (Some("TCustomForm"), Some("Main"), 24));
    let ty = d.types.iter().find(|t| t.name == "TMain").unwrap();
    assert_eq!((ty.size, ty.fields[0].ty.as_str(), ty.fields[1].name.as_str(), ty.fields[1].offset), (20, "struct TCustomForm", "FTotal", 12));
    // Tables and strings are not taken for code.
    for l in ["TMain.vmt", "TMain.type.info", "TMain.name", "m.compute", "text"] {
        assert!(!p.is_code(at[l] as u64), "{l}");
    }
    assert_eq!(binspec::delphi::literal(&p, at["text"] as u64).as_deref(), Some("Größe: %d"));
}

#[test]
fn functions_have_their_register_parameters() {
    let (exe, at) = program(&form());
    let m = json("convention.exe", &exe);
    let function =
        |l: &str| m["functions"].as_array().unwrap().iter().find(|f| f["address"] == format!("{:#x}", at[l])).unwrap_or_else(|| panic!("no {l}"));
    let parameters =
        |l: &str| function(l)["parameters"].as_array().unwrap().iter().map(|p| p["name"].as_str().unwrap().to_string()).collect::<Vec<_>>();
    // Described by the class.
    assert_eq!(parameters("compute"), ["Self", "A", "B", "C"]);
    assert_eq!(function("compute")["returns"], "int32_t");
    assert_eq!(function("scale")["returns"], "float80");
    assert_eq!(parameters("scale"), ["Self", "Factor"]);
    assert_eq!(parameters("create"), ["Self", "Allocate", "AOwner"]);
    // Found in the code.
    assert_eq!(parameters("helper").len(), 3);
    assert_eq!(parameters("five").len(), 5);
    assert_eq!(function("alone")["found_by"], "call_scan");

    let c = run("convention.exe", &exe, &["-f", "c"]);
    assert!(!c.contains("in_EAX") && !c.contains("extraout"), "{c}");
    assert!(c.contains("Compute(Self, 2, 3, 4)"), "{c}");
    assert!(c.contains("Größe: %d"), "{c}");
    let line = c.lines().find(|l| l.contains("34, 33, 32, 31)")).unwrap_or_else(|| panic!("{c}"));
    assert!(line.contains("(Self, 34") || line.contains("(param_1, 34"), "{line}");
    assert_eq!(parameters("large").len(), 1, "what the loop leaves in ECX is not a parameter");
    // Found through its address; the branches of the `case` statement are not functions.
    assert_eq!(parameters("callback").len(), 2);
    let addresses: Vec<&str> = m["functions"].as_array().unwrap().iter().map(|f| f["address"].as_str().unwrap()).collect();
    for l in ["case.0", "case.1", "table"] {
        assert!(!addresses.contains(&format!("{:#x}", at[l]).as_str()), "{l}");
    }
    // Calls that only a jump table leads to clean up the stack as well.
    for l in ["54, 53, 52, 51)", "64, 63, 62, 61)", "74, 73)"] {
        assert!(c.contains(l), "{c}");
    }
    // Variables without an initial value are not constants.
    assert_eq!(m["sections"].as_array().unwrap().iter().find(|s| s["name"] == ".bss").unwrap()["writable"], true);
    assert!(c.contains(" 65;") && c.contains(" 66;"), "{c}");
    // What comes after a `finally` block belongs to the function.
    let calls = function("guarded")["calls"].as_array().unwrap().len();
    // The record of the exception handler is not an argument of the calls in between.
    assert!(!c.contains("FS_OFFSET"), "{c}");
    for l in ["first", "second", "third"] {
        assert!(c.contains(&format!("fn_{:x}();", at[l])), "{c}");
    }
    assert_eq!(calls, 3, "{c}");
}

#[test]
fn arguments_that_are_only_handed_on_stay_in_delphi_programs() {
    let (exe, at) = program(&form());
    let m = json("handed_on.exe", &exe);
    let count = |m: &Value, a: u32| {
        let f = m["functions"].as_array().unwrap().iter().find(|f| f["address"] == format!("{a:#x}")).unwrap_or_else(|| panic!("no {a:#x}"));
        f["parameters"].as_array().unwrap().len()
    };
    assert_eq!((count(&m, at["inherited"]), count(&m, at["ignoring"])), (1, 1));
    assert_eq!((count(&m, at["message"]), count(&m, at["handing"])), (2, 5));

    // The same in a program that is not Delphi, where these count as leftover registers:
    // push rbx; push rbp; mov rbp, rsi; mov rbx, rdi; call first; mov rsi, rbp; mov rdi, rbx; call inherited; ...
    let mut code = vec![0x53, 0x55, 0x48, 0x89, 0xf5, 0x48, 0x89, 0xfb, 0xe8, 19, 0, 0, 0];
    code.extend([0x48, 0x89, 0xee, 0x48, 0x89, 0xdf, 0xe8, 16, 0, 0, 0, 0x5d, 0x5b, 0xc3]);
    code.resize(32, 0xcc);
    code.extend([0xc6, 0x04, 0x25, 0, 0, 0x60, 0, 1, 0xc3]); // first: mov byte [0x600000], 1; ret
    code.resize(40, 0xcc);
    code.extend([0xc7, 0x47, 0x04, 5, 0, 0, 0, 0xc3]); // inherited: mov dword [rdi+4], 5; ret
    let text = run("handed_on.bin", &code, &["--arch", "x86_64", "--base", "0x401000", "--entry", "0x401000", "-f", "json"]);
    let m: Value = serde_json::from_str(&text).unwrap();
    assert_eq!((count(&m, 0x401028), count(&m, 0x401000)), (1, 1), "{text}");
}

#[test]
fn forms_lead_to_their_code_in_every_format() {
    let (exe, at) = program(&form());
    let m = json("forms.exe", &exe);
    let ui = &m["ui"];
    assert_eq!((ui["frameworks"][0].as_str(), ui["observability"].as_str()), (Some("Delphi VCL"), Some("observed")));
    assert_eq!(m["surfaces"]["app_model"], "vcl");
    let v = &ui["views"][0];
    assert_eq!((v["title"].as_str(), v["bounds"]["width"].as_i64()), (Some("Test window"), Some(320)));
    assert_eq!(v["widgets"][0]["children"][0]["properties"]["text"], "42");
    let click = &v["widgets"][1]["events"][0];
    assert_eq!(
        (click["handler"].as_str(), click["handler_address"].as_str()),
        (Some("TMain.Button1Click"), Some(format!("{:#x}", at["click"]).as_str()))
    );
    assert_eq!(ui["menus"][0]["items"][0]["children"][0]["shortcut"], "Ctrl+O");

    for (format, wanted) in [
        (
            "ui-xml",
            &[
                "observability=\"observed\"",
                "label=\"Calculate\"",
                "name=\"tab_order\" value=\"1\"",
                "shortcut=\"Ctrl+O\"",
                "handler=\"TMain.Button1Click\"",
            ][..],
        ),
        ("sysml", &["Test window", "TButton", "Calculate", "Ctrl+O", "TMain.Button1Click", "tab_order = 1"]),
        ("slint", &["title: \"Test window\"", "text: \"Calculate\"", "text: \"42\"", "Ctrl+O", "x: 10px"]),
        ("qml", &["title: \"Test window\"", "text: \"Calculate\"", "text: \"42\"", "shortcut: \"Ctrl+O\"", "x: 10"]),
        ("html", &["Test window", "Calculate", "Ctrl+O", "TMain.Button1Click"]),
        ("plantuml", &["Test window", "Calculate", "Ctrl+O", "Button1Click", "Edit1"]),
    ] {
        let text = run("forms.exe", &exe, &["-f", format]);
        for w in wanted {
            assert!(text.contains(w), "{format}: {w}\n{text}");
        }
    }
}

#[test]
fn unreadable_forms_are_not_called_observed() {
    let mut f = form();
    f.truncate(60);
    let (exe, _) = program(&f);
    let m = json("cut.exe", &exe);
    assert_eq!(m["ui"]["observability"], "partial");
    assert!(m["ui"]["observability_notes"][0].as_str().unwrap().contains("TMAIN"));
    let (exe, _) = program(b"something else entirely");
    let m = json("none.exe", &exe);
    assert_eq!((m["ui"]["frameworks"][0].as_str(), m["ui"]["observability"].as_str()), (Some("Delphi VCL"), Some("partial")));
}

#[test]
fn damaged_tables_are_survived() {
    let (exe, _) = program(&form());
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    let mut random = |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed as usize % n
    };
    for round in 0..400 {
        let mut b = exe.clone();
        for _ in 0..1 + round % 12 {
            let at = 0x400 + random(b.len() - 0x400);
            b[at] = [0, 1, 0x7f, 0x80, 0xff, random(256) as u8][random(6)];
        }
        if round % 5 == 0 {
            b.truncate(0x400 + random(b.len() - 0x400));
        }
        let _ = loaded(&b);
        let _ = binspec::ui::pe_rsrc::extract_pe_resources(&b);
    }
    // A class that is its own ancestor.
    let (mut exe, at) = program(&form());
    let cell = (at["TCustomForm.self"] - BASE - TEXT + 0x400 + 40) as usize;
    exe[cell..cell + 4].copy_from_slice(&at["TMain.self"].to_le_bytes());
    let p = loaded(&exe).unwrap();
    assert!(p.delphi.is_none_or(|d| d.classes.iter().all(|c| c.name == "TObject")));
}
