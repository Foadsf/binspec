//! The processor specifications embedded in the executable (see `crates/specpack`).

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::io::Read;

static PACK: &[u8] = include_bytes!("../specs/specs.bin");

#[derive(Deserialize)]
pub struct Language {
    pub big: bool,
    pub size: u32,
    pub description: String,
    pub deprecated: bool,
    sla: String,
    pspec: String,
    compilers: Vec<(String, String)>,
    truncate: Vec<(String, u32)>,
}

#[derive(Deserialize)]
pub struct Specs {
    pub languages: BTreeMap<String, Language>,
    files: BTreeMap<String, (String, usize, usize)>,
    blobs: BTreeMap<String, (usize, usize, usize)>,
    #[serde(skip)]
    body: usize,
}

/// Everything the engine needs to know about one processor and calling convention.
pub struct Loaded {
    pub pspec: Vec<u8>,
    pub cspec: Vec<u8>,
    pub sla: Vec<u8>,
    pub truncate: Vec<(String, u32)>,
}

fn unxz(data: &[u8], size: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(size);
    lzma_rust2::XzReader::new(data, false).read_to_end(&mut out)?;
    if out.len() != size {
        bail!("embedded specification has the wrong size");
    }
    Ok(out)
}

/// Friendly names accepted by `--arch`, next to full language ids.
const ALIASES: &[(&str, &str)] = &[
    ("aarch64", "AARCH64:LE:64:v8A"),
    ("aarch64be", "AARCH64:BE:64:v8A"),
    ("amd64", "x86:LE:64:default"),
    ("arm", "ARM:LE:32:v8"),
    ("arm64", "AARCH64:LE:64:v8A"),
    ("armbe", "ARM:BE:32:v8"),
    ("avr", "avr8:LE:16:extended"),
    ("bpf", "eBPF:LE:64:default"),
    ("cortex-m", "ARM:LE:32:Cortex"),
    ("hexagon", "Hexagon:LE:32:default"),
    ("i386", "x86:LE:32:default"),
    ("i686", "x86:LE:32:default"),
    ("loongarch64", "Loongarch:LE:64:lp64d"),
    ("m68k", "68000:BE:32:default"),
    ("mips", "MIPS:BE:32:default"),
    ("mips64", "MIPS:BE:64:default"),
    ("mips64el", "MIPS:LE:64:default"),
    ("mipsel", "MIPS:LE:32:default"),
    ("msp430", "TI_MSP430:LE:16:default"),
    ("ppc", "PowerPC:BE:32:default"),
    ("ppc64", "PowerPC:BE:64:default"),
    ("ppc64le", "PowerPC:LE:64:default"),
    ("riscv32", "RISCV:LE:32:default"),
    ("riscv64", "RISCV:LE:64:default"),
    ("sh4", "SuperH4:LE:32:default"),
    ("sparc", "sparc:BE:32:default"),
    ("sparc64", "sparc:BE:64:default"),
    ("thumb", "ARM:LE:32:Cortex"),
    ("x64", "x86:LE:64:default"),
    ("x86", "x86:LE:32:default"),
    ("x86-16", "x86:LE:16:Real Mode"),
    ("x86_64", "x86:LE:64:default"),
    ("xtensa", "Xtensa:LE:32:default"),
    ("z80", "z80:LE:16:default"),
];

impl Specs {
    pub fn open() -> Result<Self> {
        let word = |o: usize| u32::from_le_bytes(PACK[o..o + 4].try_into().unwrap()) as usize;
        if &PACK[..8] != b"BSPECS01" {
            bail!("embedded specifications are damaged");
        }
        let (raw, packed) = (word(8), word(12));
        let mut s: Specs = serde_json::from_slice(&unxz(&PACK[16..16 + packed], raw)?)?;
        s.body = 16 + packed;
        Ok(s)
    }

    pub fn aliases() -> &'static [(&'static str, &'static str)] {
        ALIASES
    }

    /// Accept a language id (any case) or an alias.
    pub fn resolve(&self, name: &str) -> Result<String> {
        let low = name.to_ascii_lowercase();
        if let Some((_, id)) = ALIASES.iter().find(|(a, _)| *a == low) {
            return Ok(id.to_string());
        }
        match self.languages.keys().find(|k| k.eq_ignore_ascii_case(name)) {
            Some(k) => Ok(k.clone()),
            None => bail!("unknown architecture '{name}' (see --list-archs)"),
        }
    }

    fn blob(&self, name: &str) -> Result<Vec<u8>> {
        let &(off, len, raw) = self.blobs.get(name).context("missing embedded blob")?;
        unxz(&PACK[self.body + off..self.body + off + len], raw)
    }

    fn file(&self, name: &str) -> Result<Vec<u8>> {
        let (blob, off, len) = self.files.get(name).context("missing embedded file")?;
        Ok(self.blob(blob)?[*off..off + len].to_vec())
    }

    /// The compiler specification that is used for a wanted compiler id.
    pub fn compiler<'a>(&'a self, lang: &str, want: &str) -> Result<&'a str> {
        let l = self.languages.get(lang).with_context(|| format!("unknown language {lang}"))?;
        let find = |id: &str| l.compilers.iter().find(|c| c.0 == id);
        let c = find(want).or_else(|| find("default")).or_else(|| find("gcc")).or(l.compilers.first());
        Ok(&c.context("language without compiler specification")?.0)
    }

    pub fn load(&self, lang: &str, compiler: &str, hard_float: bool) -> Result<Loaded> {
        let l = self.languages.get(lang).with_context(|| format!("unknown language {lang}"))?;
        let c = l.compilers.iter().find(|c| c.0 == compiler).context("unknown compiler specification")?;
        let mut cspec = self.file(&c.1)?;
        if c.1.ends_with("x86-16.cspec") {
            // Ghidra leaves out how large values are aligned, and then assumes too much. In 16-bit
            // programs a parameter of 32 bits may start at every other byte.
            let at = "</data_organization>";
            let map = "<size_alignment_map><entry size=\"1\" alignment=\"1\"/><entry size=\"2\" alignment=\"2\"/>\
                       <entry size=\"4\" alignment=\"2\"/><entry size=\"8\" alignment=\"2\"/></size_alignment_map>";
            cspec = String::from_utf8_lossy(&cspec).replacen(at, &format!("{map}{at}"), 1).into_bytes();
        } else if hard_float && c.1.ends_with("ARM.cspec") {
            // ARM.cspec lists only 4-byte s0..s15 / s0..s7, so 8-byte double registers d0..d7 are not
            // recognised as parameters or return values. Add them for confirmed hard-float binaries.
            let mut text = String::from_utf8_lossy(&cspec).replace("\r\n", "\n");
            let s15 = "<register name=\"s15\"/>\n        </pentry>";
            let d_in: String = (0..8).map(|i| format!("\n        <pentry minsize=\"8\" maxsize=\"8\" metatype=\"float\"><register name=\"d{i}\"/></pentry>")).collect();
            text = text.replacen(s15, &format!("{s15}{d_in}"), 1);
            let s7 = "<register name=\"s7\"/>\n        </pentry>\n        <pentry minsize=\"1\" maxsize=\"4\" extension=\"inttype\">\n          <register name=\"r0\"/>";
            let d_out: String = (0..4).map(|i| format!("\n        <pentry minsize=\"8\" maxsize=\"8\" metatype=\"float\"><register name=\"d{i}\"/></pentry>")).collect();
            let s7_rep = format!("<register name=\"s7\"/>\n        </pentry>{d_out}\n        <pentry minsize=\"1\" maxsize=\"4\" extension=\"inttype\">\n          <register name=\"r0\"/>");
            text = text.replacen(s7, &s7_rep, 1);
            cspec = text.into_bytes();
        }
        Ok(Loaded {
            pspec: self.file(&l.pspec)?,
            cspec,
            sla: self.blob(&format!("sla:{}", l.sla))?,
            truncate: l.truncate.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_alias_and_language_loads() {
        let s = Specs::open().unwrap();
        assert!(s.languages.len() > 150);
        for (a, id) in ALIASES {
            assert_eq!(&s.resolve(a).unwrap(), id);
            assert!(s.languages.contains_key(*id), "{id}");
        }
        for (id, l) in &s.languages {
            assert!(s.files.contains_key(&l.pspec), "{id}");
            assert!(s.blobs.contains_key(&format!("sla:{}", l.sla)), "{id}");
            assert!(l.compilers.iter().all(|c| s.files.contains_key(&c.1)), "{id}");
        }
    }
}
