//! Disk cache for analysed `ir::Model` values so repeated format exports and diffs skip decompilation.

use crate::ir::Model;
use anyhow::Result;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

pub fn default_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("LOCALAPPDATA")
            .or_else(|| std::env::var_os("TEMP"))
            .map(|d| PathBuf::from(d).join("binspec").join("cache"))
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
            return Some(PathBuf::from(xdg).join("binspec"));
        }
        std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache").join("binspec"))
    }
}

pub struct CacheKey<'a> {
    pub binary_sha256: &'a str,
    pub pdb_sha256: Option<String>,
    pub dsym_sha256: Option<String>,
    pub svd_sha256: Option<String>,
    pub arch: Option<&'a str>,
    pub base: u64,
    pub entries: &'a [u64],
    pub slice: Option<&'a str>,
    pub member: Option<&'a str>,
    pub max_insns: u32,
    pub max_functions: usize,
    pub only: &'a [String],
    pub interface_only: bool,
    pub data_only: bool,
    pub skip_runtime: bool,
    pub scan_prologues: bool,
    pub bundle: bool,
    pub redact_secrets: bool,
    pub ui_capture_sha256: Option<String>,
    pub har_sha256: Option<String>,
}

impl CacheKey<'_> {
    pub fn digest(&self) -> String {
        let mut h = Sha256::new();
        let feed = |h: &mut Sha256, tag: &str, v: &str| {
            h.update(tag.as_bytes());
            h.update(b"=");
            h.update(v.as_bytes());
            h.update(b"\n");
        };
        feed(&mut h, "version", env!("CARGO_PKG_VERSION"));
        feed(&mut h, "schema", crate::ir::SCHEMA);
        feed(&mut h, "bin", self.binary_sha256);
        if let Some(p) = &self.pdb_sha256 {
            feed(&mut h, "pdb", p);
        }
        if let Some(d) = &self.dsym_sha256 {
            feed(&mut h, "dsym", d);
        }
        if let Some(s) = &self.svd_sha256 {
            feed(&mut h, "svd", s);
        }
        if let Some(a) = self.arch {
            feed(&mut h, "arch", a);
        }
        feed(&mut h, "base", &self.base.to_string());
        for e in self.entries {
            feed(&mut h, "entry", &e.to_string());
        }
        if let Some(s) = self.slice {
            feed(&mut h, "slice", s);
        }
        if let Some(m) = self.member {
            feed(&mut h, "member", m);
        }
        feed(&mut h, "max_insns", &self.max_insns.to_string());
        feed(&mut h, "max_functions", &self.max_functions.to_string());
        for f in self.only {
            feed(&mut h, "only", f);
        }
        feed(&mut h, "interface_only", &self.interface_only.to_string());
        feed(&mut h, "data_only", &self.data_only.to_string());
        feed(&mut h, "skip_runtime", &self.skip_runtime.to_string());
        feed(&mut h, "scan_prologues", &self.scan_prologues.to_string());
        feed(&mut h, "bundle", &self.bundle.to_string());
        feed(&mut h, "redact_secrets", &self.redact_secrets.to_string());
        if let Some(u) = &self.ui_capture_sha256 {
            feed(&mut h, "ui_capture", u);
        }
        if let Some(har) = &self.har_sha256 {
            feed(&mut h, "har", har);
        }
        h.finalize().iter().map(|b| format!("{b:02x}")).collect()
    }
}

pub fn file_sha256(path: &Path) -> Option<String> {
    let target = if path.is_dir() {
        let dwarf = path.join("Contents/Resources/DWARF");
        std::fs::read_dir(&dwarf).ok()?.next()?.ok()?.path()
    } else {
        path.to_path_buf()
    };
    let bytes = std::fs::read(target).ok()?;
    Some(crate::sha256(&bytes))
}

pub fn get(dir: &Path, key: &str) -> Option<Model> {
    let text = std::fs::read_to_string(dir.join(format!("{key}.json"))).ok()?;
    let m: Model = serde_json::from_str(&text).ok()?;
    (m.schema == crate::ir::SCHEMA).then_some(m)
}

pub fn put(dir: &Path, key: &str, model: &Model) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    let final_path = dir.join(format!("{key}.json"));
    let tmp_path = dir.join(format!("{key}.{}.tmp", std::process::id()));
    let json = serde_json::to_vec(model)?;
    std::fs::write(&tmp_path, json)?;
    if std::fs::rename(&tmp_path, &final_path).is_err() {
        let _ = std::fs::remove_file(&final_path);
        std::fs::rename(&tmp_path, &final_path)?;
    }
    Ok(())
}

/// Content-addressed key for an individual function's decompiler `Output`.
pub fn fn_digest(
    arch: &str,
    compiler: &str,
    addr: u64,
    code_bytes: &[u8],
    context_digest: &str,
    declared_sig: Option<&str>,
) -> String {
    let mut h = Sha256::new();
    h.update(env!("CARGO_PKG_VERSION").as_bytes());
    h.update(b"|");
    h.update(arch.as_bytes());
    h.update(b"|");
    h.update(compiler.as_bytes());
    h.update(b"|");
    h.update(addr.to_le_bytes());
    h.update(b"|");
    h.update(context_digest.as_bytes());
    h.update(b"|");
    if let Some(sig) = declared_sig {
        h.update(sig.as_bytes());
    }
    h.update(b"|");
    h.update(code_bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

pub fn get_fn(dir: &Path, key: &str) -> Option<crate::engine::Output> {
    let text = std::fs::read_to_string(dir.join("fns").join(format!("{key}.json"))).ok()?;
    serde_json::from_str(&text).ok()
}

pub fn put_fn(dir: &Path, key: &str, out: &crate::engine::Output) -> Result<()> {
    let fdir = dir.join("fns");
    std::fs::create_dir_all(&fdir)?;
    let final_path = fdir.join(format!("{key}.json"));
    let tmp_path = fdir.join(format!("{key}.{}.tmp", std::process::id()));
    let json = serde_json::to_vec(out)?;
    std::fs::write(&tmp_path, json)?;
    if std::fs::rename(&tmp_path, &final_path).is_err() {
        let _ = std::fs::remove_file(&final_path);
        std::fs::rename(&tmp_path, &final_path)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_round_trips_model() {
        let dir = std::env::temp_dir().join(format!("binspec_cache_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let key = CacheKey {
            binary_sha256: "abc123",
            pdb_sha256: None,
            dsym_sha256: None,
            svd_sha256: None,
            arch: None,
            base: 0,
            entries: &[],
            slice: None,
            member: None,
            max_insns: 100_000,
            max_functions: usize::MAX,
            only: &[],
            interface_only: false,
            data_only: false,
            skip_runtime: false,
            scan_prologues: false,
            bundle: false,
            redact_secrets: false,
            ui_capture_sha256: None,
            har_sha256: None,
        }
        .digest();
        let m = Model {
            schema: crate::ir::SCHEMA,
            generator: "binspec test".into(),
            sha256: "abc123".into(),
            size: 16,
            kind: "executable".into(),
            format: "ELF".into(),
            os: "Linux".into(),
            architecture: "x86_64".into(),
            bits: 64,
            endianness: "little",
            processor_specification: Some("x86:LE:64:default".into()),
            stripped: false,
            entry_points: vec![0x1000],
            diagnostics: Vec::new(),
            libraries: vec!["libc.so.6".into()],
            sections: Vec::new(),
            imports: Vec::new(),
            exports: Vec::new(),
            types: Vec::new(),
            constants: Vec::new(),
            strings: Vec::new(),
            globals: Vec::new(),
            functions: Vec::new(),
            vtables: Vec::new(),
            members: Vec::new(),
            ui: None,
            surfaces: None,
            security: None,
            protocols: None,
            data: None,
        };
        put(&dir, &key, &m).unwrap();
        let loaded = get(&dir, &key).expect("cache hit");
        assert_eq!(loaded.sha256, "abc123");
        assert_eq!(loaded.entry_points, vec![0x1000]);
        assert_eq!(loaded.libraries, vec!["libc.so.6"]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
