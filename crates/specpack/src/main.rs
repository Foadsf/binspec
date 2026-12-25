//! Compile every Ghidra SLEIGH specification and pack the results into one file.
//!
//! Usage: `specpack <ghidra-checkout> <output specs.bin>`
//!
//! Layout of the output (all integers little endian):
//!
//! ```text
//! "BSPECS01" | u32 index length (raw) | u32 index length (xz) | xz(index JSON) | blobs
//! ```
//!
//! The index maps language ids to their files, and files to `[blob, offset, length]` slices.
//! Each `.sla` is one blob; the small text specs of a processor share one blob.

use anyhow::{bail, Context, Result};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::CString;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

extern "C" {
    fn specpack_compile(input: *const std::ffi::c_char, output: *const std::ffi::c_char) -> i32;
}

/// Not real hardware, or not machine code the decompiler can treat stand-alone.
const SKIP_PROCESSORS: &[&str] = &["DATA", "Toy", "JVM", "Dalvik"];

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 4 && args[1] == "--one" {
        let (i, o) = (CString::new(args[2].as_str())?, CString::new(args[3].as_str())?);
        std::process::exit(unsafe { specpack_compile(i.as_ptr(), o.as_ptr()) });
    }
    if args.len() != 3 {
        bail!("usage: specpack <ghidra-checkout> <output>");
    }
    pack(Path::new(&args[1]), Path::new(&args[2]))
}

fn xz(data: &[u8]) -> Result<Vec<u8>> {
    let mut opts = xz2::stream::LzmaOptions::new_preset(9 | (1 << 31))?;
    opts.dict_size(16 << 20);
    let mut filters = xz2::stream::Filters::new();
    filters.lzma2(&opts);
    let stream = xz2::stream::Stream::new_stream_encoder(&filters, xz2::stream::Check::Crc32)?;
    let mut e = xz2::write::XzEncoder::new_stream(Vec::new(), stream);
    e.write_all(data)?;
    Ok(e.finish()?)
}

/// Strip the 4 byte header of a compiled spec and undo its zlib layer, so xz can do better.
fn sla_payload(raw: &[u8]) -> Result<Vec<u8>> {
    if raw.len() < 4 || &raw[..3] != b"sla" {
        bail!("not a compiled SLEIGH file");
    }
    let mut out = Vec::new();
    flate2::read::ZlibDecoder::new(&raw[4..]).read_to_end(&mut out)?;
    Ok(out)
}

fn list(dir: &Path, ext: &str) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e == ext))
        .collect();
    v.sort();
    v
}

fn pack(ghidra: &Path, output: &Path) -> Result<()> {
    let me = std::env::current_exe()?;
    let tmp = output.with_extension("build");
    std::fs::create_dir_all(&tmp)?;

    let mut procs: Vec<PathBuf> = std::fs::read_dir(ghidra.join("Ghidra/Processors"))
        .context("no Ghidra/Processors directory")?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.join("data/languages").is_dir())
        .filter(|p| !SKIP_PROCESSORS.contains(&p.file_name().unwrap().to_str().unwrap()))
        .collect();
    procs.sort();

    // Compile in parallel processes: the SLEIGH compiler keeps its state in globals.
    let jobs: Vec<(PathBuf, PathBuf)> = procs
        .iter()
        .flat_map(|p| list(&p.join("data/languages"), "slaspec"))
        .map(|s| {
            let out = tmp.join(s.file_name().unwrap()).with_extension("sla");
            (s, out)
        })
        .collect();
    let queue = Mutex::new(jobs.iter());
    let failed: Mutex<Vec<String>> = Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..std::thread::available_parallelism().map_or(4, |n| n.get()) {
            s.spawn(|| loop {
                let Some((spec, out)) = queue.lock().unwrap().next() else { break };
                let r = Command::new(&me).arg("--one").arg(spec).arg(out).output();
                if !r.as_ref().is_ok_and(|r| r.status.success()) {
                    let msg = r.map(|r| String::from_utf8_lossy(&r.stderr).into_owned()).unwrap_or_default();
                    failed.lock().unwrap().push(format!("{}: {msg}", spec.display()));
                }
            });
        }
    });
    let mut failed = failed.into_inner().unwrap();
    failed.sort();
    for f in &failed {
        eprintln!("FAILED {f}");
    }

    // Gather files and languages.
    let mut texts: BTreeMap<String, Vec<u8>> = BTreeMap::new(); // processor -> concatenated specs
    let mut slices: BTreeMap<String, (String, usize, usize)> = BTreeMap::new(); // file -> blob key, off, len
    let mut slas: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut languages = Map::new();
    for p in &procs {
        let proc_name = p.file_name().unwrap().to_str().unwrap().to_string();
        let dir = p.join("data/languages");
        for ldefs in list(&dir, "ldefs") {
            let text = std::fs::read_to_string(&ldefs)?;
            let doc = roxmltree::Document::parse(&text).with_context(|| ldefs.display().to_string())?;
            for lang in doc.root_element().children().filter(|n| n.has_tag_name("language")) {
                let a = |n: &str| lang.attribute(n).unwrap_or("").to_string();
                let sla = a("slafile");
                let sla_path = tmp.join(&sla);
                if !sla_path.exists() {
                    eprintln!("skipping {}: {sla} was not built", a("id"));
                    continue;
                }
                if !slas.contains_key(&sla) {
                    slas.insert(sla.clone(), sla_payload(&std::fs::read(&sla_path)?)?);
                }
                let mut add_text = |file: &str| -> Result<String> {
                    let key = format!("{proc_name}/{file}");
                    if !slices.contains_key(&key) {
                        // Git may have converted the line ends.
                        let data = std::fs::read_to_string(dir.join(file)).with_context(|| key.clone())?.replace("\r\n", "\n");
                        let blob = texts.entry(proc_name.clone()).or_default();
                        slices.insert(key.clone(), (proc_name.clone(), blob.len(), data.len()));
                        blob.extend(data.into_bytes());
                    }
                    Ok(key)
                };
                let pspec = add_text(&a("processorspec"))?;
                let mut compilers = Vec::new();
                for c in lang.children().filter(|n| n.has_tag_name("compiler")) {
                    let spec = add_text(c.attribute("spec").context("compiler without spec")?)?;
                    compilers.push(json!([c.attribute("id").unwrap_or("default"), spec]));
                }
                let truncate: Vec<Value> = lang
                    .children()
                    .filter(|n| n.has_tag_name("truncate_space"))
                    .map(|n| {
                        json!([n.attribute("space").unwrap_or(""), n.attribute("size").unwrap_or("0").parse::<u32>().unwrap_or(0)])
                    })
                    .collect();
                let description = lang.children().find(|n| n.has_tag_name("description")).and_then(|n| n.text()).unwrap_or("");
                languages.insert(
                    a("id"),
                    json!({
                        "big": a("endian") == "big",
                        "size": a("size").parse::<u32>().unwrap_or(0),
                        "description": description.trim(),
                        "deprecated": lang.attribute("deprecated") == Some("true"),
                        "sla": sla, "pspec": pspec, "compilers": compilers, "truncate": truncate,
                    }),
                );
            }
        }
    }

    // Compress blobs in parallel, then write them in canonical order.
    let mut blobs: Vec<(String, Vec<u8>)> = texts.into_iter().map(|(k, v)| (format!("text:{k}"), v)).collect();
    blobs.extend(slas.into_iter().map(|(k, v)| (format!("sla:{k}"), v)));
    let next = Mutex::new(0usize);
    let packed: Mutex<BTreeMap<usize, Vec<u8>>> = Mutex::new(BTreeMap::new());
    std::thread::scope(|s| {
        for _ in 0..std::thread::available_parallelism().map_or(4, |n| n.get().min(8)) {
            s.spawn(|| loop {
                let i = {
                    let mut n = next.lock().unwrap();
                    *n += 1;
                    *n - 1
                };
                if i >= blobs.len() {
                    break;
                }
                let x = xz(&blobs[i].1).expect("xz");
                packed.lock().unwrap().insert(i, x);
            });
        }
    });
    let packed = packed.into_inner().unwrap();
    let mut blob_index = Map::new();
    let mut body: Vec<u8> = Vec::new();
    for (i, (name, raw)) in blobs.iter().enumerate() {
        blob_index.insert(name.clone(), json!([body.len(), packed[&i].len(), raw.len()]));
        body.extend(&packed[&i]);
    }
    let files: Map<String, Value> =
        slices.into_iter().map(|(k, (b, o, l))| (k, json!([format!("text:{b}"), o, l]))).collect();
    let n_lang = languages.len();
    let index = serde_json::to_vec(&json!({"languages": languages, "files": files, "blobs": blob_index}))?;
    let index_xz = xz(&index)?;
    let mut out = b"BSPECS01".to_vec();
    out.extend((index.len() as u32).to_le_bytes());
    out.extend((index_xz.len() as u32).to_le_bytes());
    out.extend(index_xz);
    out.extend(body);
    std::fs::write(output, &out)?;
    println!("{n_lang} languages, {} blobs, {} bytes, {} specs failed", blobs.len(), out.len(), failed.len());
    println!("sha256 {:x}", Sha256::digest(&out));
    Ok(())
}
