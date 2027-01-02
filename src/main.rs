use anyhow::{Context, Result};
use binspec::{analyze, archive, cache, capture, diff, emit, engine, image, ir, mcp, parse_number, profile, pyinstaller, redact, resources, sha256, specs, stats, system, unpack, whereis};
use clap::{Parser, ValueEnum};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

#[cfg(not(target_vendor = "apple"))]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Turn any binary into a deterministic specification of its architecture and algorithms.
///
/// Reads ELF, PE, COFF, 16-bit Windows and MS-DOS programs, Windows help and setup files, Mach-O, WebAssembly, static libraries, raw machine code (with --arch)
/// and arbitrary data. Nothing is executed and nothing else needs to be installed.
#[derive(Parser)]
#[command(name = "binspec", version, max_term_width = 100)]
struct Cli {
    /// File to analyse
    #[arg(required_unless_present_any = ["list_archs", "licenses", "mcp"])]
    binary: Option<PathBuf>,

    /// Output format
    #[arg(short, long, value_enum, default_value_t = Format::Sysml)]
    format: Format,

    /// Write to a file instead of standard output
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,

    /// Write every format into a directory
    #[arg(long, value_name = "DIR", conflicts_with_all = ["output", "format"])]
    output_dir: Option<PathBuf>,

    /// How much to describe
    #[arg(long, value_enum, default_value_t = Detail::Algorithm)]
    detail: Detail,

    /// Only analyse this function (name or address); can be repeated
    #[arg(long = "function", value_name = "NAME")]
    functions: Vec<String>,

    /// Stop after this many functions
    #[arg(long, value_name = "N", default_value_t = usize::MAX, hide_default_value = true)]
    max_functions: usize,

    /// Processor of raw machine code, or override of the detected one (see --list-archs)
    #[arg(long, value_name = "ARCH")]
    arch: Option<String>,

    /// Load address of raw machine code
    #[arg(long, value_name = "ADDRESS", default_value = "0", value_parser = parse_number)]
    base: u64,

    /// Additional entry point; can be repeated
    #[arg(long = "entry", value_name = "ADDRESS", value_parser = parse_number)]
    entries: Vec<u64>,

    /// Architecture to pick from a universal (fat) Mach-O file
    #[arg(long, value_name = "ARCH")]
    slice: Option<String>,

    /// Object file to pick from a static library, or file to pick from a program packed by PyInstaller or with an archive inside
    #[arg(long, value_name = "NAME")]
    member: Option<String>,

    /// Program database with names and types for a Windows program
    #[arg(long, value_name = "FILE")]
    pdb: Option<PathBuf>,

    /// Separate DWARF debug bundle or file for a Mach-O program
    #[arg(long, value_name = "FILE")]
    dsym: Option<PathBuf>,

    /// CMSIS-SVD XML file describing memory-mapped peripheral registers (for firmware)
    #[arg(long, value_name = "FILE")]
    svd: Option<PathBuf>,

    /// Compare the binary against a second binary and emit a semantic diff
    #[arg(long, value_name = "OTHER")]
    diff: Option<PathBuf>,

    /// Program database for the second binary in --diff
    #[arg(long, value_name = "FILE", requires = "diff")]
    diff_pdb: Option<PathBuf>,

    /// Separate DWARF debug bundle or file for the second binary in --diff
    #[arg(long, value_name = "FILE", requires = "diff")]
    diff_dsym: Option<PathBuf>,

    /// Link companion shared libraries/binaries to resolve cross-module imports and exports; can be repeated
    #[arg(long = "link", value_name = "FILE", conflicts_with = "diff")]
    links: Vec<PathBuf>,

    /// Reuse cached analysis models on disk to speed up repeated exports and diffs
    #[arg(long)]
    cache: bool,

    /// Custom directory for cached analysis models (implies --cache)
    #[arg(long, value_name = "DIR")]
    cache_dir: Option<PathBuf>,

    /// Omit standard C/C++/OS runtime boilerplate functions from the output
    #[arg(long)]
    skip_runtime: bool,

    /// Scan executable segments for function prologues (useful for stripped raw firmware)
    #[arg(long)]
    scan_prologues: bool,

    /// Inspect sibling files beside the binary (AppxManifest, Electron ASAR, toolkit DLLs, .ui/.qml, .desktop)
    #[arg(long)]
    bundle: bool,

    /// Scrub JWTs, API keys, Bearer/Basic tokens, and credential URLs from emitted specifications
    #[arg(long)]
    redact_secrets: bool,

    /// Tell what is at an address: 0x140026cf3, program.exe+0x26cf3, +0x26cf3 or main+0x1a.
    /// With "-", read a stack trace from standard input; can be repeated
    #[arg(long = "where", value_name = "ADDRESS", conflicts_with_all = ["output_dir", "diff", "links"])]
    places: Vec<String>,

    /// Look for code that wastes time or loses precision, instead of writing a specification
    #[arg(long, conflicts_with_all = ["output_dir", "diff", "links", "places", "data"])]
    bottlenecks: bool,

    /// Like --bottlenecks, and show where the time went according to a profiler: the output of
    /// 'perf script', folded stacks, or addresses with a count; "-" reads standard input
    #[arg(long, value_name = "FILE", conflicts_with_all = ["output_dir", "diff", "links", "places", "data"])]
    profile: Option<PathBuf>,

    /// Where the program started in memory, for --where and --profile with addresses of a running process
    #[arg(long, value_name = "ADDRESS", value_parser = parse_number)]
    loaded_at: Option<u64>,

    /// Fuse a live appsurface/surfacekit UI capture JSON snapshot into the extracted UI/UX model
    #[arg(long, value_name = "FILE")]
    ui_capture: Option<PathBuf>,

    /// Fuse a HAR 1.2 network capture (API endpoints, JSON schemas, HTML landmarks) into the model
    #[arg(long, value_name = "FILE")]
    har: Option<PathBuf>,

    /// Exit with code 1 when --diff detects breaking ABI, API, type, UI, or CLI/IPC changes
    #[arg(long, requires = "diff")]
    fail_on_breaking: bool,

    /// Run as a stdio Model Context Protocol (MCP) JSON-RPC server
    #[arg(long)]
    mcp: bool,

    /// Only write what a compressed setup file (CALC.EX_) contains to a file, or the files that
    /// PyInstaller packed into a program, or that are in an archive inside of it, to a directory
    #[arg(long, value_name = "PATH", conflicts_with_all = ["output", "output_dir", "diff", "links", "places", "data", "bottlenecks", "profile"])]
    unpack: Option<PathBuf>,

    /// Only write the icons, pointers, bitmaps, texts and other resources of a Windows program to a directory
    #[arg(long, value_name = "DIR", conflicts_with_all = ["output", "output_dir", "diff", "links", "places", "data", "bottlenecks", "profile", "unpack"])]
    resources: Option<PathBuf>,

    /// Treat the file as plain data
    #[arg(long)]
    data: bool,

    /// Number of worker processes [default: number of processors, at most 16]
    #[arg(short, long, value_name = "N")]
    jobs: Option<usize>,

    /// Give up on a function after this many seconds
    #[arg(long, value_name = "SECONDS", default_value_t = 120)]
    timeout: u64,

    /// Largest function to analyse, in instructions
    #[arg(long, value_name = "N", default_value_t = 100_000)]
    max_instructions: u32,

    /// Do not show progress
    #[arg(short, long)]
    quiet: bool,

    /// Report on standard error where the time went
    #[arg(long)]
    stats: bool,

    /// List the supported processors
    #[arg(long)]
    list_archs: bool,

    /// Show the licences of the components inside this program
    #[arg(long)]
    licenses: bool,
}

#[derive(ValueEnum, Clone, Copy, PartialEq)]
enum Format {
    /// SysML v2 textual notation
    #[value(alias = "sysml2")]
    Sysml,
    /// PlantUML: component, class and activity diagrams
    #[value(alias = "uml")]
    Plantuml,
    /// Mermaid: call graph, or control flow with a single --function
    Mermaid,
    /// Graphviz DOT architecture and call graph
    Dot,
    /// SARIF v2.1.0 diagnostic or diff report
    Sarif,
    /// Self-contained interactive HTML report
    Html,
    /// SysML v2 Systems Modeling API JSON payload
    #[value(name = "sysml-json")]
    SysmlJson,
    /// Canonical declarative UI/UX XML 1.0 markup
    #[value(name = "ui-xml")]
    UiXml,
    /// Slint (.slint) declarative UI programming language
    Slint,
    /// Qt QML (.qml) declarative UI language
    Qml,
    /// The complete model, for other tools
    Json,
    /// C-like pseudocode
    C,
}

#[derive(ValueEnum, Clone, Copy, PartialEq)]
enum Detail {
    /// Headers, sections, imports, exports, resources and protection flags; nothing is decompiled
    Structure,
    /// Structure, interfaces, types and call graph, without function bodies
    Interface,
    /// Everything, including the algorithm of every function
    Algorithm,
}

fn render(m: &ir::Model, f: Format) -> Result<String> {
    Ok(match f {
        Format::Sysml => emit::sysml::render(m),
        Format::Plantuml => emit::plantuml::render(m),
        Format::Mermaid => emit::mermaid::render(m),
        Format::Dot => emit::dot::render(m),
        Format::Sarif => emit::sarif::render_model(m),
        Format::Html => emit::html::render_model(m),
        Format::SysmlJson => emit::sysml_json::render(m),
        Format::UiXml => emit::ui_xml::render(m),
        Format::Slint => emit::slint::render(m),
        Format::Qml => emit::qml::render(m),
        Format::Json => serde_json::to_string_pretty(m)? + "\n",
        Format::C => emit::c::render(m),
    })
}

fn list_archs() -> Result<String> {
    let s = specs::Specs::open()?;
    let mut out = String::from("Short names:\n");
    for (a, id) in specs::Specs::aliases() {
        out += &format!("  {a:<12} {id}\n");
    }
    out += "\nAll processors:\n";
    for (id, l) in &s.languages {
        out += &format!("  {id:<32} {}{}\n", l.description, if l.deprecated { " (deprecated)" } else { "" });
    }
    Ok(out)
}

fn write_file(path: &Path, text: &str) -> Result<()> {
    std::fs::write(path, text).with_context(|| format!("cannot write '{}'", path.display()))
}

fn print(text: &str) -> Result<()> {
    match std::io::stdout().lock().write_all(text.as_bytes()) {
        // The reader has seen enough, as in `binspec x | head`.
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        r => Ok(r?),
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    if cli.list_archs {
        return print(&list_archs()?);
    }
    if cli.licenses {
        return print(include_str!("../THIRD-PARTY-LICENSES.txt"));
    }
    if cli.mcp {
        return mcp::serve_stdio();
    }
    let started = std::time::Instant::now();
    if cli.stats {
        stats::enable();
    }
    let done = |r: Result<()>| {
        if let Some(text) = stats::report(started.elapsed()) {
            eprint!("{text}");
        }
        r
    };
    if let (Some(to), Some(from)) = (&cli.unpack, &cli.binary) {
        let data = read_file(from)?;
        if let Some(p) = pyinstaller::find(&data) {
            let n = p.write(to)?;
            if !cli.quiet {
                eprintln!("{n} files written to '{}'", to.display());
            }
            return Ok(());
        }
        if !unpack::is_appimage(&data) {
            if let Some(a) = archive::find(&data) {
                let done = a.write(to)?;
                if !cli.quiet {
                    eprintln!("{done}");
                }
                return Ok(());
            }
        }
        let u = unpack::unpack(&data)?
            .with_context(|| format!("'{}' is neither a compressed setup file nor a program packed by PyInstaller or with an archive inside", from.display()))?;
        return std::fs::write(to, &u.data).with_context(|| format!("cannot write '{}'", to.display()));
    }
    if let (Some(to), Some(from)) = (&cli.resources, &cli.binary) {
        let data = read_file(from)?;
        let (data, _) = unpack::open(&data, cli.member.as_deref())?;
        if resources::export(&data, to)? == 0 {
            anyhow::bail!("'{}' has no resources", from.display());
        }
        return Ok(());
    }
    let mut frames = Vec::new();
    for place in &cli.places {
        if place == "-" {
            let mut trace = Vec::new();
            std::io::stdin().lock().read_to_end(&mut trace).context("cannot read the stack trace from standard input")?;
            frames.extend(whereis::read_trace(&String::from_utf8_lossy(&trace)));
        } else {
            frames.push(whereis::read_place(place).map_err(|e| anyhow::anyhow!("--where: {e}"))?);
        }
    }
    if frames.is_empty() && !cli.places.is_empty() {
        anyhow::bail!("standard input has no line with an address of a stack frame");
    }
    if cli.loaded_at.is_some() && cli.places.is_empty() && cli.profile.is_none() {
        anyhow::bail!("--loaded-at needs --where or --profile");
    }
    let samples = match cli.profile.as_deref() {
        None => None,
        Some(p) => {
            let mut raw = Vec::new();
            if p == Path::new("-") {
                std::io::stdin().lock().read_to_end(&mut raw).context("cannot read the profile from standard input")?;
            } else {
                raw = std::fs::read(p).with_context(|| format!("cannot read '{}'", p.display()))?;
            }
            Some(profile::read(&String::from_utf8_lossy(&raw)).with_context(|| format!("cannot use the profile '{}'", p.display()))?)
        }
    };
    let bottlenecks = cli.bottlenecks || samples.is_some();
    if bottlenecks && cli.detail != Detail::Algorithm {
        let detail = if cli.detail == Detail::Structure { "structure" } else { "interface" };
        anyhow::bail!("--detail {detail} leaves out the algorithms, which --bottlenecks and --profile are about");
    }
    let locate = !cli.places.is_empty() || bottlenecks;
    let path = cli.binary.unwrap();
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get()).min(16);
    let jobs = cli.jobs.unwrap_or(cores).max(1);
    let timeout = Duration::from_secs(cli.timeout.max(1));
    let cache_dir = cli.cache_dir.clone().or_else(|| cli.cache.then(cache::default_dir).flatten());
    let text = |p: &Path| p.to_str().map(String::from).context("the path is not valid Unicode");
    let build_model = |bin: &Path, pdb: Option<&Path>, dsym: Option<&Path>| -> Result<ir::Model> {
        let data = read_file(bin)?;
        let full = std::path::absolute(bin)?;
        let bin_sha = sha256(&data);
        let cache_key = cache_dir.as_ref().map(|_| {
            cache::CacheKey {
                binary_sha256: &bin_sha,
                pdb_sha256: pdb.and_then(cache::file_sha256),
                dsym_sha256: dsym.and_then(cache::file_sha256),
                svd_sha256: cli.svd.as_deref().and_then(cache::file_sha256),
                arch: cli.arch.as_deref(),
                base: cli.base,
                entries: &cli.entries,
                slice: cli.slice.as_deref(),
                member: cli.member.as_deref(),
                max_insns: cli.max_instructions,
                max_functions: if cli.detail == Detail::Structure { 0 } else { cli.max_functions },
                only: &cli.functions,
                interface_only: cli.detail != Detail::Algorithm,
                data_only: cli.data,
                skip_runtime: cli.skip_runtime,
                scan_prologues: cli.scan_prologues,
                bundle: cli.bundle,
                redact_secrets: cli.redact_secrets,
                ui_capture_sha256: cli.ui_capture.as_deref().and_then(cache::file_sha256),
                har_sha256: cli.har.as_deref().and_then(cache::file_sha256),
                locate,
            }
            .digest()
        });
        if let (Some(dir), Some(key)) = (&cache_dir, &cache_key) {
            if let Some(hit) = cache::get(dir, key) {
                return Ok(hit);
            }
        }
        let options = analyze::Options {
            job: engine::Job {
                path: text(&full)?,
                pdb: pdb.map(|p| text(&std::path::absolute(p)?)).transpose()?,
                dsym: dsym.map(|p| text(&std::path::absolute(p)?)).transpose()?,
                svd: cli.svd.as_deref().map(|p| text(&std::path::absolute(p)?)).transpose()?,
                snapshot: None,
                in_process: false,
                sha256: bin_sha,
                arch: cli.arch.clone(),
                base: cli.base,
                entries: cli.entries.clone(),
                slice: cli.slice.clone(),
                member: cli.member.clone(),
                scan_prologues: cli.scan_prologues,
                max_insns: cli.max_instructions,
                measure: cli.stats,
                locate,
            },
            jobs,
            timeout,
            max_functions: if cli.detail == Detail::Structure { 0 } else { cli.max_functions },
            only: cli.functions.clone(),
            interface_only: cli.detail != Detail::Algorithm,
            data_only: cli.data,
            skip_runtime: cli.skip_runtime,
            bundle: cli.bundle,
            fn_cache_dir: cache_dir.clone(),
            quiet: cli.quiet,
        };
        let mut model = analyze::analyze(&data, &options)?;
        if let Some(cap_path) = cli.ui_capture.as_deref() {
            let cap_txt = std::fs::read_to_string(cap_path)
                .with_context(|| format!("cannot read --ui-capture '{}'", cap_path.display()))?;
            capture::merge_ui_capture(&mut model, &cap_txt)?;
        }
        if let Some(har_path) = cli.har.as_deref() {
            let har_txt = std::fs::read_to_string(har_path)
                .with_context(|| format!("cannot read --har '{}'", har_path.display()))?;
            capture::merge_har(&mut model, &har_txt)?;
        }
        if cli.redact_secrets {
            let n = redact::redact_model(&mut model);
            if n > 0 {
                model.diagnostics.push(format!("redacted {n} secret occurrence(s) via --redact-secrets"));
            }
        }
        if let (Some(dir), Some(key)) = (&cache_dir, &cache_key) {
            let _ = cache::put(dir, key, &model);
        }
        Ok(model)
    };
    let model = build_model(&path, cli.pdb.as_deref(), cli.dsym.as_deref())?;
    if locate {
        let data = read_file(&path)?;
        let (data, _) = unpack::open(&data, cli.member.as_deref())?;
        let file = whereis::File {
            data: &data,
            path: &text(&path)?,
            options: image::LoadOptions {
                arch: cli.arch.as_deref(),
                base: cli.base,
                entries: &cli.entries,
                slice: cli.slice.as_deref(),
                member: cli.member.as_deref(),
                scan_prologues: cli.scan_prologues,
            },
            pdb: cli.pdb.as_deref().and_then(Path::to_str),
            dsym: cli.dsym.as_deref().and_then(Path::to_str),
            loaded_at: cli.loaded_at,
        };
        let out = if bottlenecks {
            let report = profile::report(&model, &file, samples)?;
            match cli.format {
                Format::Json => serde_json::to_string_pretty(&report)? + "\n",
                Format::Sarif => emit::sarif::render_bottlenecks(&report),
                _ => profile::render(&report),
            }
        } else {
            let places = whereis::find(&model, &file, &frames)?;
            match cli.format {
                Format::Json => serde_json::to_string_pretty(&places)? + "\n",
                _ => whereis::render(&places),
            }
        };
        return done(match cli.output {
            Some(p) => write_file(&p, &out),
            None => print(&out),
        });
    }
    if !cli.links.is_empty() {
        let mut owned_models: Vec<(String, ir::Model)> = Vec::with_capacity(1 + cli.links.len());
        let primary_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("primary").to_string();
        owned_models.push((primary_name, model));
        for lp in &cli.links {
            let lname = lp.file_name().and_then(|n| n.to_str()).unwrap_or("module").to_string();
            let lm = build_model(lp, None, None)?;
            owned_models.push((lname, lm));
        }
        let refs: Vec<(String, &ir::Model)> = owned_models.iter().map(|(n, m)| (n.clone(), m)).collect();
        let sys = system::link_models(&refs);
        if let Some(dir) = cli.output_dir {
            std::fs::create_dir_all(&dir).with_context(|| format!("cannot create '{}'", dir.display()))?;
            write_file(&dir.join("system.sysml"), &system::render_sysml(&sys))?;
            write_file(&dir.join("system.dot"), &system::render_dot(&sys))?;
            write_file(&dir.join("system.html"), &system::render_html(&sys))?;
            write_file(&dir.join("system.json"), &(serde_json::to_string_pretty(&sys)? + "\n"))?;
            return Ok(());
        }
        let out = match cli.format {
            Format::Json => serde_json::to_string_pretty(&sys)? + "\n",
            Format::Dot => system::render_dot(&sys),
            Format::Html => system::render_html(&sys),
            _ => system::render_sysml(&sys),
        };
        return match cli.output {
            Some(p) => write_file(&p, &out),
            None => print(&out),
        };
    }
    if let Some(other) = cli.diff.as_deref() {
        let after = build_model(other, cli.diff_pdb.as_deref(), cli.diff_dsym.as_deref())?;
        let report = diff::compare(&model, &after);
        if let Some(dir) = cli.output_dir {
            std::fs::create_dir_all(&dir).with_context(|| format!("cannot create '{}'", dir.display()))?;
            write_file(&dir.join("diff.md"), &diff::render_markdown(&report))?;
            write_file(&dir.join("diff.json"), &(serde_json::to_string_pretty(&report)? + "\n"))?;
            write_file(&dir.join("diff.sarif"), &emit::sarif::render_diff(&report))?;
            write_file(&dir.join("diff.html"), &emit::html::render_diff(&report))?;
        } else {
            let out = match cli.format {
                Format::Json => serde_json::to_string_pretty(&report)? + "\n",
                Format::Sarif => emit::sarif::render_diff(&report),
                Format::Html => emit::html::render_diff(&report),
                _ => diff::render_markdown(&report),
            };
            match cli.output {
                Some(p) => write_file(&p, &out)?,
                None => print(&out)?,
            }
        }
        if cli.fail_on_breaking && report.breaking {
            anyhow::bail!("breaking drift detected ({} breaking change(s))", report.breaking_changes.len());
        }
        return Ok(());
    }
    if let Some(dir) = cli.output_dir {
        std::fs::create_dir_all(&dir).with_context(|| format!("cannot create '{}'", dir.display()))?;
        let stem = path.file_name().and_then(|n| n.to_str()).unwrap_or("binary");
        for (f, ext) in [
            (Format::Sysml, "sysml"),
            (Format::Plantuml, "puml"),
            (Format::Mermaid, "mmd"),
            (Format::Dot, "dot"),
            (Format::Sarif, "sarif"),
            (Format::Html, "html"),
            (Format::Json, "json"),
            (Format::C, "c"),
        ] {
            write_file(&dir.join(format!("{stem}.{ext}")), &render(&model, f)?)?;
        }
        if model.ui.is_some() {
            write_file(&dir.join(format!("{stem}.ui.xml")), &render(&model, Format::UiXml)?)?;
            write_file(&dir.join(format!("{stem}.slint")), &render(&model, Format::Slint)?)?;
            write_file(&dir.join(format!("{stem}.qml")), &render(&model, Format::Qml)?)?;
        }
        return done(Ok(()));
    }
    let out = {
        let _t = stats::phase("write output");
        render(&model, cli.format)?
    };
    done(match cli.output {
        Some(p) => write_file(&p, &out),
        None => print(&out),
    })
}

/// The file at `path`. Windows says "access denied" about a folder, which sends people looking for
/// permissions.
fn read_file(path: &Path) -> Result<Vec<u8>> {
    anyhow::ensure!(!path.is_dir(), "'{}' is a folder; binspec reads one file at a time", path.display());
    std::fs::read(path).with_context(|| format!("cannot read '{}'", path.display()))
}

fn main() -> ExitCode {
    let worker = std::env::args_os().nth(1).is_some_and(|a| a == "--internal-worker");
    // Reading back deeply nested programs needs more than the default stack of some systems.
    let main = if worker { engine::worker_main } else { run };
    let r = std::thread::Builder::new().stack_size(64 << 20).spawn(main).expect("thread").join();
    match r {
        Ok(Ok(())) => ExitCode::SUCCESS,
        Ok(Err(e)) => {
            eprintln!("binspec: {e:#}");
            ExitCode::FAILURE
        }
        Err(_) => ExitCode::FAILURE,
    }
}
