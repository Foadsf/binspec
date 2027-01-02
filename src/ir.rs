//! The specification model every output format is generated from. `--format json` prints it as is.
//!
//! Lists are sorted and nothing here depends on the host, the clock or the scheduling, so
//! equal inputs give byte-for-byte equal documents.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub const SCHEMA: &str = "binspec/1";

/// Read what this program wrote itself. A chain of fifty `else if` is nested deeper than what
/// `serde_json` accepts without being told. The caller has to have a large stack.
pub fn read_json<'a, T: Deserialize<'a>>(text: &'a [u8]) -> serde_json::Result<T> {
    let mut d = serde_json::Deserializer::from_slice(text);
    d.disable_recursion_limit();
    T::deserialize(&mut d)
}

/// Alias so `#[derive(Deserialize)]` does not infer a `'de: 'static` bound on `deserialize_with`.
pub(crate) type StaticStr = &'static str;

fn hex<S: Serializer>(v: &u64, s: S) -> Result<S::Ok, S::Error> {
    s.collect_str(&format_args!("{v:#x}"))
}

fn de_hex<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    let s = String::deserialize(d)?;
    if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).map_err(serde::de::Error::custom)
    } else {
        s.parse::<u64>().map_err(serde::de::Error::custom)
    }
}

fn hex_list<S: Serializer>(v: &[u64], s: S) -> Result<S::Ok, S::Error> {
    s.collect_seq(v.iter().map(|a| format!("{a:#x}")))
}

fn de_hex_list<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u64>, D::Error> {
    let list = Vec::<String>::deserialize(d)?;
    list.into_iter()
        .map(|s| {
            if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                u64::from_str_radix(h, 16).map_err(serde::de::Error::custom)
            } else {
                s.parse::<u64>().map_err(serde::de::Error::custom)
            }
        })
        .collect()
}

pub(crate) fn de_static<'de, D: Deserializer<'de>>(d: D) -> Result<&'static str, D::Error> {
    let s = String::deserialize(d)?;
    Ok(match s.as_str() {
        "binspec/1" => "binspec/1",
        "little" => "little",
        "big" => "big",
        "unspecified" => "unspecified",
        "code" => "code",
        "data" => "data",
        "read_only_data" => "read_only_data",
        "strings" => "strings",
        "uninitialized_data" => "uninitialized_data",
        "thread_local" => "thread_local",
        "debug" => "debug",
        "linker" => "linker",
        "note" => "note",
        "metadata" => "metadata",
        "other" => "other",
        "function" => "function",
        "struct" => "struct",
        "union" => "union",
        "enum" => "enum",
        "complete" => "complete",
        "partial" => "partial",
        "failed" => "failed",
        "symbol" => "symbol",
        "entry_point" => "entry_point",
        "export" => "export",
        "unwind_table" => "unwind_table",
        "init_array" => "init_array",
        "init_section" => "init_section",
        "debug_info" => "debug_info",
        "vector_table" => "vector_table",
        "blob_start" => "blob_start",
        "call_or_pointer" => "call_or_pointer",
        "user_entry" => "user_entry",
        "compiler_helper" => "compiler_helper",
        "function_starts" => "function_starts",
        "wasm" => "wasm",
        "jvm" => "jvm",
        "dotnet" => "dotnet",
        "vtable" => "vtable",
        "prologue" => "prologue",
        "dwarf" => "dwarf",
        "pdb" => "pdb",
        "symbol_parameters" => "symbol_parameters",
        "guessed" => "guessed",
        "none" => "none",
        "read" => "read",
        "write" => "write",
        "read_write" => "read_write",
        "-" => "-",
        "+" => "+",
        "!" => "!",
        "~" => "~",
        "*" => "*",
        "/" => "/",
        "%" => "%",
        "<<" => "<<",
        ">>" => ">>",
        "&" => "&",
        "|" => "|",
        "^" => "^",
        "==" => "==",
        "!=" => "!=",
        "<" => "<",
        "<=" => "<=",
        ">" => ">",
        ">=" => ">=",
        "&&" => "&&",
        "||" => "||",
        _ => Box::leak(s.into_boxed_str()),
    })
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn default_signature_from() -> StaticStr {
    "guessed"
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Model {
    #[serde(deserialize_with = "de_static")]
    pub schema: StaticStr,
    pub generator: String,
    pub sha256: String,
    pub size: u64,
    /// executable, shared_library, relocatable_object, raw_code, archive or data
    pub kind: String,
    pub format: String,
    pub os: String,
    pub architecture: String,
    pub bits: u32,
    #[serde(deserialize_with = "de_static")]
    pub endianness: StaticStr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub processor_specification: Option<String>,
    pub stripped: bool,
    #[serde(serialize_with = "hex_list", deserialize_with = "de_hex_list")]
    pub entry_points: Vec<u64>,
    /// Limits of this analysis that a reader has to know about.
    #[serde(default)]
    pub diagnostics: Vec<String>,
    #[serde(default)]
    pub libraries: Vec<String>,
    #[serde(default)]
    pub sections: Vec<Section>,
    #[serde(default)]
    pub imports: Vec<Import>,
    #[serde(default)]
    pub exports: Vec<Export>,
    #[serde(default)]
    pub types: Vec<TypeDef>,
    /// Read-only tables the functions refer to.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub constants: Vec<Constant>,
    /// Read-only text that no function names directly; tables may lead to it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub strings: Vec<StringRef>,
    /// Global variables the functions refer to.
    #[serde(default)]
    pub globals: Vec<GlobalVariable>,
    #[serde(default)]
    pub functions: Vec<Function>,
    /// Recovered C++ virtual method tables (Itanium `_ZTV*` / MSVC `??_7*`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vtables: Vec<Vtable>,
    /// Decoded `ioctl` requests sent by the program.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ioctls: Vec<Ioctl>,
    /// Device files (`/dev/...`) opened with a constant path.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<Device>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<Member>,
    /// Extracted TUI/GUI user interface and UX interaction model, when UI evidence is present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui: Option<UiModel>,
    /// Discovered programmatic, CLI, scripting, plugin, IPC, and network surfaces, plus UI observability.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub surfaces: Option<AppSurfaces>,
    /// Binary hardening mitigations and AST-level security audit findings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<SecurityAudit>,
    /// Detected cryptographic constants, embedded certificates, and Protobuf schemas.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocols: Option<ProtocolArtifacts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<BlobProfile>,
    /// What the program carries besides code: texts, pictures, pointers, version information.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<Resource>,
    /// The pages of a help file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub help: Option<HelpBook>,
    /// Which instructions the functions and their statements come from. Only for `--where`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub code_map: Vec<CodeMap>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct CodeMap {
    /// Address of the function.
    #[serde(serialize_with = "hex", deserialize_with = "de_hex")]
    pub function: u64,
    /// Its instructions, as (start, end) of every piece.
    pub ranges: Vec<(u64, u64)>,
    /// Address of an instruction, and the statement it belongs to: its position in the body, see [`statement`].
    pub statements: Vec<(u64, u32)>,
    /// Instructions that multiply and add with a single rounding.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fused: Vec<u64>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Section {
    pub name: String,
    #[serde(serialize_with = "hex", deserialize_with = "de_hex")]
    pub address: u64,
    pub size: u64,
    #[serde(deserialize_with = "de_static")]
    pub kind: StaticStr,
    pub writable: bool,
    pub executable: bool,
    pub entropy: f64,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Import {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub library: Option<String>,
    pub name: String,
    #[serde(deserialize_with = "de_static")]
    pub kind: StaticStr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub demangled: Option<String>,
    /// Known C signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub returns: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parameters: Vec<String>,
    /// Number of arguments, counting those of the call sites.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arity: Option<usize>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Export {
    pub name: String,
    #[serde(serialize_with = "hex", deserialize_with = "de_hex")]
    pub address: u64,
    #[serde(deserialize_with = "de_static")]
    pub kind: StaticStr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Resource {
    /// "string", "icon", "cursor", "bitmap", "font", "version", "rcdata", or the name of another type
    pub kind: String,
    /// Number or name the program asks for it by.
    pub name: String,
    pub size: u64,
    /// The text itself, or for pictures the sizes and colours that there are.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct HelpBook {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copyright: Option<String>,
    pub topics: Vec<HelpTopic>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct HelpTopic {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Words of the index that lead here.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keywords: Vec<String>,
    pub text: String,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Member {
    pub name: String,
    pub size: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct VtableSlot {
    pub slot: usize,
    pub function: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct VtablePart {
    #[serde(serialize_with = "hex", deserialize_with = "de_hex")]
    pub address: u64,
    pub offset_to_top: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub slots: Vec<VtableSlot>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct Vtable {
    pub class: String,
    #[serde(serialize_with = "hex", deserialize_with = "de_hex")]
    pub address: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bases: Vec<String>,
    pub methods: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parts: Vec<VtablePart>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Ioctl {
    #[serde(serialize_with = "hex", deserialize_with = "de_hex")]
    pub request: u64,
    #[serde(deserialize_with = "de_static")]
    pub direction: StaticStr,
    #[serde(rename = "type")]
    pub ty: String,
    pub number: u8,
    pub size: u32,
    pub functions: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Device {
    pub path: String,
    pub functions: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Constant {
    #[serde(serialize_with = "hex", deserialize_with = "de_hex")]
    pub address: u64,
    /// Bytes up to the next table or the end of the section.
    pub size: u64,
    /// The first bytes, in hexadecimal.
    pub bytes: String,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct GlobalVariable {
    pub name: String,
    #[serde(serialize_with = "hex", deserialize_with = "de_hex")]
    pub address: u64,
    #[serde(rename = "type")]
    pub ty: String,
    /// Its first bytes in the file, in hexadecimal; absent when it starts as zero.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial: Option<String>,
}

/// A data type described by debug information.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct TypeDef {
    pub name: String,
    #[serde(deserialize_with = "de_static")]
    pub kind: StaticStr,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<Field>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<(String, i64)>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Field {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
    pub offset: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Variable {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Function {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub demangled: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Recognized standard library or CRT pattern (when unnamed in stripped binaries).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recognized: Option<String>,
    #[serde(serialize_with = "hex", deserialize_with = "de_hex")]
    pub address: u64,
    pub size: u64,
    pub instructions: u64,
    pub cyclomatic_complexity: u64,
    /// How the function was found.
    #[serde(deserialize_with = "de_static")]
    pub found_by: StaticStr,
    #[serde(default, skip_serializing_if = "is_false")]
    pub entry_point: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub exported: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub never_returns: bool,
    /// complete, partial (see warnings) or failed
    #[serde(deserialize_with = "de_static")]
    pub recovery: StaticStr,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    pub returns: String,
    #[serde(default)]
    pub parameters: Vec<Variable>,
    /// Where the signature comes from: dwarf, pdb, wasm, jvm, dotnet, symbol, symbol_parameters or guessed.
    #[serde(default = "default_signature_from", deserialize_with = "de_static")]
    pub signature_from: StaticStr,
    /// True when this function looks like a wrapper around a call whose parameters cannot be known from this file.
    #[serde(default, skip_serializing_if = "is_false")]
    pub parameters_may_be_missing: bool,
    /// Signature according to debug information.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared: Option<Declared>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub locals: Vec<Variable>,
    /// Global variables this function refers to, with the type it uses them as.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub globals: Vec<Variable>,
    /// Internal functions this one calls.
    #[serde(default)]
    pub calls: Vec<String>,
    /// Imported functions this one calls.
    #[serde(default)]
    pub uses: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub calls_through_pointers: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub strings: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub body: Vec<Stmt>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Declared {
    pub name: String,
    pub returns: String,
    #[serde(default)]
    pub parameters: Vec<Variable>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub locals: Vec<Variable>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inlined: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Stmt {
    Assign { target: Expr, value: Expr },
    Call(Call),
    If { condition: Expr, then: Vec<Stmt>, otherwise: Vec<Stmt> },
    While { condition: Expr, body: Vec<Stmt> },
    DoWhile { body: Vec<Stmt>, condition: Expr },
    Switch { value: Expr, cases: Vec<Case> },
    Return(Option<Expr>),
    Break,
    Continue,
    Goto(String),
    Label(String),
    /// Text that could not be interpreted; kept verbatim.
    Raw(String),
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Case {
    /// Empty for the default case.
    #[serde(default)]
    pub values: Vec<Expr>,
    #[serde(default)]
    pub body: Vec<Stmt>,
    /// Control continues in the next case.
    #[serde(default, skip_serializing_if = "is_false")]
    pub falls_through: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Call {
    pub target: Target,
    #[serde(default)]
    pub arguments: Vec<Expr>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Target {
    Function(String),
    Import(String),
    /// Processor or decompiler primitive, such as a system call or CONCAT44.
    Primitive(String),
    Pointer(Box<Expr>),
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Expr {
    Var(String),
    Global(String),
    /// Address of a function.
    Function(String),
    Int(String),
    Real(String),
    Text(String),
    Bool(bool),
    Unary { #[serde(deserialize_with = "de_static")] op: StaticStr, value: Box<Expr> },
    Binary { #[serde(deserialize_with = "de_static")] op: StaticStr, left: Box<Expr>, right: Box<Expr> },
    Call(Box<Call>),
    Deref(Box<Expr>),
    AddressOf(Box<Expr>),
    Index { base: Box<Expr>, index: Box<Expr> },
    Field { base: Box<Expr>, field: String, arrow: bool },
    /// Bytes `offset .. offset + size` of a wider value.
    Part { base: Box<Expr>, offset: u32, size: u32 },
    Cast { to: String, value: Box<Expr> },
    Choose { condition: Box<Expr>, then: Box<Expr>, otherwise: Box<Expr> },
    /// Statements that run before the value is taken (C's comma operator).
    After { first: Vec<Stmt>, value: Box<Expr> },
    Raw(String),
}

#[derive(Serialize, Deserialize, Clone)]
pub struct BlobProfile {
    pub entropy: f64,
    #[serde(default)]
    pub regions: Vec<Region>,
    #[serde(default)]
    pub signatures: Vec<Signature>,
    #[serde(default)]
    pub strings: Vec<StringRef>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Region {
    #[serde(serialize_with = "hex", deserialize_with = "de_hex")]
    pub offset: u64,
    pub size: u64,
    pub entropy: f64,
    pub class: String,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Signature {
    #[serde(serialize_with = "hex", deserialize_with = "de_hex")]
    pub offset: u64,
    pub format: String,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct StringRef {
    #[serde(serialize_with = "hex", deserialize_with = "de_hex")]
    pub address: u64,
    pub value: String,
}

fn default_observability() -> String {
    "observed".into()
}

/// Platform- and framework-independent UI/UX model recovered from binary resources,
/// embedded markup, binary UI containers, bundle artifacts, imperative GUI/TUI calls,
/// terminal control sequences, and optional live UI/HAR captures.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct UiModel {
    /// "gui", "tui", "hybrid", or "cli"
    pub kind: String,
    /// Three-valued observability: "observed", "partial", "opaque_runtime", or "none_confirmed"
    #[serde(default = "default_observability", skip_serializing_if = "String::is_empty")]
    pub observability: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observability_notes: Vec<String>,
    /// Authoritative fabric: "gui", "tui", "cli", or "hybrid"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fabric: Option<String>,
    /// Application UI model: "win32", "winui3", "uwp", "packaged-win32", "wpf", "winforms",
    /// "electron", "chromium", "gtk", "qt", "apple", "android", etc.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_model: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub frameworks: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub views: Vec<UiView>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub menus: Vec<UiMenu>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shortcuts: Vec<UiShortcut>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<UiEvent>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transitions: Vec<UiTransition>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub styles: Vec<UiStyle>,
    /// Stable structural landmarks (CSS/DOM selectors or view anchors) recovered from HTML/WebView/HAR.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub landmarks: Vec<String>,
}

/// Application-wide interface and automation surface inventory (inspired by appsurface/surfacekit/har2api).
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct AppSurfaces {
    /// Authoritative application fabric: "gui", "tui", "cli", "hybrid", "library", "firmware", "data", or "unknown"
    pub fabric: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pe_subsystem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_model_evidence: Option<String>,
    /// Three-valued UI observability: "observed", "partial", "opaque_runtime", or "none_confirmed"
    pub ui_observability: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ui_observability_reasons: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli: Option<CliSurface>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scripting_engines: Vec<ScriptingEngine>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub plugin_loaders: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub plugin_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipc_protocols: Vec<IpcSurface>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub network_endpoints: Vec<NetworkEndpoint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bundle_artifacts: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct CliSurface {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flags: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notable_flags: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subcommands: Vec<String>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub exit_codes: std::collections::BTreeMap<i32, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub execution_aliases: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cli_siblings: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ScriptingEngine {
    pub language: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct IpcSurface {
    pub protocol: String,
    pub evidence: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct NetworkEndpoint {
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    pub path: String,
    /// "static_strings" or "har_capture"
    pub source: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auth_headers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_shape: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_shape: Option<String>,
}

/// Binary hardening posture and semantic security findings (feeds SARIF v2.1.0 & HTML).
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct SecurityAudit {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardening: Option<HardeningInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<SecurityFinding>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct HardeningInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pie: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nx: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relro: Option<String>,
    /// Whether functions in the file check their stack, those of a library linked into it included.
    /// Missing if that cannot be told.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack_canary: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cfg: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fortify: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rwx_sections: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SecurityFinding {
    /// Rule ID: "BSSEC001".."BSSEC006"
    pub rule_id: String,
    /// "error", "warning", or "note"
    pub severity: String,
    pub category: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
}

/// Cryptographic constants, embedded X.509 certificates, and Protobuf wire descriptors.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct ProtocolArtifacts {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub crypto: Vec<CryptoConstant>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub certificates: Vec<CertificateInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protobufs: Vec<ProtobufSchema>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CryptoConstant {
    pub algorithm: String,
    pub kind: String,
    #[serde(serialize_with = "hex", deserialize_with = "de_hex")]
    pub offset: u64,
    /// complete table, or constant only for values too short to prove that the cipher is there.
    #[serde(default)]
    pub evidence: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CertificateInfo {
    pub kind: String,
    #[serde(serialize_with = "hex", deserialize_with = "de_hex")]
    pub offset: u64,
    pub bytes: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ProtobufSchema {
    pub file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub messages: Vec<ProtobufMessage>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ProtobufMessage {
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<ProtobufField>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ProtobufField {
    pub number: u32,
    pub name: String,
    pub ty: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct UiRect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
    /// "px", "dlu", "cells", or "pt"
    pub units: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct UiView {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// "window", "dialog", "screen", "panel", "page", "popup", or "overlay"
    pub kind: String,
    /// Extraction provenance: "pe_resource", "embedded_xml", "embedded_qml", "embedded_html", "imperative_ir", "tui_ncurses", "tui_ansi"
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub framework: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builder_function: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bounds: Option<UiRect>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub widgets: Vec<UiWidget>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct UiWidget {
    pub id: String,
    /// Semantic role: "window", "dialog", "panel", "group", "box", "grid", "button", "checkbox",
    /// "radio", "text_input", "textarea", "label", "list", "table", "tree", "combo", "slider",
    /// "progress", "tab", "menu", "menu_item", "separator", "toolbar", "status_bar", "canvas",
    /// "image", "link", "scrollbar", "custom"
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub framework_class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bounds: Option<UiRect>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub properties: std::collections::BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<UiEvent>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<UiWidget>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct UiMenu {
    pub id: String,
    pub name: String,
    pub source: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<UiMenuItem>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct UiMenuItem {
    pub label: String,
    /// The key that chooses this item in an open menu, or together with Alt in a menu bar.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mnemonic: Option<String>,
    /// Text on the right, state and other traits: "checked", "grayed", "help", "column".
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub traits: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shortcut: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub separator: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<UiMenuItem>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct UiShortcut {
    pub keys: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct UiEvent {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub widget_id: Option<String>,
    pub trigger: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_function: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct UiTransition {
    pub from_view: String,
    pub to_view: String,
    pub trigger: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via_function: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct UiStyle {
    pub name: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub attributes: std::collections::BTreeMap<String, String>,
}

impl Model {
    pub fn title(&self) -> String {
        format!("{} {} ({})", self.format, self.kind.replace('_', " "), self.architecture)
    }
}

/// The lists of statements directly inside of a statement, in the order of the text.
fn blocks(s: &Stmt) -> Vec<&[Stmt]> {
    match s {
        Stmt::If { then, otherwise, .. } => vec![then, otherwise],
        Stmt::While { body, .. } | Stmt::DoWhile { body, .. } => vec![body],
        Stmt::Switch { cases, .. } => cases.iter().map(|c| c.body.as_slice()).collect(),
        _ => Vec::new(),
    }
}

/// Statement number `n`, counting from zero in the order of the text, those inside of others included.
pub fn statement(body: &[Stmt], n: u32) -> Option<&Stmt> {
    fn find<'a>(body: &'a [Stmt], left: &mut u32) -> Option<&'a Stmt> {
        for s in body {
            if *left == 0 {
                return Some(s);
            }
            *left -= 1;
            if let Some(found) = blocks(s).into_iter().find_map(|b| find(b, left)) {
                return Some(found);
            }
        }
        None
    }
    find(body, &mut { n })
}

/// True for pointers to types wider than one byte (or pointer-to-pointer), such as `int32_t *` or `char **`.
pub fn is_wide_pointer(ty: &str) -> bool {
    let t = ty.trim();
    if !t.contains('*') {
        return false;
    }
    let Some(base) = t.strip_suffix('*') else { return true };
    if base.contains('*') {
        return true;
    }
    let base = base
        .trim()
        .trim_start_matches("const ")
        .trim_start_matches("volatile ")
        .trim_start_matches("restrict ")
        .trim_end_matches(" const")
        .trim();
    !matches!(
        base,
        "void" | "char" | "signed char" | "unsigned char" | "int8_t" | "uint8_t" | "int1" | "uint1" | "byte" | "undefined" | "undefined1" | "xunknown1"
    )
}

/// What a number means at a certain place in an expression, for telling addresses from plain numbers.
#[derive(Clone, Copy, Default)]
pub struct AddrPlace {
    /// It can be an address. Not so in bit operations, products, indices and narrow casts.
    pub possible: bool,
    /// It can be nothing else: it is dereferenced, called or cast to a pointer.
    pub pointer: bool,
    /// It is an operand of `+` or `-`, so an address must count in bytes: `(char *)&g`.
    pub bytes: bool,
    /// It is compared with something, like the end of an array in a loop.
    pub compared: bool,
}

impl AddrPlace {
    const NUMBER: AddrPlace = AddrPlace { possible: false, pointer: false, bytes: false, compared: false };
    const VALUE: AddrPlace = AddrPlace { possible: true, ..AddrPlace::NUMBER };
    const POINTER: AddrPlace = AddrPlace { pointer: true, ..AddrPlace::VALUE };
}
/// Visit every statement and expression, outermost first.
pub fn walk(stmts: &mut [Stmt], on_expr: &mut dyn FnMut(&mut Expr), on_call: &mut dyn FnMut(&mut Call)) {
    walk_with(stmts, &mut |e, _, _| {
        on_expr(e);
        false
    }, on_call);
}

/// Gets an expression, whether it is a plain value (not inside arithmetic, bitwise, ordered comparison,
/// dereference, indexing, or a wide-pointer cast) and what a number means there. `true`: do not look inside.
pub type VisitExpr<'a> = dyn FnMut(&mut Expr, bool, AddrPlace) -> bool + 'a;

/// Like [`walk`], also telling where each expression stands.
pub fn walk_with(stmts: &mut [Stmt], on_expr: &mut VisitExpr, on_call: &mut dyn FnMut(&mut Call)) {
    for s in stmts {
        match s {
            Stmt::Assign { target, value } => {
                walk_expr_with(target, false, AddrPlace::NUMBER, on_expr, on_call);
                walk_expr_with(value, true, AddrPlace::VALUE, on_expr, on_call);
            }
            Stmt::Call(c) => walk_call_with(c, on_expr, on_call),
            Stmt::If { condition, then, otherwise } => {
                walk_expr_with(condition, true, AddrPlace::VALUE, on_expr, on_call);
                walk_with(then, on_expr, on_call);
                walk_with(otherwise, on_expr, on_call);
            }
            Stmt::While { condition, body } | Stmt::DoWhile { body, condition } => {
                walk_expr_with(condition, true, AddrPlace::VALUE, on_expr, on_call);
                walk_with(body, on_expr, on_call);
            }
            Stmt::Switch { value, cases } => {
                walk_expr_with(value, true, AddrPlace::NUMBER, on_expr, on_call);
                for c in cases {
                    walk_with(&mut c.body, on_expr, on_call);
                }
            }
            Stmt::Return(Some(e)) => walk_expr_with(e, true, AddrPlace::VALUE, on_expr, on_call),
            _ => {}
        }
    }
}

fn walk_call_with(c: &mut Call, on_expr: &mut VisitExpr, on_call: &mut dyn FnMut(&mut Call)) {
    on_call(c);
    if let Target::Pointer(p) = &mut c.target {
        walk_expr_with(p, false, AddrPlace::POINTER, on_expr, on_call);
    }
    for a in &mut c.arguments {
        walk_expr_with(a, true, AddrPlace::VALUE, on_expr, on_call);
    }
}

pub fn walk_expr(e: &mut Expr, on_expr: &mut dyn FnMut(&mut Expr), on_call: &mut dyn FnMut(&mut Call)) {
    walk_expr_with(e, true, AddrPlace::VALUE, &mut |e, _, _| {
        on_expr(e);
        false
    }, on_call);
}

fn walk_expr_with(e: &mut Expr, plain: bool, at: AddrPlace, on_expr: &mut VisitExpr, on_call: &mut dyn FnMut(&mut Call)) {
    if on_expr(e, plain, at) {
        return;
    }
    match e {
        Expr::Unary { value, .. } => walk_expr_with(value, false, AddrPlace::NUMBER, on_expr, on_call),
        Expr::Deref(value) => walk_expr_with(value, false, AddrPlace::POINTER, on_expr, on_call),
        Expr::AddressOf(v) => walk_expr_with(v, plain, at, on_expr, on_call),
        Expr::Cast { to, value } => {
            let narrow = matches!(to.as_str(), "float" | "double" | "bool" | "char" | "int8_t" | "uint8_t" | "int16_t" | "uint16_t");
            let inner = if to.ends_with('*') || to.contains("(*") {
                AddrPlace { compared: at.compared, ..AddrPlace::POINTER }
            } else if !at.possible || narrow {
                AddrPlace::NUMBER
            } else {
                AddrPlace { bytes: false, ..at }
            };
            walk_expr_with(value, plain && !is_wide_pointer(to), inner, on_expr, on_call);
        }
        Expr::Field { base, .. } | Expr::Part { base, .. } => walk_expr_with(base, false, AddrPlace::NUMBER, on_expr, on_call),
        Expr::Binary { op, left, right } => {
            let sum = AddrPlace { possible: true, bytes: true, compared: false, ..at };
            let side = AddrPlace { compared: true, ..AddrPlace::VALUE };
            let (p, l, r) = match *op {
                "+" => (false, sum, sum),
                "-" => (false, sum, AddrPlace::NUMBER),
                "==" | "!=" => (plain, side, side),
                "<" | "<=" | ">" | ">=" => (false, side, side),
                "&&" | "||" => (true, AddrPlace::NUMBER, AddrPlace::NUMBER),
                _ => (false, AddrPlace::NUMBER, AddrPlace::NUMBER),
            };
            walk_expr_with(left, p, l, on_expr, on_call);
            walk_expr_with(right, p, r, on_expr, on_call);
        }
        Expr::Index { base, index } => {
            walk_expr_with(base, false, AddrPlace::POINTER, on_expr, on_call);
            walk_expr_with(index, false, AddrPlace::NUMBER, on_expr, on_call);
        }
        Expr::Choose { condition, then, otherwise } => {
            walk_expr_with(condition, true, AddrPlace::NUMBER, on_expr, on_call);
            walk_expr_with(then, plain, at, on_expr, on_call);
            walk_expr_with(otherwise, plain, at, on_expr, on_call);
        }
        Expr::After { first, value } => {
            walk_with(first, on_expr, on_call);
            walk_expr_with(value, plain, at, on_expr, on_call);
        }
        Expr::Call(c) => walk_call_with(c, on_expr, on_call),
        _ => {}
    }
}

/// Read-only visitor for statements and expressions (avoids cloning ASTs).
pub fn walk_ref(stmts: &[Stmt], on_expr: &mut dyn FnMut(&Expr), on_call: &mut dyn FnMut(&Call)) {
    for s in stmts {
        match s {
            Stmt::Assign { target, value } => {
                walk_expr_ref(target, on_expr, on_call);
                walk_expr_ref(value, on_expr, on_call);
            }
            Stmt::Call(c) => walk_call_ref(c, on_expr, on_call),
            Stmt::If { condition, then, otherwise } => {
                walk_expr_ref(condition, on_expr, on_call);
                walk_ref(then, on_expr, on_call);
                walk_ref(otherwise, on_expr, on_call);
            }
            Stmt::While { condition, body } | Stmt::DoWhile { body, condition } => {
                walk_expr_ref(condition, on_expr, on_call);
                walk_ref(body, on_expr, on_call);
            }
            Stmt::Switch { value, cases } => {
                walk_expr_ref(value, on_expr, on_call);
                for c in cases {
                    walk_ref(&c.body, on_expr, on_call);
                }
            }
            Stmt::Return(Some(e)) => walk_expr_ref(e, on_expr, on_call),
            _ => {}
        }
    }
}

fn walk_call_ref(c: &Call, on_expr: &mut dyn FnMut(&Expr), on_call: &mut dyn FnMut(&Call)) {
    on_call(c);
    if let Target::Pointer(p) = &c.target {
        walk_expr_ref(p, on_expr, on_call);
    }
    for a in &c.arguments {
        walk_expr_ref(a, on_expr, on_call);
    }
}

pub fn walk_expr_ref(e: &Expr, on_expr: &mut dyn FnMut(&Expr), on_call: &mut dyn FnMut(&Call)) {
    on_expr(e);
    match e {
        Expr::Unary { value, .. } | Expr::Cast { value, .. } => walk_expr_ref(value, on_expr, on_call),
        Expr::Deref(v) | Expr::AddressOf(v) => walk_expr_ref(v, on_expr, on_call),
        Expr::Field { base, .. } | Expr::Part { base, .. } => walk_expr_ref(base, on_expr, on_call),
        Expr::Binary { left, right, .. } => {
            walk_expr_ref(left, on_expr, on_call);
            walk_expr_ref(right, on_expr, on_call);
        }
        Expr::Index { base, index } => {
            walk_expr_ref(base, on_expr, on_call);
            walk_expr_ref(index, on_expr, on_call);
        }
        Expr::Choose { condition, then, otherwise } => {
            walk_expr_ref(condition, on_expr, on_call);
            walk_expr_ref(then, on_expr, on_call);
            walk_expr_ref(otherwise, on_expr, on_call);
        }
        Expr::After { first, value } => {
            walk_ref(first, on_expr, on_call);
            walk_expr_ref(value, on_expr, on_call);
        }
        Expr::Call(c) => walk_call_ref(c, on_expr, on_call),
        _ => {}
    }
}
