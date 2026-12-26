//! The specification model every output format is generated from. `--format json` prints it as is.
//!
//! Lists are sorted and nothing here depends on the host, the clock or the scheduling, so
//! equal inputs give byte-for-byte equal documents.

use serde::{Serialize, Serializer};

pub const SCHEMA: &str = "binspec/1";

fn hex<S: Serializer>(v: &u64, s: S) -> Result<S::Ok, S::Error> {
    s.collect_str(&format_args!("{v:#x}"))
}

fn hex_list<S: Serializer>(v: &[u64], s: S) -> Result<S::Ok, S::Error> {
    s.collect_seq(v.iter().map(|a| format!("{a:#x}")))
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Serialize)]
pub struct Model {
    pub schema: &'static str,
    pub generator: String,
    pub sha256: String,
    pub size: u64,
    /// executable, shared_library, relocatable_object, raw_code, archive or data
    pub kind: String,
    pub format: String,
    pub os: String,
    pub architecture: String,
    pub bits: u32,
    pub endianness: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub processor_specification: Option<String>,
    pub stripped: bool,
    #[serde(serialize_with = "hex_list")]
    pub entry_points: Vec<u64>,
    /// Limits of this analysis that a reader has to know about.
    pub diagnostics: Vec<String>,
    pub libraries: Vec<String>,
    pub sections: Vec<Section>,
    pub imports: Vec<Import>,
    pub exports: Vec<Export>,
    pub types: Vec<TypeDef>,
    /// Read-only tables the functions refer to.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub constants: Vec<Constant>,
    /// Read-only text that no function names directly; tables may lead to it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub strings: Vec<StringRef>,
    /// Global variables the functions refer to.
    pub globals: Vec<GlobalVariable>,
    pub functions: Vec<Function>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<Member>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<BlobProfile>,
}

#[derive(Serialize)]
pub struct Section {
    pub name: String,
    #[serde(serialize_with = "hex")]
    pub address: u64,
    pub size: u64,
    pub kind: &'static str,
    pub writable: bool,
    pub executable: bool,
    pub entropy: f64,
}

#[derive(Serialize)]
pub struct Import {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub library: Option<String>,
    pub name: String,
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub demangled: Option<String>,
    /// Known C signature.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub returns: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub parameters: Vec<String>,
    /// Number of arguments, counting those of the call sites.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arity: Option<usize>,
}

#[derive(Serialize)]
pub struct Export {
    pub name: String,
    #[serde(serialize_with = "hex")]
    pub address: u64,
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function: Option<String>,
}

#[derive(Serialize)]
pub struct Member {
    pub name: String,
    pub size: u64,
}

#[derive(Serialize)]
pub struct Constant {
    #[serde(serialize_with = "hex")]
    pub address: u64,
    /// Bytes up to the next table or the end of the section.
    pub size: u64,
    /// The first bytes, in hexadecimal.
    pub bytes: String,
}

#[derive(Serialize)]
pub struct GlobalVariable {
    pub name: String,
    #[serde(serialize_with = "hex")]
    pub address: u64,
    #[serde(rename = "type")]
    pub ty: String,
    /// Its first bytes in the file, in hexadecimal; absent when it starts as zero.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initial: Option<String>,
}

/// A data type described by debug information.
#[derive(Serialize, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct TypeDef {
    pub name: String,
    pub kind: &'static str,
    pub size: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<Field>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<(String, i64)>,
}

#[derive(Serialize, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Field {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
    pub offset: u64,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Variable {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
}

#[derive(Serialize)]
pub struct Function {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub demangled: Option<String>,
    #[serde(serialize_with = "hex")]
    pub address: u64,
    pub size: u64,
    pub instructions: u64,
    pub cyclomatic_complexity: u64,
    /// How the function was found.
    pub found_by: &'static str,
    #[serde(skip_serializing_if = "is_false")]
    pub entry_point: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub exported: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub never_returns: bool,
    /// complete, partial (see warnings) or failed
    pub recovery: &'static str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    pub returns: String,
    pub parameters: Vec<Variable>,
    /// Signature according to debug information.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declared: Option<Declared>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub locals: Vec<Variable>,
    /// Global variables this function refers to, with the type it uses them as.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub globals: Vec<Variable>,
    /// Internal functions this one calls.
    pub calls: Vec<String>,
    /// Imported functions this one calls.
    pub uses: Vec<String>,
    #[serde(skip_serializing_if = "is_false")]
    pub calls_through_pointers: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub strings: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub body: Vec<Stmt>,
}

#[derive(Serialize, Clone)]
pub struct Declared {
    pub name: String,
    pub returns: String,
    pub parameters: Vec<Variable>,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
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

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Case {
    /// Empty for the default case.
    pub values: Vec<Expr>,
    pub body: Vec<Stmt>,
    /// Control continues in the next case.
    #[serde(skip_serializing_if = "is_false")]
    pub falls_through: bool,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Call {
    pub target: Target,
    pub arguments: Vec<Expr>,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Target {
    Function(String),
    Import(String),
    /// Processor or decompiler primitive, such as a system call or CONCAT44.
    Primitive(String),
    Pointer(Box<Expr>),
}

#[derive(Serialize, Clone, Debug, PartialEq)]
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
    Unary { op: &'static str, value: Box<Expr> },
    Binary { op: &'static str, left: Box<Expr>, right: Box<Expr> },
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

#[derive(Serialize)]
pub struct BlobProfile {
    pub entropy: f64,
    pub regions: Vec<Region>,
    pub signatures: Vec<Signature>,
    pub strings: Vec<StringRef>,
}

#[derive(Serialize)]
pub struct Region {
    #[serde(serialize_with = "hex")]
    pub offset: u64,
    pub size: u64,
    pub entropy: f64,
    pub class: String,
}

#[derive(Serialize)]
pub struct Signature {
    #[serde(serialize_with = "hex")]
    pub offset: u64,
    pub format: String,
}

#[derive(Serialize)]
pub struct StringRef {
    #[serde(serialize_with = "hex")]
    pub address: u64,
    pub value: String,
}

impl Model {
    pub fn title(&self) -> String {
        format!("{} {} ({})", self.format, self.kind.replace('_', " "), self.architecture)
    }
}

/// Visit every statement and expression, outermost first.
pub fn walk(stmts: &mut [Stmt], on_expr: &mut dyn FnMut(&mut Expr), on_call: &mut dyn FnMut(&mut Call)) {
    for s in stmts {
        match s {
            Stmt::Assign { target, value } => {
                walk_expr(target, on_expr, on_call);
                walk_expr(value, on_expr, on_call);
            }
            Stmt::Call(c) => walk_call(c, on_expr, on_call),
            Stmt::If { condition, then, otherwise } => {
                walk_expr(condition, on_expr, on_call);
                walk(then, on_expr, on_call);
                walk(otherwise, on_expr, on_call);
            }
            Stmt::While { condition, body } | Stmt::DoWhile { body, condition } => {
                walk_expr(condition, on_expr, on_call);
                walk(body, on_expr, on_call);
            }
            Stmt::Switch { value, cases } => {
                walk_expr(value, on_expr, on_call);
                for c in cases {
                    walk(&mut c.body, on_expr, on_call);
                }
            }
            Stmt::Return(Some(e)) => walk_expr(e, on_expr, on_call),
            _ => {}
        }
    }
}

fn walk_call(c: &mut Call, on_expr: &mut dyn FnMut(&mut Expr), on_call: &mut dyn FnMut(&mut Call)) {
    on_call(c);
    if let Target::Pointer(p) = &mut c.target {
        walk_expr(p, on_expr, on_call);
    }
    for a in &mut c.arguments {
        walk_expr(a, on_expr, on_call);
    }
}

pub fn walk_expr(e: &mut Expr, on_expr: &mut dyn FnMut(&mut Expr), on_call: &mut dyn FnMut(&mut Call)) {
    on_expr(e);
    match e {
        Expr::Unary { value, .. } | Expr::Cast { value, .. } => walk_expr(value, on_expr, on_call),
        Expr::Deref(v) | Expr::AddressOf(v) => walk_expr(v, on_expr, on_call),
        Expr::Field { base, .. } | Expr::Part { base, .. } => walk_expr(base, on_expr, on_call),
        Expr::Binary { left, right, .. } => {
            walk_expr(left, on_expr, on_call);
            walk_expr(right, on_expr, on_call);
        }
        Expr::Index { base, index } => {
            walk_expr(base, on_expr, on_call);
            walk_expr(index, on_expr, on_call);
        }
        Expr::Choose { condition, then, otherwise } => {
            walk_expr(condition, on_expr, on_call);
            walk_expr(then, on_expr, on_call);
            walk_expr(otherwise, on_expr, on_call);
        }
        Expr::After { first, value } => {
            walk(first, on_expr, on_call);
            walk_expr(value, on_expr, on_call);
        }
        Expr::Call(c) => walk_call(c, on_expr, on_call),
        _ => {}
    }
}
