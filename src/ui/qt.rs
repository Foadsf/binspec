//! Windows, menus and controls that a program builds with calls to Qt.
//!
//! No text is ever passed to a control directly: it becomes a `QString` on the stack first, through one
//! of a handful of functions, and the control gets the address of that. So this follows the calls of a
//! function in order and remembers which variable holds which text, and which one points to what.

use crate::ir::*;
use crate::lower::{pointee, Types};
use std::collections::{BTreeMap, BTreeSet};

/// What a call of the C++ function `name` is about, from its readable name:
/// `QMenu::addAction(QString const&)` or `public: class QAction * __cdecl QMenu::addAction(class QString const &)`.
struct Method<'a> {
    class: &'a str,
    name: &'a str,
    parameters: Vec<&'a str>,
    msvc: bool,
    thiscall: bool,
    is_const: bool,
}

fn method(demangled: &str) -> Option<Method<'_>> {
    let open = demangled.find('(')?;
    let (before, after) = (&demangled[..open], &demangled[open + 1..]);
    let thiscall = before.contains("__thiscall");
    let msvc = thiscall || before.contains("__cdecl") || before.contains("__stdcall") || before.contains("__fastcall") || before.contains("__vectorcall");
    let path = before.rsplit([' ', '*', '&']).next()?;
    let (class, name) = path.rsplit_once("::")?;
    if !class.starts_with('Q') || class.contains("::") {
        return None;
    }
    let mut parameters = Vec::new();
    let (mut depth, mut from, mut close) = (0, 0, None);
    for (i, c) in after.char_indices() {
        match c {
            '<' | '(' => depth += 1,
            ')' if depth == 0 => {
                parameters.push(after[from..i].trim());
                close = Some(i);
                break;
            }
            '>' | ')' => depth -= 1,
            ',' if depth == 0 => {
                parameters.push(after[from..i].trim());
                from = i + 1;
            }
            _ => {}
        }
    }
    let is_const = close.is_some_and(|i| after[i + 1..].contains("const"));
    parameters.retain(|p| !p.is_empty() && *p != "void");
    Some(Method { class, name, parameters, msvc, thiscall, is_const })
}

fn is_char_ptr(p: &str) -> bool {
    (p.contains("char") || p.contains("QChar")) && p.contains('*')
}

/// Whether a parameter points to characters of two or four bytes. Of such a text, only the first
/// character shows where it was taken for one of single bytes.
fn is_wide(p: &str) -> bool {
    p.contains('*') && ["QChar", "char16_t", "char32_t", "wchar_t", "unsigned short", "unsigned int"].iter().any(|k| p.contains(k))
}

/// `QString::from...`, and what the inline ones of Qt 4 and 5 call.
fn makes_text(name: &str) -> bool {
    let name = name.strip_suffix("_helper").unwrap_or(name);
    matches!(name, "fromUtf8" | "fromLatin1" | "fromLocal8Bit" | "fromRawData" | "fromAscii" | "fromUtf16" | "fromUcs4" | "fromWCharArray" | "asprintf")
}

/// These return a pointer that is the whole `QString` of Qt 4 and 5, so there is no hidden place for the result.
fn returns_data(name: &str) -> bool {
    matches!(name, "fromAscii_helper" | "fromLatin1_helper")
}

fn is_text_param(p: &str) -> bool {
    is_char_ptr(p) || ["QString", "QByteArray", "QLatin1String", "QAnyStringView", "QUtf8StringView"].iter().any(|k| p.contains(k))
}

/// The role of a class of controls, and whether its constructor may take a text.
fn role(class: &str) -> Option<&'static str> {
    Some(match class {
        "QPushButton" | "QToolButton" | "QCommandLinkButton" => "button",
        "QCheckBox" => "checkbox",
        "QRadioButton" => "radio",
        "QLineEdit" | "QSpinBox" | "QDoubleSpinBox" | "QDateEdit" | "QTimeEdit" | "QDateTimeEdit" | "QKeySequenceEdit" => "text_input",
        "QTextEdit" | "QPlainTextEdit" | "QTextBrowser" => "textarea",
        "QLabel" => "label",
        "QComboBox" | "QFontComboBox" => "combo",
        "QSlider" | "QDial" => "slider",
        "QProgressBar" => "progress",
        "QTableView" | "QTableWidget" => "table",
        "QTreeView" | "QTreeWidget" => "tree",
        "QListView" | "QListWidget" => "list",
        "QTabWidget" | "QTabBar" => "tab",
        "QGroupBox" => "group",
        "QDockWidget" => "panel",
        "QToolBar" => "toolbar",
        "QStatusBar" => "status_bar",
        "QGraphicsView" => "canvas",
        "QMenu" => "menu",
        "QAction" => "menu_item",
        "QMainWindow" => "window",
        "QDialog" | "QWizard" | "QMessageBox" => "dialog",
        _ => return None,
    })
}

/// The role that a class with derived ones stands for when only its functions are seen.
fn base_role(class: &str) -> Option<&'static str> {
    role(class).or(match class {
        "QAbstractButton" => Some("button"),
        _ => None,
    })
}

#[derive(Default)]
struct Node {
    role: &'static str,
    class: String,
    label: Option<String>,
    properties: BTreeMap<String, String>,
    shortcut: Option<String>,
    children: Vec<usize>,
    /// Part of a menu or tool bar, or of another control.
    placed: bool,
}

/// What is known about the program.
pub struct Context<'a> {
    /// Readable names of functions.
    names: &'a BTreeMap<&'a str, &'a str>,
    functions: BTreeMap<&'a str, &'a Function>,
    texts: BTreeMap<i64, &'a str>,
    /// Functions that are read together with the one that calls them.
    parts: BTreeSet<&'a str>,
    sizes: BTreeMap<String, u64>,
    returns: BTreeMap<String, String>,
    pointer: u64,
}

impl<'a> Context<'a> {
    /// `None` if the program does not use Qt.
    pub fn new(m: &'a Model, names: &'a BTreeMap<&'a str, &'a str>) -> Option<Self> {
        if !names.values().any(|d| method(d).is_some_and(|m| m.class == "QWidget" || base_role(m.class).is_some())) {
            return None;
        }
        let mut c = Context {
            names,
            functions: m.functions.iter().map(|f| (f.name.as_str(), f)).collect(),
            texts: m.strings.iter().filter_map(|s| Some((i64::try_from(s.address).ok()?, s.value.as_str()))).collect(),
            parts: BTreeSet::new(),
            sizes: BTreeMap::new(),
            returns: BTreeMap::new(),
            pointer: u64::from(m.bits / 8),
        };
        for f in &m.functions {
            if !c.parts.contains(f.name.as_str()) && c.builds(f) {
                let mut more = Vec::new();
                walk_ref(&f.body, &mut |_| {}, &mut |call| {
                    more.extend(c.goes_on(call).filter(|g| g.name != f.name && !g.calls.contains(&f.name)).map(|g| g.name.as_str()));
                });
                c.parts.extend(more);
            }
        }
        Some(c)
    }

    fn uses(&self, f: &Function, what: impl Fn(&Method) -> bool) -> bool {
        f.uses.iter().chain(&f.calls).filter_map(|n| method(self.names.get(n.as_str())?)).any(|m| what(&m))
    }

    /// Whether `f` makes controls.
    fn builds(&self, f: &Function) -> bool {
        self.uses(f, |m| m.class == m.name && role(m.class).is_some() || matches!(m.name, "addMenu" | "addAction"))
    }

    /// The function that a call hands the caller's own object to, as `setupUi(this, window)` does with
    /// `retranslateUi(this, window)`, or a constructor with `createMenus(this)`.
    fn goes_on(&self, c: &Call) -> Option<&'a Function> {
        let Target::Function(name) = &c.target else { return None };
        let f = *self.functions.get(name.as_str())?;
        let same = |(i, a): (usize, &Expr)| matches!(bare(a), Expr::Var(n) if n.strip_prefix("param_").is_some_and(|n| n.parse() == Ok(i + 1)));
        (!c.arguments.is_empty() && c.arguments.iter().enumerate().all(same) && self.uses(f, |m| m.class.starts_with('Q'))).then_some(f)
    }

    fn types(&self, f: &Function) -> Types<'_> {
        let vars = f.parameters.iter().chain(&f.locals).map(|v| (v.name.clone(), v.ty.clone())).collect();
        Types { vars, pointer: self.pointer, sizes: &self.sizes, returns: &self.returns, fields: None }
    }
}

/// What a variable holds: either a whole `QString`/`QKeySequence` (`None` when a call overwrote it with
/// a text that could not be read) or a literal pointer written directly into a stack slot.
enum Stored {
    Value(Option<String>),
    Field(String),
}

impl Stored {
    fn text(&self) -> Option<String> {
        match self {
            Stored::Value(t) => t.clone(),
            Stored::Field(t) => Some(t.clone()),
        }
    }
}

struct Reader<'a> {
    known: &'a Context<'a>,
    /// Of the variables of the function that is being read.
    types: Types<'a>,
    /// Functions that called each other to get here.
    inside: Vec<&'a str>,
    nodes: Vec<Node>,
    /// What an expression points to.
    objects: BTreeMap<String, usize>,
    /// The text in a variable.
    texts: BTreeMap<String, Stored>,
    /// Pointers, and the variable they lead to.
    copies: BTreeMap<String, String>,
    /// The variable that a call returns a pointer to.
    results: BTreeMap<*const Call, String>,
    /// The last text that was made and not used yet.
    pending: Option<String>,
    /// Title and labels of message boxes and file dialogs.
    boxes: Vec<(String, Option<String>, Option<String>)>,
    title: Option<String>,
    seen: bool,
}

fn bare(e: &Expr) -> &Expr {
    match e {
        Expr::Cast { value, .. } => bare(value),
        _ => e,
    }
}

/// The offset in the name of a variable on the stack: `local_48`, `pcStack_40`.
fn offset(name: &str) -> Option<i64> {
    let (_, h) = name.rsplit_once('_')?;
    (name.contains("tack") || name.starts_with("local_") || name.starts_with("auStack")).then(|| i64::from_str_radix(h, 16).ok()).flatten()
}

fn text(e: &Expr) -> Option<&str> {
    match bare(e) {
        Expr::Text(t) => Some(t),
        Expr::AddressOf(v) => text(v),
        _ => None,
    }
}

impl<'a> Reader<'a> {
    fn add(&mut self, role: &'static str, class: &str, label: Option<String>) -> usize {
        self.nodes.push(Node { role, class: class.into(), label, ..Default::default() });
        self.nodes.len() - 1
    }

    /// The variable and the number of bytes behind it that the pointer `e` leads to.
    fn place_of(&self, e: &Expr) -> Option<(String, i64)> {
        match e {
            Expr::Var(n) => Some((n.clone(), 0)),
            Expr::Cast { value, .. } => self.place_of(value),
            Expr::Binary { op, left, right } if *op == "+" => {
                let Expr::Int(n) = bare(right) else { return None };
                let (base, at) = self.place_of(left)?;
                let ty = self.types.of(left);
                let step = if ty.ends_with('*') { self.types.size(&pointee(&ty)?)? } else { 1 };
                Some((base, at + n.parse::<i64>().ok()?.checked_mul(step as i64)?))
            }
            _ => None,
        }
    }

    /// An expression as a name for what it points to, whatever type it is taken for.
    fn key(&self, e: &Expr) -> String {
        match bare(e) {
            Expr::Var(n) | Expr::Global(n) | Expr::Int(n) => n.clone(),
            Expr::Deref(v) => match self.place_of(v) {
                Some((base, at)) => format!("*{base}+{at}"),
                None => format!("*({})", self.key(v)),
            },
            Expr::Index { base, index } => {
                let step = pointee(&self.types.of(base)).filter(|_| matches!(bare(base), Expr::Var(_))).and_then(|t| self.types.size(&t));
                match (self.place_of(base), bare(index), step) {
                    (Some((base, at)), Expr::Int(n), Some(step)) if n.parse::<i32>().is_ok() => format!("*{base}+{}", at + n.parse::<i64>().unwrap_or(0) * step as i64),
                    _ => format!("{}[{}]", self.key(base), self.key(index)),
                }
            }
            Expr::AddressOf(v) => format!("&{}", self.key(v)),
            Expr::Binary { op, left, right } => format!("({}{op}{})", self.key(left), self.key(right)),
            Expr::Field { base, field, arrow } => format!("{}{}{field}", self.key(base), if *arrow { "->" } else { "." }),
            other => format!("{other:?}"),
        }
    }

    /// The variable that an address leads to, or that something is a part of.
    fn holder(&self, e: &Expr) -> Option<String> {
        match bare(e) {
            Expr::Var(n) => Some(self.copies.get(n).unwrap_or(n).clone()),
            Expr::AddressOf(v) => self.holder(v),
            Expr::Field { base, arrow: false, .. } | Expr::Index { base, .. } | Expr::Part { base, .. } => self.holder(base),
            Expr::Call(c) => self.results.get(&std::ptr::from_ref(&**c)).cloned(),
            _ => None,
        }
    }

    /// A text of the program, also where only its address is left.
    fn written(&self, e: &Expr) -> Option<String> {
        match bare(e) {
            Expr::Int(n) => self.known.texts.get(&n.parse().ok()?).map(|t| t.to_string()),
            e => text(e).map(String::from),
        }
    }

    fn nearest_field(&self, at: i64) -> Option<String> {
        self.texts
            .iter()
            .filter_map(|(n, s)| matches!(s, Stored::Field(_)).then_some(n).and_then(|n| Some((offset(n)?, n))).filter(|(o, _)| at > *o && at - *o <= 16))
            .min_by_key(|(o, _)| at - *o)
            .map(|(_, n)| n.clone())
    }

    /// Looks up a variable, its stack-offset alias, or the nearest inline-assigned stack field.
    /// Keeps `Stored::Value` when `keep_value` is set (copy/move), and always consumes `Stored::Field`.
    fn lookup(&mut self, v: &str, keep_value: bool) -> Option<Option<String>> {
        let key = self.texts.contains_key(v).then(|| v.to_string()).or_else(|| {
            let at = offset(v)?;
            self.texts.keys().find(|n| offset(n) == Some(at)).cloned().or_else(|| self.nearest_field(at))
        })?;
        Some(if keep_value && matches!(self.texts.get(&key), Some(Stored::Value(_))) {
            self.texts.get(&key)?.text()
        } else {
            self.texts.remove(&key)?.text()
        })
    }

    /// The text that an argument stands for. Uses it up.
    fn label(&mut self, e: Option<&Expr>) -> Option<String> {
        let e = e?;
        let pending = self.pending.take();
        if let Some(t) = text(e) {
            return Some(t.into());
        }
        let v = self.holder(e)?;
        if let Some(found) = self.lookup(&v, false) {
            return found;
        }
        // Only the function that made the text can have filled a variable that nothing else is known about.
        (matches!(bare(e), Expr::AddressOf(_)) || offset(&v).is_some()).then_some(pending).flatten()
    }

    fn set_slot(&mut self, target: Option<String>, val: Option<String>) {
        if let Some(v) = target {
            if let Some(at) = offset(&v) {
                self.texts.retain(|n, _| offset(n) != Some(at));
            }
            self.texts.insert(v, Stored::Value(val));
            self.pending = None;
        } else {
            self.pending = val;
        }
    }

    fn store_result(&mut self, c: &'a Call, to: Option<String>, made: Option<String>) {
        if let (Some(_), Some(v)) = (&made, &to) {
            self.results.insert(std::ptr::from_ref(c), v.clone());
        }
        self.set_slot(to, made);
    }

    /// Result slot and source-text argument for `translate`, `QObject::tr` and `QMetaObject::tr`.
    fn text_call(&self, m: &Method, args: &'a [Expr], member: bool, src_param: usize) -> (Option<String>, Option<&'a Expr>) {
        let n = m.parameters.len();
        if n <= src_param || !(0..=src_param).all(|i| is_char_ptr(m.parameters[i])) {
            return (None, None);
        }
        let has_this = member && !m.thiscall;
        let (no_sret, ret) = (usize::from(has_this), usize::from(has_this && m.msvc));
        let with_sret = no_sret + 1;
        if args.len() == n + with_sret && args[..with_sret].iter().all(|a| self.written(a).is_none()) {
            (self.holder(&args[ret]), args.get(with_sret + src_param))
        } else if args.len() == n + no_sret && args[..no_sret].iter().all(|a| self.written(a).is_none()) && self.written(&args[no_sret]).is_some() {
            (None, args.get(no_sret + src_param))
        } else {
            (args.get(ret).filter(|a| self.written(a).is_none()).and_then(|a| self.holder(a)), None)
        }
    }

    fn read_source(&mut self, p: &str, src_args: &[Expr]) -> Option<String> {
        if is_wide(p) {
            src_args.first().and_then(|a| self.written(a)).filter(|t| t.chars().nth(1).is_some())
        } else if is_char_ptr(p) {
            src_args.first().and_then(|a| self.written(a))
        } else if is_text_param(p) {
            src_args.iter().find_map(|a| self.written(a)).or_else(|| src_args.first().and_then(|a| self.lookup(&self.holder(a)?, true).flatten()))
        } else {
            None
        }
    }

    /// Whether `e` is the data of a `QString` that a call has just made.
    fn is_data(&self, e: &Expr) -> bool {
        let Expr::Call(c) = bare(e) else { return false };
        let (Target::Function(raw) | Target::Import(raw)) = &c.target else { return false };
        self.known.names.get(raw.as_str()).and_then(|d| method(d)).is_some_and(|m| m.class == "QString" && returns_data(m.name))
    }

    /// The object that `e` points to, or a new one if nothing has been seen of it.
    fn object(&mut self, e: Option<&Expr>, class: &str) -> Option<usize> {
        let k = self.key(e?);
        if let Some(i) = self.objects.get(&k) {
            return Some(*i);
        }
        let i = self.add(base_role(class)?, class, None);
        self.objects.insert(k, i);
        Some(i)
    }

    fn place(&mut self, parent: Option<usize>, child: usize) {
        let holds = |n: &Node| !matches!(n.role, "window" | "dialog");
        if let Some(p) = parent.filter(|p| *p != child && holds(&self.nodes[*p]) && !self.nodes[child].children.contains(p)) {
            if !self.nodes[p].children.contains(&child) {
                self.nodes[p].children.push(child);
            }
            self.nodes[child].placed = true;
        }
    }

    /// Returns what the call returns a pointer to.
    fn call(&mut self, c: &'a Call) -> Option<usize> {
        // What is passed is worked out first.
        for a in &c.arguments {
            self.expression(a);
        }
        let (Target::Function(raw) | Target::Import(raw)) = &c.target else { return None };
        let Some(m) = self.known.names.get(raw.as_str()).and_then(|d| method(d)) else {
            self.go_on(c);
            return None;
        };
        let args = &c.arguments;
        let takes_text = |i: usize| m.parameters.get(i).is_some_and(|p| p.contains("QString") || p.contains("QAnyStringView"));
        let first_text = (0..m.parameters.len()).find(|i| takes_text(*i));

        match (m.class, m.name) {
            ("QCoreApplication" | "QApplication", "translate") | ("QObject" | "QMetaObject", "tr" | "trUtf8") => {
                let (to, src) = self.text_call(&m, args, m.class == "QMetaObject", usize::from(m.name == "translate"));
                self.store_result(c, to, src.and_then(|a| self.written(a)));
                return None;
            }
            ("QString" | "QStringLiteral" | "QByteArray" | "QLatin1String" | "QLatin1StringView" | "QByteArrayView" | "QAnyStringView" | "QUtf8StringView", _) => {
                if m.name == "arg" {
                    let (dst, src) = if m.thiscall {
                        (args.first().and_then(|a| self.holder(a)), None)
                    } else if m.msvc {
                        (args.get(1).and_then(|a| self.holder(a)), args.first().and_then(|a| self.holder(a)))
                    } else if args.len() == m.parameters.len() + 1 && args.first().and_then(|a| self.holder(a)).is_some_and(|h| self.texts.get(&h).and_then(Stored::text).is_some()) {
                        (None, args.first().and_then(|a| self.holder(a)))
                    } else {
                        (args.first().and_then(|a| self.holder(a)), args.get(1).and_then(|a| self.holder(a)))
                    };
                    let made = src.and_then(|s| self.texts.remove(&s)).and_then(|s| s.text());
                    self.store_result(c, dst, made);
                } else if m.name == m.class || m.name == "operator=" {
                    let to = (!m.thiscall).then(|| args.first().and_then(|a| self.holder(a))).flatten();
                    let src_args = if m.thiscall { args.as_slice() } else { args.get(1..).unwrap_or(&[]) };
                    let made = m.parameters.first().and_then(|p| self.read_source(p, src_args));
                    self.store_result(c, to, made);
                } else if makes_text(m.name) {
                    let (to, src_args) = if returns_data(m.name) || args.first().is_some_and(|a| self.written(a).is_some()) {
                        (None, args.as_slice())
                    } else {
                        (args.first().and_then(|a| self.holder(a)), args.get(1..).unwrap_or(&[]))
                    };
                    let made = m.parameters.first().and_then(|p| self.read_source(p, src_args));
                    self.store_result(c, to, made);
                } else if m.name.starts_with('~') {
                    if let Some(p) = args.first().and_then(|a| self.holder(a)) {
                        self.texts.remove(&p);
                    }
                } else if !m.is_const {
                    // Non-const mutators (`append`, `insert`, `replace`, `operator+=`, ...) and unhandled
                    // static factories (`number`, `fromStdString`, ...) leave their target with an unknown text.
                    if !m.thiscall {
                        self.set_slot(args.first().and_then(|a| self.holder(a)), None);
                    }
                } else if !matches!(m.name, "startsWith" | "endsWith" | "contains" | "indexOf" | "lastIndexOf" | "count" | "compare" | "localeAwareCompare" | "isEmpty" | "isNull" | "size" | "length")
                    && !m.name.starts_with("operator")
                {
                    let extra64 = if self.known.pointer == 4 { m.parameters.iter().filter(|p| p.contains("long long") || p.contains("__int64")).count() } else { 0 };
                    if args.len() == m.parameters.len() + extra64 + 2 && !m.thiscall {
                        self.set_slot(args.get(usize::from(m.msvc)).and_then(|a| self.holder(a)), None);
                    }
                }
                return None;
            }
            ("QKeySequence", "QKeySequence") => {
                let keys = match first_text {
                    Some(i) => self.label(args.get(i + 1)),
                    None => args.get(1).and_then(|a| match bare(a) {
                        Expr::Int(n) if m.parameters.first().is_some_and(|p| p.contains("StandardKey")) => standard_key(n.parse().ok()?).map(String::from),
                        Expr::Int(n) => keys(n.parse().ok()?),
                        _ => None,
                    }),
                };
                let to = args.first().and_then(|a| self.holder(a));
                self.store_result(c, to, keys);
                return None;
            }
            ("QKeySequence", name) if name.starts_with('~') => {
                if let Some(p) = args.first().and_then(|a| self.holder(a)) {
                    self.texts.remove(&p);
                }
                return None;
            }
            ("QMessageBox", "information" | "warning" | "critical" | "question" | "about") => {
                self.seen = true;
                let (title, message) = (self.label(args.get(1)), self.label(args.get(2)));
                self.boxes.push((format!("QMessageBox::{}", m.name), title, message));
                return None;
            }
            ("QFileDialog", "getOpenFileName" | "getOpenFileNames" | "getSaveFileName" | "getExistingDirectory") => {
                self.seen = true;
                // Caption is parameter 1 (after `parent`), shifted by 1 when a hidden return pointer comes first.
                let idx = (m.parameters.len() >= 2 && takes_text(1)).then(|| match args.len().checked_sub(m.parameters.len()) {
                    Some(1) => Some(2),
                    Some(0) => Some(1),
                    _ => None,
                }).flatten();
                let title = idx.and_then(|i| self.label(args.get(i)));
                self.pending = None;
                self.boxes.push((format!("QFileDialog::{}", m.name), title, None));
                return None;
            }
            ("QMainWindow", "menuBar") => {
                let k = format!("menu bar of {}", self.key(args.first()?));
                let i = match self.objects.get(&k) {
                    Some(i) => *i,
                    None => self.add("menu", "QMenuBar", None),
                };
                self.objects.insert(k, i);
                return Some(i);
            }
            _ => {}
        }

        // Constructors, also those of a base class.
        if m.class == m.name {
            let r = role(m.class)?;
            self.seen = true;
            let label = first_text.and_then(|i| self.label(args.get(i + 1)));
            let k = self.key(args.first()?);
            let i = match self.objects.get(&k) {
                // `class Editor : public QPlainTextEdit` calls the constructor of its base.
                Some(i) if self.nodes[*i].class == m.class => *i,
                _ => self.add(r, m.class, None),
            };
            self.nodes[i].label = label.or(self.nodes[i].label.take());
            self.objects.insert(k, i);
            return Some(i);
        }

        let known = base_role(m.class).is_some() || matches!(m.class, "QWidget" | "QMenuBar" | "QAbstractItemView");
        if !known {
            return None;
        }
        match m.name {
            "setText" | "setTitle" if takes_text(0) => {
                self.seen = true;
                let t = self.label(args.get(1))?;
                let i = self.object(args.first(), m.class)?;
                self.nodes[i].label = Some(t);
            }
            "setWindowTitle" => {
                self.seen = true;
                self.title = self.label(args.get(1)).or(self.title.take());
            }
            "setToolTip" | "setStatusTip" | "setPlaceholderText" | "setObjectName" if takes_text(0) => {
                let t = self.label(args.get(1))?;
                // Every widget has these, so an object nothing is known about stays out.
                let i = self.objects.get(&self.key(args.first()?)).copied().or_else(|| self.object(args.first(), m.class))?;
                let name = match m.name {
                    "setToolTip" => "tooltip",
                    "setStatusTip" => "status_tip",
                    "setPlaceholderText" => "placeholder",
                    _ => "object_name",
                };
                self.nodes[i].properties.insert(name.into(), t);
            }
            "setShortcut" => {
                let t = self.label(args.get(1))?;
                let i = self.object(args.first(), m.class)?;
                self.nodes[i].shortcut = Some(t);
            }
            "addMenu" | "addAction" | "addToolBar" | "insertMenu" | "insertAction" => {
                self.seen = true;
                let what = match m.name {
                    "addMenu" | "insertMenu" => ("menu", "QMenu"),
                    "addToolBar" => ("toolbar", "QToolBar"),
                    _ => ("menu_item", "QAction"),
                };
                let to = args.first().map(|a| self.key(a));
                let parent = match to.as_ref().and_then(|k| self.objects.get(k)) {
                    Some(p) => Some(*p),
                    None if m.name == "addToolBar" => None,
                    None => {
                        // A menu bar, or a menu that some other function made.
                        let i = if m.class == "QWidget" || m.class == "QMenuBar" { self.add("menu", "QMenuBar", None) } else { self.add("menu", m.class, None) };
                        self.objects.insert(to?, i);
                        Some(i)
                    }
                };
                let child = match first_text {
                    Some(i) => {
                        let label = self.label(args.get(i + 1));
                        self.add(what.0, what.1, label)
                    }
                    None => {
                        let last = args.iter().skip(1).rev().find_map(|a| self.objects.get(&self.key(a)).copied());
                        last?
                    }
                };
                if let Some(keys) = m.parameters.iter().position(|p| p.contains("QKeySequence")).and_then(|i| self.label(args.get(i + 1))) {
                    self.nodes[child].shortcut = Some(keys);
                }
                self.place(parent, child);
                return Some(child);
            }
            "addSeparator" => {
                let parent = self.object(args.first(), m.class)?;
                let i = self.add("separator", "QAction", None);
                self.place(Some(parent), i);
                return Some(i);
            }
            "addTab" | "addItem" if first_text.is_some() => {
                let label = self.label(args.get(first_text? + 1))?;
                let parent = self.object(args.first(), m.class)?;
                let i = self.add(if m.name == "addTab" { "tab" } else { "custom" }, if m.name == "addTab" { "page" } else { "item" }, Some(label));
                self.place(Some(parent), i);
            }
            _ => {}
        }
        None
    }

    /// Reads a function that works on the same object as part of this one.
    fn go_on(&mut self, c: &'a Call) {
        let Some(g) = self.known.goes_on(c).filter(|g| self.inside.len() < 6 && !self.inside.contains(&g.name.as_str())) else { return };
        if !self.known.parts.contains(g.name.as_str()) {
            return;
        }
        self.inside.push(&g.name);
        let types = std::mem::replace(&mut self.types, self.known.types(g));
        let (objects, texts, copies) = (self.objects.clone(), std::mem::take(&mut self.texts), std::mem::take(&mut self.copies));
        self.statements(&g.body);
        // Its own variables are gone, but not what it stored in the object.
        let kept = std::mem::replace(&mut self.objects, objects);
        self.objects.extend(kept.into_iter().filter(|(k, _)| k.contains("param_")));
        (self.types, self.texts, self.copies, self.pending) = (types, texts, copies, None);
        self.inside.pop();
    }

    /// Follows the calls inside of an expression and returns what it points to.
    fn expression(&mut self, e: &'a Expr) -> Option<usize> {
        match e {
            Expr::Call(c) => self.call(c),
            Expr::Cast { value, .. } => self.expression(value),
            Expr::After { first, value } => {
                self.statements(first);
                self.expression(value)
            }
            Expr::Unary { value, .. } | Expr::Deref(value) | Expr::AddressOf(value) => {
                self.expression(value);
                self.objects.get(&self.key(e)).copied()
            }
            Expr::Binary { left, right, .. } => {
                self.expression(left);
                self.expression(right);
                self.objects.get(&self.key(e)).copied()
            }
            Expr::Choose { condition, then, otherwise } => {
                [condition, then, otherwise].into_iter().for_each(|x| {
                    self.expression(x);
                });
                None
            }
            _ => self.objects.get(&self.key(e)).copied(),
        }
    }

    fn statements(&mut self, stmts: &'a [Stmt]) {
        for s in stmts {
            match s {
                Stmt::Assign { target, value } => {
                    let object = self.expression(value);
                    let to = self.holder(value).filter(|_| object.is_none());
                    if let Expr::Var(n) = target {
                        self.copies.remove(n);
                    }
                    let own = self.holder(target);
                    if let Some(t) = text(value) {
                        if let Some(v) = own {
                            self.texts.insert(v, Stored::Field(t.into()));
                        } else {
                            self.pending = Some(t.into());
                        }
                    } else if own.is_some() && self.is_data(value) {
                        let made = self.pending.take();
                        self.set_slot(own, made);
                    } else if let Some(v) = own {
                        match self.written(value) {
                            Some(t) => {
                                self.texts.insert(v, Stored::Field(t));
                            }
                            None => {
                                self.texts.remove(&v);
                            }
                        }
                    }
                    if let (Expr::Var(n), Some(to)) = (target, to.filter(|to| offset(to).is_some())) {
                        if *n != to {
                            self.copies.insert(n.clone(), to);
                        }
                    }
                    match object {
                        Some(i) => self.objects.insert(self.key(target), i),
                        None => self.objects.remove(&self.key(target)),
                    };
                }
                Stmt::Call(c) => {
                    self.call(c);
                }
                Stmt::If { condition, then, otherwise } => {
                    self.expression(condition);
                    self.statements(then);
                    self.statements(otherwise);
                }
                Stmt::While { condition, body } | Stmt::DoWhile { body, condition } => {
                    self.expression(condition);
                    self.statements(body);
                }
                Stmt::Switch { value, cases } => {
                    self.expression(value);
                    cases.iter().for_each(|c| self.statements(&c.body));
                }
                Stmt::Return(Some(e)) => {
                    self.expression(e);
                }
                _ => {}
            }
        }
    }
}

/// `Qt::CTRL | Qt::Key_S` as `Ctrl+S`.
fn keys(code: i64) -> Option<String> {
    let mut parts = Vec::new();
    for (bit, name) in [(0x0400_0000, "Ctrl"), (0x0800_0000, "Alt"), (0x0200_0000, "Shift"), (0x1000_0000, "Meta")] {
        if code & bit != 0 {
            parts.push(name.to_string());
        }
    }
    let key = code & 0x01ff_ffff;
    parts.push(match key {
        0x21..=0x7e => char::from(key as u8).to_string(),
        0x20 => "Space".into(),
        0x0100_0000 => "Esc".into(),
        0x0100_0001 => "Tab".into(),
        0x0100_0003 => "Backspace".into(),
        0x0100_0004 | 0x0100_0005 => "Return".into(),
        0x0100_0006 => "Ins".into(),
        0x0100_0007 => "Del".into(),
        0x0100_0010 => "Home".into(),
        0x0100_0011 => "End".into(),
        0x0100_0012 => "Left".into(),
        0x0100_0013 => "Up".into(),
        0x0100_0014 => "Right".into(),
        0x0100_0015 => "Down".into(),
        0x0100_0016 => "PgUp".into(),
        0x0100_0017 => "PgDown".into(),
        0x0100_0030..=0x0100_0052 => format!("F{}", key - 0x0100_002f),
        _ => return None,
    });
    Some(parts.join("+"))
}

/// The key that `QKeySequence::StandardKey` stands for depends on the system, so this is its name.
fn standard_key(n: i64) -> Option<&'static str> {
    const NAMES: &[&str] = &[
        "HelpContents", "WhatsThis", "Open", "Close", "Save", "New", "Delete", "Cut", "Copy", "Paste", "Undo", "Redo", "Back", "Forward", "Refresh",
        "ZoomIn", "ZoomOut", "Print", "AddTab", "NextChild", "PreviousChild", "Find", "FindNext", "FindPrevious", "Replace", "SelectAll", "Bold",
        "Italic", "Underline",
    ];
    NAMES.get(usize::try_from(n).ok()?.checked_sub(1)?).copied()
}

pub struct Found {
    pub views: Vec<UiView>,
    pub menus: Vec<UiMenu>,
    pub shortcuts: Vec<UiShortcut>,
}

/// `Pay && &order` is shown as `Pay & order`, with the o underlined.
fn caption(label: &str) -> (String, Option<String>) {
    let (mut shown, mut mnemonic) = (String::new(), None);
    let mut chars = label.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '&' {
            shown.push(c);
        } else if let Some(next) = chars.next() {
            if next != '&' && mnemonic.is_none() {
                mnemonic = Some(next.to_uppercase().to_string());
            }
            shown.push(next);
        }
    }
    (shown, mnemonic)
}

/// What the function `f` builds.
pub fn read(f: &Function, known: &Context, seq: &mut usize) -> Option<Found> {
    if known.parts.contains(f.name.as_str()) || !known.uses(f, |_| true) {
        return None;
    }
    let mut r = Reader {
        known,
        types: known.types(f),
        inside: vec![f.name.as_str()],
        nodes: Vec::new(),
        objects: BTreeMap::new(),
        texts: BTreeMap::new(),
        copies: BTreeMap::new(),
        results: BTreeMap::new(),
        pending: None,
        boxes: Vec::new(),
        title: None,
        seen: false,
    };
    r.statements(&f.body);
    if !r.seen {
        return None;
    }
    let mut found = Found { views: Vec::new(), menus: Vec::new(), shortcuts: Vec::new() };
    let mut id = |what: &str| {
        *seq += 1;
        format!("{what}_{}_{}", f.name, *seq)
    };

    fn item(nodes: &[Node], i: usize, depth: usize) -> UiMenuItem {
        let n = &nodes[i];
        let (label, mnemonic) = caption(n.label.as_deref().unwrap_or(""));
        UiMenuItem {
            label,
            mnemonic,
            traits: Vec::new(),
            command_id: None,
            shortcut: n.shortcut.clone(),
            handler: None,
            separator: n.role == "separator",
            children: if depth < 16 { n.children.iter().map(|c| item(nodes, *c, depth + 1)).collect() } else { Vec::new() },
        }
    }
    for n in r.nodes.iter().filter(|n| n.shortcut.is_some()) {
        found.shortcuts.push(UiShortcut {
            keys: n.shortcut.clone().unwrap(),
            command_id: None,
            action: n.label.as_deref().map(|l| caption(l).0),
            handler: None,
            view: Some(f.name.clone()),
        });
    }
    fn labelled(items: &[UiMenuItem]) -> bool {
        items.iter().any(|i| !i.label.is_empty() || labelled(&i.children))
    }
    for (i, n) in r.nodes.iter().enumerate().filter(|(_, n)| n.role == "menu" && !n.placed) {
        let items = item(&r.nodes, i, 0).children;
        if labelled(&items) {
            let name = n.label.as_deref().map(|l| caption(l).0).unwrap_or_else(|| format!("{} Menu", f.name));
            found.menus.push(UiMenu { id: id("menu"), name, source: "imperative_ir".into(), items });
        }
    }

    fn widget(nodes: &[Node], i: usize, depth: usize, id: &mut dyn FnMut(&str) -> String) -> UiWidget {
        let n = &nodes[i];
        let mut properties = n.properties.clone();
        if let Some(k) = &n.shortcut {
            properties.insert("shortcut".into(), k.clone());
        }
        UiWidget {
            id: id("w"),
            role: n.role.into(),
            framework_class: Some(n.class.clone()),
            label: n.label.as_deref().map(|l| caption(l).0),
            resource_id: None,
            bounds: None,
            properties,
            events: Vec::new(),
            children: if depth < 16 { n.children.iter().map(|c| widget(nodes, *c, depth + 1, id)).collect() } else { Vec::new() },
        }
    }
    let top = r.nodes.iter().find(|n| matches!(n.role, "window" | "dialog")).map(|n| n.role);
    let widgets: Vec<UiWidget> = (0..r.nodes.len())
        .filter(|i| {
            let n = &r.nodes[*i];
            !matches!(n.role, "window" | "dialog" | "menu" | "menu_item" | "separator") && !n.placed
        })
        .map(|i| widget(&r.nodes, i, 0, &mut id))
        .collect();
    if !widgets.is_empty() || r.title.is_some() || top.is_some() {
        found.views.push(UiView {
            id: id("view"),
            name: r.title.clone().filter(|t| !t.is_empty()).unwrap_or_else(|| f.name.clone()),
            title: r.title,
            kind: top.unwrap_or("panel").into(),
            source: "imperative_ir".into(),
            framework: Some("Qt".into()),
            builder_function: Some(f.name.clone()),
            bounds: None,
            widgets,
        });
    }
    for (class, title, message) in r.boxes {
        let label = message.map(|m| UiWidget {
            id: id("w"),
            role: "label".into(),
            framework_class: Some(class.clone()),
            label: Some(m),
            resource_id: None,
            bounds: None,
            properties: BTreeMap::new(),
            events: Vec::new(),
            children: Vec::new(),
        });
        found.views.push(UiView {
            id: id("view"),
            name: title.clone().filter(|t| !t.is_empty()).unwrap_or(class),
            title,
            kind: "dialog".into(),
            source: "imperative_ir".into(),
            framework: Some("Qt".into()),
            builder_function: Some(f.name.clone()),
            bounds: None,
            widgets: label.into_iter().collect(),
        });
    }
    Some(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn methods_of_both_compilers() {
        let m = method("QMenu::addAction(QString const&, QObject const*, char const*, QKeySequence const&)").unwrap();
        assert_eq!((m.class, m.name, m.parameters.len(), m.parameters[0]), ("QMenu", "addAction", 4, "QString const&"));
        let m = method("public: class QAction * __cdecl QMenu::addAction(class QString const &) __ptr64").unwrap();
        assert_eq!((m.class, m.name, m.parameters.as_slice()), ("QMenu", "addAction", &["class QString const &"][..]));
        let m = method("QLabel::QLabel(QWidget*, QFlags<Qt::WindowType>)").unwrap();
        assert_eq!((m.class, m.name, m.parameters.len()), ("QLabel", "QLabel", 2));
        assert!(method("std::vector<QString>::push_back(QString const&)").is_none());
        assert!(method("main").is_none());
    }

    #[test]
    fn captions_and_keys() {
        assert_eq!(caption("&Open..."), ("Open...".into(), Some("O".into())));
        assert_eq!(caption("Pay && &order"), ("Pay & order".into(), Some("O".into())));
        assert_eq!(caption("end&"), ("end".into(), None));
        assert_eq!(keys(0x0400_0053).unwrap(), "Ctrl+S");
        assert_eq!(keys(0x0600_0053).unwrap(), "Ctrl+Shift+S");
        assert_eq!(keys(0x0100_0034).unwrap(), "F5");
        assert_eq!(standard_key(3), Some("Open"));
    }

    #[test]
    fn texts_find_their_way_to_the_controls() {
        let names = [
            ("tr", "QObject::tr(char const*, char const*, int)"),
            ("from_utf8", "QString::fromUtf8(char const*, long long)"),
            ("title", "QWidget::setWindowTitle(QString const&)"),
            ("bar_menu", "QMenuBar::addMenu(QString const&)"),
            ("sub_menu", "QMenu::addMenu(QString const&)"),
            ("action", "QMenu::addAction(QString const&)"),
            ("line", "QMenu::addSeparator()"),
            ("keys", "QKeySequence::QKeySequence(int, int, int, int)"),
            ("shortcut", "QAction::setShortcut(QKeySequence const&)"),
            ("button", "QPushButton::QPushButton(QString const&, QWidget*)"),
            ("box", "QCheckBox::QCheckBox(QWidget*)"),
            ("set_text", "QAbstractButton::setText(QString const&)"),
            ("tip", "QWidget::setToolTip(QString const&)"),
            ("warn", "QMessageBox::warning(QWidget*, QString const&, QString const&, QFlags<QMessageBox::StandardButton>)"),
        ];
        let code = r#"void build(int8 this)
{
  int8 menu;
  int8 item;
  int8 sub;
  int8 ok;
  int8 local_48;
  char *pcStack_40;
  int8 local_38;
  int8 local_30;
  int8 local_28;
  local_48 = 0;
  pcStack_40 = "Orders";
  title(this,&local_48);
  tr(&local_38,"&File",0,0xffffffff);
  menu = bar_menu(*(int8 *)(this + 8),&local_38);
  from_utf8(&local_38,"&Open...",8);
  item = action(menu,&local_38);
  keys(&local_30,0x400004f,0,0,0);
  shortcut(item,&local_30);
  line(menu);
  from_utf8(&local_38,"Recent",6);
  sub = sub_menu(menu,&local_38);
  from_utf8(&local_38,"Clear",5);
  action(sub,&local_38);
  ok = operator_new(0x28);
  from_utf8(&local_38,"Place order",11);
  button(ok,&local_38,this);
  *(int8 *)(this + 0x30) = ok;
  from_utf8(&local_38,"Sends it",8);
  tip(*(int8 *)(this + 0x30),&local_38);
  item = operator_new(0x28);
  box(item,this);
  from_utf8(&local_28,"Express",7);
  set_text(item,&local_28);
  from_utf8(&local_38,"Careful",7);
  from_utf8(&local_28,"Nothing was saved.",18);
  warn(this,&local_38,&local_28,0x400);
  return;
}"#;
        let l = crate::clift::lift(code).unwrap();
        let f: Function = serde_json::from_value(serde_json::json!({
            "name": "build", "address": "0x1000", "size": 1, "instructions": 1, "cyclomatic_complexity": 1, "found_by": "symbol", "recovery": "complete",
            "returns": "void", "parameters": l.parameters, "locals": l.locals, "body": l.body, "calls": names.iter().map(|n| n.0).collect::<Vec<_>>(),
        }))
        .unwrap();
        let names = names.into_iter().collect();
        let mut m = crate::analyze::empty_model();
        m.bits = 64;
        m.functions.push(f);
        let found = read(&m.functions[0], &Context::new(&m, &names).unwrap(), &mut 0).unwrap();
        let shown = serde_json::to_string_pretty(&(&found.menus, &found.views)).unwrap();
        assert_eq!(found.menus.len(), 1, "{shown}");
        let file = &found.menus[0].items[0];
        assert_eq!((file.label.as_str(), file.mnemonic.as_deref()), ("File", Some("F")), "{shown}");
        let labels: Vec<_> = file.children.iter().map(|i| (i.label.as_str(), i.shortcut.as_deref(), i.separator)).collect();
        assert_eq!(labels, [("Open...", Some("Ctrl+O"), false), ("", None, true), ("Recent", None, false)], "{shown}");
        assert_eq!(file.children[2].children[0].label, "Clear");
        assert_eq!(found.views.len(), 2, "{shown}");
        assert_eq!(found.views[0].title.as_deref(), Some("Orders"), "{shown}");
        let widgets: Vec<_> = found.views[0].widgets.iter().map(|w| (w.role.as_str(), w.label.as_deref().unwrap_or(""))).collect();
        assert_eq!(widgets, [("button", "Place order"), ("checkbox", "Express")], "{shown}");
        assert_eq!(found.views[0].widgets[0].properties["tooltip"], "Sends it");
        assert_eq!((found.views[1].title.as_deref(), found.views[1].widgets[0].label.as_deref()), (Some("Careful"), Some("Nothing was saved.")), "{shown}");
        assert_eq!(found.shortcuts[0].keys, "Ctrl+O");
    }

    fn function(name: &str, calls: &[&str], code: &str) -> Function {
        let l = crate::clift::lift(code).unwrap();
        serde_json::from_value(serde_json::json!({
            "name": name, "address": "0x1000", "size": 1, "instructions": 1, "cyclomatic_complexity": 1, "found_by": "symbol", "recovery": "complete",
            "returns": "void", "parameters": l.parameters, "locals": l.locals, "body": l.body, "calls": calls,
        }))
        .unwrap()
    }

    /// Visual C++ returns the address of the text, and `setupUi` leaves the labels to another function.
    #[test]
    fn two_functions_describe_one_window() {
        let names = BTreeMap::from([
            ("translate", "public: static class QString __cdecl QCoreApplication::translate(char const *, char const *, char const *, int)"),
            ("arg", "public: class QString __cdecl QString::arg(class QString const &, int, class QChar) const __ptr64"),
            ("empty", "public: __cdecl QString::QString(void) __ptr64"),
            ("gone", "public: __cdecl QString::~QString(void) __ptr64"),
            ("title", "public: void __cdecl QWidget::setWindowTitle(class QString const &) __ptr64"),
            ("tip", "public: void __cdecl QWidget::setToolTip(class QString const &) __ptr64"),
            ("box", "public: __cdecl QCheckBox::QCheckBox(class QWidget *) __ptr64"),
            ("button", "public: __cdecl QPushButton::QPushButton(class QWidget *) __ptr64"),
            ("set_text", "public: void __cdecl QAbstractButton::setText(class QString const &) __ptr64"),
            ("menu_bar", "public: class QMenuBar * __cdecl QMainWindow::menuBar(void) const __ptr64"),
            ("add_menu", "public: class QMenu * __cdecl QMenuBar::addMenu(class QString const &) __ptr64"),
        ]);
        let mut m = crate::analyze::empty_model();
        m.bits = 64;
        m.strings.push(StringRef { address: 0x51b8, value: "Tools".into() });
        let labels = r#"void labels(int8 param_1,int8 param_2)
{
  int8 v;
  int8 t;
  int8 local_28;
  int8 local_48;
  t = translate(&local_28,"Dialog","%1 orders",0,0xffffffff);
  t = arg(t,&local_48,&v,0);
  title(param_2,t);
  gone(&local_28);
  v = *(int8 *)(param_1 + 8);
  t = translate(&local_28,"Dialog","Express",0,0xffffffff);
  set_text(v,t);
  gone(&local_28);
  t = empty(&local_28);
  tip(v,t);
  gone(&local_28);
  set_text(*(int8 *)(param_1 + 0x10),translate(&local_28,"Dialog","Send",0,0xffffffff));
  return;
}"#;
        let setup = r#"void setup(int8 *param_1,int8 param_2)
{
  int8 v;
  int8 *p;
  int8 local_58;
  int8 local_50;
  int8 local_48;
  v = operator_new(0x28);
  box(v,param_2);
  param_1[1] = v;
  v = operator_new(0x28);
  button(v,param_2);
  param_1[2] = v;
  local_58 = 0;
  local_50 = 0x51b8;
  local_48 = 5;
  p = &local_58;
  v = menu_bar(param_2);
  add_menu(v,p);
  labels(param_1,param_2);
  return;
}"#;
        // In either order, and without the second one on its own.
        m.functions.push(function("labels", &["translate", "arg", "empty", "gone", "title", "tip", "set_text"], labels));
        m.functions.push(function("setup", &["box", "button", "menu_bar", "add_menu", "labels"], setup));
        let known = Context::new(&m, &names).unwrap();
        assert!(read(&m.functions[0], &known, &mut 0).is_none());
        let found = read(&m.functions[1], &known, &mut 0).unwrap();
        let shown = serde_json::to_string_pretty(&(&found.menus, &found.views)).unwrap();
        assert_eq!(found.views.len(), 1, "{shown}");
        assert_eq!(found.views[0].title.as_deref(), Some("%1 orders"), "{shown}");
        let widgets: Vec<_> = found.views[0].widgets.iter().map(|w| (w.role.as_str(), w.label.as_deref().unwrap_or(""), w.properties.len())).collect();
        assert_eq!(widgets, [("checkbox", "Express", 0), ("button", "Send", 0)], "{shown}");
        assert_eq!(found.menus[0].items[0].label, "Tools", "{shown}");
        // Nothing of this in a program without Qt.
        assert!(Context::new(&m, &BTreeMap::from([("main", "main(int, char**)")])).is_none());
    }

    #[test]
    fn unreadable_or_uncertain_texts_never_become_labels() {
        let names = BTreeMap::from([
            ("tr_s", "QCoreApplication::translate(char const*, char const*, char const*, int)"),
            ("tr_qt4", "QCoreApplication::translate(char const*, char const*, char const*, QCoreApplication::Encoding, int)"),
            ("obj_tr", "QObject::tr(char const*, char const*, int)"),
            ("meta_it", "QMetaObject::tr(char const*, char const*, int) const"),
            ("meta_ms", "public: class QString __cdecl QMetaObject::tr(char const *, char const *, int) const"),
            ("meta_tc", "public: class QString __thiscall QMetaObject::tr(char const *, char const *, int) const"),
            ("from8", "QString::fromUtf8(char const*, long long)"),
            ("starts", "QString::startsWith(char const*) const"),
            ("btn", "QPushButton::QPushButton(QWidget*)"),
            ("set_text", "QAbstractButton::setText(QString const&)"),
            ("warn", "QMessageBox::warning(QWidget*, QString const&, QString const&, int)"),
            ("open", "QFileDialog::getOpenFileName(QWidget*, QString const&, QString const&, QString const&)"),
        ]);
        let code = r#"void check(int8 *u,int8 w,int8 dyn,int8 mo)
{
  int8 local_58;
  int8 local_48;
  int8 local_38;
  int8 local_28;
  btn(u[0],w); tr_s(&local_38,"Ctx",dyn,"hint",0xffffffff); set_text(u[0],&local_38);
  btn(u[1],w); tr_s(&local_38,"Ctx",0x51b8,"hint",0xffffffff); set_text(u[1],&local_38);
  btn(u[2],w); tr_s(&local_38,"Ctx","",0,0xffffffff); set_text(u[2],&local_38);
  btn(u[3],w); tr_s("Ctx","NoSret","hint",0xffffffff); set_text(u[3],&local_38);
  btn(u[4],w); tr_s("Ctx",dyn,"hint",0xffffffff); set_text(u[4],&local_38);
  btn(u[5],w); tr_s(&local_38,"Ctx","Stale",0,0xffffffff); tr_s(&local_38,"Ctx","Drop",0); set_text(u[5],&local_38);
  btn(u[6],w); tr_qt4(&local_38,"Ctx","Legacy","hint",1,2); set_text(u[6],&local_38);
  btn(u[7],w); tr_qt4(&local_38,"Ctx",dyn,"hint",1,2); set_text(u[7],&local_38);
  btn(u[8],w); obj_tr("Direct","verb",0xffffffff); set_text(u[8],&local_38);
  btn(u[9],w); obj_tr(dyn,"verb",0xffffffff); set_text(u[9],&local_38);
  btn(u[10],w); meta_it(&local_38,mo,"It","verb",0xffffffff); set_text(u[10],&local_38);
  btn(u[11],w); meta_ms(mo,&local_38,"Ms","verb",0xffffffff); set_text(u[11],&local_38);
  btn(u[12],w); meta_tc(&local_38,"Tc","verb",0xffffffff); set_text(u[12],&local_38);
  btn(u[13],w); meta_it(mo,"NoSretMeta","verb",0xffffffff); set_text(u[13],&local_38);
  btn(u[14],w); meta_ms(mo,&local_38,dyn,"verb",0xffffffff); starts(&local_38,"http"); set_text(u[14],&local_38);
  tr_s(&local_38,"Dlg",dyn,0,0xffffffff); tr_s(&local_28,"Dlg","Disk full",0,0xffffffff); warn(w,&local_38,&local_28,0x400);
  tr_s(&local_58,"Dlg",dyn,0,0xffffffff); from8(&local_48,"/tmp",4); from8(&local_38,"*.txt",5); open(&local_28,w,&local_58,&local_48,&local_38);
  return;
}"#;
        let mut m = crate::analyze::empty_model();
        m.bits = 64;
        m.strings.push(StringRef { address: 0x51b8, value: "Tools".into() });
        let calls: Vec<&str> = names.keys().copied().collect();
        m.functions.push(function("check", &calls, code));
        let found = read(&m.functions[0], &Context::new(&m, &names).unwrap(), &mut 0).unwrap();
        let got: Vec<Option<&str>> = found.views[0].widgets.iter().map(|w| w.label.as_deref()).collect();
        let want = [
            None, Some("Tools"), Some(""), Some("NoSret"), None, None, Some("Legacy"), None,
            Some("Direct"), None, Some("It"), Some("Ms"), Some("Tc"), Some("NoSretMeta"), None,
        ];
        assert_eq!(got, want);
        assert_eq!((found.views[1].title.as_deref(), found.views[1].widgets[0].label.as_deref()), (None, Some("Disk full")));
        assert_eq!(found.views[2].title.as_deref(), None);
    }

    /// `QString("...")`, `fromUtf8` and `fromLatin1` are inline in Qt 5 and leave these calls.
    #[test]
    fn the_helpers_of_qt_5_make_texts() {
        let names = BTreeMap::from([
            ("ascii", "QString::fromAscii_helper(char const*, int)"),
            ("latin", "private: static struct QTypedArrayData<unsigned short> * __cdecl QString::fromLatin1_helper(char const *, int)"),
            ("utf8", "QString::fromUtf8_helper(char const*, int)"),
            ("wide", "QString::QString(QChar const*, int)"),
            ("btn", "QPushButton::QPushButton(QString const&, QWidget*)"),
            ("warn", "QMessageBox::warning(QWidget*, QString const&, QString const&, int)"),
        ]);
        let code = r#"void check(int8 *u,int8 w,int8 dyn)
{
  int4 *piStack_28;
  int4 *piStack_20;
  piStack_28 = (int4 *)ascii("Plain",5); btn(u[0],&piStack_28,w);
  piStack_28 = (int4 *)latin("Latin",5); btn(u[1],&piStack_28,w);
  utf8(&piStack_28,"Utf",3); btn(u[2],&piStack_28,w);
  wide(&piStack_28,"Wide",4); btn(u[3],&piStack_28,w);
  wide(&piStack_28,"W",4); btn(u[4],&piStack_28,w);
  piStack_28 = (int4 *)ascii(dyn,0xffffffff); btn(u[5],&piStack_28,w);
  piStack_28 = (int4 *)ascii("Title",5); piStack_20 = (int4 *)ascii("Message",7); warn(w,&piStack_28,&piStack_20,0x400);
  piStack_28 = (int4 *)ascii(dyn,0xffffffff); piStack_20 = (int4 *)ascii("Only message",12); warn(w,&piStack_28,&piStack_20,0x400);
  return;
}"#;
        let mut m = crate::analyze::empty_model();
        m.bits = 64;
        let calls: Vec<&str> = names.keys().copied().collect();
        m.functions.push(function("check", &calls, code));
        let found = read(&m.functions[0], &Context::new(&m, &names).unwrap(), &mut 0).unwrap();
        let labels = |v: usize| found.views[v].widgets.iter().map(|w| w.label.as_deref()).collect::<Vec<_>>();
        assert_eq!(labels(0), [Some("Plain"), Some("Latin"), Some("Utf"), Some("Wide"), None, None]);
        assert_eq!((found.views[1].title.as_deref(), labels(1)), (Some("Title"), vec![Some("Message")]));
        assert_eq!((found.views[2].title.as_deref(), labels(2)), (None, vec![Some("Only message")]));
    }
}
