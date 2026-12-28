//! Turns Delphi, C++Builder and Lazarus forms (see `dfm`) into the user interface model.
//!
//! The run-time library builds a form from more than its own resource: an inherited form starts
//! from the resources of its ancestors, a frame on a form from the resource of the frame, and a
//! control that is tied to an action takes caption, shortcut and handler from there. The same is
//! done here. Class names say what a component is; the class tables of the program (`delphi`)
//! refine that and lead from the name of an event handler to its code.

use super::dfm::{self, Component, Value};
use super::pe_rsrc::{strip_mnemonic, vk_name};
use crate::ir::{Model, UiEvent, UiMenu, UiMenuItem, UiRect, UiShortcut, UiStyle, UiView, UiWidget};
use std::collections::{BTreeMap, BTreeSet};

const SOURCE: &str = "delphi_dfm";

/// Components that may be copied from ancestors and frames.
const MERGE_BUDGET: usize = 200_000;

#[derive(Default)]
pub struct FormsResult {
    pub frameworks: BTreeSet<String>,
    pub views: Vec<UiView>,
    pub menus: Vec<UiMenu>,
    pub shortcuts: Vec<UiShortcut>,
    pub events: Vec<UiEvent>,
    pub styles: Vec<UiStyle>,
    pub notes: Vec<String>,
}

/// What the program says about its classes.
#[derive(Default)]
struct Classes {
    parents: BTreeMap<String, String>,
    /// By class and method, in lower case: the method's function and address.
    methods: BTreeMap<(String, String), (String, u64)>,
}

impl Classes {
    fn new(m: &Model) -> Self {
        let mut c = Classes::default();
        let names: BTreeMap<u64, &str> = m.functions.iter().map(|f| (f.address, f.name.as_str())).collect();
        for v in &m.vtables {
            if v.instance_size.is_none() {
                continue; // not a Delphi class
            }
            let class = v.class.to_ascii_lowercase();
            if c.parents.contains_key(&class) {
                continue; // units may use the same name; the first one is kept
            }
            c.parents.insert(class.clone(), v.bases.first().map(|b| b.to_ascii_lowercase()).unwrap_or_default());
            for n in &v.named_methods {
                let function = names.get(&n.address).map_or_else(|| format!("{}.{}", v.class, n.name), |s| s.to_string());
                c.methods.entry((class.clone(), n.name.to_ascii_lowercase())).or_insert((function, n.address));
            }
        }
        c
    }

    fn known(&self, class: &str) -> bool {
        self.parents.contains_key(&class.to_ascii_lowercase())
    }

    /// The class and its ancestors, in lower case.
    fn ancestry(&self, class: &str) -> Vec<String> {
        let mut line = vec![class.to_ascii_lowercase()];
        while let Some(p) = self.parents.get(&line[line.len() - 1]).filter(|p| !p.is_empty()) {
            if line.len() > 64 {
                break;
            }
            line.push(p.clone());
        }
        line
    }

    /// `None` if the program does not describe the class.
    fn is_a(&self, class: &str, base: &str) -> Option<bool> {
        self.known(class).then(|| self.ancestry(class).iter().any(|c| c == base))
    }

    fn method(&self, class: &str, name: &str) -> Option<&(String, u64)> {
        let name = name.to_ascii_lowercase();
        self.ancestry(class).into_iter().find_map(|c| self.methods.get(&(c, name.clone())))
    }
}

/// The role that the name of a class suggests, without its leading `T`.
fn role_of_name(class: &str) -> Option<&'static str> {
    let low = class.to_ascii_lowercase();
    let low = low.strip_prefix('t').unwrap_or(&low);
    let has = |s: &str| low.contains(s);
    let ends = |s: &str| low.ends_with(s);
    Some(match low {
        _ if ends("dialog") || ends("list") && (has("image") || has("action")) || ends("timer") => return None,
        _ if ends("menuitem") => "menu_item",
        _ if ends("mainmenu") || ends("popupmenu") || ends("menubar") => "menu",
        _ if ends("radiogroup") || ends("groupbox") || ends("checkgroup") => "group",
        _ if has("radiobutton") => "radio",
        _ if ends("listbox") => "list",
        _ if has("checkbox") || ends("switch") => "checkbox",
        _ if has("combobox") || ends("comboedit") => "combo",
        _ if has("richedit") || has("memo") || has("synedit") => "textarea",
        _ if ends("edit") || ends("numberbox") || ends("spinbox") => "text_input",
        _ if ends("spinbutton") || ends("updown") => "custom",
        _ if ends("button") || ends("btn") => "button",
        _ if ends("listview") || ends("grid") => "table",
        _ if ends("treeview") => "tree",
        _ if ends("tabcontrol") || ends("pagecontrol") || ends("tabset") || ends("notebook") => "tab",
        _ if ends("tabsheet") || ends("tabitem") || low == "page" => "panel",
        _ if ends("statusbar") => "status_bar",
        _ if ends("toolbar") || ends("coolbar") || ends("controlbar") => "toolbar",
        _ if ends("progressbar") || ends("gauge") => "progress",
        _ if ends("trackbar") => "slider",
        _ if ends("scrollbar") => "scrollbar",
        _ if ends("panel") || ends("scrollbox") || ends("frame") || ends("layout") => "panel",
        _ if ends("bevel") || ends("splitter") => "separator",
        _ if ends("image") || ends("imageviewer") => "image",
        _ if ends("paintbox") || ends("chart") => "canvas",
        _ if ends("linklabel") => "link",
        _ if ends("label") || ends("statictext") || low == "text" => "label",
        _ => return None,
    })
}

fn role(c: &Component, classes: &Classes) -> &'static str {
    let line = classes.ancestry(&c.class);
    if let Some(r) = line.iter().find_map(|n| role_of_name(n)) {
        return r;
    }
    let visible = classes
        .is_a(&c.class, "tcontrol")
        .unwrap_or_else(|| ["Width", "Height", "Size.Width", "Position.X", "Align"].iter().any(|n| c.get(n).is_some()));
    if visible {
        "custom"
    } else {
        "component"
    }
}

fn colour_value(name: &str) -> Option<u32> {
    // 0x00BBGGRR, as Windows has it.
    Some(match name.to_ascii_lowercase().as_str() {
        "clblack" => 0x000000,
        "clmaroon" => 0x000080,
        "clgreen" => 0x008000,
        "clolive" => 0x008080,
        "clnavy" => 0x800000,
        "clpurple" => 0x800080,
        "clteal" => 0x808000,
        "clgray" | "clgrey" => 0x808080,
        "clsilver" => 0xc0c0c0,
        "clred" => 0x0000ff,
        "cllime" => 0x00ff00,
        "clyellow" => 0x00ffff,
        "clblue" => 0xff0000,
        "clfuchsia" => 0xff00ff,
        "claqua" => 0xffff00,
        "clwhite" => 0xffffff,
        "clmoneygreen" => 0xc0dcc0,
        "clskyblue" => 0xf0caa6,
        "clcream" => 0xf0fbff,
        "clmedgray" => 0xa4a0a0,
        _ => return None,
    })
}

/// A colour's name, or `#rrggbb`, and in the second place `#rrggbb` where that is known.
fn colour(v: &Value) -> Option<(String, Option<String>)> {
    let rgb = |n: u32| format!("#{:02x}{:02x}{:02x}", n & 0xff, n >> 8 & 0xff, n >> 16 & 0xff);
    match v {
        Value::Ident(s) => Some((s.clone(), colour_value(s).map(rgb))),
        Value::Int(n) => {
            let n = *n as u32;
            // Colours with a high byte come from the system's settings or a palette.
            if n >> 24 == 0 {
                Some((rgb(n), Some(rgb(n))))
            } else {
                Some((format!("${n:08x}"), None))
            }
        }
        _ => None,
    }
}

fn shortcut(n: i64) -> Option<String> {
    let key = (n & 0xff) as u16;
    if n <= 0 || key == 0 {
        return None;
    }
    let mut s = String::new();
    for (bit, name) in [(0x4000, "Ctrl+"), (0x8000, "Alt+"), (0x2000, "Shift+"), (0x1000, "Cmd+")] {
        if n & bit != 0 {
            s.push_str(name);
        }
    }
    Some(s + &vk_name(key, true))
}

/// What is inside of a picture, without its contents.
fn describe_binary(b: &[u8]) -> String {
    let word = |o: usize| b.get(o..o + 4).map(|w| u32::from_le_bytes(w.try_into().unwrap()));
    // `Picture.Data` names the class of the picture; `Glyph.Data` is the size of a bitmap file.
    let class = b.first().and_then(|&n| b.get(1..1 + n as usize)).and_then(|s| std::str::from_utf8(s).ok());
    let class = class.filter(|s| s.len() > 2 && s.starts_with('T') && s.bytes().all(|c| c.is_ascii_alphanumeric()));
    let at = class.map_or(0, |s| 1 + s.len());
    let bitmap = b.get(at + 4..at + 6) == Some(b"BM");
    match (class, bitmap.then(|| (word(at + 22), word(at + 26)))) {
        (_, Some((Some(w), Some(h)))) => format!("bitmap {w}x{}, {} bytes", (h as i32).unsigned_abs(), b.len()),
        (Some(c), _) => format!("{c}, {} bytes", b.len()),
        _ => format!("{} bytes", b.len()),
    }
}

fn number(r: f64) -> String {
    if r == r.trunc() && r.abs() < 1e15 {
        format!("{r:.0}")
    } else {
        format!("{r}")
    }
}

fn list(items: &[String]) -> String {
    serde_json::to_string(items).unwrap_or_default()
}

fn show(v: &Value) -> String {
    match v {
        Value::Nil => "nil".into(),
        Value::Bool(b) => b.to_string(),
        Value::Int(n) => n.to_string(),
        Value::Real(r) => number(*r),
        Value::Text(s) | Value::Ident(s) => s.clone(),
        Value::Set(s) => format!("[{}]", s.join(",")),
        Value::List(l) => list(&l.iter().map(show).collect::<Vec<_>>()),
        Value::Collection(c) => format!("{} items", c.len()),
        Value::Binary(b) => describe_binary(b),
    }
}

/// Names shared with other frameworks, for the properties they have too.
fn common_name(property: &str) -> Option<&'static str> {
    Some(match property.to_ascii_lowercase().as_str() {
        "visible" => "visible",
        "enabled" => "enabled",
        "checked" | "ischecked" | "down" | "ispressed" => "checked",
        "readonly" => "readonly",
        "taborder" => "tab_order",
        "tabstop" => "tab_stop",
        "hint" => "hint",
        "default" => "default",
        "cancel" => "cancel",
        "text" => "text",
        "items.strings" | "tabs.strings" | "pages.strings" => "items",
        "lines.strings" => "lines",
        "itemindex" => "item_index",
        "maxlength" => "max_length",
        "modalresult" => "modal_result",
        "action" => "action",
        "popupmenu" => "popup_menu",
        "align" => "align",
        "radioitem" => "radio",
        "groupindex" => "group_index",
        _ => return None,
    })
}

fn is_event(name: &str, value: &Value) -> bool {
    let last = name.rsplit('.').next().unwrap_or(name);
    let named = last.strip_prefix("On").is_some_and(|r| r.starts_with(|c: char| c.is_ascii_uppercase()));
    named && matches!(value, Value::Ident(_))
}

/// Caption, shortcut and handler of an action, for the controls that are tied to it.
#[derive(Clone, Default)]
struct Action {
    caption: Option<String>,
    shortcut: Option<i64>,
    handler: Option<String>,
    hint: Option<String>,
    /// The form or data module that the handler belongs to.
    owner: String,
}

fn caption(c: &Component) -> Option<String> {
    c.get("Caption").and_then(Value::as_text).map(String::from)
}

fn collect_actions(c: &Component, owner: &str, form: &str, out: &mut BTreeMap<String, Action>) {
    for ch in &c.children {
        if let Some(h) = ch.get("OnExecute").or(ch.get("ShortCut").filter(|_| ch.class.ends_with("Action"))).or(ch.get("Category")) {
            let action = Action {
                caption: caption(ch),
                shortcut: ch.get("ShortCut").and_then(Value::as_int),
                handler: ch.get("OnExecute").and(Some(h)).and_then(Value::as_text).map(String::from),
                hint: ch.get("Hint").and_then(Value::as_text).map(String::from),
                owner: owner.into(),
            };
            out.entry(format!("{form}.{}", ch.name).to_ascii_lowercase()).or_insert(action);
        }
        collect_actions(ch, owner, form, out);
    }
}

/// The ancestor's component with the changes that the descendant stores.
fn overlay<'a>(base: &Component<'a>, over: &Component<'a>, budget: &mut usize) -> Component<'a> {
    let mut out = base.clone();
    out.class.clone_from(&over.class);
    out.name.clone_from(&over.name);
    out.inline = over.inline;
    out.inherited = over.inherited;
    for (n, v) in &over.properties {
        match out.properties.iter_mut().find(|p| p.0.eq_ignore_ascii_case(n)) {
            Some(p) => p.1 = v.clone(),
            None => out.properties.push((n.clone(), v.clone())),
        }
    }
    for ch in &over.children {
        *budget = budget.saturating_sub(1);
        match out.children.iter_mut().find(|b| !ch.name.is_empty() && b.name.eq_ignore_ascii_case(&ch.name)) {
            Some(b) => *b = overlay(b, ch, budget),
            None => {
                let at = ch.position.and_then(|p| usize::try_from(p).ok()).unwrap_or(usize::MAX).min(out.children.len());
                out.children.insert(at, ch.clone());
            }
        }
    }
    out
}

fn count(c: &Component) -> usize {
    1 + c.children.iter().map(count).sum::<usize>()
}

struct Library<'a, 'c> {
    forms: &'c BTreeMap<String, Component<'a>>,
    classes: &'c Classes,
    budget: usize,
    /// Classes whose ancestor or frame has no form in this file.
    missing: BTreeSet<String>,
}

impl<'a> Library<'a, '_> {
    /// Completes a component with what it inherits and with the contents of its frames.
    fn complete(&mut self, c: &Component<'a>, root: bool, depth: usize) -> Component<'a> {
        let base = if depth > 16 {
            None
        } else if root {
            // Every ancestor with a form contributes, the nearest one last.
            self.classes.ancestry(&c.class).into_iter().skip(1).find_map(|n| self.forms.get(&n))
        } else if c.inline && !c.inherited {
            self.forms.get(&c.class.to_ascii_lowercase())
        } else {
            None
        };
        // What the ancestor adds to an inherited component is already in the completed ancestor.
        let mut own = c.clone();
        own.children = c.children.iter().map(|ch| self.complete(ch, false, depth + 1)).collect();
        match base {
            Some(b) if count(b) <= self.budget => {
                self.budget -= count(b);
                let b = self.complete(b, true, depth + 1);
                overlay(&b, &own, &mut self.budget)
            }
            found => {
                if c.inline && !c.inherited || root && c.inherited || found.is_some() {
                    self.missing.insert(c.class.clone());
                }
                own
            }
        }
    }
}

struct Builder<'c> {
    classes: &'c Classes,
    actions: &'c BTreeMap<String, Action>,
    out: FormsResult,
    styles: BTreeMap<String, UiStyle>,
    /// The form being read: its id, class and name.
    form: String,
    class: String,
    name: String,
    ppi: i64,
    /// Handlers without a method in the program, though it describes the form's class.
    unresolved: usize,
}

impl Builder<'_> {
    /// The function behind the name of a handler, and its address.
    fn handler(&mut self, class: &str, name: &str) -> (String, Option<u64>) {
        let method = name.rsplit('.').next().unwrap_or(name);
        match self.classes.method(class, method) {
            Some((f, a)) => (f.clone(), Some(*a)),
            None => {
                self.unresolved += self.classes.known(class) as usize;
                (name.to_string(), None)
            }
        }
    }

    fn event(&mut self, id: &str, trigger: &str, class: &str, name: &str) -> UiEvent {
        let (handler, address) = self.handler(class, name);
        UiEvent {
            widget_id: Some(id.into()),
            trigger: trigger.into(),
            command_id: None,
            handler: Some(handler),
            handler_address: address,
            source_function: None,
        }
    }

    fn action(&self, c: &Component) -> Option<Action> {
        let name = c.get("Action")?.as_text()?.to_ascii_lowercase();
        let key = if name.contains('.') { name } else { format!("{}.{name}", self.name.to_ascii_lowercase()) };
        self.actions.get(&key).cloned()
    }

    /// Fonts and colours are described once and shared by name.
    fn style(&mut self, kind: &str, attributes: BTreeMap<String, String>) -> String {
        let mut name = kind.to_string();
        for v in attributes.values() {
            name.push('_');
            name.extend(v.chars().map(|c| if c.is_alphanumeric() { c.to_ascii_lowercase() } else { '_' }));
        }
        self.styles.entry(name.clone()).or_insert(UiStyle { name: name.clone(), kind: kind.into(), attributes });
        name
    }

    fn font(&mut self, c: &Component) -> Option<String> {
        let get = |n: &str| c.get(&format!("Font.{n}"));
        let mut a: BTreeMap<String, String> = BTreeMap::new();
        if let Some(n) = get("Name").or(get("Family")).and_then(Value::as_text) {
            a.insert("font_family".into(), n.into());
        }
        if let Some(h) = get("Height").and_then(Value::as_int).filter(|h| *h != 0) {
            // A negative height is that of the characters, in pixels.
            a.insert("font_size_pt".into(), number((h.unsigned_abs() as f64 * 720.0 / self.ppi as f64).round() / 10.0));
        } else if let Some(s) = get("Size").and_then(Value::as_int) {
            a.insert("font_size_pt".into(), s.to_string());
        }
        if let Some((name, rgb)) = get("Color").and_then(colour) {
            a.insert("color".into(), rgb.unwrap_or(name));
        }
        if let Some(Value::Set(s)) = get("Style") {
            let s: Vec<String> = s.iter().map(|s| s.trim_start_matches("fs").to_ascii_lowercase()).collect();
            if !s.is_empty() {
                a.insert("font_style".into(), s.join(" "));
            }
        }
        (!a.is_empty()).then(|| self.style("font", a))
    }

    /// Everything that is stored, apart from what the model has a place of its own for.
    fn properties(&mut self, c: &Component) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for (name, value) in &c.properties {
            let low = name.to_ascii_lowercase();
            let placed = matches!(
                low.as_str(),
                "caption"
                    | "left"
                    | "top"
                    | "width"
                    | "height"
                    | "clientwidth"
                    | "clientheight"
                    | "shortcut"
                    | "color"
                    | "position.x"
                    | "position.y"
                    | "size.width"
                    | "size.height"
            );
            if placed || is_event(name, value) || low.starts_with("font.") {
                continue;
            }
            if let Value::Collection(items) = value {
                for (i, item) in items.iter().enumerate() {
                    for (n, v) in item {
                        out.insert(format!("{name}[{i}].{n}"), show(v));
                    }
                }
                if !items.is_empty() {
                    continue;
                }
            }
            if low == "state" {
                match value.as_text() {
                    Some("cbChecked") => out.insert("checked".into(), "true".into()),
                    Some("cbGrayed") => out.insert("checked".into(), "mixed".into()),
                    _ => out.insert(name.clone(), show(value)),
                };
                continue;
            }
            if low == "passwordchar" || low == "password" && *value == Value::Bool(true) {
                out.insert("password".into(), "true".into());
                continue;
            }
            // `Strings` lists hold nothing but text, also when there is a single line.
            out.insert(common_name(name).map_or_else(|| name.clone(), String::from), show(value));
        }
        if let Some((name, rgb)) = c.get("Color").and_then(colour) {
            let mut a = BTreeMap::from([("color".to_string(), name.clone())]);
            if let Some(rgb) = rgb.filter(|r| *r != name) {
                a.insert("rgb".into(), rgb);
            }
            self.style("color", a);
            out.insert("color".into(), name);
        }
        if let Some(f) = self.font(c) {
            out.insert("font".into(), f);
        }
        if let Some(s) = c.get("ShortCut").and_then(Value::as_int).and_then(shortcut) {
            out.insert("shortcut".into(), s);
        }
        if c.inherited {
            out.insert("inherited".into(), "true".into());
        }
        out
    }

    fn bounds(c: &Component) -> Option<UiRect> {
        let get =
            |names: [&str; 2]| names.iter().find_map(|n| c.get(n)).and_then(Value::as_int).map(|n| n.clamp(i32::MIN as i64, i32::MAX as i64) as i32);
        let (width, height) = (get(["Width", "Size.Width"]), get(["Height", "Size.Height"]));
        if width.is_none() && height.is_none() {
            return None;
        }
        Some(UiRect {
            x: get(["Left", "Position.X"]).unwrap_or(0),
            y: get(["Top", "Position.Y"]).unwrap_or(0),
            width: width.unwrap_or(0),
            height: height.unwrap_or(0),
            units: "px".into(),
        })
    }

    fn menu_items(&mut self, children: &[Component], class: &str, depth: usize) -> Vec<UiMenuItem> {
        let mut items = Vec::new();
        for c in children {
            let action = self.action(c);
            let text = caption(c).or(action.as_ref().and_then(|a| a.caption.clone()));
            let separator = text.as_deref() == Some("-");
            let label = if separator { "---".into() } else { text.map(|t| strip_mnemonic(&t)).unwrap_or_else(|| c.name.clone()) };
            let keys = c.get("ShortCut").and_then(Value::as_int).or(action.as_ref().and_then(|a| a.shortcut)).and_then(shortcut);
            let own = c.get("OnClick").and_then(Value::as_text).map(String::from);
            let (handler, handler_address) = match (own, &action) {
                (Some(h), _) => Some(self.handler(class, &h)),
                (None, Some(a)) => a.handler.as_ref().map(|h| self.handler(&a.owner, h)),
                _ => None,
            }
            .map_or((None, None), |(h, a)| (Some(h), a));
            let command = (!c.name.is_empty()).then(|| format!("{}.{}", self.form, c.name));
            // An action has reported its shortcut itself.
            if let Some(keys) = keys.as_ref().filter(|_| c.get("ShortCut").is_some()) {
                self.out.shortcuts.push(UiShortcut {
                    keys: keys.clone(),
                    command_id: command.clone(),
                    action: Some(label.clone()),
                    handler: handler.clone(),
                    view: Some(self.form.clone()),
                });
            }
            let mut properties = self.properties(c);
            properties.remove("shortcut");
            let children = if depth < dfm_depth() { self.menu_items(&c.children, class, depth + 1) } else { Vec::new() };
            items.push(UiMenuItem { label, command_id: command, shortcut: keys, handler, handler_address, properties, separator, children });
        }
        items
    }

    /// `scope` is the id of the form or frame, `class` the class whose methods handle the events.
    fn widget(&mut self, c: &Component, index: usize, scope: &str, class: &str) -> Option<UiWidget> {
        let own = if c.name.is_empty() { format!("{}_{}", c.class, index + 1) } else { c.name.clone() };
        let id = format!("{scope}.{own}");
        let role = role(c, self.classes);
        if role == "menu" && c.children.iter().all(|i| self::role(i, self.classes) == "menu_item") {
            let items = self.menu_items(&c.children, class, 0);
            for (n, v) in c.properties.iter().filter(|p| is_event(&p.0, &p.1)) {
                let e = self.event(&id, n, class, v.as_text().unwrap_or(""));
                self.out.events.push(e);
            }
            self.out.menus.push(UiMenu { id, name: own, source: SOURCE.into(), view: Some(self.form.clone()), items });
            return None;
        }
        let action = self.action(c);
        let mut properties = self.properties(c);
        let mut events = Vec::new();
        for (n, v) in c.properties.iter().filter(|p| is_event(&p.0, &p.1)) {
            events.push(self.event(&id, n, class, v.as_text().unwrap_or("")));
        }
        let mut text = caption(c);
        if let Some(a) = &action {
            text = text.or(a.caption.clone());
            if let Some(h) = a.handler.as_ref().filter(|_| c.get("OnClick").is_none()) {
                events.push(self.event(&id, "OnClick", &a.owner, h));
            }
            if let Some(h) = &a.hint {
                properties.entry("hint".into()).or_insert(h.clone());
            }
            if let Some(s) = a.shortcut.and_then(shortcut) {
                properties.entry("shortcut".into()).or_insert(s);
            }
        }
        // FireMonkey calls the caption `Text`.
        if text.is_none() && matches!(role, "button" | "checkbox" | "radio" | "label" | "group" | "panel") {
            text = c.get("Text").and_then(Value::as_text).map(String::from);
        }
        let label = text.map(|t| strip_mnemonic(&t)).filter(|t| !t.is_empty());
        if let (Some(keys), "component") = (c.get("ShortCut").and_then(Value::as_int).and_then(shortcut), role) {
            self.out.shortcuts.push(UiShortcut {
                keys,
                command_id: Some(id.clone()),
                action: label.clone(),
                handler: events.iter().find(|e| e.trigger == "OnExecute").and_then(|e| e.handler.clone()),
                view: Some(self.form.clone()),
            });
        }
        // The names of components are unique within a frame; its events are those of the form.
        let inner = if c.inline { id.as_str() } else { scope };
        let mut children: Vec<UiWidget> = Vec::new();
        if role == "group" {
            if let Some(Value::List(items)) = c.get("Items.Strings") {
                let chosen = c.get("ItemIndex").and_then(Value::as_int).unwrap_or(-1);
                for (i, item) in items.iter().enumerate() {
                    let mut p = BTreeMap::new();
                    if i as i64 == chosen {
                        p.insert("checked".into(), "true".into());
                    }
                    children.push(UiWidget {
                        id: format!("{id}[{i}]"),
                        role: "radio".into(),
                        framework_class: None,
                        label: Some(strip_mnemonic(&show(item))),
                        resource_id: None,
                        bounds: None,
                        properties: p,
                        events: Vec::new(),
                        children: Vec::new(),
                    });
                }
                properties.remove("items");
            }
        }
        let nested: Vec<UiWidget> = c.children.iter().enumerate().filter_map(|(i, ch)| self.widget(ch, i, inner, class)).collect();
        children.extend(nested);
        Some(UiWidget {
            id,
            role: role.into(),
            framework_class: Some(c.class.clone()),
            label,
            resource_id: None,
            bounds: if role == "component" { None } else { Self::bounds(c) },
            properties,
            events,
            children,
        })
    }

    fn view(&mut self, c: &Component, framework: &str) {
        self.ppi = c.get("PixelsPerInch").and_then(Value::as_int).filter(|p| (24..=1000).contains(p)).unwrap_or(96);
        let line = self.classes.ancestry(&c.class);
        let is = |base: &str| line.iter().any(|n| n == base);
        let size = |n: &str| c.get(n).and_then(Value::as_int);
        let visual = ["ClientWidth", "ClientHeight", "Caption", "Font.Name", "Color", "PixelsPerInch"].iter().any(|n| c.get(n).is_some());
        let dialog = matches!(c.get("BorderStyle").and_then(Value::as_text), Some("bsDialog" | "Dialog" | "Single"));
        let kind = if is("tdatamodule") || !self.classes.known(&c.class) && !visual {
            "data_module"
        } else if is("tcustomframe") || c.class.ends_with("Frame") && c.get("Caption").is_none() {
            "panel"
        } else if dialog || c.class.ends_with("Dlg") || c.class.ends_with("Dialog") {
            "dialog"
        } else {
            "window"
        };
        let id = self.form.clone();
        let mut events = Vec::new();
        for (n, v) in c.properties.iter().filter(|p| is_event(&p.0, &p.1)) {
            events.push(self.event(&id, n, &c.class, v.as_text().unwrap_or("")));
        }
        let mut properties = self.properties(c);
        properties.insert("class".into(), c.class.clone());
        let widgets = c.children.iter().enumerate().filter_map(|(i, ch)| self.widget(ch, i, &id, &c.class)).collect();
        let bounds = Self::bounds(c).or(size("ClientWidth").map(|_| UiRect { x: 0, y: 0, width: 0, height: 0, units: "px".into() })).map(|mut b| {
            let clip = |n: i64| n.clamp(0, i32::MAX as i64) as i32;
            b.x = size("Left").map_or(b.x, |n| n.clamp(i32::MIN as i64, i32::MAX as i64) as i32);
            b.y = size("Top").map_or(b.y, |n| n.clamp(i32::MIN as i64, i32::MAX as i64) as i32);
            // The coordinates of the controls are those of the area inside of the border.
            b.width = size("ClientWidth").map_or(b.width, clip);
            b.height = size("ClientHeight").map_or(b.height, clip);
            b
        });
        self.out.views.push(UiView {
            id,
            name: if c.name.is_empty() { c.class.clone() } else { c.name.clone() },
            title: caption(c).filter(|t| !t.trim().is_empty()),
            kind: kind.into(),
            source: SOURCE.into(),
            framework: Some(framework.into()),
            builder_function: None,
            properties,
            events,
            bounds: bounds.filter(|_| kind != "data_module"),
            widgets,
        });
    }
}

/// Menus come from a parsed form, so they are nested no deeper than one.
fn dfm_depth() -> usize {
    64
}

fn framework(c: &Component, cpp: bool) -> &'static str {
    fn any(c: &Component, names: &[&str]) -> bool {
        names.iter().any(|n| c.get(n).is_some()) || c.children.iter().any(|ch| any(ch, names))
    }
    if c.get("LCLVersion").is_some() {
        "Lazarus LCL"
    } else if any(c, &["FormFactor.Width", "FormFactor.Devices", "Size.PlatformDefault", "Size.Width", "Position.X"]) {
        if cpp {
            "C++Builder FireMonkey"
        } else {
            "Delphi FireMonkey"
        }
    } else if cpp {
        "C++Builder VCL"
    } else {
        "Delphi VCL"
    }
}

/// `resources`: the RCDATA resources that start with the signature of a form, by name.
/// `markers`: names of resources that only Delphi and C++Builder write.
pub fn extract(data: &[u8], resources: &[(String, Vec<u8>)], markers: &BTreeSet<String>, m: &Model) -> FormsResult {
    let classes = Classes::new(m);
    let mut budget = dfm::BUDGET;
    let mut notes = Vec::new();
    let mut read: Vec<Component> = Vec::new();
    for (name, bytes) in resources {
        let Some(p) = dfm::parse(bytes, &mut budget) else { continue };
        if let Some(e) = p.error {
            notes.push(format!("form resource '{name}' could not be read completely: {e}"));
        }
        if !p.root.class.is_empty() {
            read.push(p.root);
        }
    }
    if resources.is_empty() {
        read = dfm::scan(data, &mut budget).into_iter().map(|f| f.1).collect();
        if let Some(e) = dfm::parse(data, &mut dfm::BUDGET.clone()).and_then(|p| p.error) {
            notes.push(format!("the form could not be read completely: {e}"));
        }
    }
    let cpp = m.exports.iter().any(|e| e.name.trim_start_matches('_') == "CPPdebugHook");
    let linked = classes.known("TCustomForm") || markers.contains("DVCLAL");
    if read.is_empty() {
        let mut out = FormsResult { notes, ..Default::default() };
        if linked || !resources.is_empty() {
            out.frameworks.insert(if cpp { "C++Builder VCL" } else { "Delphi VCL" }.into());
            out.notes.push("the program contains Delphi's form classes, but no form could be read; its windows are not described".into());
        }
        return out;
    }

    let mut by_class: BTreeMap<String, Component> = BTreeMap::new();
    for c in &read {
        by_class.entry(c.class.to_ascii_lowercase()).or_insert_with(|| c.clone());
    }
    let mut library = Library { forms: &by_class, classes: &classes, budget: MERGE_BUDGET, missing: BTreeSet::new() };
    let read: Vec<Component> = read.iter().map(|c| library.complete(c, true, 0)).collect();
    if !library.missing.is_empty() {
        let names: Vec<String> = library.missing.into_iter().collect();
        notes.push(format!("the inherited parts of {} are not in this file", names.join(", ")));
    }

    let mut actions = BTreeMap::new();
    for c in &read {
        collect_actions(c, &c.class, &c.name, &mut actions);
    }
    let mut b = Builder {
        classes: &classes,
        actions: &actions,
        out: FormsResult { notes, ..Default::default() },
        styles: BTreeMap::new(),
        form: String::new(),
        class: String::new(),
        name: String::new(),
        ppi: 96,
        unresolved: 0,
    };
    let mut used = BTreeSet::new();
    for c in &read {
        let name = if c.name.is_empty() { &c.class } else { &c.name };
        let mut id = name.clone();
        let mut n = 2;
        while !used.insert(id.to_ascii_lowercase()) {
            id = format!("{name}_{n}");
            n += 1;
        }
        (b.form, b.class, b.name) = (id, c.class.clone(), c.name.clone());
        let framework = framework(c, cpp);
        b.out.frameworks.insert(framework.into());
        b.view(c, framework);
    }
    if b.unresolved > 0 {
        b.out.notes.push(format!("{} event handlers are not among the methods that their form describes", b.unresolved));
    }
    b.out.styles = b.styles.into_values().collect();
    b.out
}

#[cfg(test)]
mod tests {
    use super::super::dfm::build::*;
    use super::*;
    use crate::ir::{NamedMethod, Vtable};

    fn class(name: &str, base: &str, methods: &[(&str, u64)]) -> Vtable {
        Vtable {
            class: name.into(),
            address: 0x1000,
            bases: if base.is_empty() { Vec::new() } else { vec![base.into()] },
            methods: Vec::new(),
            unit: None,
            instance_size: Some(4),
            named_methods: methods.iter().map(|m| NamedMethod { name: m.0.into(), address: m.1 }).collect(),
        }
    }

    fn read(forms: &[Vec<u8>], classes: Vec<Vtable>) -> FormsResult {
        let mut m = crate::analyze::empty_model();
        m.vtables = classes;
        let resources: Vec<(String, Vec<u8>)> = forms.iter().map(|f| ("F".to_string(), f.clone())).collect();
        extract(&[], &resources, &BTreeSet::new(), &m)
    }

    fn place(x: i32, y: i32, w: i32, h: i32) -> Vec<(&'static str, Vec<u8>)> {
        vec![("Left", int(x)), ("Top", int(y)), ("Width", int(w)), ("Height", int(h))]
    }

    #[test]
    fn a_form_with_controls_menu_and_action() {
        let button = component(
            "TButton",
            "Button1",
            &[
                place(8, 9, 75, 25),
                vec![
                    ("Caption", text("&Run && go")),
                    ("Hint", text("Starts")),
                    ("TabOrder", int(2)),
                    ("Enabled", vec![8]),
                    ("OnClick", ident("Button1Click")),
                ],
            ]
            .concat(),
            &[],
        );
        let group = component(
            "TRadioGroup",
            "Units",
            &[place(8, 40, 100, 60), vec![("Caption", text("Units")), ("ItemIndex", int(1)), ("Items.Strings", strings(&["SI", "&English"]))]]
                .concat(),
            &[],
        );
        let save = component(
            "TMenuItem",
            "Save1",
            &[("Caption", text("&Save")), ("ShortCut", int(0x4053)), ("Checked", vec![9]), ("OnClick", ident("Save1Click"))],
            &[],
        );
        let line = component("TMenuItem", "N1", &[("Caption", text("-"))], &[]);
        let quit = component("TMenuItem", "Quit1", &[("Action", ident("DoQuit"))], &[]);
        let file = component("TMenuItem", "File1", &[("Caption", text("&File"))], &[save, line, quit]);
        let menu = component("TMainMenu", "MainMenu1", &[("Left", int(1)), ("Top", int(2))], &[file]);
        let act =
            component("TAction", "DoQuit", &[("Caption", text("E&xit")), ("ShortCut", int(0x8073)), ("OnExecute", ident("DoQuitExecute"))], &[]);
        let acts = component("TActionList", "ActionList1", &[("Left", int(1))], &[act]);
        let f = form(component(
            "TMain",
            "Main",
            &[
                ("Left", int(5)),
                ("Top", int(6)),
                ("BorderStyle", ident("bsDialog")),
                ("Caption", text("Main window")),
                ("ClientHeight", int(200)),
                ("ClientWidth", int(300)),
                ("Color", ident("clBtnFace")),
                ("Font.Height", int(-11)),
                ("Font.Name", text("Tahoma")),
                ("Font.Color", int(0x0000ff)),
                ("Font.Style", [vec![11], short("fsBold"), vec![0]].concat()),
                ("PixelsPerInch", int(96)),
                ("OnCreate", ident("FormCreate")),
            ],
            &[button, group, menu, acts],
        ));
        let ui = read(
            &[f],
            vec![
                class("TMain", "TForm", &[("button1click", 0x2000), ("FormCreate", 0x3000)]),
                class("TForm", "TCustomForm", &[("DoQuitExecute", 0x4000)]),
            ],
        );

        assert_eq!(ui.frameworks.iter().collect::<Vec<_>>(), ["Delphi VCL"]);
        let v = &ui.views[0];
        assert_eq!((v.id.as_str(), v.title.as_deref(), v.kind.as_str()), ("Main", Some("Main window"), "dialog"));
        assert_eq!(v.bounds, Some(UiRect { x: 5, y: 6, width: 300, height: 200, units: "px".into() }));
        assert_eq!(v.events[0].handler_address, Some(0x3000));
        assert_eq!(v.properties["font"], "font__ff0000_tahoma_8_3_bold");
        assert_eq!(ui.styles.iter().map(|s| s.kind.as_str()).collect::<Vec<_>>(), ["color", "font"]);

        let b = &v.widgets[0];
        assert_eq!((b.id.as_str(), b.role.as_str(), b.label.as_deref()), ("Main.Button1", "button", Some("Run & go")));
        assert_eq!((b.properties["tab_order"].as_str(), b.properties["enabled"].as_str(), b.properties["hint"].as_str()), ("2", "false", "Starts"));
        assert_eq!(b.events[0].trigger, "OnClick");
        assert_eq!((b.events[0].handler.as_deref(), b.events[0].handler_address), (Some("TMain.button1click"), Some(0x2000)));

        let units = &v.widgets[1].children;
        assert_eq!(units.iter().map(|r| r.label.as_deref().unwrap()).collect::<Vec<_>>(), ["SI", "English"]);
        assert_eq!((units[0].properties.get("checked"), units[1].properties["checked"].as_str()), (None, "true"));

        let file = &ui.menus[0].items[0];
        assert_eq!((ui.menus[0].id.as_str(), ui.menus[0].view.as_deref(), file.label.as_str()), ("Main.MainMenu1", Some("Main"), "File"));
        assert_eq!((file.children[0].shortcut.as_deref(), file.children[0].properties["checked"].as_str()), (Some("Ctrl+S"), "true"));
        assert_eq!((file.children[0].handler.as_deref(), file.children[0].handler_address), (Some("Save1Click"), None));
        assert!(file.children[1].separator);
        // Caption, shortcut and handler of the last item come from its action.
        let quit = &file.children[2];
        assert_eq!((quit.label.as_str(), quit.shortcut.as_deref(), quit.handler_address), ("Exit", Some("Alt+F4"), Some(0x4000)));
        assert_eq!(ui.shortcuts.iter().map(|s| s.keys.as_str()).collect::<Vec<_>>(), ["Ctrl+S", "Alt+F4"]);
        // The list of actions is not visible.
        assert_eq!((v.widgets[2].role.as_str(), &v.widgets[2].bounds), ("component", &None));
        assert_eq!(ui.notes, ["1 event handlers are not among the methods that their form describes"]);
    }

    #[test]
    fn ancestors_and_frames_are_completed() {
        let ok = component("TButton", "OK", &[place(1, 1, 50, 20), vec![("Caption", text("OK"))]].concat(), &[]);
        let base = form(component("TBase", "Base", &[("Caption", text("Base")), ("ClientWidth", int(90)), ("ClientHeight", int(80))], &[ok]));
        let edit = component("TEdit", "Edit1", &[place(0, 0, 60, 21), vec![("Text", text("x"))]].concat(), &[]);
        let frame = form(component("TPick", "Pick", &[("Width", int(70)), ("Height", int(30))], &[edit]));
        let moved = [vec![0xf1], component("TButton", "OK", &[("Left", int(33))], &[])].concat();
        let changed = [vec![0xf1], component("TEdit", "Edit1", &[("Text", text("y"))], &[])].concat();
        let placed = [vec![0xf4], component("TPick", "Pick1", &[("Left", int(4))], &[changed])].concat();
        let derived = form([vec![0xf1], component("TDerived", "Derived", &[("Caption", text("Derived"))], &[moved, placed])].concat());
        let ui = read(
            &[derived, base, frame],
            vec![class("TDerived", "TBase", &[]), class("TBase", "TForm", &[]), class("TPick", "TFrame", &[]), class("TFrame", "TCustomFrame", &[])],
        );
        assert!(ui.notes.is_empty(), "{:?}", ui.notes);
        let v = &ui.views[0];
        assert_eq!((v.title.as_deref(), v.bounds.as_ref().unwrap().width), (Some("Derived"), 90));
        assert_eq!((v.widgets[0].label.as_deref(), v.widgets[0].bounds.as_ref().unwrap().x), (Some("OK"), 33));
        let edit = &v.widgets[1].children[0];
        assert_eq!((edit.id.as_str(), edit.properties["text"].as_str(), edit.bounds.as_ref().unwrap().width), ("Derived.Pick1.Edit1", "y", 60));
        assert_eq!(ui.views[2].kind, "panel");
    }

    #[test]
    fn frames_that_contain_themselves_end() {
        let inner = |n: &str| [vec![0xf4], component("TLoop", n, &[], &[])].concat();
        let f = form(component("TLoop", "Loop", &[("Width", int(1))], &[inner("A"), inner("B")]));
        let ui = read(&[f], Vec::new());
        assert_eq!(ui.views.len(), 1);
        assert!(!ui.notes.is_empty());
    }

    #[test]
    fn unreadable_forms_are_reported() {
        let mut f = form(component("TForm1", "Form1", &[("Caption", text("x"))], &[component("TEdit", "Edit1", &[], &[])]));
        f.truncate(f.len() - 4);
        let ui = read(&[f], Vec::new());
        assert_eq!(ui.views[0].widgets.len(), 1);
        assert_eq!(ui.notes, ["form resource 'F' could not be read completely: the form ends too early at offset 0x24"]);
        let ui = read(&[b"TPF0".to_vec()], Vec::new());
        assert!(ui.views.is_empty() && ui.notes.len() == 2 && ui.frameworks.contains("Delphi VCL"));
        // Form classes without forms.
        let ui = read(&[], vec![class("TCustomForm", "", &[])]);
        assert_eq!(ui.notes.len(), 1);
        assert!(read(&[], Vec::new()).frameworks.is_empty());
    }

    #[test]
    fn frameworks_are_told_apart() {
        let fmx = component(
            "TButton",
            "Button1",
            &[("Position.X", int(4)), ("Position.Y", int(5)), ("Size.Width", int(80)), ("Size.Height", int(22)), ("Text", text("Go"))],
            &[],
        );
        let fmx = form(component("TForm1", "Form1", &[("Caption", text("a")), ("ClientWidth", int(100))], &[fmx]));
        let lcl = form(component("TForm2", "Form2", &[("Caption", text("b")), ("LCLVersion", text("3.0.0.3"))], &[]));
        let ui = read(&[fmx, lcl], Vec::new());
        assert_eq!(ui.frameworks.iter().collect::<Vec<_>>(), ["Delphi FireMonkey", "Lazarus LCL"]);
        let b = &ui.views[0].widgets[0];
        assert_eq!((b.label.as_deref(), b.bounds.as_ref().unwrap().width), (Some("Go"), 80));
    }

    #[test]
    fn keys_colours_and_pictures() {
        assert_eq!(shortcut(0x4053).as_deref(), Some("Ctrl+S"));
        assert_eq!(shortcut(0x6070).as_deref(), Some("Ctrl+Shift+F1"));
        assert_eq!(shortcut(0), None);
        assert_eq!(colour(&Value::Int(0x00ff8000)), Some(("#0080ff".into(), Some("#0080ff".into()))));
        assert_eq!(colour(&Value::Ident("clBtnFace".into())), Some(("clBtnFace".into(), None)));
        assert_eq!(colour(&Value::Int(-16777211)), Some(("$ff000005".into(), None)));
        let mut bmp = vec![30, 0, 0, 0, b'B', b'M'];
        bmp.extend([0; 16]);
        bmp.extend(32u32.to_le_bytes());
        bmp.extend(16u32.to_le_bytes());
        assert_eq!(describe_binary(&bmp), "bitmap 32x16, 30 bytes");
        assert_eq!(describe_binary(&[&[5][..], b"TIcon", &[1, 2]].concat()), "TIcon, 8 bytes");
        assert_eq!(describe_binary(&[255, 1]), "2 bytes");
    }
}
