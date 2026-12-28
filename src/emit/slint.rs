//! Slint (`.slint`) declarative UI programming language emitter (`-f slint`).
//!
//! Translates the framework-agnostic `ir::UiModel` (GUI windows/dialogs and TUI screens) into
//! clean, idiomatic Slint components with typed callbacks, widget trees, and keyboard bindings.

use crate::ir::*;
use std::collections::BTreeSet;
use std::fmt::Write;

fn slint_str(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => {}
            '\t' => o.push_str("  "),
            c if c.is_control() => {}
            c => o.push(c),
        }
    }
    o + "\""
}

fn pascal_ident(raw: &str, fallback: &str) -> String {
    let mut out = String::new();
    let mut cap = true;
    for c in raw.chars() {
        if c.is_ascii_alphanumeric() {
            if cap {
                out.push(c.to_ascii_uppercase());
                cap = false;
            } else {
                out.push(c);
            }
        } else {
            cap = true;
        }
    }
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() {
        format!("{fallback}{out}")
    } else {
        out
    }
}

fn kebab_ident(raw: &str, fallback: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for c in raw.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let out = out.trim_end_matches('-').to_string();
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() {
        format!("{fallback}-{out}").trim_end_matches('-').to_string()
    } else {
        out
    }
}

fn scale_x(v: i32, units: &str) -> i32 {
    match units {
        "dlu" => (v * 3) / 2,
        "cells" => v * 9,
        _ => v,
    }
}

fn scale_y(v: i32, units: &str) -> i32 {
    match units {
        "dlu" => v * 2,
        "cells" => v * 18,
        _ => v,
    }
}

/// Timers, lists of images and the like: they belong to a window but are not seen on it.
fn visual(widgets: &[UiWidget]) -> impl Iterator<Item = &UiWidget> {
    widgets.iter().filter(|w| w.role != "component")
}

fn all_positioned(widgets: &[UiWidget]) -> bool {
    visual(widgets).next().is_some() && visual(widgets).all(|w| w.bounds.is_some())
}

/// Properties that have a counterpart. They are only known for frameworks that store them.
fn emit_state(w: &UiWidget, slint_type: &str, pad: &str, o: &mut String) {
    let get = |k: &str| w.properties.get(k).map(String::as_str);
    if get("visible") == Some("false") {
        let _ = writeln!(o, "{pad}    visible: false;");
    }
    if matches!(slint_type, "Button" | "CheckBox" | "LineEdit" | "TextEdit" | "ComboBox" | "Slider") && get("enabled") == Some("false") {
        let _ = writeln!(o, "{pad}    enabled: false;");
    }
    if slint_type == "CheckBox" && get("checked") == Some("true") {
        let _ = writeln!(o, "{pad}    checked: true;");
    }
    if matches!(slint_type, "LineEdit" | "TextEdit") {
        if let Some(t) = get("text").or(get("lines")).filter(|t| !t.is_empty()) {
            let lines: Vec<String> = serde_json::from_str(t).unwrap_or_else(|_| vec![t.to_string()]);
            let _ = writeln!(o, "{pad}    text: {};", slint_str(&lines.join("\n")));
        }
        if get("readonly") == Some("true") {
            let _ = writeln!(o, "{pad}    read-only: true;");
        }
    }
    if let (true, Some(items)) = (slint_type == "ComboBox", get("items").and_then(|t| serde_json::from_str::<Vec<String>>(t).ok())) {
        let items: Vec<String> = items.iter().map(|i| slint_str(i)).collect();
        let _ = writeln!(o, "{pad}    model: [{}];", items.join(", "));
    }
}

fn collect_callbacks(widgets: &[UiWidget], out: &mut BTreeSet<String>) {
    for w in widgets {
        for ev in &w.events {
            if let Some(h) = &ev.handler {
                out.insert(kebab_ident(h, "on-action"));
            }
        }
        collect_callbacks(&w.children, out);
    }
}

fn collect_menu_callbacks(items: &[UiMenuItem], out: &mut BTreeSet<String>) {
    for it in items {
        if let Some(h) = &it.handler {
            out.insert(kebab_ident(h, "on-menu"));
        }
        collect_menu_callbacks(&it.children, out);
    }
}

fn emit_widget(w: &UiWidget, positioned: bool, is_tui: bool, depth: usize, o: &mut String) {
    let pad = "    ".repeat(depth);
    let label = w.label.as_deref().unwrap_or("");
    let slint_type = match w.role.as_str() {
        "button" | "link" => "Button",
        "checkbox" | "radio" => "CheckBox",
        "text_input" => "LineEdit",
        "textarea" => "TextEdit",
        "combo" => "ComboBox",
        "slider" => "Slider",
        "progress" => "ProgressIndicator",
        "group" => "GroupBox",
        "tab" => "TabWidget",
        "list" | "table" | "tree" => "ListView",
        "box" => "VerticalBox",
        "grid" => "GridBox",
        "separator" => "Rectangle",
        "label" | "status_bar" => "Text",
        _ => "Rectangle",
    };

    let _ = writeln!(o, "{pad}{slint_type} {{");
    if positioned {
        if let Some(b) = &w.bounds {
            let _ = writeln!(o, "{pad}    x: {}px;", scale_x(b.x, &b.units));
            let _ = writeln!(o, "{pad}    y: {}px;", scale_y(b.y, &b.units));
            if b.width > 0 {
                let _ = writeln!(o, "{pad}    width: {}px;", scale_x(b.width, &b.units).max(24));
            }
            if b.height > 0 {
                let _ = writeln!(o, "{pad}    height: {}px;", scale_y(b.height, &b.units).max(18));
            }
        }
    }
    match slint_type {
        "Button" | "CheckBox" => {
            let _ = writeln!(o, "{pad}    text: {};", slint_str(if label.is_empty() { &w.id } else { label }));
            if let Some(ev) = w.events.iter().find(|e| e.trigger == "OnClick").or(w.events.first()) {
                if let Some(h) = &ev.handler {
                    let cb = kebab_ident(h, "on-action");
                    if slint_type == "Button" {
                        let _ = writeln!(o, "{pad}    clicked => {{ root.{cb}(); }}");
                    } else {
                        let _ = writeln!(o, "{pad}    toggled => {{ root.{cb}(); }}");
                    }
                }
            }
        }
        "LineEdit" => {
            if !label.is_empty() {
                let _ = writeln!(o, "{pad}    placeholder-text: {};", slint_str(label));
            }
            if w.properties.get("password").map(String::as_str) == Some("true") {
                let _ = writeln!(o, "{pad}    input-type: InputType.password;");
            }
        }
        "TextEdit" => {
            if !label.is_empty() {
                let _ = writeln!(o, "{pad}    text: {};", slint_str(label));
            }
        }
        "Text" => {
            let _ = writeln!(o, "{pad}    text: {};", slint_str(label));
            if is_tui {
                let _ = writeln!(o, "{pad}    color: #e6edf3;");
                let _ = writeln!(o, "{pad}    font-family: \"monospace\";");
            }
        }
        "GroupBox" => {
            if !label.is_empty() {
                let _ = writeln!(o, "{pad}    title: {};", slint_str(label));
            }
        }
        "Rectangle" if w.role == "separator" => {
            let _ = writeln!(o, "{pad}    height: 1px;");
            let _ = writeln!(o, "{pad}    background: #8b949e;");
        }
        "Rectangle" => {
            if is_tui {
                let _ = writeln!(o, "{pad}    border-width: 1px;");
                let _ = writeln!(o, "{pad}    border-color: #30363d;");
                if !label.is_empty() {
                    let _ = writeln!(o, "{pad}    Text {{ text: {}; color: #58a6ff; font-family: \"monospace\"; }}", slint_str(label));
                }
            }
        }
        _ => {}
    }
    emit_state(w, slint_type, &pad, o);
    let positioned = all_positioned(&w.children);
    for ch in visual(&w.children) {
        emit_widget(ch, positioned, is_tui, depth + 1, o);
    }
    let _ = writeln!(o, "{pad}}}");
}

/// Slint's standard widgets have no nested menus, so what is below the first level is a comment.
fn describe_items(items: &[UiMenuItem], depth: usize, o: &mut String) {
    for it in items.iter().filter(|i| !i.separator) {
        let keys = it.shortcut.as_ref().map_or(String::new(), |s| format!(" [{s}]"));
        let handler = it.handler.as_ref().map_or(String::new(), |h| format!(" -> {h}"));
        let _ = writeln!(o, "    // {}{}{keys}{handler}", "  ".repeat(depth), slint_str(&it.label));
        describe_items(&it.children, depth + 1, o);
    }
}

pub fn render(m: &Model) -> String {
    let mut o = format!("// Generated by {} from {} (SHA-256 {})\n", m.generator, m.title(), &m.sha256[..m.sha256.len().min(12)]);
    let Some(ui) = &m.ui else {
        let _ = writeln!(o, "// No GUI or TUI elements were detected in this binary.");
        return o;
    };
    let _ = writeln!(o, "// UI kind: {} | Frameworks: {}\n", ui.kind, ui.frameworks.join(", "));
    let _ = writeln!(
        o,
        "import {{ Button, CheckBox, ComboBox, GridBox, GroupBox, HorizontalBox, LineEdit, ListView, ProgressIndicator, Slider, TabWidget, TextEdit, VerticalBox }} from \"std-widgets.slint\";\n"
    );

    let mut used_names = BTreeSet::new();
    let mut views = ui.views.clone();
    if views.is_empty() {
        views.push(UiView {
            id: "main_view".into(),
            name: "MainWindow".into(),
            title: Some(m.title()),
            kind: if ui.kind == "tui" { "screen" } else { "window" }.into(),
            source: "synthesized".into(),
            framework: ui.frameworks.first().cloned(),
            builder_function: None,
            properties: Default::default(),
            events: Vec::new(),
            bounds: None,
            widgets: Vec::new(),
        });
    }

    for (idx, v) in views.iter().enumerate() {
        let mut comp = pascal_ident(&v.name, "View");
        while !used_names.insert(comp.clone()) {
            comp.push_str(&format!("{}", idx + 1));
        }
        let is_tui = ui.kind == "tui" || v.source.starts_with("tui_");
        let mut callbacks = BTreeSet::new();
        collect_callbacks(&v.widgets, &mut callbacks);
        // Menus and shortcuts that do not say where they belong are shown on the first view.
        let here = |view: &Option<String>| view.as_ref().map_or(idx == 0, |id| *id == v.id);
        let menus: Vec<&UiMenu> = ui.menus.iter().filter(|m| here(&m.view)).collect();
        for menu in &menus {
            collect_menu_callbacks(&menu.items, &mut callbacks);
        }
        {
            for sc in ui.shortcuts.iter().filter(|s| if v.source == "delphi_dfm" { here(&s.view) } else { idx == 0 }) {
                if let Some(h) = &sc.handler {
                    callbacks.insert(kebab_ident(h, "on-key"));
                }
            }
        }

        let _ = writeln!(o, "// Source: {}{}", v.source, v.builder_function.as_ref().map_or(String::new(), |b| format!(" (function {b})")));
        let _ = writeln!(o, "export component {comp} inherits Window {{");
        let title = v.title.as_deref().unwrap_or(&v.name);
        let _ = writeln!(o, "    title: {};", slint_str(title));
        if let Some(b) = &v.bounds {
            if b.width > 0 && b.height > 0 {
                let _ = writeln!(o, "    preferred-width: {}px;", scale_x(b.width, &b.units).max(200));
                let _ = writeln!(o, "    preferred-height: {}px;", scale_y(b.height, &b.units).max(120));
            }
        }
        if is_tui {
            let _ = writeln!(o, "    background: #0d1117;");
        }
        for cb in &callbacks {
            let _ = writeln!(o, "    callback {cb}();");
        }

        // Render top menu bar on the primary component when menus exist.
        if !menus.is_empty() {
            let _ = writeln!(o, "    HorizontalBox {{");
            for menu in &menus {
                for item in &menu.items {
                    if item.separator {
                        continue;
                    }
                    let _ = write!(o, "        Button {{ text: {};", slint_str(&item.label));
                    if let Some(h) = &item.handler {
                        let _ = write!(o, " clicked => {{ root.{}(); }}", kebab_ident(h, "on-menu"));
                    }
                    let _ = writeln!(o, " }}");
                }
            }
            let _ = writeln!(o, "    }}");
            for menu in menus.iter().filter(|m| m.view.is_some()) {
                let _ = writeln!(o, "    // Menu {}:", slint_str(&menu.name));
                describe_items(&menu.items, 1, &mut o);
            }
        }

        if all_positioned(&v.widgets) {
            for w in visual(&v.widgets) {
                emit_widget(w, true, is_tui, 1, &mut o);
            }
        } else {
            let _ = writeln!(o, "    VerticalBox {{");
            for w in visual(&v.widgets) {
                emit_widget(w, false, is_tui, 2, &mut o);
            }
            if idx == 0 && !ui.shortcuts.is_empty() {
                let hint: Vec<String> = ui
                    .shortcuts
                    .iter()
                    .take(12)
                    .map(|s| format!("[{}] {}", s.keys, s.action.as_deref().or(s.handler.as_deref()).unwrap_or("action")))
                    .collect();
                let _ = writeln!(
                    o,
                    "        Text {{ text: {};{} }}",
                    slint_str(&hint.join("  ")),
                    if is_tui { " color: #8b949e; font-family: \"monospace\";" } else { "" }
                );
            }
            let _ = writeln!(o, "    }}");
        }
        let _ = writeln!(o, "}}\n");
    }

    if !ui.transitions.is_empty() {
        let _ = writeln!(o, "// UX Navigation Transitions:");
        for tr in &ui.transitions {
            let _ = writeln!(o, "//   {} -> {} (trigger: {})", tr.from_view, tr.to_view, tr.trigger);
        }
    }
    o
}
