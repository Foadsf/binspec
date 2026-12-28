//! Qt QML (`.qml`) declarative UI language emitter (`-f qml`).

use crate::ir::*;
use std::collections::BTreeSet;
use std::fmt::Write;

fn qml_str(s: &str) -> String {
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

fn qml_ident(raw: &str, fallback: &str) -> String {
    let mut out = String::new();
    for c in raw.chars() {
        if c.is_ascii_alphanumeric() || c == '_' {
            out.push(c);
        } else {
            out.push('_');
        }
    }
    let out = out.trim_matches('_').to_string();
    if out.is_empty() || !out.as_bytes()[0].is_ascii_alphabetic() {
        format!("{fallback}_{out}").trim_end_matches('_').to_string()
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
fn emit_state(w: &UiWidget, qtype: &str, pad: &str, o: &mut String) {
    let get = |k: &str| w.properties.get(k).map(String::as_str);
    for k in ["visible", "enabled"] {
        if get(k) == Some("false") {
            let _ = writeln!(o, "{pad}    {k}: false");
        }
    }
    if matches!(qtype, "CheckBox" | "RadioButton") && get("checked") == Some("true") {
        let _ = writeln!(o, "{pad}    checked: true");
    }
    if matches!(qtype, "TextField" | "TextArea") {
        if let Some(t) = get("text").or(get("lines")).filter(|t| !t.is_empty()) {
            let lines: Vec<String> = serde_json::from_str(t).unwrap_or_else(|_| vec![t.to_string()]);
            let _ = writeln!(o, "{pad}    text: {}", qml_str(&lines.join("\n")));
        }
        if get("readonly") == Some("true") {
            let _ = writeln!(o, "{pad}    readOnly: true");
        }
    }
    if let (true, Some(items)) = (matches!(qtype, "ComboBox" | "ListView"), get("items").and_then(|t| serde_json::from_str::<Vec<String>>(t).ok())) {
        let items: Vec<String> = items.iter().map(|i| qml_str(i)).collect();
        let _ = writeln!(o, "{pad}    model: [{}]", items.join(", "));
    }
    if let Some(h) = get("hint").filter(|h| !h.is_empty() && !matches!(qtype, "Label" | "Rectangle")) {
        let _ = writeln!(o, "{pad}    ToolTip.text: {}", qml_str(h));
    }
}

fn collect_signals(widgets: &[UiWidget], out: &mut BTreeSet<String>) {
    for w in widgets {
        for ev in &w.events {
            if let Some(h) = &ev.handler {
                out.insert(qml_ident(h, "onAction"));
            }
        }
        collect_signals(&w.children, out);
    }
}

fn collect_menu_signals(items: &[UiMenuItem], out: &mut BTreeSet<String>) {
    for it in items {
        if let Some(h) = &it.handler {
            out.insert(qml_ident(h, "onMenu"));
        }
        collect_menu_signals(&it.children, out);
    }
}

fn emit_menu_items(items: &[UiMenuItem], depth: usize, o: &mut String) {
    let pad = "    ".repeat(depth);
    for it in items {
        if it.separator {
            let _ = writeln!(o, "{pad}MenuSeparator {{}}");
        } else if !it.children.is_empty() {
            let _ = writeln!(o, "{pad}Menu {{");
            let _ = writeln!(o, "{pad}    title: {}", qml_str(&it.label));
            emit_menu_items(&it.children, depth + 1, o);
            let _ = writeln!(o, "{pad}}}");
        } else {
            let _ = writeln!(o, "{pad}Action {{");
            let _ = writeln!(o, "{pad}    text: {}", qml_str(&it.label));
            if let Some(sc) = &it.shortcut {
                let _ = writeln!(o, "{pad}    shortcut: {}", qml_str(sc));
            }
            if let Some(h) = &it.handler {
                let _ = writeln!(o, "{pad}    onTriggered: root.{}()", qml_ident(h, "onMenu"));
            }
            let _ = writeln!(o, "{pad}}}");
        }
    }
}

fn emit_widget(w: &UiWidget, positioned: bool, is_tui: bool, depth: usize, o: &mut String) {
    let pad = "    ".repeat(depth);
    let label = w.label.as_deref().unwrap_or("");
    let qtype = match w.role.as_str() {
        "button" | "link" => "Button",
        "checkbox" => "CheckBox",
        "radio" => "RadioButton",
        "text_input" => "TextField",
        "textarea" => "TextArea",
        "combo" => "ComboBox",
        "slider" => "Slider",
        "progress" => "ProgressBar",
        "group" => "GroupBox",
        "tab" => "TabBar",
        "list" | "table" | "tree" => "ListView",
        "box" => "ColumnLayout",
        "grid" => "GridLayout",
        "canvas" => "Canvas",
        "separator" => "Rectangle",
        "label" | "status_bar" => "Label",
        _ => "Frame",
    };

    let _ = writeln!(o, "{pad}{qtype} {{");
    let _ = writeln!(o, "{pad}    objectName: {}", qml_str(&w.id));
    if positioned {
        if let Some(b) = &w.bounds {
            let _ = writeln!(o, "{pad}    x: {}", scale_x(b.x, &b.units));
            let _ = writeln!(o, "{pad}    y: {}", scale_y(b.y, &b.units));
            if b.width > 0 {
                let _ = writeln!(o, "{pad}    width: {}", scale_x(b.width, &b.units).max(24));
            }
            if b.height > 0 {
                let _ = writeln!(o, "{pad}    height: {}", scale_y(b.height, &b.units).max(18));
            }
        }
    }
    match qtype {
        "Button" | "CheckBox" | "RadioButton" => {
            let _ = writeln!(o, "{pad}    text: {}", qml_str(if label.is_empty() { &w.id } else { label }));
            if let Some(ev) = w.events.iter().find(|e| e.trigger == "OnClick").or(w.events.first()) {
                if let Some(h) = &ev.handler {
                    let sig = qml_ident(h, "onAction");
                    let _ = writeln!(o, "{pad}    onClicked: root.{sig}()");
                }
            }
        }
        "TextField" => {
            if !label.is_empty() {
                let _ = writeln!(o, "{pad}    placeholderText: {}", qml_str(label));
            }
            if w.properties.get("password").map(String::as_str) == Some("true") {
                let _ = writeln!(o, "{pad}    echoMode: TextInput.Password");
            }
        }
        "TextArea" => {
            if !label.is_empty() {
                let _ = writeln!(o, "{pad}    text: {}", qml_str(label));
            }
        }
        "Label" => {
            let _ = writeln!(o, "{pad}    text: {}", qml_str(label));
            if is_tui {
                let _ = writeln!(o, "{pad}    color: \"#e6edf3\"");
                let _ = writeln!(o, "{pad}    font.family: \"monospace\"");
            }
        }
        "GroupBox" => {
            if !label.is_empty() {
                let _ = writeln!(o, "{pad}    title: {}", qml_str(label));
            }
        }
        "Rectangle" => {
            let _ = writeln!(o, "{pad}    implicitHeight: 1");
            let _ = writeln!(o, "{pad}    color: \"#8b949e\"");
        }
        _ => {}
    }
    emit_state(w, qtype, &pad, o);
    let positioned = all_positioned(&w.children);
    for ch in visual(&w.children) {
        emit_widget(ch, positioned, is_tui, depth + 1, o);
    }
    let _ = writeln!(o, "{pad}}}");
}

pub fn render(m: &Model) -> String {
    let mut o = format!("// Generated by {} from {} (SHA-256 {})\n", m.generator, m.title(), &m.sha256[..m.sha256.len().min(12)]);
    let Some(ui) = &m.ui else {
        let _ = writeln!(o, "// No GUI or TUI elements were detected in this binary.");
        return o;
    };
    let _ = writeln!(o, "// UI kind: {} | Frameworks: {}", ui.kind, ui.frameworks.join(", "));
    let _ = writeln!(o, "import QtQuick 2.15");
    let _ = writeln!(o, "import QtQuick.Controls 2.15");
    let _ = writeln!(o, "import QtQuick.Layouts 1.15\n");

    let primary = ui.views.first();
    let is_tui = ui.kind == "tui" || primary.is_some_and(|v| v.source.starts_with("tui_"));
    let mut signals = BTreeSet::new();
    for v in &ui.views {
        collect_signals(&v.widgets, &mut signals);
    }
    for menu in &ui.menus {
        collect_menu_signals(&menu.items, &mut signals);
    }
    for sc in &ui.shortcuts {
        if let Some(h) = &sc.handler {
            signals.insert(qml_ident(h, "onKey"));
        }
    }

    let _ = writeln!(o, "ApplicationWindow {{");
    let _ = writeln!(o, "    id: root");
    let _ = writeln!(o, "    visible: true");
    let title = primary.and_then(|v| v.title.as_deref()).unwrap_or(&m.title()).to_string();
    let _ = writeln!(o, "    title: {}", qml_str(&title));
    if let Some(b) = primary.and_then(|v| v.bounds.as_ref()) {
        if b.width > 0 && b.height > 0 {
            let _ = writeln!(o, "    width: {}", scale_x(b.width, &b.units).max(240));
            let _ = writeln!(o, "    height: {}", scale_y(b.height, &b.units).max(160));
        }
    } else {
        let _ = writeln!(o, "    width: 800");
        let _ = writeln!(o, "    height: 600");
    }
    if is_tui {
        let _ = writeln!(o, "    color: \"#0d1117\"");
    }
    for sig in &signals {
        let _ = writeln!(o, "    signal {sig}()");
    }
    // A menu that belongs to another view, or that only opens on demand, is not on the bar.
    let on_bar = |menu: &&UiMenu| match &menu.view {
        Some(v) => primary.is_some_and(|p| p.id == *v) && ui.is_main_menu(menu),
        None => true,
    };
    if ui.menus.iter().any(|m| on_bar(&m)) {
        let _ = writeln!(o, "\n    menuBar: MenuBar {{");
        for menu in ui.menus.iter().filter(on_bar) {
            emit_menu_items(&menu.items, 2, &mut o);
        }
        let _ = writeln!(o, "    }}");
    }
    for menu in ui.menus.iter().filter(|m| !on_bar(m)) {
        let _ = writeln!(o, "\n    Menu {{");
        let _ = writeln!(o, "        objectName: {}", qml_str(&menu.id));
        emit_menu_items(&menu.items, 2, &mut o);
        let _ = writeln!(o, "    }}");
    }
    for sc in &ui.shortcuts {
        let _ = writeln!(o, "\n    Shortcut {{");
        let _ = writeln!(o, "        sequence: {}", qml_str(&sc.keys));
        if let Some(h) = &sc.handler {
            let _ = writeln!(o, "        onActivated: root.{}()", qml_ident(h, "onKey"));
        }
        let _ = writeln!(o, "    }}");
    }

    if let Some(v) = primary {
        if all_positioned(&v.widgets) {
            let _ = writeln!(o, "\n    Item {{");
            let _ = writeln!(o, "        anchors.fill: parent");
            for w in visual(&v.widgets) {
                emit_widget(w, true, is_tui, 2, &mut o);
            }
            let _ = writeln!(o, "    }}");
        } else {
            let _ = writeln!(o, "\n    ColumnLayout {{");
            let _ = writeln!(o, "        anchors.fill: parent");
            let _ = writeln!(o, "        anchors.margins: 12");
            for w in visual(&v.widgets) {
                emit_widget(w, false, is_tui, 2, &mut o);
            }
            let _ = writeln!(o, "    }}");
        }
    }

    // Secondary views / dialogs emitted as nested Dialog components.
    for v in ui.views.iter().skip(1) {
        let _ = writeln!(o, "\n    Dialog {{");
        let _ = writeln!(o, "        objectName: {}", qml_str(&v.id));
        let _ = writeln!(o, "        title: {}", qml_str(v.title.as_deref().unwrap_or(&v.name)));
        let positioned = v.source == "delphi_dfm" && all_positioned(&v.widgets);
        if let Some(b) = v.bounds.as_ref().filter(|b| positioned && b.width > 0 && b.height > 0) {
            let _ = writeln!(o, "        width: {}", scale_x(b.width, &b.units));
            let _ = writeln!(o, "        height: {}", scale_y(b.height, &b.units));
        }
        let _ = writeln!(o, "        {} {{", if positioned { "Item" } else { "ColumnLayout" });
        for w in visual(&v.widgets) {
            emit_widget(w, positioned, is_tui, 3, &mut o);
        }
        let _ = writeln!(o, "        }}");
        let _ = writeln!(o, "    }}");
    }

    let _ = writeln!(o, "}}");
    o
}
