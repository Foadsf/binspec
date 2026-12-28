//! Embedded declarative UI markup extractor across any binary container:
//! GTK/Glade (`<interface>`), Qt Designer (`.ui`), WPF/Avalonia/WinUI XAML,
//! Apple Interface Builder XIB/Storyboard, HTML5/WebView/Electron/Tauri, and Qt QML.

use crate::ir::{UiEvent, UiMenu, UiMenuItem, UiRect, UiStyle, UiView, UiWidget};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub struct MarkupUiResult {
    pub frameworks: BTreeSet<String>,
    pub views: Vec<UiView>,
    pub menus: Vec<UiMenu>,
    pub events: Vec<UiEvent>,
    pub styles: Vec<UiStyle>,
}

#[derive(Clone, Debug)]
struct XmlNode {
    tag: String,
    attrs: BTreeMap<String, String>,
    text: String,
    children: Vec<XmlNode>,
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

/// Small, fuzz-safe pure-Rust XML/HTML-tolerant tree parser for embedded UI fragments.
fn parse_xml_fragment(src: &str, html_voids: bool) -> Vec<XmlNode> {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut stack: Vec<XmlNode> = Vec::new();
    let mut roots: Vec<XmlNode> = Vec::new();
    let mut total_nodes = 0usize;

    let is_void = |t: &str| {
        html_voids
            && matches!(
                t.to_ascii_lowercase().as_str(),
                "input" | "img" | "br" | "hr" | "meta" | "link" | "area" | "base" | "col" | "embed" | "param" | "source" | "track" | "wbr"
            )
    };

    while i < n && total_nodes < 2048 {
        if bytes[i] == b'<' {
            // Comments, DOCTYPE, XML processing instructions
            if src[i..].starts_with("<!--") {
                if let Some(end) = src[i + 4..].find("-->") {
                    i += 4 + end + 3;
                } else {
                    break;
                }
                continue;
            }
            if src[i..].starts_with("<?") || src[i..].starts_with("<!") {
                if let Some(gt) = src[i..].find('>') {
                    i += gt + 1;
                } else {
                    break;
                }
                continue;
            }
            if bytes.get(i + 1) == Some(&b'/') {
                // Closing tag
                let start = i + 2;
                let Some(gt) = src[start..].find('>') else { break };
                let close_tag = src[start..start + gt].trim();
                i = start + gt + 1;
                if let Some(pos) = stack.iter().rposition(|nd| nd.tag.eq_ignore_ascii_case(close_tag)) {
                    while stack.len() > pos {
                        let done = stack.pop().unwrap();
                        if let Some(parent) = stack.last_mut() {
                            parent.children.push(done);
                        } else {
                            roots.push(done);
                        }
                    }
                }
                continue;
            }
            // Opening tag
            let start = i + 1;
            let mut j = start;
            let mut in_quote: Option<u8> = None;
            while j < n {
                let b = bytes[j];
                if let Some(q) = in_quote {
                    if b == q {
                        in_quote = None;
                    }
                } else if b == b'"' || b == b'\'' {
                    in_quote = Some(b);
                } else if b == b'>' {
                    break;
                }
                j += 1;
            }
            if j >= n {
                break;
            }
            let raw_tag = src[start..j].trim();
            i = j + 1;
            let self_closing = raw_tag.ends_with('/');
            let body = raw_tag.trim_end_matches('/').trim();
            let mut parts = body.splitn(2, |c: char| c.is_ascii_whitespace());
            let tag = parts.next().unwrap_or("").to_string();
            if tag.is_empty() || !tag.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':' | b'.')) {
                continue;
            }
            let attrs = parse_attrs(parts.next().unwrap_or(""));
            let node = XmlNode { tag: tag.clone(), attrs, text: String::new(), children: Vec::new() };
            total_nodes += 1;
            if self_closing || is_void(&tag) || stack.len() >= 48 {
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(node);
                } else {
                    roots.push(node);
                }
            } else {
                stack.push(node);
            }
        } else {
            let start = i;
            while i < n && bytes[i] != b'<' {
                i += 1;
            }
            let chunk = unescape(src[start..i].trim());
            if !chunk.is_empty() {
                if let Some(top) = stack.last_mut() {
                    if !top.text.is_empty() {
                        top.text.push(' ');
                    }
                    top.text.push_str(&chunk);
                }
            }
        }
    }
    while let Some(done) = stack.pop() {
        if let Some(parent) = stack.last_mut() {
            parent.children.push(done);
        } else {
            roots.push(done);
        }
    }
    roots
}

fn parse_attrs(s: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let kstart = i;
        while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'=' {
            i += 1;
        }
        let key = &s[kstart..i];
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if key.is_empty() {
            i += 1;
            continue;
        }
        if i < b.len() && b[i] == b'=' {
            i += 1;
            while i < b.len() && b[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < b.len() && (b[i] == b'"' || b[i] == b'\'') {
                let q = b[i];
                i += 1;
                let vstart = i;
                while i < b.len() && b[i] != q {
                    i += 1;
                }
                map.insert(key.to_string(), unescape(&s[vstart..i]));
                if i < b.len() {
                    i += 1;
                }
            } else {
                let vstart = i;
                while i < b.len() && !b[i].is_ascii_whitespace() {
                    i += 1;
                }
                map.insert(key.to_string(), unescape(&s[vstart..i]));
            }
        }
    }
    map
}

fn map_class_role(cls: &str) -> &'static str {
    let low = cls.to_ascii_lowercase();
    if low.contains("dialog") || low.contains("sheet") || low.contains("messagebox") {
        "dialog"
    } else if low.contains("applicationwindow") || low.contains("mainwindow") || low.ends_with("window") || low.contains("frame") {
        "window"
    } else if low.contains("checkbox") || low.contains("checkbutton") || low.contains("switch") || low.contains("toggle") {
        "checkbox"
    } else if low.contains("radio") {
        "radio"
    } else if low.contains("button") || low.contains("toolbutton") {
        "button"
    } else if low.contains("textarea") || low.contains("textview") || low.contains("textedit") || low.contains("plaintextedit") {
        "textarea"
    } else if low.contains("entry") || low.contains("lineedit") || low.contains("textbox") || low.contains("textfield") || low.contains("passwordbox") || low.contains("spinbox") || low.contains("input") {
        "text_input"
    } else if low.contains("label") || low.contains("textblock") || low.contains("statictext") {
        "label"
    } else if low.contains("combobox") || low.contains("dropdown") || low.contains("select") {
        "combo"
    } else if low.contains("table") || low.contains("datagrid") || low.contains("gridview") {
        "table"
    } else if low.contains("tree") {
        "tree"
    } else if low.contains("list") {
        "list"
    } else if low.contains("slider") || low.contains("scale") {
        "slider"
    } else if low.contains("progress") {
        "progress"
    } else if low.contains("tab") || low.contains("notebook") {
        "tab"
    } else if low.contains("menubar") || low.ends_with("menu") {
        "menu"
    } else if low.contains("menuitem") || low.contains("action") {
        "menu_item"
    } else if low.contains("separator") {
        "separator"
    } else if low.contains("toolbar") || low.contains("headerbar") {
        "toolbar"
    } else if low.contains("statusbar") {
        "status_bar"
    } else if low.contains("groupbox") || low.contains("fieldset") {
        "group"
    } else if low.contains("grid") {
        "grid"
    } else if low.contains("box") || low.contains("stackpanel") || low.contains("dockpanel") || low.contains("layout") || low.contains("row") || low.contains("column") {
        "box"
    } else if low.contains("canvas") || low.contains("drawingarea") || low.contains("glarea") {
        "canvas"
    } else if low.contains("image") || low.contains("picture") {
        "image"
    } else if low.contains("link") {
        "link"
    } else {
        "panel"
    }
}

/// Extract embedded declarative UI documents (GTK/Glade, Qt `.ui`, XAML, XIB, HTML, QML) from binary bytes.
pub fn extract_embedded_markup(data: &[u8], extra_html: &[String], extra_rcdata: &[Vec<u8>]) -> MarkupUiResult {
    let mut out = MarkupUiResult::default();
    let mut seq = 0usize;

    for html in extra_html {
        parse_html_payload(html, &mut out, &mut seq);
    }
    for buf in extra_rcdata {
        scan_bytes(buf, &mut out, &mut seq);
    }
    scan_bytes(data, &mut out, &mut seq);
    out
}

fn scan_bytes(data: &[u8], out: &mut MarkupUiResult, seq: &mut usize) {
    // Extract contiguous printable UTF-8/ASCII runs of length >= 48 (fast linear scan).
    let mut i = 0usize;
    let n = data.len();
    while i < n {
        // Quick skip over non-markup bytes
        if !matches!(data[i], b'<' | b'i' | b'A' | b'W') {
            i += 1;
            continue;
        }
        // Check concrete declarative UI markers before allocating/scanning.
        let tail = &data[i..n.min(i + 64)];
        let matched = tail.starts_with(b"<interface")
            || tail.starts_with(b"<ui ")
            || tail.starts_with(b"<Window")
            || tail.starts_with(b"<UserControl")
            || tail.starts_with(b"<Page ")
            || tail.starts_with(b"<document ")
            || tail.starts_with(b"<!DOCTYPE html")
            || tail.starts_with(b"<!doctype html")
            || tail.starts_with(b"<html")
            || tail.starts_with(b"import QtQuick");
        if !matched {
            i += 1;
            continue;
        }
        let max_end = n.min(i + 256 * 1024);
        let mut end = i;
        while end < max_end {
            let b = data[end];
            if b == 0 || (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) {
                break;
            }
            end += 1;
        }
        if end - i >= 32 {
            if let Ok(text) = std::str::from_utf8(&data[i..end]) {
                if text.starts_with("<interface") && text.contains("</interface>") {
                    if let Some(c) = text.find("</interface>") {
                        parse_gtk_builder(&text[..c + 12], out, seq);
                        i += c + 12;
                        continue;
                    }
                } else if text.starts_with("<ui ") && text.contains("</ui>") {
                    if let Some(c) = text.find("</ui>") {
                        parse_qt_ui(&text[..c + 5], out, seq);
                        i += c + 5;
                        continue;
                    }
                } else if (text.starts_with("<Window") || text.starts_with("<UserControl") || text.starts_with("<Page "))
                    && (text.contains("schemas.microsoft.com/winfx/2006/xaml")
                        || text.contains("avaloniaui.net")
                        || text.contains("</Window>")
                        || text.contains("</UserControl>")
                        || text.contains("</Page>"))
                {
                    let close = if text.starts_with("<Window") {
                        "</Window>"
                    } else if text.starts_with("<UserControl") {
                        "</UserControl>"
                    } else {
                        "</Page>"
                    };
                    if let Some(c) = text.find(close) {
                        parse_xaml(&text[..c + close.len()], out, seq);
                        i += c + close.len();
                        continue;
                    }
                } else if text.starts_with("<document ") && text.contains("InterfaceBuilder") && text.contains("</document>") {
                    if let Some(c) = text.find("</document>") {
                        parse_xib(&text[..c + 11], out, seq);
                        i += c + 11;
                        continue;
                    }
                } else if (text.starts_with("<!DOCTYPE html") || text.starts_with("<!doctype html") || text.starts_with("<html"))
                    && text.to_ascii_lowercase().contains("</html>")
                {
                    if let Some(c) = text.to_ascii_lowercase().find("</html>") {
                        parse_html_payload(&text[..c + 7], out, seq);
                        i += c + 7;
                        continue;
                    }
                } else if text.starts_with("import QtQuick") && text.contains('{') && text.contains('}') {
                    parse_qml(text, out, seq);
                    i = end;
                    continue;
                }
            }
        }
        i += 1;
    }
}

fn parse_gtk_builder(xml: &str, out: &mut MarkupUiResult, seq: &mut usize) {
    let roots = parse_xml_fragment(xml, false);
    fn walk_obj(node: &XmlNode, out: &mut MarkupUiResult, seq: &mut usize) -> Option<UiWidget> {
        let cls = node.attrs.get("class")?.clone();
        *seq += 1;
        let id = node.attrs.get("id").cloned().unwrap_or_else(|| format!("gtk_{}", *seq));
        let mut props = BTreeMap::new();
        let mut label = None;
        let mut events = Vec::new();
        let mut children = Vec::new();
        for ch in &node.children {
            match ch.tag.as_str() {
                "property" => {
                    if let Some(pname) = ch.attrs.get("name") {
                        if matches!(pname.as_str(), "label" | "title" | "placeholder-text" | "text") && !ch.text.is_empty() {
                            label = Some(ch.text.clone());
                        } else if !ch.text.is_empty() {
                            props.insert(pname.clone(), ch.text.clone());
                        }
                    }
                }
                "signal" => {
                    if let (Some(sig), Some(handler)) = (ch.attrs.get("name"), ch.attrs.get("handler")) {
                        let ev = UiEvent {
                            widget_id: Some(id.clone()),
                            trigger: sig.clone(),
                            command_id: None,
                            handler: Some(handler.clone()),
                            source_function: None,
                            handler_address: None,
                        };
                        events.push(ev.clone());
                        out.events.push(ev);
                    }
                }
                "child" => {
                    for sub in &ch.children {
                        if sub.tag == "object" {
                            if let Some(w) = walk_obj(sub, out, seq) {
                                children.push(w);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        Some(UiWidget {
            id,
            role: map_class_role(&cls).into(),
            framework_class: Some(cls),
            label,
            resource_id: node.attrs.get("id").cloned(),
            bounds: None,
            properties: props,
            events,
            children,
        })
    }

    for r in &roots {
        if r.tag != "interface" {
            continue;
        }
        for ch in &r.children {
            if ch.tag == "object" {
                if let Some(w) = walk_obj(ch, out, seq) {
                    out.frameworks.insert("GTK".into());
                    let title = w.label.clone();
                    let kind = if w.role == "dialog" { "dialog" } else { "window" };
                    out.views.push(UiView {
                        id: w.id.clone(),
                        name: title.clone().unwrap_or_else(|| w.id.clone()),
                        title,
                        kind: kind.into(),
                        source: "embedded_xml".into(),
                        framework: Some("GTK".into()),
                        builder_function: None,
                        properties: Default::default(),
                        events: Vec::new(),
                        bounds: None,
                        widgets: if w.children.is_empty() { vec![w] } else { w.children },
                    });
                }
            }
        }
    }
}

fn parse_qt_ui(xml: &str, out: &mut MarkupUiResult, seq: &mut usize) {
    let roots = parse_xml_fragment(xml, false);
    fn walk_qt_widget(node: &XmlNode, seq: &mut usize) -> Option<UiWidget> {
        let cls = node.attrs.get("class")?.clone();
        *seq += 1;
        let id = node.attrs.get("name").cloned().unwrap_or_else(|| format!("qt_{}", *seq));
        let mut label = None;
        let mut bounds = None;
        let mut props = BTreeMap::new();
        let mut children = Vec::new();
        for ch in &node.children {
            match ch.tag.as_str() {
                "property" => {
                    let pname = ch.attrs.get("name").map(String::as_str).unwrap_or("");
                    if let Some(s) = ch.children.iter().find(|c| c.tag == "string") {
                        if matches!(pname, "text" | "windowTitle" | "title" | "placeholderText") && !s.text.is_empty() {
                            label = Some(s.text.clone());
                        } else if !s.text.is_empty() {
                            props.insert(pname.to_string(), s.text.clone());
                        }
                    } else if let Some(rect) = ch.children.iter().find(|c| c.tag == "rect") {
                        let g = |k: &str| rect.children.iter().find(|c| c.tag == k).and_then(|c| c.text.parse::<i32>().ok()).unwrap_or(0);
                        bounds = Some(UiRect { x: g("x"), y: g("y"), width: g("width"), height: g("height"), units: "px".into() });
                    }
                }
                "widget" => {
                    if let Some(w) = walk_qt_widget(ch, seq) {
                        children.push(w);
                    }
                }
                "layout" => {
                    for item in &ch.children {
                        if item.tag == "item" {
                            for sub in &item.children {
                                if sub.tag == "widget" {
                                    if let Some(w) = walk_qt_widget(sub, seq) {
                                        children.push(w);
                                    }
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        Some(UiWidget {
            id,
            role: map_class_role(&cls).into(),
            framework_class: Some(cls),
            label,
            resource_id: node.attrs.get("name").cloned(),
            bounds,
            properties: props,
            events: Vec::new(),
            children,
        })
    }

    for r in &roots {
        if r.tag != "ui" {
            continue;
        }
        let mut found_any = false;
        for ch in &r.children {
            if ch.tag == "widget" {
                if let Some(w) = walk_qt_widget(ch, seq) {
                    found_any = true;
                    let title = w.label.clone();
                    let kind = if w.role == "dialog" { "dialog" } else { "window" };
                    out.views.push(UiView {
                        id: w.id.clone(),
                        name: title.clone().unwrap_or_else(|| w.id.clone()),
                        title,
                        kind: kind.into(),
                        source: "embedded_xml".into(),
                        framework: Some("Qt".into()),
                        builder_function: None,
                        properties: Default::default(),
                        events: Vec::new(),
                        bounds: w.bounds.clone(),
                        widgets: if w.children.is_empty() { vec![w] } else { w.children },
                    });
                }
            } else if ch.tag == "connections" {
                for conn in &ch.children {
                    if conn.tag == "connection" {
                        let get = |k: &str| conn.children.iter().find(|c| c.tag == k).map(|c| c.text.clone());
                        if let (Some(sender), Some(sig), Some(slot)) = (get("sender"), get("signal"), get("slot")) {
                            out.events.push(UiEvent {
                                widget_id: Some(sender),
                                trigger: sig.trim_end_matches("()").to_string(),
                                command_id: None,
                                handler: Some(slot.trim_end_matches("()").to_string()),
                                source_function: None,
                                handler_address: None,
                            });
                        }
                    }
                }
            }
        }
        if found_any {
            out.frameworks.insert("Qt".into());
        }
    }
}

fn parse_xaml(xml: &str, out: &mut MarkupUiResult, seq: &mut usize) {
    let roots = parse_xml_fragment(xml, false);
    let fw = if xml.contains("avaloniaui.net") { "Avalonia/XAML" } else { "WPF/XAML" };
    fn walk_xaml(node: &XmlNode, out: &mut MarkupUiResult, seq: &mut usize) -> UiWidget {
        *seq += 1;
        let id = node
            .attrs
            .get("x:Name")
            .or_else(|| node.attrs.get("Name"))
            .cloned()
            .unwrap_or_else(|| format!("xaml_{}", *seq));
        let label = node
            .attrs
            .get("Content")
            .or_else(|| node.attrs.get("Title"))
            .or_else(|| node.attrs.get("Header"))
            .or_else(|| node.attrs.get("Text"))
            .cloned()
            .or_else(|| (!node.text.is_empty()).then(|| node.text.clone()));
        let mut events = Vec::new();
        for (k, v) in &node.attrs {
            if matches!(k.as_str(), "Click" | "TextChanged" | "Checked" | "Unchecked" | "SelectionChanged" | "Command") {
                let ev = UiEvent {
                    widget_id: Some(id.clone()),
                    trigger: k.to_ascii_lowercase(),
                    command_id: None,
                    handler: Some(v.clone()),
                    source_function: None,
                    handler_address: None,
                };
                events.push(ev.clone());
                out.events.push(ev);
            }
        }
        let width = node.attrs.get("Width").and_then(|s| s.parse::<i32>().ok());
        let height = node.attrs.get("Height").and_then(|s| s.parse::<i32>().ok());
        let bounds = width.zip(height).map(|(w, h)| UiRect { x: 0, y: 0, width: w, height: h, units: "px".into() });
        let children = node
            .children
            .iter()
            .filter(|c| !c.tag.contains('.'))
            .map(|c| walk_xaml(c, out, seq))
            .collect();
        UiWidget {
            id,
            role: map_class_role(&node.tag).into(),
            framework_class: Some(node.tag.clone()),
            label,
            resource_id: node.attrs.get("x:Name").or_else(|| node.attrs.get("Name")).cloned(),
            bounds,
            properties: BTreeMap::new(),
            events,
            children,
        }
    }
    for r in &roots {
        if matches!(r.tag.as_str(), "Window" | "UserControl" | "Page") {
            let w = walk_xaml(r, out, seq);
            out.frameworks.insert(fw.into());
            let title = w.label.clone();
            out.views.push(UiView {
                id: w.id.clone(),
                name: title.clone().unwrap_or_else(|| w.id.clone()),
                title,
                kind: if r.tag == "Window" { "window" } else { "panel" }.into(),
                source: "embedded_xml".into(),
                framework: Some(fw.into()),
                builder_function: None,
                properties: Default::default(),
                events: Vec::new(),
                bounds: w.bounds.clone(),
                widgets: if w.children.is_empty() { vec![w] } else { w.children },
            });
        }
    }
}

fn parse_xib(xml: &str, out: &mut MarkupUiResult, seq: &mut usize) {
    let roots = parse_xml_fragment(xml, false);
    fn walk_xib(node: &XmlNode, out: &mut MarkupUiResult, seq: &mut usize) -> Vec<UiWidget> {
        let mut res = Vec::new();
        for ch in &node.children {
            match ch.tag.as_str() {
                "button" | "textField" | "secureTextField" | "tableView" | "slider" | "progressIndicator" | "popUpButton" | "tabView" => {
                    *seq += 1;
                    let id = ch.attrs.get("id").cloned().unwrap_or_else(|| format!("xib_{}", *seq));
                    let label = ch
                        .attrs
                        .get("title")
                        .cloned()
                        .or_else(|| ch.children.iter().find_map(|c| c.attrs.get("title").cloned()));
                    let bounds = ch.children.iter().find(|c| c.tag == "rect" && c.attrs.get("key").map(String::as_str) == Some("frame")).map(|r| {
                        let g = |k: &str| r.attrs.get(k).and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0) as i32;
                        UiRect { x: g("x"), y: g("y"), width: g("width"), height: g("height"), units: "pt".into() }
                    });
                    let mut events = Vec::new();
                    for sub in &ch.children {
                        if sub.tag == "connections" {
                            for act in &sub.children {
                                if act.tag == "action" {
                                    if let Some(sel) = act.attrs.get("selector") {
                                        let ev = UiEvent {
                                            widget_id: Some(id.clone()),
                                            trigger: "action".into(),
                                            command_id: None,
                                            handler: Some(sel.trim_end_matches(':').to_string()),
                                            source_function: None,
                                            handler_address: None,
                                        };
                                        events.push(ev.clone());
                                        out.events.push(ev);
                                    }
                                }
                            }
                        }
                    }
                    res.push(UiWidget {
                        id,
                        role: map_class_role(&ch.tag).into(),
                        framework_class: Some(ch.tag.clone()),
                        label,
                        resource_id: ch.attrs.get("id").cloned(),
                        bounds,
                        properties: BTreeMap::new(),
                        events,
                        children: walk_xib(ch, out, seq),
                    });
                }
                _ => res.extend(walk_xib(ch, out, seq)),
            }
        }
        res
    }
    for r in &roots {
        if r.tag != "document" {
            continue;
        }
        let widgets = walk_xib(r, out, seq);
        if !widgets.is_empty() {
            *seq += 1;
            out.frameworks.insert("Cocoa/InterfaceBuilder".into());
            out.views.push(UiView {
                id: format!("xib_view_{}", *seq),
                name: format!("InterfaceBuilderView_{}", *seq),
                title: None,
                kind: "window".into(),
                source: "embedded_xml".into(),
                framework: Some("Cocoa/InterfaceBuilder".into()),
                builder_function: None,
                properties: Default::default(),
                events: Vec::new(),
                bounds: None,
                widgets,
            });
        }
    }
}

pub fn parse_html_payload(html: &str, out: &mut MarkupUiResult, seq: &mut usize) {
    let roots = parse_xml_fragment(html, true);
    let mut title: Option<String> = None;
    let mut nav_items: Vec<UiMenuItem> = Vec::new();

    fn walk_html(
        node: &XmlNode,
        title: &mut Option<String>,
        nav_items: &mut Vec<UiMenuItem>,
        out: &mut MarkupUiResult,
        seq: &mut usize,
    ) -> Vec<UiWidget> {
        let tag = node.tag.to_ascii_lowercase();
        if tag == "title" && !node.text.is_empty() {
            *title = Some(node.text.clone());
            return Vec::new();
        }
        if tag == "style" && !node.text.is_empty() {
            *seq += 1;
            let mut attrs = BTreeMap::new();
            attrs.insert("css_bytes".into(), node.text.len().to_string());
            out.styles.push(UiStyle { name: format!("html_style_{}", *seq), kind: "css".into(), attributes: attrs });
            return Vec::new();
        }
        if tag == "script" {
            return Vec::new();
        }
        if tag == "nav" {
            for ch in &node.children {
                if ch.tag.eq_ignore_ascii_case("a") || ch.tag.eq_ignore_ascii_case("button") {
                    if !ch.text.is_empty() {
                        nav_items.push(UiMenuItem {
                            label: ch.text.clone(),
                            command_id: ch.attrs.get("href").cloned(),
                            shortcut: None,
                            handler: ch.attrs.get("onclick").cloned(),
                            handler_address: None,
                            properties: Default::default(),
                            separator: false,
                            children: Vec::new(),
                        });
                    }
                }
            }
        }
        let mut children = Vec::new();
        for ch in &node.children {
            children.extend(walk_html(ch, title, nav_items, out, seq));
        }
        let role = match tag.as_str() {
            "button" => Some("button"),
            "input" => match node.attrs.get("type").map(|s| s.to_ascii_lowercase()).as_deref() {
                Some("checkbox") => Some("checkbox"),
                Some("radio") => Some("radio"),
                Some("submit" | "button" | "reset") => Some("button"),
                Some("range") => Some("slider"),
                Some("hidden") => None,
                _ => Some("text_input"),
            },
            "textarea" => Some("textarea"),
            "select" => Some("combo"),
            "table" => Some("table"),
            "progress" => Some("progress"),
            "canvas" => Some("canvas"),
            "dialog" => Some("dialog"),
            "form" | "fieldset" => Some("group"),
            "label" | "h1" | "h2" | "h3" if !node.text.is_empty() => Some("label"),
            "a" if !node.text.is_empty() => Some("link"),
            _ => None,
        };
        if let Some(role) = role {
            *seq += 1;
            let id = node
                .attrs
                .get("id")
                .or_else(|| node.attrs.get("name"))
                .cloned()
                .unwrap_or_else(|| format!("html_{}", *seq));
            let label = (!node.text.is_empty())
                .then(|| node.text.clone())
                .or_else(|| node.attrs.get("value").cloned())
                .or_else(|| node.attrs.get("placeholder").cloned())
                .or_else(|| node.attrs.get("aria-label").cloned());
            let mut events = Vec::new();
            for (k, v) in &node.attrs {
                let kl = k.to_ascii_lowercase();
                if matches!(kl.as_str(), "onclick" | "onsubmit" | "onchange" | "oninput") {
                    let ev = UiEvent {
                        widget_id: Some(id.clone()),
                        trigger: kl.trim_start_matches("on").to_string(),
                        command_id: None,
                        handler: Some(v.trim_end_matches(';').trim_end_matches("()").to_string()),
                        source_function: None,
                        handler_address: None,
                    };
                    events.push(ev.clone());
                    out.events.push(ev);
                }
            }
            vec![UiWidget {
                id,
                role: role.into(),
                framework_class: Some(format!("<{tag}>")),
                label,
                resource_id: node.attrs.get("id").cloned(),
                bounds: None,
                properties: BTreeMap::new(),
                events,
                children,
            }]
        } else {
            children
        }
    }

    let mut widgets = Vec::new();
    for r in &roots {
        widgets.extend(walk_html(r, &mut title, &mut nav_items, out, seq));
    }
    if !widgets.is_empty() || !nav_items.is_empty() {
        *seq += 1;
        out.frameworks.insert("HTML/WebView".into());
        if !nav_items.is_empty() {
            out.menus.push(UiMenu {
                id: format!("html_nav_{}", *seq),
                name: "Navigation".into(),
                source: "embedded_html".into(),
                view: None,
                items: nav_items,
            });
        }
        out.views.push(UiView {
            id: format!("html_page_{}", *seq),
            name: title.clone().unwrap_or_else(|| format!("WebPage_{}", *seq)),
            title,
            kind: "page".into(),
            source: "embedded_html".into(),
            framework: Some("HTML/WebView".into()),
            builder_function: None,
            properties: Default::default(),
            events: Vec::new(),
            bounds: None,
            widgets,
        });
    }
}

fn parse_qml(src: &str, out: &mut MarkupUiResult, seq: &mut usize) {
    // Parse top-level and nested QML `ComponentName { prop: value; Child { ... } }` blocks.
    fn parse_block(s: &str, pos: &mut usize, out: &mut MarkupUiResult, seq: &mut usize, depth: usize) -> Vec<UiWidget> {
        if depth > 16 {
            return Vec::new();
        }
        let mut widgets = Vec::new();
        let bytes = s.as_bytes();
        while *pos < bytes.len() {
            while *pos < bytes.len() && bytes[*pos].is_ascii_whitespace() {
                *pos += 1;
            }
            if *pos >= bytes.len() || bytes[*pos] == b'}' {
                if *pos < bytes.len() {
                    *pos += 1;
                }
                break;
            }
            // Skip `import ...` lines
            if s[*pos..].starts_with("import ") || s[*pos..].starts_with("//") {
                if let Some(nl) = s[*pos..].find('\n') {
                    *pos += nl + 1;
                } else {
                    *pos = bytes.len();
                }
                continue;
            }
            let start = *pos;
            while *pos < bytes.len() && (bytes[*pos].is_ascii_alphanumeric() || matches!(bytes[*pos], b'_' | b'.')) {
                *pos += 1;
            }
            let ident = &s[start..*pos];
            while *pos < bytes.len() && bytes[*pos].is_ascii_whitespace() {
                *pos += 1;
            }
            if !ident.is_empty() && bytes.get(*pos) == Some(&b'{') && ident.as_bytes()[0].is_ascii_uppercase() {
                *pos += 1;
                *seq += 1;
                let mut id = format!("qml_{}", *seq);
                let mut label = None;
                let mut width = None;
                let mut height = None;
                let mut events = Vec::new();
                let mut children = Vec::new();
                while *pos < bytes.len() {
                    while *pos < bytes.len() && (bytes[*pos].is_ascii_whitespace() || bytes[*pos] == b';') {
                        *pos += 1;
                    }
                    if *pos >= bytes.len() || bytes[*pos] == b'}' {
                        if *pos < bytes.len() {
                            *pos += 1;
                        }
                        break;
                    }
                    let save = *pos;
                    while *pos < bytes.len() && (bytes[*pos].is_ascii_alphanumeric() || matches!(bytes[*pos], b'_' | b'.')) {
                        *pos += 1;
                    }
                    let tok = &s[save..*pos];
                    while *pos < bytes.len() && bytes[*pos].is_ascii_whitespace() {
                        *pos += 1;
                    }
                    if !tok.is_empty() && bytes.get(*pos) == Some(&b'{') && tok.as_bytes()[0].is_ascii_uppercase() {
                        if depth >= 16 {
                            // Depth cap reached: skip the nested `{ ... }` block so `*pos` always advances.
                            *pos += 1;
                            let mut nest = 1usize;
                            while *pos < bytes.len() && nest > 0 {
                                match bytes[*pos] {
                                    b'{' => nest += 1,
                                    b'}' => nest -= 1,
                                    _ => {}
                                }
                                *pos += 1;
                            }
                        } else {
                            *pos = save;
                            let before = *pos;
                            children.extend(parse_block(s, pos, out, seq, depth + 1));
                            if *pos <= before {
                                *pos = before + 1;
                            }
                        }
                    } else if !tok.is_empty() && bytes.get(*pos) == Some(&b':') {
                        *pos += 1;
                        let vstart = *pos;
                        let mut brace = 0usize;
                        let mut in_q = false;
                        while *pos < bytes.len() {
                            let c = bytes[*pos];
                            if c == b'"' {
                                in_q = !in_q;
                            } else if !in_q {
                                if c == b'{' {
                                    brace += 1;
                                } else if c == b'}' {
                                    if brace == 0 {
                                        break;
                                    }
                                    brace -= 1;
                                } else if (c == b'\n' || c == b';') && brace == 0 {
                                    break;
                                }
                            }
                            *pos += 1;
                        }
                        let val = s[vstart..*pos].trim().trim_matches('"').trim();
                        match tok {
                            "id" if !val.is_empty() => id = val.to_string(),
                            "text" | "title" | "placeholderText" if !val.is_empty() => label = Some(val.to_string()),
                            "width" => width = val.parse::<i32>().ok(),
                            "height" => height = val.parse::<i32>().ok(),
                            t if t.starts_with("on") && t.len() > 2 => {
                                let trig = t[2..].to_ascii_lowercase();
                                let ev = UiEvent {
                                    widget_id: Some(id.clone()),
                                    trigger: trig,
                                    command_id: None,
                                    handler: Some(val.trim_matches(|c| matches!(c, '{' | '}' | ' ' | ';')).to_string()),
                                    source_function: None,
                                    handler_address: None,
                                };
                                events.push(ev.clone());
                                out.events.push(ev);
                            }
                            _ => {}
                        }
                    } else {
                        if let Some(nl) = s[*pos..].find('\n') {
                            *pos += nl + 1;
                        } else {
                            *pos = bytes.len();
                        }
                    }
                }
                let bounds = width.zip(height).map(|(w, h)| UiRect { x: 0, y: 0, width: w, height: h, units: "px".into() });
                widgets.push(UiWidget {
                    id,
                    role: map_class_role(ident).into(),
                    framework_class: Some(ident.to_string()),
                    label,
                    resource_id: None,
                    bounds,
                    properties: BTreeMap::new(),
                    events,
                    children,
                });
            } else {
                if let Some(nl) = s[*pos..].find('\n') {
                    *pos += nl + 1;
                } else {
                    *pos = bytes.len();
                }
            }
        }
        widgets
    }

    let mut pos = 0;
    let widgets = parse_block(src, &mut pos, out, seq, 0);
    for w in widgets {
        out.frameworks.insert("Qt/QML".into());
        let title = w.label.clone();
        out.views.push(UiView {
            id: w.id.clone(),
            name: title.clone().unwrap_or_else(|| w.id.clone()),
            title,
            kind: if w.role == "dialog" { "dialog" } else { "window" }.into(),
            source: "embedded_qml".into(),
            framework: Some("Qt/QML".into()),
            builder_function: None,
            properties: Default::default(),
            events: Vec::new(),
            bounds: w.bounds.clone(),
            widgets: if w.children.is_empty() { vec![w] } else { w.children },
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_gtk_builder_qt_ui_xaml_qml_and_html() {
        let gtk = br#"<interface><object class="GtkWindow" id="win_main"><property name="title">Editor</property><child><object class="GtkButton" id="btn_save"><property name="label">Save</property><signal name="clicked" handler="on_save_clicked"/></object></child></object></interface>"#;
        let qt = br#"<ui version="4.0"><widget class="QDialog" name="Prefs"><property name="windowTitle"><string>Preferences</string></property><widget class="QCheckBox" name="chkDark"><property name="text"><string>Dark Mode</string></property></widget></widget><connections><connection><sender>chkDark</sender><signal>toggled()</signal><receiver>Prefs</receiver><slot>onDarkToggled()</slot></connection></connections></ui>"#;
        let xaml = br#"<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Title="Control Panel" Width="640" Height="480"><StackPanel><Button Name="RunBtn" Content="Start" Click="OnStartClick"/></StackPanel></Window>"#;
        let qml = b"import QtQuick 2.15\nApplicationWindow { id: mainWin; title: \"Dashboard\"; width: 800; height: 600; Button { id: goBtn; text: \"Launch\"; onClicked: launchApp() } }";
        let html = "<!DOCTYPE html><html><head><title>Login</title></head><body><form><input id=\"user\" type=\"text\" placeholder=\"Username\"/><button onclick=\"submitLogin()\">Sign In</button></form></body></html>";

        let mut blob = Vec::new();
        for chunk in [gtk.as_slice(), b"\0\0", qt.as_slice(), b"\0\0", xaml.as_slice(), b"\0\0", qml.as_slice(), b"\0\0"] {
            blob.extend_from_slice(chunk);
        }
        let res = extract_embedded_markup(&blob, &[html.to_string()], &[]);
        assert!(res.frameworks.contains("GTK"));
        assert!(res.frameworks.contains("Qt"));
        assert!(res.frameworks.contains("WPF/XAML"));
        assert!(res.frameworks.contains("Qt/QML"));
        assert!(res.frameworks.contains("HTML/WebView"));
        assert_eq!(res.views.len(), 5, "views: {:?}", res.views.iter().map(|v| &v.name).collect::<Vec<_>>());
        assert!(res.events.iter().any(|e| e.handler.as_deref() == Some("on_save_clicked")));
        assert!(res.events.iter().any(|e| e.handler.as_deref() == Some("onDarkToggled")));
        assert!(res.events.iter().any(|e| e.handler.as_deref() == Some("OnStartClick")));
        assert!(res.events.iter().any(|e| e.handler.as_deref() == Some("submitLogin")));
    }
}
