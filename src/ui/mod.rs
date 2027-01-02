//! Platform- and framework-agnostic UI/UX extraction engine.
//!
//! Combines three complementary layers:
//! 1. Binary resource templates (PE `.rsrc`: `RT_DIALOG`, `RT_MENU`, `RT_ACCELERATOR`, `RT_HTML`)
//! 2. Embedded declarative UI markup (GTK/Glade XML, Qt `.ui`, QML, WPF/Avalonia XAML, XIB, HTML5)
//! 3. Imperative GUI & TUI IR analysis (Win32, Dear ImGui, GTK, Qt, Nuklear, raygui, SDL/GLFW,
//!    ncurses/PDCurses, ratatui/crossterm/bubbletea, ANSI/VT100 escapes, and key/command dispatch)

pub mod bundle;
pub mod containers;
pub mod imperative;
pub mod markup;
pub mod ne_rsrc;
pub mod pe_rsrc;
mod qt;

use crate::ir::{Model, UiMenuItem, UiModel, UiWidget};
use std::collections::{BTreeMap, BTreeSet};

fn attach_widget_handlers(widgets: &mut [UiWidget], cmd_handlers: &BTreeMap<String, String>) {
    for w in widgets {
        if let Some(rid) = &w.resource_id {
            if let Some(h) = cmd_handlers.get(rid) {
                if !w.events.iter().any(|e| e.handler.as_deref() == Some(h.as_str())) {
                    w.events.push(crate::ir::UiEvent {
                        widget_id: Some(w.id.clone()),
                        trigger: "command".into(),
                        command_id: Some(rid.clone()),
                        handler: Some(h.clone()),
                        source_function: None,
                    });
                }
            }
        }
        attach_widget_handlers(&mut w.children, cmd_handlers);
    }
}

fn attach_menu_handlers(items: &mut [UiMenuItem], cmd_handlers: &BTreeMap<String, String>) {
    for item in items {
        if item.handler.is_none() {
            if let Some(cid) = &item.command_id {
                if let Some(h) = cmd_handlers.get(cid) {
                    item.handler = Some(h.clone());
                }
            }
        }
        attach_menu_handlers(&mut item.children, cmd_handlers);
    }
}

/// Extract a canonical, deterministic `UiModel` from raw binary bytes and the recovered IR `Model`.
/// Returns `None` when no concrete GUI or TUI evidence exists (leaving non-UI CLI binaries unchanged).
pub fn extract(data: &[u8], m: &Model) -> Option<UiModel> {
    extract_with_bundle(data, m, None)
}

/// Extract `UiModel` combining binary resources, binary UI containers (Qt RCC, Apple NIBArchive,
/// Android APK/AXML, WinUI XBF/BAML), embedded declarative markup, optional beside-the-binary
/// bundle artifacts (Electron ASAR, AppxManifest, sibling `.ui`/`.qml`), and imperative GUI/TUI IR.
pub fn extract_with_bundle(data: &[u8], m: &Model, bundle: Option<&bundle::BundleScanResult>) -> Option<UiModel> {
    let sixteen = crate::dos::header(data, b"NE").is_some();
    let pe = if sixteen { ne_rsrc::extract(data) } else { pe_rsrc::extract_pe_resources(data) };
    let cont = containers::extract_containers(data);
    let mk = markup::extract_embedded_markup(data, &pe.raw_html, &pe.raw_rcdata);
    let imp = imperative::extract_imperative_ui(m);

    let mut frameworks: BTreeSet<String> = BTreeSet::new();
    let mut gui_seen = imp.gui_detected;
    let tui_seen = imp.tui_detected;

    if !pe.views.is_empty() || !pe.menus.is_empty() || !pe.shortcuts.is_empty() {
        frameworks.insert(if sixteen { "Win16" } else { "Win32" }.into());
        gui_seen = true;
    }
    if !cont.frameworks.is_empty() || !cont.views.is_empty() {
        frameworks.extend(cont.frameworks);
        gui_seen = true;
    }
    if !mk.frameworks.is_empty() {
        frameworks.extend(mk.frameworks);
        gui_seen = true;
    }
    if let Some(b) = bundle {
        if !b.frameworks.is_empty() || !b.views.is_empty() || !b.menus.is_empty() {
            frameworks.extend(b.frameworks.iter().cloned());
            gui_seen = true;
        }
    }
    frameworks.extend(imp.frameworks);

    let mut views = Vec::new();
    views.extend(pe.views);
    views.extend(cont.views);
    views.extend(mk.views);
    if let Some(b) = bundle {
        views.extend(b.views.clone());
    }
    views.extend(imp.views);

    let mut menus = Vec::new();
    menus.extend(pe.menus);
    menus.extend(cont.menus);
    menus.extend(mk.menus);
    if let Some(b) = bundle {
        menus.extend(b.menus.clone());
    }
    menus.extend(imp.menus);

    let mut shortcuts = Vec::new();
    shortcuts.extend(pe.shortcuts);
    shortcuts.extend(imp.shortcuts);

    let mut events = Vec::new();
    events.extend(cont.events);
    events.extend(mk.events);
    if let Some(b) = bundle {
        events.extend(b.events.clone());
    }
    events.extend(imp.events);

    let mut styles = Vec::new();
    styles.extend(pe.styles);
    styles.extend(cont.styles);
    styles.extend(mk.styles);
    if let Some(b) = bundle {
        styles.extend(b.styles.clone());
    }
    styles.extend(imp.styles);

    let mut observability_notes = cont.observability_notes;
    if let Some(b) = bundle {
        observability_notes.extend(b.observability_notes.clone());
    }
    observability_notes.sort();
    observability_notes.dedup();

    let mut transitions = imp.transitions;

    if views.is_empty() && menus.is_empty() && shortcuts.is_empty() && events.is_empty() && frameworks.is_empty() {
        return None;
    }

    // Reconcile recovered WM_COMMAND / command IDs onto resource dialogs, menus, and accelerators.
    if !imp.command_handlers.is_empty() {
        for v in &mut views {
            attach_widget_handlers(&mut v.widgets, &imp.command_handlers);
        }
        for menu in &mut menus {
            attach_menu_handlers(&mut menu.items, &imp.command_handlers);
        }
        for sc in &mut shortcuts {
            if sc.handler.is_none() {
                if let Some(cid) = &sc.command_id {
                    if let Some(h) = imp.command_handlers.get(cid) {
                        sc.handler = Some(h.clone());
                    }
                }
            }
        }
    }

    // Deterministic deduplication and ordering.
    views.sort_by(|a, b| (&a.source, &a.id, &a.name).cmp(&(&b.source, &b.id, &b.name)));
    views.dedup_by(|a, b| a.id == b.id && a.name == b.name);
    menus.sort_by(|a, b| (&a.source, &a.id).cmp(&(&b.source, &b.id)));
    menus.dedup_by(|a, b| a.id == b.id);
    shortcuts.sort_by(|a, b| (&a.keys, &a.command_id, &a.handler, &a.action).cmp(&(&b.keys, &b.command_id, &b.handler, &b.action)));
    shortcuts.dedup();
    events.sort_by(|a, b| (&a.trigger, &a.widget_id, &a.command_id, &a.handler).cmp(&(&b.trigger, &b.widget_id, &b.command_id, &b.handler)));
    events.dedup();
    transitions.sort_by(|a, b| (&a.from_view, &a.to_view, &a.trigger).cmp(&(&b.from_view, &b.to_view, &b.trigger)));
    transitions.dedup();
    styles.sort_by(|a, b| (&a.kind, &a.name).cmp(&(&b.kind, &b.name)));
    styles.dedup();

    let kind = match (gui_seen, tui_seen) {
        (true, true) => "hybrid",
        (false, true) => "tui",
        _ => "gui",
    };

    let observability = if cont.partial_only || !observability_notes.is_empty() || (views.is_empty() && menus.is_empty() && shortcuts.is_empty()) {
        "partial"
    } else {
        "observed"
    };

    Some(UiModel {
        kind: kind.into(),
        observability: observability.into(),
        observability_notes,
        fabric: Some(kind.into()),
        app_model: bundle.and_then(|b| b.app_model.clone()),
        frameworks: frameworks.into_iter().collect(),
        views,
        menus,
        shortcuts,
        events,
        transitions,
        styles,
        landmarks: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::Function;

    #[test]
    fn imperative_imgui_and_tui_extraction_end_to_end() {
        let mut m = crate::analyze::empty_model();
        m.format = "ELF".into();
        m.kind = "executable".into();
        m.architecture = "x86_64".into();
        let lifted = crate::clift::lift(
            r#"void render_settings(void)
{
  ImGui_Begin("Preferences");
  ImGui_Checkbox("Dark Mode", 0);
  if (ImGui_Button("Apply")) {
    apply_settings();
  }
  ImGui_End();
}"#,
        )
        .unwrap();
        m.functions.push(Function {
            name: "render_settings".into(),
            demangled: None,
            source: None,
            recognized: None,
            address: 0x1000,
            size: 64,
            instructions: 16,
            cyclomatic_complexity: 2,
            found_by: "symbol",
            entry_point: false,
            exported: false,
            never_returns: false,
            recovery: "complete",
            warnings: Vec::new(),
            returns: "void".into(),
            parameters: Vec::new(),
            signature_from: "guessed",
            parameters_may_be_missing: false,
            declared: None,
            locals: Vec::new(),
            globals: Vec::new(),
            calls: vec!["ImGui_Begin".into(), "ImGui_Checkbox".into(), "ImGui_Button".into(), "apply_settings".into(), "ImGui_End".into()],
            uses: Vec::new(),
            calls_through_pointers: false,
            strings: vec!["Preferences".into(), "Dark Mode".into(), "Apply".into()],
            body: lifted.body,
        });

        let ui = extract(&[], &m).expect("ImGui UI extracted");
        assert_eq!(ui.kind, "gui");
        assert!(ui.frameworks.contains(&"Dear ImGui".to_string()));
        assert_eq!(ui.views.len(), 1);
        assert_eq!(ui.views[0].title.as_deref(), Some("Preferences"));
        assert_eq!(ui.views[0].widgets.len(), 2);
        assert_eq!(ui.views[0].widgets[0].role, "checkbox");
        assert_eq!(ui.views[0].widgets[1].role, "button");
        assert_eq!(ui.views[0].widgets[1].events[0].handler.as_deref(), Some("apply_settings"));
    }

    #[test]
    fn a_number_is_a_window_message_only_where_there_are_windows() {
        for code in ["if (n == 0x111) {\n    save();\n  }", "if (n != 0x111) {\n    save();\n  }", "switch (n) {\n  case 0x111:\n    save();\n  }"] {
            let mut m = crate::analyze::empty_model();
            (m.format, m.os) = ("ELF".into(), "linux".into());
            m.functions.push(Function {
                name: "f".into(),
                demangled: None,
                source: None,
                recognized: None,
                address: 0x1000,
                size: 64,
                instructions: 16,
                cyclomatic_complexity: 2,
                found_by: "symbol",
                entry_point: false,
                exported: false,
                never_returns: false,
                recovery: "complete",
                warnings: Vec::new(),
                returns: "void".into(),
                parameters: Vec::new(),
                signature_from: "guessed",
                parameters_may_be_missing: false,
                declared: None,
                locals: Vec::new(),
                globals: Vec::new(),
                calls: vec!["save".into()],
                uses: Vec::new(),
                calls_through_pointers: false,
                strings: Vec::new(),
                body: crate::clift::lift(&format!("void f(int4 n)\n{{\n  {code}\n}}")).unwrap().body,
            });
            assert!(extract(&[], &m).is_none(), "{code}");
            m.libraries.push("USER32.dll".into());
            assert_eq!(extract(&[], &m).map(|u| u.frameworks), Some(vec!["Win32".to_string()]), "{code}");
        }
    }

    #[test]
    fn tui_ansi_and_keyboard_switch_extraction() {
        let mut m = crate::analyze::empty_model();
        let lifted = crate::clift::lift(
            r#"void tui_loop(void)
{
  int4 ch;
  ch = getch();
  switch (ch) {
  case 113:
    quit_app();
    break;
  case 115:
    save_doc();
    break;
  }
}"#,
        )
        .unwrap();
        m.functions.push(Function {
            name: "tui_loop".into(),
            demangled: None,
            source: None,
            recognized: None,
            address: 0x2000,
            size: 64,
            instructions: 16,
            cyclomatic_complexity: 3,
            found_by: "symbol",
            entry_point: false,
            exported: false,
            never_returns: false,
            recovery: "complete",
            warnings: Vec::new(),
            returns: "void".into(),
            parameters: Vec::new(),
            signature_from: "guessed",
            parameters_may_be_missing: false,
            declared: None,
            locals: Vec::new(),
            globals: Vec::new(),
            calls: vec!["quit_app".into(), "save_doc".into()],
            uses: vec!["getch".into()],
            calls_through_pointers: false,
            strings: vec![
                "\x1b[?1049h\x1b[2;4HDashboard".into(),
                "\x1b[3;2H┌─── Status ───┐".into(),
                "\x1b[20;1H[q] Quit  [s] Save".into(),
            ],
            body: lifted.body,
        });

        let ui = extract(&[], &m).expect("TUI extracted");
        assert_eq!(ui.kind, "tui");
        assert!(ui.frameworks.contains(&"ANSI/VT100".to_string()));
        assert!(!ui.views.is_empty());
        assert!(ui.views[0].widgets.iter().any(|w| w.role == "panel" && w.label.as_deref() == Some("Status")));
        assert!(ui.shortcuts.iter().any(|s| s.keys == "q" && s.handler.as_deref() == Some("quit_app")));
        assert!(ui.shortcuts.iter().any(|s| s.keys == "s" && s.handler.as_deref() == Some("save_doc")));
        assert!(ui.shortcuts.iter().any(|s| s.keys == "q" && s.action.as_deref() == Some("Quit")));
    }

    #[test]
    fn tui_nano_wordkey_dropdown_and_underlined_menubar_extraction() {
        let mut m = crate::analyze::empty_model();
        m.functions.push(Function {
            name: "draw_tui".into(),
            demangled: None,
            source: None,
            recognized: None,
            address: 0x3000,
            size: 32,
            instructions: 8,
            cyclomatic_complexity: 1,
            found_by: "symbol",
            entry_point: false,
            exported: false,
            never_returns: false,
            recovery: "complete",
            warnings: Vec::new(),
            returns: "void".into(),
            parameters: Vec::new(),
            signature_from: "guessed",
            parameters_may_be_missing: false,
            declared: None,
            locals: Vec::new(),
            globals: Vec::new(),
            calls: Vec::new(),
            uses: Vec::new(),
            calls_through_pointers: false,
            strings: vec![
                "^X Exit   ^O Write Out   M-U Undo".into(),
                "ctrl+c/ctrl+d clear/exit · tab agents · esc interrupt".into(),
                "│ Save    Ctrl+S │\n│ Quit    Ctrl+Q │".into(),
                "\x1b[4mF\x1b[0mile  \x1b[4mE\x1b[0mdit  \x1b[4mH\x1b[0melp".into(),
                // An escape that starts no sequence, before a letter of two bytes, and one that starts a short sequence.
                "┌─ \x1bИмя \x1b7─┐ \x1b".into(),
            ],
            body: Vec::new(),
        });
        let ui = extract(&[], &m).expect("rich TUI extracted");
        assert_eq!(ui.kind, "tui");
        assert!(ui.shortcuts.iter().any(|s| s.keys == "Ctrl+X" && s.action.as_deref() == Some("Exit")));
        assert!(ui.shortcuts.iter().any(|s| s.keys == "Alt+U" && s.action.as_deref() == Some("Undo")));
        assert!(ui.shortcuts.iter().any(|s| s.keys == "Ctrl+C" && s.action.as_deref() == Some("clear")));
        assert!(ui.shortcuts.iter().any(|s| s.keys == "Ctrl+D" && s.action.as_deref() == Some("exit")));
        assert!(ui.shortcuts.iter().any(|s| s.keys == "Tab" && s.action.as_deref() == Some("agents")));
        assert!(ui.menus.iter().any(|mn| mn.items.iter().any(|i| i.label == "Save" && i.shortcut.as_deref() == Some("Ctrl+S"))));
        assert!(ui.menus.iter().any(|mn| mn.items.iter().any(|i| i.label == "File" && i.shortcut.as_deref() == Some("Alt+F"))));
        assert!(ui.views.iter().any(|v| v.widgets.iter().any(|w| w.label.as_deref() == Some("Имя"))));
    }
}
