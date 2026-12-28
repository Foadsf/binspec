//! Framework-agnostic imperative GUI and TUI extractor operating on `binspec`'s recovered IR
//! (calls, strings, imports, vtables, control-flow switches, and ANSI/VT100 terminal sequences).

use crate::ir::*;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub struct ImperativeUiResult {
    pub frameworks: BTreeSet<String>,
    pub tui_detected: bool,
    pub gui_detected: bool,
    pub views: Vec<UiView>,
    pub menus: Vec<UiMenu>,
    pub shortcuts: Vec<UiShortcut>,
    pub events: Vec<UiEvent>,
    pub transitions: Vec<UiTransition>,
    pub styles: Vec<UiStyle>,
    /// Command ID -> handler function name recovered from `WM_COMMAND` / dispatch switches.
    pub command_handlers: BTreeMap<String, String>,
}

fn eval_int(e: &Expr) -> Option<i64> {
    match e {
        Expr::Int(s) => s.parse::<i64>().ok(),
        Expr::Unary { op: "-", value } => eval_int(value).map(|v| -v),
        Expr::Cast { value, .. } => eval_int(value),
        _ => None,
    }
}

fn eval_text(e: &Expr) -> Option<String> {
    match e {
        Expr::Text(s) => Some(s.clone()),
        Expr::Cast { value, .. } | Expr::AddressOf(value) => eval_text(value),
        _ => None,
    }
}

fn eval_fn_name(e: &Expr) -> Option<String> {
    match e {
        Expr::Function(s) => Some(s.clone()),
        Expr::Cast { value, .. } | Expr::AddressOf(value) => eval_fn_name(value),
        _ => None,
    }
}

fn call_name(c: &Call) -> Option<&str> {
    match &c.target {
        Target::Function(n) | Target::Import(n) => Some(n.as_str()),
        _ => None,
    }
}

fn norm_sym(raw: &str) -> String {
    let bare = raw.split('@').next().unwrap_or(raw);
    bare.trim_start_matches('_').to_string()
}

/// Detect GUI and TUI frameworks from libraries, imports, symbols, demangled names, and vtables.
fn detect_frameworks(m: &Model, out: &mut ImperativeUiResult) {
    let mut add = |fw: &str, is_tui: bool| {
        out.frameworks.insert(fw.into());
        if is_tui {
            out.tui_detected = true;
        } else {
            out.gui_detected = true;
        }
    };

    for lib in &m.libraries {
        let low = lib.to_ascii_lowercase();
        if low.contains("libgtk") || low.contains("gtk-3") || low.contains("gtk-4") {
            add("GTK", false);
        } else if low.contains("qt5widgets") || low.contains("qt6widgets") || low.contains("libqt") {
            add("Qt", false);
        } else if low.contains("comctl32") || low.contains("uxtheme") {
            add("Win32", false);
        } else if low.contains("appkit") {
            add("Cocoa/AppKit", false);
        } else if low.contains("uikit") {
            add("UIKit", false);
        } else if low.contains("swiftui") {
            add("SwiftUI", false);
        } else if low.contains("fltk") {
            add("FLTK", false);
        } else if low.contains("wx_") || low.contains("wxbase") || low.contains("wxmsw") || low.contains("wxgtk") {
            add("wxWidgets", false);
        } else if low.contains("sdl2") || low.contains("sdl3") {
            add("SDL", false);
        } else if low.contains("glfw") {
            add("GLFW", false);
        } else if low.contains("ncurses") || low.contains("pdcurses") || low.contains("libcurses") {
            add("ncurses", true);
        } else if low.contains("libslang") {
            add("S-Lang", true);
        } else if low.contains("libtk") || low.contains("tk8") {
            add("Tk", false);
        }
    }

    let mut check_symbol = |name: &str| {
        let low = name.to_ascii_lowercase();
        if matches!(
            name,
            "CreateWindowExA"
                | "CreateWindowExW"
                | "DialogBoxParamA"
                | "DialogBoxParamW"
                | "CreateDialogParamA"
                | "CreateDialogParamW"
                | "RegisterClassExA"
                | "RegisterClassExW"
                | "RegisterClassA"
                | "RegisterClassW"
                | "CreateMenu"
                | "AppendMenuA"
                | "AppendMenuW"
                | "DispatchMessageA"
                | "DispatchMessageW"
        ) {
            add("Win32", false);
        } else if name.starts_with("gtk_") {
            add("GTK", false);
        } else if name.contains("ImGui::") || name.starts_with("igBegin") || name.starts_with("ImGui_") {
            add("Dear ImGui", false);
        } else if name.starts_with("nk_begin") || name.starts_with("nk_button") {
            add("Nuklear", false);
        } else if matches!(name, "GuiButton" | "GuiWindowBox" | "GuiCheckBox" | "GuiSlider" | "GuiTextBox") {
            add("raygui", false);
        } else if name.contains("QMainWindow") || name.contains("QDialog") || name.contains("QPushButton") || name.contains("QApplication") {
            add("Qt", false);
        } else if name.contains("Fl_Window") || name.contains("Fl_Button") {
            add("FLTK", false);
        } else if name.contains("wxFrame") || name.contains("wxDialog") || name.contains("wxApp") {
            add("wxWidgets", false);
        } else if name.contains("egui::") || name.contains("eframe::") {
            add("egui", false);
        } else if name.contains("iced::") || name.contains("iced_winit::") {
            add("iced", false);
        } else if name.contains("slint::") || name.contains("i_slint_core::") {
            add("Slint", false);
        } else if name == "SDL_CreateWindow" {
            add("SDL", false);
        } else if name == "glfwCreateWindow" {
            add("GLFW", false);
        } else if matches!(name, "initscr" | "newwin" | "mvprintw" | "mvwprintw" | "wrefresh" | "endwin" | "init_pair") {
            add("ncurses", true);
        } else if low.contains("ratatui::") || low.contains("tui::terminal::") {
            add("ratatui", true);
        } else if low.contains("crossterm::terminal") || low.contains("crossterm::event") {
            add("crossterm", true);
        } else if low.contains("cursive::") {
            add("cursive", true);
        } else if low.contains("bubbletea") || low.contains("charmbracelet/bubbletea") {
            add("Bubble Tea", true);
        } else if low.contains("gdamore/tcell") {
            add("tcell", true);
        } else if low.contains("fyne.io/fyne") {
            add("Fyne", false);
        }
    };

    for imp in &m.imports {
        check_symbol(&imp.name);
        if let Some(d) = &imp.demangled {
            check_symbol(d);
        }
    }
    for f in &m.functions {
        check_symbol(&f.name);
        if let Some(d) = &f.demangled {
            check_symbol(d);
        }
    }
    for vt in &m.vtables {
        check_symbol(&vt.class);
    }

    // Pre-scan strings for ANSI/VT100 TUI sequences so `tui_detected` is known
    // before walking functions (independent of alphabetical function order).
    let has_ansi_tui = m
        .strings
        .iter()
        .map(|s| s.value.as_str())
        .chain(m.functions.iter().flat_map(|f| f.strings.iter().map(|s| s.as_str())))
        .any(string_has_tui_signal);
    if has_ansi_tui {
        out.frameworks.insert("ANSI/VT100".into());
        out.tui_detected = true;
    }
}

/// Strip ANSI CSI (`\x1b[...<final>`), OSC (`\x1b]...(\x07|\x1b\\)`), and 2-byte ESC sequences.
fn strip_ansi_escapes(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b {
            if i + 1 < bytes.len() && bytes[i + 1] == b'[' {
                i += 2;
                while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
                continue;
            } else if i + 1 < bytes.len() && bytes[i + 1] == b']' {
                i += 2;
                while i < bytes.len() {
                    if bytes[i] == 0x07 {
                        i += 1;
                        break;
                    }
                    if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
                continue;
            } else {
                i = (i + 2).min(bytes.len());
                continue;
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn string_has_tui_signal(s: &str) -> bool {
    if (s.contains('┌') && s.contains('┐')) || (s.contains('╔') && s.contains('╗')) {
        return true;
    }
    let mut rest = s;
    while let Some(pos) = rest.find("\x1b[") {
        let after = &rest[pos + 2..];
        let Some(cmd_pos) = after.bytes().position(|b| (0x40..=0x7e).contains(&b)) else { break };
        let params = &after[..cmd_pos];
        let cmd = after.as_bytes()[cmd_pos] as char;
        if matches!(cmd, 'H' | 'f')
            || (cmd == 'J' && (params == "2" || params == "3"))
            || (matches!(cmd, 'h' | 'l') && (params.contains("1049") || params.contains("47") || params.contains("1000") || params.contains("25")))
        {
            return true;
        }
        rest = &after[cmd_pos + 1..];
    }
    false
}

/// First action call within a slice of statements (for event/command handlers).
fn first_handler_call(stmts: &[Stmt]) -> Option<String> {
    let mut found = None;
    walk_ref(stmts, &mut |_| {}, &mut |c| {
        if found.is_some() {
            return;
        }
        if let Some(name) = call_name(c) {
            if !matches!(name, "DefWindowProcA" | "DefWindowProcW") {
                found = Some(name.to_string());
            }
        }
    });
    found
}

fn all_action_calls(stmts: &[Stmt]) -> Vec<String> {
    let mut calls = BTreeSet::new();
    walk_ref(stmts, &mut |_| {}, &mut |c| {
        if let Some(name) = call_name(c) {
            if !is_ui_widget_call(name) && !matches!(name, "DefWindowProcA" | "DefWindowProcW") {
                calls.insert(name.to_string());
            }
        }
    });
    calls.into_iter().collect()
}

fn is_ui_widget_call(name: &str) -> bool {
    let n = norm_sym(name);
    n.starts_with("ImGui_")
        || n.starts_with("ig")
        || n.starts_with("nk_")
        || n.starts_with("gtk_")
        || n.starts_with("Gui")
        || matches!(
            n.as_str(),
            "CreateWindowExA"
                | "CreateWindowExW"
                | "MessageBoxA"
                | "MessageBoxW"
                | "DialogBoxParamA"
                | "DialogBoxParamW"
                | "CreateDialogParamA"
                | "CreateDialogParamW"
                | "AppendMenuA"
                | "AppendMenuW"
                | "mvprintw"
                | "mvwprintw"
                | "newwin"
                | "initscr"
                | "wrefresh"
                | "refresh"
                | "box"
                | "wborder"
                | "init_pair"
        )
}

/// Map a Win32 class string from `CreateWindowEx` to a semantic widget role.
fn win32_class_role(cls: &str, style: i64) -> Option<&'static str> {
    match cls.to_ascii_lowercase().as_str() {
        "button" => match style & 0x0f {
            0x02 | 0x03 | 0x05 | 0x06 => Some("checkbox"),
            0x04 | 0x09 => Some("radio"),
            0x07 => Some("group"),
            _ => Some("button"),
        },
        "edit" => Some(if style & 0x0004 != 0 { "textarea" } else { "text_input" }),
        "static" => Some("label"),
        "listbox" => Some("list"),
        "combobox" => Some("combo"),
        "scrollbar" => Some("scrollbar"),
        "syslistview32" => Some("table"),
        "systreeview32" => Some("tree"),
        "systabcontrol32" => Some("tab"),
        "msctls_progress32" => Some("progress"),
        "msctls_trackbar32" => Some("slider"),
        "msctls_statusbar32" => Some("status_bar"),
        "toolbarwindow32" => Some("toolbar"),
        _ => None,
    }
}

/// Classify immediate-mode / GTK / Qt / raygui widget call into `(role, framework, label_arg_index)`.
fn classify_widget_call<'a>(raw_name: &'a str, demangled: Option<&'a str>) -> Option<(&'static str, &'static str, usize)> {
    let probe = demangled.unwrap_or(raw_name);
    // Dear ImGui (C++ demangled or C wrapper `ImGui_*` / cimgui `ig*`)
    if let Some(rest) = probe.strip_prefix("ImGui::").or_else(|| raw_name.strip_prefix("ImGui_")).or_else(|| raw_name.strip_prefix("ig")) {
        let method = rest.split('(').next().unwrap_or(rest);
        return match method {
            "Button" | "SmallButton" | "InvisibleButton" | "ArrowButton" => Some(("button", "Dear ImGui", 0)),
            "Checkbox" | "CheckboxFlags" => Some(("checkbox", "Dear ImGui", 0)),
            "RadioButton" => Some(("radio", "Dear ImGui", 0)),
            "InputText" | "InputInt" | "InputFloat" | "InputDouble" => Some(("text_input", "Dear ImGui", 0)),
            "InputTextMultiline" => Some(("textarea", "Dear ImGui", 0)),
            "SliderFloat" | "SliderInt" | "DragFloat" | "DragInt" | "VSliderFloat" => Some(("slider", "Dear ImGui", 0)),
            "Combo" | "BeginCombo" => Some(("combo", "Dear ImGui", 0)),
            "ListBox" | "BeginListBox" => Some(("list", "Dear ImGui", 0)),
            "ProgressBar" => Some(("progress", "Dear ImGui", 2)),
            "Text" | "TextColored" | "TextWrapped" | "LabelText" | "BulletText" => Some(("label", "Dear ImGui", 0)),
            "BeginTabItem" => Some(("tab", "Dear ImGui", 0)),
            "BeginTable" => Some(("table", "Dear ImGui", 0)),
            "TreeNode" | "TreeNodeEx" => Some(("tree", "Dear ImGui", 0)),
            "Separator" => Some(("separator", "Dear ImGui", 99)),
            "MenuItem" => Some(("menu_item", "Dear ImGui", 0)),
            _ => None,
        };
    }
    // Nuklear
    if let Some(rest) = raw_name.strip_prefix("nk_") {
        return match rest {
            "button_label" | "button_text" => Some(("button", "Nuklear", 1)),
            "checkbox_label" | "check_label" => Some(("checkbox", "Nuklear", 1)),
            "option_label" => Some(("radio", "Nuklear", 1)),
            "label" | "text" => Some(("label", "Nuklear", 1)),
            "slider_float" | "slider_int" => Some(("slider", "Nuklear", 1)),
            "edit_string" => Some(("text_input", "Nuklear", 1)),
            "combo" => Some(("combo", "Nuklear", 1)),
            _ => None,
        };
    }
    // raygui
    if raw_name.starts_with("Gui") {
        return match raw_name {
            "GuiButton" => Some(("button", "raygui", 1)),
            "GuiCheckBox" => Some(("checkbox", "raygui", 1)),
            "GuiTextBox" => Some(("text_input", "raygui", 1)),
            "GuiSlider" | "GuiSliderBar" => Some(("slider", "raygui", 1)),
            "GuiLabel" => Some(("label", "raygui", 1)),
            "GuiComboBox" | "GuiDropdownBox" => Some(("combo", "raygui", 1)),
            "GuiProgressBar" => Some(("progress", "raygui", 1)),
            "GuiListView" => Some(("list", "raygui", 1)),
            _ => None,
        };
    }
    // GTK C API
    if raw_name.starts_with("gtk_") {
        return match raw_name {
            "gtk_button_new_with_label" | "gtk_button_new_with_mnemonic" | "gtk_button_new" => Some(("button", "GTK", 0)),
            "gtk_check_button_new_with_label" | "gtk_toggle_button_new_with_label" | "gtk_switch_new" => Some(("checkbox", "GTK", 0)),
            "gtk_radio_button_new_with_label" => Some(("radio", "GTK", 1)),
            "gtk_entry_new" | "gtk_search_entry_new" | "gtk_password_entry_new" => Some(("text_input", "GTK", 99)),
            "gtk_text_view_new" => Some(("textarea", "GTK", 99)),
            "gtk_label_new" | "gtk_label_new_with_mnemonic" => Some(("label", "GTK", 0)),
            "gtk_combo_box_text_new" | "gtk_drop_down_new" => Some(("combo", "GTK", 99)),
            "gtk_scale_new_with_range" | "gtk_scale_new" => Some(("slider", "GTK", 99)),
            "gtk_progress_bar_new" => Some(("progress", "GTK", 99)),
            "gtk_tree_view_new" | "gtk_column_view_new" => Some(("table", "GTK", 99)),
            "gtk_list_box_new" | "gtk_list_view_new" => Some(("list", "GTK", 99)),
            "gtk_notebook_new" => Some(("tab", "GTK", 99)),
            "gtk_header_bar_new" | "gtk_toolbar_new" => Some(("toolbar", "GTK", 99)),
            "gtk_statusbar_new" => Some(("status_bar", "GTK", 99)),
            "gtk_drawing_area_new" | "gtk_gl_area_new" => Some(("canvas", "GTK", 99)),
            _ => None,
        };
    }
    // Qt C++ constructors (demangled)
    if probe.contains("QPushButton::QPushButton") {
        return Some(("button", "Qt", 1));
    }
    if probe.contains("QCheckBox::QCheckBox") {
        return Some(("checkbox", "Qt", 1));
    }
    if probe.contains("QRadioButton::QRadioButton") {
        return Some(("radio", "Qt", 1));
    }
    if probe.contains("QLineEdit::QLineEdit") {
        return Some(("text_input", "Qt", 1));
    }
    if probe.contains("QTextEdit::QTextEdit") || probe.contains("QPlainTextEdit::QPlainTextEdit") {
        return Some(("textarea", "Qt", 1));
    }
    if probe.contains("QLabel::QLabel") {
        return Some(("label", "Qt", 1));
    }
    if probe.contains("QComboBox::QComboBox") {
        return Some(("combo", "Qt", 99));
    }
    if probe.contains("QSlider::QSlider") {
        return Some(("slider", "Qt", 99));
    }
    if probe.contains("QProgressBar::QProgressBar") {
        return Some(("progress", "Qt", 99));
    }
    if probe.contains("QTableView::QTableView") || probe.contains("QTableWidget::QTableWidget") {
        return Some(("table", "Qt", 99));
    }
    if probe.contains("QTreeView::QTreeView") || probe.contains("QTreeWidget::QTreeWidget") {
        return Some(("tree", "Qt", 99));
    }
    if probe.contains("QListView::QListView") || probe.contains("QListWidget::QListWidget") {
        return Some(("list", "Qt", 99));
    }
    if probe.contains("QTabWidget::QTabWidget") {
        return Some(("tab", "Qt", 99));
    }
    None
}

fn is_begin_window_call(raw: &str, demangled: Option<&str>) -> Option<(&'static str, &'static str, usize)> {
    let probe = demangled.unwrap_or(raw);
    if let Some(rest) = probe.strip_prefix("ImGui::").or_else(|| raw.strip_prefix("ImGui_")).or_else(|| raw.strip_prefix("ig")) {
        let method = rest.split('(').next().unwrap_or(rest);
        return match method {
            "Begin" => Some(("window", "Dear ImGui", 0)),
            "BeginPopup" | "BeginPopupModal" => Some(("dialog", "Dear ImGui", 0)),
            "BeginChild" => Some(("panel", "Dear ImGui", 0)),
            _ => None,
        };
    }
    match raw {
        "nk_begin" | "nk_begin_titled" => Some(("window", "Nuklear", 1)),
        "GuiWindowBox" => Some(("window", "raygui", 1)),
        "gtk_window_new" | "gtk_application_window_new" => Some(("window", "GTK", 99)),
        "gtk_dialog_new" | "gtk_dialog_new_with_buttons" | "gtk_message_dialog_new" => Some(("dialog", "GTK", 0)),
        "SDL_CreateWindow" => Some(("window", "SDL", 0)),
        "glfwCreateWindow" => Some(("window", "GLFW", 2)),
        _ if probe.contains("QMainWindow::QMainWindow") => Some(("window", "Qt", 99)),
        _ if probe.contains("QDialog::QDialog") => Some(("dialog", "Qt", 99)),
        _ => None,
    }
}

fn is_end_window_call(raw: &str, demangled: Option<&str>) -> bool {
    let probe = demangled.unwrap_or(raw);
    matches!(raw, "ImGui_End" | "ImGui_EndPopup" | "igEnd" | "igEndPopup" | "nk_end")
        || probe.starts_with("ImGui::End(")
        || probe.starts_with("ImGui::EndPopup(")
}

fn format_key_code(code: i64) -> Option<String> {
    match code {
        0x08 | 0x7f => Some("Backspace".into()),
        0x09 => Some("Tab".into()),
        0x0a | 0x0d => Some("Enter".into()),
        0x1b => Some("Escape".into()),
        0x20 => Some("Space".into()),
        0x21..=0x7e => Some((code as u8 as char).to_string()),
        // ncurses KEY_* constants
        0x102 => Some("Down".into()),
        0x103 => Some("Up".into()),
        0x104 => Some("Left".into()),
        0x105 => Some("Right".into()),
        0x106 => Some("Home".into()),
        0x107 => Some("Backspace".into()),
        0x109..=0x114 => Some(format!("F{}", code - 0x108)),
        0x14a => Some("Delete".into()),
        0x152 => Some("PageDown".into()),
        0x153 => Some("PageUp".into()),
        0x157 => Some("Enter".into()),
        _ => None,
    }
}

/// Extract ANSI/VT100 cursor-positioned text, SGR color styles, box-drawing panels, and `[key] Action` hints.
fn scan_ansi_and_tui_strings(f: &Function, out: &mut ImperativeUiResult, seq: &mut usize) -> Vec<UiWidget> {
    let mut widgets = Vec::new();
    let mut found_tui_signal = false;

    for s in &f.strings {
        // 1. ANSI ESC sequences (`\x1b[...`)
        if s.contains("\x1b[") {
            let mut rest = s.as_str();
            let mut cur_row: Option<i32> = None;
            let mut cur_col: Option<i32> = None;
            while let Some(pos) = rest.find("\x1b[") {
                let before = rest[..pos].trim();
                if !before.is_empty() {
                    if let (Some(r), Some(c)) = (cur_row, cur_col) {
                        *seq += 1;
                        widgets.push(UiWidget {
                            id: format!("tui_cell_{}", *seq),
                            role: "label".into(),
                            framework_class: Some("ANSI".into()),
                            label: Some(before.to_string()),
                            resource_id: None,
                            bounds: Some(UiRect { x: c, y: r, width: before.chars().count() as i32, height: 1, units: "cells".into() }),
                            properties: BTreeMap::new(),
                            events: Vec::new(),
                            children: Vec::new(),
                        });
                    }
                }
                let after_csi = &rest[pos + 2..];
                let Some(cmd_pos) = after_csi.bytes().position(|b| (0x40..=0x7e).contains(&b)) else { break };
                let params = &after_csi[..cmd_pos];
                let cmd = after_csi.as_bytes()[cmd_pos] as char;
                match cmd {
                    'H' | 'f' => {
                        found_tui_signal = true;
                        let mut nums = params.split(';').filter_map(|p| p.parse::<i32>().ok());
                        cur_row = Some(nums.next().unwrap_or(1));
                        cur_col = Some(nums.next().unwrap_or(1));
                    }
                    'J' if params == "2" || params == "3" => {
                        found_tui_signal = true;
                    }
                    'h' | 'l' if params.contains("1049") || params.contains("47") || params.contains("1000") || params.contains("25") => {
                        found_tui_signal = true;
                    }
                    'm' if !params.is_empty() && params != "0" => {
                        let mut attrs = BTreeMap::new();
                        attrs.insert("sgr".into(), params.to_string());
                        out.styles.push(UiStyle {
                            name: format!("ansi_sgr_{}", params.replace(';', "_")),
                            kind: "ansi_sgr".into(),
                            attributes: attrs,
                        });
                    }
                    _ => {}
                }
                rest = &after_csi[cmd_pos + 1..];
            }
            let tail = rest.trim();
            if !tail.is_empty() {
                if let (Some(r), Some(c)) = (cur_row, cur_col) {
                    *seq += 1;
                    widgets.push(UiWidget {
                        id: format!("tui_cell_{}", *seq),
                        role: "label".into(),
                        framework_class: Some("ANSI".into()),
                        label: Some(tail.to_string()),
                        resource_id: None,
                        bounds: Some(UiRect { x: c, y: r, width: tail.chars().count() as i32, height: 1, units: "cells".into() }),
                        properties: BTreeMap::new(),
                        events: Vec::new(),
                        children: Vec::new(),
                    });
                }
            }
        }

        // Strip ANSI escape sequences before parsing Unicode box-drawing labels and `[key] Action` footers.
        let plain = if s.contains('\x1b') { strip_ansi_escapes(s) } else { s.clone() };

        // 2. Unicode box-drawing borders (`┌...┐`, `╔...╗`)
        if (plain.contains('┌') && plain.contains('┐')) || (plain.contains('╔') && plain.contains('╗')) {
            found_tui_signal = true;
            let title: String = plain
                .chars()
                .filter(|c| !matches!(c, '┌' | '┐' | '└' | '┘' | '─' | '│' | '╔' | '╗' | '╚' | '╝' | '═' | '║'))
                .collect::<String>()
                .trim()
                .to_string();
            *seq += 1;
            widgets.push(UiWidget {
                id: format!("tui_box_{}", *seq),
                role: "panel".into(),
                framework_class: Some("TuiBox".into()),
                label: (!title.is_empty()).then_some(title),
                resource_id: None,
                bounds: None,
                properties: BTreeMap::new(),
                events: Vec::new(),
                children: Vec::new(),
            });
        }

        // 3. TUI shortcut footer hints like `[q] Quit  [s] Save  [Enter] Select`
        if plain.contains('[') && plain.contains(']') && (found_tui_signal || out.tui_detected) {
            let mut scan = plain.as_str();
            let mut parsed_pairs = Vec::new();
            while let Some(open) = scan.find('[') {
                let after = &scan[open + 1..];
                let Some(close) = after.find(']') else { break };
                let key = after[..close].trim();
                let rest = &after[close + 1..];
                let next_open = rest.find('[').unwrap_or(rest.len());
                let action = rest[..next_open].trim().trim_matches(|c| matches!(c, '|' | '-' | ':' | ' ' | '\t'));
                if !key.is_empty() && key.len() <= 12 && !action.is_empty() && action.len() <= 32 {
                    parsed_pairs.push((key.to_string(), action.to_string()));
                }
                scan = &rest[next_open..];
            }
            if parsed_pairs.len() >= 2 {
                for (keys, action) in parsed_pairs {
                    out.shortcuts.push(UiShortcut { keys, command_id: None, action: Some(action), handler: None, view: Some(f.name.clone()) });
                }
            }
        }

        // 4. Nano/pico caret & meta hint bars: `^X Exit   ^O Write Out   M-U Undo`
        if plain.contains('^') || plain.contains("M-") {
            let hits = parse_caret_meta_hints(&plain);
            if hits.len() >= 2 {
                found_tui_signal = true;
                for (keys, action) in hits {
                    out.shortcuts.push(UiShortcut { keys, command_id: None, action: Some(action), handler: None, view: Some(f.name.clone()) });
                }
            }
        }

        // 5. Modern word-key hint bars: `ctrl+c/ctrl+d clear/exit · tab agents · esc interrupt`
        {
            let hits = parse_word_key_hints(&plain);
            if hits.len() >= 2 {
                found_tui_signal = true;
                for (keys, action) in hits {
                    out.shortcuts.push(UiShortcut { keys, command_id: None, action: Some(action), handler: None, view: Some(f.name.clone()) });
                }
            }
        }

        // 6. Box-drawn dropdown menu rows: `│ Save    Ctrl+S │`
        if plain.contains('│') || plain.contains('┃') {
            let items = parse_box_dropdown_items(&plain);
            if !items.is_empty() {
                found_tui_signal = true;
                *seq += 1;
                out.menus.push(UiMenu {
                    id: format!("tui_menu_{}_{}", f.name, *seq),
                    name: format!("{} TUI Menu", f.name),
                    source: "tui_ansi".into(),
                    view: None,
                    items,
                });
            }
        }

        // 7. SGR-4 underlined menu-bar accelerators: `\x1b[4mF\x1b[0mile  \x1b[4mE\x1b[0mdit`
        if s.contains("\x1b[4m") {
            let items = parse_underlined_menubar(s);
            if items.len() >= 2 {
                found_tui_signal = true;
                *seq += 1;
                out.menus.push(UiMenu {
                    id: format!("tui_menubar_{}_{}", f.name, *seq),
                    name: format!("{} MenuBar", f.name),
                    source: "tui_ansi".into(),
                    view: None,
                    items,
                });
            }
        }
    }

    if found_tui_signal {
        out.frameworks.insert("ANSI/VT100".into());
        out.tui_detected = true;
    }
    widgets
}

/// Parse nano/pico hint bars (`^X Exit   ^O Write Out   M-U Undo`) into `(keys, action)`.
fn parse_caret_meta_hints(line: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i + 2 < bytes.len() {
        let at_start = i == 0 || bytes[i - 1].is_ascii_whitespace();
        let token = if at_start && bytes[i] == b'^' && bytes[i + 1].is_ascii_uppercase() && bytes.get(i + 2) == Some(&b' ') {
            let k = format!("Ctrl+{}", bytes[i + 1] as char);
            i += 3;
            Some(k)
        } else if at_start
            && bytes[i] == b'M'
            && bytes[i + 1] == b'-'
            && bytes.get(i + 2).is_some_and(|b| b.is_ascii_alphanumeric())
            && bytes.get(i + 3) == Some(&b' ')
        {
            let k = format!("Alt+{}", (bytes[i + 2] as char).to_ascii_uppercase());
            i += 4;
            Some(k)
        } else {
            i += 1;
            None
        };
        if let Some(key) = token {
            let start = i;
            while i < bytes.len() {
                if bytes[i] == b' ' && bytes.get(i + 1) == Some(&b' ') {
                    break;
                }
                if bytes[i] == b' ' && (bytes.get(i + 1) == Some(&b'^') || (bytes.get(i + 1) == Some(&b'M') && bytes.get(i + 2) == Some(&b'-'))) {
                    break;
                }
                i += 1;
            }
            let action = line[start..i].trim();
            if !action.is_empty() && action.len() <= 32 {
                out.push((key, action.to_string()));
            }
        }
    }
    out
}

fn is_word_key_token(k: &str) -> bool {
    let low = k.to_ascii_lowercase();
    if matches!(low.as_str(), "esc" | "escape" | "tab" | "enter" | "space" | "backspace" | "up" | "down" | "left" | "right") {
        return true;
    }
    if let Some(rest) = low.strip_prefix('f') {
        if rest.parse::<u8>().is_ok_and(|n| (1..=12).contains(&n)) {
            return true;
        }
    }
    if let Some((mods, base)) = low.rsplit_once('+') {
        let mods_ok = mods.split('+').all(|m| matches!(m, "ctrl" | "alt" | "shift" | "meta"));
        let base_ok = base.len() == 1 && base.as_bytes()[0].is_ascii_alphanumeric()
            || matches!(base, "tab" | "enter" | "esc" | "escape" | "space" | "backspace" | "up" | "down" | "left" | "right")
            || base.strip_prefix('f').and_then(|n| n.parse::<u8>().ok()).is_some_and(|n| (1..=12).contains(&n));
        return mods_ok && base_ok;
    }
    false
}

fn normalize_word_key(k: &str) -> String {
    let low = k.to_ascii_lowercase().replace("escape", "esc");
    low.split('+')
        .map(|p| {
            let mut cs = p.chars();
            match cs.next() {
                Some(c) => format!("{}{}", c.to_ascii_uppercase(), cs.as_str()),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join("+")
}

/// Parse modern TUI word-key hint bars (`ctrl+c/ctrl+d clear/exit · tab agents · esc interrupt`).
fn parse_word_key_hints(line: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    // Split on ` · `, ` • `, ` | `, or two+ spaces
    let normalized = line.replace(" · ", "  ").replace(" • ", "  ").replace(" | ", "  ");
    for raw_chunk in normalized.split("  ") {
        let chunk = raw_chunk.trim().trim_start_matches(|c: char| ('\u{2500}'..='\u{259f}').contains(&c) || c.is_whitespace());
        if chunk.is_empty() {
            continue;
        }
        let Some((key_part, label_part)) = chunk.split_once(' ') else { continue };
        let keys: Vec<&str> = key_part.split('/').collect();
        if keys.is_empty() || !keys.iter().all(|k| is_word_key_token(k)) {
            continue;
        }
        let label_trimmed = label_part.trim();
        if label_trimmed.is_empty() || label_trimmed.len() > 36 {
            continue;
        }
        let labels: Vec<&str> = label_trimmed.split('/').collect();
        if labels.len() == keys.len() {
            for (k, l) in keys.into_iter().zip(labels) {
                out.push((normalize_word_key(k), l.trim().to_string()));
            }
        } else if labels.len() == 1 {
            out.push((normalize_word_key(keys[0]), labels[0].to_string()));
        }
    }
    out
}

/// Parse box-drawn TUI dropdown menu items (`│ Save    Ctrl+S │`).
fn parse_box_dropdown_items(text: &str) -> Vec<UiMenuItem> {
    let mut items = Vec::new();
    for line in text.lines() {
        let Some(first) = line.find(['│', '┃']) else { continue };
        let after = &line[first + line[first..].chars().next().unwrap().len_utf8()..];
        let Some(second) = after.find(['│', '┃']) else { continue };
        let inner = after[..second].trim();
        if inner.is_empty() || inner.chars().all(|c| matches!(c, '─' | '━' | '-' | '=' | '·' | ' ')) {
            continue;
        }
        // Require at least two spaces between label and shortcut, or a shortcut token at end
        let parts: Vec<&str> = inner.split("  ").map(str::trim).filter(|p| !p.is_empty()).collect();
        if parts.len() == 2 {
            let sc = parts[1];
            if is_word_key_token(sc) {
                items.push(UiMenuItem {
                    label: parts[0].to_string(),
                    command_id: None,
                    shortcut: Some(normalize_word_key(sc)),
                    handler: None,
                    handler_address: None,
                    properties: Default::default(),
                    separator: false,
                    children: Vec::new(),
                });
            }
        }
    }
    items
}

/// Parse SGR-4 underlined menu-bar accelerators (`\x1b[4mF\x1b[0mile  \x1b[4mE\x1b[0mdit`).
fn parse_underlined_menubar(raw: &str) -> Vec<UiMenuItem> {
    let mut items = Vec::new();
    for token in raw.split_whitespace() {
        if let Some(pos) = token.find("\x1b[4m") {
            let after = &token[pos + 4..];
            if let Some(ch) = after.chars().next().filter(|c| c.is_ascii_alphabetic()) {
                let label = strip_ansi_escapes(token);
                if label.len() >= 2 && label.len() <= 24 {
                    items.push(UiMenuItem {
                        label,
                        command_id: None,
                        shortcut: Some(format!("Alt+{}", ch.to_ascii_uppercase())),
                        handler: None,
                        handler_address: None,
                        properties: Default::default(),
                        separator: false,
                        children: Vec::new(),
                    });
                }
            }
        }
    }
    items
}

/// Extract imperative UI trees, events, `WM_COMMAND` handlers, and TUI keybindings from all functions.
pub fn extract_imperative_ui(m: &Model) -> ImperativeUiResult {
    let mut out = ImperativeUiResult::default();
    detect_frameworks(m, &mut out);

    let demangled_by_name: BTreeMap<&str, &str> = m
        .functions
        .iter()
        .filter_map(|f| Some((f.name.as_str(), f.demangled.as_deref()?)))
        .chain(m.imports.iter().filter_map(|i| Some((i.name.as_str(), i.demangled.as_deref()?))))
        .collect();

    let mut seq = 0usize;

    for f in &m.functions {
        if f.body.is_empty() && f.strings.is_empty() {
            continue;
        }

        // Scan ANSI/VT100 & box-drawing TUI hints in function strings.
        let mut ansi_widgets = scan_ansi_and_tui_strings(f, &mut out, &mut seq);

        let mut active_views: Vec<UiView> = Vec::new();
        let mut finished_views: Vec<UiView> = Vec::new();
        let mut orphan_widgets: Vec<UiWidget> = Vec::new();
        let mut menu_items: Vec<UiMenuItem> = Vec::new();
        let mut var_widgets: BTreeMap<String, String> = BTreeMap::new();

        let is_tui_input_fn = f
            .uses
            .iter()
            .chain(&f.calls)
            .any(|c| matches!(norm_sym(c).as_str(), "getch" | "wgetch" | "mvgetch" | "getchar" | "fgetc" | "read" | "poll" | "select"));

        #[allow(clippy::too_many_arguments)]
        fn walk_stmts(
            stmts: &[Stmt],
            f: &Function,
            demangled_by_name: &BTreeMap<&str, &str>,
            out: &mut ImperativeUiResult,
            active_views: &mut Vec<UiView>,
            finished_views: &mut Vec<UiView>,
            orphan_widgets: &mut Vec<UiWidget>,
            menu_items: &mut Vec<UiMenuItem>,
            var_widgets: &mut BTreeMap<String, String>,
            is_tui_input_fn: bool,
            seq: &mut usize,
        ) {
            for (idx, s) in stmts.iter().enumerate() {
                match s {
                    Stmt::Call(c) => {
                        let _ = handle_call(c, None, f, demangled_by_name, out, active_views, finished_views, orphan_widgets, menu_items, seq);
                    }
                    Stmt::Assign { target, value } => {
                        let mut last_wid = None;
                        walk_expr_ref(
                            value,
                            &mut |e| {
                                if let Expr::Call(c) = e {
                                    if let Some(wid) =
                                        handle_call(c, None, f, demangled_by_name, out, active_views, finished_views, orphan_widgets, menu_items, seq)
                                    {
                                        last_wid = Some(wid);
                                    }
                                }
                            },
                            &mut |_| {},
                        );
                        if let (Expr::Var(vname), Some(wid)) = (target, last_wid) {
                            var_widgets.insert(vname.clone(), wid);
                        }
                    }
                    Stmt::If { condition, then, otherwise } => {
                        // Immediate-mode GUI pattern: `if (ImGui_Button("Save")) { save_file(); }`
                        let mut matched_imm = false;
                        walk_expr_ref(
                            condition,
                            &mut |e| {
                                if let Expr::Call(c) = e {
                                    if let Some(cn) = call_name(c) {
                                        let dm = demangled_by_name.get(cn).copied();
                                        if classify_widget_call(cn, dm).is_some() || is_begin_window_call(cn, dm).is_some() {
                                            let handlers = all_action_calls(then);
                                            let _ = handle_call(
                                                c,
                                                Some(&handlers),
                                                f,
                                                demangled_by_name,
                                                out,
                                                active_views,
                                                finished_views,
                                                orphan_widgets,
                                                menu_items,
                                                seq,
                                            );
                                            matched_imm = true;
                                        }
                                    }
                                }
                            },
                            &mut |_| {},
                        );

                        // Decompiler-split immediate-mode GUI: `iVar1 = ImGui_Button("Save"); if (iVar1 != 0) { save_file(); }`
                        if !matched_imm {
                            if let Some((vname, truthy)) = tested_widget_var(condition) {
                                if let Some(wid) = var_widgets.get(vname).cloned() {
                                    let target_stmts = if truthy {
                                        Some(then.as_slice())
                                    } else if !otherwise.is_empty() {
                                        Some(otherwise.as_slice())
                                    } else if crate::clift::diverges(then) {
                                        Some(&stmts[idx + 1..])
                                    } else {
                                        None
                                    };
                                    if let Some(ts) = target_stmts {
                                        for h in all_action_calls(ts) {
                                            let ev = UiEvent {
                                                widget_id: Some(wid.clone()),
                                                trigger: "click".into(),
                                                command_id: None,
                                                handler: Some(h),
                                                source_function: Some(f.name.clone()),
                                                handler_address: None,
                                            };
                                            attach_event_to_widget(active_views, orphan_widgets, &wid, ev.clone());
                                            attach_event_to_widget(finished_views, &mut [], &wid, ev.clone());
                                            out.events.push(ev);
                                        }
                                    }
                                }
                            }
                        }

                        // Win32 `if (msg == 0x111)` or inverted `if (msg != 0x111)` (`WM_COMMAND`) dispatch
                        if is_eq_const(condition, 0x111) {
                            out.frameworks.insert("Win32".into());
                            out.gui_detected = true;
                            extract_wm_command_handlers(then, f, out);
                        } else if is_neq_const(condition, 0x111) {
                            out.frameworks.insert("Win32".into());
                            out.gui_detected = true;
                            if !otherwise.is_empty() {
                                extract_wm_command_handlers(otherwise, f, out);
                            } else if crate::clift::diverges(then) {
                                extract_wm_command_handlers(&stmts[idx + 1..], f, out);
                            }
                        }
                        // TUI / keyboard `if (ch == 'q')` or inverted `if (ch != 'q') { goto ...; } action();`
                        if is_tui_input_fn && (out.tui_detected || out.gui_detected) {
                            if let Some(key_code) = eq_const_value(condition) {
                                if let Some(kname) = format_key_code(key_code) {
                                    if let Some(handler) = first_handler_call(then) {
                                        out.shortcuts.push(UiShortcut {
                                            keys: kname,
                                            command_id: None,
                                            action: None,
                                            handler: Some(handler),
                                            view: Some(f.name.clone()),
                                        });
                                    }
                                }
                            } else if let Some(key_code) = neq_const_value(condition) {
                                if let Some(kname) = format_key_code(key_code) {
                                    let target = if !otherwise.is_empty() {
                                        Some(otherwise.as_slice())
                                    } else if crate::clift::diverges(then) {
                                        Some(&stmts[idx + 1..])
                                    } else {
                                        None
                                    };
                                    if let Some(handler) = target.and_then(first_handler_call) {
                                        out.shortcuts.push(UiShortcut {
                                            keys: kname,
                                            command_id: None,
                                            action: None,
                                            handler: Some(handler),
                                            view: Some(f.name.clone()),
                                        });
                                    }
                                }
                            }
                        }

                        walk_stmts(
                            then,
                            f,
                            demangled_by_name,
                            out,
                            active_views,
                            finished_views,
                            orphan_widgets,
                            menu_items,
                            var_widgets,
                            is_tui_input_fn,
                            seq,
                        );
                        if !matched_imm || !otherwise.is_empty() {
                            walk_stmts(
                                otherwise,
                                f,
                                demangled_by_name,
                                out,
                                active_views,
                                finished_views,
                                orphan_widgets,
                                menu_items,
                                var_widgets,
                                is_tui_input_fn,
                                seq,
                            );
                        }
                    }
                    Stmt::Switch { cases, .. } => {
                        // Check if this is a Win32 WndProc message switch (`case 0x111:` WM_COMMAND, `case 0x100:` WM_KEYDOWN)
                        let has_wm_command = cases.iter().any(|c| c.values.iter().any(|v| eval_int(v) == Some(0x111)));
                        if has_wm_command {
                            out.frameworks.insert("Win32".into());
                            out.gui_detected = true;
                            for c in cases {
                                if c.values.iter().any(|v| eval_int(v) == Some(0x111)) {
                                    extract_wm_command_handlers(&c.body, f, out);
                                }
                                if c.values.iter().any(|v| eval_int(v) == Some(0x100)) {
                                    extract_key_switch(&c.body, f, out);
                                }
                            }
                        } else if is_tui_input_fn && (out.tui_detected || out.gui_detected) {
                            extract_key_cases(cases, f, out);
                        }
                        for c in cases {
                            walk_stmts(
                                &c.body,
                                f,
                                demangled_by_name,
                                out,
                                active_views,
                                finished_views,
                                orphan_widgets,
                                menu_items,
                                var_widgets,
                                is_tui_input_fn,
                                seq,
                            );
                        }
                    }
                    Stmt::While { body, .. } | Stmt::DoWhile { body, .. } => {
                        walk_stmts(
                            body,
                            f,
                            demangled_by_name,
                            out,
                            active_views,
                            finished_views,
                            orphan_widgets,
                            menu_items,
                            var_widgets,
                            is_tui_input_fn,
                            seq,
                        );
                    }
                    _ => {}
                }
            }
        }

        walk_stmts(
            &f.body,
            f,
            &demangled_by_name,
            &mut out,
            &mut active_views,
            &mut finished_views,
            &mut orphan_widgets,
            &mut menu_items,
            &mut var_widgets,
            is_tui_input_fn,
            &mut seq,
        );

        finished_views.extend(active_views);

        if !menu_items.is_empty() {
            seq += 1;
            out.menus.push(UiMenu {
                id: format!("menu_{}_{}", f.name, seq),
                name: format!("{} Menu", f.name),
                source: "imperative_ir".into(),
                view: None,
                items: menu_items,
            });
        }

        if !orphan_widgets.is_empty() || !ansi_widgets.is_empty() {
            orphan_widgets.append(&mut ansi_widgets);
            if let Some(first_view) = finished_views.first_mut() {
                first_view.widgets.extend(orphan_widgets);
            } else {
                seq += 1;
                let is_tui = orphan_widgets.iter().all(|w| matches!(w.framework_class.as_deref(), Some("ANSI" | "TuiBox" | "ncurses")));
                out.views.push(UiView {
                    id: format!("view_{}_{}", f.name, seq),
                    name: f.name.clone(),
                    title: None,
                    kind: if is_tui { "screen" } else { "panel" }.into(),
                    source: if is_tui { "tui_ansi" } else { "imperative_ir" }.into(),
                    framework: if is_tui { Some("ANSI/VT100".into()) } else { out.frameworks.iter().next().cloned() },
                    builder_function: Some(f.name.clone()),
                    properties: Default::default(),
                    events: Vec::new(),
                    bounds: None,
                    widgets: orphan_widgets,
                });
            }
        }

        out.views.extend(finished_views);
    }

    out
}

fn attach_event_to_widget(views: &mut [UiView], orphans: &mut [UiWidget], wid: &str, ev: UiEvent) {
    fn walk_w(ws: &mut [UiWidget], wid: &str, ev: &UiEvent) -> bool {
        for w in ws {
            if w.id == wid {
                w.events.push(ev.clone());
                return true;
            }
            if walk_w(&mut w.children, wid, ev) {
                return true;
            }
        }
        false
    }
    for v in views.iter_mut().rev() {
        if walk_w(&mut v.widgets, wid, &ev) {
            return;
        }
    }
    let _ = walk_w(orphans, wid, &ev);
}

fn tested_widget_var<'a>(cond: &'a Expr) -> Option<(&'a str, bool)> {
    match cond {
        Expr::Var(v) => Some((v.as_str(), true)),
        Expr::Unary { op: "!", value } => match &**value {
            Expr::Var(v) => Some((v.as_str(), false)),
            _ => None,
        },
        Expr::Binary { op: "!=", left, right } => match (&**left, &**right) {
            (Expr::Var(v), Expr::Int(n)) | (Expr::Int(n), Expr::Var(v)) if n == "0" => Some((v.as_str(), true)),
            _ => None,
        },
        Expr::Binary { op: "==", left, right } => match (&**left, &**right) {
            (Expr::Var(v), Expr::Int(n)) | (Expr::Int(n), Expr::Var(v)) if n == "0" => Some((v.as_str(), false)),
            _ => None,
        },
        _ => None,
    }
}
fn eq_const_value(e: &Expr) -> Option<i64> {
    if let Expr::Binary { op: "==", left, right } = e {
        return eval_int(right).or_else(|| eval_int(left));
    }
    None
}

fn neq_const_value(e: &Expr) -> Option<i64> {
    if let Expr::Binary { op: "!=", left, right } = e {
        return eval_int(right).or_else(|| eval_int(left));
    }
    None
}

fn is_eq_const(e: &Expr, want: i64) -> bool {
    eq_const_value(e) == Some(want)
}

fn is_neq_const(e: &Expr, want: i64) -> bool {
    neq_const_value(e) == Some(want)
}

fn record_wm_command(out: &mut ImperativeUiResult, f: &Function, id: i64, handler: String) {
    let cid = id.to_string();
    out.command_handlers.entry(cid.clone()).or_insert_with(|| handler.clone());
    out.events.push(UiEvent {
        widget_id: None,
        trigger: "wm_command".into(),
        command_id: Some(cid),
        handler: Some(handler),
        source_function: Some(f.name.clone()),
        handler_address: None,
    });
}

fn extract_wm_command_handlers(stmts: &[Stmt], f: &Function, out: &mut ImperativeUiResult) {
    for (idx, s) in stmts.iter().enumerate() {
        match s {
            Stmt::Switch { cases, .. } => {
                for c in cases {
                    if let Some(handler) = first_handler_call(&c.body) {
                        for val in &c.values {
                            if let Some(id) = eval_int(val).filter(|&v| v > 0 && v <= 0xffff) {
                                record_wm_command(out, f, id, handler.clone());
                            }
                        }
                    }
                }
            }
            Stmt::If { condition, then, otherwise } => {
                if let Some(id) = eq_const_value(condition).filter(|&v| v > 0 && v <= 0xffff) {
                    if let Some(handler) = first_handler_call(then) {
                        record_wm_command(out, f, id, handler);
                    }
                    extract_wm_command_handlers(otherwise, f, out);
                } else if let Some(id) = neq_const_value(condition).filter(|&v| v > 0 && v <= 0xffff) {
                    if !otherwise.is_empty() {
                        if let Some(handler) = first_handler_call(otherwise) {
                            record_wm_command(out, f, id, handler);
                        }
                        extract_wm_command_handlers(then, f, out);
                    } else if crate::clift::diverges(then) {
                        if let Some(handler) = first_handler_call(&stmts[idx + 1..]) {
                            record_wm_command(out, f, id, handler);
                        }
                    }
                } else {
                    extract_wm_command_handlers(then, f, out);
                    extract_wm_command_handlers(otherwise, f, out);
                }
            }
            _ => {}
        }
    }
}

fn extract_key_switch(stmts: &[Stmt], f: &Function, out: &mut ImperativeUiResult) {
    for s in stmts {
        if let Stmt::Switch { cases, .. } = s {
            extract_key_cases(cases, f, out);
        }
    }
}

fn extract_key_cases(cases: &[Case], f: &Function, out: &mut ImperativeUiResult) {
    for c in cases {
        let handler = first_handler_call(&c.body);
        for val in &c.values {
            if let Some(code) = eval_int(val) {
                if let Some(kname) = format_key_code(code) {
                    if let Some(h) = &handler {
                        out.shortcuts.push(UiShortcut {
                            keys: kname.clone(),
                            command_id: None,
                            action: None,
                            handler: Some(h.clone()),
                            view: Some(f.name.clone()),
                        });
                        out.events.push(UiEvent {
                            widget_id: None,
                            trigger: format!("key:{kname}"),
                            command_id: None,
                            handler: Some(h.clone()),
                            source_function: Some(f.name.clone()),
                            handler_address: None,
                        });
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_call(
    c: &Call,
    then_handlers: Option<&[String]>,
    f: &Function,
    demangled_by_name: &BTreeMap<&str, &str>,
    out: &mut ImperativeUiResult,
    active_views: &mut Vec<UiView>,
    finished_views: &mut Vec<UiView>,
    orphan_widgets: &mut Vec<UiWidget>,
    menu_items: &mut Vec<UiMenuItem>,
    seq: &mut usize,
) -> Option<String> {
    let raw = call_name(c)?;
    let dm = demangled_by_name.get(raw).copied();

    // 1. End of immediate-mode window scope
    if is_end_window_call(raw, dm) {
        if let Some(v) = active_views.pop() {
            finished_views.push(v);
        }
        return None;
    }

    // 2. Win32 CreateWindowExA/W
    if matches!(raw, "CreateWindowExA" | "CreateWindowExW") {
        out.frameworks.insert("Win32".into());
        out.gui_detected = true;
        let cls = c.arguments.get(1).and_then(eval_text).unwrap_or_default();
        let title = c.arguments.get(2).and_then(eval_text);
        let style = c.arguments.get(3).and_then(eval_int).unwrap_or(0);
        let bounds = match (
            c.arguments.get(4).and_then(eval_int),
            c.arguments.get(5).and_then(eval_int),
            c.arguments.get(6).and_then(eval_int),
            c.arguments.get(7).and_then(eval_int),
        ) {
            (Some(x), Some(y), Some(w), Some(h)) if w > 0 && h > 0 && w < 10000 && h < 10000 => {
                Some(UiRect { x: x as i32, y: y as i32, width: w as i32, height: h as i32, units: "px".into() })
            }
            _ => None,
        };
        let res_id = c.arguments.get(9).and_then(eval_int).filter(|&id| id > 0 && id <= 0xffff).map(|id| id.to_string());
        *seq += 1;
        if let Some(role) = win32_class_role(&cls, style) {
            let wid = format!("w32_{}", *seq);
            let w = UiWidget {
                id: wid.clone(),
                role: role.into(),
                framework_class: Some(cls),
                label: title,
                resource_id: res_id,
                bounds,
                properties: BTreeMap::new(),
                events: Vec::new(),
                children: Vec::new(),
            };
            if let Some(top) = active_views.last_mut() {
                top.widgets.push(w);
            } else {
                orphan_widgets.push(w);
            }
            return Some(wid);
        } else {
            let name =
                title.clone().filter(|s| !s.is_empty()).unwrap_or_else(|| if cls.is_empty() { format!("Window_{}", *seq) } else { cls.clone() });
            active_views.push(UiView {
                id: format!("win_{}_{}", f.name, *seq),
                name,
                title,
                kind: "window".into(),
                source: "imperative_ir".into(),
                framework: Some("Win32".into()),
                builder_function: Some(f.name.clone()),
                properties: Default::default(),
                events: Vec::new(),
                bounds,
                widgets: Vec::new(),
            });
        }
        return None;
    }

    // 3. Win32 MessageBoxA/W
    if matches!(raw, "MessageBoxA" | "MessageBoxW") {
        out.frameworks.insert("Win32".into());
        out.gui_detected = true;
        let msg = c.arguments.get(1).and_then(eval_text);
        let cap = c.arguments.get(2).and_then(eval_text);
        let mb_type = c.arguments.get(3).and_then(eval_int).unwrap_or(0) & 0x0f;
        let btn_labels: &[&str] = match mb_type {
            1 => &["OK", "Cancel"],
            3 => &["Yes", "No", "Cancel"],
            4 => &["Yes", "No"],
            5 => &["Retry", "Cancel"],
            _ => &["OK"],
        };
        *seq += 1;
        let vid = format!("msgbox_{}", *seq);
        let mut widgets = Vec::new();
        if let Some(m) = msg {
            *seq += 1;
            widgets.push(UiWidget {
                id: format!("mb_txt_{}", *seq),
                role: "label".into(),
                framework_class: Some("Static".into()),
                label: Some(m),
                resource_id: None,
                bounds: None,
                properties: BTreeMap::new(),
                events: Vec::new(),
                children: Vec::new(),
            });
        }
        for bl in btn_labels {
            *seq += 1;
            widgets.push(UiWidget {
                id: format!("mb_btn_{}", *seq),
                role: "button".into(),
                framework_class: Some("Button".into()),
                label: Some((*bl).into()),
                resource_id: None,
                bounds: None,
                properties: BTreeMap::new(),
                events: Vec::new(),
                children: Vec::new(),
            });
        }
        finished_views.push(UiView {
            id: vid.clone(),
            name: cap.clone().unwrap_or_else(|| "MessageBox".into()),
            title: cap,
            kind: "dialog".into(),
            source: "imperative_ir".into(),
            framework: Some("Win32".into()),
            builder_function: Some(f.name.clone()),
            properties: Default::default(),
            events: Vec::new(),
            bounds: None,
            widgets,
        });
        out.transitions.push(UiTransition {
            from_view: f.name.clone(),
            to_view: vid,
            trigger: "show_dialog".into(),
            via_function: Some(f.name.clone()),
        });
        return None;
    }

    // 4. Win32 DialogBoxParamA/W -> transition to RT_DIALOG resource
    if matches!(raw, "DialogBoxParamA" | "DialogBoxParamW" | "CreateDialogParamA" | "CreateDialogParamW") {
        out.frameworks.insert("Win32".into());
        out.gui_detected = true;
        let target =
            c.arguments.get(1).and_then(|a| eval_text(a).or_else(|| eval_int(a).map(|id| format!("dialog_{id}")))).unwrap_or_else(|| "dialog".into());
        out.transitions.push(UiTransition {
            from_view: f.name.clone(),
            to_view: target,
            trigger: "open_dialog".into(),
            via_function: Some(f.name.clone()),
        });
        return None;
    }

    // 5. Win32 AppendMenuA/W
    if matches!(raw, "AppendMenuA" | "AppendMenuW") {
        out.frameworks.insert("Win32".into());
        out.gui_detected = true;
        let flags = c.arguments.get(1).and_then(eval_int).unwrap_or(0);
        let cmd_id = c.arguments.get(2).and_then(eval_int).filter(|&v| v > 0 && v <= 0xffff).map(|v| v.to_string());
        let label = c.arguments.get(3).and_then(eval_text).unwrap_or_default();
        let is_sep = flags & 0x0800 != 0;
        if !label.is_empty() || is_sep {
            menu_items.push(UiMenuItem {
                label: if is_sep { "---".into() } else { label.replace('&', "") },
                command_id: cmd_id,
                shortcut: None,
                handler: None,
                handler_address: None,
                properties: Default::default(),
                separator: is_sep,
                children: Vec::new(),
            });
        }
        return None;
    }

    // 6. GTK signal connection (`g_signal_connect_data(obj, "clicked", cb, ...)`)
    if raw.starts_with("g_signal_connect") {
        out.frameworks.insert("GTK".into());
        out.gui_detected = true;
        if let Some(sig) = c.arguments.get(1).and_then(eval_text) {
            let handler = c.arguments.get(2).and_then(eval_fn_name);
            out.events.push(UiEvent {
                widget_id: None,
                trigger: sig,
                command_id: None,
                handler,
                source_function: Some(f.name.clone()),
                handler_address: None,
            });
        }
        return None;
    }

    // 7. GTK `gtk_window_set_title(win, "Title")`
    if raw == "gtk_window_set_title" {
        if let Some(title) = c.arguments.get(1).and_then(eval_text) {
            if let Some(top) = active_views.last_mut() {
                top.title = Some(title.clone());
                top.name = title;
            }
        }
        return None;
    }

    // 8. ncurses TUI calls (`newwin`, `mvprintw`, `mvwprintw`, `init_pair`)
    match raw {
        "newwin" | "subwin" => {
            out.frameworks.insert("ncurses".into());
            out.tui_detected = true;
            let bounds = match (
                c.arguments.first().and_then(eval_int),
                c.arguments.get(1).and_then(eval_int),
                c.arguments.get(2).and_then(eval_int),
                c.arguments.get(3).and_then(eval_int),
            ) {
                (Some(h), Some(w), Some(y), Some(x)) => {
                    Some(UiRect { x: x as i32, y: y as i32, width: w as i32, height: h as i32, units: "cells".into() })
                }
                _ => None,
            };
            *seq += 1;
            active_views.push(UiView {
                id: format!("curses_win_{}", *seq),
                name: format!("CursesWindow_{}", *seq),
                title: None,
                kind: "panel".into(),
                source: "tui_ncurses".into(),
                framework: Some("ncurses".into()),
                builder_function: Some(f.name.clone()),
                properties: Default::default(),
                events: Vec::new(),
                bounds,
                widgets: Vec::new(),
            });
            return None;
        }
        "mvprintw" | "mvaddstr" => {
            out.frameworks.insert("ncurses".into());
            out.tui_detected = true;
            let y = c.arguments.first().and_then(eval_int).unwrap_or(0) as i32;
            let x = c.arguments.get(1).and_then(eval_int).unwrap_or(0) as i32;
            if let Some(txt) = c.arguments.get(2).and_then(eval_text) {
                *seq += 1;
                let w = UiWidget {
                    id: format!("curses_lbl_{}", *seq),
                    role: "label".into(),
                    framework_class: Some("ncurses".into()),
                    label: Some(txt.clone()),
                    resource_id: None,
                    bounds: Some(UiRect { x, y, width: txt.chars().count() as i32, height: 1, units: "cells".into() }),
                    properties: BTreeMap::new(),
                    events: Vec::new(),
                    children: Vec::new(),
                };
                if let Some(top) = active_views.last_mut() {
                    top.widgets.push(w);
                } else {
                    orphan_widgets.push(w);
                }
            }
            return None;
        }
        "mvwprintw" | "mvwaddstr" => {
            out.frameworks.insert("ncurses".into());
            out.tui_detected = true;
            let y = c.arguments.get(1).and_then(eval_int).unwrap_or(0) as i32;
            let x = c.arguments.get(2).and_then(eval_int).unwrap_or(0) as i32;
            if let Some(txt) = c.arguments.get(3).and_then(eval_text) {
                *seq += 1;
                let w = UiWidget {
                    id: format!("curses_lbl_{}", *seq),
                    role: "label".into(),
                    framework_class: Some("ncurses".into()),
                    label: Some(txt.clone()),
                    resource_id: None,
                    bounds: Some(UiRect { x, y, width: txt.chars().count() as i32, height: 1, units: "cells".into() }),
                    properties: BTreeMap::new(),
                    events: Vec::new(),
                    children: Vec::new(),
                };
                if let Some(top) = active_views.last_mut() {
                    top.widgets.push(w);
                } else {
                    orphan_widgets.push(w);
                }
            }
            return None;
        }
        "init_pair" => {
            out.frameworks.insert("ncurses".into());
            out.tui_detected = true;
            if let (Some(id), Some(fg), Some(bg)) =
                (c.arguments.first().and_then(eval_int), c.arguments.get(1).and_then(eval_int), c.arguments.get(2).and_then(eval_int))
            {
                let mut attrs = BTreeMap::new();
                attrs.insert("fg".into(), fg.to_string());
                attrs.insert("bg".into(), bg.to_string());
                out.styles.push(UiStyle { name: format!("curses_pair_{id}"), kind: "tui_color_pair".into(), attributes: attrs });
            }
            return None;
        }
        _ => {}
    }

    // 9. Open window / dialog / popup (Dear ImGui, Nuklear, GTK, Qt, SDL, GLFW, raygui)
    if let Some((vkind, fw, title_idx)) = is_begin_window_call(raw, dm) {
        out.frameworks.insert(fw.into());
        out.gui_detected = true;
        let title = c.arguments.get(title_idx).and_then(eval_text);
        let bounds = match raw {
            "SDL_CreateWindow" => match (c.arguments.get(3).and_then(eval_int), c.arguments.get(4).and_then(eval_int)) {
                (Some(w), Some(h)) if w > 0 && h > 0 => Some(UiRect { x: 0, y: 0, width: w as i32, height: h as i32, units: "px".into() }),
                _ => None,
            },
            "glfwCreateWindow" => match (c.arguments.first().and_then(eval_int), c.arguments.get(1).and_then(eval_int)) {
                (Some(w), Some(h)) if w > 0 && h > 0 => Some(UiRect { x: 0, y: 0, width: w as i32, height: h as i32, units: "px".into() }),
                _ => None,
            },
            _ => None,
        };
        *seq += 1;
        let name = title.clone().filter(|s| !s.is_empty()).unwrap_or_else(|| format!("{}_{}", f.name, *seq));
        active_views.push(UiView {
            id: format!("view_{}_{}", f.name, *seq),
            name,
            title,
            kind: vkind.into(),
            source: "imperative_ir".into(),
            framework: Some(fw.into()),
            builder_function: Some(f.name.clone()),
            properties: Default::default(),
            events: Vec::new(),
            bounds,
            widgets: Vec::new(),
        });
        return None;
    }

    // 10. Generic widget creation (Dear ImGui, Nuklear, raygui, GTK, Qt)
    if let Some((role, fw, label_idx)) = classify_widget_call(raw, dm) {
        out.frameworks.insert(fw.into());
        out.gui_detected = true;
        let label = c.arguments.get(label_idx).and_then(eval_text);
        *seq += 1;
        let wid = format!("w_{}_{}", f.name, *seq);
        let mut events = Vec::new();
        if let Some(handlers) = then_handlers {
            let trig = match role {
                "button" | "menu_item" => "click",
                "checkbox" | "radio" | "slider" | "text_input" | "combo" => "change",
                _ => "activate",
            };
            for h in handlers {
                let ev = UiEvent {
                    widget_id: Some(wid.clone()),
                    trigger: trig.into(),
                    command_id: None,
                    handler: Some(h.clone()),
                    source_function: Some(f.name.clone()),
                    handler_address: None,
                };
                events.push(ev.clone());
                out.events.push(ev);
            }
        }
        if role == "menu_item" {
            let sc = c.arguments.get(label_idx + 1).and_then(eval_text);
            menu_items.push(UiMenuItem {
                label: label.clone().unwrap_or_else(|| "Item".into()),
                command_id: None,
                shortcut: sc,
                handler: then_handlers.and_then(|h| h.first().cloned()),
                handler_address: None,
                properties: Default::default(),
                separator: false,
                children: Vec::new(),
            });
        }
        let w = UiWidget {
            id: wid.clone(),
            role: role.into(),
            framework_class: Some(dm.unwrap_or(raw).to_string()),
            label,
            resource_id: None,
            bounds: None,
            properties: BTreeMap::new(),
            events,
            children: Vec::new(),
        };
        if let Some(top) = active_views.last_mut() {
            top.widgets.push(w);
        } else {
            orphan_widgets.push(w);
        }
        return Some(wid);
    }
    None
}
